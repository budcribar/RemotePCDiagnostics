using System.Globalization;
using Microsoft.Extensions.Logging;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Metrics;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// Scheduled trend measurements (<see cref="IMetricsProbes"/>) for the real Linux Agent: reads battery wear and cycles
/// from <c>/sys/class/power_supply</c>, local drive free space and temperatures from <see cref="DriveInfo"/> and
/// <c>/sys/class/hwmon</c>, CPU/GPU/storage temperatures from <c>/sys/class/hwmon</c>, and memory/uptime from
/// <c>/proc/meminfo</c> — producing the exact same <see cref="CheckKeyMetrics"/> ids as Windows so Admin's Trends page
/// charts Linux PCs identically.
/// </summary>
public sealed class LinuxMetricsProbes(string? sysRoot = null, SensorPeakTracker? peakTracker = null, ILogger? log = null) : IMetricsProbes
{
    private const double GiB = 1024d * 1024 * 1024;
    private static readonly HashSet<string> LocalDiskFormats = new(StringComparer.OrdinalIgnoreCase)
    {
        "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "zfs", "jfs", "reiserfs",
    };

    private readonly string _root = sysRoot ?? "";

    public Task<IReadOnlyList<DiagnosticResult>> MeasureAsync(string checkId, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (string.Equals(checkId, ModuleSlugs.DriveHealth, StringComparison.OrdinalIgnoreCase)) return Task.FromResult(Drives());
        if (string.Equals(checkId, ModuleSlugs.BatteryPower, StringComparison.OrdinalIgnoreCase)) return Task.FromResult(Battery());
        if (string.Equals(checkId, ModuleSlugs.Sensors, StringComparison.OrdinalIgnoreCase)) return Task.FromResult(Sensors());
        if (string.Equals(checkId, ModuleSlugs.ResourceHogs, StringComparison.OrdinalIgnoreCase)) return Task.FromResult<IReadOnlyList<DiagnosticResult>>([Memory()]);
        if (string.Equals(checkId, ModuleSlugs.Network, StringComparison.OrdinalIgnoreCase)) return new NetworkMetricsProbe().MeasureAsync(ct);
        return Task.FromResult<IReadOnlyList<DiagnosticResult>>([]);
    }

    /// <summary>Power status for <see cref="AgentMetrics"/> battery floor checks on Linux.</summary>
    public static (bool OnBattery, int? Percent) ReadPower()
    {
        const string root = "/sys/class/power_supply";
        try
        {
            if (!Directory.Exists(root)) return (false, null);
            var supplies = Directory.EnumerateDirectories(root).Select(d => new LinuxAlertReadings.Supply(
                ReadText(Path.Combine(d, "type"))?.Trim() ?? "",
                ReadText(Path.Combine(d, "online"))?.Trim(),
                ReadText(Path.Combine(d, "status"))?.Trim(),
                ReadText(Path.Combine(d, "capacity"))?.Trim()));
            var p = LinuxAlertReadings.Power(supplies, DateTimeOffset.UtcNow);
            return (p.OnBattery, p.Percent);
        }
        catch { return (false, null); }
    }

    /// <summary>Reads a single <see cref="SensorSnapshot"/> from <c>/sys/class/hwmon</c> for both passive peak sampling and scheduled passes.</summary>
    public SensorSnapshot ReadSensorsSnapshot()
    {
        var hwmonRoot = PathOf("/sys/class/hwmon");
        var readings = new List<SensorReading>();
        if (!Directory.Exists(hwmonRoot))
            return new SensorSnapshot(readings, IsElevated: Environment.IsPrivilegedProcess, Note: RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Linux.NoTempSensors"));

        var cpuName = ReadCpuModelName() ?? "CPU";
        foreach (var dir in Directory.EnumerateDirectories(hwmonRoot).OrderBy(d => d, StringComparer.Ordinal))
        {
            var hwmon = Path.GetFileName(dir);
            var driver = ReadText(Path.Combine(dir, "name"))?.Trim() ?? hwmon;
            var (kind, hardware) = ClassifyHwmon(driver, dir, cpuName);
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(dir, "*_input"); }
            catch { continue; }
            foreach (var filePath in files.OrderBy(f => f, StringComparer.Ordinal))
            {
                var file = Path.GetFileName(filePath);
                var channel = file[..^"_input".Length];
                var isTemp = channel.StartsWith("temp", StringComparison.Ordinal);
                if (!isTemp && !channel.StartsWith("fan", StringComparison.Ordinal)) continue;
                if (ReadLong(filePath) is not { } raw) continue;
                var label = ReadText(Path.Combine(dir, channel + "_label"))?.Trim() ?? "";
                var value = isTemp ? raw / 1000.0 : raw;
                double? max = null;
                if (isTemp)
                {
                    var crit = ReadLong(Path.Combine(dir, channel + "_crit")) ?? ReadLong(Path.Combine(dir, channel + "_max"));
                    if (crit is > 0) max = crit.Value / 1000.0;
                }
                var sensorKind = isTemp ? SensorKind.Temperature : SensorKind.Fan;
                readings.Add(new SensorReading(hardware, kind, HwmonSensorName(driver, channel, label, isTemp), sensorKind, value, null, max, SensorReading.UnitFor(sensorKind)));
            }
        }
        return new SensorSnapshot(readings, IsElevated: Environment.IsPrivilegedProcess, Note: readings.Count == 0 ? "No temperature sensors reported." : null);
    }

    private IReadOnlyList<DiagnosticResult> Sensors()
    {
        var snap = ReadSensorsSnapshot();
        var peaks = peakTracker?.TakeAndReset() ?? default;
        if (snap.Readings.Count == 0)
            return [CouldNotRun.Result(ModuleSlugs.Sensors, snap.Note ?? "Couldn't read the temperature sensors.")];
        var report = LibreHardwareMonitorModule.BuildReport(snap);
        var summary = LibreHardwareMonitorModule.Summarize(report);
        if (peaks.HasAny)
        {
            var merged = SensorPeakTracker.MergeKeyMetrics(report, peaks);
            report = report with { OverrideKeyMetrics = merged };
            var parts = merged.Select(m => $"{m.Label.Replace(" temperature", "")}: {m.Value:0}{m.Unit}");
            summary = string.Join(" · ", parts) + (peaks.Samples > 0 ? $" ({peaks.Samples} samples)" : "");
        }
        return [new DiagnosticResult(ModuleSlugs.Sensors, LibreHardwareMonitorModule.ToStatus(report), summary, DateTimeOffset.Now, report)];
    }

    private IReadOnlyList<DiagnosticResult> Battery()
    {
        var psRoot = PathOf("/sys/class/power_supply");
        if (!Directory.Exists(psRoot)) return [];
        var batteries = new List<BatteryStatus>();
        foreach (var dir in Directory.EnumerateDirectories(psRoot).OrderBy(d => d, StringComparer.Ordinal))
        {
            if (!string.Equals(ReadText(Path.Combine(dir, "type"))?.Trim(), "Battery", StringComparison.OrdinalIgnoreCase)) continue;
            var scope = ReadText(Path.Combine(dir, "scope"))?.Trim();
            if (!string.IsNullOrEmpty(scope) && !string.Equals(scope, "System", StringComparison.OrdinalIgnoreCase)) continue;

            var model = ReadText(Path.Combine(dir, "model_name"))?.Trim() ?? Path.GetFileName(dir);
            var status = ReadText(Path.Combine(dir, "status"))?.Trim() ?? "";
            var percent = (int?)ReadLong(Path.Combine(dir, "capacity"));
            var cycles = (int?)ReadLong(Path.Combine(dir, "cycle_count"));
            if (cycles is <= 0) cycles = null;

            int? designMwh = null, fullMwh = null;
            var energyDesign = ReadLong(Path.Combine(dir, "energy_full_design"));
            var energyFull = ReadLong(Path.Combine(dir, "energy_full"));
            if (energyDesign is > 0 && energyFull is > 0)
            {
                designMwh = (int)Math.Min(int.MaxValue, energyDesign.Value / 1000);
                fullMwh = (int)Math.Min(int.MaxValue, energyFull.Value / 1000);
            }
            else
            {
                var chargeDesign = ReadLong(Path.Combine(dir, "charge_full_design"));
                var chargeFull = ReadLong(Path.Combine(dir, "charge_full"));
                var voltageUv = ReadLong(Path.Combine(dir, "voltage_min_design")) ?? ReadLong(Path.Combine(dir, "voltage_now"));
                if (chargeDesign is > 0 && chargeFull is > 0 && voltageUv is > 0)
                {
                    // uAh * uV / 1e9 = mWh
                    designMwh = (int)Math.Min(int.MaxValue, (long)Math.Round(chargeDesign.Value * (voltageUv.Value / 1e9)));
                    fullMwh = (int)Math.Min(int.MaxValue, (long)Math.Round(chargeFull.Value * (voltageUv.Value / 1e9)));
                }
            }

            var manufacturer = ReadText(Path.Combine(dir, "manufacturer"))?.Trim() ?? "";
            var chemistry = ReadText(Path.Combine(dir, "technology"))?.Trim() ?? "";
            var charging = string.Equals(status, "Charging", StringComparison.OrdinalIgnoreCase);
            var discharging = string.Equals(status, "Discharging", StringComparison.OrdinalIgnoreCase);
            var onAc = charging || string.Equals(status, "Full", StringComparison.OrdinalIgnoreCase) || string.Equals(status, "Not charging", StringComparison.OrdinalIgnoreCase);

            batteries.Add(new BatteryStatus(
                Model: model,
                Manufacturer: manufacturer,
                Chemistry: chemistry,
                State: onAc ? "AC Power" : "Battery Power",
                PercentRemaining: percent,
                DesignCapacity: designMwh,
                MaxCapacity: fullMwh,
                CycleCount: cycles,
                PowerOnline: onAc,
                IsCharging: charging,
                IsDischarging: discharging)
            {
                SerialNumber = ReadText(Path.Combine(dir, "serial_number"))?.Trim() ?? "",
            });
        }
        if (batteries.Count == 0) return [];

        var list = new List<DiagnosticResult>(batteries.Count);
        for (var i = 0; i < batteries.Count; i++)
        {
            var b = batteries[i];
            var worn = b.HealthPercent is < BatteryStatus.LowHealthPercent;
            var fault = BatteryCondition.Faults(b).FirstOrDefault(f => f.Level == AreaLevel.Error);
            var summary = fault?.Text ?? (b.HealthPercent is { } h ? $"Battery health {h}%" : "Battery present");
            var status = fault is not null ? DiagnosticStatus.Error : worn ? DiagnosticStatus.Warning : DiagnosticStatus.Ok;
            var report = new AreaReport([], summary, status) { KeyMetrics = CheckKeyMetrics.Battery(b) };
            var result = new DiagnosticResult(ModuleSlugs.BatteryPower, status, summary, DateTimeOffset.Now, report);
            list.Add(batteries.Count == 1
                ? result
                : result with { InstanceKey = "battery-" + i, InstanceLabel = string.IsNullOrWhiteSpace(b.Model) ? $"Battery {i + 1}" : $"Battery {i + 1} ({b.Model.Trim()})" });
        }
        return list;
    }

    private IReadOnlyList<DiagnosticResult> Drives()
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var mounts = new List<(string Mount, long FreeBytes, long TotalBytes)>();
        try
        {
            foreach (var d in DriveInfo.GetDrives())
            {
                try
                {
                    if (!d.IsReady || !LocalDiskFormats.Contains(d.DriveFormat) || d.TotalSize <= 0) continue;
                    var name = d.RootDirectory.FullName;
                    if (!seen.Add(name)) continue;
                    mounts.Add((name, d.AvailableFreeSpace, d.TotalSize));
                }
                catch { }
            }
        }
        catch (Exception ex) { log?.LogWarning("[metrics] Linux drive scan failed: {Message}", ex.Message); }

        var storageTemps = ReadSensorsSnapshot().Readings
            .Where(r => r.HardwareType == HardwareKind.Storage && r.SensorType == SensorKind.Temperature && r.Value is > 0)
            .ToList();

        var results = new List<DiagnosticResult>();
        for (var i = 0; i < mounts.Count; i++)
        {
            var (mount, freeBytes, totalBytes) = mounts[i];
            var freeGb = Math.Round(freeBytes / GiB, 1);
            var totalGb = Math.Round(totalBytes / GiB, 1);
            var freePct = totalBytes > 0 ? 100.0 * freeBytes / totalBytes : 100.0;
            var lowSpace = freeGb < 10 || freePct < 10;
            var status = lowSpace ? DiagnosticStatus.Warning : DiagnosticStatus.Ok;
            var metrics = new List<KeyMetric>
            {
                new("drive.free", "Free space", freeGb, "GB", MetricTrend.HigherIsBetter),
            };
            if (i < storageTemps.Count && storageTemps[i].Value is { } tempVal)
                metrics.Add(new("drive.temp", "Temperature", Math.Round(tempVal, 1), "°C", MetricTrend.LowerIsBetter));

            var label = mount == "/" ? $"System drive ({totalGb:0.#} GB, /)" : $"Drive ({totalGb:0.#} GB, {mount})";
            var key = "linux-mount-" + (mount == "/" ? "root" : mount.Trim('/').Replace('/', '-'));
            var summary = $"{freeGb:0.#} GB free of {totalGb:0.#} GB ({mount})";
            var report = new AreaReport([], summary, status) { KeyMetrics = metrics };
            results.Add(new DiagnosticResult(ModuleSlugs.DriveHealth, status, summary, DateTimeOffset.Now, report)
            {
                InstanceKey = key,
                InstanceLabel = label,
            });
        }
        return results;
    }

    private DiagnosticResult Memory()
    {
        var (available, total) = ReadMemInfo();
        var percent = total <= 0 ? 0 : (int)Math.Round(100.0 * (total - available) / total);
        var up = TimeSpan.FromMilliseconds(Environment.TickCount64);
        var summary = RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Linux.MemoryAndUptime", percent, Math.Floor(up.TotalDays));
        var report = new AreaReport([], summary, DiagnosticStatus.Ok) { KeyMetrics = [CheckKeyMetrics.MemoryUsed(percent), CheckKeyMetrics.Uptime(up)] };
        return new DiagnosticResult(ModuleSlugs.ResourceHogs, DiagnosticStatus.Ok, summary, DateTimeOffset.Now, report);
    }

    private (long Available, long Total) ReadMemInfo()
    {
        var memPath = PathOf("/proc/meminfo");
        if (File.Exists(memPath))
        {
            long totalKb = 0, availKb = 0;
            foreach (var line in ReadLines(memPath))
            {
                if (line.StartsWith("MemTotal:", StringComparison.Ordinal))
                    totalKb = ParseMemInfoKb(line);
                else if (line.StartsWith("MemAvailable:", StringComparison.Ordinal))
                    availKb = ParseMemInfoKb(line);
            }
            if (totalKb > 0) return (availKb * 1024, totalKb * 1024);
        }
        return new SystemMemoryInfo().Read();
    }

    private static long ParseMemInfoKb(string line)
    {
        var parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 2 && long.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var kb) ? kb : 0;
    }

    private string? ReadCpuModelName()
    {
        var path = PathOf("/proc/cpuinfo");
        if (!File.Exists(path)) return null;
        foreach (var line in ReadLines(path))
        {
            if (!line.StartsWith("model name", StringComparison.OrdinalIgnoreCase)) continue;
            var colon = line.IndexOf(':');
            if (colon > 0) return line[(colon + 1)..].Trim();
        }
        return null;
    }

    private static (HardwareKind Kind, string Name) ClassifyHwmon(string driver, string dir, string cpuName) => driver switch
    {
        "coretemp" or "k10temp" or "zenpower" or "cpu_thermal" or "soc_thermal" or "cpu-thermal" => (HardwareKind.Cpu, cpuName),
        "amdgpu" or "radeon" => (HardwareKind.Gpu, "AMD Radeon graphics"),
        "nouveau" => (HardwareKind.Gpu, "NVIDIA graphics"),
        "i915" or "xe" => (HardwareKind.Gpu, "Intel graphics"),
        "nvme" => (HardwareKind.Storage, ReadText(Path.Combine(dir, "device", "model"))?.Trim() ?? "NVMe drive"),
        "drivetemp" => (HardwareKind.Storage, ReadText(Path.Combine(dir, "device", "model"))?.Trim() ?? "Drive"),
        "iwlwifi" or "iwlwifi_1" or "mt7921_phy0" or "ath11k_hwmon" => (HardwareKind.Other, "Wi-Fi card"),
        "BAT0" or "BAT1" => (HardwareKind.Other, "Battery"),
        _ when driver.StartsWith("acpitz", StringComparison.Ordinal) || driver.StartsWith("pch_", StringComparison.Ordinal) => (HardwareKind.Motherboard, "Motherboard"),
        _ => (HardwareKind.Motherboard, driver),
    };

    private static string HwmonSensorName(string driver, string channel, string label, bool isTemp)
    {
        var number = channel.TrimStart('t', 'e', 'm', 'p', 'f', 'a', 'n');
        if (driver == "coretemp" && label.StartsWith("Package", StringComparison.Ordinal)) return "CPU Package";
        if (driver == "coretemp" && label.StartsWith("Core ", StringComparison.Ordinal) && int.TryParse(label[5..], out var core)) return $"CPU Core #{core + 1}";
        if (driver is "k10temp" or "zenpower" && label is "Tctl" or "Tdie") return "Core (Tctl/Tdie)";
        if (label.Length > 0) return label;
        if (driver == "nvme" && channel == "temp1") return "Composite Temperature";
        return isTemp ? $"Temperature #{number}" : $"Fan #{number}";
    }

    private string PathOf(string linuxPath) =>
        string.IsNullOrEmpty(_root) ? linuxPath : Path.Combine(_root, linuxPath.TrimStart('/').Replace('/', Path.DirectorySeparatorChar));

    private static string? ReadText(string path)
    {
        try { return File.Exists(path) ? File.ReadAllText(path) : null; }
        catch { return null; }
    }

    private static IEnumerable<string> ReadLines(string path)
    {
        try { return File.Exists(path) ? File.ReadAllLines(path) : []; }
        catch { return []; }
    }

    private static long? ReadLong(string path) =>
        ReadText(path)?.Trim() is { Length: > 0 } text && long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var val) ? val : null;
}
