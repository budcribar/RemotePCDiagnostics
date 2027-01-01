using System.Globalization;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Sensors;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Temperatures and fans on Linux (the Windows app's is <see cref="LhmSensorProvider"/>): the kernel's hardware monitoring class
/// (<c>/sys/class/hwmon</c>), which every user can read, plus thermal zones (<c>/sys/class/thermal</c>), a graphics card's own hwmon
/// under <c>/sys/class/drm/cardN/device/hwmon</c> when it is not already in the class, and <c>nvidia-smi</c> for proprietary NVIDIA
/// drivers (which do not expose hwmon entries). Each hwmon driver is one piece of hardware:
/// coretemp/k10temp the processor, amdgpu/nouveau/i915 the graphics, nvme/drivetemp a drive, acpitz and the laptop makers' drivers the
/// motherboard and fans. An Intel iGPU often has no temperature of its own; <c>x86_pkg_temp</c> (or coretemp's package) is the die it
/// shares with the processor. Sensor names follow LibreHardwareMonitor's where they mean the same ("CPU Package"), so the thresholds
/// and labels apply as on Windows.
/// </summary>
public sealed class LinuxHwmonSensorProvider(LinuxSystemFiles files, SystemCommandRunner? commands = null) : ISensorProvider
{
    public const string Hwmon = "/sys/class/hwmon/";
    public static string NoSensors => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Sensors.NoSensors");
    private volatile bool _nvidiaSmiUnavailable;

    public ModuleAvailability CheckAvailability() =>
        HasSensorRoot() ? ModuleAvailability.Available : ModuleAvailability.Unavailable(NoSensors);

    /// <summary>hwmon, a thermal zone, or a DRM device's own hwmon. coretemp is not on every laptop; the package zone often is.</summary>
    private bool HasSensorRoot() =>
        files.Names(Hwmon).Count > 0
        || files.Names("/sys/class/thermal").Any(n => n.StartsWith("thermal_zone", StringComparison.Ordinal))
        || files.Names("/sys/class/drm").Any(n => n.StartsWith("card", StringComparison.Ordinal) && !n.Contains('-')
            && files.Names($"/sys/class/drm/{n}/device/hwmon").Count > 0);

    public SensorSnapshot Read()
    {
        var readings = new List<SensorReading>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var cpuName = LinuxHardwareInventorySource.CpuBlocks(files.Lines("/proc/cpuinfo")).FirstOrDefault() is { } cpu
            ? cpu.GetValueOrDefault("model name") ?? "CPU" : "CPU";
        foreach (var hwmon in files.Names(Hwmon))
            ReadHwmonDirectory(readings, Hwmon + hwmon + "/", cpuName, seen);
        ReadThermalZones(readings, cpuName);
        ReadDrmTemperatures(readings, cpuName, seen);
        ReadNvidiaSmiTemperatures(readings);
        return new SensorSnapshot(readings, IsElevated: false, Note: readings.Count == 0 ? NoSensors : null);
    }

    /// <summary>Proprietary NVIDIA drivers on Linux do not expose /sys/class/hwmon; query nvidia-smi once and latch off if absent.</summary>
    private void ReadNvidiaSmiTemperatures(List<SensorReading> readings)
    {
        if (commands is null || _nvidiaSmiUnavailable) return;
        if (readings.Any(r => r.HardwareType == HardwareKind.Gpu && r.SensorType == SensorKind.Temperature && r.IsLive)) return;
        try
        {
            var res = commands.RunAsync("nvidia-smi", ["--query-gpu=name,temperature.gpu", "--format=csv,noheader,nounits"],
                TimeSpan.FromSeconds(2), CancellationToken.None).GetAwaiter().GetResult();
            if (res is not { ExitCode: 0 } || string.IsNullOrWhiteSpace(res.StdOut))
            {
                _nvidiaSmiUnavailable = true;
                return;
            }
            var added = 0;
            foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var comma = raw.LastIndexOf(',');
                if (comma < 0) continue;
                var name = raw[..comma].Trim();
                var tempText = raw[(comma + 1)..].Trim();
                if (!double.TryParse(tempText, NumberStyles.Float, CultureInfo.InvariantCulture, out var c) || c is <= 0 or >= 150) continue;
                var hw = string.IsNullOrWhiteSpace(name) ? "NVIDIA graphics" : name;
                readings.Add(new SensorReading(hw, HardwareKind.Gpu, "GPU Core", SensorKind.Temperature, c, null, null, "°C"));
                added++;
            }
            if (added == 0) _nvidiaSmiUnavailable = true;
        }
        catch { _nvidiaSmiUnavailable = true; }
    }

    private void ReadHwmonDirectory(List<SensorReading> readings, string dir, string cpuName, HashSet<string> seen)
    {
        // The same chip is often linked from both /sys/class/hwmon and the DRM device. One reading is enough.
        var finger = (files.Text(dir + "name") ?? "") + "\n" + (files.Text(dir + "temp1_input") ?? "") + "\n"
            + (files.Text(dir + "temp2_input") ?? "") + "\n" + (files.Text(dir + "fan1_input") ?? "");
        if (!seen.Add(finger)) return;
        var driver = files.Text(dir + "name") ?? Path.GetFileName(dir.TrimEnd('/'));
        var (kind, hardware) = Classify(driver, dir, cpuName);
        foreach (var file in files.Names(dir))
        {
            if (!file.EndsWith("_input", StringComparison.Ordinal)) continue;
            var channel = file[..^"_input".Length]; // temp1, fan2
            var isTemp = channel.StartsWith("temp", StringComparison.Ordinal);
            if (!isTemp && !channel.StartsWith("fan", StringComparison.Ordinal)) continue;
            if (files.Long(dir + file) is not { } raw) continue;
            var label = files.Text(dir + channel + "_label") ?? "";
            var value = isTemp ? raw / 1000.0 : raw;
            if (isTemp && value is <= 0 or >= 150) continue; // 0 is "this sensor is not wired", not a real freezing chip
            var sensor = SensorName(driver, channel, label, isTemp);
            if (isTemp && Already(readings, kind, sensor, value)) continue;
            var max = isTemp ? (files.Long(dir + channel + "_crit") ?? files.Long(dir + channel + "_max")) is > 0 and var m ? m / 1000.0 : (double?)null : null;
            var type = isTemp ? SensorKind.Temperature : SensorKind.Fan;
            readings.Add(new SensorReading(hardware, kind, sensor, type, value, null, max, SensorReading.UnitFor(type)));
        }
    }

    /// <summary>
    /// Thermal zones the hwmon class does not always mirror. <c>temp</c> is millidegrees Celsius (not the ACPI tenths-of-Kelvin
    /// Windows uses). <c>x86_pkg_temp</c> is the processor package, which is also the only temperature an older Intel iGPU shares.
    /// </summary>
    private void ReadThermalZones(List<SensorReading> readings, string cpuName)
    {
        const string Thermal = "/sys/class/thermal/";
        double? acpi = null;
        foreach (var zone in files.Names(Thermal))
        {
            if (!zone.StartsWith("thermal_zone", StringComparison.Ordinal)) continue;
            var dir = Thermal + zone + "/";
            var type = files.Text(dir + "type");
            if (type is null || files.Long(dir + "temp") is not { } milli) continue;
            var c = milli / 1000.0;
            if (c is <= 0 or >= 150) continue;

            if (IsPackageZone(type))
            {
                if (!Have(readings, HardwareKind.Cpu, "CPU Package"))
                    readings.Add(new SensorReading(cpuName, HardwareKind.Cpu, "CPU Package", SensorKind.Temperature, c, null, null, "°C"));
            }
            else if (IsCpuZone(type))
            {
                var name = "CPU " + type;
                if (!Already(readings, HardwareKind.Cpu, name, c))
                    readings.Add(new SensorReading(cpuName, HardwareKind.Cpu, name, SensorKind.Temperature, c, null, null, "°C"));
            }
            else if (IsGpuZone(type))
            {
                var hardware = GpuHardwareName(type);
                if (!Already(readings, HardwareKind.Gpu, "GPU Core", c))
                    readings.Add(new SensorReading(hardware, HardwareKind.Gpu, "GPU Core", SensorKind.Temperature, c, null, null, "°C"));
            }
            else if (type.StartsWith("acpitz", StringComparison.OrdinalIgnoreCase))
                acpi = acpi is { } hot ? Math.Max(hot, c) : c;
        }

        // Last resort, and approximate: an ACPI zone is often a trip point, not the die, so it must not abort a stress test.
        if (acpi is { } zoneC && !readings.Any(r => r.SensorType == SensorKind.Temperature && r.HardwareType == HardwareKind.Cpu && r.IsLive))
            readings.Add(new SensorReading(ThermalZoneFallback.HardwareName, HardwareKind.Cpu, ThermalZoneFallback.SensorName, SensorKind.Temperature, zoneC, null, null, "°C"));
    }

    /// <summary>A card's hwmon that is not linked from <c>/sys/class/hwmon</c> (some i915/xe builds only expose it on the DRM device).</summary>
    private void ReadDrmTemperatures(List<SensorReading> readings, string cpuName, HashSet<string> seen)
    {
        foreach (var entry in files.Names("/sys/class/drm"))
        {
            if (!entry.StartsWith("card", StringComparison.Ordinal) || entry.Contains('-')) continue;
            var root = $"/sys/class/drm/{entry}/device/hwmon";
            foreach (var hwmon in files.Names(root))
                ReadHwmonDirectory(readings, root + "/" + hwmon + "/", cpuName, seen);
        }
    }

    private static bool IsPackageZone(string type) =>
        type.Equals("x86_pkg_temp", StringComparison.OrdinalIgnoreCase) || type.Equals("pkg_temp", StringComparison.OrdinalIgnoreCase);

    private static bool IsCpuZone(string type) =>
        type.Equals("cpu_thermal", StringComparison.OrdinalIgnoreCase) || type.Equals("cpu-thermal", StringComparison.OrdinalIgnoreCase)
        || type.Equals("soc_thermal", StringComparison.OrdinalIgnoreCase) || type.Equals("coretemp", StringComparison.OrdinalIgnoreCase)
        || type.Equals("k10temp", StringComparison.OrdinalIgnoreCase);

    private static bool IsGpuZone(string type) =>
        type.Contains("gpu", StringComparison.OrdinalIgnoreCase) || type.Equals("i915", StringComparison.OrdinalIgnoreCase)
        || type.Equals("xe", StringComparison.OrdinalIgnoreCase) || type.Equals("amdgpu", StringComparison.OrdinalIgnoreCase)
        || type.Equals("radeon", StringComparison.OrdinalIgnoreCase) || type.Equals("nouveau", StringComparison.OrdinalIgnoreCase);

    private static string GpuHardwareName(string type) => type.ToLowerInvariant() switch
    {
        "amdgpu" or "radeon" => "AMD Radeon graphics",
        "nouveau" => "NVIDIA graphics",
        "i915" or "xe" => "Intel graphics",
        _ => type,
    };

    private static bool Have(List<SensorReading> readings, HardwareKind kind, string sensor) =>
        readings.Any(r => r.HardwareType == kind && r.SensorType == SensorKind.Temperature && r.IsLive && r.SensorName == sensor);

    private static bool Already(List<SensorReading> readings, HardwareKind kind, string sensor, double value) =>
        readings.Any(r => r.HardwareType == kind && r.SensorName == sensor && r.Value is { } v && Math.Abs(v - value) < 0.05);

    /// <summary>What piece of hardware a hwmon driver watches, and the name to show for it.</summary>
    internal (HardwareKind Kind, string Name) Classify(string driver, string dir, string cpuName) => driver switch
    {
        "coretemp" or "k10temp" or "k8temp" or "zenpower" or "cpu_thermal" or "soc_thermal" or "cpu-thermal" or "x86_pkg_temp" or "pkgtemp" => (HardwareKind.Cpu, cpuName),
        "amdgpu" or "radeon" => (HardwareKind.Gpu, "AMD Radeon graphics"),
        "nouveau" or "nvidia" => (HardwareKind.Gpu, "NVIDIA graphics"),
        "i915" or "xe" => (HardwareKind.Gpu, "Intel graphics"),
        "nvme" => (HardwareKind.Storage, files.Text(dir + "device/model") ?? "NVMe drive"),
        "drivetemp" => (HardwareKind.Storage, files.Text(dir + "device/model") ?? "Drive"),
        "iwlwifi" or "iwlwifi_1" or "mt7921_phy0" or "ath11k_hwmon" => (HardwareKind.Other, "Wi-Fi card"),
        "BAT0" or "BAT1" => (HardwareKind.Other, "Battery"),
        _ when driver.StartsWith("acpitz", StringComparison.Ordinal) || driver.StartsWith("pch_", StringComparison.Ordinal) => (HardwareKind.Motherboard, "Motherboard"),
        _ => (HardwareKind.Motherboard, driver),
    };

    /// <summary>The sensor's name: LibreHardwareMonitor's for the processor's ("CPU Package", "CPU Core #1"), else the driver's label.</summary>
    public static string SensorName(string driver, string channel, string label, bool isTemp)
    {
        var number = channel.TrimStart('t', 'e', 'm', 'p', 'f', 'a', 'n');
        if (driver is "x86_pkg_temp" or "pkgtemp") return "CPU Package";
        if (driver == "coretemp" && (label.StartsWith("Package", StringComparison.Ordinal) || label.StartsWith("Physical id", StringComparison.Ordinal)))
            return "CPU Package";
        if (driver == "coretemp" && label.StartsWith("Core ", StringComparison.Ordinal) && int.TryParse(label[5..], out var core)) return $"CPU Core #{core + 1}";
        if (driver is "k10temp" or "zenpower" && label is "Tctl" or "Tdie") return "Core (Tctl/Tdie)";
        if (driver is "i915" or "xe" or "amdgpu" or "radeon" or "nouveau" or "nvidia" && channel == "temp1" && label.Length == 0) return "GPU Core";
        if (label.Length > 0) return label;
        if (driver == "nvme" && channel == "temp1") return "Composite Temperature";
        return isTemp ? $"Temperature #{number}" : $"Fan #{number}";
    }
}
