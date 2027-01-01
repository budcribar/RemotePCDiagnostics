using System.Diagnostics;
using System.Globalization;
using RemotePCDiagnostics.Core.Alerts;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Metrics;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// The real Linux Agent's alert readings (docs/linux.md): free space on each local disk filesystem, memory in use (RAM and swap, from
/// /proc/meminfo, standing in for Windows' commit charge), power from /sys/class/power_supply, and a pending restart from
/// /var/run/reboot-required. Its events come from the systemd journal (<see cref="LinuxJournalAlerts"/>): disk and file system errors,
/// SMART failures, programs that crashed, the kernel stopping a program for memory, overheating, failed automatic updates, and a previous
/// boot that didn't shut down cleanly. Any other event channel (Windows' logs) answers no events.
/// </summary>
public sealed class LinuxAlertReadings : IAlertReadings
{
    private static readonly HashSet<string> DiskFormats = new(StringComparer.OrdinalIgnoreCase) { "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "zfs", "jfs", "reiserfs" };
    private static readonly TimeSpan JournalTimeout = TimeSpan.FromSeconds(30);

    private readonly Func<IReadOnlyList<string>, string?> _journalctl;
    private readonly Func<DateTimeOffset> _now;
    private readonly Func<string, bool>? _isWifiInterface;
    private bool _previousBootRead;
    private readonly LinuxJournalAlerts.WifiJournalState _wifiState = new();

    /// <param name="journalctl">Runs journalctl with these arguments: its output, or null when it failed. The tests pass their own.</param>
    /// <param name="now">Clock source; defaults to UTC now.</param>
    /// <param name="isWifiInterface">Identifies wireless interfaces by name; defaults to sysfs (<see cref="LinuxWifiConnectionReader.IsLinuxWirelessInterface"/>).</param>
    public LinuxAlertReadings(Func<IReadOnlyList<string>, string?>? journalctl = null, Func<DateTimeOffset>? now = null, Func<string, bool>? isWifiInterface = null)
    {
        _journalctl = journalctl ?? RunJournalctl;
        _now = now ?? (() => DateTimeOffset.UtcNow);
        _isWifiInterface = isWifiInterface ?? (OperatingSystem.IsLinux() ? iface => LinuxWifiConnectionReader.IsLinuxWirelessInterface(iface) : null);
    }

    public Task<WmiQueryResult> ReadAsync(string reading, long afterRecordId, TimeSpan lookBack, CancellationToken ct)
    {
        try
        {
            var result = reading switch
            {
                AlertReadings.Disks => AlertReadings.Result(reading, Disks().Select(AlertReadings.Row)),
                AlertReadings.Memory => MemoryPercent(Read("/proc/meminfo")) is { } m ? AlertReadings.Result(reading, [AlertReadings.MemoryRow(m)])
                    : AlertReadings.Failed(reading, "/proc/meminfo couldn't be read."),
                AlertReadings.Power => AlertReadings.Result(reading, [AlertReadings.Row(Power(Supplies(), DateTimeOffset.UtcNow))]),
                _ when reading == AlertReadings.Events(LinuxJournalAlerts.Channel) => Journal(reading, afterRecordId, lookBack),
                _ when reading == AlertReadings.Events(WifiDropTracker.WlanChannel) => WifiJournal(reading, afterRecordId, lookBack),
                _ => AlertReadings.Result(reading, []),
            };
            return Task.FromResult(result);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Task.FromResult(AlertReadings.Failed(reading, $"{ex.GetType().Name}: {ex.Message}"));
        }
    }

    /// <summary>
    /// The journal's events newer than <paramref name="afterUsec"/> (an entry's time in microseconds) and at most <paramref name="lookBack"/>
    /// old, oldest first, at most <see cref="AlertReadings.MaxEvents"/>. The first read of the Agent's run also looks at how the previous
    /// boot ended. Fails when journalctl can't be run (the last position stays, so nothing is missed).
    /// </summary>
    private WmiQueryResult Journal(string reading, long afterUsec, TimeSpan lookBack)
    {
        var now = _now();
        var oldest = now - lookBack;
        var after = afterUsec > 0 ? DateTimeOffset.FromUnixTimeMilliseconds(afterUsec / 1000) : oldest;
        if (after < oldest) after = oldest;
        var oldestUsec = oldest.ToUnixTimeMilliseconds() * 1000;

        var events = new List<AlertEvent>();
        if (!_previousBootRead)
        {
            _previousBootRead = true;
            // No persistent journal (or a first boot): journalctl fails, and there is nothing to say about the previous boot.
            if (LinuxJournalAlerts.PreviousBootEnd(LinuxJournalAlerts.Parse(_journalctl(LinuxJournalAlerts.PreviousBootArguments))) is { } shutdown
                && shutdown.RecordId > afterUsec && shutdown.RecordId >= oldestUsec)
                events.Add(shutdown);
        }

        if (_journalctl(LinuxJournalAlerts.ReadArguments(after)) is not { } output)
            return events.Count > 0 ? AlertReadings.Result(reading, events.Select(AlertReadings.Row))
                : AlertReadings.Failed(reading, "journalctl couldn't be run.");
        foreach (var entry in LinuxJournalAlerts.Parse(output))
        {
            if (entry.RealtimeUsec <= afterUsec || entry.RealtimeUsec < oldestUsec) continue;
            if (LinuxJournalAlerts.Classify(entry) is { } e) events.Add(e);
        }
        return AlertReadings.Result(reading, events.OrderBy(e => e.RecordId).Take(AlertReadings.MaxEvents).Select(AlertReadings.Row));
    }

    /// <summary>NetworkManager and wpa_supplicant connect/disconnect events from the systemd journal for <c>wifi-drops</c>.</summary>
    private WmiQueryResult WifiJournal(string reading, long afterUsec, TimeSpan lookBack)
    {
        var now = _now();
        var oldest = now - lookBack;
        // The first read of the Agent's run starts at the oldest line, for the name of the network the PC is on; what was already
        // reported is left out below. Later reads go on from the last line seen.
        var after = _wifiState.LastUsec > 0 ? DateTimeOffset.FromUnixTimeMilliseconds(_wifiState.LastUsec / 1000) : oldest;
        var oldestUsec = oldest.ToUnixTimeMilliseconds() * 1000;

        if (_journalctl(LinuxJournalAlerts.WifiReadArguments(after)) is not { } output)
            return AlertReadings.Failed(reading, "journalctl couldn't be run.");

        var events = LinuxJournalAlerts.ClassifyWifi(LinuxJournalAlerts.Parse(output), _isWifiInterface, _wifiState)
            .Where(e => e.RecordId > afterUsec && e.RecordId >= oldestUsec)
            .OrderBy(e => e.RecordId)
            .TakeLast(AlertReadings.MaxEvents); // a line is read once: with too many, the newest matter
        return AlertReadings.Result(reading, events.Select(AlertReadings.Row));
    }

    private static string? RunJournalctl(IReadOnlyList<string> args)
    {
        try
        {
            var start = new ProcessStartInfo("journalctl") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            foreach (var a in args) start.ArgumentList.Add(a);
            start.Environment["LC_ALL"] = "C";
            using var process = Process.Start(start);
            if (process is null) return null;
            var output = process.StandardOutput.ReadToEndAsync();
            _ = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(JournalTimeout))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                return null;
            }
            return process.ExitCode == 0 ? output.GetAwaiter().GetResult() : null;
        }
        catch { return null; }
    }

    /// <summary>Local disk filesystems by mount point (/, /home), not snaps, tmpfs or network shares, each mount once.</summary>
    private static IEnumerable<DiskReading> Disks()
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var d in DriveInfo.GetDrives())
        {
            DiskReading? r = null;
            try
            {
                if (d.IsReady && DiskFormats.Contains(d.DriveFormat) && d.TotalSize > 0 && seen.Add(d.Name))
                    r = new DiskReading(d.Name, d.AvailableFreeSpace / 1e9, d.TotalSize / 1e9);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            if (r is not null) yield return r;
        }
    }

    /// <summary>RAM and swap in use, in percent of both: (MemTotal - MemAvailable + SwapTotal - SwapFree) / (MemTotal + SwapTotal).</summary>
    public static double? MemoryPercent(string? meminfo)
    {
        if (meminfo is null) return null;
        var kb = new Dictionary<string, double>(StringComparer.Ordinal);
        foreach (var line in meminfo.Split('\n'))
        {
            var colon = line.IndexOf(':');
            if (colon <= 0) continue;
            var value = line[(colon + 1)..].Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out var v)) kb[line[..colon]] = v;
        }
        if (!kb.TryGetValue("MemTotal", out var total) || total <= 0 || !kb.TryGetValue("MemAvailable", out var available)) return null;
        var swapTotal = kb.GetValueOrDefault("SwapTotal");
        var swapFree = kb.GetValueOrDefault("SwapFree", swapTotal);
        return Math.Round(100 * (total - available + swapTotal - swapFree) / (total + swapTotal), 1);
    }

    /// <summary>Each /sys/class/power_supply entry's uevent-style facts: type, online, status, capacity.</summary>
    public sealed record Supply(string Type, string? Online, string? Status, string? Capacity);

    private static IEnumerable<Supply> Supplies()
    {
        const string root = "/sys/class/power_supply";
        if (!Directory.Exists(root)) yield break;
        foreach (var dir in Directory.EnumerateDirectories(root))
            yield return new Supply(Read(Path.Combine(dir, "type"))?.Trim() ?? "", Read(Path.Combine(dir, "online"))?.Trim(),
                Read(Path.Combine(dir, "status"))?.Trim(), Read(Path.Combine(dir, "capacity"))?.Trim());
    }

    /// <summary>On battery when a battery is discharging and no mains supply is online; the first system battery's charge.</summary>
    public static PowerReading Power(IEnumerable<Supply> supplies, DateTimeOffset now)
    {
        var list = supplies.ToList();
        var battery = list.FirstOrDefault(s => s.Type == "Battery");
        var mainsOnline = list.Any(s => s.Type is "Mains" or "USB" && s.Online == "1");
        var charging = battery?.Status == "Charging";
        var onBattery = battery is not null && !mainsOnline && battery.Status == "Discharging";
        int? percent = int.TryParse(battery?.Capacity, NumberStyles.Integer, CultureInfo.InvariantCulture, out var p) && p is >= 0 and <= 100 ? p : null;
        return new PowerReading(now, onBattery, percent, charging, battery is not null);
    }

    /// <summary>Debian and Ubuntu's restart flag (and the packages that set it); empty when nothing waits for a restart.</summary>
    public static IReadOnlyList<string>? PendingRestart(string flag = "/var/run/reboot-required")
    {
        try
        {
            if (!File.Exists(flag)) return [];
            var packages = Read(flag + ".pkgs")?.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct().ToList() ?? [];
            return [packages.Count == 0
                ? RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Linux.UpdatesNeedRestart")
                : RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Linux.UpdatesNeedRestartPackages", string.Join(", ", packages.Take(5)))];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static string? Read(string path)
    {
        try { return File.Exists(path) ? File.ReadAllText(path) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }
}
