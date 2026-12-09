using System.Globalization;
using RemotePCDiagnostics.Core.Alerts;
using RemotePCDiagnostics.Core.DataSources;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// The real Linux Agent's alert readings (docs/linux.md): free space on each local disk filesystem, memory in use (RAM and swap, from
/// /proc/meminfo, standing in for Windows' commit charge), power from /sys/class/power_supply, and a pending restart from
/// /var/run/reboot-required. Linux has no Windows event logs, so every event reading answers no events.
/// </summary>
public sealed class LinuxAlertReadings : IAlertReadings
{
    private static readonly HashSet<string> DiskFormats = new(StringComparer.OrdinalIgnoreCase) { "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "zfs", "jfs", "reiserfs" };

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
                _ => AlertReadings.Result(reading, []),
            };
            return Task.FromResult(result);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Task.FromResult(AlertReadings.Failed(reading, $"{ex.GetType().Name}: {ex.Message}"));
        }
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
            return [packages.Count == 0 ? "Updates need a restart to finish." : $"Updates need a restart to finish ({string.Join(", ", packages.Take(5))})."];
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
