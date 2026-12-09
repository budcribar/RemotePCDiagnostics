using System.Globalization;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Drive health on Linux (the Windows app's is <see cref="WmiDriveSource"/>): the drives from sysfs, their SMART health from udisks2
/// (<c>udisksctl dump</c>), which reads SMART as root and lets every user see it, so the app needs no administrator rights. Without
/// udisks2 the drives are still listed, with a notice that their health couldn't be read.
/// </summary>
public sealed class LinuxDriveSource(LinuxSystemFiles files, SystemCommandRunner? commands = null) : IDriveSource
{
    public const string NoUdisksNotice = "Drive health comes from udisks2, which isn't running on this computer: only the drive list was read.";

    public async Task<DriveList?> ReadDrivesAsync(CancellationToken ct)
    {
        var disks = LinuxBlockDevices.Read(files);
        if (disks.Count == 0) return null;
        var udisks = commands is null ? null : await commands.RunAsync("udisksctl", ["dump"], TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
        var objects = udisks is { ExitCode: 0 } ? ParseDump(udisks.StdOut) : null;
        var drives = disks.Select(d => Drive(d, objects is null ? null : SmartOf(objects, d.DevicePath))).ToList();
        return new DriveList(drives, objects is null ? NoUdisksNotice : null);
    }

    /// <summary>
    /// Free space on each mounted disk partition: <c>/proc/self/mounts</c> rows whose source is a disk (<c>/dev/…</c>), not a loop device (a
    /// snap's read-only image, always full) or a disc, once per partition (btrfs mounts one partition at / and /home).
    /// </summary>
    public IReadOnlyList<DriveCapacityInfo>? ReadVolumes()
    {
        var removable = LinuxBlockDevices.Read(files).Where(d => d.Removable).Select(d => d.DevicePath).ToList();
        var list = new List<DriveCapacityInfo>();
        foreach (var m in Mounts(files.Lines("/proc/self/mounts")).DistinctBy(m => m.Source))
        {
            try
            {
                var info = new System.IO.DriveInfo(files.Path(m.MountPoint));
                if (!info.IsReady || info.TotalSize <= 0) continue;
                list.Add(new DriveCapacityInfo(m.MountPoint, m.MountPoint, m.Type, info.TotalSize, info.AvailableFreeSpace,
                    Removable: removable.Any(r => m.Source.StartsWith(r, StringComparison.Ordinal))));
            }
            catch (Exception e) when (e is System.IO.IOException or UnauthorizedAccessException or ArgumentException) { }
        }
        return list;
    }

    private static readonly string[] NotVolumes = ["squashfs", "iso9660", "udf", "erofs"];

    /// <summary>The disk partitions in /proc/self/mounts ("source mountpoint type options 0 0", spaces written as \040).</summary>
    public static IEnumerable<(string Source, string MountPoint, string Type)> Mounts(IEnumerable<string> lines)
    {
        foreach (var line in lines)
        {
            var f = line.Split(' ');
            if (f.Length < 3 || !f[0].StartsWith("/dev/", StringComparison.Ordinal) || f[0].StartsWith("/dev/loop", StringComparison.Ordinal)
                || NotVolumes.Contains(f[2])) continue;
            yield return (f[0], f[1].Replace("\\040", " ", StringComparison.Ordinal), f[2]);
        }
    }

    public DriveHealth Drive(LinuxBlockDevice d, IReadOnlyDictionary<string, string>? smart)
    {
        var name = string.Join(' ', new[] { d.Vendor, d.Model }.Where(s => s.Length > 0)) is { Length: > 0 } n ? n : d.Name;
        var temperature = smart is null ? null : Kelvin(smart.GetValueOrDefault("SmartTemperature"));
        temperature ??= HwmonTemperature(d.Name);
        long? hours = smart is null ? null
            : Long(smart.GetValueOrDefault("SmartPowerOnHours")) ?? (Long(smart.GetValueOrDefault("SmartPowerOnSeconds")) is > 0 and var s ? s / 3600 : null);
        return new DriveHealth(name, d.Serial, d.MediaType, d.Bus, smart is null ? "" : Health(smart), "OK", d.SizeBytes,
            temperature is { } t ? (int)Math.Round(t) : null, null, null, null, hours is > 0 ? hours : null, Letters: "", UniqueId: d.Wwn);
    }

    /// <summary>Healthy, Warning or Unhealthy, in the words DriveHealth uses for Windows' HealthStatus; empty when SMART wasn't read.</summary>
    public static string Health(IReadOnlyDictionary<string, string> smart)
    {
        // ATA: the drive's own verdict, then attributes past their threshold now.
        if (smart.GetValueOrDefault("SmartFailing") == "true") return "Unhealthy";
        if (Long(smart.GetValueOrDefault("SmartNumAttributesFailing")) is > 0) return "Warning";
        // NVMe: critical warning flags (spare, temperature, degraded, readonly, volatile_mem), printed as a list: ['spare'].
        if (smart.GetValueOrDefault("SmartCriticalWarning") is { } warnings)
            return warnings.Contains("readonly", StringComparison.Ordinal) || warnings.Contains("degraded", StringComparison.Ordinal) ? "Unhealthy"
                : warnings.Contains('\'') ? "Warning" : "Healthy";
        if (smart.GetValueOrDefault("SmartEnabled") == "true" && Long(smart.GetValueOrDefault("SmartUpdated")) is > 0) return "Healthy";
        return "";
    }

    /// <summary>udisks' temperatures are in kelvin ("310.15"); 0 means not reported.</summary>
    internal static double? Kelvin(string? value) =>
        double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out var k) && k > 273.15 && k < 273.15 + 150 ? k - 273.15 : null;

    private static long? Long(string? value) =>
        long.TryParse(value?.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : null;

    /// <summary>The kernel's own drive temperature (NVMe, or drivetemp for SATA) when udisks has none.</summary>
    private double? HwmonTemperature(string disk)
    {
        foreach (var dir in new[] { $"/sys/block/{disk}/device/hwmon", $"/sys/block/{disk}/device/device/hwmon" })
            foreach (var hwmon in files.Names(dir))
                if (files.Long($"{dir}/{hwmon}/temp1_input") is > 0 and < 150_000 and var milli)
                    return milli / 1000.0;
        return null;
    }

    /// <summary>The SMART properties (Drive.Ata or NVMe.Controller) of the drive behind a block device, from <see cref="ParseDump"/>.</summary>
    public static IReadOnlyDictionary<string, string>? SmartOf(IReadOnlyDictionary<string, Dictionary<string, Dictionary<string, string>>> objects, string devicePath)
    {
        foreach (var (_, interfaces) in objects)
        {
            if (!interfaces.TryGetValue("org.freedesktop.UDisks2.Block", out var block) || block.GetValueOrDefault("Device") != devicePath) continue;
            var drivePath = block.GetValueOrDefault("Drive")?.Trim('\'') ?? "";
            if (!objects.TryGetValue(drivePath, out var drive)) return null;
            // udisks puts an NVMe drive's controller (its SMART) on the drive object itself (udisks 2.10 and later).
            return drive.GetValueOrDefault("org.freedesktop.UDisks2.Drive.Ata") ?? drive.GetValueOrDefault("org.freedesktop.UDisks2.NVMe.Controller");
        }
        return null;
    }

    /// <summary>
    /// <c>udisksctl dump</c>: object paths at the left margin ("/org/freedesktop/UDisks2/drives/X:"), interfaces indented two spaces,
    /// "Key: value" properties four. A value that runs on to more lines (a list) keeps only its first line.
    /// </summary>
    public static Dictionary<string, Dictionary<string, Dictionary<string, string>>> ParseDump(string text)
    {
        var objects = new Dictionary<string, Dictionary<string, Dictionary<string, string>>>(StringComparer.Ordinal);
        Dictionary<string, Dictionary<string, string>>? obj = null;
        Dictionary<string, string>? iface = null;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (line.Trim().Length == 0) continue;
            var indent = line.Length - line.TrimStart().Length;
            var body = line.Trim();
            if (indent == 0 && body.EndsWith(':'))
            {
                objects[body[..^1]] = obj = new(StringComparer.Ordinal);
                iface = null;
            }
            else if (obj is not null && indent <= 2 && body.EndsWith(':') && body.StartsWith("org.", StringComparison.Ordinal))
                obj[body[..^1]] = iface = new(StringComparer.Ordinal);
            else if (iface is not null && body.IndexOf(':') is > 0 and var colon)
                iface.TryAdd(body[..colon].Trim(), body[(colon + 1)..].Trim());
        }
        return objects;
    }
}
