namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>One physical disk under <c>/sys/block</c> (not a loop, RAM, zram, device-mapper, RAID or optical device).</summary>
/// <param name="Name">The kernel's name: sda, nvme0n1, mmcblk0.</param>
/// <param name="Bus">NVMe, SATA, USB, SD card, VirtIO or SCSI.</param>
public sealed record LinuxBlockDevice(int Index, string Name, string Bus, string Vendor, string Model, string Serial, string Wwn,
    long? SizeBytes, bool Rotational, bool Removable, int Partitions, string Firmware)
{
    public string DevicePath => "/dev/" + Name;

    /// <summary>"SSD" or "HDD", as Windows' MediaType says it.</summary>
    public string MediaType => Rotational ? "HDD" : "SSD";
}

/// <summary>Reads the physical disks from sysfs and udev's database: no administrator rights, no tools.</summary>
public static class LinuxBlockDevices
{
    private static readonly string[] Skipped = ["loop", "ram", "zram", "dm-", "md", "sr", "fd", "nbd", "mtdblock"];

    public static IReadOnlyList<LinuxBlockDevice> Read(LinuxSystemFiles files)
    {
        var list = new List<LinuxBlockDevice>();
        foreach (var name in files.Names("/sys/block"))
        {
            if (Skipped.Any(p => name.StartsWith(p, StringComparison.Ordinal))) continue;
            // mmcblk0boot0/rpmb are the eMMC's hidden areas, not disks.
            if (name.StartsWith("mmcblk", StringComparison.Ordinal) && (name.Contains("boot", StringComparison.Ordinal) || name.EndsWith("rpmb", StringComparison.Ordinal))) continue;
            var dir = "/sys/block/" + name;
            var udev = files.Text(dir + "/dev") is { } majorMinor ? files.KeyValues("/run/udev/data/b" + majorMinor, "E:") : new Dictionary<string, string>();
            var bus = Bus(name, files.LinkTarget(dir), udev);
            var model = First(files.Text(dir + "/device/model"), Get(udev, "ID_MODEL")?.Replace('_', ' '));
            var vendor = First(files.Text(dir + "/device/vendor"), Get(udev, "ID_VENDOR")?.Replace('_', ' '));
            // ATA disks all say "ATA" as their SCSI vendor: not a maker.
            if (vendor.Equals("ATA", StringComparison.OrdinalIgnoreCase)) vendor = "";
            var serial = First(files.Text(dir + "/device/serial"), Get(udev, "ID_SERIAL_SHORT"));
            var wwn = First(files.Text(dir + "/device/wwid"), files.Text(dir + "/wwid"), Get(udev, "ID_WWN"));
            var sectors = files.Long(dir + "/size");
            var partitions = files.Names(dir).Count(n => n.StartsWith(name, StringComparison.Ordinal) && n.Length > name.Length);
            list.Add(new(list.Count, name, bus, vendor, model, serial, wwn, sectors is > 0 ? sectors * 512 : null,
                files.Long(dir + "/queue/rotational") == 1, files.Long(dir + "/removable") == 1, partitions,
                First(files.Text(dir + "/device/firmware_rev"), files.Text(dir + "/device/rev"), Get(udev, "ID_REVISION"))));
        }
        return list;
    }

    /// <summary>The disk's bus, from its name, where its sysfs entry sits (…/usb2/…, …/ata1/…) and udev's ID_BUS.</summary>
    public static string Bus(string name, string? sysfsPath, IReadOnlyDictionary<string, string> udev)
    {
        var path = sysfsPath ?? "";
        if (name.StartsWith("nvme", StringComparison.Ordinal)) return "NVMe";
        if (name.StartsWith("mmcblk", StringComparison.Ordinal)) return "SD/eMMC";
        if (path.Contains("/usb", StringComparison.Ordinal) || Get(udev, "ID_BUS") == "usb") return "USB";
        if (name.StartsWith("vd", StringComparison.Ordinal) || path.Contains("/virtio", StringComparison.Ordinal)) return "VirtIO";
        if (path.Contains("/ata", StringComparison.Ordinal) || Get(udev, "ID_BUS") == "ata") return "SATA";
        return "SCSI";
    }

    private static string? Get(IReadOnlyDictionary<string, string> d, string key) => d.TryGetValue(key, out var v) && v.Length > 0 ? v : null;

    private static string First(params string?[] values) => values.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v))?.Trim() ?? "";
}
