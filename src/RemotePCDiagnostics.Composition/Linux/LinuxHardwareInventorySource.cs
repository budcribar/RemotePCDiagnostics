using System.Globalization;
using System.Runtime.InteropServices;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Hardware inventory on Linux (the Windows app's is <see cref="WmiHardwareInventorySource"/>): the computer, board and BIOS from the
/// firmware's SMBIOS table as the kernel shows it (<c>/sys/class/dmi/id</c>), the processor from <c>/proc/cpuinfo</c>, drives from
/// <c>/sys/block</c>, graphics from <c>/sys/class/drm</c> (names from <c>lspci</c>), network adapters from <c>/sys/class/net</c>.
/// Serial numbers, the UUID and the memory modules are readable by root only: they stay empty (installed memory then comes from
/// <c>/proc/meminfo</c>, as the Windows reader does when the modules aren't reported).
/// </summary>
public sealed class LinuxHardwareInventorySource(LinuxSystemFiles files, SystemCommandRunner? commands = null) : IHardwareInventorySource
{
    public const string Dmi = "/sys/class/dmi/id/";
    // What the page shows as each section's query (the Windows readers show their WMI query).
    public const string SystemQuery = "/sys/class/dmi/id", CpuQuery = "/proc/cpuinfo", MemoryQuery = "/proc/meminfo", DiskQuery = "/sys/block",
        GpuQuery = "/sys/class/drm + lspci", NetworkQuery = "/sys/class/net", BiosQuery = "/sys/class/dmi/id/bios_*";

    public async Task<HardwareInventory> ReadAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress.ReportStep(1, HardwareInventory.SectionCount, "Reading computer details…");
        var cpuBlocks = CpuBlocks(files.Lines("/proc/cpuinfo"));
        var system = ReadSystem(cpuBlocks);
        progress.ReportStep(2, HardwareInventory.SectionCount, "Reading processor details…");
        var cpus = ReadCpus(cpuBlocks);
        progress.ReportStep(3, HardwareInventory.SectionCount, "Reading memory modules…");
        // The SMBIOS memory devices (/sys/firmware/dmi/tables) are root's only: no modules, and the page shows the total instead.
        var memory = new InventorySection<MemoryDevice>(MemoryQuery, [], null, FromFallback: system?.PhysicalMemoryBytes is > 0);
        progress.ReportStep(4, HardwareInventory.SectionCount, "Reading storage drives…");
        var disks = LinuxBlockDevices.Read(files).Select(d => new DiskInfo(d.Index, d.DevicePath, d.Name, d.Bus, d.Vendor, d.Model, d.Serial,
            d.Removable ? "Removable media" : "Fixed disk", d.SizeBytes, d.Partitions)).ToList();
        progress.ReportStep(5, HardwareInventory.SectionCount, "Reading graphics adapters…");
        var gpus = await ReadGpusAsync(ct).ConfigureAwait(false);
        progress.ReportStep(6, HardwareInventory.SectionCount, "Reading network adapters…");
        var nets = LinuxNetworkInterfaces.Read(files).Where(n => n.Physical).Select(n => new NetworkAdapterInfo(n.Name, n.Description, n.Vendor,
            n.Wireless ? "Wireless" : "Ethernet 802.3", n.Physical, n.Up || n.OperState != "down", n.Connected ? "Connected" : "Disconnected",
            n.Connected ? n.SpeedBps : null)).ToList();
        progress.ReportStep(7, HardwareInventory.SectionCount, "Reading BIOS details…");
        var bios = ReadBios();

        return new HardwareInventory(
            Section<SystemInfo>(SystemQuery, system is null ? null : [system], global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Inventory.NoDmiDetails")),
            new(CpuQuery, cpus, cpus.Count == 0 && cpuBlocks.Count == 0 ? "/proc/cpuinfo couldn't be read." : null),
            memory,
            new(DiskQuery, disks, null))
        {
            Gpus = new(GpuQuery, gpus, null),
            NetworkAdapters = new(NetworkQuery, nets, null),
            Bios = Section<BiosInfo>(BiosQuery, bios is null ? null : [bios], global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Inventory.NoBiosDetails")),
        };
    }

    private static InventorySection<T> Section<T>(string query, IReadOnlyList<T>? items, string error) =>
        items is null ? new(query, [], error) : new(query, items, null);

    private string Dmi_(string name) => SystemInfo.Reported(files.Text(Dmi + name) ?? "");

    internal SystemInfo? ReadSystem(IReadOnlyList<Dictionary<string, string>> cpuBlocks)
    {
        var vendor = Dmi_("sys_vendor");
        var product = Dmi_("product_name");
        if (vendor.Length == 0 && product.Length == 0 && cpuBlocks.Count == 0) return null;
        // As in the Windows reader: Lenovo keeps the marketing model in product_version ("IdeaPad 5 15ALC05") and the machine type in
        // product_name ("82LN").
        var version = Dmi_("product_version");
        var lenovo = vendor.StartsWith("LENOVO", StringComparison.OrdinalIgnoreCase) && version.Length > 0;
        var host = files.Text("/proc/sys/kernel/hostname") ?? Environment.MachineName;
        var first = cpuBlocks.FirstOrDefault();
        var meminfo = LinuxSystemFiles.ColonValues(files.Lines("/proc/meminfo"));
        return new SystemInfo(host, host, Dmi_("product_uuid"),
            vendor, lenovo ? version : product, lenovo ? product : version, Dmi_("product_serial"),
            Dmi_("board_vendor"), Dmi_("board_name"), Dmi_("board_version"), Dmi_("board_serial"),
            first is null ? "" : CpuName(first), ArchitectureName(),
            CoreCount(cpuBlocks), cpuBlocks.Count > 0 ? cpuBlocks.Count : null, SocketCount(cpuBlocks),
            Kb(meminfo.GetValueOrDefault("MemTotal")));
    }

    /// <summary>One <see cref="CpuInfo"/> per socket (as Win32_Processor), from /proc/cpuinfo's blocks (one per logical processor).</summary>
    internal IReadOnlyList<CpuInfo> ReadCpus(IReadOnlyList<Dictionary<string, string>> blocks)
    {
        if (blocks.Count == 0) return [];
        var maxMhz = files.Long("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq") is > 0 and var khz ? (int?)(khz / 1000) : null;
        return blocks.GroupBy(b => b.GetValueOrDefault("physical id") ?? "0").Select(socket =>
        {
            var list = socket.ToList();
            var first = list[0];
            var mhz = double.TryParse(first.GetValueOrDefault("cpu MHz"), NumberStyles.Float, CultureInfo.InvariantCulture, out var m) ? (int?)Math.Round(m) : null;
            return new CpuInfo("CPU" + socket.Key, CpuName(first), first.GetValueOrDefault("vendor_id") ?? first.GetValueOrDefault("CPU implementer") ?? "",
                "Central Processor", "", CoreCount(list), list.Count, mhz, maxMhz ?? mhz, null, Environment.Is64BitOperatingSystem ? "64" : "32");
        }).ToList();
    }

    /// <summary>The blocks of /proc/cpuinfo that describe a processor (ARM adds a block of board details at the end without one).</summary>
    public static IReadOnlyList<Dictionary<string, string>> CpuBlocks(IReadOnlyList<string> lines)
    {
        var blocks = new List<Dictionary<string, string>>();
        var current = new List<string>();
        foreach (var line in lines.Append(""))
        {
            if (line.Trim().Length > 0) { current.Add(line); continue; }
            if (current.Count == 0) continue;
            var block = LinuxSystemFiles.ColonValues(current);
            if (block.ContainsKey("processor")) blocks.Add(block);
            current.Clear();
        }
        return blocks;
    }

    private static string CpuName(Dictionary<string, string> block) =>
        block.GetValueOrDefault("model name") ?? block.GetValueOrDefault("Processor") ?? block.GetValueOrDefault("cpu model") ?? "";

    /// <summary>Distinct (socket, core) pairs; ARM's cpuinfo has no core ids, and then each logical processor is a core.</summary>
    private static int? CoreCount(IReadOnlyList<Dictionary<string, string>> blocks)
    {
        if (blocks.Count == 0) return null;
        if (!blocks.Any(b => b.ContainsKey("core id"))) return blocks.Count;
        return blocks.Select(b => (b.GetValueOrDefault("physical id"), b.GetValueOrDefault("core id"))).Distinct().Count();
    }

    private static int? SocketCount(IReadOnlyList<Dictionary<string, string>> blocks) =>
        blocks.Count == 0 ? null : Math.Max(1, blocks.Select(b => b.GetValueOrDefault("physical id")).Where(p => p is not null).Distinct().Count());

    /// <summary>The architecture in osquery's words, as the Windows reader names it.</summary>
    private static string ArchitectureName() => RuntimeInformation.OSArchitecture switch
    {
        Architecture.X64 => "x86_64", Architecture.X86 => "x86", Architecture.Arm64 => "ARM64", Architecture.Arm => "ARM", var a => a.ToString(),
    };

    /// <summary>"16303940 kB" to bytes.</summary>
    internal static long? Kb(string? value)
    {
        var number = value?.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        return long.TryParse(number, NumberStyles.Integer, CultureInfo.InvariantCulture, out var kb) && kb > 0 ? kb * 1024 : null;
    }

    internal BiosInfo? ReadBios()
    {
        var vendor = Dmi_("bios_vendor");
        var version = Dmi_("bios_version");
        if (vendor.Length == 0 && version.Length == 0) return null;
        // bios_date is MM/DD/YYYY; osquery and the Windows reader show yyyy-MM-dd.
        var date = DateOnly.TryParseExact(files.Text(Dmi + "bios_date") ?? "", "MM/dd/yyyy", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d)
            ? d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : "";
        return new BiosInfo(vendor, version, date, files.Text(Dmi + "bios_release") ?? "");
    }

    internal async Task<IReadOnlyList<GpuInfo>> ReadGpusAsync(CancellationToken ct)
    {
        var cards = files.Names("/sys/class/drm").Where(n => n.StartsWith("card", StringComparison.Ordinal) && !n.Contains('-')).ToList();
        if (cards.Count == 0) return [];
        var names = await LspciNamesAsync(ct).ConfigureAwait(false);
        var kernel = files.Text("/proc/sys/kernel/osrelease") ?? "";
        var gpus = new List<GpuInfo>();
        foreach (var card in cards)
        {
            var dev = "/sys/class/drm/" + card + "/device";
            var slot = files.LinkName(dev) ?? "";
            // lspci leaves out the PCI domain when it is 0000.
            var shortSlot = slot.StartsWith("0000:", StringComparison.Ordinal) ? slot[5..] : slot;
            names.TryGetValue(shortSlot, out var named);
            var vendorId = files.Text(dev + "/vendor") ?? "";
            var driver = files.LinkName(dev + "/driver") ?? "";
            var driverVersion = driver.Length == 0 ? "" : files.Text("/sys/module/" + driver + "/version") is { } v ? $"{driver} {v}" : $"{driver} (kernel {kernel})";
            gpus.Add(new GpuInfo(named.Device ?? (vendorId.Length > 0 ? $"PCI device {vendorId}:{files.Text(dev + "/device")}" : card),
                named.Vendor ?? VendorName(vendorId), named.Device ?? "", driverVersion, "", VideoMode(card)));
        }
        return gpus;
    }

    /// <summary>The first mode of a connected display on this card ("1920x1080"), or empty.</summary>
    private string VideoMode(string card)
    {
        foreach (var connector in files.Names("/sys/class/drm").Where(n => n.StartsWith(card + "-", StringComparison.Ordinal)))
            if (files.Text($"/sys/class/drm/{connector}/status") == "connected" && files.Lines($"/sys/class/drm/{connector}/modes").FirstOrDefault() is { Length: > 0 } mode)
                return mode;
        return "";
    }

    private static string VendorName(string pciVendorId) => pciVendorId.ToLowerInvariant() switch
    {
        "0x8086" => "Intel Corporation", "0x10de" => "NVIDIA Corporation", "0x1002" => "Advanced Micro Devices, Inc. [AMD/ATI]",
        "0x5143" => "Qualcomm", "0x1af4" => "Red Hat, Inc. (virtio)", "0x15ad" => "VMware", "0x1414" => "Microsoft Corporation", _ => pciVendorId,
    };

    /// <summary>Display controllers by PCI slot, from <c>lspci -mm</c>; empty when lspci isn't installed.</summary>
    private async Task<Dictionary<string, (string? Vendor, string? Device)>> LspciNamesAsync(CancellationToken ct)
    {
        var map = new Dictionary<string, (string?, string?)>(StringComparer.OrdinalIgnoreCase);
        if (commands is null) return map;
        var res = await commands.RunAsync("lspci", ["-mm"], TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
        if (res is not { ExitCode: 0 }) return map;
        foreach (var line in res.StdOut.Split('\n'))
        {
            var fields = LspciFields(line);
            // slot, class, vendor, device, then -r/-p options and subsystem names.
            if (fields.Count >= 4 && IsDisplayClass(fields[1])) map[fields[0]] = (fields[2], fields[3]);
        }
        return map;
    }

    private static bool IsDisplayClass(string cls) =>
        cls.Contains("VGA", StringComparison.OrdinalIgnoreCase) || cls.Contains("3D controller", StringComparison.OrdinalIgnoreCase)
        || cls.Contains("Display controller", StringComparison.OrdinalIgnoreCase);

    /// <summary>One <c>lspci -mm</c> line: <c>00:02.0 "VGA compatible controller" "Intel Corporation" "Alder Lake-P GT2" -r0c …</c>.</summary>
    public static IReadOnlyList<string> LspciFields(string line)
    {
        var fields = new List<string>();
        var i = 0;
        while (i < line.Length)
        {
            if (line[i] == ' ') { i++; continue; }
            if (line[i] == '"')
            {
                var end = line.IndexOf('"', i + 1);
                if (end < 0) end = line.Length;
                fields.Add(line[(i + 1)..end]);
                i = end + 1;
            }
            else
            {
                var end = line.IndexOf(' ', i);
                if (end < 0) end = line.Length;
                fields.Add(line[i..end]);
                i = end;
            }
        }
        return fields;
    }
}
