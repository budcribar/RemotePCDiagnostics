using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// Devices & drivers on Linux (Windows: Device Manager's problem devices and the installed drivers): hardware with no driver (from
/// <c>/sys/bus/pci/devices</c>, named with <c>lspci</c>), and firmware the kernel couldn't load since the computer started (a Wi-Fi card
/// or graphics chip then doesn't work, or works badly). The drivers in use are listed per device.
/// </summary>
public sealed class LinuxDriversCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log = null) : LinuxCheck(files, commands, log)
{
    public override string Name => ModuleSlugs.DeviceDrivers;
    public override Guid Id => ModuleIds.DeviceDrivers;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Devices & drivers");
    protected override string FailedMessage => "The devices couldn't be read.";

    public sealed record PciDevice(string Slot, string Class, string Name, string Vendor, string? Driver);

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress.ReportStep(1, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.Devices"));
        var names = new Dictionary<string, (string Class, string Vendor, string Device)>(StringComparer.OrdinalIgnoreCase);
        if (await RunAsync("lspci", ["-mm"], ct).ConfigureAwait(false) is { } lspci)
            foreach (var line in lspci.Split('\n'))
                if (LinuxHardwareInventorySource.LspciFields(line) is { Count: >= 4 } f) names[f[0]] = (f[1], f[2], f[3]);
        var devices = new List<PciDevice>();
        foreach (var slot in Files.Names("/sys/bus/pci/devices"))
        {
            var dir = "/sys/bus/pci/devices/" + slot;
            var shortSlot = slot.StartsWith("0000:", StringComparison.Ordinal) ? slot[5..] : slot;
            var named = names.GetValueOrDefault(shortSlot);
            devices.Add(new PciDevice(slot, Files.Text(dir + "/class") ?? "", named.Device ?? $"PCI device {Files.Text(dir + "/vendor")}:{Files.Text(dir + "/device")}",
                named.Vendor ?? "", Files.LinkName(dir + "/driver")));
        }
        if (devices.Count == 0) return AreaReport.Failed(FailedMessage);
        progress.ReportStep(2, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.FirmwareLog"));
        var kernel = await RunAsync("journalctl", ["--dmesg", "--boot", "--output", "json", "--no-pager"], ct).ConfigureAwait(false);
        var firmware = kernel is null ? null : FirmwareFailures(LinuxJournal.Parse(kernel)).ToList();
        var nomodeset = Files.Text("/proc/cmdline")?.Contains("nomodeset", StringComparison.Ordinal) == true;
        string? recommended = null;
        if (devices.Any(d => d.Driver is null && NeedsDriver(d.Class)) && (Files.Exists("/usr/bin/ubuntu-drivers") || Files.Exists("/bin/ubuntu-drivers")))
            recommended = ParseRecommendedDriver(await RunAsync("ubuntu-drivers", ["devices"], ct).ConfigureAwait(false));
        return Build(devices, firmware, nomodeset, recommended);
    }

    /// <summary>Extracts the first recommended driver package printed by <c>ubuntu-drivers devices</c>, if any.</summary>
    public static string? ParseRecommendedDriver(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return null;
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (!line.StartsWith("driver", StringComparison.OrdinalIgnoreCase) || !line.Contains("recommended", StringComparison.OrdinalIgnoreCase)) continue;
            var colon = line.IndexOf(':');
            if (colon < 0) continue;
            var pkg = line[(colon + 1)..].Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(pkg)) return pkg;
        }
        return null;
    }

    /// <summary>Whether a device of this PCI class needs a driver to be useful: storage, network, display, sound, USB, wireless, card readers.
    /// Bridges, host controllers' helpers and signal processors often have none, and that's fine.</summary>
    public static bool NeedsDriver(string pciClass)
    {
        var c = pciClass.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? pciClass[2..] : pciClass;
        if (c.Length < 4) return false;
        var baseClass = c[..2];
        return baseClass is "01" or "02" or "03" or "04" or "0d" || c[..4] is "0c03" or "0805";
    }

    public sealed record FirmwareFailure(DateTimeOffset Time, string File, string Message);

    /// <summary>"Direct firmware load for iwlwifi-ty-a0-gf-a0-83.ucode failed with error -2" and "firmware: failed to load …".</summary>
    public static IEnumerable<FirmwareFailure> FirmwareFailures(IEnumerable<JournalEntry> entries)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var e in entries)
        {
            string? file = null;
            const string direct = "Direct firmware load for ";
            const string failed = "firmware: failed to load ";
            var i = e.Message.IndexOf(direct, StringComparison.Ordinal);
            if (i >= 0 && e.Message.Contains(" failed", StringComparison.Ordinal))
                file = e.Message[(i + direct.Length)..].Split(' ')[0];
            else if ((i = e.Message.IndexOf(failed, StringComparison.Ordinal)) >= 0)
                file = e.Message[(i + failed.Length)..].Split(' ')[0];
            if (file is not null && seen.Add(file)) yield return new FirmwareFailure(e.Time, file, e.Message);
        }
    }

    public static AreaReport Build(IReadOnlyList<PciDevice> devices, IReadOnlyList<FirmwareFailure>? firmware, bool nomodeset = false, string? recommendedDriver = null)
    {
        var missing = devices.Where(d => d.Driver is null && NeedsDriver(d.Class)).ToList();
        var problemRows = missing.Select(d =>
        {
            var isDisplay = d.Class.StartsWith("0x03", StringComparison.OrdinalIgnoreCase) || d.Class.StartsWith("03", StringComparison.OrdinalIgnoreCase);
            var hint = isDisplay && nomodeset
                ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Drivers.NomodesetHint")
                : !string.IsNullOrWhiteSpace(recommendedDriver)
                    ? $"Recommended driver package: {recommendedDriver}."
                    : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Drivers.InstallFirmwareHint");
            return new AreaRow(AreaLevel.Warning, [d.Name, d.Vendor, "No driver"], Key: d.Slot,
                Detail: $"PCI {d.Slot}, class {d.Class}. {hint}");
        }).ToList();
        if (firmware is not null)
            problemRows.AddRange(firmware.Select(f => new AreaRow(AreaLevel.Warning, [f.File, "", "Firmware missing"], Detail: f.Message)));
        IReadOnlyList<AreaAction>? problemActions = problemRows.Count > 0
            ? [new AreaAction(RemediationKind.InstallLinuxDrivers, "Install recommended drivers & firmware", "", "Linux drivers & firmware")]
            : null;
        var problems = new AreaCard("problems", "Problem devices", problemRows.Count > 0 ? AreaLevel.Warning : AreaLevel.Ok,
            problemRows.Count == 0 ? "No problem devices" : AreaModuleBase.Plural(problemRows.Count, "problem"), "",
            ["Device", "Maker", "Problem"], problemRows, EmptyText: "Every device has its driver, and no firmware failed to load.",
            Note: firmware is null ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Drivers.KernelLogUnreadable") : null,
            Actions: problemActions);
        var driverRows = devices.Where(d => d.Driver is not null).OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase)
            .Select(d => new AreaRow(AreaLevel.Neutral, [d.Name, d.Vendor, d.Driver!])).ToList();
        var drivers = new AreaCard("drivers", "Drivers in use", AreaLevel.Neutral, AreaModuleBase.Plural(driverRows.Count, "device"), "PCI devices",
            ["Device", "Maker", "Driver"], driverRows);
        var summary = problemRows.Count == 0 ? $"No problem devices · {AreaModuleBase.Plural(devices.Count, "device")}" : AreaModuleBase.Plural(problemRows.Count, "device problem");
        return new AreaReport([problems, drivers], summary, AreaReport.Worst([problems.Level]));
    }
}
