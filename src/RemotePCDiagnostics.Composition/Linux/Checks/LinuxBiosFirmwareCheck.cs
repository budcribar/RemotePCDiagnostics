using System.Text.Json;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// Linux BIOS &amp; firmware check: reads DMI/SMBIOS firmware info, UEFI &amp; Secure Boot state, TPM presence,
/// and pending firmware updates via <c>fwupdmgr</c> when installed.
/// </summary>
public sealed class LinuxBiosFirmwareCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log = null)
    : LinuxCheck(files, commands, log)
{
    public override string Name => ModuleSlugs.BiosFirmware;
    public override Guid Id => ModuleIds.BiosFirmware;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "BIOS & firmware");
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Bios.Failed");

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress?.ReportStep(1, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.BiosRead"));

        var biosVendor = Files.Text("/sys/class/dmi/id/bios_vendor");
        var biosVersion = Files.Text("/sys/class/dmi/id/bios_version");
        var biosDate = Files.Text("/sys/class/dmi/id/bios_date");
        var sysVendor = Files.Text("/sys/class/dmi/id/sys_vendor");
        var productName = Files.Text("/sys/class/dmi/id/product_name");
        var boardVendor = Files.Text("/sys/class/dmi/id/board_vendor");
        var boardName = Files.Text("/sys/class/dmi/id/board_name");

        var isUefi = Files.Exists("/sys/firmware/efi");
        var secureBoot = ReadSecureBoot(Files);
        var tpmVersion = ReadTpmVersion(Files);

        var cards = new List<AreaCard>();
        var infoRows = new List<AreaRow>();
        if (!string.IsNullOrWhiteSpace(sysVendor) || !string.IsNullOrWhiteSpace(productName))
            infoRows.Add(new(AreaLevel.Neutral, ["System", $"{sysVendor} {productName}".Trim()]));
        if (!string.IsNullOrWhiteSpace(boardVendor) || !string.IsNullOrWhiteSpace(boardName))
            infoRows.Add(new(AreaLevel.Neutral, ["Motherboard", $"{boardVendor} {boardName}".Trim()]));
        infoRows.Add(new(AreaLevel.Neutral, ["BIOS vendor", biosVendor ?? "Unknown"]));
        infoRows.Add(new(AreaLevel.Neutral, ["BIOS version", biosVersion ?? "Unknown"]));
        if (!string.IsNullOrWhiteSpace(biosDate))
            infoRows.Add(new(AreaLevel.Neutral, ["BIOS date", biosDate]));
        infoRows.Add(new(AreaLevel.Neutral, ["Boot mode", isUefi ? "UEFI" : "Legacy BIOS"]));
        infoRows.Add(new(secureBoot == true ? AreaLevel.Ok : AreaLevel.Neutral, ["Secure Boot", secureBoot switch
        {
            true => "Enabled",
            false => "Disabled",
            null => isUefi ? "Unknown (efivars not readable)" : "Not supported (Legacy BIOS)",
        }]));
        infoRows.Add(new(tpmVersion is not null ? AreaLevel.Ok : AreaLevel.Neutral, ["TPM", tpmVersion ?? "Not detected"]));

        var headline = biosVersion is not null
            ? $"{biosVendor ?? "BIOS"} {biosVersion}{(biosDate is not null ? $" ({biosDate})" : "")}"
            : "BIOS & firmware information collected";

        cards.Add(new AreaCard(
            "bios-info",
            "BIOS & firmware details",
            AreaLevel.Ok,
            headline,
            "Read from DMI/SMBIOS and /sys/firmware",
            ["Item", "Value"],
            infoRows,
            PreserveRowOrder: true));

        progress?.ReportStep(2, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.Fwupd"));
        var fwupdJson = await RunAsync("fwupdmgr", ["get-updates", "--json"], ct, 0, 2).ConfigureAwait(false);
        var updates = ParseFwupdUpdates(fwupdJson);
        if (updates.Count > 0)
        {
            var updateRows = updates.Select(u => new AreaRow(
                AreaLevel.Warning,
                [u.DeviceName, $"{u.CurrentVersion} → {u.NewVersion}"],
                Detail: u.Summary)).ToList();
            var actions = new[]
            {
                new AreaAction(
                    RemediationKind.InstallLinuxFirmware,
                    updates.Count == 1 ? $"Update firmware ({updates[0].DeviceName})" : $"Update firmware ({updates.Count} updates)",
                    "",
                    updates.Count == 1 ? updates[0].DeviceName : $"{updates.Count} firmware updates"),
            };
            cards.Add(new AreaCard(
                "fwupd-updates",
                "Pending firmware updates (fwupd)",
                AreaLevel.Warning,
                $"{updates.Count} firmware update(s) available",
                "LVFS / fwupdmgr",
                ["Device", "Update"],
                updateRows,
                Actions: actions));
        }
        else if (fwupdJson is not null)
        {
            cards.Add(new AreaCard(
                "fwupd-updates",
                "Firmware updates (fwupd)",
                AreaLevel.Ok,
                "Up to date",
                "LVFS / fwupdmgr",
                ["Source", "Status"],
                [new AreaRow(AreaLevel.Ok, ["LVFS / fwupd", "No pending firmware updates"])]));
        }

        var summary = updates.Count > 0
            ? $"{headline} · {updates.Count} fwupd update(s) available"
            : $"{headline} · {(isUefi ? "UEFI" : "Legacy BIOS")}{(secureBoot == true ? " · Secure Boot on" : "")}";

        return new AreaReport(cards, summary, AreaReport.Worst(cards.Select(c => c.Level)));
    }

    public static bool? ReadSecureBoot(LinuxSystemFiles files)
    {
        foreach (var name in files.Names("/sys/firmware/efi/efivars"))
        {
            if (!name.StartsWith("SecureBoot-", StringComparison.Ordinal)) continue;
            var bytes = files.Bytes("/sys/firmware/efi/efivars/" + name);
            if (bytes is { Length: >= 5 })
                return bytes[^1] == 1;
        }
        return null;
    }

    public static string? ReadTpmVersion(LinuxSystemFiles files)
    {
        var major = files.Text("/sys/class/tpm/tpm0/tpm_version_major");
        if (!string.IsNullOrWhiteSpace(major))
            return major == "2" ? "TPM 2.0" : $"TPM {major}";
        if (files.Exists("/dev/tpmrm0") || files.Exists("/dev/tpm0"))
            return "Present";
        return null;
    }

    public sealed record FwupdUpdate(string DeviceName, string CurrentVersion, string NewVersion, string? Summary);

    public static IReadOnlyList<FwupdUpdate> ParseFwupdUpdates(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        var list = new List<FwupdUpdate>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("Devices", out var devices) || devices.ValueKind != JsonValueKind.Array)
                return list;
            foreach (var dev in devices.EnumerateArray())
            {
                var name = dev.TryGetProperty("Name", out var n) ? n.GetString() : null;
                var current = dev.TryGetProperty("Version", out var v) ? v.GetString() : null;
                if (!dev.TryGetProperty("Releases", out var rels) || rels.ValueKind != JsonValueKind.Array) continue;
                var latest = rels.EnumerateArray().FirstOrDefault();
                if (latest.ValueKind != JsonValueKind.Object) continue;
                var newVer = latest.TryGetProperty("Version", out var nv) ? nv.GetString() : null;
                var summary = latest.TryGetProperty("Summary", out var sm) ? sm.GetString() : null;
                if (!string.IsNullOrWhiteSpace(name) && !string.IsNullOrWhiteSpace(newVer))
                    list.Add(new FwupdUpdate(name!, current ?? "unknown", newVer!, summary));
            }
        }
        catch (JsonException) { }
        return list;
    }
}
