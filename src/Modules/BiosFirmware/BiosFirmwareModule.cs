using System.Globalization;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Modules.BiosFirmware;

/// <summary>
/// BIOS &amp; UEFI firmware health check (<see cref="ModuleKind.Check"/>, <see cref="ModuleGroups.Hardware"/>, included in Run All).
/// Reads current firmware details, queries the matching vendor catalog via <see cref="IBiosUpdateService"/>, and attaches a
/// <see cref="RemediationKind.InstallBiosUpdate"/> fix when an installable update is available.
/// </summary>
public sealed class BiosFirmwareModule(IBiosUpdateService? bios = null, SystemCommandRunner? commands = null)
    : AreaModuleBase(commands?.Log)
{
    public const string ModuleName = ModuleSlugs.BiosFirmware;

    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.BiosFirmware;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "BIOS & firmware");
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Failure.BiosFirmware");

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        if (bios is null)
        {
            return AreaReport.Unreadable("BIOS update service unavailable",
                [new AreaCard("bios-update", "BIOS update status", AreaLevel.Neutral, "BIOS service unavailable",
                    global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Bios.ServiceUnavailable"), ["Property", "Value"], [])]);
        }

        progress.ReportStep(1, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Bios.Current"));
        progress.ReportStep(2, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Bios.Catalog"));
        var outcome = await bios.CheckForUpdateAsync(ct).ConfigureAwait(false);
        var provider = ResolveMatchedProvider(bios, outcome);
        return Build(outcome, provider);
    }

    private static IBiosUpdateProvider? ResolveMatchedProvider(IBiosUpdateService service, BiosUpdateCheckOutcome outcome)
    {
        if (!string.IsNullOrWhiteSpace(outcome.ProviderId))
        {
            var byId = service.Providers.FirstOrDefault(p =>
                string.Equals(p.VendorId, outcome.ProviderId, StringComparison.OrdinalIgnoreCase));
            if (byId is not null)
                return byId;
        }
        return service.ResolveProvider(outcome.System);
    }

    /// <summary>Pure report builder so unit tests can verify every BIOS check status, card, and fix action.</summary>
    public static AreaReport Build(BiosUpdateCheckOutcome outcome, IBiosUpdateProvider? provider = null)
    {
        ArgumentNullException.ThrowIfNull(outcome);

        var cur = outcome.Current;
        var sys = outcome.System;
        var latest = outcome.Latest;
        var currentVer = string.IsNullOrWhiteSpace(cur.Version) ? "Not reported" : cur.Version;
        var providerName = !string.IsNullOrWhiteSpace(outcome.ProviderDisplayName)
            ? outcome.ProviderDisplayName
            : provider?.DisplayName;

        var cards = new List<AreaCard>();

        // 1. Update status card (with one-click fix when an installable update is available)
        var (updateLevel, overallStatus, headline, meta, summary) = Classify(latest, cur, providerName);
        var updateRows = new List<AreaRow>();
        if (!string.IsNullOrWhiteSpace(latest.LatestVersion))
            updateRows.Add(new(updateLevel, ["Latest version", latest.LatestVersion]));
        if (latest.ReleaseDate is { } lDate)
            updateRows.Add(new(AreaLevel.Neutral, ["Latest release date", lDate.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)]));
        if (latest.Severity != BiosUpdateSeverity.Unknown && latest.Status == BiosCheckStatus.UpdateAvailable)
            updateRows.Add(new(updateLevel, ["Severity", latest.Severity.ToString()]));
        if (!string.IsNullOrWhiteSpace(latest.PackageId))
            updateRows.Add(new(AreaLevel.Neutral, ["Package", latest.PackageId]));
        if (latest.SizeBytes is > 0)
            updateRows.Add(new(AreaLevel.Neutral, ["Download size", HardwareInventory.FormatBytes(latest.SizeBytes)]));
        if (!string.IsNullOrWhiteSpace(latest.ReleaseSummary))
            updateRows.Add(new(AreaLevel.Neutral, ["Summary", latest.ReleaseSummary]));
        if (BiosPackageVerifier.IsSafeDownloadUrl(latest.ReleaseNotesUrl))
            updateRows.Add(new(AreaLevel.Neutral, ["Release notes", latest.ReleaseNotesUrl!]));
        if (!string.IsNullOrWhiteSpace(latest.Message) && updateRows.Count == 0)
            updateRows.Add(new(updateLevel, ["Details", latest.Message]));

        IReadOnlyList<AreaAction>? actions = null;
        string? note = null;
        if (latest.Status == BiosCheckStatus.UpdateAvailable)
        {
            var canInstall = provider?.Capabilities.CanInstall ?? true;
            if (canInstall)
            {
                var targetVer = string.IsNullOrWhiteSpace(latest.LatestVersion) ? RemediationService.BiosFirmwareLatestTarget : latest.LatestVersion;
                actions =
                [
                    new AreaAction(
                        RemediationKind.InstallBiosUpdate,
                        $"Update BIOS to {targetVer}",
                        targetVer,
                        targetVer)
                ];
            }
            else
            {
                note = global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Bios.ManualInstallNote");
            }
        }

        cards.Add(new AreaCard(
            "bios-update",
            "BIOS update status",
            updateLevel,
            headline,
            meta,
            ["Property", "Value"],
            updateRows,
            Note: note,
            Actions: actions,
            PreserveRowOrder: true));

        // 2. Current BIOS / UEFI details card
        var currentRows = new List<AreaRow>();
        if (!string.IsNullOrWhiteSpace(sys.Manufacturer))
            currentRows.Add(new(AreaLevel.Neutral, ["Manufacturer", sys.Manufacturer]));
        if (!string.IsNullOrWhiteSpace(sys.Model))
            currentRows.Add(new(AreaLevel.Neutral, ["Model", sys.Model]));
        if (!string.IsNullOrWhiteSpace(sys.BoardProduct))
            currentRows.Add(new(AreaLevel.Neutral, ["Baseboard", sys.BoardProduct]));
        currentRows.Add(new(AreaLevel.Ok, ["BIOS version", currentVer]));
        if (!string.IsNullOrWhiteSpace(cur.Vendor))
            currentRows.Add(new(AreaLevel.Neutral, ["BIOS vendor", cur.Vendor]));
        var releaseDateText = cur.ReleaseDate is { } rel
            ? rel.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
            : cur.ReleaseDateRaw;
        if (!string.IsNullOrWhiteSpace(releaseDateText))
            currentRows.Add(new(AreaLevel.Neutral, ["Installed release date", releaseDateText]));
        var firmwareModeText = FormatFirmwareMode(cur.FirmwareMode);
        currentRows.Add(new(AreaLevel.Neutral, ["Firmware mode", firmwareModeText]));
        if (!string.IsNullOrWhiteSpace(cur.Family))
            currentRows.Add(new(AreaLevel.Neutral, ["BIOS family", cur.Family]));
        if (!string.IsNullOrWhiteSpace(providerName))
            currentRows.Add(new(AreaLevel.Neutral, ["Update provider", providerName]));

        var currentMetaParts = new List<string>();
        if (!string.IsNullOrWhiteSpace(cur.Vendor)) currentMetaParts.Add(cur.Vendor);
        currentMetaParts.Add(firmwareModeText);
        if (!string.IsNullOrWhiteSpace(releaseDateText)) currentMetaParts.Add(releaseDateText);

        cards.Add(new AreaCard(
            "bios-current",
            "Current BIOS / UEFI",
            string.IsNullOrWhiteSpace(cur.Version) ? AreaLevel.Neutral : AreaLevel.Ok,
            currentVer,
            string.Join(" · ", currentMetaParts),
            ["Property", "Value"],
            currentRows,
            PreserveRowOrder: true));

        return new AreaReport(cards, summary, overallStatus);
    }

    private static (AreaLevel Level, DiagnosticStatus Status, string Headline, string Meta, string Summary) Classify(
        BiosLatestInfo latest,
        BiosCurrentInfo current,
        string? providerName)
    {
        var curVer = string.IsNullOrWhiteSpace(current.Version) ? "current" : current.Version;
        var prov = string.IsNullOrWhiteSpace(providerName) ? "vendor" : providerName;

        return latest.Status switch
        {
            BiosCheckStatus.UpdateAvailable => ClassifyUpdateAvailable(latest, curVer),
            BiosCheckStatus.UpToDate => (
                AreaLevel.Ok,
                DiagnosticStatus.Ok,
                "Up to date",
                UpToDateMeta(latest, current, prov),
                global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.BiosUpToDate")),
            BiosCheckStatus.UnsupportedHardware => (
                AreaLevel.Neutral,
                DiagnosticStatus.Ok,
                global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Bios.NoCatalogHeadline"),
                string.IsNullOrWhiteSpace(latest.Message)
                    ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Bios.NoCatalogMeta", prov)
                    : latest.Message,
                global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Bios.NoCatalogSummary", curVer)),
            BiosCheckStatus.Offline => (
                AreaLevel.Warning,
                DiagnosticStatus.Warning,
                global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Bios.OfflineHeadline"),
                string.IsNullOrWhiteSpace(latest.Message) ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Bios.OfflineMeta") : latest.Message,
                global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Bios.OfflineSummary", curVer)),
            BiosCheckStatus.ProviderUnavailable => (
                AreaLevel.Warning,
                DiagnosticStatus.Warning,
                "Vendor catalog temporarily unavailable",
                string.IsNullOrWhiteSpace(latest.Message) ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Bios.ProviderUnavailableMeta", prov) : latest.Message,
                $"BIOS {curVer} (vendor catalog unavailable)"),
            _ => (
                AreaLevel.Warning,
                DiagnosticStatus.Warning,
                "BIOS update check failed",
                string.IsNullOrWhiteSpace(latest.Message) ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Bios.UnknownLatestMeta") : latest.Message,
                $"BIOS {curVer} (update check failed)"),
        };
    }

    /// <summary>
    /// Equal versions are up to date even when the catalog package date is later than the installed SMBIOS date.
    /// The catalog date is a SoftPaq publish date, not a second BIOS version.
    /// </summary>
    private static string UpToDateMeta(BiosLatestInfo latest, BiosCurrentInfo current, string providerName)
    {
        var match = $"Matches latest {providerName} catalog.";
        if (latest.ReleaseDate is { } catalog && current.ReleaseDate is { } installed && catalog != installed)
            return $"{match} Installed {installed.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}, catalog package {catalog.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}.";
        return match;
    }

    private static (AreaLevel Level, DiagnosticStatus Status, string Headline, string Meta, string Summary) ClassifyUpdateAvailable(
        BiosLatestInfo latest,
        string curVer)
    {
        var target = string.IsNullOrWhiteSpace(latest.LatestVersion) ? "newer version" : latest.LatestVersion;
        var urgent = latest.Severity == BiosUpdateSeverity.Critical;
        var level = urgent ? AreaLevel.Error : AreaLevel.Warning;
        var status = urgent ? DiagnosticStatus.Error : DiagnosticStatus.Warning;
        var severityTag = urgent ? $" ({latest.Severity})" : "";

        // Show concise, non-redundant details instead of repeating "BIOS update <version> is available."
        // (the target version is already shown on the Update BIOS button).
        var metaParts = new List<string>();
        if (latest.ReleaseDate is { } rDate)
            metaParts.Add($"Released {rDate.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}");
        if (latest.SizeBytes is > 0)
            metaParts.Add(HardwareInventory.FormatBytes(latest.SizeBytes.Value));
        var meta = string.Join(" · ", metaParts);

        return (
            level,
            status,
            urgent ? "Critical update available" : "Update available",
            meta,
            global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Bios.UpdateAvailableSummary", curVer, target, severityTag));
    }

    private static string FormatFirmwareMode(BiosFirmwareMode mode) => mode switch
    {
        BiosFirmwareMode.Uefi => "UEFI",
        BiosFirmwareMode.Legacy => "Legacy BIOS",
        _ => "Unknown",
    };
}
