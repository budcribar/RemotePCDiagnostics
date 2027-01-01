using System.Globalization;
using RemotePCDiagnostics.Core.Drivers;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>
/// Device Manager problems (devices with a non-zero <c>ConfigManagerErrorCode</c>) and hardware driver versions, read from
/// <paramref name="source"/> (WMI in the app, osquery and PowerShell in the Store edition without an Agent), plus the driver updates
/// Windows Update offers (asked online) and the newer packages in the PC maker's catalog (<paramref name="vendor"/>).
/// </summary>
/// <param name="driverUpdates">Asks for the waiting driver updates; Windows Update when null.</param>
public sealed class DeviceDriversModule(IDeviceDriverSource source, SystemCommandRunner? commands = null, ILogger? log = null,
    VendorDriverUpdates? vendor = null, VendorDriverInstallLog? vendorInstalls = null,
    Func<CancellationToken, Task<PendingUpdateList?>>? driverUpdates = null) : AreaModuleBase(log)
{
    public const string ModuleName = ModuleSlugs.DeviceDrivers;
    /// <summary>Maximum wait for a cold OEM driver catalog download so DeviceDrivers never stalls 30–60 s on vendor servers.</summary>
    private static readonly TimeSpan VendorCatalogWait = TimeSpan.FromSeconds(10);

    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.DeviceDrivers;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Device Manager & drivers");
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Failure.DeviceDrivers");

    public override Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default) => source.CheckAvailabilityAsync(cancellationToken);

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        // Scripted test runners (recordings) aren't asked, since both go online.
        var readUpdates = driverUpdates ?? (commands is { IsScripted: false } ? token => ReadDriverUpdatesAsync(commands, token) : null);
        // Decouple cold vendor catalog scan from per-check cancellation so a slow OEM download finishes warming its cache in the background.
        var vendorRead = commands is { IsScripted: false } && vendor is not null ? vendor.ScanAsync(CancellationToken.None) : null;
        var steps = readUpdates is null ? 2 : 3;
        progress.ReportStep(1, steps, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Drivers.Problems"));
        var problemsTask = source.ReadProblemDevicesAsync(ct);
        progress.ReportStep(2, steps, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Drivers.List"));
        var driversTask = source.ReadDriversAsync(ct);
        await Task.WhenAll(problemsTask, driversTask).ConfigureAwait(false);
        var problems = await problemsTask.ConfigureAwait(false);
        var drivers = await driversTask.ConfigureAwait(false);
        var report = Build(problems, drivers);
        if (readUpdates is null) return report;
        progress.ReportStep(3, steps, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Drivers.Updates"));
        // Asked only once the drivers are read: Windows Update's driver search goes through every device too, and side by side each
        // slows the other. (The list can also be slow by itself: SystemWmiSource.DriverListTimeout.)
        PendingUpdateList? pending = null;
        try { pending = await readUpdates(ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex) { LogWarn($"{Name}: pending driver updates unreadable: {ex.Message}"); }
        // Asked now, not after the maker's catalog: the answer may come meanwhile, but this check didn't get it.
        var searching = pending is null && PendingUpdates.IsSearchingOnline;
        VendorDriverScan? scan = null;
        if (vendorRead is not null)
        {
            try { scan = await vendorRead.WaitAsync(VendorCatalogWait, ct).ConfigureAwait(false); }
            catch (TimeoutException) { LogWarn($"{Name}: PC maker's driver catalog did not finish within {VendorCatalogWait.TotalSeconds:0} s; continuing in background."); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) { LogWarn($"{Name}: PC maker's driver catalog unreadable: {ex.Message}"); }
        }
        return WithPendingUpdates(report, pending, scan, vendorInstalls, searching);
    }

    /// <summary>Windows Update asked online for driver updates, or its last answer when it can't be asked now.</summary>
    private static async Task<PendingUpdateList?> ReadDriverUpdatesAsync(SystemCommandRunner commands, CancellationToken ct)
    {
        var online = await PendingUpdates.ReadDriversOnlineAsync(commands, ct).ConfigureAwait(false);
        if (online is not null) return online;
        // If the online driver search is still running in the background, don't call ReadAsync immediately:
        // ReadAsync waits up to 35 s on AgentWindowsUpdate's serialized search gate behind that exact in-flight search.
        if (PendingUpdates.IsSearchingOnline) return null;
        return await PendingUpdates.ReadAsync(commands, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Adds the driver-updates card (Windows Update's and the PC maker's), and attaches OEM driver reinstall actions to
    /// faulting rows on the Device Manager problems card when the vendor catalog has a matching package. Never changes the check's result.
    /// </summary>
    public static AreaReport WithPendingUpdates(
        AreaReport report,
        PendingUpdateList? pending,
        VendorDriverScan? vendor = null,
        VendorDriverInstallLog? vendorInstalls = null,
        bool searching = false)
    {
        if (report.Cards.Count == 0) return report;
        var cards = report.Cards.Select(c => AttachVendorReinstallActions(c, vendor)).ToList();
        cards.Add(PendingUpdates.Card(pending, drivers: true, vendor, vendorInstalls, searching));
        return report with { Cards = cards };
    }

    private static AreaCard AttachVendorReinstallActions(AreaCard card, VendorDriverScan? vendor)
    {
        if (card.Id != "problems" || vendor is null || card.Rows.Count == 0)
            return card;

        var changed = false;
        var rows = new List<AreaRow>(card.Rows.Count);
        foreach (var row in card.Rows)
        {
            var restart = row.Actions?.FirstOrDefault(a => a.Kind == RemediationKind.RestartDevice);
            if (restart is null || row.Values.Count < 2)
            {
                rows.Add(row);
                continue;
            }
            var match = VendorDriverInstaller.FindBestMatch(vendor, row.Values[0], row.Values[1], restart.Target);
            if (match is not { } m
                || VendorDriverInstaller.FormatTarget(vendor.Vendor, m.Package.PackageId, m.Package.DownloadUrl, restart.Target) is not { } target)
            {
                rows.Add(row);
                continue;
            }
            var verb = m.IsNewer ? "Update" : "Reinstall";
            var btn = $"{verb} from {vendor.Vendor} ({m.Package.PackageId})";
            var label = $"{m.Package.Title} ({m.Package.PackageId})";
            var actions = new List<AreaAction>(row.Actions!)
            {
                new(RemediationKind.ReinstallVendorDriver, btn, target, label),
            };
            rows.Add(row with { Actions = actions });
            changed = true;
        }
        return changed ? card with { Rows = rows } : card;
    }

    private static readonly HashSet<string> KeyClasses = new(StringComparer.OrdinalIgnoreCase)
    {
        "DISPLAY", "NET", "MEDIA", "HDC", "SCSIADAPTER", "NVME", "USB", "BLUETOOTH", "CAMERA", "IMAGE", "BIOMETRIC", "HIDCLASS",
    };

    public static AreaReport Build(IReadOnlyList<ProblemDevice>? problems, IReadOnlyList<DriverEntry>? drivers)
    {
        if (problems is null && drivers is null) return AreaReport.Failed(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Failure.DeviceDrivers"));
        var cards = new List<AreaCard>();
        var parts = new List<string>();

        if (problems is null)
            cards.Add(AreaCard.Failed("problems", "Device Manager problems", "Couldn't read Device Manager status."));
        else
        {
            var ordered = problems.OrderBy(p => p.IsDisabledOnly).ThenBy(p => p.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
            var faulting = ordered.Where(p => !p.IsDisabledOnly).ToList();
            var disabled = ordered.Where(p => p.IsDisabledOnly).ToList();
            var level = faulting.Count > 0 ? faulting.Max(p => p.Level)
                : disabled.Count > 0 ? AreaLevel.Neutral
                : AreaLevel.Ok;
            var headline = ordered.Count == 0 ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.DevicesAllWorking")
                : faulting.Count > 0 && disabled.Count > 0 ? $"{Plural(faulting.Count, "device")} with a problem, {disabled.Count} disabled"
                : faulting.Count > 0 ? $"{Plural(faulting.Count, "device")} with a problem"
                : $"{Plural(disabled.Count, "disabled device")}";

            var rows = ordered
                .Select(p => new AreaRow(
                    p.Level,
                    [p.Name, p.Class.Length > 0 ? p.Class : "Other", p.FriendlyError],
                    Actions: p.DeviceId.Length > 0
                        ? [new AreaAction(p.IsDisabledOnly ? RemediationKind.EnableDevice : RemediationKind.RestartDevice,
                            p.IsDisabledOnly ? "Enable device" : "Restart device", p.DeviceId, p.Name)]
                        : null)).ToList();

            var metaItems = ordered.Take(3).Select(p => $"{p.Name} ({p.FriendlyError})").ToList();
            if (ordered.Count > 3) metaItems.Add($"+{ordered.Count - 3} more");
            if (rows.Any(r => r.Actions is { Count: > 0 })) metaItems.Add("Click to inspect and fix");
            var meta = ordered.Count == 0 ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.DeviceDrivers.NoProblemsMeta")
                : string.Join(" · ", metaItems);

            cards.Add(new("problems", "Device Manager problems", level, headline, meta,
                ["Device", "Category", "Problem"], rows,
                EmptyText: global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.DeviceDrivers.NoProblemsEmpty"),
                Actions:
                [
                    new(RemediationKind.CheckAndInstallDriverUpdates, "Check & install driver updates"),
                    new(RemediationKind.ScanHardwareChanges, "Scan for hardware changes"),
                ]));

            parts.Add(ordered.Count == 0 ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.DevicesAllWorking")
                : faulting.Count > 0 && disabled.Count > 0 ? $"{Plural(faulting.Count, "device problem")}, {disabled.Count} disabled"
                : faulting.Count > 0 ? $"{Plural(faulting.Count, "device problem")}"
                : $"{Plural(disabled.Count, "disabled device")}");
        }

        if (drivers is null)
            cards.Add(AreaCard.Failed("drivers", "Hardware drivers", "Couldn't read installed drivers."));
        else
        {
            var distinct = drivers.Where(d => d.DeviceName.Length > 0)
                .DistinctBy(d => (d.DeviceName.ToUpperInvariant(), d.Version))
                .OrderByDescending(d => KeyClasses.Contains(d.Class))
                .ThenBy(d => d.Class, StringComparer.CurrentCultureIgnoreCase)
                .ThenBy(d => d.DeviceName, StringComparer.CurrentCultureIgnoreCase).ToList();
            var unsigned = distinct.Where(d => !d.Signed).ToList();
            var level = unsigned.Count > 0 ? AreaLevel.Warning : AreaLevel.Ok;

            cards.Add(new("drivers", "Hardware drivers", level,
                Plural(distinct.Count, "driver"),
                unsigned.Count > 0 ? $"{Plural(unsigned.Count, "unsigned driver")} · click to inspect" : "All reported drivers are signed",
                ["Device", "Category", "Provider", "Version", "Date"],
                distinct.Select(d => new AreaRow(d.Signed ? AreaLevel.Neutral : AreaLevel.Warning,
                    [d.DeviceName, d.Class, d.Provider, d.Version, OsqueryDates.Format(d.Date)],
                    [null, null, null, null, OsqueryDates.SortKey(d.Date)])).ToList(),
                EmptyText: "No drivers were reported."));

            parts.Add((distinct.Count == 1 ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.DriversCountOne") : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.DriversCountMany", distinct.Count)) + (unsigned.Count > 0 ? $" ({unsigned.Count} unsigned)" : ""));
        }

        var status = AreaReport.Worst(cards.Select(c => c.ErrorText is not null ? AreaLevel.Warning : c.Level));
        IReadOnlyList<KeyMetric>? metrics = problems is null ? null
            : [new("drivers.problems", "Devices with a problem", problems.Count(p => !p.IsDisabledOnly), "", MetricTrend.LowerIsBetter)];
        return new(cards, string.Join(" · ", parts), status) { KeyMetrics = metrics };
    }
}
