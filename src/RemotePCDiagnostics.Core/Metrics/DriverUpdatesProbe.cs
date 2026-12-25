using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Drivers;
using RemotePCDiagnostics.Core.Logging;

namespace RemotePCDiagnostics.Core.Metrics;

/// <summary>
/// The scheduled pass's driver check: how many newer drivers Windows Update and the PC maker offer this PC, with their names in the
/// summary. It counts what the Device drivers check's "Pending driver updates" card counts, and installs nothing.
/// </summary>
/// <param name="windowsUpdate">Asks Windows Update; null when it couldn't be asked.</param>
/// <param name="maker">Asks the PC maker's catalog; null when no catalog covers this PC.</param>
/// <param name="installs">Packages the Agent already tried that can't change anything more.</param>
public sealed class DriverUpdatesProbe(
    Func<CancellationToken, Task<PendingUpdateList?>> windowsUpdate,
    Func<CancellationToken, Task<VendorDriverScan?>> maker,
    VendorDriverInstallLog? installs = null,
    ILogger? log = null)
{
    public const string MetricId = "drivers.updates";

    /// <summary>How long the pass waits for Windows Update's online search. Nobody is waiting for the pass, so longer than the check on screen.</summary>
    public static readonly TimeSpan OnlineWait = TimeSpan.FromSeconds(120);

    /// <summary>The outbox keeps 300 characters of a summary.</summary>
    private const int MaxSummary = 290;

    /// <summary>The probe for this PC, as the Agent runs it.</summary>
    public static DriverUpdatesProbe ForThisPc(ILogger? log)
    {
        var commands = new SystemCommandRunner(log: log);
        var vendor = new VendorDriverUpdates(new DefaultBiosSystemProbe(new SystemWmiSource(log), log),
            [new HpDriverCatalog(commands: commands), new LenovoDriverCatalog(), new DellDriverCatalog(commands: commands)],
            new WindowsDriverInventory(DriverListSource.ForThisPc(log), new SystemRegistrySource(log)), log);
        return new(
            async ct =>
            {
                // Drivers may have been installed since the last pass: "Collect now" must not repeat that pass's answer.
                PendingUpdates.Invalidate();
                return await PendingUpdates.ReadDriversOnlineAsync(commands, ct, OnlineWait).ConfigureAwait(false)
                    ?? await PendingUpdates.ReadAsync(commands, ct).ConfigureAwait(false);
            },
            vendor.ScanAsync, AgentVendorInstalls.Load(log), log);
    }

    public async Task<IReadOnlyList<DiagnosticResult>> MeasureAsync(CancellationToken ct)
    {
        var updates = AskAsync("Windows Update", windowsUpdate, ct);
        var catalog = AskAsync("The PC maker's catalog", maker, ct);
        var (list, listFailed) = await updates.ConfigureAwait(false);
        var (scan, scanFailed) = await catalog.ConfigureAwait(false);

        var (offered, newer, _) = PendingUpdates.WaitingDrivers(list, scan, installs);
        var names = offered.Select(u => u.Title.Trim())
            .Concat(newer.Select(u => $"{u.Title} {u.AvailableVersion}".Trim()))
            .Where(n => n.Length > 0).ToList();
        var count = offered.Count + newer.Count;
        var unanswered = new List<string>();
        if (list is null || listFailed) unanswered.Add("Windows Update");
        if (scan?.Problem is not null) unanswered.Add(scan.Vendor);
        else if (scanFailed) unanswered.Add("The PC maker");

        // "None" needs an answer from everyone asked. Without one it's unknown, and a count of 0 would take away yesterday's updates.
        if (count == 0 && unanswered.Count > 0)
            return [CouldNotRun.Result(ModuleSlugs.DeviceDrivers, $"{string.Join(" and ", unanswered)} couldn't be asked for newer drivers.")];

        var summary = Summary(count, names, unanswered);
        // Waiting updates don't change the check's result, here as in the app.
        var report = new AreaReport([], summary, DiagnosticStatus.Ok) { KeyMetrics = [new(MetricId, "Driver updates waiting", count, "", MetricTrend.LowerIsBetter)] };
        return [new DiagnosticResult(ModuleSlugs.DeviceDrivers, DiagnosticStatus.Ok, summary, DateTimeOffset.Now, report)];
    }

    /// <summary>"2 driver updates: Intel System 3.1, Brother Extension 2.2", with "+3 more" for names that don't fit.</summary>
    internal static string Summary(int count, IReadOnlyList<string> names, IReadOnlyList<string> unanswered)
    {
        if (count == 0) return "No driver updates waiting";
        var note = unanswered.Count > 0 ? $" ({string.Join(" and ", unanswered)} couldn't be asked)" : "";
        var text = count == 1 ? "1 driver update" : $"{count} driver updates";
        var shown = 0;
        foreach (var name in names)
        {
            var next = text + (shown == 0 ? ": " : ", ") + name;
            if (next.Length + note.Length + ", +999 more".Length > MaxSummary) break;
            text = next;
            shown++;
        }
        if (shown > 0 && shown < count) text += $", +{count - shown} more";
        return text + note;
    }

    private async Task<(T? Answer, bool Failed)> AskAsync<T>(string who, Func<CancellationToken, Task<T?>> ask, CancellationToken ct) where T : class
    {
        try { return (await ask(ct).ConfigureAwait(false), false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            log.Warn($"[metrics] {who} couldn't be asked for drivers: {ex.GetType().Name}: {ex.Message}");
            return (null, true);
        }
    }
}
