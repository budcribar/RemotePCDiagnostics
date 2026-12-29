using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.TestPlan;

namespace RemotePCDiagnostics.Core.Checks;

/// <summary>
/// Downloads the shop's test list (it comes with the shop's branding, <c>GET /api/shops/{group}/branding</c>) and saves it into this PC's
/// test settings. The Agent runs it when it connects and every 15 minutes, so a PC gets the shop's presets even while the app is closed,
/// and reports the version it saved (<see cref="SavedRevision"/>) so the portal can count the PCs that have it.
/// </summary>
public static class ShopTestPlanSync
{
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(15);

    /// <summary>The shop version saved in <paramref name="store"/> (0: none, the built-in presets).</summary>
    public static long SavedRevision(ITestSettingsStore store) => store.Load()?.Shop?.Revision ?? 0;

    /// <summary>
    /// Fetches the shop's test list and saves it when it changed. Returns the shop version now saved on the PC; null when the portal
    /// couldn't be reached (nothing changed). A shop with no saved test list leaves the PC on the built-in presets.
    /// </summary>
    public static async Task<long?> SyncAsync(ShopRelayClient client, Uri relay, string group, ITestSettingsStore store, ILogger? log = null,
        CancellationToken ct = default)
    {
        var result = await client.FetchBrandingAsync(relay, group, ct).ConfigureAwait(false);
        if (result is not ShopRelayBrandingResult.Found found) return null;
        return Apply(store, found.TestPlan, log);
    }

    /// <summary>
    /// Saves <paramref name="plan"/> (null: the shop has none) into the PC's settings when it differs. Returns the saved version. One step
    /// with reading them: the app saves the PC's own ticks into the same file, and a tick saved in between must stay. Settings that couldn't
    /// be read are left alone; the next sync tries again.
    /// </summary>
    public static long Apply(ITestSettingsStore store, ShopTestPlan? plan, ILogger? log = null)
    {
        PcTestSettings? changed = null;
        long revision = 0;
        var saved = store.Update(settings =>
        {
            var current = settings ?? new PcTestSettings();
            var next = current.WithShop(plan).Normalized();
            revision = next.Shop?.Revision ?? 0;
            return changed = PcTestSettingsJson.ToJson(next) != PcTestSettingsJson.ToJson(current.Normalized()) ? next : null;
        });
        if (!saved) return SavedRevision(store);
        if (changed is { } list)
            log.Info($"[tests] Shop test list version {list.Plan.Revision} saved ({list.Plan.Presets.Count} presets, this PC follows {list.DisplayName}).");
        return revision;
    }
}
