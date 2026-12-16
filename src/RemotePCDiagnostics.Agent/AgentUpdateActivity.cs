using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// What the heartbeat says while RPCD is being updated on this PC, however the update was started: the portal, the Claude connector, or the
/// app itself. The portal turns Start diagnostics off while it sees <see cref="AgentActivityReport.UpdateKind"/>, since Setup closes RPCD.
/// </summary>
internal static class AgentUpdateActivity
{
    /// <summary>The app's own update returns once Setup is queued; Setup closes the app and usually restarts this Agent soon after.</summary>
    private static readonly TimeSpan AfterSelfUpdate = TimeSpan.FromMinutes(2);

    /// <summary>A step before Setup reports at least every half minute. One that stopped belongs to a process that is gone.</summary>
    private static readonly TimeSpan Silent = TimeSpan.FromMinutes(10);

    private static int _selfUpdates;
    private static long _selfUpdateUntilTicks;

    /// <summary>Runs the update the app asked for itself (About, Check for updates), which has no status of its own to read.</summary>
    public static async Task<AppUpdateResult> TrackSelfUpdateAsync(Func<Task<AppUpdateResult>> update)
    {
        Interlocked.Increment(ref _selfUpdates);
        try
        {
            var result = await update().ConfigureAwait(false);
            if (result.Ok)
                Interlocked.Exchange(ref _selfUpdateUntilTicks, (DateTimeOffset.UtcNow + AfterSelfUpdate).UtcTicks);
            return result;
        }
        finally
        {
            Interlocked.Decrement(ref _selfUpdates);
        }
    }

    public static bool SelfUpdating(DateTimeOffset now) =>
        Volatile.Read(ref _selfUpdates) > 0 || now.UtcTicks < Interlocked.Read(ref _selfUpdateUntilTicks);

    /// <summary>
    /// The activity to report: the update, or what the app says it is doing. An update that only waits for the PC to be free leaves the
    /// app's activity showing, since that is what it waits for.
    /// </summary>
    public static (string Kind, string Summary) Combine((string Kind, string Summary) app, RpcdUpdateStatus? update, bool selfUpdating, DateTimeOffset now)
    {
        if (update is { Terminal: false } && update.Stage is not RpcdUpdateStages.Idle
            && (update.Stage is RpcdUpdateStages.Installing or RpcdUpdateStages.Relaunching || now - update.UpdatedUtc < Silent))
        {
            if (update.Stage is RpcdUpdateStages.Waiting)
                return app.Kind.Length > 0 ? app : (AgentActivityReport.UpdateKind, "RPCD update waiting to start");
            return (AgentActivityReport.UpdateKind, string.IsNullOrWhiteSpace(update.NewVersion) ? "Updating RPCD" : $"Updating RPCD to {update.NewVersion.Trim()}");
        }
        return selfUpdating ? (AgentActivityReport.UpdateKind, "Updating RPCD") : app;
    }
}
