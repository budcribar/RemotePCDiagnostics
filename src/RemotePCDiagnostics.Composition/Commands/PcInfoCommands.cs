using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.History;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Stress;
using RemotePCDiagnostics.Core.VideoPlayback;
using RemotePCDiagnostics.UI;

namespace RemotePCDiagnostics.Commands;

/// <summary>
/// The app's side of <see cref="IPcInfoCommands"/>: the History page's copy from <see cref="IHistoryStore"/>, the Memory test page's boot
/// test over <see cref="OfflineMemoryDiagnostic"/>, the video playback choices on <see cref="VideoPlaybackModule"/>, and the About page's
/// facts. Each builds the same JSON its page gives browser agents.
/// </summary>
public sealed class PcInfoCommands(DiagnosticsService diagnostics, IHistoryStore history, AppServices app, ISessionContext session,
    AgentModeMonitor? agentLink = null) : IPcInfoCommands
{
    /// <summary>How long about.info waits for the Agent's enrollment facts (the machine id and shop group only it can read).</summary>
    public TimeSpan EnrollmentWait { get; init; } = TimeSpan.FromSeconds(3);

    private OfflineMemoryMix _mix = OfflineMemoryMix.Standard;
    private OfflineMemoryWhen _when = OfflineMemoryWhen.Now;
    private readonly SemaphoreSlim _memoryGate = new(1, 1);

    public async Task<HistoryReadReply> HistoryAsync(HistoryReadRequest request, CancellationToken cancellationToken)
    {
        var range = HistoryRange.All;
        if (!string.IsNullOrWhiteSpace(request.Range) && !Enum.TryParse(request.Range.Trim(), ignoreCase: true, out range))
            return new HistoryReadReply(PcInfoOutcomes.InvalidArgument, Message: "Range is Last24Hours, Last7Days, Last30Days or All.");
        var module = request.CheckId?.Trim() ?? "";
        var outcome = request.Outcome?.Trim() ?? "";
        // As the History page: Event Log reads take a moment, cancelled runs are left out, names follow the catalog.
        var read = await Task.Run(() => history.Read(HistoryQuery.RangeSpan(range)), cancellationToken).ConfigureAwait(false);
        var all = HistoryQuery.WithoutCancelled(HistoryNames.Normalize(read.Entries, diagnostics.Catalog));
        var now = DateTimeOffset.UtcNow;
        var rows = HistoryQuery.Sort(HistoryQuery.Filter(all.Where(e => !HistorySummary.IsFixEntry(e)), module, outcome, range, now),
            HistoryQuery.DefaultSort.Col, HistoryQuery.DefaultSort.Desc);
        var impact = HistorySummary.Build(all.Where(HistorySummary.IsFixEntry).Concat(rows).ToList(), app.Remediation, app.Memory, app.ServiceActions,
            range, now);
        return new HistoryReadReply(PcInfoOutcomes.Ok, AgentExports.History(rows, impact.Fixes, range.ToString(), read.Available, module, outcome));
    }

    private OfflineMemoryDiagnostic? Offline =>
        diagnostics.Modules.OfType<IOfflineMemoryHost>().Select(m => m.Offline).FirstOrDefault(o => o is not null);

    private MemoryTestReply Memory(string outcome, OfflineMemoryDiagnostic offline, string? message = null) =>
        new(outcome, OfflineMemoryExport.ToJson(offline.State, _mix, _when, confirming: false), message);

    private MemoryTestReply NoMemoryTest() =>
        new(PcInfoOutcomes.Unavailable, Message: HiddenChecks.Why(diagnostics, ModuleSlugs.WindowsMemoryTest) is var why && why != HiddenChecks.NoSuchCheck
            ? why : "There is no boot memory test on this PC.");

    public async Task<MemoryTestReply> MemoryStateAsync(MemoryStateRequest request, CancellationToken cancellationToken)
    {
        if (Offline is not { } offline)
            return NoMemoryTest();
        if (request.Refresh || offline.State.Phase == OfflineMemoryPhase.Loading)
        {
            try { await offline.RefreshAsync(cancellationToken).ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException) { }
        }
        return Memory(PcInfoOutcomes.Ok, offline);
    }

    public async Task<MemoryTestReply> MemoryScheduleAsync(MemoryScheduleRequest request, CancellationToken cancellationToken)
    {
        OfflineMemoryMix mix;
        switch (request.Mode?.Trim().ToLowerInvariant())
        {
            case "standard": mix = OfflineMemoryMix.Standard; break;
            case "extended": mix = OfflineMemoryMix.Extended; break;
            default: return new MemoryTestReply(PcInfoOutcomes.InvalidArgument, Message: "Mode is standard or extended.");
        }
        OfflineMemoryWhen when;
        switch (request.When?.Trim().ToLowerInvariant())
        {
            case "now": when = OfflineMemoryWhen.Now; break;
            case "next": when = OfflineMemoryWhen.NextRestart; break;
            default: return new MemoryTestReply(PcInfoOutcomes.InvalidArgument, Message: "When is now or next.");
        }
        if (Offline is not { } offline)
            return NoMemoryTest();
        if (!await _memoryGate.WaitAsync(0, CancellationToken.None).ConfigureAwait(false))
            return Memory(PcInfoOutcomes.Busy, offline, "The boot memory test is being changed already.");
        try
        {
            if (offline.State.Phase == OfflineMemoryPhase.Loading)
            {
                try { await offline.RefreshAsync(cancellationToken).ConfigureAwait(false); }
                catch (Exception ex) when (ex is not OperationCanceledException) { }
            }
            var state = offline.State;
            if (!state.CanSchedule)
                return state.Phase switch
                {
                    OfflineMemoryPhase.NeedsAgent => Memory(PcInfoOutcomes.NeedsAgent, offline, state.Error),
                    OfflineMemoryPhase.Unavailable => Memory(PcInfoOutcomes.ScheduleRefused, offline, state.Error),
                    OfflineMemoryPhase.Loading => Memory(PcInfoOutcomes.Loading, offline, "The boot memory test's state is still being read."),
                    _ => Memory(PcInfoOutcomes.Busy, offline, "The boot memory test is already scheduled: cancel it first."),
                };
            _mix = mix;
            _when = when;
            var after = await offline.ScheduleAsync(mix, when, cancellationToken).ConfigureAwait(false);
            return after.Phase switch
            {
                OfflineMemoryPhase.Restarting => Memory(PcInfoOutcomes.RestartRequested, offline, after.Message),
                OfflineMemoryPhase.Scheduled => Memory(PcInfoOutcomes.Scheduled, offline, after.Message),
                _ => Memory(PcInfoOutcomes.ScheduleRefused, offline, after.Message ?? after.Error),
            };
        }
        finally { _memoryGate.Release(); }
    }

    public async Task<MemoryTestReply> MemoryCancelAsync(MemoryCancelRequest request, CancellationToken cancellationToken)
    {
        if (Offline is not { } offline)
            return NoMemoryTest();
        if (offline.State.Phase == OfflineMemoryPhase.Loading)
            return Memory(PcInfoOutcomes.Loading, offline, "The boot memory test's state is still being read.");
        if (!offline.State.CanCancel)
            return Memory(PcInfoOutcomes.NotScheduled, offline);
        if (!await _memoryGate.WaitAsync(0, CancellationToken.None).ConfigureAwait(false))
            return Memory(PcInfoOutcomes.Busy, offline, "The boot memory test is being changed already.");
        try
        {
            var after = await offline.CancelAsync(cancellationToken).ConfigureAwait(false);
            return after.CanCancel ? Memory(PcInfoOutcomes.CancelFailed, offline, after.Message ?? after.Error) : Memory(PcInfoOutcomes.Cancelled, offline);
        }
        finally { _memoryGate.Release(); }
    }

    private VideoPlaybackModule? Video => diagnostics.Modules.OfType<VideoPlaybackModule>().FirstOrDefault();

    private VideoReply VideoReply(string outcome, VideoPlaybackModule video, string? message = null) =>
        new(outcome, RemotePCDiagnostics.UI.Shared.VideoPlaybackChoices.Json(video, diagnostics.IsRunning(video.Name)), message);

    private static VideoReply NoVideo() => new(PcInfoOutcomes.Unavailable, Message: "There is no video playback test on this PC.");

    public Task<VideoReply> VideoStateAsync(VideoStateRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(Video is { } video ? VideoReply(PcInfoOutcomes.Ok, video) : NoVideo());

    public Task<VideoReply> VideoSetAsync(VideoSetRequest request, CancellationToken cancellationToken)
    {
        if (Video is not { } video)
            return Task.FromResult(NoVideo());
        VideoPlaybackMode? mode = request.Mode?.Trim().ToLowerInvariant() switch
        {
            null or "" => null,
            "stress" => VideoPlaybackMode.Stress,
            "media_apps" or "media-apps" => VideoPlaybackMode.MediaApps,
            _ => (VideoPlaybackMode)(-1),
        };
        if (mode == (VideoPlaybackMode)(-1))
            return Task.FromResult(VideoReply(PcInfoOutcomes.InvalidArgument, video, "Mode is stress or media_apps."));
        if (request.Streams is { } streams && streams is < VideoPlaybackOptions.MinStreams or > VideoPlaybackOptions.MaxStreams)
            return Task.FromResult(VideoReply(PcInfoOutcomes.InvalidArgument, video,
                $"Streams is {VideoPlaybackOptions.MinStreams} to {VideoPlaybackOptions.MaxStreams}."));
        if (request.Minutes is { } minutes && !VideoPlaybackOptions.MinuteChoices.Contains(minutes))
            return Task.FromResult(VideoReply(PcInfoOutcomes.InvalidArgument, video,
                "Minutes is " + string.Join(", ", VideoPlaybackOptions.MinuteChoices) + "."));
        // As the page: while a run goes only + and − are live.
        if (diagnostics.IsRunning(video.Name) && ((mode is { } m && m != video.Mode)
            || (request.Minutes is { } min && TimeSpan.FromMinutes(min) != video.Duration)))
            return Task.FromResult(VideoReply(PcInfoOutcomes.Busy, video, "The test is running: only the stream count can change now."));
        if (mode is { } chosen) video.Mode = chosen;
        if (request.Minutes is { } chosenMinutes) video.Duration = TimeSpan.FromMinutes(chosenMinutes);
        if (request.Streams is { } chosenStreams) video.Streams = chosenStreams;
        return Task.FromResult(VideoReply(PcInfoOutcomes.Set, video));
    }

    public async Task<AboutInfoReply> AboutAsync(AboutInfoRequest request, CancellationToken cancellationToken)
    {
        AgentEnrollmentFacts? enrollment = null;
        if (app.Elevation is IElevatedCommandBridge bridge)
        {
            try
            {
                var read = bridge.ReadAgentEnrollmentAsync(cancellationToken);
                if (await Task.WhenAny(read, Task.Delay(EnrollmentWait, cancellationToken)).ConfigureAwait(false) == read)
                    enrollment = await read.ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { }
        }
        AboutMachineFacts machine;
        try { machine = AboutMachineFacts.Read().WithEnrollment(enrollment); }
        catch (Exception) { machine = AboutMachineFacts.Empty; }
        return new AboutInfoReply(AboutReport.ToJson(RemotePCDiagnostics.UI.Pages.AboutPage.Input(session, app,
            agentLink?.Current ?? AgentModeSnapshot.LocalOnly, machine)));
    }
}
