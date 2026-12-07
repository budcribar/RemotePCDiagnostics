// The typed app messages Admin (and its MCP tools) sends to RPCD for the History page's results, the Windows boot memory test, the video
// playback test's choices and the About page's facts, without opening those pages. Admin keeps an exact copy (RemoteWebViewAdmin
// AiTechnician/Commands/PcInfoCommandsContract.cs). Like the checks contract it uses only the BCL and the generator's attributes. Never
// change a message in a way an older copy can't read: add optional fields, or add the message again under a new version and keep the
// old one answering.
using System.Text.Json;
using System.Text.Json.Serialization;
using PeakSWC.RemoteWebView.AppMessages;

namespace RemotePCDiagnostics.Commands;

[AppMessageContract(typeof(PcInfoCommandsJson))]
public interface IPcInfoCommands
{
    /// <summary>
    /// The History page's copy (history-data: entries, fixes, range, available, testFilter, outcomeFilter) for these filters, as the page
    /// shows it once its range, test and result filters are set: Range Last24Hours, Last7Days, Last30Days or All (default); CheckId and
    /// Outcome as the page's filters name them ("" or null = all). Outcome invalid_argument for an unknown range, otherwise ok.
    /// </summary>
    [AppMessage("history.read", 1)]
    Task<HistoryReadReply> HistoryAsync(HistoryReadRequest request, CancellationToken cancellationToken);

    /// <summary>The boot memory test's copy (memdiag-data). With Refresh, reads Windows again first, as opening the page does.
    /// Outcome ok, or unavailable (no Memory test here).</summary>
    [AppMessage("memory.state", 1)]
    Task<MemoryTestReply> MemoryStateAsync(MemoryStateRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Schedules the boot memory test, as choosing the mix and the restart and confirming does: Mode standard or extended, When now (the
    /// PC restarts in 60 seconds) or next. Outcome scheduled, restart_requested, busy (already scheduled or restarting), needs_agent,
    /// schedule_refused (Message says why), loading, invalid_argument, unavailable.
    /// </summary>
    [AppMessage("memory.schedule", 1)]
    Task<MemoryTestReply> MemoryScheduleAsync(MemoryScheduleRequest request, CancellationToken cancellationToken);

    /// <summary>Takes a scheduled boot memory test off again, as Cancel does. Outcome cancelled, not_scheduled, cancel_failed, loading, unavailable.</summary>
    [AppMessage("memory.cancel", 1)]
    Task<MemoryTestReply> MemoryCancelAsync(MemoryCancelRequest request, CancellationToken cancellationToken);

    /// <summary>The video playback test's copy (videoplayback-data: mode, streams, minutes, running, live and last-run numbers).
    /// Outcome ok, or unavailable.</summary>
    [AppMessage("video.state", 1)]
    Task<VideoReply> VideoStateAsync(VideoStateRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Sets the video playback test's choices, as the page's controls do: Mode stress or media_apps, Streams 1 to 16 (also while a run
    /// goes: streams are added or removed within a second), Minutes 1, 2, 5 or 10. Null leaves a choice as it is. Outcome set, busy
    /// (mode or minutes while a run goes; nothing changed), invalid_argument, unavailable.
    /// </summary>
    [AppMessage("video.set", 1)]
    Task<VideoReply> VideoSetAsync(VideoSetRequest request, CancellationToken cancellationToken);

    /// <summary>The About page's copy (about-report-data: versions, architecture, Agent, shop, update check).</summary>
    [AppMessage("about.info", 1)]
    Task<AboutInfoReply> AboutAsync(AboutInfoRequest request, CancellationToken cancellationToken);
}

public static class PcInfoOutcomes
{
    public const string Ok = "ok", InvalidArgument = "invalid_argument", Unavailable = "unavailable", Scheduled = "scheduled",
        RestartRequested = "restart_requested", Busy = "busy", NeedsAgent = "needs_agent", ScheduleRefused = "schedule_refused",
        Loading = "loading", Cancelled = "cancelled", NotScheduled = "not_scheduled", CancelFailed = "cancel_failed", Set = "set";
}

public sealed record HistoryReadRequest(string? Range = null, string? CheckId = null, string? Outcome = null);

public sealed record HistoryReadReply(string Outcome, string? Json = null, string? Message = null);

public sealed record MemoryStateRequest(bool Refresh = false);

public sealed record MemoryScheduleRequest(string Mode, string When);

public sealed record MemoryCancelRequest;

/// <summary>Json: memdiag-data after the call.</summary>
public sealed record MemoryTestReply(string Outcome, string? Json = null, string? Message = null);

public sealed record VideoStateRequest;

public sealed record VideoSetRequest(string? Mode = null, int? Streams = null, int? Minutes = null);

/// <summary>Json: videoplayback-data after the call.</summary>
public sealed record VideoReply(string Outcome, string? Json = null, string? Message = null);

public sealed record AboutInfoRequest;

public sealed record AboutInfoReply(string Json);

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(HistoryReadRequest))]
[JsonSerializable(typeof(HistoryReadReply))]
[JsonSerializable(typeof(MemoryStateRequest))]
[JsonSerializable(typeof(MemoryScheduleRequest))]
[JsonSerializable(typeof(MemoryCancelRequest))]
[JsonSerializable(typeof(MemoryTestReply))]
[JsonSerializable(typeof(VideoStateRequest))]
[JsonSerializable(typeof(VideoSetRequest))]
[JsonSerializable(typeof(VideoReply))]
[JsonSerializable(typeof(AboutInfoRequest))]
[JsonSerializable(typeof(AboutInfoReply))]
public sealed partial class PcInfoCommandsJson : JsonSerializerContext;
