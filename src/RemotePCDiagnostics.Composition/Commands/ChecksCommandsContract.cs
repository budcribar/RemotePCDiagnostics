// The typed app messages Admin (and its MCP tools) sends to RPCD over the relay: list, run, follow, stop and read checks, and turn checks on
// or off, without driving the Checks page. RemoteBlazorWebView's PeakSWC.RemoteWebView.AppMessages generator turns this interface into
// ChecksCommandsClient (the caller's side) and ChecksCommandsMessages.MapChecksCommands (the app's side).
//
// This file is the contract: Admin keeps an exact copy (RemoteWebViewAdmin AiTechnician/Commands/ChecksCommandsContract.cs). It uses only
// the BCL and the generator's attributes, so it compiles unchanged on both sides. Never change a message's request or reply in a way an
// older copy can't read: add optional fields, or add the message again under a new version (checks.run@2) and keep @1 working.
using System.Text.Json;
using System.Text.Json.Serialization;
using PeakSWC.RemoteWebView.AppMessages;

namespace RemotePCDiagnostics.Commands;

[AppMessageContract(typeof(ChecksCommandsJson))]
public interface IChecksCommands
{
    /// <summary>Every check Run all can run, with whether it is available on this PC and turned on, and the check profiles.</summary>
    [AppMessage("checks.list", 1)]
    Task<ChecksList> ListAsync(ListChecksRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Starts Run all (no ids, no profile, not quick), the given checks, a profile's available checks, or the Quick checks set's available
    /// checks (Quick true), as the Checks page does, and returns once the run has started. Outcome: checks_started, running (something was
    /// already running; nothing started), unknown_check, unknown_profile, invalid_argument (more than one of ids, a profile and Quick),
    /// nothing_to_run.
    /// </summary>
    [AppMessage("checks.run", 1)]
    Task<RunChecksReply> RunAsync(RunChecksRequest request, CancellationToken cancellationToken);

    /// <summary>The group run in progress (or the last one): each step's state, what is left, and whether a stress test is running.</summary>
    [AppMessage("checks.status", 1)]
    Task<ChecksStatus> StatusAsync(ChecksStatusRequest request, CancellationToken cancellationToken);

    /// <summary>Stops the running group run. Outcome: stopping, or not_running.</summary>
    [AppMessage("checks.stop", 1)]
    Task<StopChecksReply> StopAsync(StopChecksRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// A check's latest result in this session. Outcome: ok (finished), running (also while it waits its turn in a group run: state
    /// waiting), not_run, unknown_check. Report is the same JSON the check's
    /// page gives browser agents (area-report-data), when the check has one.
    /// </summary>
    [AppMessage("checks.result", 1)]
    Task<CheckResultReply> ResultAsync(CheckResultRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Turns checks on or off, as the Checks page's switches and Profile buttons do. Pass exactly one of Enable, Disable, Only, All, Profiles.
    /// Outcome: checks_set, profiles_set, busy (a run is going; nothing changed), unknown_profile, invalid_argument.
    /// </summary>
    [AppMessage("checks.set_enabled", 1)]
    Task<SetEnabledChecksReply> SetEnabledAsync(SetEnabledChecksRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Starts one check, as its "Run just this" button does (the person's ticks stay as they are), and returns once it has started; follow
    /// it with checks.result. Outcome: check_started (RunId: the new run), running (this check is already running: RunId;
    /// the app's own background read at launch is joined instead and answers as a new run would), busy (a group run,
    /// the stress suite or a stress test holds it; BlockedBy names the other Windows integrity scan when that is what holds it), unknown_check,
    /// unavailable (the check is on neither the Checks nor the Stress tests page, so it can't be run this way).
    /// </summary>
    [AppMessage("checks.run_one", 1)]
    Task<RunCheckReply> RunOneAsync(RunCheckRequest request, CancellationToken cancellationToken);

    /// <summary>What is running in the app now, wherever it was started: the same JSON every page carries for browser agents (activity-data).</summary>
    [AppMessage("checks.activity", 1)]
    Task<ActivityReply> ActivityAsync(ActivityRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Starts "Record the checks" with Admin's one-time upload link: turns the recorder on, runs Run all, and uploads the scrubbed
    /// recording. Follow with checks.record_state. Outcome: recording_started, running (a recording or check run is already going),
    /// record_unavailable (no recorder on this PC, e.g. simulated or replay), record_refused (bad link or refused; Message says why).
    /// </summary>
    [AppMessage("checks.record_start", 1)]
    Task<RecordStartReply> RecordStartAsync(RecordStartRequest request, CancellationToken cancellationToken);

    /// <summary>Where "Record the checks" is: idle, recording, uploading, uploaded or failed, with Seq, RecordingId and Message.</summary>
    [AppMessage("checks.record_state", 1)]
    Task<RecordStateReply> RecordStateAsync(RecordStateRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Cancels one running check or on-demand test (a long scan, the Cooling test, a drive self-test…), as its Cancel button does, without
    /// stopping anything else. RunId, when given, must be the run going now. Outcome: cancel_requested (follow with checks.result),
    /// not_running, run_not_found (another run of the check is going: RunId names it), cancel_unavailable (this check can't be cancelled
    /// while it runs), unknown_check.
    /// </summary>
    [AppMessage("checks.cancel_one", 1)]
    Task<CancelCheckReply> CancelOneAsync(CancelCheckRequest request, CancellationToken cancellationToken);
}

public static class ChecksOutcomes
{
    public const string Ok = "ok", ChecksStarted = "checks_started", Running = "running", NotRunning = "not_running", Stopping = "stopping",
        NotRun = "not_run", UnknownCheck = "unknown_check", UnknownProfile = "unknown_profile", InvalidArgument = "invalid_argument",
        NothingToRun = "nothing_to_run", ChecksSet = "checks_set", ProfilesSet = "profiles_set", Busy = "busy",
        CheckStarted = "check_started", Unavailable = "unavailable",
        RecordingStarted = "recording_started", RecordUnavailable = "record_unavailable", RecordRefused = "record_refused",
        CancelRequested = "cancel_requested", RunNotFound = "run_not_found", CancelUnavailable = "cancel_unavailable";
}

public sealed record ListChecksRequest;

/// <summary>Rows: the Checks page's list as browser agents read it (checks-list-data), with each check's latest run.</summary>
public sealed record ChecksList(IReadOnlyList<CheckChoiceInfo> Checks, IReadOnlyList<string> ActiveProfiles, IReadOnlyList<CheckProfileInfo> Profiles,
    IReadOnlyList<CheckRowInfo>? Rows = null);

/// <summary>
/// One row of the Checks page. Kind: check or on-demand. Scan: a long scan that can be cancelled. Start: run-one (its "Run just this") or
/// own-page (started from its own panel). State as <see cref="CheckStepState"/>. RunId and CompletedAt: the latest run (CompletedAt and
/// Summary, its message, once it finished).
/// </summary>
public sealed record CheckRowInfo(string Id, string Title, string Kind, bool Scan, string Start, string State, Guid? RunId = null,
    DateTimeOffset? CompletedAt = null, string? Summary = null);

/// <summary>One check. Available false: this PC lacks what it needs (Reason says why) and it can't be turned on. Quick: in the Quick checks set.</summary>
public sealed record CheckChoiceInfo(string Id, string Title, string Category, bool Available, bool Enabled, string? Reason = null, bool Quick = false);

public sealed record CheckProfileInfo(string Id, string Title, IReadOnlyList<string> CheckIds);

/// <summary>Quick: run the Quick checks set (the checks that usually finish in seconds; see CheckChoiceInfo.Quick).</summary>
public sealed record RunChecksRequest(IReadOnlyList<string>? CheckIds = null, string? Profile = null, bool? Quick = null);

/// <summary>Started: the steps the run will go through, in order. Unknown: ids that are not checks on this PC (nothing started).</summary>
public sealed record RunChecksReply(string Outcome, bool RunAll, IReadOnlyList<string> Started, IReadOnlyList<string>? Unknown = null, string? Message = null);

public sealed record ChecksStatusRequest;

/// <summary>
/// Running: a check group run is going (RunAll says whether it is Run all). Items: every step of the current or last run, with the memory
/// and storage scans that follow the checks. StressRunning: a stress test or the stress suite is going.
/// </summary>
public sealed record ChecksStatus(bool Running, bool RunAll, int Completed, int Total, string? Current, IReadOnlyList<string> Remaining,
    IReadOnlyList<CheckStepState> Items, bool StressRunning, string? Note = null);

/// <summary>State: notrun, running, passed, warning, critical, cancelled, couldnotrun, skipped, blocked (as the Checks rows).</summary>
public sealed record CheckStepState(string Id, string Title, string State, string? Message, int Step, int Total);

public sealed record StopChecksRequest;

public sealed record StopChecksReply(string Outcome);

public sealed record CheckResultRequest(string CheckId);

/// <summary>
/// State as in <see cref="CheckStepState"/>. Status: NotRun, Running, Ok, Warning, Error. Report: the check's area report as JSON (the page's
/// area-report-data), null when it has none. Instance: the device the result is for, when the check runs per device. Fields: the figures
/// the check's page gives browser agents as data-field values (DriveHealth: reported/healthy/warning/critical/unknown-drive-count and
/// total/free/used-storage-bytes; Sensors: cpu/gpu/storage/board-temperature-celsius, reported/spinning-fan-count; Crashes: crashes/hangs-30-days
/// and -7-days; Osquery: logical-processor-count, installed-memory (as the page shows it, "16 GB"), physical-drive-count), finished runs only.
/// Build: the app's build version (the page's data-rpcd-version).
/// </summary>
public sealed record CheckResultReply(string Outcome, string CheckId, string? Title = null, string? State = null, string? Status = null,
    string? Message = null, Guid? RunId = null, DateTimeOffset? CompletedAt = null, bool Cancelled = false, string? Instance = null,
    string? Report = null, IReadOnlyDictionary<string, string?>? Fields = null, string? Build = null, DateTimeOffset? StartedAt = null);

/// <summary>Exactly one of the five is set. Only: those stay on, every other available check goes off. Profiles: the complete set of profiles.</summary>
public sealed record SetEnabledChecksRequest(IReadOnlyList<string>? Enable = null, IReadOnlyList<string>? Disable = null,
    IReadOnlyList<string>? Only = null, bool? All = null, IReadOnlyList<string>? Profiles = null);

/// <summary>Unknown: ids that are not checks (or profiles). Unavailable: checks that can't be turned on here, with the reason.</summary>
public sealed record SetEnabledChecksReply(string Outcome, IReadOnlyList<CheckChoiceInfo> Checks, IReadOnlyList<string> ActiveProfiles,
    IReadOnlyList<string>? Unknown = null, IReadOnlyList<CheckChoiceInfo>? Unavailable = null, string? Message = null);

/// <summary>
/// Starts <paramref name="CheckId"/> and waits up to <paramref name="WaitMs"/> ms (1..25000) for it to finish.
/// When it finishes inside the wait, <see cref="RunCheckReply.Outcome"/> is <see cref="ChecksOutcomes.Ok"/> with
/// <see cref="RunCheckReply.Result"/> filled; otherwise <see cref="ChecksOutcomes.CheckStarted"/> while the check keeps running.
/// </summary>
public sealed record RunCheckRequest(string CheckId, int WaitMs)
{
    public const int MinWaitMs = 1;
    public const int MaxWaitMs = 25_000;
}

public sealed record RunCheckReply(string Outcome, string CheckId, Guid? RunId = null, string? BlockedBy = null, string? Message = null,
    CheckResultReply? Result = null, int? DurationMs = null);

/// <summary>RunId: the run to cancel (activeRunId); null cancels whatever run of the check is going.</summary>
public sealed record CancelCheckRequest(string CheckId, Guid? RunId = null);

public sealed record CancelCheckReply(string Outcome, string CheckId, Guid? RunId = null, string? Message = null);

public sealed record ActivityRequest;

/// <summary>Json: the activity-data JSON (checks, sequence, stressSuite, fix, workflow, benchmark).</summary>
public sealed record ActivityReply(string Json);

public sealed record RecordStartRequest(string UploadLink);

public sealed record RecordStartReply(string Outcome, string? Message = null);

public sealed record RecordStateRequest;

/// <summary>Outcome: ok (State is idle, recording, uploading, uploaded or failed), or record_unavailable.</summary>
public sealed record RecordStateReply(string Outcome, string? State = null, int Seq = 0, string? RecordingId = null, string? Message = null);

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(ListChecksRequest))]
[JsonSerializable(typeof(ChecksList))]
[JsonSerializable(typeof(RunChecksRequest))]
[JsonSerializable(typeof(RunChecksReply))]
[JsonSerializable(typeof(ChecksStatusRequest))]
[JsonSerializable(typeof(ChecksStatus))]
[JsonSerializable(typeof(StopChecksRequest))]
[JsonSerializable(typeof(StopChecksReply))]
[JsonSerializable(typeof(CheckResultRequest))]
[JsonSerializable(typeof(CheckResultReply))]
[JsonSerializable(typeof(SetEnabledChecksRequest))]
[JsonSerializable(typeof(SetEnabledChecksReply))]
[JsonSerializable(typeof(RunCheckRequest))]
[JsonSerializable(typeof(RunCheckReply))]
[JsonSerializable(typeof(ActivityRequest))]
[JsonSerializable(typeof(ActivityReply))]
[JsonSerializable(typeof(RecordStartRequest))]
[JsonSerializable(typeof(RecordStartReply))]
[JsonSerializable(typeof(RecordStateRequest))]
[JsonSerializable(typeof(RecordStateReply))]
[JsonSerializable(typeof(CancelCheckRequest))]
[JsonSerializable(typeof(CancelCheckReply))]
[JsonSerializable(typeof(CheckRowInfo))]
public sealed partial class ChecksCommandsJson : JsonSerializerContext;
