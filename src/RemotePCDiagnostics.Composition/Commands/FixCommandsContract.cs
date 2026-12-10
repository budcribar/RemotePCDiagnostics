// The typed app messages Admin (and its MCP tools) sends to RPCD to run the fixes a check's report offers, without opening the fix's
// confirmation dialog on the page. Admin keeps an exact copy (RemoteWebViewAdmin AiTechnician/Commands/FixCommandsContract.cs). Like the
// checks contract it uses only the BCL and the generator's attributes. Never change a message in a way an older copy can't read: add
// optional fields, or add the message again under a new version and keep the old one answering.
using System.Text.Json;
using System.Text.Json.Serialization;
using PeakSWC.RemoteWebView.AppMessages;

namespace RemotePCDiagnostics.Commands;

[AppMessageContract(typeof(FixCommandsJson))]
public interface IFixCommands
{
    /// <summary>
    /// Starts a fix the check's latest report offers (Kind and Target as the report's actions list them), as its confirmation dialog's Go
    /// does, and returns once it has started; follow it with fixes.state. A fix with choices needs Choice (a choice id the action lists;
    /// Option ticks or clears its option box, null keeps the default); a fix with a consent box needs Consent true. When it succeeds the
    /// check runs again quietly, as on the page. Outcome: fix_started, fix_running (another fix is running; nothing started),
    /// unknown_check, run_check_first (the check has no finished result), fix_not_offered, choice_required, choice_not_offered,
    /// choice_unavailable, consent_required, not_allowed (RPCD won't run it here: Message says why), fix_failed (it ended at once).
    /// </summary>
    [AppMessage("fixes.apply", 1)]
    Task<ApplyFixReply> ApplyAsync(ApplyFixRequest request, CancellationToken cancellationToken);

    /// <summary>The fix running now and the last one that ended: the same JSON the check pages give browser agents (fix-data).</summary>
    [AppMessage("fixes.state", 1)]
    Task<FixStateReply> StateAsync(FixStateRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// The suggestion panel of ResourceHogs (Ways to use less memory) or DriveHealth (Caches and leftovers): the same JSON the page gives
    /// browser agents (mem-suggest-data, storage-cleanup-data). Like opening the page, it starts the memory scan when none ran yet.
    /// Outcome: ok, unknown_check (not one of the two).
    /// </summary>
    [AppMessage("fixes.suggestions", 1)]
    Task<SuggestionsReply> SuggestionsAsync(SuggestionsRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Runs one button of a suggestion panel, as the page does once confirmed: Kind is the suggestion action's type (CloseApp,
    /// DisableStartup, ...), CleanStorage, ForceCloseApp, UndoSuggestion, or MeasureStorageCleanup (measures caches and leftovers;
    /// Target empty); Target is the suggestion id. Returns once it has started; follow it with fixes.suggestions (busy, last).
    /// Outcome: started, busy (another change or scan is running), unknown_check, not_offered.
    /// </summary>
    [AppMessage("fixes.suggestion", 1)]
    Task<SuggestionReply> SuggestionAsync(SuggestionRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Starts, stops or restarts a Windows service from the Services check's latest result (Service is its name, Action start, stop or
    /// restart), as the row's button does once confirmed, and returns when Windows has done it (or it timed out). The same rules as the
    /// page: protected services, drivers and this app's own parts are never stopped. Outcome: ok (Status is the service's new state),
    /// fix_failed (Message says why), not_allowed, run_check_first (Services has no finished result), unknown_service, busy (another
    /// service action is running), invalid_argument (Action isn't start, stop or restart).
    /// </summary>
    [AppMessage("fixes.service", 1)]
    Task<ServiceActionReply> ServiceAsync(ServiceActionRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Marks one row of a card (ReviewId) or every row of it (ReviewId null) as reviewed, or puts reviewed rows back (Reviewed false),
    /// then refreshes the check quietly and returns the updated area-report-data JSON. Outcome: reviewed, unreviewed, unknown_check,
    /// run_check_first, not_reviewable, card_not_found, row_not_found.
    /// </summary>
    [AppMessage("fixes.review", 1)]
    Task<MarkReviewedReply> ReviewAsync(MarkReviewedRequest request, CancellationToken cancellationToken);
    /// <summary>
    /// Schedules a 60-second clean PC reboot (Cancel=false, with post-reboot auto-resume) or cancels an active scheduled reboot (Cancel=true).
    /// Works on both Windows and Linux. Outcome: restart_requested, cancelled, fix_running, not_allowed, fix_failed.
    /// </summary>
    [AppMessage("fixes.reboot", 1)]
    Task<RebootReply> RebootAsync(RebootRequest request, CancellationToken cancellationToken);
}

public static class FixOutcomes
{
    public const string FixStarted = "fix_started", FixRunning = "fix_running", FixNotOffered = "fix_not_offered", RunCheckFirst = "run_check_first",
        ChoiceRequired = "choice_required", ChoiceNotOffered = "choice_not_offered", ChoiceUnavailable = "choice_unavailable",
        ConsentRequired = "consent_required", NotAllowed = "not_allowed", FixFailed = "fix_failed", UnknownCheck = "unknown_check",
        Ok = "ok", Started = "started", Busy = "busy", NotOffered = "not_offered",
        UnknownService = "unknown_service", InvalidArgument = "invalid_argument",
        Reviewed = "reviewed", Unreviewed = "unreviewed", NotReviewable = "not_reviewable", CardNotFound = "card_not_found", RowNotFound = "row_not_found",
        RestartRequested = "restart_requested", Cancelled = "cancelled";
}

public sealed record ApplyFixRequest(string CheckId, string Kind, string Target, string? Choice = null, bool? Option = null, bool Consent = false);

/// <summary>Target: what the fix runs on (the choice and its option suffix, for a fix with choices). Title: the fix as History names it.</summary>
public sealed record ApplyFixReply(string Outcome, string? Target = null, string? Title = null, string? Message = null);

public sealed record FixStateRequest;

/// <summary>Json: the fix-data JSON (schema, running: kind, target, title, origin, startedAt, progress; last: outcome, message, restartNeeded, ...).</summary>
public sealed record FixStateReply(string Json);

public sealed record SuggestionsRequest(string CheckId);

/// <summary>Json: the panel's JSON (suggestions with their actions, busy, scanning, last, ...); null with unknown_check.</summary>
public sealed record SuggestionsReply(string Outcome, string? Json = null);

public sealed record SuggestionRequest(string CheckId, string Kind, string Target);

public sealed record SuggestionReply(string Outcome, string? Message = null);

public sealed record ServiceActionRequest(string Service, string Action);

/// <summary>Status: the service's state afterwards as the Services rows word it (Running, Stopped, ...). Title: e.g. "Restart Print Spooler".</summary>
public sealed record ServiceActionReply(string Outcome, string? Service = null, string? Title = null, string? Status = null, string? Message = null);

public sealed record MarkReviewedRequest(string CheckId, string CardId, string? ReviewId, bool Reviewed);

/// <summary>Report: the check's area-report-data JSON (updated after the quiet refresh on reviewed/unreviewed, or the current report on error).</summary>
public sealed record MarkReviewedReply(string Outcome, string? Report = null, string? Message = null);

public sealed record RebootRequest(bool Cancel = false, string? Reason = null);

public sealed record RebootReply(string Outcome, string? Message = null);

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(ApplyFixRequest))]
[JsonSerializable(typeof(ApplyFixReply))]
[JsonSerializable(typeof(FixStateRequest))]
[JsonSerializable(typeof(FixStateReply))]
[JsonSerializable(typeof(SuggestionsRequest))]
[JsonSerializable(typeof(SuggestionsReply))]
[JsonSerializable(typeof(SuggestionRequest))]
[JsonSerializable(typeof(SuggestionReply))]
[JsonSerializable(typeof(ServiceActionRequest))]
[JsonSerializable(typeof(ServiceActionReply))]
[JsonSerializable(typeof(MarkReviewedRequest))]
[JsonSerializable(typeof(MarkReviewedReply))]
[JsonSerializable(typeof(RebootRequest))]
[JsonSerializable(typeof(RebootReply))]
public sealed partial class FixCommandsJson : JsonSerializerContext;
