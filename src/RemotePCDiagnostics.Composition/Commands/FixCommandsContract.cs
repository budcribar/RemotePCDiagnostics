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
}

public static class FixOutcomes
{
    public const string FixStarted = "fix_started", FixRunning = "fix_running", FixNotOffered = "fix_not_offered", RunCheckFirst = "run_check_first",
        ChoiceRequired = "choice_required", ChoiceNotOffered = "choice_not_offered", ChoiceUnavailable = "choice_unavailable",
        ConsentRequired = "consent_required", NotAllowed = "not_allowed", FixFailed = "fix_failed", UnknownCheck = "unknown_check";
}

public sealed record ApplyFixRequest(string CheckId, string Kind, string Target, string? Choice = null, bool? Option = null, bool Consent = false);

/// <summary>Target: what the fix runs on (the choice and its option suffix, for a fix with choices). Title: the fix as History names it.</summary>
public sealed record ApplyFixReply(string Outcome, string? Target = null, string? Title = null, string? Message = null);

public sealed record FixStateRequest;

/// <summary>Json: the fix-data JSON (schema, running: kind, target, title, origin, startedAt, progress; last: outcome, message, restartNeeded, ...).</summary>
public sealed record FixStateReply(string Json);

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(ApplyFixRequest))]
[JsonSerializable(typeof(ApplyFixReply))]
[JsonSerializable(typeof(FixStateRequest))]
[JsonSerializable(typeof(FixStateReply))]
public sealed partial class FixCommandsJson : JsonSerializerContext;
