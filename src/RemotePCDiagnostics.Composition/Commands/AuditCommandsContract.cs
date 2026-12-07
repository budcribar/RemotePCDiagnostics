// The typed app messages Admin (and its MCP tools) sends to RPCD for the security audit and for undoing RPCD's changes, without clicking
// the Security audit page or the History page's Undo changes panel. Admin keeps an exact copy (RemoteWebViewAdmin
// AiTechnician/Commands/AuditCommandsContract.cs). Like the checks contract it uses only the BCL and the generator's attributes. Never
// change a message in a way an older copy can't read: add optional fields, or add the message again under a new version and keep the
// old one answering.
using System.Text.Json;
using System.Text.Json.Serialization;
using PeakSWC.RemoteWebView.AppMessages;

namespace RemotePCDiagnostics.Commands;

[AppMessageContract(typeof(AuditCommandsJson))]
public interface IAuditCommands
{
    /// <summary>The security audit's state: running, its status and message, and once it finished the same JSON the page gives browser
    /// agents (audit-report-data: counts, findings that did not pass, profile).</summary>
    [AppMessage("audit.state", 1)]
    Task<AuditStateReply> StateAsync(AuditStateRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Starts the audit, as Start audit (or Run again) does; with RecheckFailed, re-checks only the settings that need attention, as
    /// Re-check does. Returns once it started (it runs for minutes). Outcome: audit_started, running (already going), busy (a stress run
    /// is going), nothing_to_recheck, unavailable (no audit on this PC).
    /// </summary>
    [AppMessage("audit.run", 1)]
    Task<AuditRunReply> RunAsync(AuditRunRequest request, CancellationToken cancellationToken);

    /// <summary>Cancels the running audit, as Cancel does. Outcome: stopping, not_running, unavailable.</summary>
    [AppMessage("audit.stop", 1)]
    Task<AuditStopReply> StopAsync(AuditStopRequest request, CancellationToken cancellationToken);

    /// <summary>The changes RPCD made: the same JSON the Undo changes panel gives browser agents (undo-data: pending, permanent, busy,
    /// resultSeq and the last undo's result). An undo started with changes.undo raises resultSeq when it finishes.</summary>
    [AppMessage("changes.state", 1)]
    Task<ChangesStateReply> ChangesAsync(ChangesStateRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Undoes one change (Id from changes.state's pending list) or, with All, every pending change, as Undo and Undo all do. Returns once
    /// the undo started; read changes.state until resultSeq goes up. Outcome: undo_started, busy (an undo is going), not_found (that
    /// change can't be undone now), nothing_to_undo, invalid_argument (neither or both of Id and All).
    /// </summary>
    [AppMessage("changes.undo", 1)]
    Task<ChangesUndoReply> UndoAsync(ChangesUndoRequest request, CancellationToken cancellationToken);
}

public static class AuditOutcomes
{
    public const string AuditStarted = "audit_started", Running = "running", Busy = "busy", NothingToRecheck = "nothing_to_recheck",
        Unavailable = "unavailable", Stopping = "stopping", NotRunning = "not_running", UndoStarted = "undo_started", NotFound = "not_found",
        NothingToUndo = "nothing_to_undo", InvalidArgument = "invalid_argument";
}

public sealed record AuditStateRequest;

/// <summary>Status: the result's status (NotRun, Running, Ok, Warning, Error...). Json: audit-report-data once an audit finished with a report.</summary>
public sealed record AuditStateReply(bool Running, string Status, string? Message = null, Guid? RunId = null, DateTimeOffset? Finished = null,
    string? Json = null);

public sealed record AuditRunRequest(bool RecheckFailed = false);

public sealed record AuditRunReply(string Outcome, Guid? RunId = null, string? Message = null);

public sealed record AuditStopRequest;

public sealed record AuditStopReply(string Outcome);

public sealed record ChangesStateRequest;

public sealed record ChangesStateReply(string Json);

public sealed record ChangesUndoRequest(string? Id = null, bool All = false);

public sealed record ChangesUndoReply(string Outcome, string? Message = null, string? Json = null);

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(AuditStateRequest))]
[JsonSerializable(typeof(AuditStateReply))]
[JsonSerializable(typeof(AuditRunRequest))]
[JsonSerializable(typeof(AuditRunReply))]
[JsonSerializable(typeof(AuditStopRequest))]
[JsonSerializable(typeof(AuditStopReply))]
[JsonSerializable(typeof(ChangesStateRequest))]
[JsonSerializable(typeof(ChangesStateReply))]
[JsonSerializable(typeof(ChangesUndoRequest))]
[JsonSerializable(typeof(ChangesUndoReply))]
public sealed partial class AuditCommandsJson : JsonSerializerContext;
