// The typed app messages Admin (and its MCP tools) sends to RPCD for the service workflow and the QA certificate run, without clicking
// the Workflow or QA & branding pages. Admin keeps an exact copy (RemoteWebViewAdmin AiTechnician/Commands/WorkflowCommandsContract.cs).
// Like the checks contract it uses only the BCL and the generator's attributes. Never change a message in a way an older copy can't read:
// add optional fields, or add the message again under a new version and keep the old one answering.
using System.Text.Json;
using System.Text.Json.Serialization;
using PeakSWC.RemoteWebView.AppMessages;

namespace RemotePCDiagnostics.Commands;

[AppMessageContract(typeof(WorkflowCommandsJson))]
public interface IWorkflowCommands
{
    /// <summary>The Workflow page's state: the same JSON the page gives browser agents (workflow-data).</summary>
    [AppMessage("workflow.state", 1)]
    Task<WorkflowStateReply> StateAsync(WorkflowStateRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Does what one of the Workflow page's buttons does, and answers once RPCD has taken it on (a run, a scan or an undo carries on;
    /// follow it with workflow.state). Action:
    /// start_checks (StartOver drops a parked review or a finished run first): checks_started, checking, workflow_in_progress, busy;
    /// set_fixes (FixIds: exactly these ticked): fixes_set, unknown_fix, not_in_review;
    /// recommended (Select recommended): recommended_set, not_in_review;
    /// start (the unattended run: the PC restarts in 30 s): workflow_started, start_failed, not_in_review, busy;
    /// cancel: cancel_requested, not_running;
    /// publish (the hosted client report): published (Message is the link), publish_failed, publish_not_set_up, not_done;
    /// undo / redo (FixId, a report fix): change_started, unknown_fix, action_unavailable, busy, no_report.
    /// Any other action: invalid_argument.
    /// </summary>
    [AppMessage("workflow.act", 1)]
    Task<WorkflowActReply> ActAsync(WorkflowActRequest request, CancellationToken cancellationToken);

    /// <summary>The QA certificate run (QA &amp; branding page): whether it runs, its items and progress, and the certificate's items.</summary>
    [AppMessage("qa.state", 1)]
    Task<QaStateReply> QaStateAsync(QaStateRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Starts the QA certificate run with Items (null: the page's default items that need no one at the PC). Items that wait for a person
    /// (keyboard, display, pointer, charger, usb-port, video-output, ethernet) are refused remotely. Outcome: qa_started, running, busy
    /// (checks, stress or the workflow run), needs_person (Items names a guided item), unknown_item, unavailable.
    /// </summary>
    [AppMessage("qa.run", 1)]
    Task<QaRunReply> QaRunAsync(QaRunRequest request, CancellationToken cancellationToken);

    /// <summary>Stops the QA run, as its Stop button does. Outcome: stopping, not_running.</summary>
    [AppMessage("qa.stop", 1)]
    Task<QaStopReply> QaStopAsync(QaStopRequest request, CancellationToken cancellationToken);
}

public static class WorkflowOutcomes
{
    public const string ChecksStarted = "checks_started", Checking = "checking", InProgress = "workflow_in_progress", Busy = "busy",
        FixesSet = "fixes_set", UnknownFix = "unknown_fix", NotInReview = "not_in_review", RecommendedSet = "recommended_set",
        WorkflowStarted = "workflow_started", StartFailed = "start_failed", CancelRequested = "cancel_requested", NotRunning = "not_running",
        Published = "published", PublishFailed = "publish_failed", PublishNotSetUp = "publish_not_set_up", NotDone = "not_done",
        ChangeStarted = "change_started", ActionUnavailable = "action_unavailable", NoReport = "no_report", InvalidArgument = "invalid_argument",
        QaStarted = "qa_started", Running = "running", NeedsPerson = "needs_person", UnknownItem = "unknown_item", Unavailable = "unavailable",
        Stopping = "stopping", UnknownPreset = "unknown_preset";
}

public sealed record WorkflowStateRequest;

/// <summary>Json: the workflow-data JSON (stage, busy, status, checks, fixes, signIn, reportFixes, canChange, changeMessage, ...).</summary>
public sealed record WorkflowStateReply(string Json);

public sealed record WorkflowActRequest(string Action, IReadOnlyList<string>? FixIds = null, string? FixId = null, bool StartOver = false, string? Preset = null);

/// <summary>Json: the workflow-data JSON after the action.</summary>
public sealed record WorkflowActReply(string Outcome, string? Json = null, string? Message = null);

public sealed record QaStateRequest;

/// <summary>Items: what this run checks; Skipped: selected items that can't run on this PC now; WaitingFor: the guided item it waits on.
/// Certificate: the certificate's snapshot JSON (items and their results), once the run is not running.</summary>
public sealed record QaStateReply(bool Running, string? Status, int CompletedItems, IReadOnlyList<string> Items, IReadOnlyList<string> Skipped,
    string? WaitingFor = null, string? Certificate = null);

public sealed record QaRunRequest(IReadOnlyList<string>? Items = null, string? Stage = null, bool? CleanBoot = null);

public sealed record QaRunReply(string Outcome, IReadOnlyList<string> Items, IReadOnlyList<string>? Refused = null, string? Message = null);

public sealed record QaStopRequest;

public sealed record QaStopReply(string Outcome);

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(WorkflowStateRequest))]
[JsonSerializable(typeof(WorkflowStateReply))]
[JsonSerializable(typeof(WorkflowActRequest))]
[JsonSerializable(typeof(WorkflowActReply))]
[JsonSerializable(typeof(QaStateRequest))]
[JsonSerializable(typeof(QaStateReply))]
[JsonSerializable(typeof(QaRunRequest))]
[JsonSerializable(typeof(QaRunReply))]
[JsonSerializable(typeof(QaStopRequest))]
[JsonSerializable(typeof(QaStopReply))]
public sealed partial class WorkflowCommandsJson : JsonSerializerContext;
