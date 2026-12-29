using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Commands;

/// <summary>
/// The app's side of <see cref="IAuditCommands"/>: the Security audit page's Start, Re-check and Cancel over <see cref="DiagnosticsService"/>,
/// and the Undo changes panel's Undo and Undo all over <see cref="UndoService"/> (same journal, same actor as a click).
/// </summary>
public sealed class AuditCommands(DiagnosticsService diagnostics, ResultStore store, IChangeJournal? journal = null, UndoService? undo = null,
    ISessionContext? session = null) : IAuditCommands
{
    private readonly object _gate = new();
    private bool _undoing;
    private int _resultSeq;
    private UndoAllResult? _all;
    private UndoItemResult? _one;

    private IDiagnosticModule? Audit =>
        diagnostics.Modules.FirstOrDefault(m => string.Equals(m.Name, SecurityAuditModule.ModuleName, StringComparison.OrdinalIgnoreCase));

    private Guid? RunIdOf(string name) =>
        diagnostics.RunningModules.FirstOrDefault(run => string.Equals(run.ModuleName, name, StringComparison.OrdinalIgnoreCase)).RunId;

    public Task<AuditStateReply> StateAsync(AuditStateRequest request, CancellationToken cancellationToken)
    {
        if (Audit is not { } m)
            return Task.FromResult(new AuditStateReply(false, nameof(DiagnosticStatus.NotRun), "There is no security audit on this PC."));
        var r = store.Get(m.Name);
        var running = diagnostics.IsRunning(m.Name) || r.Status == DiagnosticStatus.Running;
        var report = !running ? r.Payload as SecurityAuditReport : null;
        return Task.FromResult(new AuditStateReply(running, r.Status.ToString(), r.Message, running ? RunIdOf(m.Name) ?? r.RunId : r.RunId,
            running || r.Status == DiagnosticStatus.NotRun ? null : r.Timestamp, report is null ? null : AgentExports.Audit(report)));
    }

    public Task<AuditRunReply> RunAsync(AuditRunRequest request, CancellationToken cancellationToken)
    {
        if (Audit is not { } m)
            return Task.FromResult(new AuditRunReply(AuditOutcomes.Unavailable, Message: "There is no security audit on this PC."));
        // One start at a time: a re-check's settings are for the run it starts, not for a whole audit that came in just before it.
        lock (Core.Workflow.RunGate.StartLock) return Start(m, request);
    }

    private Task<AuditRunReply> Start(IDiagnosticModule m, AuditRunRequest request)
    {
        if (diagnostics.IsRunning(m.Name))
            return Task.FromResult(new AuditRunReply(AuditOutcomes.Running, RunIdOf(m.Name), "The audit is already running."));
        if (diagnostics.IsStressSuiteRunning)
            return Task.FromResult(new AuditRunReply(AuditOutcomes.Busy, Message: "A stress run is going; the audit wasn't started."));
        if (request.RecheckFailed)
        {
            // As Re-check: only the settings that need attention, and only when there are few enough to name.
            if (store.Get(m.Name).Payload is not SecurityAuditReport { NeedsAttention.Count: > 0 } report || m is not SecurityAuditModule audit)
                return Task.FromResult(new AuditRunReply(AuditOutcomes.NothingToRecheck, Message: "No setting needs attention, so there is nothing to re-check."));
            if (report.NeedsAttention.Count > SecurityAuditModule.MaxRecheckIds)
                return Task.FromResult(new AuditRunReply(AuditOutcomes.NothingToRecheck,
                    Message: $"More than {SecurityAuditModule.MaxRecheckIds} settings need attention: run the whole audit instead."));
            audit.RecheckOnNextRun(report.NeedsAttention.Select(f => f.Id));
        }
        var task = diagnostics.RunAsync(m.Name);
        _ = task.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
        return Task.FromResult(new AuditRunReply(AuditOutcomes.AuditStarted, RunIdOf(m.Name) ?? store.Get(m.Name).RunId));
    }

    public Task<AuditStopReply> StopAsync(AuditStopRequest request, CancellationToken cancellationToken)
    {
        if (Audit is not { } m)
            return Task.FromResult(new AuditStopReply(AuditOutcomes.Unavailable));
        if (!diagnostics.IsRunning(m.Name))
            return Task.FromResult(new AuditStopReply(AuditOutcomes.NotRunning));
        if (m is OnDemandModuleBase onDemand) onDemand.Cancel();
        else if (m is IUserModeModule outOfProcess) outOfProcess.Stop();
        return Task.FromResult(new AuditStopReply(AuditOutcomes.Stopping));
    }

    private string ChangesJson()
    {
        var all = (journal?.All ?? []).OrderByDescending(c => c.TimeUtc).ToList();
        lock (_gate)
            return AgentExports.Undo(journal?.IsLoaded ?? false, all.Where(c => Undoability.Of(c) != UndoSupport.None).ToList(),
                all.Where(c => Undoability.Of(c) == UndoSupport.None).ToList(), _undoing, _resultSeq, _all, _one);
    }

    public Task<ChangesStateReply> ChangesAsync(ChangesStateRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(new ChangesStateReply(ChangesJson()));

    public Task<ChangesUndoReply> UndoAsync(ChangesUndoRequest request, CancellationToken cancellationToken)
    {
        var hasId = !string.IsNullOrWhiteSpace(request.Id);
        if (hasId == request.All)
            return Reply(AuditOutcomes.InvalidArgument, "Pass either id or all, not both.");
        if (journal is null || undo is null)
            return Reply(AuditOutcomes.NothingToUndo, "Changes can't be undone in this app.");
        var pending = journal.All.Where(c => Undoability.Of(c) != UndoSupport.None).ToList();
        ChangeRecord? one = null;
        if (hasId)
        {
            one = pending.FirstOrDefault(c => string.Equals(c.Id.ToString(), request.Id!.Trim(), StringComparison.OrdinalIgnoreCase));
            if (one is null)
                return Reply(AuditOutcomes.NotFound, "No change with that id can be undone now. Read changes.state for the current ids.");
        }
        else if (pending.Count == 0)
            return Reply(AuditOutcomes.NothingToUndo, "There is nothing to undo.");
        lock (_gate)
        {
            if (_undoing)
                return Reply(AuditOutcomes.Busy, "An undo is already going.");
            _undoing = true;
        }
        var actor = ServiceActor.From(session);
        _ = Task.Run(async () =>
        {
            UndoAllResult? all = null;
            UndoItemResult? item = null;
            try
            {
                if (one is not null)
                    item = await undo.UndoChangeAsync(one.Id, actor).ConfigureAwait(false) ?? new UndoItemResult(one, false, "It was already undone.");
                else
                    all = await undo.UndoAllAsync(actor).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                item = one is null ? null : new UndoItemResult(one, false, ex.Message);
            }
            finally
            {
                lock (_gate) { _all = all; _one = item; _undoing = false; _resultSeq++; }
            }
        });
        return Reply(AuditOutcomes.UndoStarted);
    }

    private Task<ChangesUndoReply> Reply(string outcome, string? message = null) =>
        Task.FromResult(new ChangesUndoReply(outcome, message, ChangesJson()));
}
