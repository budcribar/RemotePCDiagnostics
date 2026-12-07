using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Commands;

/// <summary>
/// The app's side of <see cref="IFixCommands"/>: finds the fix in the check's latest report as the page shows it (fixes this PC can't run
/// left out), checks it the way the confirmation dialog does, and runs it with <see cref="RemediationService.RunTrackedAsync"/>, so it
/// shows on the page (and in History) exactly as if the person had pressed Go.
/// </summary>
public sealed class FixCommands(
    DiagnosticsService diagnostics,
    ResultStore store,
    ChecksScreenState screen,
    RemediationService? remediation,
    Func<AreaReport?, AreaReport?>? offerableFixes = null) : IFixCommands
{
    public Task<ApplyFixReply> ApplyAsync(ApplyFixRequest request, CancellationToken cancellationToken)
    {
        var id = request.CheckId?.Trim() ?? "";
        var module = diagnostics.Modules.FirstOrDefault(m => string.Equals(m.Name, id, StringComparison.OrdinalIgnoreCase));
        if (module is null)
            return Reply(FixOutcomes.UnknownCheck, message: "No check has that id on this PC.");
        if (remediation is null)
            return Reply(FixOutcomes.NotAllowed, message: "Fixes can't run in this app.");
        var result = store.Get(module.Name);
        var kind = CheckRows.KindOf(result);
        if (kind is RowKind.NotRun or RowKind.Running || result.Report() is not AreaReport raw)
            return Reply(FixOutcomes.RunCheckFirst, message: "The check has no finished result to fix from. Run it first.");
        var report = offerableFixes is null ? raw : offerableFixes(raw);
        if (report is null || Find(report, request.Kind, request.Target ?? "") is not { } action)
            return Reply(FixOutcomes.FixNotOffered, message: "The check's latest result doesn't offer that fix.");

        // As the confirmation dialog: a choice from the list (its id becomes the target), the option box, the consent box.
        if (action.Choices is { } choices)
        {
            if (request.Choice is not { Length: > 0 } choiceId)
                return Reply(FixOutcomes.ChoiceRequired, message: choices.Count == 0 ? action.EmptyChoicesText : "Pick one of the fix's choices.");
            if (choices.FirstOrDefault(c => c.Id == choiceId) is not { } chosen)
                return Reply(FixOutcomes.ChoiceNotOffered, message: "The fix doesn't list that choice.");
            if (chosen.DisabledReason is { } why)
                return Reply(FixOutcomes.ChoiceUnavailable, message: why);
            action = action with
            {
                Target = action.TargetFor(chosen, request.Option ?? action.Option?.DefaultOn ?? false), TargetLabel = chosen.Label,
                Choices = null, Option = null,
            };
        }
        else if (request.Choice is { Length: > 0 })
            return Reply(FixOutcomes.ChoiceNotOffered, message: "This fix has no choices.");
        if (action.Consent is not null && !request.Consent)
            return Reply(FixOutcomes.ConsentRequired, message: action.Consent);

        var plan = remediation.Plan(action);
        if (!plan.Allowed)
            return Reply(FixOutcomes.NotAllowed, action.Target, plan.Title, plan.Warning ?? plan.WhatWillHappen);
        if (remediation.Running is { } other)
            return Reply(FixOutcomes.FixRunning, action.Target, plan.Title, $"{other.Title} is still running.");

        // RunTrackedAsync marks the fix running before its first await, so Running is set on return unless it refused at once.
        var run = remediation.RunTrackedAsync(action, module.Name);
        _ = run.ContinueWith(t => AfterFix(module, action, t), TaskScheduler.Default);
        if (run.IsCompleted && !run.IsFaulted && run.Result is { Success: false } refused)
            return Reply(FixOutcomes.FixFailed, action.Target, plan.Title, refused.Message);
        return Reply(FixOutcomes.FixStarted, action.Target, plan.Title);
    }

    /// <summary>After a fix that changed something succeeded, the check runs again quietly, as its page does (the integrity scans run again
    /// as "Run just this").</summary>
    private void AfterFix(IDiagnosticModule module, AreaAction action, Task<RemediationResult> run)
    {
        if (!run.IsCompletedSuccessfully || !run.Result.Success || RemediationService.IsReadOnly(action.Kind))
            return;
        var again = module is WindowsIntegrityModule ? screen.RunSingleAsync(module) : diagnostics.RefreshQuietlyAsync(module.Name);
        _ = again.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
    }

    public Task<FixStateReply> StateAsync(FixStateRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(new FixStateReply(AgentExports.FixState(remediation?.Running, remediation?.LastRun)));

    /// <summary>The action with this kind (its RemediationKind name) and target, on a card or on one of its rows.</summary>
    private static AreaAction? Find(AreaReport report, string? kind, string target) =>
        report.Cards.SelectMany(c => (c.Actions ?? []).Concat(c.Rows.SelectMany(r => r.Actions ?? [])))
            .FirstOrDefault(a => string.Equals(a.Kind.ToString(), kind?.Trim(), StringComparison.OrdinalIgnoreCase)
                && string.Equals(a.Target, target, StringComparison.OrdinalIgnoreCase));

    private static Task<ApplyFixReply> Reply(string outcome, string? target = null, string? title = null, string? message = null) =>
        Task.FromResult(new ApplyFixReply(outcome, target, title, message));
}
