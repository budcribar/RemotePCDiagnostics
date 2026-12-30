using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Security;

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
    Func<AreaReport?, AreaReport?>? offerableFixes = null,
    MemorySuggestionService? suggestions = null,
    ServiceActionService? serviceActions = null,
    Action<IReadOnlyList<string>, bool>? setReview = null) : IFixCommands
{
    private readonly SemaphoreSlim _serviceGate = new(1, 1);

    public const string MeasureStorageKind = "MeasureStorageCleanup", CleanStorageKind = "CleanStorage", UndoKind = "UndoSuggestion";
    public Task<ApplyFixReply> ApplyAsync(ApplyFixRequest request, CancellationToken cancellationToken)
    {
        var id = request.CheckId?.Trim() ?? "";
        var module = diagnostics.Modules.FirstOrDefault(m => string.Equals(m.Name, id, StringComparison.OrdinalIgnoreCase));
        if (module is null)
            return Reply(FixOutcomes.UnknownCheck, message: HiddenChecks.Why(diagnostics, id));
        if (remediation is null)
            return Reply(FixOutcomes.NotAllowed, message: "Fixes can't run in this app.");
        var result = store.Get(module.Name);
        var kind = CheckRows.KindOf(result);
        var raw = result.Report() switch
        {
            AreaReport area => area,
            SecurityAuditReport audit => SecurityAuditFixes.ToAreaReport(audit),
            WindowsIntegrityResults integrity => integrity.ToAreaReport(result),
            _ => null,
        };
        if (kind is RowKind.NotRun or RowKind.Running || raw is null)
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
            return Reply(FixOutcomes.NotAllowed, action.Target, plan.Title, WhyNotAllowed(plan));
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
        var isVendorDriverFix = action.Kind is RemediationKind.ReinstallVendorDriver or RemediationKind.InstallAllVendorDrivers;
        if (!run.IsCompletedSuccessfully || (!run.Result.Success && run.Result.UpdatesInstalled <= 0 && !isVendorDriverFix) || RemediationService.IsReadOnly(action.Kind))
            return;
        if (module is SecurityAuditModule audit && store.Get(module.Name).Payload is SecurityAuditReport { NeedsAttention.Count: > 0 } rep)
            audit.RecheckOnNextRun(rep.NeedsAttention.Select(f => f.Id));
        var again = module is WindowsIntegrityModule or IWindowsIntegrityOrchestrator ? screen.RunSingleAsync(module) : diagnostics.RefreshQuietlyAsync(module.Name);
        _ = again.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
    }

    public Task<FixStateReply> StateAsync(FixStateRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(new FixStateReply(AgentExports.FixState(remediation?.Running, remediation?.LastRun)));

    public Task<SuggestionsReply> SuggestionsAsync(SuggestionsRequest request, CancellationToken cancellationToken)
    {
        if (suggestions is null || PanelOf(request.CheckId) is not { } panel)
            return Task.FromResult(new SuggestionsReply(FixOutcomes.UnknownCheck));
        if (panel == ModuleSlugs.ResourceHogs)
        {
            // As the panel does when it opens: the first look scans memory.
            if (suggestions.Snapshot is null && !suggestions.Scanning)
                Forget(suggestions.ScanAsync());
            return Task.FromResult(new SuggestionsReply(FixOutcomes.Ok, AgentExports.MemorySuggestions(suggestions)));
        }
        return Task.FromResult(new SuggestionsReply(FixOutcomes.Ok, AgentExports.StorageCleanup(suggestions)));
    }

    public Task<SuggestionReply> SuggestionAsync(SuggestionRequest request, CancellationToken cancellationToken)
    {
        if (suggestions is null || PanelOf(request.CheckId) is not { } panel)
            return Done(FixOutcomes.UnknownCheck, "Only ResourceHogs and DriveHealth have suggestion panels.");
        var kind = request.Kind?.Trim() ?? "";
        var target = request.Target ?? "";
        if (suggestions.Busy is not null || suggestions.Scanning || suggestions.ScanningStorage)
            return Done(FixOutcomes.Busy, "Another change or scan is still running.");

        if (panel == ModuleSlugs.DriveHealth)
        {
            if (Is(kind, MeasureStorageKind))
                return Start(suggestions.ScanStorageAsync(refresh: suggestions.StorageScanned));
            if (Is(kind, CleanStorageKind) && suggestions.StorageSuggestions.FirstOrDefault(s => Is(s.Id, target)) is { Actions.Count: > 0 } item)
                return Start(suggestions.ApplyAsync(item, item.Actions[0]));
            return Done(FixOutcomes.NotOffered, "The Caches and leftovers panel doesn't offer that.");
        }

        if (Is(kind, UndoKind))
            return suggestions.UndoFor(target) is { } undo ? Start(suggestions.UndoAsync(undo)) : Done(FixOutcomes.NotOffered, "Nothing to undo for that suggestion.");
        if (suggestions.Suggestions.FirstOrDefault(s => Is(s.Id, target)) is not { } suggestion)
            return Done(FixOutcomes.NotOffered, "No memory suggestion has that id.");
        if (Is(kind, nameof(MemoryActionType.ForceCloseApp)))
        {
            // Offered only after Close app couldn't close it, as the page's Force close button.
            if (suggestions.ResultFor(suggestion.Id)?.CanForceClose == true && suggestion.Actions.FirstOrDefault(a => a.Type == MemoryActionType.CloseApp) is { } close)
                return Start(suggestions.ApplyAsync(suggestion, new MemoryAction(MemoryActionType.ForceCloseApp, close.Target, "Force close")));
            return Done(FixOutcomes.NotOffered, "Force close is offered only after Close app couldn't close it.");
        }
        return suggestion.Actions.FirstOrDefault(a => Is(a.Type.ToString(), kind)) is { } action
            ? Start(suggestions.ApplyAsync(suggestion, action))
            : Done(FixOutcomes.NotOffered, "The suggestion doesn't offer that action.");
    }

    public async Task<ServiceActionReply> ServiceAsync(ServiceActionRequest request, CancellationToken cancellationToken)
    {
        if (!Enum.TryParse<ServiceAction>(request.Action?.Trim(), ignoreCase: true, out var action) || !Enum.IsDefined(action))
            return new(FixOutcomes.InvalidArgument, Message: "Action must be start, stop or restart.");
        var module = diagnostics.Modules.FirstOrDefault(m => Is(m.Name, ModuleSlugs.Services));
        if (module?.Feature<IServiceRows>() is not { } rows || serviceActions is null)
            return new(FixOutcomes.NotAllowed, Message: "Services can't be changed in this app.");
        if (CheckRows.KindOf(store.Get(module.Name)) is RowKind.NotRun or RowKind.Running)
            return new(FixOutcomes.RunCheckFirst, Message: "The Services check has no finished result. Run it first.");
        var name = request.Service?.Trim() ?? "";
        if (!rows.Latest.TryGetValue(name, out var service))
            return new(FixOutcomes.UnknownService, Message: "The Services check's latest result has no service by that name.");
        var plan = serviceActions.Plan(service, action);
        if (!plan.Allowed)
            return new(FixOutcomes.NotAllowed, service.Name, plan.Title.TrimEnd('?'), Message: plan.Warning);
        if (!await _serviceGate.WaitAsync(0, cancellationToken).ConfigureAwait(false))
            return new(FixOutcomes.Busy, service.Name, Message: "Another service action is still running.");
        try
        {
            // ExecuteAsync checks the live state again, records History and the recent list, and times out on its own.
            var result = await Task.Run(() => serviceActions.ExecuteAsync(service, action, CancellationToken.None), CancellationToken.None).ConfigureAwait(false);
            var status = ServiceActionService.StatusText(result.NewState);
            return new(result.Success ? FixOutcomes.Ok : FixOutcomes.FixFailed, service.Name, plan.Title.TrimEnd('?'),
                status.Length > 0 ? status : null, result.Message);
        }
        finally { _serviceGate.Release(); }
    }

    public async Task<MarkReviewedReply> ReviewAsync(MarkReviewedRequest request, CancellationToken cancellationToken)
    {
        var id = request.CheckId?.Trim() ?? "";
        var module = diagnostics.Modules.FirstOrDefault(m => string.Equals(m.Name, id, StringComparison.OrdinalIgnoreCase));
        if (module is null)
            return new(FixOutcomes.UnknownCheck, Message: HiddenChecks.Why(diagnostics, id));
        var result = store.Get(module.Name);
        if (CheckRows.KindOf(result) is RowKind.NotRun or RowKind.Running || result.Report() is not AreaReport raw)
            return new(FixOutcomes.RunCheckFirst, Message: "The check has no finished result. Run it first.");
        var report = offerableFixes is null ? raw : offerableFixes(raw);
        if (report is null)
            return new(FixOutcomes.RunCheckFirst, Message: "The check has no finished result. Run it first.");

        var reportJson = AreaReportExport.ToJson(report);
        var hasReviewable = report.Cards.Any(c => c.Rows.Any(r => AreaReportExport.ReviewId(r) is not null))
            || (report.ReviewedCards?.Any(c => c.Rows.Any(r => AreaReportExport.ReviewId(r) is not null)) ?? false);
        if (!hasReviewable)
            return new(FixOutcomes.NotReviewable, reportJson, "This check has no rows that can be marked as reviewed.");

        var cardId = request.CardId?.Trim() ?? "";
        var card = report.Cards.FirstOrDefault(c => c.Id == cardId);
        if (card is null)
            return new(FixOutcomes.CardNotFound, reportJson, $"No card '{cardId}' on {module.Name}.");

        var reviewedCard = report.ReviewedCards?.FirstOrDefault(c => c.Id == cardId);
        var source = (request.Reviewed ? card.Rows : reviewedCard?.Rows ?? [])
            .Where(r => AreaReportExport.ReviewId(r) is not null)
            .ToList();
        var reviewId = string.IsNullOrWhiteSpace(request.ReviewId) ? null : request.ReviewId.Trim().ToLowerInvariant();
        var matched = reviewId is null
            ? source
            : source.Where(r => AreaReportExport.ReviewId(r) == reviewId).ToList();
        if (matched.Count == 0)
            return new(FixOutcomes.RowNotFound, reportJson,
                request.Reviewed
                    ? "No such row needs review on that card. It may be reviewed already (see reviewedRows)."
                    : "No such reviewed row on that card.");

        var keys = matched.SelectMany(r => r.ReviewKeys!).Distinct().ToList();
        (setReview ?? EventReviews.Set)(keys, request.Reviewed);
        await diagnostics.RefreshQuietlyAsync(module.Name, cancellationToken).ConfigureAwait(false);

        var refreshed = store.Get(module.Name).Report() as AreaReport;
        var updated = refreshed is null ? report : (offerableFixes is null ? refreshed : offerableFixes(refreshed) ?? refreshed);
        return new(request.Reviewed ? FixOutcomes.Reviewed : FixOutcomes.Unreviewed, AreaReportExport.ToJson(updated));
    }

    public async Task<RebootReply> RebootAsync(RebootRequest request, CancellationToken cancellationToken)
    {
        if (remediation is null)
            return new(FixOutcomes.NotAllowed, "Fixes can't run in this app.");

        var action = request.Cancel
            ? new AreaAction(RemediationKind.CancelScheduledRestart, "Cancel scheduled restart")
            : new AreaAction(RemediationKind.ScheduleCleanRestart, "Reboot PC", "",
                string.IsNullOrWhiteSpace(request.Reason) ? "PC reboot" : request.Reason.Trim());

        var plan = remediation.Plan(action);
        if (!plan.Allowed)
            return new(FixOutcomes.NotAllowed, plan.Warning ?? plan.WhatWillHappen);
        if (remediation.Running is { } other)
            return new(FixOutcomes.FixRunning, $"{other.Title} is still running.");

        var res = await remediation.RunTrackedAsync(action, "Mcp").ConfigureAwait(false);
        if (!res.Success)
            return new(FixOutcomes.FixFailed, res.Message);
        return new(request.Cancel ? FixOutcomes.Cancelled : FixOutcomes.RestartRequested, res.Message);
    }

    /// <summary>Why RPCD won't run a fix. A refused delete has its reason in WhatItIs ("… no longer exists.") and only its effect in Warning.</summary>
    internal static string WhyNotAllowed(RemediationPlan plan) =>
        plan.WhatWillHappen.Length == 0 ? $"{plan.WhatItIs} {plan.Warning}".Trim() : plan.Warning ?? plan.WhatWillHappen;

    private static string? PanelOf(string? checkId) =>
        Is(checkId?.Trim(), ModuleSlugs.ResourceHogs) ? ModuleSlugs.ResourceHogs : Is(checkId?.Trim(), ModuleSlugs.DriveHealth) ? ModuleSlugs.DriveHealth : null;

    private static bool Is(string? a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    private static Task<SuggestionReply> Start(Task run)
    {
        Forget(run);
        return Done(FixOutcomes.Started);
    }

    private static void Forget(Task run) => _ = run.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);

    private static Task<SuggestionReply> Done(string outcome, string? message = null) => Task.FromResult(new SuggestionReply(outcome, message));

    /// <summary>The action with this kind (its RemediationKind name) and target, on a card or on one of its rows.</summary>
    private static AreaAction? Find(AreaReport report, string? kind, string target) =>
        report.Cards.SelectMany(c => (c.Actions ?? []).Concat(c.Rows.SelectMany(r => r.Actions ?? [])))
            .FirstOrDefault(a => string.Equals(a.Kind.ToString(), kind?.Trim(), StringComparison.OrdinalIgnoreCase)
                && string.Equals(a.Target, target, StringComparison.OrdinalIgnoreCase));

    private static Task<ApplyFixReply> Reply(string outcome, string? target = null, string? title = null, string? message = null) =>
        Task.FromResult(new ApplyFixReply(outcome, target, title, message));
}
