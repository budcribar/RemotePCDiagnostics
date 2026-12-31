using System.Text.Json;
using System.Text.Json.Serialization;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>
/// Machine-readable state of the Service workflow page for browser agents (workflow-data): the stage, live progress, the fixes to
/// review with their stable IDs and whether each is ticked, their outcomes, and whether the run can start. Never holds sign-in
/// details: only whether the PC signs in by itself and whether an account and password have been typed.
/// </summary>
public static class WorkflowExport
{
    public const int SchemaVersion = 3;
    public const int MaxFixes = 200;
    public const int MaxLines = 50;

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>Sign-in readiness on the review screen; no names or passwords.</summary>
    /// <summary>Whether Windows signs back in by itself after the restarts (<paramref name="RestartSignOn"/> null = can't tell). No password is involved.</summary>
    public sealed record SignIn(bool Automatic, bool? RestartSignOn, bool CanStart);

    private static string? V(string? v) => AreaReportExport.Text(v, AreaReportExport.MaxValueLength);
    private static string? T(string? v) => AreaReportExport.Text(v, AreaReportExport.MaxTextLength);

    public static string ToJson(WorkflowState s, bool busy, bool waitingForRestart, string? status, string? message,
        IReadOnlyList<WorkflowCheckItem> checks, IReadOnlyCollection<string> openAreas, SignIn signIn, bool canChange = false, string? changeMessage = null, WorkflowSpeed? speed = null) =>
        JsonSerializer.Serialize(Build(s, busy, waitingForRestart, status, message, checks, openAreas, signIn, canChange, changeMessage, speed), Json);

    private static bool Finished(WorkflowState s) => s.Stage is WorkflowStage.Done or WorkflowStage.Cancelled or WorkflowStage.Failed;

    /// <summary>
    /// The client report, one entry per fix as the report box shows it, with the changes it made listed under it and the one action its
    /// button offers: <c>undo</c> (wf-fix-undo: puts back every change of the fix that can be put back) or <c>redo</c> (wf-fix-redo: runs
    /// the whole fix again once its changes were undone). The buttons carry <c>data-fix-id</c>, the same id as <c>fixId</c>, and
    /// <c>data-action</c> wf-fix-undo or wf-fix-redo. They sit in the fix's category, which starts folded: its summary is
    /// <c>[data-action="wf-report-area"][data-area-key]</c> with <c>areaKey</c>.
    /// </summary>
    public static IReadOnlyList<object> ReportFixes(WorkflowState s)
    {
        var areaOf = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in s.Fixes) areaOf.TryAdd(f.Id, string.IsNullOrWhiteSpace(f.Area) ? "Other" : f.GroupKey);
        var list = new List<object>();
        foreach (var o in s.Outcomes)
        {
            var lines = ReportItems.For(s, o);
            if (lines.Count == 0) continue;
            if (list.Count == MaxFixes) break;
            var action = ReportItems.ActionFor(s, o);
            list.Add(new
            {
                fixId = o.FixId,
                title = V(o.Title),
                areaKey = areaOf.GetValueOrDefault(o.FixId, "Other"),
                actions = action switch { FixAction.Undo => new[] { "undo" }, FixAction.Redo => ["redo"], _ => [] },
                changes = lines.Take(MaxLines).Select(i => new
                {
                    text = T(i.Text),
                    tag = i.Tag.ToString(),
                    label = ReportItems.Label(i.Tag, i.WasReinstall),
                    undoneAt = i.UndoneUtc?.ToString("O"),
                }).ToList(),
                moreChanges = lines.Count > MaxLines ? lines.Count - MaxLines : (int?)null,
            });
        }
        return list;
    }

    public static object Build(WorkflowState s, bool busy, bool waitingForRestart, string? status, string? message,
        IReadOnlyList<WorkflowCheckItem> checks, IReadOnlyCollection<string> openAreas, SignIn signIn, bool canChange = false, string? changeMessage = null, WorkflowSpeed? speed = null) => new
    {
        schema = SchemaVersion,
        stage = s.Stage.ToString(),
        running = s.IsRunning,
        busy,
        waitingForRestart,
        status = T(status),
        message = T(message),
        error = T(s.Error),
        // In the order they happen: the checks start, the review opens, the fixes start (startedAt), the run ends.
        checksStartedAt = s.Service?.StartedUtc.ToString("O"),
        startedAt = s.StartedUtc?.ToString("O"),
        reviewedAt = s.ReviewedUtc?.ToString("O"),
        finishedAt = s.FinishedUtc?.ToString("O"),
        restartRequestedAt = s.RestartRequestedUtc?.ToString("O"),
        restarts = s.Restarts.Count,
        checks = s.Stage == WorkflowStage.Checking ? BuildCheckItems(checks) : null,
        findings = s.Findings.Take(MaxLines).Select(T).OfType<string>().ToList(),
        recommendations = s.Recommendations.Take(MaxLines).Select(T).OfType<string>().ToList(),
        notOffered = s.NotOffered.Take(MaxLines).Select(T).OfType<string>().ToList(),
        approvedCount = s.Fixes.Count(f => s.IsApproved(f.Id)),
        fixes = BuildFixItems(s, openAreas),
        outcomes = BuildOutcomeItems(s),
        repairs = BuildRepairItems(s),
        signIn = s.Stage == WorkflowStage.Review
            ? new { automatic = signIn.Automatic, restartSignOn = signIn.RestartSignOn, canStart = signIn.CanStart }
            : null,
        reportSaved = s.ReportPath is not null ? true : (bool?)null,
        reportFixes = Finished(s) ? ReportFixes(s) : null,
        canChange = Finished(s) ? canChange : (bool?)null,
        changeMessage = T(changeMessage),
        speed = BuildSpeed(speed),
    };

    /// <summary>What the run's own benchmark passes measured: on the review the first one, once finished both and how they compare. Null without one.</summary>
    private static object? BuildSpeed(WorkflowSpeed? speed)
    {
        if (speed is not { Before: { } before }) return null;
        var after = speed.After;
        var comparison = after is null ? null : speed.Comparison;
        return new
        {
            beforeAt = before.TimeUtc.ToString("O"),
            afterAt = after?.TimeUtc.ToString("O"),
            overall = T(comparison?.OverallText),
            overallPercent = comparison?.OverallPercent,
            tests = Benchmarks.Benchmarks.All.Select(info => new
            {
                Info = info, Before = before.Get(info.Kind)?.Median, After = after?.Get(info.Kind)?.Median,
                Delta = comparison?.Deltas.FirstOrDefault(d => d.Info.Kind == info.Kind),
            }).Where(t => t.Before is not null || t.After is not null).Select(t => new
            {
                id = t.Info.Kind.ToString(),
                title = V(t.Info.Title),
                unit = t.Info.Unit,
                lowerIsBetter = t.Info.LowerIsBetter,
                before = t.Before,
                after = t.After,
                verdict = t.Delta?.Verdict.ToString().ToLowerInvariant(),
                change = T(t.Delta?.ChangeSummary),
            }).ToList(),
        };
    }

    private static object BuildCheckItems(IReadOnlyList<WorkflowCheckItem> checks) =>
        checks.Select(c => new
        {
            id = V(c.Id),
            title = V(c.Title),
            status = c.Status.ToString().ToLowerInvariant(),
            message = T(c.Message),
            step = c.HasProgress ? c.Step : (int?)null,
            total = c.HasProgress ? c.Total : (int?)null,
        }).ToList();

    private static object BuildFixItems(WorkflowState s, IReadOnlyCollection<string> openAreas) =>
        s.Fixes.Take(MaxFixes).Select(f => new
        {
            id = f.Id,
            title = V(f.Title),
            why = T(f.Why),
            area = V(f.Area),
            areaKey = f.GroupKey,
            areaOpen = openAreas.Contains(f.GroupKey),
            risk = f.Risk.ToString().ToLowerInvariant(),
            slow = f.Slow ? true : (bool?)null,
            defaultOn = f.DefaultOn,
            needsAdmin = f.NeedsAdmin ? true : (bool?)null,
            undo = f.Undo.ToString().ToLowerInvariant(),
            approved = s.IsApproved(f.Id),
        }).ToList();

    private static object BuildOutcomeItems(WorkflowState s) =>
        s.Outcomes.Take(MaxFixes).Select(o => new
        {
            fixId = o.FixId,
            title = V(o.Title),
            outcome = o.Skipped ? "skipped" : o.Success ? "succeeded" : "failed",
            message = T(o.Message),
        }).ToList();

    private static object BuildRepairItems(WorkflowState s) =>
        s.RepairFindings.Take(MaxLines).Select(r => new
        {
            id = V(r.Id),
            title = V(r.Title),
            level = r.Level.ToString().ToLowerInvariant(),
            summary = T(r.Summary),
            rebootRequired = r.RebootRequired ? true : (bool?)null,
            afterRestart = r.AfterRestart ? true : (bool?)null,
        }).ToList();
}
