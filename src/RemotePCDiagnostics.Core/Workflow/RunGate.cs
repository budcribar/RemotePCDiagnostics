using RemotePCDiagnostics.Core.Localization;

namespace RemotePCDiagnostics.Core.Workflow;

/// <summary>The long runs that must not overlap: each one's Start is greyed out while another runs.</summary>
public enum RunKind { Checks, Stress, Qa, Workflow, Benchmark }

/// <summary>
/// One shared "something is running" answer for the Checks, Stress tests, QA, Benchmark and Service workflow Start buttons (and the Dashboard's
/// Refresh), so two runs never start at the same time. Read from the runners' own state, so nothing has to be registered or released.
/// </summary>
public static class RunGate
{
    /// <summary>
    /// Held by a portal message from its "is anything running?" check until its run is marked as started. Messages are handled side by
    /// side, so without it two of them (checks and a benchmark, say) could both find the PC free. Never held across an await.
    /// </summary>
    public static object StartLock { get; } = new();

    /// <summary>Why <paramref name="self"/> can't start now ("Checks need to stop or finish first."), or null when nothing else runs.</summary>
    public static string? BusyReason(RunKind self, ChecksScreenState? screen, DiagnosticsService diag, BenchQaRunner? qa, WorkflowService? flow,
        Benchmarks.BenchmarkService? bench = null)
    {
        if (self != RunKind.Checks && screen?.RunningGroup == CheckGroup.Checks) return CoreText.L("RunGate.ChecksBusy");
        if (self != RunKind.Stress && (screen?.RunningGroup == CheckGroup.Stress || diag.IsAnyStressRunning)) return CoreText.L("RunGate.StressBusy");
        if (self != RunKind.Qa && qa?.IsRunning == true) return CoreText.L("RunGate.QaBusy");
        if (self != RunKind.Workflow && flow is not null && (flow.Busy || flow.State.IsRunning)) return CoreText.L("RunGate.WorkflowBusy");
        if (self != RunKind.Benchmark && bench is not null && (bench.Running is not null || bench.Settling is not null || bench.RunningDeveloperAction || bench.ExperimentRunning))
            return CoreText.L("Bench.AlreadyRunning");
        return null;
    }

    public const string ChecksBusy = "Checks need to stop or finish first.";
    public const string StressBusy = "Stress tests need to stop or finish first.";
    public const string QaBusy = "The QA check needs to stop or finish first.";
    public const string WorkflowBusy = "The service workflow needs to stop or finish first.";
    public const string BenchmarkBusy = "A benchmark is already running.";
}
