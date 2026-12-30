using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;

namespace RemotePCDiagnostics.UI;

/// <summary>
/// Everything running in the app at one moment, wherever it was started: what activity-data (on every page) and the checks.activity
/// app message both report, so a browser agent and Admin's typed commands always see the same thing.
/// </summary>
public static class AppActivity
{
    public static AgentExports.ActivitySnapshot Snapshot(DiagnosticsService diagnostics, ChecksScreenState screen, BenchmarkService bench, AppServices app)
    {
        var checks = diagnostics.RunningModules.Select(run => new AgentExports.RunningCheck(run.ModuleName,
            diagnostics.Modules.FirstOrDefault(m => string.Equals(m.Name, run.ModuleName, StringComparison.OrdinalIgnoreCase))?.DisplayName ?? run.ModuleName,
            run.RunId, diagnostics.GetProgress(run.ModuleName))
            {
                StartedUtc = diagnostics.GetRunTimes(run.ModuleName)?.StartedUtc,
                ProgressUtc = diagnostics.GetRunTimes(run.ModuleName)?.ProgressUtc,
            }).ToList();
        var sequence = screen.RunningGroup is { } group
            ? new AgentExports.SequenceRun(group, screen.IsRunAll, screen.Progress, screen.RemainingSteps())
            : null;
        var flow = app.Workflow is { } workflow
            ? new AgentExports.WorkflowActivity(workflow.State.Stage, workflow.Busy, workflow.Status)
            : null;
        return new(checks, sequence, diagnostics.IsStressSuiteRunning ? diagnostics.LastStressSuiteProgress : null, app.Remediation?.Running, flow,
            bench.Running, bench.Settling is not null, bench.Progress, app.KeepAwake?.Current)
        {
            LastFix = app.Remediation?.LastRun,
        };
    }
}
