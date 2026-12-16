using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Tests;

/// <summary>One long run at a time: while checks run, the QA check (and the workflow) can't start, and say why.</summary>
public class RunGateTests 
{
    [Fact]
    public async Task While_checks_run_nothing_else_can_start()
    {
        var release = new TaskCompletionSource();
        var store = new ResultStore();
        var check = new FakeModule("SlowCheck", async (_, ct) => { await release.Task.WaitAsync(ct); return FakeModule.Ok("SlowCheck"); });
        var diag = new DiagnosticsService(store, [check]);
        var screen = new ChecksScreenState(diag, store);
        var runner = new BenchQaRunner(diag, store);
        Assert.Null(RunGate.BusyReason(RunKind.Qa, screen, diag, runner, null));
        var run = screen.RunAllChecksAsync();
        Assert.Equal(CheckGroup.Checks, screen.RunningGroup);
        Assert.Equal(RunGate.ChecksBusy, RunGate.BusyReason(RunKind.Qa, screen, diag, runner, null));
        Assert.Equal(RunGate.ChecksBusy, RunGate.BusyReason(RunKind.Workflow, screen, diag, runner, null));
        Assert.Equal(RunGate.ChecksBusy, RunGate.BusyReason(RunKind.Stress, screen, diag, runner, null));
        Assert.Null(RunGate.BusyReason(RunKind.Checks, screen, diag, runner, null));

        release.SetResult();
        await run.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Null(RunGate.BusyReason(RunKind.Qa, screen, diag, runner, null));
    }
}
