using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Tests;

public class DiagnosticsServiceTests
{
    [Fact]
    public void Register_SeedsNotRun_AndRejectsDuplicates()
    {
        var store = new ResultStore();
        var svc = new DiagnosticsService(store);
        svc.Register(new FakeModule("A", _ => Task.FromResult(FakeModule.Ok("A"))));
        Assert.Equal(DiagnosticStatus.NotRun, store.Get("A").Status);
        Assert.Throws<InvalidOperationException>(() => svc.Register(new FakeModule("a", _ => Task.FromResult(FakeModule.Ok("a")))));
    }

    [Fact]
    public async Task Run_ExceptionBecomesError()
    {
        var store = new ResultStore();
        var svc = new DiagnosticsService(store, [new FakeModule("Bad", _ => throw new InvalidOperationException("boom"))]);
        var r = await svc.RunAsync("Bad");
        Assert.Equal(DiagnosticStatus.Error, r.Status);
        Assert.Equal("boom", store.Get("Bad").Message);
    }

    [Fact]
    public async Task Run_LiveUpdatesFromTheModuleKeepTheRunId()
    {
        // A scan reports its percent through the module's own Updated event, which carries no run ID. The stored result must
        // still name the run, or the Checks page drops data-run-id mid-scan and a browser agent cannot follow or cancel the run.
        var store = new ResultStore();
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var module = new FakeModule("Scan", async _ => { started.TrySetResult(); await gate.Task; return FakeModule.Ok("Scan"); });
        var svc = new DiagnosticsService(store, [module]);

        var run = svc.RunAsync("Scan");
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10));
        var runId = store.Get("Scan").RunId;
        Assert.NotNull(runId);

        module.Push(new DiagnosticResult<double>("Scan", DiagnosticStatus.Running, "Scan 40% complete", DateTimeOffset.Now, 40));
        var live = store.Get("Scan");
        Assert.Equal(DiagnosticStatus.Running, live.Status);
        Assert.Equal(runId, live.RunId);
        Assert.Equal(40d, live.Payload);

        gate.SetResult();
        Assert.Equal(runId, (await run).RunId);

        // Outside a run there is no run to name.
        module.Push(new DiagnosticResult("Scan", DiagnosticStatus.Ok, "Fresh sample", DateTimeOffset.Now));
        Assert.Null(store.Get("Scan").RunId);
    }

    [Fact]
    public async Task Run_UnavailableModuleIsError()
    {
        var svc = new DiagnosticsService(new ResultStore(), [new FakeModule("X", _ => Task.FromResult(FakeModule.Ok("X")), available: false)]);
        var r = await svc.RunAsync("X");
        Assert.Equal(DiagnosticStatus.Error, r.Status);
        Assert.Equal("missing tool", r.Message);
    }

    [Fact]
    public async Task RunAll_SlowAndFailingModulesDoNotBlockOthers()
    {
        var store = new ResultStore();
        var gate = new TaskCompletionSource();
        var fastDone = new TaskCompletionSource();
        // RunAll schedules each module via Task.Run, so the Slow module may not have started yet
        // when Fast completes (seen on Windows CI). Signal when Slow is actually inside RefreshAsync.
        var slowStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        store.Changed += (_, r) => { if (r.ModuleName == "Fast" && r.Status == DiagnosticStatus.Ok) fastDone.TrySetResult(); };
        var svc = new DiagnosticsService(store,
        [
            new FakeModule("Slow", async _ => { slowStarted.TrySetResult(); await gate.Task; return FakeModule.Ok("Slow"); }),
            new FakeModule("Bad", _ => throw new Exception("fail")),
            new FakeModule("Fast", _ => Task.FromResult(FakeModule.Ok("Fast"))),
        ]);

        var all = svc.RunAllAsync();
        await fastDone.Task.WaitAsync(TimeSpan.FromSeconds(10));
        await slowStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));
        // Fast finished and Slow is still blocked on the gate: it must be Running, not done.
        Assert.Equal(DiagnosticStatus.Running, store.Get("Slow").Status);
        gate.SetResult();
        var results = await all;
        Assert.Equal([DiagnosticStatus.Ok, DiagnosticStatus.Error, DiagnosticStatus.Ok], results.Select(r => r.Status));
    }

    [Fact]
    public async Task ModuleUpdatedEvent_FlowsToStore()
    {
        var store = new ResultStore();
        var m = new FakeModule("Live", _ => Task.FromResult(FakeModule.Ok("Live")));
        _ = new DiagnosticsService(store, [m]);
        m.Push(new DiagnosticResult("Live", DiagnosticStatus.Warning, "hot", DateTimeOffset.Now));
        Assert.Equal("hot", store.Get("Live").Message);
        await Task.CompletedTask;
    }

    [Fact]
    public async Task OsqueryModule_MissingExe_ReportsNotFound()
    {
        var runner = new OsqueryRunner(Path.GetTempPath());
        Assert.False(runner.Exists);
        var r = await new DiagnosticsService(new ResultStore(), [new OsqueryModule(new RemotePCDiagnostics.Legacy.OsqueryHardwareInventorySource(runner))]).RunAsync("Osquery");
        Assert.Equal(DiagnosticStatus.Error, r.Status);
        Assert.Equal(OsqueryModule.ToolMissingMessage, r.Message);
    }

    [Fact]
    public async Task Run_TimesOutHungCooperativeCheck_InsteadOfStayingRunning()
    {
        var store = new ResultStore();
        var hung = new FakeModule("Hung", async ct =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            return FakeModule.Ok("Hung");
        });
        var svc = new DiagnosticsService(store, [hung])
        {
            CheckTimeout = TimeSpan.FromMilliseconds(100),
            CheckStopGrace = TimeSpan.FromMilliseconds(100),
        };

        var result = await svc.RunAsync("Hung");

        Assert.Equal(DiagnosticStatus.Error, result.Status);
        Assert.False(result.Cancelled);
        Assert.Contains("Timed out", result.Message);
        Assert.False(svc.IsRunning("Hung"));
        Assert.Equal(DiagnosticStatus.Error, store.Get("Hung").Status);
    }

    [Fact]
    public async Task Run_AbandonsHungUncooperativeCheck_AfterStopGrace()
    {
        var store = new ResultStore();
        var never = new TaskCompletionSource<DiagnosticResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var stuck = new FakeModule("Stuck", _ => never.Task);
        var svc = new DiagnosticsService(store, [stuck])
        {
            CheckTimeout = TimeSpan.FromMilliseconds(80),
            CheckStopGrace = TimeSpan.FromMilliseconds(80),
        };

        var result = await svc.RunAsync("Stuck");

        Assert.Equal(DiagnosticStatus.Error, result.Status);
        Assert.Contains("Timed out", result.Message);
        Assert.False(svc.IsRunning("Stuck"));
        Assert.Equal(DiagnosticStatus.Error, store.Get("Stuck").Status);

        // Even if the abandoned check eventually unblocks later, it must not overwrite the timeout result.
        never.TrySetResult(FakeModule.Ok("Stuck"));
        await Task.Delay(50);
        Assert.Equal(DiagnosticStatus.Error, store.Get("Stuck").Status);
    }
}
