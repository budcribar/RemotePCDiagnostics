using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.Legacy;
using RemotePCDiagnostics.UI;

namespace RemotePCDiagnostics.Tests;

public class BenchmarkReliabilityTests
{
    [Fact]
    public void ParsePowerPlan_preserves_nested_parentheses()
    {
        var stdout = "Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (HP Optimized (Modern Standby))";
        Assert.Equal("HP Optimized (Modern Standby)", OsqueryBatteryPowerSource.ParsePowerPlan(stdout));
        Assert.Equal("Balanced", OsqueryBatteryPowerSource.ParsePowerPlan("Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)"));
    }

    [Fact]
    public void Comparison_warns_when_weighted_runs_have_high_variance()
    {
        var before = new BenchmarkRun(BenchmarkPhase.Before, DateTimeOffset.UtcNow.AddMinutes(-10), new(false, 45),
        [
            new(BenchmarkKind.CpuMulti, [7000, 7026, 7050]),
            new(BenchmarkKind.ProgramStart, [440, 448, 455]),
        ]);
        var after = new BenchmarkRun(BenchmarkPhase.After, DateTimeOffset.UtcNow, new(false, 46),
        [
            new(BenchmarkKind.CpuMulti, [1500, 5300, 7150]), // >100% spread
            new(BenchmarkKind.ProgramStart, [660, 669, 680]),
        ]);

        var cmp = BenchmarkComparison.Build(before, after);
        Assert.Contains(cmp.Warnings, w => w.Contains("High run-to-run variance", StringComparison.OrdinalIgnoreCase) && w.Contains("107%", StringComparison.Ordinal));
    }

    [Fact]
    public void Comparison_uses_speedometer_confidence_interval_margin()
    {
        var id = new SpeedometerRunIdentity("edge", "Microsoft Edge", "130", "3.1", SpeedometerRunIdentity.HeadlessNewMode);
        var before = new BenchmarkRun(BenchmarkPhase.Before, DateTimeOffset.UtcNow.AddMinutes(-10), new(false, 45),
        [
            new(BenchmarkKind.Speedometer, [15.0], RunIdentity: id, Margin: 1.8), // 12% margin
        ]);
        var after = new BenchmarkRun(BenchmarkPhase.After, DateTimeOffset.UtcNow, new(false, 45),
        [
            new(BenchmarkKind.Speedometer, [13.8], RunIdentity: id, Margin: 1.6), // -8% drop, inside ±12% margin
        ]);

        var cmp = BenchmarkComparison.Build(before, after);
        var delta = Assert.Single(cmp.Deltas);
        Assert.Equal(BenchmarkVerdict.Uncertain, delta.Verdict);
    }

    [Fact]
    public void Build_goal_headline_weights_csharp_build_instead_of_ignoring_it()
    {
        var before = new BenchmarkRun(BenchmarkPhase.Before, DateTimeOffset.UtcNow.AddMinutes(-10), new(false, 45),
        [
            new(BenchmarkKind.DeveloperCSharp, [12.0, 12.1, 11.9]),
            new(BenchmarkKind.DiskLatency, [0.10, 0.10, 0.10]),
        ], Goal: BenchmarkGoals.Build);
        var after = new BenchmarkRun(BenchmarkPhase.After, DateTimeOffset.UtcNow, new(false, 45),
        [
            new(BenchmarkKind.DeveloperCSharp, [8.0, 8.0, 8.0]), // 33% faster
            new(BenchmarkKind.DiskLatency, [0.10, 0.10, 0.10]), // unchanged
        ], Goal: BenchmarkGoals.Build);

        var cmp = BenchmarkComparison.Build(before, after);
        Assert.NotNull(cmp.OverallPercent);
        Assert.True(cmp.OverallPercent > 15, $"Expected Build goal headline to reflect 33% faster C# build, got {cmp.OverallPercent}");
    }

    [Fact]
    public async Task Cancelling_restart_for_new_baseline_preserves_previous_results()
    {
        var store = new InMemoryBenchmarkStore();
        var prevBefore = new BenchmarkRun(BenchmarkPhase.Before, DateTimeOffset.UtcNow.AddHours(-1), new(false, 45), [new(BenchmarkKind.CpuSingle, [1500])]);
        var prevAfter = new BenchmarkRun(BenchmarkPhase.After, DateTimeOffset.UtcNow.AddMinutes(-30), new(false, 45), [new(BenchmarkKind.CpuSingle, [1600])]);
        store.Save(new BenchmarkState(new BenchmarkSettings(), Before: prevBefore, After: prevAfter));

        var launcher = new ScriptedLauncher((_, _) => ScriptedLauncher.Ok(""));
        var remediation = new RemediationService(new SystemCommandRunner(launcher), new SessionContext(SessionMode.Remote));
        var svc = new BenchmarkService(new BenchmarkRunner(new StubProbes()), store, remediation: remediation);

        var startResult = await svc.RestartThenRunBeforeAsync();
        Assert.True(startResult.Success);
        Assert.NotNull(svc.Before);
        Assert.NotNull(svc.After);

        await svc.CancelPendingRestartAsync();
        Assert.Equal(prevBefore.TimeUtc, svc.Before?.TimeUtc);
        Assert.Equal(prevAfter.TimeUtc, svc.After?.TimeUtc);
        Assert.False(svc.BeforePendingRestart);
    }

    [Fact]
    public async Task Stopped_partial_pass_does_not_overwrite_existing_completed_pass()
    {
        var store = new InMemoryBenchmarkStore();
        var completedBefore = new BenchmarkRun(BenchmarkPhase.Before, DateTimeOffset.UtcNow.AddHours(-1), new(false, 45), [new(BenchmarkKind.CpuSingle, [1500])], Completed: true);
        store.Save(new BenchmarkState(new BenchmarkSettings { Enabled = [BenchmarkKind.IdleCpu, BenchmarkKind.CpuSingle], IdleSample = TimeSpan.FromMilliseconds(10), CpuSingleRun = TimeSpan.FromSeconds(5) }, Before: completedBefore));

        using var cts = new CancellationTokenSource();
        var probes = new CancelOnSecondStepProbes(cts);
        var svc = new BenchmarkService(new BenchmarkRunner(probes), store);

        var run = await svc.RunAsync(BenchmarkPhase.Before, cts.Token);
        Assert.NotNull(run);
        Assert.False(run!.Completed);
        // Earlier completed baseline is preserved instead of replaced by the partial run.
        Assert.Equal(completedBefore.TimeUtc, svc.Before?.TimeUtc);
        Assert.True(svc.Before?.Completed);
    }

    [Fact]
    public async Task BenchmarkUploader_uses_agent_bridge_when_no_local_shop_api_key_is_set()
    {
        var store = new InMemoryBenchmarkStore();
        var before = new BenchmarkRun(BenchmarkPhase.Before, DateTimeOffset.UtcNow, new(false, 45), [new(BenchmarkKind.CpuSingle, [1500])], Completed: true);
        store.Save(new BenchmarkState(new BenchmarkSettings(), Before: before));
        var svc = new BenchmarkService(new BenchmarkRunner(new StubProbes()), store);

        string? capturedPayload = null;
        var bridge = new FakeUploadBridge(payload =>
        {
            capturedPayload = payload;
            return new ShopBenchmarkUploadResult.Uploaded("https://portal.example/benchmarks", 3);
        });

        var uploader = new BenchmarkUploader(svc, new AppServices(), new SessionContext(SessionMode.Local), bridge);
        Assert.True(uploader.CanUpload);

        await uploader.UploadAsync(automatic: true);
        Assert.False(uploader.Failed);
        Assert.Equal("https://portal.example/benchmarks", uploader.CompareUrl);
        Assert.NotNull(capturedPayload);
        Assert.Contains("\"CpuSingle\"", capturedPayload);
    }

    [Fact]
    public async Task BenchmarkUploader_stays_quiet_on_auto_upload_when_agent_not_enrolled()
    {
        var store = new InMemoryBenchmarkStore();
        var before = new BenchmarkRun(BenchmarkPhase.Before, DateTimeOffset.UtcNow, new(false, 45), [new(BenchmarkKind.CpuSingle, [1500])], Completed: true);
        store.Save(new BenchmarkState(new BenchmarkSettings(), Before: before));
        var svc = new BenchmarkService(new BenchmarkRunner(new StubProbes()), store);
        var bridge = new FakeUploadBridge(_ => null);

        var uploader = new BenchmarkUploader(svc, new AppServices(), new SessionContext(SessionMode.Local), bridge);
        await uploader.UploadAsync(automatic: true);

        Assert.False(uploader.Failed);
        Assert.Null(uploader.Message);
    }

    private sealed class FakeUploadBridge(Func<string, ShopBenchmarkUploadResult?> onUpload) : IElevatedCommandBridge
    {
        public bool IsConnected => true;
        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null) =>
            Task.FromResult<ProcessResult?>(null);
        public Task<Core.Sensors.SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) => Task.FromResult<Core.Sensors.SensorSnapshot?>(null);
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DriveHealth>?>(null);
        public Task<ShopBenchmarkUploadResult?> UploadBenchmarkAsync(string payloadJson, CancellationToken ct = default) =>
            Task.FromResult(onUpload(payloadJson));
    }

    private sealed class InMemoryBenchmarkStore : IBenchmarkStore
    {
        private BenchmarkState? _state;
        public BenchmarkState? Load() => _state;
        public void Save(BenchmarkState state) => _state = state;
    }

    private sealed class StubProbes : IBenchmarkProbes
    {
        public BenchmarkConditions ReadConditions() => new(false, 45);
        public Task<IdleSample?> SampleIdleAsync(TimeSpan duration, CancellationToken ct) => Task.FromResult<IdleSample?>(new(5, 10));
        public Task<double?> StartProgramAsync(BuiltInProgram program, CancellationToken ct) => Task.FromResult<double?>(100);
        public Task<double?> DiskRandomReadIopsAsync(TimeSpan duration, CancellationToken ct) => Task.FromResult<double?>(5000);
        public Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<WinEvent>>([]);
    }

    private sealed class CancelOnSecondStepProbes(CancellationTokenSource cts) : IBenchmarkProbes
    {
        public BenchmarkConditions ReadConditions() => new(false, 45);
        public Task<IdleSample?> SampleIdleAsync(TimeSpan duration, CancellationToken ct)
        {
            cts.Cancel();
            return Task.FromResult<IdleSample?>(new(5, 10));
        }
        public Task<double?> StartProgramAsync(BuiltInProgram program, CancellationToken ct) => Task.FromResult<double?>(100);
        public Task<double?> DiskRandomReadIopsAsync(TimeSpan duration, CancellationToken ct) => Task.FromResult<double?>(5000);
        public Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<WinEvent>>([]);
    }
}
