using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using PeakSWC.RemoteWebView.Agent;
using RemotePCDiagnostics.Agent;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Battery;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Checks;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Stress;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.TestPlan;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// Targeted concurrency tests for the thread-safety audit fixes (RPCD-1 through RPCD-12).
/// </summary>
public sealed class ThreadSafetyAuditTests
{
    private static readonly TimeSpan Soon = TimeSpan.FromSeconds(15);

    // ---- RPCD-1: RpcdRemoteUninstaller._waitCts ----

    [Fact]
    public async Task Rpcd1_RemoteUninstaller_CancelAndDisposeWhileWaiting_DoesNotThrowObjectDisposed()
    {
        for (var round = 0; round < 20; round++)
        {
            using var uninstaller = new RpcdRemoteUninstaller(
                log: null,
                holdUpdateLock: () => null,
                isSessionRunning: () => true,
                executeUninstall: (_, _) => Task.FromResult(new RpcdRemoteUninstaller.UninstallExecutionResult(true)),
                waitLimit: TimeSpan.FromSeconds(5),
                waitPollInterval: TimeSpan.FromMilliseconds(2));

            var enteredWait = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var reportedStages = new ConcurrentQueue<string>();

            var cmd = new UninstallRpcdCommand
            {
                RequestId = $"req-{round}",
                Approved = true,
                RemoveApp = true,
            };

            var handleTask = uninstaller.HandleHubAsync(cmd, (progress, _) =>
            {
                reportedStages.Enqueue(progress.Stage);
                if (progress.Stage == "waiting")
                    enteredWait.TrySetResult();
                return Task.CompletedTask;
            }, CancellationToken.None);

            await enteredWait.Task.WaitAsync(Soon);

            // Race Cancel() and Dispose() against HandleHubAsync's waitCts polling loop.
            var cancelTask = Task.Run(() => uninstaller.Cancel(cmd.RequestId));
            var disposeTask = Task.Run(() => uninstaller.Dispose());

            await Task.WhenAll(handleTask, cancelTask, disposeTask).WaitAsync(Soon);
            Assert.Contains("waiting", reportedStages);
        }
    }

    // ---- RPCD-2: WorkflowService._cts ----

    [Fact]
    public async Task Rpcd2_WorkflowService_CancelAsyncConcurrentlyWithRunChecks_DoesNotThrow()
    {
        for (var round = 0; round < 20; round++)
        {
            var results = new ResultStore();
            var diag = new DiagnosticsService(results, [
                new FakeModule(ModuleSlugs.Network, async (_, ct) =>
                {
                    await Task.Delay(2, ct);
                    return FakeModule.Ok(ModuleSlugs.Network);
                }),
            ]);
            var bench = new BenchmarkService(new BenchmarkRunner(new FakeBenchProbes()), new InMemoryBenchStore());
            var rem = new RemediationService(new SystemCommandRunner(new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("{}"))));
            var wf = new WorkflowService(diag, results, rem, bench, new StubWorkflowSystem(), new InMemoryWorkflowStore());

            var runTask = wf.RunChecksAsync(forceRerun: true);
            var cancelTasks = Enumerable.Range(0, 4)
                .Select(_ => Task.Run(() => wf.CancelAsync()))
                .ToArray();

            await Task.WhenAll(cancelTasks.Append(runTask)).WaitAsync(Soon);
        }
    }

    [Theory]
    [InlineData("starting")]
    [InlineData("last check")]
    public async Task Rpcd2_WorkflowService_CancelIsNotLost(string when)
    {
        var ran = 0;
        Task? cancel = null;
        WorkflowService wf = null!;
        var results = new ResultStore();
        var diag = new DiagnosticsService(results, [
            new FakeModule(ModuleSlugs.Network, (_, _) =>
            {
                ran++;
                // This check finishes normally although the workflow was cancelled while it ran.
                if (when == "last check") cancel = wf.CancelAsync();
                return Task.FromResult(FakeModule.Ok(ModuleSlugs.Network));
            }),
        ]);
        var bench = new BenchmarkService(new BenchmarkRunner(new FakeBenchProbes()), new InMemoryBenchStore());
        var rem = new RemediationService(new SystemCommandRunner(new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("{}"))));
        wf = new WorkflowService(diag, results, rem, bench, new StubWorkflowSystem(), new InMemoryWorkflowStore());
        if (when == "starting")
            // The first change the run announces is that it is checking.
            wf.Changed += () => { if (cancel is null && wf.State.Stage == WorkflowStage.Checking) cancel = wf.CancelAsync(); };

        await wf.RunChecksAsync(forceRerun: true).WaitAsync(Soon);
        Assert.NotNull(cancel);
        await cancel.WaitAsync(Soon);

        Assert.Equal(WorkflowStage.Cancelled, wf.State.Stage);
        Assert.False(wf.Busy);
        Assert.Equal(when == "starting" ? 0 : 1, ran);
    }

    // ---- RPCD-3: TestSettingsService ----

    [Fact]
    public async Task Rpcd3_TestSettingsService_ConcurrentUpdatesWithWatcher_DoNotLoseWrites()
    {
        var store = new SlowSettingsStore(new PcTestSettings());
        var svc = new TestSettingsService(store);
        svc.StartWatching(TimeSpan.FromMilliseconds(5));

        var net = TestCatalog.ForModule(ModuleSlugs.Network)!.Id;
        var sound = TestCatalog.ForModule(ModuleSlugs.Sound)!.Id;
        svc.SetMany(new Dictionary<string, bool> { [ModuleSlugs.Network] = true, [ModuleSlugs.Sound] = true });

        using var barrier = new Barrier(2);
        var t1 = Task.Run(() => { barrier.SignalAndWait(); svc.SetEnabled(ModuleSlugs.Network, false); });
        var t2 = Task.Run(() => { barrier.SignalAndWait(); svc.SetEnabled(ModuleSlugs.Sound, false); });
        await Task.WhenAll(t1, t2).WaitAsync(Soon);

        Assert.False(svc.Settings.IsOn(net));
        Assert.False(svc.Settings.IsOn(sound));
        Assert.False(store.Load()!.IsOn(net));
        Assert.False(store.Load()!.IsOn(sound));
    }

    [Fact]
    public void Rpcd3_TestSettingsService_ReadWhileAChangeIsBeingSaved_KeepsTheChange()
    {
        var store = new SavingHookStore(new PcTestSettings());
        var svc = new TestSettingsService(store);
        var net = TestCatalog.ForModule(ModuleSlugs.Network)!.Id;
        svc.SetEnabled(ModuleSlugs.Network, true);

        // The file still holds the older settings while the change is on its way to it.
        store.BeforeSaved = () => svc.Reload();
        svc.SetEnabled(ModuleSlugs.Network, false);

        Assert.False(svc.Settings.IsOn(net));
        Assert.False(store.Load()!.IsOn(net));

        // Reads count again once it is saved.
        store.BeforeSaved = null;
        store.Save(store.Load()!.WithTest(net, true));
        Assert.True(svc.Reload());
        Assert.True(svc.Settings.IsOn(net));
    }

    // ---- RPCD-4: ThreadBatteryDrainLoad.Stop ----

    [Fact]
    public void Rpcd4_ThreadBatteryDrainLoad_RepeatedStartStop_DoesNotLogObjectDisposed()
    {
        var logger = new CapturingLogger();
        var load = new ThreadBatteryDrainLoad(logger);

        for (var i = 0; i < 15; i++)
        {
            load.Start(BatteryDrainMode.Balanced);
            Thread.Sleep(5);
            load.Stop();
        }

        Assert.DoesNotContain(logger.Messages, m => m.Contains("ObjectDisposedException", StringComparison.OrdinalIgnoreCase)
            || m.Contains("disposed object", StringComparison.OrdinalIgnoreCase));
    }

    // ---- RPCD-5: ElevationService._enableGate on Dispose ----

    [Fact]
    public async Task Rpcd5_ElevationService_DisposeWhileKeepInitialPipeLoops_DoesNotThrow()
    {
        var exceptions = new ConcurrentQueue<Exception>();
        for (var round = 0; round < 10; round++)
        {
            var svc = new ElevationService(
                session: new SessionContext(SessionMode.Local),
                initialPipeName: "test-pipe-" + round,
                bridgeConnector: async (_, _, _) =>
                {
                    await Task.Delay(5);
                    throw new IOException("pipe unavailable");
                });
            await Task.Delay(10);
            try { svc.Dispose(); }
            catch (Exception ex) { exceptions.Enqueue(ex); }
        }
        await Task.Delay(50);
        Assert.Empty(exceptions);
    }

    // ---- RPCD-6: MemorySuggestionService ----

    [Fact]
    public async Task Rpcd6_MemorySuggestionService_ConcurrentScanAndStateReads_SerializeCleanly()
    {
        var activeScans = 0;
        var maxConcurrentScans = 0;
        var sys = new SlowMemorySystem(async ct =>
        {
            var current = Interlocked.Increment(ref activeScans);
            maxConcurrentScans = Math.Max(maxConcurrentScans, current);
            try
            {
                await Task.Delay(15, ct);
                return new MemorySnapshot(new MemoryReading(16L << 30, 8L << 30), []);
            }
            finally
            {
                Interlocked.Decrement(ref activeScans);
            }
        });

        var svc = new MemorySuggestionService(sys);
        var tasks = Enumerable.Range(0, 8).Select(i => Task.Run(async () =>
        {
            _ = svc.Scanning;
            _ = svc.Busy;
            _ = svc.TotalFreedBytes;
            _ = svc.StorageFreedBytes;
            await svc.ScanAsync();
        })).ToArray();

        await Task.WhenAll(tasks).WaitAsync(Soon);
        Assert.Equal(1, maxConcurrentScans);
        Assert.False(svc.Scanning);
        Assert.Null(svc.Busy);
    }

    // ---- RPCD-7: AppKeepAwakeService ----

    [Fact]
    public async Task Rpcd7_AppKeepAwakeService_ConcurrentRefreshAcquireAndDispose_DoesNotThrow()
    {
        var bridge = new ToggleAwakeBridge();
        using var fallback = new AwakeCoordinator(startBackgroundTimer: false);
        var svc = new AppKeepAwakeService(() => bridge, fallback, startBackgroundPoll: false);

        var tasks = new List<Task>();
        for (var i = 0; i < 6; i++)
        {
            var idx = i;
            tasks.Add(Task.Run(async () =>
            {
                bridge.Connected = idx % 2 == 0;
                svc.BeginLease($"work-{idx}", AwakeWorkKinds.Check, "test", needsDisplay: false);
                await svc.RefreshStatusAsync();
                svc.EndLease($"work-{idx}");
            }));
        }

        await Task.Delay(5);
        svc.Dispose();
        await Task.WhenAll(tasks).WaitAsync(Soon);
    }

    // ---- RPCD-8: AgentPowerEvents ----

    [Fact]
    public async Task Rpcd8_AgentPowerEvents_ConcurrentSuspendResumeAndDispose_DoesNotThrow()
    {
        var resumes = 0;
        var suspends = 0;
        var events = new AgentPowerEvents(
            onResume: slept =>
            {
                if (slept is { } d) Assert.True(d >= TimeSpan.Zero);
                Interlocked.Increment(ref resumes);
            },
            onSuspend: () => Interlocked.Increment(ref suspends));

        var tasks = Enumerable.Range(0, 8).Select(i => Task.Run(() =>
        {
            for (var n = 0; n < 50; n++)
            {
                if ((i + n) % 2 == 0) events.HandleSuspend();
                else events.HandleResume();
            }
        })).ToArray();

        await Task.WhenAll(tasks).WaitAsync(Soon);
        events.Dispose();
        events.Dispose(); // idempotent

        var resumesAfterDispose = Volatile.Read(ref resumes);
        events.HandleResume();
        Assert.Equal(resumesAfterDispose, Volatile.Read(ref resumes));
        Assert.True(suspends > 0);
    }

    // ---- RPCD-9: DiskSpeedTest ----

    [Fact]
    public async Task Rpcd9_DiskSpeedTest_ConcurrentHotSensorAndCancellation_ProducesValidStopOutcome()
    {
        var fs = new FakeDiskFs();
        var sensors = new HotDriveSensors();
        var test = new DiskSpeedTest(fs, sensors);
        var opts = new DiskSpeedOptions
        {
            RequestedSizeBytes = 2 * DiskSpeedOptions.MB,
            MinTestBytes = DiskSpeedOptions.MB,
            SequentialBlockBytes = (int)DiskSpeedOptions.MB,
            Duration = TimeSpan.FromSeconds(5),
            SampleInterval = TimeSpan.FromMilliseconds(5),
        };

        using var cts = new CancellationTokenSource();
        var runTask = test.RunAsync(opts, cancellationToken: cts.Token);
        await Task.Delay(10);
        await cts.CancelAsync();

        var report = await runTask.WaitAsync(Soon);
        Assert.True(
            report.Outcome is DiskSpeedOutcome.Overheated or DiskSpeedOutcome.StoppedByUser,
            $"Expected Overheated or StoppedByUser, got {report.Outcome}");
    }

    // ---- RPCD-12: AgentChangeJournal ----

    [Fact]
    public async Task Rpcd12_AgentChangeJournal_ConcurrentConnectionFlapping_DoesNotThrow()
    {
        var agent = new FlappingAgent();
        using var journal = new AgentChangeJournal(agent, agent);

        var tasks = Enumerable.Range(0, 8).Select(i => Task.Run(() =>
        {
            for (var n = 0; n < 40; n++)
                agent.SetConnected((i + n) % 2 == 0);
        })).ToArray();

        await Task.WhenAll(tasks).WaitAsync(Soon);
        agent.SetConnected(true);
        await journal.SyncAsync().WaitAsync(Soon);
        Assert.True(journal.IsLoaded);
    }

    // ---- Test doubles ----

    private sealed class CapturingLogger : ILogger
    {
        public ConcurrentQueue<string> Messages { get; } = new();
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;
        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => Messages.Enqueue(formatter(state, exception) + (exception is null ? "" : " " + exception));
    }

    private sealed class SlowSettingsStore(PcTestSettings saved) : ITestSettingsStore
    {
        public PcTestSettings? Load() { Thread.Sleep(2); return saved; }
        public void Save(PcTestSettings settings) { Thread.Sleep(2); saved = settings; }
    }

    private sealed class SavingHookStore(PcTestSettings saved) : ITestSettingsStore
    {
        public Action? BeforeSaved { get; set; }
        public PcTestSettings? Load() => saved;
        public void Save(PcTestSettings settings) { BeforeSaved?.Invoke(); saved = settings; }
    }

    internal sealed class SlowMemorySystem(Func<CancellationToken, Task<MemorySnapshot>> capture) : IMemorySystem
    {
        public MemoryReading ReadMemory() => new(16L << 30, 8L << 30);
        public Task<MemorySnapshot> CaptureAsync(IReadOnlyList<ServiceInfo> s, CancellationToken ct) => capture(ct);
        public Task<ActionOutcome> CloseAppAsync(string p, CancellationToken ct) => Task.FromResult(new ActionOutcome(true, ""));
        public Task<ActionOutcome> ForceCloseAppAsync(string p, CancellationToken ct) => Task.FromResult(new ActionOutcome(true, ""));
        public Task<ActionOutcome> RunCommandAsync(string f, IReadOnlyList<string> a, CancellationToken ct) => Task.FromResult(new ActionOutcome(true, ""));
        public byte[]? GetStartupApproved(string n) => null;
        public void SetStartupApproved(string n, byte[]? v) { }
        public bool IsBrowserRunning(BrowserKind k) => false;
        public string? ReadBrowserLocalState(BrowserKind k) => null;
        public void WriteBrowserLocalState(BrowserKind k, string json) { }
        public void OpenUri(string uri) { }
        public string GetServiceStartType(string n) => "Manual";
        public void SetServiceStartType(string n, string t) { }
    }

    private sealed class ToggleAwakeBridge : IElevatedCommandBridge
    {
        public volatile bool Connected;
        public bool IsConnected => Connected;
        public string? LastCommandError => null;
        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null)
            => Task.FromResult<ProcessResult?>(null);
        public Task<SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) => Task.FromResult<SensorSnapshot?>(null);
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DriveHealth>?>(null);
        public Task<KeepAwakeSnapshot?> GetAwakeStatusAsync(CancellationToken ct = default)
            => Task.FromResult<KeepAwakeSnapshot?>(Connected ? new KeepAwakeSnapshot(true, false, ["test"], null, null, null) : null);
        public Task<KeepAwakeSnapshot?> AcquireAwakeLeaseAsync(AwakeLeaseRequest request, CancellationToken ct = default)
            => Task.FromResult<KeepAwakeSnapshot?>(Connected ? new KeepAwakeSnapshot(true, request.NeedsDisplay, [request.Reason], null, null, null) : null);
        public Task<KeepAwakeSnapshot?> ReleaseAwakeLeaseAsync(string workId, CancellationToken ct = default)
            => Task.FromResult<KeepAwakeSnapshot?>(Connected ? new KeepAwakeSnapshot(false, false, [], null, null, null) : null);
    }

    private sealed class HotDriveSensors : ISensorProvider
    {
        public ModuleAvailability CheckAvailability() => ModuleAvailability.Available;
        public SensorSnapshot Read() => new([
            new SensorReading("Drive0", HardwareKind.Storage, "Temperature", SensorKind.Temperature, 99.0, 99.0, 99.0, "°C"),
        ], true);
    }

    private sealed class FlappingAgent : IElevatedCommandBridge, IElevationContext
    {
        private volatile bool _connected;
        public bool IsConnected => _connected;
        public bool IsProcessElevated => false;
        public bool IsAdminHelperConnected => _connected;
        public string? LastCommandError => null;
        public event Action? Changed;

        public void SetConnected(bool value)
        {
            _connected = value;
            Changed?.Invoke();
        }

        public Task<ElevationResult> EnableAdminModeAsync(CancellationToken ct = default) => Task.FromResult(new ElevationResult(false, true, ""));
        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null)
            => Task.FromResult<ProcessResult?>(null);
        public Task<SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) => Task.FromResult<SensorSnapshot?>(null);
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DriveHealth>?>(null);
        public Task<IReadOnlyList<ChangeRecord>?> ReadChangeJournalAsync(CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<ChangeRecord>?>(_connected ? [] : null);
        public Task<bool> AddJournalChangeAsync(ChangeRecord change, CancellationToken ct = default) => Task.FromResult(_connected);
        public Task<bool> RemoveJournalChangeAsync(Guid id, CancellationToken ct = default) => Task.FromResult(_connected);
    }

    private sealed class FakeBenchProbes : IBenchmarkProbes
    {
        public BenchmarkConditions ReadConditions() => new(false, 50, "Balanced");
        public Task<IdleSample?> SampleIdleAsync(TimeSpan d, CancellationToken ct) => Task.FromResult<IdleSample?>(new(5, 50));
        public Task<double?> StartProgramAsync(BuiltInProgram p, CancellationToken ct) => Task.FromResult<double?>(300);
        public Task<double?> DiskRandomReadIopsAsync(TimeSpan d, CancellationToken ct) => Task.FromResult<double?>(5000);
        public Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<WinEvent>>([]);
    }

    private sealed class InMemoryBenchStore : IBenchmarkStore
    {
        public BenchmarkState? State;
        public BenchmarkState? Load() => State;
        public void Save(BenchmarkState s) => State = s;
    }

    private sealed class InMemoryWorkflowStore : IWorkflowStore
    {
        public WorkflowState? State;
        public WorkflowState? Load() => State;
        public void Save(WorkflowState s) => State = s;
    }

    private sealed class StubWorkflowSystem : IWorkflowSystem
    {
        public TimeSpan Uptime => TimeSpan.FromHours(1);
        public RestartSignInStatus GetRestartSignIn() => new(false, false);
        public Task<bool> RegisterResumeAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<bool> RemoveResumeAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<bool> RestartAsync(TimeSpan delay, string comment, CancellationToken ct) => Task.FromResult(true);
        public Task AbortRestartAsync(CancellationToken ct) => Task.CompletedTask;
        public string ReportFile(DateTimeOffset when) => "report.html";
        public string CertificateFile(DateTimeOffset when, string id) => "cert.html";
        public void SaveReport(string path, string html) { }
    }
}
