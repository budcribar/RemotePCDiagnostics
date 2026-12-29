using RemotePCDiagnostics.Commands;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Checks;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.TestPlan;
using Xunit;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// Messages from the portal are handled side by side, next to what the person at the PC does: what one of them changes must not disturb
/// a run that is going, get lost, or start a second run.
/// </summary>
public sealed class PortalMessageRaceTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("rpd-portal-race-").FullName;
    private string SettingsFile => Path.Combine(_dir, "test-settings.json");
    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private static readonly TimeSpan Soon = TimeSpan.FromSeconds(10);
    private const int Rounds = 40;

    /// <summary>Hardware inventory runs first and waits for <paramref name="release"/>; the other checks come after it.</summary>
    private static (DiagnosticsService Diag, ResultStore Store, TestSettingsService Settings) Checks(Task release)
    {
        var settings = new TestSettingsService(new MemoryTestSettingsStore());
        settings.SetMany(new Dictionary<string, bool> { [ModuleSlugs.Network] = true, [ModuleSlugs.Sound] = false });
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [
            new FakeModule(ModuleSlugs.Osquery, async (_, ct) => { await release.WaitAsync(ct); return FakeModule.Ok(ModuleSlugs.Osquery); }),
            new FakeModule(ModuleSlugs.Network, (_, _) => Task.FromResult(FakeModule.Ok(ModuleSlugs.Network))),
            new FakeModule(ModuleSlugs.Sound, (_, _) => Task.FromResult(FakeModule.Ok(ModuleSlugs.Sound)))], checks: settings);
        return (diag, store, settings);
    }

    private static ShopTestPlan Plan(long revision) => new() { Revision = revision, Presets = [.. BuiltInPresets.All] };

    /// <summary>Runs every action at the same moment on its own thread.</summary>
    private static async Task AtOnceAsync(params Action[] actions)
    {
        using var start = new Barrier(actions.Length);
        await Task.WhenAll(actions.Select(a => Task.Factory.StartNew(() => { start.SignalAndWait(); a(); },
            CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default))).WaitAsync(TimeSpan.FromSeconds(30));
    }

    // ---- the test list changes while tests run ----

    [Fact]
    public async Task A_run_keeps_the_test_list_it_started_with()
    {
        var release = new TaskCompletionSource();
        var (diag, store, settings) = Checks(release.Task);
        var screen = new ChecksScreenState(diag, store);

        var run = screen.RunAllChecksAsync();
        settings.SetMany(new Dictionary<string, bool> { [ModuleSlugs.Network] = false, [ModuleSlugs.Sound] = true });
        release.SetResult();
        await run.WaitAsync(Soon);

        Assert.Equal(DiagnosticStatus.Ok, store.Get(ModuleSlugs.Network).Status);
        Assert.True(CheckEnableRules.IsTurnedOff(store.Get(ModuleSlugs.Sound)));

        await screen.RunAllChecksAsync().WaitAsync(Soon); // the next run follows the new list
        Assert.True(CheckEnableRules.IsTurnedOff(store.Get(ModuleSlugs.Network)));
        Assert.Equal(DiagnosticStatus.Ok, store.Get(ModuleSlugs.Sound).Status);
    }

    [Fact]
    public async Task A_QA_run_keeps_the_test_list_it_started_with()
    {
        var release = new TaskCompletionSource();
        var settings = new TestSettingsService(new MemoryTestSettingsStore());
        settings.SetMany(new Dictionary<string, bool> { [ModuleSlugs.Osquery] = true, [ModuleSlugs.BatteryPower] = true });
        var store = new ResultStore();
        var started = new TaskCompletionSource();
        var diag = new DiagnosticsService(store, [
            new FakeModule(ModuleSlugs.Osquery, async (_, ct) => { started.TrySetResult(); await release.Task.WaitAsync(ct); return FakeModule.Ok(ModuleSlugs.Osquery); }),
            new FakeModule(ModuleSlugs.BatteryPower, (_, _) => Task.FromResult(FakeModule.Ok(ModuleSlugs.BatteryPower)))], checks: settings);

        var run = new BenchQaRunner(diag, store).RunIntakeAsync(["hardware", "battery"]);
        await started.Task.WaitAsync(Soon);
        settings.SetEnabled(ModuleSlugs.BatteryPower, false);
        release.SetResult();
        await run.WaitAsync(Soon);

        Assert.Equal(DiagnosticStatus.Ok, store.Get(ModuleSlugs.BatteryPower).Status);
        Assert.True(diag.IsTurnedOff(ModuleSlugs.BatteryPower));
    }

    [Fact]
    public async Task Work_that_outlives_a_run_goes_back_to_the_current_list()
    {
        var (diag, _, settings) = Checks(Task.CompletedTask);
        var goOn = new TaskCompletionSource();
        Task<bool> later;
        using (diag.HoldTestList())
        {
            later = Task.Run(async () => { await goOn.Task; return diag.IsTurnedOff(ModuleSlugs.Network); });
            settings.SetEnabled(ModuleSlugs.Network, false);
            Assert.False(diag.IsTurnedOff(ModuleSlugs.Network));
        }
        goOn.SetResult();
        Assert.True(await later.WaitAsync(Soon));
        Assert.True(diag.IsTurnedOff(ModuleSlugs.Network));
    }

    // ---- the settings file ----

    /// <summary>Every read and save takes a moment, as through the Agent.</summary>
    private sealed class SlowStore(PcTestSettings saved) : ITestSettingsStore
    {
        public PcTestSettings? Load() { var s = saved; Thread.Sleep(5); return s; }
        public void Save(PcTestSettings settings) { Thread.Sleep(5); saved = settings; }
    }

    [Fact]
    public async Task Two_changes_to_the_test_list_at_once_both_stay()
    {
        for (var i = 0; i < Rounds; i++)
        {
            var store = new SlowStore(new PcTestSettings());
            var settings = new TestSettingsService(store);
            settings.SetMany(new Dictionary<string, bool> { [ModuleSlugs.Network] = true, [ModuleSlugs.Sound] = true });
            await AtOnceAsync(() => settings.SetEnabled(ModuleSlugs.Network, false), () => settings.SetEnabled(ModuleSlugs.Sound, false));
            foreach (var s in new[] { settings.Settings, store.Load()! })
            {
                Assert.False(s.IsOn(TestCatalog.ForModule(ModuleSlugs.Network)!.Id));
                Assert.False(s.IsOn(TestCatalog.ForModule(ModuleSlugs.Sound)!.Id));
            }
        }
    }

    [Fact]
    public async Task A_shop_list_from_the_portal_keeps_a_tick_saved_at_the_same_moment()
    {
        var network = TestCatalog.ForModule(ModuleSlugs.Network)!.Id;
        var agent = new FileTestSettingsStore(SettingsFile);
        var app = new FileTestSettingsStore(SettingsFile);
        var ticked = new PcTestSettings().WithTest(network, true);
        for (var i = 1; i <= 60; i++)
        {
            var next = ticked.WithTest(network, i % 2 == 0);
            await AtOnceAsync(() => ShopTestPlanSync.Apply(agent, Plan(i)), () => app.Save(next));
            Assert.Equal(i % 2 == 0, agent.Load()!.IsOn(network));
        }
    }

    [Fact]
    public void Settings_that_cannot_be_read_are_not_saved_over_with_the_defaults()
    {
        var network = TestCatalog.ForModule(ModuleSlugs.Network)!.Id;
        var file = new FileTestSettingsStore(SettingsFile);
        file.Save(new PcTestSettings().WithTest(network, false));
        var before = File.ReadAllText(SettingsFile);

        var unreadable = new UnreadableOnce(file);
        var settings = new TestSettingsService(unreadable);
        unreadable.Blocked = true;
        settings.SetPcKind("laptop");
        Assert.Equal(before, File.ReadAllText(SettingsFile));

        unreadable.Blocked = false;
        settings.SetPcKind("desktop");
        Assert.False(file.Load()!.IsOn(network));
        Assert.Equal("desktop", file.Load()!.PcKind);

        using (new FileStream(SettingsFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            ShopTestPlanSync.Apply(file, Plan(9));
        Assert.False(file.Load()!.IsOn(network));
    }

    private sealed class UnreadableOnce(FileTestSettingsStore file) : ITestSettingsStore
    {
        public bool Blocked = true;
        public PcTestSettings? Load() => Blocked ? null : file.Load();
        public bool TryLoad(out PcTestSettings? settings) { settings = Load(); return !Blocked; }
        public void Save(PcTestSettings settings) => file.Save(settings);
    }

    // ---- two requests to start at once ----

    [Fact]
    public async Task Only_one_of_several_requests_to_run_checks_is_told_it_started()
    {
        for (var i = 0; i < Rounds; i++)
        {
            var release = new TaskCompletionSource();
            var (diag, store, settings) = Checks(release.Task);
            var screen = new ChecksScreenState(diag, store);
            var commands = new ChecksCommands(diag, store, screen, settings);
            var replies = new System.Collections.Concurrent.ConcurrentBag<string>();
            void Run() => replies.Add(commands.RunAsync(new RunChecksRequest(), CancellationToken.None).GetAwaiter().GetResult().Outcome);
            await AtOnceAsync(Run, Run, Run, Run);
            Assert.Single(replies, o => o == ChecksOutcomes.ChecksStarted);
            Assert.Equal(3, replies.Count(o => o == ChecksOutcomes.Running));
            release.SetResult();
            for (var w = 0; w < 500 && screen.IsBusy; w++) await Task.Delay(5);
        }
    }

    [Fact]
    public async Task Checks_are_refused_while_another_kind_of_run_is_going()
    {
        var (diag, store, settings) = Checks(Task.CompletedTask);
        var screen = new ChecksScreenState(diag, store);
        string? busy = "A benchmark is already running.";
        var commands = new ChecksCommands(diag, store, screen, settings, busyReason: () => busy);
        var refused = await commands.RunAsync(new RunChecksRequest(), CancellationToken.None);
        Assert.Equal((ChecksOutcomes.Busy, busy), (refused.Outcome, refused.Message));
        Assert.Equal(DiagnosticStatus.NotRun, store.Get(ModuleSlugs.Network).Status);
        busy = null;
        Assert.Equal(ChecksOutcomes.ChecksStarted, (await commands.RunAsync(new RunChecksRequest(), CancellationToken.None)).Outcome);
    }

    [Fact]
    public async Task A_second_QA_run_is_refused_and_a_stop_right_after_the_start_counts()
    {
        var release = new TaskCompletionSource();
        var (diag, store, _) = Checks(release.Task);
        var qa = new BenchQaRunner(diag, store);
        Assert.True(qa.TryStartBenchQa(["hardware"], out var run));
        Assert.True(qa.IsRunning);
        Assert.False(qa.TryStartBenchQa(["hardware"], out _));
        for (var i = 0; i < 500 && qa.RunItemIds.Count == 0; i++) await Task.Delay(5);
        qa.Cancel();
        await run.WaitAsync(Soon);
        Assert.True(qa.LastRunStopped);
        Assert.False(qa.IsRunning);
    }

    // ---- benchmark settings ----

    private sealed class SlowProbes : IBenchmarkProbes
    {
        public readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public BenchmarkConditions ReadConditions() => new(false, 50, "Balanced");
        public Task<IdleSample?> SampleIdleAsync(TimeSpan d, CancellationToken ct) => Task.FromResult<IdleSample?>(new(5, 50));
        public async Task<double?> StartProgramAsync(BuiltInProgram p, CancellationToken ct) { await Release.Task.WaitAsync(ct); return 300; }
        public Task<double?> DiskRandomReadIopsAsync(TimeSpan d, CancellationToken ct) => Task.FromResult<double?>(5000);
        public Task<IReadOnlyList<Core.Areas.WinEvent>> ReadBootEventsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<Core.Areas.WinEvent>>([]);
    }

    private sealed class BenchStore : IBenchmarkStore
    {
        public BenchmarkState? State;
        public BenchmarkState? Load() => State;
        public void Save(BenchmarkState s) { Thread.Yield(); State = s; }
    }

    private static BenchmarkSettings OneTest => new() { Runs = 1, IdleSample = TimeSpan.Zero, Enabled = [BenchmarkKind.ProgramStart] };

    [Fact]
    public async Task Benchmark_tests_and_runs_set_at_once_both_stay()
    {
        for (var i = 0; i < 300; i++)
        {
            var store = new BenchStore();
            var bench = new BenchmarkService(new BenchmarkRunner(new SlowProbes(), resolve: (_, _) => Task.CompletedTask), store);
            bench.UpdateSettings(OneTest);
            var commands = new BenchmarkCommands(bench);
            await AtOnceAsync(
                () => commands.ActAsync(new BenchmarkActRequest("set_tests", Enabled: [nameof(BenchmarkKind.CpuSingle)]), CancellationToken.None).GetAwaiter().GetResult(),
                () => commands.ActAsync(new BenchmarkActRequest("set_runs", Runs: 5), CancellationToken.None).GetAwaiter().GetResult());
            foreach (var s in new[] { bench.Settings, store.State!.Settings })
            {
                Assert.Equal(5, s.Runs);
                Assert.Contains(BenchmarkKind.CpuSingle, s.Enabled);
                Assert.DoesNotContain(BenchmarkKind.ProgramStart, s.Enabled);
            }
        }
    }

    [Fact]
    public async Task Benchmark_settings_do_not_change_under_a_pass()
    {
        var probes = new SlowProbes();
        var bench = new BenchmarkService(new BenchmarkRunner(probes, resolve: (_, _) => Task.CompletedTask), new BenchStore());
        bench.UpdateSettings(OneTest);
        var pass = bench.RunAsync(BenchmarkPhase.Before);
        Assert.False(bench.UpdateSettings(s => s with { Runs = 5 }));
        Assert.Equal(1, bench.Settings.Runs);
        probes.Release.SetResult();
        Assert.NotNull(await pass.WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.True(bench.UpdateSettings(s => s with { Runs = 5 }));
    }

    // ---- the service workflow ----

    private sealed class SlowSystem : IWorkflowSystem
    {
        public readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int Registered, Restarted;
        public TimeSpan Uptime => TimeSpan.FromDays(3);
        public async Task<bool> RegisterResumeAsync(CancellationToken ct) { Interlocked.Increment(ref Registered); await Release.Task.WaitAsync(ct); return true; }
        public string? RegisterResumeError => null;
        public Task<bool> RemoveResumeAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<bool> RestartAsync(TimeSpan d, string m, CancellationToken ct) { Interlocked.Increment(ref Restarted); return Task.FromResult(true); }
        public Task AbortRestartAsync(CancellationToken ct) => Task.CompletedTask;
        public RestartSignInStatus GetRestartSignIn() => new(false, true);
        public string? RestartSignInNote => null;
        public bool? RestartSignsBackIn => null;
        public string ReportFile(DateTimeOffset when) => "report.html";
        public void SaveReport(string path, string html) { }
    }

    private sealed class FlowStore(WorkflowState state) : IWorkflowStore
    {
        public WorkflowState? Load() => state;
        public void Save(WorkflowState s) => state = s;
    }

    [Fact]
    public async Task Starting_a_service_twice_restarts_once_and_keeps_the_fixes_ticked_at_the_start()
    {
        var (diag, results, _) = Checks(Task.CompletedTask);
        var fix = new WorkflowFix("temp", "Clean temp", "space", "Storage", Core.Optimizations.SuggestionRisk.Low, FixSource.Remediation, 1);
        var sys = new SlowSystem();
        var flow = new WorkflowService(diag, results,
            new Core.Areas.RemediationService(new Core.Areas.SystemCommandRunner(new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("{}")))),
            new BenchmarkService(new BenchmarkRunner(new SlowProbes()), new BenchStore()), sys,
            new FlowStore(new WorkflowState
            {
                Stage = WorkflowStage.Review, ReviewRulesVersion = WorkflowService.CurrentReviewRulesVersion, ReviewedUtc = DateTimeOffset.UtcNow,
                Fixes = [fix, fix with { Id = "other" }], Approved = [fix.Id],
            }), null, session: new SessionContext(SessionMode.Remote));

        var first = flow.StartAsync();
        var second = flow.StartAsync();
        flow.SetApproved("other", true); // another technician's tick after Start was pressed
        flow.Reset();
        sys.Release.SetResult();
        Assert.Null(await first.WaitAsync(Soon));
        Assert.Null(await second.WaitAsync(Soon));

        Assert.Equal((1, 1), (sys.Registered, sys.Restarted));
        Assert.Equal(WorkflowStage.RestartBefore, flow.State.Stage);
        Assert.Equal([fix.Id], flow.State.Approved);
    }
}
