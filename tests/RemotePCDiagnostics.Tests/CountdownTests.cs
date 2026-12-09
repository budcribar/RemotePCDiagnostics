using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;
using RemotePCDiagnostics.UI.Shared;

namespace RemotePCDiagnostics.Tests;

public sealed class CountdownTests : BunitContext
{
    private sealed class ManualTimeProvider(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
    }

    private sealed class StubLauncher(Func<string, IReadOnlyList<string>, CancellationToken, Task<ProcessResult>> run) : IProcessLauncher
    {
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct) =>
            run(fileName, arguments, ct);
    }

    private sealed class MemBenchmarkStore(BenchmarkState? initial = null) : IBenchmarkStore
    {
        public BenchmarkState? Current { get; private set; } = initial;
        public BenchmarkState? Load() => Current;
        public void Save(BenchmarkState state) => Current = state;
    }

    private sealed class NoProbes : IBenchmarkProbes
    {
        public BenchmarkConditions ReadConditions() => new(OnBattery: false, CpuTemperatureC: 45, PowerPlan: "Balanced", PowerMode: "Balanced");
        public Task<IdleSample?> SampleIdleAsync(TimeSpan duration, CancellationToken ct) => Task.FromResult<IdleSample?>(new IdleSample(2.0, 2.0));
        public Task<double?> StartProgramAsync(BuiltInProgram program, CancellationToken ct) => Task.FromResult<double?>(100.0);
        public Task<double?> DiskRandomReadIopsAsync(TimeSpan duration, CancellationToken ct) => Task.FromResult<double?>(10000.0);
        public Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<WinEvent>>([]);
    }

    private sealed class StubWorkflowSys : IWorkflowSystem
    {
        public Task<bool> RegisterResumeAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<bool> RemoveResumeAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<bool> RestartAsync(TimeSpan d, string m, CancellationToken ct) => Task.FromResult(true);
        public Task AbortRestartAsync(CancellationToken ct) => Task.CompletedTask;
        public TimeSpan Uptime => TimeSpan.FromHours(4);
        public RestartSignInStatus GetRestartSignIn() => new(true, false);
        public string ReportFile(DateTimeOffset when) => "/tmp/wf-report.html";
        public void SaveReport(string path, string html) { }
    }

    private sealed class MemWorkflowStore(WorkflowState initial) : IWorkflowStore
    {
        private WorkflowState _state = initial;
        public WorkflowState? Load() => WorkflowState.FromJson(_state.ToJson());
        public void Save(WorkflowState state) => _state = state;
    }

    private sealed class BlockingServiceBackend(TaskCompletionSource<bool> waitGate) : IServiceControlBackend
    {
        public ServiceState GetState(string name) => ServiceState.Running;
        public bool IsDriver(string name) => false;
        public IReadOnlyList<DependentService> GetRunningDependents(string name) => [];
        public void Start(string name) { }
        public void Stop(string name) { }
        public async Task<bool> WaitForStateAsync(string name, ServiceState target, TimeSpan timeout, CancellationToken ct)
        {
            using var reg = ct.Register(() => waitGate.TrySetCanceled(ct));
            return await waitGate.Task.ConfigureAwait(false);
        }
    }

    [Fact]
    public void CountdownText_WithLiveSeconds_UpdatesLocalizedStrings_AndPendingRestartTracksExpiry()
    {
        var t0 = new DateTimeOffset(2026, 12, 9, 19, 0, 0, TimeSpan.Zero);
        var pending = new PendingRestartCountdown(t0, TimeSpan.FromSeconds(60), "Clean restart");

        Assert.Equal(60, pending.RemainingSeconds(t0));
        Assert.Equal(1.0, pending.RemainingFraction(t0), 3);

        // At t = 0 (60 remaining), message is untouched.
        const string enMsg = "Clean restart scheduled for 60 seconds from now (60 processes prior).";
        Assert.Equal(enMsg, CountdownText.WithLiveSeconds(enMsg, 60, 60));

        // At t = 18s (42 remaining), only the "60 seconds" duration token changes — not "60 processes"!
        Assert.Equal(42, pending.RemainingSeconds(t0.AddSeconds(18)));
        Assert.Equal(
            "Clean restart scheduled for 42 seconds from now (60 processes prior).",
            CountdownText.WithLiveSeconds(enMsg, 60, 42));

        // Works across Tier-1 localized units (es, de, fr, ja).
        Assert.Equal("Reinicio en 37 segundos…", CountdownText.WithLiveSeconds("Reinicio en 60 segundos…", 60, 37));
        Assert.Equal("Neustart in 12 Sekunden…", CountdownText.WithLiveSeconds("Neustart in 60 Sekunden…", 60, 12));
        Assert.Equal("Redémarrage dans 5 secondes…", CountdownText.WithLiveSeconds("Redémarrage dans 60 secondes…", 60, 5));
        Assert.Equal("9 秒後に再起動します…", CountdownText.WithLiveSeconds("60 秒後に再起動します…", 60, 9));

        // Clamps to 0 during post-zero grace window, then expires to null once grace elapses.
        Assert.Equal(0, pending.RemainingSeconds(t0.AddSeconds(65)));
        Assert.Null(pending.RemainingSeconds(t0.AddSeconds(76)));

        // ChargerPromptCountdown tracks step changes cleanly.
        var clock = new ManualTimeProvider(t0);
        var charger = new ChargerPromptCountdown(clock);
        Assert.Equal(10, charger.RemainingSeconds(active: true, ChargerReplug.UnplugPrompt));
        clock.Advance(TimeSpan.FromSeconds(4));
        Assert.Equal(6, charger.RemainingSeconds(active: true, ChargerReplug.UnplugPrompt));
        Assert.Equal(15, charger.RemainingSeconds(active: true, ChargerReplug.ChargingPrompt));
    }

    [Fact]
    public async Task RemediationResultBanner_AndPendingRestartBanner_CountDownCleanRestart_AvoidDuplicateOnSameRoute_AndCancel()
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 9, 19, 0, 0, TimeSpan.Zero));
        var launched = new List<(string File, string Args)>();
        var commands = new SystemCommandRunner(new StubLauncher((file, args, _) =>
        {
            launched.Add((Path.GetFileName(file), string.Join(' ', args)));
            return Task.FromResult(new ProcessResult(0, "", ""));
        }));
        var session = new SessionContext(SessionMode.Local);
        var rem = new RemediationService(commands, session) { Clock = clock };
        var app = new AppServices(Remediation: rem);
        Services.AddSingleton(app);

        var nav = Services.GetRequiredService<NavigationManager>();
        nav.NavigateTo("http://localhost/module/resource-hogs");

        var actionCut = Render<RemediationActions>(p => p
            .Add(x => x.Actions, rem)
            .Add(x => x.Origin, ModuleSlugs.ResourceHogs));
        var globalCut = Render<PendingRestartBanner>();

        await rem.RunTrackedAsync(
            new AreaAction(RemediationKind.ScheduleCleanRestart, "Schedule clean restart", TargetLabel: "Clean restart"),
            ModuleSlugs.ResourceHogs);

        actionCut.WaitForAssertion(() =>
        {
            Assert.Equal("60 s left", actionCut.Find("[data-testid='remediation-restart-countdown']").TextContent.Trim());
            Assert.Contains("60 seconds", actionCut.Find("[data-testid='remediation-result']").TextContent);
        });

        // Suppressed on /module/resource-hogs because RemediationActions already displays the live countdown there.
        globalCut.Render();
        Assert.Empty(globalCut.FindAll("[data-testid='global-restart-banner']"));

        // Advance 18 seconds -> ticks down to 42 s left.
        clock.Advance(TimeSpan.FromSeconds(18));
        actionCut.Render();
        Assert.Equal("42 s left", actionCut.Find("[data-testid='remediation-restart-countdown']").TextContent.Trim());
        Assert.Contains("42 seconds", actionCut.Find("[data-testid='remediation-result']").TextContent);

        // Navigating to /history shows the global pending-restart banner with 42 s left.
        await globalCut.InvokeAsync(() => nav.NavigateTo("http://localhost/history"));
        globalCut.WaitForAssertion(() =>
        {
            Assert.NotEmpty(globalCut.FindAll("[data-testid='global-restart-banner']"));
            Assert.Equal("42 s left", globalCut.Find("[data-testid='global-restart-countdown']").TextContent.Trim());
        });

        // Clicking Cancel runs shutdown.exe /a and clears PendingRestart everywhere.
        await globalCut.InvokeAsync(() => globalCut.Find("[data-testid='global-cancel-restart']").Click());
        globalCut.WaitForAssertion(() =>
        {
            Assert.Null(rem.PendingRestart);
            Assert.Empty(globalCut.FindAll("[data-testid='global-restart-banner']"));
            Assert.Contains(launched, cmd => cmd.File.Equals("shutdown.exe", StringComparison.OrdinalIgnoreCase) && cmd.Args == "/a");
        });
    }

    [Fact]
    public async Task BenchmarkPage_CleanRestart_ShowsLiveCountdown_AndCancelAbortsShutdown()
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        JSInterop.Setup<bool>("rpdSession.isRemoteDisplay").SetResult(false);

        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 9, 19, 10, 0, TimeSpan.Zero));
        var aborted = false;
        var commands = new SystemCommandRunner(new StubLauncher((file, args, _) =>
        {
            if (Path.GetFileName(file).Equals("shutdown.exe", StringComparison.OrdinalIgnoreCase) && args.Contains("/a"))
                aborted = true;
            return Task.FromResult(new ProcessResult(0, "", ""));
        }));
        var session = new SessionContext(SessionMode.Local);
        var journal = new MemoryChangeJournal();
        var rem = new RemediationService(commands, session, journal: journal) { Clock = clock };
        var store = new MemBenchmarkStore();
        var runner = new BenchmarkRunner(new NoProbes(), resolve: (_, _) => Task.CompletedTask, delay: (_, _) => Task.CompletedTask);
        var bench = new BenchmarkService(runner, store, rem, session, delay: (_, _) => Task.CompletedTask)
        {
            Clock = clock,
            HasAgent = () => true,
        };
        var app = new AppServices(Remediation: rem, Benchmarks: bench);
        var uploader = new BenchmarkUploader(bench, app, session);

        Services.AddSingleton(bench);
        Services.AddSingleton(app);
        Services.AddSingleton<ISessionContext>(session);
        Services.AddSingleton(uploader);
        Services.AddSingleton<IChangeJournal>(journal);
        Services.AddSingleton(new UndoService(journal, commands));

        var start = await bench.BeginPassAsync(BenchmarkPhase.Before, restart: true);
        Assert.True(start.Started);
        Assert.True(bench.BeforePendingRestart);

        var cut = Render<BenchmarkPage>();
        Assert.Equal("60 s left", cut.Find("[data-testid='bench-restart-countdown']").TextContent.Trim());
        Assert.Contains("60 seconds", cut.Find("[data-testid='bench-message']").TextContent);

        clock.Advance(TimeSpan.FromSeconds(25));
        cut.Render();
        Assert.Equal("35 s left", cut.Find("[data-testid='bench-restart-countdown']").TextContent.Trim());
        Assert.Contains("35 seconds", cut.Find("[data-testid='bench-message']").TextContent);

        await cut.InvokeAsync(() => cut.Find("[data-testid='bench-cancel-restart']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.True(aborted);
            Assert.False(bench.BeforePendingRestart);
            Assert.Null(bench.PendingRestart);
            Assert.Empty(cut.FindAll("[data-testid='bench-restart-countdown']"));
        });
    }

    [Fact]
    public async Task ServiceActions_WorkingModalDialog_CountsDownLive()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 9, 19, 20, 0, TimeSpan.Zero));
        var waitGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var svcActions = new ServiceActionService(new BlockingServiceBackend(waitGate), new SessionContext(SessionMode.Local), timeout: TimeSpan.FromSeconds(30));

        var cut = Render<ServiceActions>(p => p
            .Add(x => x.Actions, svcActions)
            .Add(x => x.Clock, clock));

        var spooler = new ServiceInfo("Spooler", "Print Spooler", "RUNNING", "AUTO_START", "LocalSystem", "Spools print jobs");
        await cut.InvokeAsync(() => cut.Instance.Ask(spooler, ServiceAction.Restart));
        Assert.Equal("confirm", cut.Find("[data-testid='svc-confirm']").GetAttribute("data-state"));

        // Kick off Run without awaiting completion (WaitForStateAsync blocks on waitGate).
        _ = cut.InvokeAsync(() => cut.Find("[data-testid='svc-confirm-go']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("working", cut.Find("[data-testid='svc-confirm']").GetAttribute("data-state"));
            Assert.Contains("30 seconds", cut.Find("[data-testid='svc-working']").TextContent);
        });

        clock.Advance(TimeSpan.FromSeconds(11));
        cut.Render();
        Assert.Contains("19 seconds", cut.Find("[data-testid='svc-working']").TextContent);
        Assert.NotEmpty(cut.FindAll("[data-testid='svc-working-bar']"));

        waitGate.TrySetResult(true);
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='svc-confirm']")));
    }

    [Fact]
    public async Task WorkflowPage_RestartStep_Shows30SecondCountdownAndProgressBar()
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 9, 19, 30, 0, TimeSpan.Zero));
        var results = new ResultStore();
        var diag = new DiagnosticsService(results, []);
        var rem = new RemediationService(new SystemCommandRunner(), new SessionContext(SessionMode.Remote)) { Clock = clock };
        var bench = new BenchmarkService(new BenchmarkRunner(new NoProbes()), new MemBenchmarkStore()) { Clock = clock };
        var initial = new WorkflowState
        {
            ReviewRulesVersion = WorkflowService.CurrentReviewRulesVersion,
            Stage = WorkflowStage.Review,
            ReviewedUtc = clock.GetUtcNow(),
            Fixes = [new WorkflowFix("f1", "Trim startup apps", "why", "Startup", SuggestionRisk.Low, FixSource.Remediation, 0)],
            Approved = ["f1"],
        };
        var flow = new WorkflowService(diag, results, rem, bench, new StubWorkflowSys(), new MemWorkflowStore(initial), session: new SessionContext(SessionMode.Remote))
        {
            Clock = clock,
        };

        Services.AddSingleton(results);
        Services.AddSingleton(diag);
        Services.AddSingleton(bench);
        Services.AddSingleton(flow);
        Services.AddSingleton(new ChecksScreenState(diag, results));
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Remote));
        Services.AddSingleton(new AppServices(Workflow: flow, Benchmarks: bench, Remediation: rem));

        var err = await flow.StartAsync();
        Assert.Null(err);
        Assert.Equal(WorkflowStage.RestartBefore, flow.State.Stage);
        Assert.Equal(30, flow.RestartRemainingSeconds);

        var cut = Render<WorkflowPage>();
        Assert.Equal("30 s left", cut.Find("[data-testid='wf-restart-countdown']").TextContent.Trim());
        Assert.Contains("30 s left", cut.Find(".wf-step.wf-rebooting .wf-step-caption").TextContent);

        clock.Advance(TimeSpan.FromSeconds(12));
        cut.Render();
        Assert.Equal("18 s left", cut.Find("[data-testid='wf-restart-countdown']").TextContent.Trim());
        Assert.Contains("18 s left", cut.Find(".wf-step.wf-rebooting .wf-step-caption").TextContent);
        Assert.Contains("40%", cut.Find(".wf-step.wf-rebooting .wf-step-bar > div").GetAttribute("style"));
    }
}
