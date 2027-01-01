using System.Collections.Concurrent;
using Bunit;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Checks;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.TestPlan;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;

namespace RemotePCDiagnostics.Tests;

/// <summary>A service: check with one of the shop's configurations, fix, check again, reports.</summary>
public sealed class ServicePageTests : BunitContext
{
    private sealed class Sys : IWorkflowSystem
    {
        public readonly ConcurrentQueue<string> Calls = new();
        public readonly ConcurrentDictionary<string, string> Saved = new();
        public TimeSpan Uptime { get; set; } = TimeSpan.FromDays(1);
        public Task<bool> RegisterResumeAsync(CancellationToken ct) { Calls.Enqueue("register"); return Task.FromResult(RegisterOk); }
        public bool RegisterOk { get; set; } = true;
        public Task<bool> RemoveResumeAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<bool> RestartAsync(TimeSpan d, string m, CancellationToken ct) { Calls.Enqueue("restart"); return Task.FromResult(true); }
        public Task AbortRestartAsync(CancellationToken ct) => Task.CompletedTask;
        public RestartSignInStatus GetRestartSignIn() => new(false, true);
        public string ReportFile(DateTimeOffset when) => "report.html";
        /// <summary>Set to have the files really written, for the page to read.</summary>
        public string Folder { get; set; } = "";
        public string CertificateFile(DateTimeOffset when, string id) => Path.Combine(Folder, $"certificate {Saved.Count}.html");
        public void SaveReport(string path, string html) { Saved[path] = html; if (Folder.Length > 0 && path.StartsWith(Folder, StringComparison.Ordinal)) File.WriteAllText(path, html); }
    }
    private sealed class FlowStore : IWorkflowStore
    {
        public WorkflowState? State;
        public WorkflowState? Load() => State is null ? null : WorkflowState.FromJson(State.ToJson());
        public void Save(WorkflowState s) => State = s;
    }
    private sealed class Probes : IBenchmarkProbes
    {
        public string Plan = "Balanced";
        public BenchmarkConditions ReadConditions() => new(false, 50, Plan);
        public Task<IdleSample?> SampleIdleAsync(TimeSpan d, CancellationToken ct) => Task.FromResult<IdleSample?>(new(5, 50));
        public Task<double?> StartProgramAsync(BuiltInProgram p, CancellationToken ct) => Task.FromResult<double?>(300);
        public Task<double?> DiskRandomReadIopsAsync(TimeSpan d, CancellationToken ct) => Task.FromResult<double?>(5000);
        public Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<WinEvent>>([]);
    }
    private sealed class BenchStore : IBenchmarkStore { private BenchmarkState? _s; public BenchmarkState? Load() => _s; public void Save(BenchmarkState s) => _s = s; }

    private static readonly AreaAction PowerPlan = new(RemediationKind.SetBalancedPowerPlan, "Switch to Balanced");
    private static DiagnosticResult Area(string name, DiagnosticStatus status, params AreaAction[] actions)
    {
        var level = status == DiagnosticStatus.Ok ? AreaLevel.Ok : AreaLevel.Warning;
        return new(name, status, status == DiagnosticStatus.Ok ? "Fine" : "Something is wrong", DateTimeOffset.Now,
            new AreaReport([new AreaCard("c", "Card", level, "Headline", "", [], [], Actions: actions)], "x", status));
    }

    private readonly ConcurrentQueue<string> _ran = new();
    /// <summary>What each test finds; change it to have the PC fixed.</summary>
    private readonly ConcurrentDictionary<string, DiagnosticResult> _finds = new();
    private readonly Sys _sys = new();
    private readonly FlowStore _store = new();
    private readonly ResultStore _results = new();
    private readonly TestSettingsService _tests = new(new MemoryTestSettingsStore());
    private DiagnosticsService _diag = null!;
    private BenchmarkService _bench = null!;
    private readonly Probes _probes = new();
    private BenchQaRunner _qa = null!;

    /// <summary>Set to keep the tests running until it finishes.</summary>
    private Task _hold = Task.CompletedTask;

    private IDiagnosticModule Module(string slug) => new FakeModule(slug, async ct => { _ran.Enqueue(slug); await _hold.WaitAsync(ct); return _finds.GetValueOrDefault(slug) ?? Area(slug, DiagnosticStatus.Ok); });

    private WorkflowService Make(MemorySuggestionService? memory = null, bool cooling = false, IWorkflowStore? store = null)
    {
        if (_diag is null)
        {
            _diag = new DiagnosticsService(_results, [Module(ModuleSlugs.Osquery), Module(ModuleSlugs.BatteryPower), Module(ModuleSlugs.Sound), Module(ModuleSlugs.Webcam), Module(ModuleSlugs.UsbPortCheck),
                .. cooling ? (IDiagnosticModule[])[Module(ModuleSlugs.Cooling)] : [],
                .. memory is null ? (IDiagnosticModule[])[] : [new MemoryScanModule(() => memory), new StorageScanModule(() => memory)]], checks: _tests);
            _bench = new BenchmarkService(new BenchmarkRunner(_probes, resolve: (_, _) => Task.CompletedTask), new BenchStore());
            _bench.UpdateSettings(new BenchmarkSettings { Runs = 1, IdleSample = TimeSpan.Zero, CpuSingleRun = TimeSpan.FromMilliseconds(20), CpuMultiRun = TimeSpan.FromMilliseconds(20), DiskRun = TimeSpan.Zero });
        }
        var fixes = new RemediationService(new SystemCommandRunner(new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("{}"))), new SessionContext(SessionMode.Remote),
            settings: new FakeSystemSettings { DefaultDns = "" });
        var flow = new WorkflowService(_diag, _results, fixes, _bench, _sys, store ?? _store, memory, session: new SessionContext(SessionMode.Remote), delay: (_, _) => Task.CompletedTask)
        {
            Tests = _tests,
        };
        _qa = new BenchQaRunner(_diag, _results, flow) { Tests = _tests };
        flow.RunTests = _qa.RunForServiceAsync;
        return flow;
    }

    private static MemorySuggestionService Memory() => new(new ThreadSafetyAuditTests.SlowMemorySystem(_ =>
        Task.FromResult(new MemorySnapshot(new MemoryReading(16L << 30, 8L << 30), []))), settle: TimeSpan.Zero);

    private static ServicePlan Plan(params string[] tests) => new() { Name = "Bench", Tests = tests, MakeCertificate = true };

    private static async Task Until(Func<bool> done)
    {
        for (var i = 0; i < 1000 && !done(); i++) await Task.Delay(10);
        Assert.True(done());
    }

    [Fact]
    public async Task First_check_runs_exactly_the_services_tests_whatever_the_PC_has_ticked()
    {
        _tests.SetTest("BatteryPower", false); // off on this PC, on in this service
        _finds[ModuleSlugs.BatteryPower] = Area(ModuleSlugs.BatteryPower, DiagnosticStatus.Warning, PowerPlan);
        _finds[ModuleSlugs.Webcam] = Area(ModuleSlugs.Webcam, DiagnosticStatus.Warning);
        _results.Set(Area(ModuleSlugs.Sound, DiagnosticStatus.Error)); // an old result of a test that isn't part of it
        var flow = Make();
        await flow.StartServiceAsync(Plan("Osquery", "BatteryPower", "Webcam"));

        Assert.Equal([ModuleSlugs.BatteryPower, ModuleSlugs.Osquery, ModuleSlugs.Webcam], _ran.Order());
        Assert.Equal(WorkflowStage.Review, flow.State.Stage);
        Assert.Equal(ModuleSlugs.BatteryPower, Assert.Single(flow.State.Fixes).Module);
        Assert.Equal(2, flow.State.Findings.Count); // not the old Sound result
        Assert.Equal(3, flow.State.Service!.First.Count);
        Assert.NotNull(flow.State.Service.FirstReportPath);
        Assert.Null(_tests.ServiceTests);
        Assert.False(_tests.Settings.IsOn("BatteryPower")); // the PC's own settings are untouched
        Assert.False(flow.DismissParkedReview());          // leaving the page keeps it
    }

    [Fact]
    public async Task Fixes_restart_check_again_and_the_reports_show_before_and_after()
    {
        _finds[ModuleSlugs.BatteryPower] = Area(ModuleSlugs.BatteryPower, DiagnosticStatus.Warning, PowerPlan);
        var flow = Make();
        await flow.StartServiceAsync(Plan("Osquery", "BatteryPower"));
        _ran.Clear();
        Assert.Null(await flow.StartAsync());
        await Until(() => flow.State.Stage == WorkflowStage.RestartAfter && !flow.Busy);
        Assert.Equal(["register", "restart"], _sys.Calls); // no speed test in this service: one restart, after the fixes
        Assert.Empty(_ran);

        _finds[ModuleSlugs.BatteryPower] = Area(ModuleSlugs.BatteryPower, DiagnosticStatus.Ok);
        _sys.Uptime = TimeSpan.Zero;
        var after = Make(); // the app after the restart
        await after.ResumeAsync();
        Assert.Equal(WorkflowStage.Done, after.State.Stage);
        Assert.Equal([ModuleSlugs.BatteryPower, ModuleSlugs.Osquery], _ran.Order());
        var service = after.State.Service!;
        Assert.Equal(DiagnosticStatus.Warning, service.First.Single(t => t.Id == "BatteryPower").Status);
        Assert.Equal(DiagnosticStatus.Ok, service.Last.Single(t => t.Id == "BatteryPower").Status);
        Assert.True(_sys.Saved.ContainsKey(service.CertificatePath!));
        Assert.NotNull(after.State.ReportHtml);
    }

    [Fact]
    public async Task Nothing_to_fix_goes_straight_to_the_reports()
    {
        var flow = Make();
        await flow.StartServiceAsync(Plan("Osquery") with { MakeCertificate = false });
        Assert.Empty(flow.State.Fixes);
        Assert.Null(await flow.StartAsync());
        await Until(() => flow.State.Stage == WorkflowStage.Done);
        Assert.Empty(_sys.Calls); // no restart
        Assert.Null(flow.State.Service!.CertificatePath);
        Assert.Single(_ran);
        Assert.DoesNotContain("measurement", flow.State.ReportHtml); // no benchmark in it: nothing about speed
    }

    [Fact]
    public async Task Start_needs_a_ticked_test()
    {
        var flow = Make();
        _tests.Update(s => s.WithTests(s.Preset.Tests.ToDictionary(t => t, t => t == "Osquery")));
        var cut = Page(flow);
        cut.Press("[data-testid='service-modify']");
        foreach (var group in cut.FindAll("[data-testid^='tp-group-toggle-']").Select(g => g.GetAttribute("data-testid")).ToList()) cut.Press($"[data-testid='{group}']");
        foreach (var tick in cut.FindAll("[data-testid^='tp-tick-']").Select(t => t.GetAttribute("data-testid")).ToList())
            if (cut.FindAll($"[data-testid='{tick}']") is [var box] && box.HasAttribute("checked")) cut.Set($"[data-testid='{tick}']", false);
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='service-nothing-ticked']")));
        Assert.True(cut.Find("[data-testid='wf-start-checks']").HasAttribute("disabled"));
        cut.Press("[data-testid='service-undo-changes']");
        cut.WaitForAssertion(() => Assert.False(cut.Find("[data-testid='wf-start-checks']").HasAttribute("disabled")));
        await Task.CompletedTask;
    }

    [Fact]
    public void Fixes_that_failed_are_shown_and_the_report_does_not_say_nothing_was_needed()
    {
        var state = new WorkflowState
        {
            Stage = WorkflowStage.Done, Machine = "PC", Service = new ServicePlan { Tests = ["Osquery"] },
            Outcomes = [new FixOutcome("f", "Clean the disk", false, "Access denied")],
        };
        _store.Save(state);
        var cut = Page(Make());
        Assert.Contains("Access denied", cut.Find("[data-testid='service-failed-fixes']").TextContent);
        Assert.DoesNotContain("No changes were needed", ClientReport.Build(state, null, null, BenchmarkComparison.Build(null, null), DateTimeOffset.Now));
    }

    [Fact]
    public async Task Benchmark_measures_the_services_tests_before_and_after_whatever_the_Benchmark_page_has_ticked()
    {
        _finds[ModuleSlugs.BatteryPower] = Area(ModuleSlugs.BatteryPower, DiagnosticStatus.Warning, PowerPlan);
        var flow = Make();
        _bench.UpdateSettings(_bench.Settings with { Goal = BenchmarkGoals.Browsing, Enabled = [BenchmarkKind.DnsLookup] });
        await flow.StartServiceAsync(Plan("BatteryPower", TestPlan.TestCatalog.Benchmark) with { BenchmarkTests = ["ProgramStart", "DiskLatency", "AiNpuTokens"] });
        Assert.Null(await flow.StartAsync());
        await Until(() => flow.State.Stage == WorkflowStage.RestartBefore && !flow.Busy);
        _sys.Uptime = TimeSpan.Zero;
        var second = Make();
        await second.ResumeAsync();
        await Until(() => second.State.Stage == WorkflowStage.RestartAfter && !second.Busy);
        Assert.Equal([BenchmarkKind.ProgramStart, BenchmarkKind.DiskLatency], _bench.Before!.EnabledKinds!); // this PC has no NPU
        _bench.UpdateSettings(_bench.Settings with { Enabled = [BenchmarkKind.DnsLookup] });
        var third = Make();
        await third.ResumeAsync();
        Assert.Equal(WorkflowStage.Done, third.State.Stage);
        Assert.Equal([BenchmarkKind.ProgramStart, BenchmarkKind.DiskLatency], _bench.After!.EnabledKinds!);
    }

    [Fact]
    public async Task Certificate_run_measures_the_test_lists_benchmark_tests()
    {
        Make();
        _bench.UpdateSettings(_bench.Settings with { Enabled = [BenchmarkKind.DnsLookup] });
        _tests.Update(s => s.WithTests(TestPlan.BenchmarkTestList.All.ToDictionary(b => TestPlan.BenchmarkTestList.TickId(b.Id), b => b.Id == "DiskLatency")));
        var qa = new BenchQaRunner(_diag, _results, benchmarks: _bench) { Tests = _tests };
        await qa.RunIntakeAsync([BenchQaRunner.BenchmarkItemId], ct: Xunit.TestContext.Current.CancellationToken);
        Assert.Equal([BenchmarkKind.DiskLatency], _bench.Before!.EnabledKinds!);
    }

    [Fact]
    public async Task A_benchmark_in_the_review_measures_the_services_own_tests_as_the_before_pass()
    {
        var flow = Make();
        var qa = new BenchQaRunner(_diag, _results, benchmarks: _bench) { Tests = _tests };
        flow.RunTests = qa.RunForServiceAsync;
        var plan = Plan("BatteryPower", TestPlan.TestCatalog.Benchmark) with { BenchmarkTests = ["DiskLatency"] };
        await flow.StartServiceAsync(plan);
        Assert.Equal([BenchmarkKind.DiskLatency], _bench.Before!.EnabledKinds!);

        flow.Reset();
        await flow.StartServiceAsync(plan with { BenchmarkTests = ["ProgramStart"] }); // an earlier before pass doesn't turn this one into the after pass
        Assert.Equal([BenchmarkKind.ProgramStart], _bench.Before!.EnabledKinds!);
        Assert.Null(_bench.After);
    }

    [Fact]
    public async Task Quick_checks_run_before_the_cooling_test_and_the_status_counts_them()
    {
        var flow = Make(cooling: true);
        var said = new ConcurrentQueue<string>();
        flow.Changed += () => said.Enqueue(flow.Status ?? "");
        await flow.StartServiceAsync(Plan("Cooling", "Sound", "BatteryPower"));
        Assert.Equal([ModuleSlugs.BatteryPower, ModuleSlugs.Sound, ModuleSlugs.Cooling], _ran);
        Assert.Contains(RemotePCDiagnostics.Core.Localization.CoreText.L("Workflow.RunningProgress", 2, 3), said);
    }

    [Fact]
    public async Task Only_the_benchmark_ticked_measures_it_once_and_runs_no_checks_or_scans()
    {
        var memory = Memory();
        var flow = Make(memory);
        var qa = _qa = new BenchQaRunner(_diag, _results, benchmarks: _bench) { Tests = _tests };
        flow.RunTests = qa.RunForServiceAsync;
        var passes = 0;
        var whileMeasuring = new ConcurrentQueue<string>();
        _bench.PassFinished += _ => passes++;
        var cut = Page(flow);
        flow.Changed += () => { if (_bench.Running is not null) whileMeasuring.Enqueue(string.Join(",", flow.CheckItems.Select(c => $"{c.Id} {c.Status}"))); };
        await flow.StartServiceAsync(Plan(TestPlan.TestCatalog.Benchmark) with { BenchmarkTests = ["DiskLatency"] });

        Assert.Contains("Benchmark Running", whileMeasuring);
        Assert.Equal(("Benchmark", DiagnosticStatus.Ok), (Assert.Single(flow.CheckItems).Id, flow.CheckItems[0].Status));
        Assert.Empty(_ran);
        Assert.Null(memory.Snapshot);
        Assert.False(memory.StorageScanned);
        Assert.Empty(flow.State.Fixes);
        await Until(() => flow.State.Stage == WorkflowStage.Done && !flow.Busy); // no Fix step: nobody has to press anything
        cut.WaitForAssertion(() => Assert.Contains(RemotePCDiagnostics.Core.Localization.CoreText.L("Status.Skipped"), cut.Find("[data-testid='service-step-2']").TextContent), TimeSpan.FromSeconds(10));
        Dump("6-benchmark-only", cut.Markup);
        Assert.Equal(1, passes); // nothing to fix: the first check's numbers count
        Assert.Contains("report-speed-once", flow.State.ReportHtml);
        Assert.Contains(Benchmarks.Info(BenchmarkKind.DiskLatency).Title, cut.Find("[data-testid='service-speed']").TextContent);
        Assert.Contains(Benchmarks.Info(BenchmarkKind.DiskLatency).Title, flow.State.ReportHtml);
        Assert.DoesNotContain("couldn't be taken", System.Net.WebUtility.HtmlDecode(flow.State.ReportHtml));
        Assert.Empty(_sys.Calls);

        // A benchmark somebody runs later has its own numbers: the finished service keeps the ones it measured, also when its report is written again.
        var measured = _bench.Before!;
        await _bench.RunAsync(BenchmarkPhase.Before, CancellationToken.None);
        Assert.NotEqual(measured.TimeUtc, _bench.Before!.TimeUtc);
        flow.RefreshReportBranding();
        Assert.Equal(measured.TimeUtc, flow.Speed.Before!.TimeUtc);
        Assert.Equal(measured.TimeUtc, flow.ReviewBenchmark!.TimeUtc);
        Assert.Contains("report-speed-once", flow.State.ReportHtml);

        // The portal reads the run's own numbers, not the later ones.
        using (var doc = System.Text.Json.JsonDocument.Parse((await Portal(flow).StateAsync(new(), Xunit.TestContext.Current.CancellationToken)).Json))
        {
            var speed = doc.RootElement.GetProperty("speed");
            Assert.Equal(measured.TimeUtc.ToString("O"), speed.GetProperty("beforeAt").GetString());
            Assert.Equal("DiskLatency", speed.GetProperty("tests")[0].GetProperty("id").GetString());
            Assert.False(speed.TryGetProperty("afterAt", out _));
            Assert.True(doc.RootElement.TryGetProperty("checksStartedAt", out _));
        }

        // A report saved before runs kept their own numbers doesn't take over a later benchmark's, on the page or when it's written again.
        var saved = new FlowStore();
        saved.Save(flow.State with { Speed = null });
        var old = Make(store: saved);
        Assert.Null(old.Speed.Before);
        Assert.Null(old.MeasuredSpeed);
        old.RefreshReportBranding();
        Assert.Equal(new WorkflowSpeed(null, null), old.State.Speed);
        saved.Save(flow.State with { Speed = null, FinishedUtc = DateTimeOffset.UtcNow.AddMinutes(1) }); // the pass from before it finished is its own
        Assert.NotNull(Make(store: saved).Speed.Before);
    }

    private static DiagnosticResult OldCooling(DateTimeOffset at)
    {
        var area = new AreaReport([RemotePCDiagnostics.Core.Cooling.CoolingJudge.Samples(
            [new(0, RemotePCDiagnostics.Core.Cooling.CoolingRules.Idle, 45, 5, 1600), new(30, RemotePCDiagnostics.Core.Cooling.CoolingRules.Load, 78, 98, 3400), new(90, RemotePCDiagnostics.Core.Cooling.CoolingRules.Cool, 52, 8, 2200)],
            RemotePCDiagnostics.Core.Cooling.CoolingRules.Default)], "Old cooling run", DiagnosticStatus.Ok);
        return new DiagnosticResult<AreaReport>(ModuleSlugs.Cooling, DiagnosticStatus.Ok, area.Summary, at, area);
    }

    private RemotePCDiagnostics.Commands.WorkflowCommands Portal(WorkflowService flow) => new(flow, new ChecksScreenState(_diag, _results), _diag, _results, _bench,
        new AppServices(BenchQa: _qa), new SessionContext(SessionMode.Remote));

    [Fact]
    public async Task Results_from_before_the_service_stay_out_of_its_certificate_and_reports_but_are_kept()
    {
        var flow = Make(cooling: true);
        _qa = new BenchQaRunner(_diag, _results, benchmarks: _bench) { Tests = _tests };
        flow.RunTests = _qa.RunForServiceAsync;
        var old = OldCooling(DateTimeOffset.Now.AddDays(-1));
        _results.Set(old);
        _results.Set(Area(ModuleSlugs.Sound, DiagnosticStatus.Error));
        Assert.NotNull(HardwareQaCertificate.Capture(_results, "PC", DateTimeOffset.Now).StressCharts); // the old run has a chart

        await flow.StartServiceAsync(Plan(TestPlan.TestCatalog.Benchmark) with { BenchmarkTests = ["DiskLatency"] });
        var portal = Portal(flow);
        var intake = (await portal.ActAsync(new("build_report"), Xunit.TestContext.Current.CancellationToken)).Message!;
        Assert.DoesNotContain("Something is wrong", intake);
        Assert.DoesNotContain("Old cooling run", intake);

        await Until(() => flow.State.Stage == WorkflowStage.Done && !flow.Busy);
        var html = flow.BuildHardwareQaCertificate(out var certificate, out _, stage: HardwareQaStage.Final);
        Assert.Null(certificate.StressCharts);
        Assert.NotNull(certificate.Benchmark);
        Assert.DoesNotContain("qa-items-table", html); // only the speed was measured
        var published = (await portal.ActAsync(new("build_qa"), Xunit.TestContext.Current.CancellationToken)).Message!;
        Assert.DoesNotContain("Old cooling run", published);
        Assert.DoesNotContain("Something is wrong", published);
        Assert.Same(old, _results.Get(ModuleSlugs.Cooling)); // still on the Stress page

        // The next service doesn't measure the speed: the last one's numbers aren't its own.
        flow.Reset();
        await flow.StartServiceAsync(Plan("BatteryPower"));
        flow.BuildHardwareQaCertificate(out certificate, out _, stage: HardwareQaStage.Intake);
        Assert.Null(certificate.Benchmark);
        Assert.Null(certificate.StressCharts);
        Assert.Null(flow.ReviewBenchmark);
        Assert.Equal(["BatteryPower"], flow.State.Service!.First.Select(t => t.Id));
    }

    [Fact]
    public async Task Benchmark_fixes_are_offered_only_when_the_service_ran_the_benchmark()
    {
        _probes.Plan = "Power saver";
        var flow = Make();
        _qa = new BenchQaRunner(_diag, _results, benchmarks: _bench) { Tests = _tests };
        flow.RunTests = _qa.RunForServiceAsync;
        await flow.StartServiceAsync(Plan(TestPlan.TestCatalog.Benchmark, "Sound") with { BenchmarkTests = ["CpuSingle"] });
        var fix = Assert.Single(flow.State.Fixes);
        Assert.Equal((RemediationKind.SetBalancedPowerPlan, true), (fix.Remediation!.Kind, flow.State.IsApproved(fix.Id)));

        // Kept, with its tick, when a test is run again.
        flow.SetApproved(fix.Id, false);
        await flow.RetestAsync("Sound");
        Assert.Equal(fix.Id, Assert.Single(flow.State.Fixes).Id);
        Assert.False(flow.State.IsApproved(fix.Id));

        // Only the benchmark, and something to fix: the Fix step is there.
        flow.Reset();
        var only = Plan(TestPlan.TestCatalog.Benchmark) with { BenchmarkTests = ["CpuSingle"] };
        await flow.StartServiceAsync(only);
        Assert.Equal(WorkflowStage.Review, flow.State.Stage);
        Assert.Single(flow.State.Fixes);
        Dump("8-benchmark-fix", Page(flow).Markup);

        // The processor wasn't measured, so its fix isn't offered; without a benchmark none is.
        flow.Reset();
        await flow.StartServiceAsync(Plan(TestPlan.TestCatalog.Benchmark, "Sound") with { BenchmarkTests = ["DiskLatency"] });
        Assert.Empty(flow.State.Fixes);
        flow.Reset();
        await flow.StartServiceAsync(Plan("Sound"));
        Assert.Empty(flow.State.Fixes);
    }

    [Fact]
    public async Task A_fix_a_check_found_too_is_listed_once()
    {
        _probes.Plan = "Power saver";
        _finds[ModuleSlugs.BatteryPower] = Area(ModuleSlugs.BatteryPower, DiagnosticStatus.Warning, new AreaAction(RemediationKind.SetBalancedPowerPlan, "Switch to Balanced", RemediationService.BalancedPlanGuid));
        var flow = Make();
        _qa = new BenchQaRunner(_diag, _results, benchmarks: _bench) { Tests = _tests };
        flow.RunTests = _qa.RunForServiceAsync;
        await flow.StartServiceAsync(Plan(TestPlan.TestCatalog.Benchmark, "BatteryPower") with { BenchmarkTests = ["CpuSingle"] });
        Assert.Equal(ModuleSlugs.BatteryPower, Assert.Single(flow.State.Fixes).Module);
    }

    [Fact]
    public async Task A_ticked_test_that_did_not_run_does_not_show_its_older_result()
    {
        var flow = Make(cooling: true);
        _results.Set(OldCooling(DateTimeOffset.Now.AddDays(1))); // even when the clock was ahead then
        flow.RunTests = (_, _, _) => Task.FromResult(true);
        await flow.StartServiceAsync(Plan("Cooling"));
        Assert.Empty(flow.State.Service!.First);
        flow.BuildHardwareQaCertificate(out var certificate, out _, stage: HardwareQaStage.Intake);
        Assert.Null(certificate.StressCharts);
        Assert.DoesNotContain(certificate.Items, i => i.Id == "cooling" && i.Status == DiagnosticStatus.Ok);
    }

    [Fact]
    public async Task Memory_and_storage_scans_run_when_they_are_ticked_like_any_other_test()
    {
        var memory = Memory();
        var flow = Make(memory);
        await flow.StartServiceAsync(Plan("BatteryPower"));
        Assert.Equal([ModuleSlugs.BatteryPower], flow.CheckItems.Select(c => c.Id));
        Assert.Null(memory.Snapshot);

        flow.Reset();
        _tests.SetTest("MemoryScan", false); // off on this PC, on in this service
        await flow.StartServiceAsync(Plan("MemoryScan"));
        Assert.Equal(("MemoryScan", DiagnosticStatus.Ok), (Assert.Single(flow.State.Service!.First).Id, flow.State.Service!.First[0].Status));
        Assert.NotNull(memory.Snapshot);
        Assert.False(memory.StorageScanned);

        flow.Reset();
        await flow.StartServiceAsync(Plan("StorageScan"));
        Assert.Equal(["StorageScan"], flow.CheckItems.Select(c => c.Id));
        Assert.True(memory.StorageScanned);
    }

    [Fact]
    public async Task Test_again_updates_the_list_and_keeps_the_ticks()
    {
        _finds[ModuleSlugs.BatteryPower] = Area(ModuleSlugs.BatteryPower, DiagnosticStatus.Warning, PowerPlan);
        _finds[ModuleSlugs.Webcam] = Area(ModuleSlugs.Webcam, DiagnosticStatus.Warning);
        var flow = Make();
        await flow.StartServiceAsync(Plan("BatteryPower", "Webcam"));
        flow.SetApproved(flow.State.Fixes[0].Id, false);
        _ran.Clear();
        _finds[ModuleSlugs.Webcam] = Area(ModuleSlugs.Webcam, DiagnosticStatus.Ok);
        await flow.RetestAsync("Webcam");
        Assert.Equal([ModuleSlugs.Webcam], _ran);
        Assert.Empty(flow.State.Approved);
        Assert.Equal(DiagnosticStatus.Ok, flow.CurrentResults.Single(t => t.Id == "Webcam").Status);
        Assert.Equal(DiagnosticStatus.Warning, flow.State.Service!.First.Single(t => t.Id == "Webcam").Status); // the first check stays as it was
    }

    [Fact]
    public async Task A_test_run_again_stays_in_the_list_with_Cancel_and_keeps_what_it_found_when_cancelled()
    {
        _finds[ModuleSlugs.Webcam] = Area(ModuleSlugs.Webcam, DiagnosticStatus.Warning);
        var flow = Make();
        await flow.StartServiceAsync(Plan("BatteryPower", "Webcam"));
        var found = _results.Get(ModuleSlugs.Webcam);
        var cut = Page(flow);
        _hold = new TaskCompletionSource().Task;
        cut.Press("[data-testid='service-retest-Webcam']");
        await Until(() => _results.Get(ModuleSlugs.Webcam).Status == DiagnosticStatus.Running);
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='service-person-Webcam'] .btn-stop")), TimeSpan.FromSeconds(10));
        Assert.Contains("Something is wrong", cut.Find("[data-testid='service-person-Webcam']").TextContent);

        cut.Press("[data-testid='service-person-Webcam'] .btn-stop");
        await Until(() => !flow.Busy);
        Assert.Same(found, _results.Get(ModuleSlugs.Webcam));
        Assert.Equal(DiagnosticStatus.Warning, flow.CurrentResults.Single(t => t.Id == "Webcam").Status);
    }

    [Fact]
    public void A_check_cut_off_by_a_closed_app_says_so_also_when_the_Agent_connects_later()
    {
        var flow = Make();
        _store.State = new WorkflowState { Stage = WorkflowStage.Checking, Service = Plan("Osquery") with { StartedUtc = DateTimeOffset.UtcNow } };
        Assert.True(flow.Reload());
        Assert.Equal(WorkflowStage.Idle, flow.State.Stage);
        Assert.Contains("closed", Page(flow).Find("[data-testid='wf-error']").TextContent);

        _store.State = _store.State with { Service = Plan("Osquery") with { StartedUtc = DateTimeOffset.UtcNow.AddDays(-3) } };
        Assert.Null(Make().State.Error); // old news
    }

    [Fact]
    public async Task Certificate_is_made_on_the_report_step_from_the_results_there_are()
    {
        var flow = Make();
        await flow.StartServiceAsync(Plan("Osquery") with { MakeCertificate = false });
        Assert.False(flow.MakeCertificate()); // not before the service is finished
        Assert.Null(await flow.StartAsync());
        await Until(() => flow.State.Stage == WorkflowStage.Done && !flow.Busy);
        _ran.Clear();
        var cut = Page(flow);
        Assert.Empty(cut.FindAll("[data-testid='qa-save-html']"));
        // It says first what the certificate will hold: only this service's test.
        Assert.Contains("Tests it will show: 1.", cut.Find("[data-testid='service-certificate-contents']").TextContent);
        Assert.Equal((1, 0), flow.CertificateContents());
        Dump("7-no-certificate", cut.Markup);

        await cut.PressAsync("[data-testid='service-make-certificate']");
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='qa-save-html']")), TimeSpan.FromSeconds(10));
        Assert.Empty(cut.FindAll("[data-testid='service-make-certificate']"));
        Assert.True(_sys.Saved.ContainsKey(flow.State.Service!.CertificatePath!));
        Assert.Equal(WorkflowStage.Done, flow.State.Stage);
        Assert.Empty(_ran);
    }

    /// <summary>Removes the folder of saved reports, also when the test failed.</summary>
    protected override async ValueTask DisposeAsyncCore()
    {
        await base.DisposeAsyncCore();
        if (_sys.Folder.Length > 0 && Directory.Exists(_sys.Folder)) Directory.Delete(_sys.Folder, true);
    }

    private ChecksScreenState _screen = null!;

    private IRenderedComponent<ServicePage> Page(WorkflowService flow, IFileSaveDialog? dialog = null, IElevationContext? agent = null)
    {
        Register(flow, dialog, agent);
        return Render<ServicePage>();
    }

    private void Register(WorkflowService flow, IFileSaveDialog? dialog = null, IElevationContext? agent = null)
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        Services.AddSingleton(_results); Services.AddSingleton(_diag); Services.AddSingleton(_bench); Services.AddSingleton(flow);
        Services.AddSingleton(_screen = new ChecksScreenState(_diag, _results));
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Remote));
        Services.AddSingleton(new AppServices(Workflow: flow, BenchQa: _qa, Benchmarks: _bench, TestSettings: _tests, SaveDialog: dialog, Elevation: agent));
    }

    private static void Dump(string name, string markup)
    {
        if (Environment.GetEnvironmentVariable("RPCD_DUMP_PAGES") is { Length: > 0 } folder) File.WriteAllText(Path.Combine(folder, name + ".html"), markup);
    }

    [Fact]
    public async Task Certificate_contents_count_a_chosen_test_that_did_not_run()
    {
        var flow = Make();
        await flow.StartServiceAsync(Plan("Osquery", "BatteryPower") with { MakeCertificate = false });
        Assert.Null(flow.CertificateContents()); // not before the service is finished
        Assert.Null(await flow.StartAsync());
        await Until(() => flow.State.Stage == WorkflowStage.Done && !flow.Busy);
        Assert.Equal((2, 0), flow.CertificateContents());
        _results.Set(DiagnosticResult.NotRun(ModuleSlugs.BatteryPower));
        Assert.Equal((1, 1), flow.CertificateContents());
        Assert.Null(flow.State.Service!.CertificatePath); // only looked at, nothing made
    }

    [Fact]
    public async Task Fixed_problems_can_be_undone_from_a_button_on_the_report_step()
    {
        _finds[ModuleSlugs.BatteryPower] = Area(ModuleSlugs.BatteryPower, DiagnosticStatus.Warning, PowerPlan);
        var flow = Make();
        await flow.StartServiceAsync(Plan("Osquery", "BatteryPower"));
        Assert.Null(await flow.StartAsync());
        await Until(() => flow.State.Stage == WorkflowStage.RestartAfter && !flow.Busy);
        _sys.Uptime = TimeSpan.Zero;
        var after = Make();
        await after.ResumeAsync();
        var cut = Page(after);

        cut.Press("[data-testid='service-review-fixes']");

        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='wf-report-box']")));
        Assert.Empty(cut.FindAll("[data-testid='service-review-fixes']"));
    }

    [Fact]
    public async Task Page_goes_from_choosing_a_configuration_to_the_reports()
    {
        _tests.SetPcKind(PcKinds.Laptop);
        _finds[ModuleSlugs.BatteryPower] = Area(ModuleSlugs.BatteryPower, DiagnosticStatus.Warning, PowerPlan);
        _finds[ModuleSlugs.Webcam] = Area(ModuleSlugs.Webcam, DiagnosticStatus.Warning);
        var flow = Make();
        var cut = Page(flow);

        Dump("1-choose", cut.Markup);
        // Step 1: the shop's standard configuration is picked.
        Assert.Contains("is-picked", cut.Find("[data-testid='service-config-standard']").ClassList);
        Assert.Contains("Tests: 6, and a QA certificate", cut.Find("[data-testid='service-config-standard']").TextContent); // only what this PC can run
        Assert.Empty(cut.FindAll("[data-testid='service-modify-list']"));
        Dump("1-choose", cut.Markup);

        cut.Press("[data-testid='service-modify']");
        cut.Press("[data-testid='tp-group-toggle-hw-checks']");
        cut.Set("[data-testid='tp-tick-Sound']", false);
        cut.WaitForAssertion(() => Assert.Contains("Tests: 5", cut.Find("[data-testid='service-config-standard']").TextContent));
        Assert.NotNull(cut.Find("[data-testid='service-undo-changes']"));
        Assert.Empty(cut.FindAll("[data-testid='service-make-certificate']")); // chosen on the report step
        Dump("2-modify", cut.Markup);
        cut.Press("[data-testid='tp-group-toggle-bench']");
        cut.Set("[data-testid='tp-tick-UsbPortCheck']", false);
        cut.Press("[data-testid='tp-group-toggle-certificate']");
        cut.Set("[data-testid='tp-tick-Benchmark']", false);

        cut.Press("[data-testid='wf-start-checks']");
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='service-problems']")), TimeSpan.FromSeconds(10));
        Assert.DoesNotContain(ModuleSlugs.Sound, _ran);
        Assert.True(_tests.Settings.IsOn("Sound")); // for this service only

        // Step 2: what RPCD can fix, and what needs a person.
        Assert.Contains("2 problems", cut.Find("[data-testid='service-problem-count']").TextContent);
        Assert.Single(cut.FindAll("[data-testid='wf-fix']"));
        Assert.NotNull(cut.Find("[data-testid='service-person-Webcam']"));
        Assert.Contains("Fix 1 problem and check again", cut.Find("[data-testid='wf-go']").TextContent);
        Assert.Contains("still need you: 1", cut.Find("[data-testid='service-person-left']").TextContent);
        cut.Press("[data-testid='service-intake-view']");
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='service-frame']")));
        cut.Press("[data-testid='service-intake-view']");
        Dump("3-problems", cut.Markup);

        // Step 1 can be looked at again, and back.
        cut.Press("button[data-testid='service-step-1']");
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='service-first']")));
        Dump("4-first", cut.Markup);
        cut.Press("[data-testid='service-back']");

        cut.Set("[data-action='wf-fix']", false);
        cut.WaitForAssertion(() => Assert.Contains("Make the reports", cut.Find("[data-testid='wf-go']").TextContent));
        cut.Press("[data-testid='wf-go']");
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='service-reports']")), TimeSpan.FromSeconds(10));
        Assert.Contains("2 of 3 tests still need attention", cut.Find("[data-testid='service-result']").TextContent);
        Assert.NotNull(cut.Find("[data-testid='qa-save-html']"));
        Dump("5-reports", cut.Markup);
        cut.Press("[data-testid='wf-new']");
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='service-start']")));
    }

    [Fact]
    public async Task While_checks_run_Start_is_greyed_out_with_the_reason_and_comes_back_after()
    {
        var release = new TaskCompletionSource();
        _hold = release.Task;
        var cut = Page(Make());
        var run = _screen.RunAllChecksAsync();
        cut.WaitForAssertion(() =>
        {
            Assert.True(cut.Find("[data-testid='wf-start-checks']").HasAttribute("disabled"));
            Assert.Equal(RunGate.ChecksBusy, cut.Find("[data-testid='wf-busy']").TextContent);
        });
        release.SetResult();
        await run.WaitAsync(TimeSpan.FromSeconds(10));
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='wf-busy']")));
    }

    [Fact]
    public async Task A_QA_run_the_assistant_started_shows_what_it_waits_on_with_Skip_and_Cancel()
    {
        var cut = Page(Make());
        var run = _qa.StartBenchQaAsync(["usb-port"]);
        await Until(() => _qa.WaitingFor == "usb-port");
        cut.WaitForAssertion(() => Assert.Equal("usb-port", cut.Find("[data-testid='qa-guided']").GetAttribute("data-step")));
        Assert.Equal("interactive?test=usbports", cut.Find("[data-testid='qa-guided-open']").GetAttribute("href"));
        Assert.Contains(TestNames.ForCertItem("usb-port", _diag.Catalog), cut.Find("[data-testid='qa-guided-title']").TextContent);
        Assert.NotNull(cut.Find("[data-testid='bench-qa-stop']"));
        Assert.Empty(cut.FindAll("[data-testid='wf-start-checks']"));

        await cut.PressAsync("[data-testid='qa-guided-skip']");
        await run.WaitAsync(TimeSpan.FromSeconds(10));
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='wf-start-checks']")));
    }

    private sealed class Dialog : IFileSaveDialog
    {
        public readonly TaskCompletionSource<string?> Answer = new();
        public readonly List<string> Asked = [];
        public Task<string?> PickSavePathAsync(string suggestedName, string? defaultFolder, string filterDescription, string extension)
        {
            Asked.Add(suggestedName);
            return Answer.Task;
        }
    }

    /// <summary>The reports step, with a certificate on disk.</summary>
    private async Task<(IRenderedComponent<ServicePage> Cut, string Certificate)> AtTheReports(Dialog dialog, bool remote)
    {
        _sys.Folder = Directory.CreateTempSubdirectory("rpcd-service").FullName;
        var flow = Make();
        await flow.StartServiceAsync(Plan("Osquery"));
        Assert.Null(await flow.StartAsync());
        await Until(() => flow.State.Stage == WorkflowStage.Done && !flow.Busy);
        JSInterop.Setup<bool>("rpdSession.isRemoteDisplay").SetResult(remote);
        return (Page(flow, dialog), flow.State.Service!.CertificatePath!);
    }

    [Fact]
    public async Task At_the_PC_Save_asks_where_once_and_writes_only_there()
    {
        var dialog = new Dialog();
        var (cut, certificate) = await AtTheReports(dialog, remote: false);
        var before = _sys.Saved.Count;
        var first = cut.PressAsync("[data-testid='qa-save-html']");
        await cut.PressAsync("[data-testid='service-report-save']"); // a second click while the dialog is open
        dialog.Answer.SetResult("picked.html");
        await first;

        Assert.Equal([Path.GetFileName(certificate)], dialog.Asked);
        Assert.Equal(before + 1, _sys.Saved.Count);
        Assert.Equal(_sys.Saved[certificate], _sys.Saved["picked.html"]);
        cut.WaitForAssertion(() => Assert.Contains("picked.html", cut.Find("[data-testid='wf-message']").TextContent));
        Assert.Empty(JSInterop.Invocations["rpdSession.saveAsFile"]);
    }

    [Fact]
    public async Task Cancelling_the_dialog_saves_nothing()
    {
        var dialog = new Dialog();
        dialog.Answer.SetResult(null);
        var (cut, _) = await AtTheReports(dialog, remote: false);
        var before = _sys.Saved.Count;
        await cut.PressAsync("[data-testid='qa-save-html']");
        Assert.Single(dialog.Asked);
        Assert.Equal(before, _sys.Saved.Count);
        Assert.Empty(cut.FindAll("[data-testid='wf-message']"));
    }

    [Fact]
    public async Task A_remote_technician_gets_the_certificate_in_their_browser_and_no_dialog_opens_on_the_PC()
    {
        var dialog = new Dialog();
        var (cut, certificate) = await AtTheReports(dialog, remote: true);
        await cut.PressAsync("[data-testid='qa-save-html']");
        Assert.Empty(dialog.Asked);
        Assert.Equal(Path.GetFileName(certificate), Assert.Single(JSInterop.Invocations["rpdSession.saveAsFile"]).Arguments[0]);
    }

    [Fact]
    public void Changes_for_the_certificate_are_the_fixes_that_worked_and_are_still_in_place()
    {
        var undone = new FixChange(Guid.NewGuid(), "x", Core.Changes.UndoSupport.Full, DateTimeOffset.UtcNow);
        var state = new WorkflowState
        {
            Outcomes = [new("a", "Worked", true, ""), new("b", "Failed", false, ""), new("c", "Skipped", true, "", Skipped: true), new("d", "Undone", true, "", Changes: [undone])],
        };
        Assert.Equal(["Worked"], WorkflowService.AppliedFixes(state));
    }

    [Fact]
    public async Task When_the_fixes_cannot_start_the_reason_is_right_under_the_button()
    {
        _finds[ModuleSlugs.BatteryPower] = Area(ModuleSlugs.BatteryPower, DiagnosticStatus.Warning, PowerPlan);
        var flow = Make();
        await flow.StartServiceAsync(Plan("Osquery", "BatteryPower"));
        _sys.RegisterOk = false;
        var cut = Page(flow);
        cut.Press("[data-testid='wf-go']");
        cut.WaitForAssertion(() => Assert.Contains("continue after the restart", cut.Find("[data-testid='wf-start-error']").TextContent));
        Assert.True(cut.Markup.IndexOf("wf-start-error", StringComparison.Ordinal) > cut.Markup.IndexOf("\"wf-go\"", StringComparison.Ordinal));
        Assert.Empty(cut.FindAll("[data-testid='wf-message']"));
    }

    /// <summary>An Agent that keeps what it is asked to publish.</summary>
    private sealed class PublishingAgent : IElevationContext
    {
        public readonly ConcurrentQueue<ShopReportUploadRequest> Sent = new();
        public bool IsProcessElevated => false;
        public bool IsAdminHelperConnected => true;
        public event Action? Changed { add { } remove { } }
        public Task<ElevationResult> EnableAdminModeAsync(CancellationToken ct = default) => Task.FromResult(new ElevationResult(true, false, ""));
        public Task<ShopReportPublishResult?> PublishReportAsync(string json, CancellationToken ct = default)
        {
            var upload = System.Text.Json.JsonSerializer.Deserialize<ShopReportUploadRequest>(json, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web))!;
            Sent.Enqueue(upload);
            return Task.FromResult<ShopReportPublishResult?>(new ShopReportPublishResult.Published(upload.Id, "https://portal.example/r/" + upload.Id, ""));
        }
    }

    [Fact]
    public async Task Publishing_the_intake_report_sends_the_saved_one_that_View_shows()
    {
        _sys.Folder = Directory.CreateTempSubdirectory("rpcd-service").FullName;
        _finds[ModuleSlugs.BatteryPower] = Area(ModuleSlugs.BatteryPower, DiagnosticStatus.Warning, PowerPlan);
        var flow = Make();
        await flow.StartServiceAsync(Plan("Osquery", "BatteryPower"));
        var agent = new PublishingAgent();
        var cut = Page(flow, agent: agent);
        _finds[ModuleSlugs.BatteryPower] = Area(ModuleSlugs.BatteryPower, DiagnosticStatus.Ok);
        await flow.RetestAsync("BatteryPower"); // the results moved on; the report didn't

        await cut.PressAsync("[data-testid='publish-intake-report']");

        var sent = Assert.Single(agent.Sent);
        var path = flow.State.Service!.FirstReportPath!;
        Assert.Equal(_sys.Saved[path], sent.Html);
        Assert.Equal(ShopRelayClient.KindIntakeReport, sent.Kind);
        Assert.Equal("WARN", sent.Verdict);
        Assert.Contains($"data-testid=\"qa-cert-id\">{sent.Id}<", sent.Html); // the id its QR code carries
        cut.WaitForAssertion(() => Assert.Contains(sent.Id, cut.Find("[data-testid='published-intake-url']").TextContent));

        File.Delete(path); // gone: built from the results instead
        await cut.PressAsync("[data-testid='publish-intake-report']");
        Assert.StartsWith("IR-", agent.Sent.Last().Id);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Publishing_the_certificate_sends_the_saved_one_with_the_id_in_its_QR_code(bool remote)
    {
        _sys.Folder = Directory.CreateTempSubdirectory("rpcd-service").FullName;
        var flow = Make();
        await flow.StartServiceAsync(Plan("Osquery"));
        Assert.Null(await flow.StartAsync());
        await Until(() => flow.State.Stage == WorkflowStage.Done && !flow.Busy);
        var path = flow.State.Service!.CertificatePath!;
        var saved = HardwareQaCertificate.ReadSaved(path)!;
        Assert.Equal(_sys.Saved[path], saved.Html);
        flow.BuildHardwareQaCertificate(out var again, out _, stage: HardwareQaStage.Final);
        Assert.NotEqual(saved.CertificateId, again.CertificateId); // why it must not be built again

        JSInterop.Setup<bool>("rpdSession.isRemoteDisplay").SetResult(remote);
        var agent = new PublishingAgent();
        var cut = Page(flow, agent: agent);
        cut.WaitForAssertion(() => Assert.NotEmpty(cut.FindAll("[data-testid='publish-hosted-cert']")));
        if (remote)
        {
            _ = cut.PressAsync("[data-testid='publish-hosted-cert']");
            cut.WaitForAssertion(() => Assert.Equal(saved.SnapshotJson, Assert.Single(JSInterop.Invocations["rpdSession.publishQaCertificate"]).Arguments[0]));
            Assert.Empty(agent.Sent);
        }
        else
        {
            await cut.PressAsync("[data-testid='publish-hosted-cert']");
            var sent = Assert.Single(agent.Sent);
            Assert.Equal((saved.Html, saved.CertificateId, saved.VerificationHash, "qa_certificate"), (sent.Html, sent.Id, sent.VerificationHash, sent.Kind));
        }

        // The portal's AI gets the same one.
        var built = (await Portal(flow).ActAsync(new("build_qa"), Xunit.TestContext.Current.CancellationToken)).Message!;
        Assert.Equal(saved.CertificateId, System.Text.Json.JsonSerializer.Deserialize<ShopReportUploadRequest>(built)!.Id);
    }

    [Fact]
    public void A_file_that_is_not_a_saved_certificate_is_not_read_as_one()
    {
        var file = Path.GetTempFileName();
        try
        {
            foreach (var text in new[] { "", "<html></html>", "<meta name=\"rpcd-qa-snapshot\" content=\"", "<meta name=\"rpcd-qa-snapshot\" content=\"?\">", "<meta name=\"rpcd-qa-snapshot\" content=\"W10=\">", "<meta name=\"rpcd-qa-snapshot\" content=\"e30=\">" })
            {
                File.WriteAllText(file, text);
                Assert.Null(HardwareQaCertificate.ReadSaved(file));
            }
        }
        finally { File.Delete(file); }
        Assert.Null(HardwareQaCertificate.ReadSaved(file));
        Assert.Null(HardwareQaCertificate.ReadSaved(null));
    }

    [Fact]
    public async Task The_waiting_banner_links_to_the_test_from_every_page_and_goes_away_once_nothing_continues()
    {
        var flow = Make();
        Register(flow);
        var nav = Services.GetRequiredService<Microsoft.AspNetCore.Components.NavigationManager>();
        nav.NavigateTo("interactive?test=webcam");
        var cut = Render<RemotePCDiagnostics.UI.Shared.ServiceWaitingBanner>();
        var run = flow.StartServiceAsync(Plan("Osquery", "UsbPortCheck"));
        await Until(() => _qa.WaitingFor is not null);
        cut.WaitForAssertion(() => Assert.Equal("interactive?test=usbports", cut.Find("[data-testid='service-waiting-open']").GetAttribute("href")));
        nav.NavigateTo("dashboard");
        _qa.SkipWaiting();
        await run;
        Assert.Equal(WorkflowStage.Review, flow.State.Stage);
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='service-waiting-banner']")));
        Assert.Null(await flow.StartAsync());
        await Until(() => flow.State.Stage == WorkflowStage.Done && !flow.Busy);
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='service-waiting-banner']")));
    }

    [Fact]
    public void Health_monitor_does_not_say_no_checks_ran_when_others_did()
    {
        Register(Make());
        _results.Set(Area(ModuleSlugs.BatteryPower, DiagnosticStatus.Ok));
        Assert.Contains("Its checks haven't run on this PC yet.", System.Net.WebUtility.HtmlDecode(Render<Dashboard>().Find("[data-testid='dashboard-summary-health-monitor']").TextContent));
    }
}
