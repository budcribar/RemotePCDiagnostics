using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.History;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Preferences;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Modules.SecurityAudit;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;

namespace RemotePCDiagnostics.Tests;

public sealed class BenchmarkAndSecurityAuditPageTests : BunitContext
{
    // =========================================================================
    // Helpers & Fakes
    // =========================================================================

    private sealed class MemBenchmarkStore(BenchmarkState? initial = null) : IBenchmarkStore
    {
        public BenchmarkState? Current { get; private set; } = initial;
        public BenchmarkState? Load() => Current;
        public void Save(BenchmarkState state) => Current = state;
    }

    private sealed class StubProbes(
        Func<CancellationToken, Task<IdleSample?>>? sampleIdle = null,
        BenchmarkConditions? conditions = null) : IBenchmarkProbes
    {
        public BenchmarkConditions ReadConditions() => conditions ?? new BenchmarkConditions(OnBattery: false, CpuTemperatureC: 48, PowerPlan: "Balanced", PowerMode: "Balanced");
        public Task<IdleSample?> SampleIdleAsync(TimeSpan duration, CancellationToken ct) =>
            sampleIdle is not null ? sampleIdle(ct) : Task.FromResult<IdleSample?>(new IdleSample(3.2, 4.0));
        public Task<double?> StartProgramAsync(BuiltInProgram program, CancellationToken ct) => Task.FromResult<double?>(120.0);
        public Task<double?> DiskRandomReadIopsAsync(TimeSpan duration, CancellationToken ct) => Task.FromResult<double?>(12000.0);
        public Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<WinEvent>>([]);
    }

    private sealed class StubDevEnvProbe(IReadOnlyList<DetectedToolchain> toolchains) : IDeveloperEnvironmentProbe
    {
        public Task<IReadOnlyList<DetectedToolchain>> DetectToolchainsAsync(CancellationToken ct = default) => Task.FromResult(toolchains);
        public string? FindHyperfine() => null;
        public double? ReadTempVolumeFreeGb() => 120.0;
        public Task<DevDriveVolumeStatus> QueryDevDriveAsync(string? driveLetter = null, CancellationToken ct = default) =>
            Task.FromResult(new DevDriveVolumeStatus(SupportedByOs: true, IsDevDrive: false, PolicyEnabled: true));
        public Task<DefenderProbe.Status?> ReadDefenderAsync(CancellationToken ct = default) => Task.FromResult<DefenderProbe.Status?>(null);
        public BenchmarkConditions ReadConditions() => new(OnBattery: false, CpuTemperatureC: 50);
        public (string? CpuName, int CoreCount) ReadCpuInfo() => ("Test CPU", 8);
        public (int Build, int Ubr) ReadWindowsBuild() => (26100, 0);
        public string? ReadCurrentUserSid() => null;
        public bool IsAgentConnected => true;
    }

    private sealed class StubLauncher(Func<string, IReadOnlyList<string>, CancellationToken, Task<ProcessResult>> run) : IProcessLauncher
    {
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct) =>
            run(fileName, arguments, ct);
    }

    private sealed class StubElevation(bool connected) : IElevationContext
    {
        public bool IsProcessElevated => false;
        public bool IsAdminHelperConnected => connected;
        public event Action? Changed { add { } remove { } }
        public Task<ElevationResult> EnableAdminModeAsync(CancellationToken ct = default) =>
            Task.FromResult(new ElevationResult(connected, !connected, connected ? "Connected" : "Cancelled"));
    }

    private sealed class StubHistoryStore(IReadOnlyList<HistoryEntry> entries) : IHistoryStore
    {
        public HistoryReadResult Read(TimeSpan? within) => new(entries, Available: true);
    }

    private static BenchmarkSettings FastSettings(string? goal = null, params BenchmarkKind[] enabled) => new()
    {
        Goal = goal,
        Enabled = enabled.Length > 0 ? [.. enabled] : [BenchmarkKind.IdleCpu, BenchmarkKind.DnsLookup],
        Runs = 1,
        RestartBeforeAfter = false,
        IdleSample = TimeSpan.FromMilliseconds(1),
        CpuSingleRun = TimeSpan.FromMilliseconds(1),
        CpuMultiRun = TimeSpan.FromMilliseconds(1),
        DiskRun = TimeSpan.FromMilliseconds(1),
        ResourceSamples = 1,
        ResourceSampleInterval = TimeSpan.Zero,
        SettleAfterRestart = TimeSpan.Zero,
    };

    private static BenchmarkRun MakeRun(
        BenchmarkPhase phase,
        DateTimeOffset timeUtc,
        double idleCpu = 10.0,
        double dnsMs = 40.0,
        BenchmarkConditions? conditions = null,
        string? goal = BenchmarkGoals.TuneUp,
        bool completed = true,
        IReadOnlyList<BenchmarkMeasurement>? measurements = null) =>
        new(
            phase,
            timeUtc,
            conditions ?? new BenchmarkConditions(OnBattery: false, CpuTemperatureC: 52, PowerPlan: "Balanced", PowerMode: "Best performance"),
            measurements ??
            [
                new BenchmarkMeasurement(BenchmarkKind.IdleCpu, [idleCpu]),
                new BenchmarkMeasurement(BenchmarkKind.DnsLookup, [dnsMs]),
            ],
            Completed: completed,
            Goal: goal);

    private (BenchmarkService Bench, BenchmarkUploader Uploader, MemBenchmarkStore Store, MemoryChangeJournal Journal) RegisterBenchmarkServices(
        BenchmarkState? initial = null,
        IBenchmarkProbes? probes = null,
        IDeveloperEnvironmentProbe? devEnv = null,
        Func<bool>? hasAgent = null,
        bool canUpload = false,
        bool remoteDisplay = false,
        bool withRemediation = true)
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        JSInterop.Setup<bool>("rpdSession.isRemoteDisplay").SetResult(remoteDisplay);

        var store = new MemBenchmarkStore(initial);
        var journal = new MemoryChangeJournal();
        var commands = new SystemCommandRunner(new StubLauncher((_, _, _) => Task.FromResult(new ProcessResult(0, "", ""))));
        var session = new SessionContext(SessionMode.Local);
        var remediation = withRemediation ? new RemediationService(commands, session, journal: journal) : null;
        var undo = new UndoService(journal, commands);

        IElevatedCommandBridge? uploadBridge = canUpload ? new StubUploadBridge() : null;

        var runner = new BenchmarkRunner(probes ?? new StubProbes(), resolve: (_, _) => Task.CompletedTask, delay: (_, _) => Task.CompletedTask);
        var bench = new BenchmarkService(runner, store, remediation, session, delay: (_, _) => Task.CompletedTask, devEnv: devEnv)
        {
            HasAgent = hasAgent,
        };
        var app = new AppServices(Remediation: remediation);
        var uploader = new BenchmarkUploader(bench, app, session, uploadBridge);

        Services.AddSingleton(bench);
        Services.AddSingleton(app);
        Services.AddSingleton<ISessionContext>(session);
        Services.AddSingleton(uploader);
        Services.AddSingleton<IChangeJournal>(journal);
        Services.AddSingleton(undo);

        return (bench, uploader, store, journal);
    }

    private (ResultStore Store, DiagnosticsService Diagnostics) RegisterSecurityAuditServices(
        IDiagnosticModule? module,
        bool withRemediation = true,
        bool? adminConnected = null,
        IHistoryStore? history = null)
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var store = new ResultStore();
        IDiagnosticModule[] modules = module is not null ? [module] : [];
        var diagnostics = new DiagnosticsService(store, modules);

        RemediationService? remediation = null;
        if (withRemediation)
        {
            var commands = new SystemCommandRunner(new StubLauncher((_, _, _) => Task.FromResult(new ProcessResult(0, "", ""))));
            remediation = new RemediationService(commands, new SessionContext(SessionMode.Local));
        }

        IElevationContext? elevation = adminConnected.HasValue ? new StubElevation(adminConnected.Value) : null;
        var app = new AppServices(Remediation: remediation, Elevation: elevation);

        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Local));
        Services.AddSingleton(app);
        if (history is not null)
            Services.AddSingleton(history);

        return (store, diagnostics);
    }

    // =========================================================================
    // BenchmarkPage.razor — Stage 1: Setup / Baseline
    // =========================================================================

    [Fact]
    public void BenchmarkPage_Stage1_EmptyBaselines_ShowsCategoryGrid_AndHidesBuildWithoutDevEnv()
    {
        RegisterBenchmarkServices(hasAgent: () => true, canUpload: false);

        var cut = Render<BenchmarkPage>();

        Assert.Equal("Performance benchmark", cut.Find("[data-testid='bench-title']").TextContent.Trim());
        Assert.NotNull(cut.Find("[data-testid='bench-goals']"));
        Assert.Empty(cut.FindAll("[data-testid='bench-goal-build']"));
        Assert.NotNull(cut.Find("[data-testid='bench-goal-browsing']"));
        Assert.NotNull(cut.Find("[data-testid='bench-goal-tuneup']"));
        Assert.Contains("Save or undo", cut.Find("[data-testid='bench-step-results']").TextContent);
    }

    [Fact]
    public void BenchmarkPage_Stage1_SelectCategory_TogglesOptionsRunsAndChangeCategory()
    {
        var (bench, _, _, _) = RegisterBenchmarkServices(hasAgent: () => true);

        var cut = Render<BenchmarkPage>();

        cut.Press("[data-testid='bench-goal-tuneup']");
        Assert.NotNull(cut.Find("[data-testid='bench-settings']"));
        Assert.Contains("Full tune-up — choose tests to include", cut.Find("[data-testid='bench-settings']").TextContent);
        // With Agent, BootTime is available and enabled in TuneUp, so restart copy & button show.
        Assert.Contains("restarts PC to measure fresh boot", cut.Markup);
        Assert.Contains("Includes a Windows restart for Start-up time.", cut.Markup);
        Assert.Contains("Restart & Run Baseline", cut.Find($"[data-testid='{BenchmarkStartRules.Control(BenchmarkPhase.Before, restart: true)}']").TextContent);

        // Change runs dropdown
        cut.Set("[data-testid='bench-runs']", "5");
        Assert.Equal(5, bench.Settings.Runs);

        // Toggle BootTime off -> switches to non-restart Run Baseline button
        var bootBox = cut.Find($"[data-testid='{BenchmarkTestRules.Control(BenchmarkKind.BootTime)}']");
        Assert.Equal("true", bootBox.GetAttribute("data-enabled"));
        bootBox.Click();
        Assert.False(bench.Settings.IsEnabled(BenchmarkKind.BootTime));
        Assert.Contains("Run Baseline Benchmark", cut.Find($"[data-testid='{BenchmarkStartRules.Control(BenchmarkPhase.Before, restart: false)}']").TextContent);

        // Back to category selection
        cut.Press("[data-testid='bench-change-category']");
        Assert.NotNull(cut.Find("[data-testid='bench-goals']"));
    }

    [Fact]
    public void BenchmarkPage_Stage1_TuneUp_StartsWithTheShopsBenchmarkTests()
    {
        var (bench, _, _, _) = RegisterBenchmarkServices(hasAgent: () => true);
        var tests = new Core.Checks.TestSettingsService(new Core.Checks.MemoryTestSettingsStore());
        tests.Update(s => s.WithTests(new Dictionary<string, bool> { [TestPlan.BenchmarkTestList.TickId("Speedometer")] = false }));
        Services.AddSingleton(new AppServices(TestSettings: tests));

        var cut = Render<BenchmarkPage>();
        cut.Press("[data-testid='bench-goal-tuneup']");

        Assert.Equal(Benchmarks.DefaultEnabled.Where(k => k != BenchmarkKind.Speedometer).Order(), bench.Settings.Enabled.Order());
        Assert.Equal("false", cut.Find($"[data-testid='{BenchmarkTestRules.Control(BenchmarkKind.Speedometer)}']").GetAttribute("data-enabled"));
    }

    [Fact]
    public void BenchmarkPage_Stage1_NoAgent_HidesBootTimeAndRestartPrompt()
    {
        RegisterBenchmarkServices(hasAgent: () => false);

        var cut = Render<BenchmarkPage>();
        cut.Press("[data-testid='bench-goal-tuneup']");

        Assert.Empty(cut.FindAll($"[data-testid='{BenchmarkTestRules.Control(BenchmarkKind.BootTime)}']"));
        Assert.DoesNotContain("Includes a Windows restart", cut.Markup);
        Assert.NotNull(cut.Find($"[data-testid='{BenchmarkStartRules.Control(BenchmarkPhase.Before, restart: false)}']"));
    }

    [Fact]
    public async Task BenchmarkPage_Stage1_WithDevEnvAndGoalQuery_ShowsBuildOptionsAndCustomSolution()
    {
        var devEnv = new StubDevEnvProbe([
            new DetectedToolchain(DeveloperLanguage.CSharp, ".NET SDK", "dotnet", "10.0.404", MajorVersion: 10),
        ]);
        var (bench, _, _, _) = RegisterBenchmarkServices(devEnv: devEnv, hasAgent: () => true);
        await bench.RefreshDeveloperEnvironmentAsync();
        Services.GetRequiredService<NavigationManager>().NavigateTo("benchmark?goal=build");

        var cut = Render<BenchmarkPage>();

        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='bench-settings']")));
        Assert.Contains("Build speed — choose tests to include", cut.Find("[data-testid='bench-settings']").TextContent);
        Assert.NotNull(cut.Find("[data-testid='bench-custom-solution']"));
        Assert.Equal(DeveloperScoring.BusyPcWarning, cut.Find("[data-testid='bench-dev-warning']").TextContent.Trim());

        await cut.InvokeAsync(() => cut.Find("[data-testid='bench-custom-solution']").Change(@"C:\src\MyApp\MyApp.sln"));
        cut.WaitForAssertion(() => Assert.Equal(@"C:\src\MyApp\MyApp.sln", bench.Settings.CustomSolutionPath));
    }

    [Fact]
    public void BenchmarkPage_Stage1_SavedBaselines_PickerSwitchesToNewOrLoadsSaved()
    {
        var savedRun = MakeRun(BenchmarkPhase.Before, new DateTimeOffset(2026, 11, 20, 12, 0, 0, TimeSpan.Zero), goal: BenchmarkGoals.Browsing);
        var saved = new SavedBenchmarkBaseline("base-1", "Stock Windows 11", savedRun.TimeUtc, savedRun);
        var state = new BenchmarkState(FastSettings(BenchmarkGoals.Browsing), SavedBaselines: [saved]);
        var (bench, _, _, _) = RegisterBenchmarkServices(initial: state);

        var cut = Render<BenchmarkPage>();

        var select = cut.Find("[data-testid='bench-baseline-select']");
        Assert.Contains("Stock Windows 11", select.TextContent);

        // Choose "+ New baseline" -> shows category grid and makes stepper Baseline step clickable
        select.Change("__new__");
        Assert.NotNull(cut.Find("[data-testid='bench-goals']"));
        Assert.Equal("BUTTON", cut.Find("[data-testid='bench-step-baseline']").TagName);

        // Clicking stepper Baseline step returns to picker
        cut.Press("[data-testid='bench-step-baseline']");
        Assert.NotNull(cut.Find("[data-testid='bench-baseline-picker']"));

        // Selecting saved baseline loads it and moves to Stage 3 (modify)
        cut.Set("[data-testid='bench-baseline-select']", "base-1");
        Assert.Equal("base-1", bench.ActiveBaseline?.Id);
        Assert.NotNull(cut.Find("[data-testid='bench-active-baseline']"));
        Assert.Contains("Stock Windows 11", cut.Find("[data-testid='bench-active-baseline']").TextContent);
    }

    // =========================================================================
    // BenchmarkPage.razor — Stage 2B: Review & Save Unsaved Baseline
    // =========================================================================

    [Fact]
    public void BenchmarkPage_Stage2B_UnsavedBaseline_ShowsCautions_SaveAndDelete()
    {
        var cautioned = new BenchmarkConditions(
            OnBattery: false, CpuTemperatureC: 60,
            PerformanceLimitPercent: 70, PerformanceLimitPowerSource: "ac",
            AcMaxProcessorStatePercent: 80, DischargingOnAc: true);
        var before = MakeRun(BenchmarkPhase.Before, new DateTimeOffset(2026, 11, 21, 10, 0, 0, TimeSpan.Zero), conditions: cautioned);
        var (bench, _, _, _) = RegisterBenchmarkServices(initial: new BenchmarkState(FastSettings(BenchmarkGoals.TuneUp), Before: before));

        var cut = Render<BenchmarkPage>();

        Assert.NotNull(cut.Find("[data-testid='bench-review-baseline']"));
        var warning = cut.Find("[data-testid='bench-conditions-warning']").TextContent;
        Assert.Contains("70% limit", warning);
        Assert.Contains("80%", warning);

        // Rename and save -> transitions to Stage 3 (modify)
        cut.TypeInto("[data-testid='bench-baseline-name']", "Fresh Baseline");
        cut.Press("[data-testid='bench-save-baseline']");

        Assert.NotNull(bench.ActiveBaseline);
        Assert.Equal("Fresh Baseline", bench.ActiveBaseline!.Name);
        Assert.NotNull(cut.Find("[data-testid='bench-improvements']"));
    }

    [Fact]
    public void BenchmarkPage_Stage2B_UnsavedBaseline_DeleteDiscardsAndReturnsToSetup()
    {
        var before = MakeRun(BenchmarkPhase.Before, new DateTimeOffset(2026, 11, 21, 10, 0, 0, TimeSpan.Zero));
        var (bench, _, _, _) = RegisterBenchmarkServices(initial: new BenchmarkState(FastSettings(BenchmarkGoals.TuneUp), Before: before));

        var cut = Render<BenchmarkPage>();
        Assert.NotNull(cut.Find("[data-testid='bench-review-baseline']"));

        cut.Press("[data-testid='bench-delete-unsaved']");

        Assert.Null(bench.Before);
        Assert.NotNull(cut.Find("[data-testid='bench-goals']"));
    }

    // =========================================================================
    // BenchmarkPage.razor — Stage 3: Pick Modifications
    // =========================================================================

    [Fact]
    public void BenchmarkPage_Stage3_Modify_TogglesImprovementsManualModeAndDeletesBaseline()
    {
        var conds = new BenchmarkConditions(OnBattery: false, CpuTemperatureC: 50, PowerPlan: "Power saver", AcMaxProcessorStatePercent: 75);
        var before = MakeRun(BenchmarkPhase.Before, new DateTimeOffset(2026, 11, 22, 8, 0, 0, TimeSpan.Zero), conditions: conds, goal: BenchmarkGoals.TuneUp);
        var saved = new SavedBenchmarkBaseline("b1", "Before Tune-Up", before.TimeUtc, before);
        var state = new BenchmarkState(FastSettings(BenchmarkGoals.TuneUp), Before: before, SavedBaselines: [saved], ActiveBaselineId: "b1");
        var (bench, _, _, _) = RegisterBenchmarkServices(initial: state);

        var cut = Render<BenchmarkPage>();

        Assert.NotNull(cut.Find("[data-testid='bench-improvements']"));
        // Run button disabled until a modification is selected
        var runBtn = cut.Find("[data-testid='bench-run-experiment']");
        Assert.True(runBtn.HasAttribute("disabled"));

        // Select an improvement (e.g. power:ac-max-cpu)
        cut.Set("[data-testid='bench-imp-power:ac-max-cpu']", true);
        runBtn = cut.Find("[data-testid='bench-run-experiment']");
        Assert.False(runBtn.HasAttribute("disabled"));
        Assert.Contains("Apply 1 & Run Comparison", runBtn.TextContent);

        // Toggle manual mode -> hides automatic checkboxes and shows StartButton for After pass
        cut.Set("[data-testid='bench-manual-mode']", true);
        Assert.Contains("No automatic changes will be applied.", cut.Markup);
        Assert.Empty(cut.FindAll("[data-testid='bench-run-experiment']"));
        Assert.NotNull(cut.Find($"[data-testid='{BenchmarkStartRules.Control(BenchmarkPhase.After, restart: false)}']"));

        // Delete active baseline -> returns to setup
        cut.Press("[data-testid='bench-delete-baseline']");
        Assert.Empty(bench.SavedBaselines);
        Assert.NotNull(cut.Find("[data-testid='bench-goals']"));
    }

    [Fact]
    public async Task BenchmarkPage_Stage3_BuildGoal_ShowsSdkOptionsAndAfterSolutionInput()
    {
        // .NET 9 toolchain -> singleAltSdkMajor is null -> shows radio group for .NET 10 / .NET 11
        var devEnv = new StubDevEnvProbe([
            new DetectedToolchain(DeveloperLanguage.CSharp, ".NET SDK", "dotnet", "9.0.100", MajorVersion: 9),
        ]);
        var before = MakeRun(BenchmarkPhase.Before, new DateTimeOffset(2026, 11, 22, 9, 0, 0, TimeSpan.Zero), goal: BenchmarkGoals.Build);
        var saved = new SavedBenchmarkBaseline("b-dev", "Dev Baseline", before.TimeUtc, before);
        var state = new BenchmarkState(FastSettings(BenchmarkGoals.Build, BenchmarkKind.DeveloperCSharp), Before: before, SavedBaselines: [saved], ActiveBaselineId: "b-dev");
        var (bench, _, _, _) = RegisterBenchmarkServices(initial: state, devEnv: devEnv);
        await bench.RefreshDeveloperEnvironmentAsync();

        var cut = Render<BenchmarkPage>();

        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='bench-after-solution']")), TimeSpan.FromSeconds(5));
        Assert.NotNull(cut.Find("[data-testid='bench-sdk-choice']"));
        Assert.NotNull(cut.Find("[data-testid='bench-sdk-10']"));
        Assert.NotNull(cut.Find("[data-testid='bench-sdk-11']"));

        // Selecting .NET 10 radio enables Run Comparison
        await cut.InvokeAsync(() => cut.Find("[data-testid='bench-sdk-10']").Change(true));
        cut.WaitForAssertion(() =>
        {
            var runBtn = cut.Find("[data-testid='bench-run-experiment']");
            Assert.False(runBtn.HasAttribute("disabled"));
            Assert.Contains("Apply 1 & Run Comparison", runBtn.TextContent);
        }, TimeSpan.FromSeconds(5));

        // Typing a custom after solution path increments selected count
        await cut.InvokeAsync(() => cut.Find("[data-testid='bench-after-solution']").Input(@"C:\src\Other.sln"));
        cut.WaitForAssertion(() =>
            Assert.Contains("Apply 2 & Run Comparison", cut.Find("[data-testid='bench-run-experiment']").TextContent), TimeSpan.FromSeconds(5));
    }

    // =========================================================================
    // BenchmarkPage.razor — Stage 2/4: Running & Stop
    // =========================================================================

    [Fact]
    public async Task BenchmarkPage_RunningBaseline_ShowsLiveProgressLog_AndStopCancels()
    {
        var probeEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<IdleSample?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var probes = new StubProbes(async ct =>
        {
            probeEntered.TrySetResult();
            using var reg = ct.Register(() => release.TrySetCanceled(ct));
            return await release.Task;
        });

        var (bench, _, _, _) = RegisterBenchmarkServices(
            initial: new BenchmarkState(FastSettings(BenchmarkGoals.TuneUp, BenchmarkKind.IdleCpu)),
            probes: probes,
            hasAgent: () => false);

        var cut = Render<BenchmarkPage>();
        var runTask = bench.BeginPassAsync(BenchmarkPhase.Before, restart: false);
        await probeEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        cut.WaitForAssertion(() =>
        {
            Assert.NotNull(cut.Find("[data-testid='bench-live-progress']"));
            Assert.Contains("Capturing baseline benchmark", cut.Find("[data-testid='bench-live-progress']").TextContent);
            Assert.NotNull(cut.Find("[data-testid='bench-progress']"));
            Assert.NotNull(cut.Find("[data-testid='bench-run-progress']"));
            Assert.NotNull(cut.Find("[data-testid='bench-stop']"));
        });

        cut.Press("[data-testid='bench-stop']");
        await runTask.WaitAsync(TimeSpan.FromSeconds(5));

        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='bench-live-progress']")));
        // Stopping a run populates Bench.Message and displays bench-message when not running
        if (bench.Message is not null)
        {
            Assert.Equal(bench.Message, cut.Find("[data-testid='bench-message']").TextContent.Trim());
        }
    }

    [Fact]
    public async Task BenchmarkPage_RunningComparison_ShowsComparisonTitle_AndStopCancels()
    {
        var probeEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<IdleSample?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var probes = new StubProbes(async ct =>
        {
            probeEntered.TrySetResult();
            using var reg = ct.Register(() => release.TrySetCanceled(ct));
            return await release.Task;
        });

        var before = MakeRun(BenchmarkPhase.Before, new DateTimeOffset(2026, 11, 22, 10, 0, 0, TimeSpan.Zero));
        var saved = new SavedBenchmarkBaseline("b1", "Base", before.TimeUtc, before);
        var (bench, _, _, _) = RegisterBenchmarkServices(
            initial: new BenchmarkState(FastSettings(BenchmarkGoals.TuneUp, BenchmarkKind.IdleCpu), Before: before, SavedBaselines: [saved], ActiveBaselineId: "b1"),
            probes: probes,
            hasAgent: () => false);

        var cut = Render<BenchmarkPage>();
        var runTask = bench.BeginPassAsync(BenchmarkPhase.After, restart: false);
        await probeEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        cut.WaitForAssertion(() =>
        {
            Assert.NotNull(cut.Find("[data-testid='bench-live-progress']"));
            Assert.Contains("Applying changes & running comparison", cut.Find("[data-testid='bench-live-progress']").TextContent);
        });

        cut.Press("[data-testid='bench-stop']");
        await runTask.WaitAsync(TimeSpan.FromSeconds(5));
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='bench-live-progress']")));
    }

    // =========================================================================
    // BenchmarkPage.razor — Stage 5: Results (Deltas, Upload, Undo, Save, Delete)
    // =========================================================================

    [Fact]
    public void BenchmarkPage_Stage5_Results_ShowsDeltas_HidesUploadWhenCannotUpload_TogglesUndoAndSaves()
    {
        var beforeCond = new BenchmarkConditions(OnBattery: true, CpuTemperatureC: 65, PowerPlan: "Balanced", PowerMode: "Best power efficiency", PerformanceLimitPercent: 80, PerformanceLimitPowerSource: "battery");
        var afterCond = new BenchmarkConditions(OnBattery: false, CpuTemperatureC: 52, PowerPlan: "Balanced", PowerMode: "Balanced");
        var before = MakeRun(
            BenchmarkPhase.Before,
            new DateTimeOffset(2026, 11, 23, 10, 0, 0, TimeSpan.Zero),
            conditions: beforeCond,
            completed: false,
            measurements:
            [
                new BenchmarkMeasurement(BenchmarkKind.IdleCpu, [20.0, 22.0, 21.0], Detail: "3 idle samples"),
                new BenchmarkMeasurement(BenchmarkKind.DnsLookup, [80.0, 82.0, 78.0]),
                new BenchmarkMeasurement(BenchmarkKind.DiskLatency, [], Note: "not available"),
            ]);
        var after = MakeRun(
            BenchmarkPhase.After,
            new DateTimeOffset(2026, 11, 23, 10, 30, 0, TimeSpan.Zero),
            conditions: afterCond,
            measurements:
            [
                new BenchmarkMeasurement(BenchmarkKind.IdleCpu, [5.0, 5.5, 5.2]),
                new BenchmarkMeasurement(BenchmarkKind.DnsLookup, [25.0, 24.0, 26.0]),
                new BenchmarkMeasurement(BenchmarkKind.DiskLatency, [0.15]),
            ]);
        var saved = new SavedBenchmarkBaseline("b1", "Initial Baseline", before.TimeUtc, before);
        var state = new BenchmarkState(FastSettings(BenchmarkGoals.TuneUp), Before: before, After: after, SavedBaselines: [saved], ActiveBaselineId: "b1");
        var (bench, uploader, _, _) = RegisterBenchmarkServices(initial: state, canUpload: false, remoteDisplay: false);

        Assert.False(uploader.CanUpload);

        var cut = Render<BenchmarkPage>();

        Assert.NotNull(cut.Find("[data-testid='bench-results']"));
        Assert.NotNull(cut.Find("[data-testid='bench-overall']"));
        Assert.NotNull(cut.Find("[data-testid='bench-conditions-warning']"));
        Assert.NotNull(cut.Find("[data-testid='bench-row-idlecpu']"));
        Assert.NotNull(cut.Find("[data-testid='bench-row-dnslookup']"));
        Assert.NotNull(cut.Find("[data-testid='bench-row-disklatency']"));
        Assert.Contains("stopped early", cut.Find("[data-testid='bench-conditions']").TextContent);
        Assert.Contains("on battery", cut.Find("[data-testid='bench-conditions']").TextContent);
        Assert.Contains("plugged in", cut.Find("[data-testid='bench-conditions']").TextContent);

        // Cannot upload -> stepper says "Save or undo" and upload button is absent
        Assert.Contains("Save or undo", cut.Find("[data-testid='bench-step-results']").TextContent);
        Assert.DoesNotContain("Save, undo, or upload", cut.Find("[data-testid='bench-step-results']").TextContent);
        Assert.Empty(cut.FindAll("[data-testid='bench-upload']"));

        // Toggle Undo panel on and off
        Assert.Empty(cut.FindAll("[data-testid='undo-panel']"));
        cut.Press("[data-testid='bench-toggle-undo']");
        Assert.NotNull(cut.Find("[data-testid='undo-panel']"));
        Assert.Equal("Hide Undo", cut.Find("[data-testid='bench-toggle-undo']").TextContent.Trim());
        cut.Press("[data-testid='bench-toggle-undo']");
        Assert.Empty(cut.FindAll("[data-testid='undo-panel']"));

        // Rename after result and save as new baseline -> transitions to Stage 3 (modify)
        cut.TypeInto("[data-testid='bench-after-name']", "Tuned Baseline");
        cut.Press("[data-testid='bench-save-after-baseline']");
        Assert.Null(bench.After);
        Assert.Equal("Tuned Baseline", bench.ActiveBaseline?.Name);
        Assert.NotNull(cut.Find("[data-testid='bench-improvements']"));
    }

    [Fact]
    public void BenchmarkPage_Stage5_Results_ShowsUploadWhenCanUpload_AndDeleteDiscardsAfter()
    {
        var before = MakeRun(BenchmarkPhase.Before, new DateTimeOffset(2026, 11, 23, 10, 0, 0, TimeSpan.Zero), idleCpu: 15.0, dnsMs: 60.0);
        var after = MakeRun(BenchmarkPhase.After, new DateTimeOffset(2026, 11, 23, 10, 15, 0, TimeSpan.Zero), idleCpu: 6.0, dnsMs: 20.0);
        var saved = new SavedBenchmarkBaseline("b1", "Before", before.TimeUtc, before);
        var state = new BenchmarkState(FastSettings(BenchmarkGoals.TuneUp), Before: before, After: after, SavedBaselines: [saved], ActiveBaselineId: "b1");
        var (bench, uploader, _, _) = RegisterBenchmarkServices(initial: state, canUpload: true, remoteDisplay: false);

        Assert.True(uploader.CanUpload);

        var cut = Render<BenchmarkPage>();

        Assert.Contains("Save, undo, or upload", cut.Find("[data-testid='bench-step-results']").TextContent);
        Assert.NotNull(cut.Find("[data-testid='bench-upload']"));

        // Delete after result -> returns to modify stage
        cut.Press("[data-testid='bench-delete-after']");
        Assert.Null(bench.After);
        Assert.NotNull(cut.Find("[data-testid='bench-improvements']"));
    }

    [Fact]
    public void BenchmarkPage_Stage5_Results_RemoteDisplayShowsUpload_AndStepModifyPreservesAfter()
    {
        var before = MakeRun(BenchmarkPhase.Before, new DateTimeOffset(2026, 11, 23, 10, 0, 0, TimeSpan.Zero), idleCpu: 15.0, dnsMs: 60.0);
        var after = MakeRun(BenchmarkPhase.After, new DateTimeOffset(2026, 11, 23, 10, 15, 0, TimeSpan.Zero), idleCpu: 6.0, dnsMs: 20.0);
        var saved = new SavedBenchmarkBaseline("b1", "Before", before.TimeUtc, before);
        var state = new BenchmarkState(FastSettings(BenchmarkGoals.TuneUp), Before: before, After: after, SavedBaselines: [saved], ActiveBaselineId: "b1");
        var (bench, uploader, _, _) = RegisterBenchmarkServices(initial: state, canUpload: false, remoteDisplay: true);

        Assert.False(uploader.CanUpload);

        var cut = Render<BenchmarkPage>();

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("Save, undo, or upload", cut.Find("[data-testid='bench-step-results']").TextContent);
            Assert.NotNull(cut.Find("[data-testid='bench-upload']"));
        });

        // Clicking step 2 (Modifications) in stepper returns to modify without discarding After
        cut.Press("[data-testid='bench-step-modify']");
        Assert.NotNull(bench.After);
        Assert.NotNull(cut.Find("[data-testid='bench-improvements']"));

        // Clicking step 4 (Results) returns to the preserved comparison
        cut.Press("[data-testid='bench-step-results']");
        Assert.NotNull(cut.Find("[data-testid='bench-upload']"));
    }

    [Fact]
    public async Task BenchmarkPage_StepModifyOpen_AfterPassStartedElsewhere_ShowsResults()
    {
        var before = MakeRun(BenchmarkPhase.Before, new DateTimeOffset(2026, 11, 23, 10, 0, 0, TimeSpan.Zero), idleCpu: 15.0, dnsMs: 60.0);
        var after = MakeRun(BenchmarkPhase.After, new DateTimeOffset(2026, 11, 23, 10, 15, 0, TimeSpan.Zero), idleCpu: 6.0, dnsMs: 20.0);
        var saved = new SavedBenchmarkBaseline("b1", "Before", before.TimeUtc, before);
        var state = new BenchmarkState(FastSettings(BenchmarkGoals.TuneUp), Before: before, After: after, SavedBaselines: [saved], ActiveBaselineId: "b1");
        var (bench, _, _, _) = RegisterBenchmarkServices(initial: state, canUpload: false, remoteDisplay: true);
        var cut = Render<BenchmarkPage>();
        cut.Press("[data-testid='bench-step-modify']");
        Assert.NotNull(cut.Find("[data-testid='bench-improvements']"));

        // The portal's start_benchmark calls the service, not the page's button.
        Assert.True((await bench.BeginPassAsync(BenchmarkPhase.After, restart: false)).Started);

        cut.WaitForAssertion(() =>
        {
            Assert.Empty(cut.FindAll("[data-testid='bench-improvements']"));
            Assert.Contains("is-active", cut.Find("[data-testid='bench-step-results']").ClassName);
        });
    }

    // =========================================================================
    // SecurityAuditPage.razor + SecurityAuditPlugin
    // =========================================================================

    [Fact]
    public void SecurityAuditPage_MissingModule_RendersUnavailableNotice()
    {
        RegisterSecurityAuditServices(module: null);

        var cut = Render<SecurityAuditPage>();

        Assert.Equal("This page isn't available.", cut.Find("[data-testid='area-missing']").TextContent.Trim());
    }

    [Fact]
    public void SecurityAuditPage_in_its_Checks_card_leaves_Start_Cancel_and_progress_to_the_card()
    {
        var auditMod = new SecurityAuditModule(new SecurityAuditOptions { FileExists = _ => true });
        var (store, _) = RegisterSecurityAuditServices(auditMod);
        var report = new SecurityAuditReport([new("1000", "Networking", "SMBv1 disabled", "High", "1", "0", AuditOutcome.Failed)]);
        store.Set(new DiagnosticResult<SecurityAuditReport>(auditMod.Name, report.Status, report.Summary, DateTimeOffset.Now, report));

        var cut = Render<SecurityAuditPage>(p => p.Add(c => c.DiagnosticModule, auditMod).AddCascadingValue(UI.Shared.ModuleDetailsView.EmbeddedName, true));
        Assert.Empty(cut.FindAll("[data-testid='audit-title'], [data-testid='audit-start'], [data-testid='audit-cancel']"));
        Assert.NotNull(cut.Find("[data-testid='audit-attention-1000']"));

        store.Set(new DiagnosticResult(auditMod.Name, DiagnosticStatus.Running, "", DateTimeOffset.Now));
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='audit-attention-1000'], [data-testid='audit-live-progress'], [data-testid='audit-run-progress']")));
    }

    [Fact]
    public void SecurityAuditPage_NotRunState_ShowsStartButtonAndOptionalLastRunFromHistory()
    {
        var auditMod = new SecurityAuditModule(new SecurityAuditOptions { FileExists = _ => true });
        var historyEntry = new HistoryEntry(
            TimeUtc: new DateTimeOffset(2026, 11, 20, 14, 0, 0, TimeSpan.Zero),
            Module: SecurityAuditModule.ModuleName,
            Test: "Security audit",
            Outcome: "Warning",
            Summary: "1 failed, 2 warnings, 20 passed",
            DurationSeconds: 18.5,
            Suite: null,
            Measurements: [],
            Machine: "TEST-PC",
            AppVersion: "1.0.0")
        {
            ModuleId = ModuleIds.SecurityAudit,
        };
        RegisterSecurityAuditServices(auditMod, history: new StubHistoryStore([historyEntry]));

        var cut = Render<SecurityAuditPage>(p => p.Add(c => c.DiagnosticModule, auditMod));

        Assert.Equal("Security audit", cut.Find("[data-testid='audit-title']").TextContent.Trim());
        Assert.Equal("Start audit", cut.Find("[data-testid='audit-start']").TextContent.Trim());
        Assert.NotNull(cut.Find("[data-testid='audit-intro']"));

        cut.WaitForAssertion(() =>
        {
            var lastRun = cut.Find("[data-testid='audit-lastrun']").TextContent;
            Assert.Contains("1 failed, 2 warnings, 20 passed", lastRun);
            Assert.Contains("View details in History", lastRun);
        });
    }

    [Fact]
    public void SecurityAuditPage_NotRunState_WithoutHistory_ShowsDefaultPrompt()
    {
        var auditMod = new SecurityAuditModule(new SecurityAuditOptions { FileExists = _ => true });
        RegisterSecurityAuditServices(auditMod);

        var cut = Render<SecurityAuditPage>(p => p.Add(c => c.DiagnosticModule, auditMod));

        Assert.Contains("Not run. Press Start audit to begin.", cut.Find("[data-testid='audit-status']").TextContent);
    }

    [Fact]
    public async Task SecurityAuditPage_RunningState_ShowsProgressAndCancelStopsAudit()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var launcher = new StubLauncher(async (_, _, ct) =>
        {
            started.TrySetResult();
            await Task.Delay(Timeout.Infinite, ct);
            return new ProcessResult(0, "", "");
        });
        var auditMod = new SecurityAuditModule(new SecurityAuditOptions { FileExists = _ => true }, launcher);
        var (store, _) = RegisterSecurityAuditServices(auditMod);

        var cut = Render<SecurityAuditPage>(p => p.Add(c => c.DiagnosticModule, auditMod));
        cut.Press("[data-testid='audit-start']");
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));

        cut.WaitForAssertion(() =>
        {
            Assert.NotNull(cut.Find("[data-testid='audit-cancel']"));
            Assert.Empty(cut.FindAll("[data-testid='audit-start']"));
            Assert.NotNull(cut.Find("[data-testid='audit-run-progress']"));
            Assert.NotNull(cut.Find("[data-testid='audit-live-progress']"));
            Assert.Contains("Auditing security settings", cut.Find("[data-testid='audit-status']").TextContent);
        });

        cut.Press("[data-testid='audit-cancel']");

        cut.WaitForAssertion(() =>
        {
            Assert.NotNull(cut.Find("[data-testid='audit-start']"));
            Assert.Equal("Run again", cut.Find("[data-testid='audit-start']").TextContent.Trim());
            Assert.True(store.Get(auditMod.Name).Cancelled);
        });
    }

    [Fact]
    public void SecurityAuditPage_ErrorState_ShowsMessageAndRunAgainWithoutTable()
    {
        var auditMod = new SecurityAuditModule(new SecurityAuditOptions { FileExists = _ => true });
        var (store, _) = RegisterSecurityAuditServices(auditMod);
        store.Set(new DiagnosticResult<SecurityAuditReport>(auditMod.Name, DiagnosticStatus.Error, SecurityAuditModule.FailedMessage, DateTimeOffset.Now, null));

        var cut = Render<SecurityAuditPage>(p => p.Add(c => c.DiagnosticModule, auditMod));

        Assert.Equal("Run again", cut.Find("[data-testid='audit-start']").TextContent.Trim());
        Assert.Contains(SecurityAuditModule.FailedMessage, cut.Find("[data-testid='audit-status']").TextContent);
        Assert.Empty(cut.FindAll("[data-testid='audit-table']"));
        Assert.Empty(cut.FindAll("[data-testid='audit-attention']"));
    }

    [Fact]
    public void SecurityAuditPage_CompletedReport_FiltersSortsExpandsDrawerAndTogglesHomeProfile()
    {
        var auditMod = new SecurityAuditModule(new SecurityAuditOptions { FileExists = _ => true });
        var (store, _) = RegisterSecurityAuditServices(auditMod);

        var findings = new List<AuditFinding>
        {
            new("1000", "Networking", "SMBv1 disabled", "Critical", "1", "0", AuditOutcome.Failed),
            new("1601", "Networking", "LLMNR disabled", "High", "1", "0", AuditOutcome.Failed),
            new("1418", "Firewall", "Public firewall enabled", "Low", "0", "1", AuditOutcome.Warning),
            new("1704", "System", "AutoRun disabled", "Medium", "255", "255", AuditOutcome.Passed),
            new("1103", "Account", "Reversible encryption", "High", "", "", AuditOutcome.NotChecked, NeedsAdmin: true),
            // Enterprise-only ID (not in HomeAuditProfile.RelevantIds)
            new("9999", "Enterprise", "Domain Kerberos policy", "High", "0", "1", AuditOutcome.Failed),
        };
        var homeProfile = new PcProfile(Domain: false, EntraJoined: false, Mdm: false, Edition: "Core");
        var report = new SecurityAuditReport(findings, Notice: "1 check needed administrator rights.", Profile: homeProfile);
        store.Set(new DiagnosticResult<SecurityAuditReport>(auditMod.Name, report.Status, report.Summary, DateTimeOffset.Now, report));

        var cut = Render<SecurityAuditPage>(p => p.Add(c => c.DiagnosticModule, auditMod));

        // Notice & home profile banner
        Assert.Equal("1 check needed administrator rights.", cut.Find("[data-testid='audit-notice']").TextContent.Trim());
        Assert.Contains("organizations", cut.Find("[data-testid='audit-profile']").TextContent.ToLowerInvariant());

        // Details card starts collapsed (no table rendered until expanded) and no redundant KPI cards
        Assert.Equal("false", cut.Find("[data-testid='audit-details-toggle']").GetAttribute("aria-expanded"));
        Assert.Contains("All settings (5)", cut.Find("[data-testid='audit-details-toggle']").TextContent);
        Assert.Empty(cut.FindAll("[data-testid='audit-table']"));
        Assert.Empty(cut.FindAll("[data-testid='audit-card-failed']"));

        // Expand details -> home-filtered rows appear (5 shown, enterprise-only 9999 hidden)
        cut.Press("[data-testid='audit-details-toggle']");
        cut.WaitForAssertion(() => Assert.Equal("true", cut.Find("[data-testid='audit-details-toggle']").GetAttribute("aria-expanded")));
        Assert.Empty(cut.FindAll("[data-testid='audit-row-9999']"));

        // Toggle "Show all settings" -> enterprise-only row appears
        cut.Press("[data-testid='audit-show-all']");
        Assert.Contains("enterprise-only", cut.Find("[data-testid='audit-profile']").TextContent.ToLowerInvariant());
        Assert.NotNull(cut.Find("[data-testid='audit-row-9999']"));

        // Filter by Failed via outcome dropdown
        cut.Set("[data-testid='audit-filter-outcome']", "Failed");
        Assert.Empty(cut.FindAll("[data-testid='audit-row-1704']"));
        Assert.NotNull(cut.Find("[data-testid='audit-row-1000']"));

        // Filter by category
        cut.Set("[data-testid='audit-filter-category']", "Networking");
        Assert.Empty(cut.FindAll("[data-testid='audit-row-9999']"));
        Assert.NotNull(cut.Find("[data-testid='audit-row-1601']"));

        // Search text with no match -> shows audit-empty
        cut.TypeInto("[data-testid='audit-filter-text']", "nonexistent-xyz");
        Assert.NotNull(cut.Find("[data-testid='audit-empty']"));

        // Clear filters -> all rows return
        cut.Press("[data-testid='audit-filter-clear']");
        Assert.Empty(cut.FindAll("[data-testid='audit-empty']"));
        Assert.NotNull(cut.Find("[data-testid='audit-row-1704']"));

        // Sort toggle on ID column
        var idTh = cut.Find("[data-testid='audit-th-id']");
        var beforeSort = idTh.GetAttribute("aria-sort");
        idTh.QuerySelector("button")!.Click();
        var afterSort = cut.Find("[data-testid='audit-th-id']").GetAttribute("aria-sort");
        Assert.NotEqual(beforeSort, afterSort);

        // Open finding details drawer via row click, verify details, close via Escape
        cut.Press("[data-testid='audit-row-1000']");
        var drawer = cut.Find("[data-testid='audit-drawer']");
        Assert.Contains("SMBv1 disabled", drawer.TextContent);
        Assert.Contains("Critical", drawer.TextContent);
        drawer.KeyDown(new KeyboardEventArgs { Key = "Escape" });
        Assert.Empty(cut.FindAll("[data-testid='audit-drawer']"));

        // Open drawer from attention list link and close via Close button
        cut.Press("[data-testid='audit-attention-open-1601']");
        Assert.NotNull(cut.Find("[data-testid='audit-drawer']"));
        cut.Press("[data-testid='audit-drawer-close']");
        Assert.Empty(cut.FindAll("[data-testid='audit-drawer']"));
    }

    [Fact]
    public void SecurityAuditPage_RemediationActions_OfferedWithAgent_AndAdminFixesHiddenWithoutAgent()
    {
        var findings = new List<AuditFinding>
        {
            new("1601", "Networking", "LLMNR disabled", "High", "1", "0", AuditOutcome.Failed),          // ApplySecuritySetting (needs Agent)
            new("1708", "BitLocker", "BitLocker drive encryption", "High", "Decrypted", "FullyEncrypted", AuditOutcome.Failed), // OpenSettings (works without Agent)
            new("9999", "Enterprise", "Enterprise-only policy", "Low", "1", "0", AuditOutcome.Failed),   // No automatic fix
        };
        var report = new SecurityAuditReport(findings);

        // Case 1: With Agent (adminConnected = true) -> both 1601 and 1708 offer fix buttons, 9999 shows nofix
        var auditModWithAgent = new SecurityAuditModule(new SecurityAuditOptions { FileExists = _ => true });
        var (storeWithAgent, _) = RegisterSecurityAuditServices(auditModWithAgent, withRemediation: true, adminConnected: true);
        storeWithAgent.Set(new DiagnosticResult<SecurityAuditReport>(auditModWithAgent.Name, report.Status, report.Summary, DateTimeOffset.Now, report));

        var cutWithAgent = Render<SecurityAuditPage>(p => p.Add(c => c.DiagnosticModule, auditModWithAgent));

        Assert.NotNull(cutWithAgent.Find("[data-testid='audit-fix-1601']"));
        Assert.NotNull(cutWithAgent.Find("[data-testid='audit-fix-1708']"));
        Assert.NotNull(cutWithAgent.Find("[data-testid='audit-nofix-9999']"));

        // Opening drawer for 1601 offers drawer fix button and clicking it opens confirmation modal
        cutWithAgent.Press("[data-testid='audit-attention-open-1601']");
        cutWithAgent.Press("[data-testid='audit-drawer-fix']");
        Assert.Empty(cutWithAgent.FindAll("[data-testid='audit-drawer']"));
        Assert.NotNull(cutWithAgent.Find("[data-testid='remediation-confirm']"));

        // Case 2: Without Agent (adminConnected = false -> App.AgentFixes == false)
        // Fresh BunitContext for clean DI container
        using var noAgentCtx = new BunitContext();
        noAgentCtx.JSInterop.Mode = JSRuntimeMode.Loose;
        var storeNoAgent = new ResultStore();
        var auditModNoAgent = new SecurityAuditModule(new SecurityAuditOptions { FileExists = _ => true });
        var diagNoAgent = new DiagnosticsService(storeNoAgent, [auditModNoAgent]);
        var commands = new SystemCommandRunner(new StubLauncher((_, _, _) => Task.FromResult(new ProcessResult(0, "", ""))));
        var remediation = new RemediationService(commands, new SessionContext(SessionMode.Local));
        var appNoAgent = new AppServices(Remediation: remediation, Elevation: new StubElevation(connected: false));

        noAgentCtx.Services.AddSingleton(storeNoAgent);
        noAgentCtx.Services.AddSingleton(diagNoAgent);
        noAgentCtx.Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Local));
        noAgentCtx.Services.AddSingleton(appNoAgent);
        storeNoAgent.Set(new DiagnosticResult<SecurityAuditReport>(auditModNoAgent.Name, report.Status, report.Summary, DateTimeOffset.Now, report));

        var cutNoAgent = noAgentCtx.Render<SecurityAuditPage>(p => p.Add(c => c.DiagnosticModule, auditModNoAgent));

        Assert.False(appNoAgent.AgentFixes);
        Assert.Empty(cutNoAgent.FindAll("[data-testid='audit-fix-1601']"));
        Assert.NotNull(cutNoAgent.Find("[data-testid='audit-nofix-1601']"));
        Assert.NotNull(cutNoAgent.Find("[data-testid='audit-fix-1708']"));
        Assert.NotNull(cutNoAgent.Find("[data-testid='audit-nofix-9999']"));
    }

    [Theory]
    [InlineData(SessionMode.Local)]
    [InlineData(SessionMode.Remote)]
    public void SecurityAuditPlugin_Register_WiresModuleAndDetailsPage(SessionMode mode)
    {
        var services = new ServiceCollection();
        services.AddSingleton<IElevationContext>(new StubElevation(connected: false));
        var registrar = new PluginRegistrar(new SessionContext(mode), new Version(1, 2, 0), new LineLogger(_ => { }));

        var ok = registrar.Register(services, new SecurityAuditPlugin(), "security-audit", expectedModuleId: ModuleIds.SecurityAudit);
        Assert.True(ok);

        using var sp = services.BuildServiceProvider();
        var modules = sp.GetServices<IDiagnosticModule>().ToList();
        var mod = Assert.Single(modules);
        var auditMod = Assert.IsType<SecurityAuditModule>(mod);
        Assert.Equal(ModuleIds.SecurityAudit, auditMod.Id);
        Assert.True(auditMod.IncludeInRunAll);

        var diag = new DiagnosticsService(new ResultStore(), modules);
        registrar.ApplyTo(diag.Catalog);
        var descriptor = diag.Catalog.Get(ModuleIds.SecurityAudit);
        Assert.NotNull(descriptor);
        Assert.Equal(typeof(SecurityAuditPage), descriptor!.DetailsComponent);
    }

    private sealed class StubUploadBridge : IElevatedCommandBridge
    {
        public bool IsConnected => true;
        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null) => Task.FromResult<ProcessResult?>(null);
        public Task<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) => Task.FromResult<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?>(null);
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DriveHealth>?>(null);
        public Task<RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult?> UploadBenchmarkAsync(string payloadJson, CancellationToken ct = default) =>
            Task.FromResult<RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult?>(new RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult.Uploaded("https://mcp.peakswc.com/benchmarks", 1));
    }
}
