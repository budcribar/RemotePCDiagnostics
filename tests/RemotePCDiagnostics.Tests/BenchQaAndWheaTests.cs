using System.Collections.Concurrent;
using System.Net;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Preferences;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Tests;

public class BenchQaAndWheaTests
{
    private sealed class OnDemandFakeModule(string name, Func<CancellationToken, Task<DiagnosticResult>> run) : IDiagnosticModule
    {
        public string Name => name;
        public Guid Id => TestIds.For(name);
        public bool IncludeInRunAll => false;
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) =>
            Task.FromResult(ModuleAvailability.Available);
        public Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress, CancellationToken ct = default) =>
            run(ct);
    }

    private sealed class CapturingWorkflowSystem : IWorkflowSystem
    {
        public string? SavedPath { get; private set; }
        public string? SavedHtml { get; private set; }
        public TimeSpan Uptime => TimeSpan.FromHours(2);
        public Task<bool> RegisterResumeAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<bool> RemoveResumeAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<bool> RestartAsync(TimeSpan delay, string message, CancellationToken ct) => Task.FromResult(true);
        public Task AbortRestartAsync(CancellationToken ct) => Task.CompletedTask;
        public RestartSignInStatus GetRestartSignIn() => new(false, true);
        public string ReportFile(DateTimeOffset when) => @"C:\Users\Public\Documents\Remote PC Diagnostics\Service report.html";
        public void SaveReport(string path, string html)
        {
            SavedPath = path;
            SavedHtml = html;
        }
    }

    private sealed class NullWorkflowStore : IWorkflowStore
    {
        public WorkflowState? State { get; private set; }
        public WorkflowState? Load() => State;
        public void Save(WorkflowState state) => State = state;
    }

    private sealed class NullBenchmarkStore : IBenchmarkStore
    {
        public BenchmarkState? State { get; private set; }
        public BenchmarkState? Load() => State;
        public void Save(BenchmarkState state) => State = state;
    }

    private sealed class FastProbes : IBenchmarkProbes
    {
        public BenchmarkConditions ReadConditions() => new(false, 42, "Balanced");
        public Task<IdleSample?> SampleIdleAsync(TimeSpan d, CancellationToken ct) => Task.FromResult<IdleSample?>(new(3, 45));
        public Task<double?> StartProgramAsync(BuiltInProgram p, CancellationToken ct) => Task.FromResult<double?>(120);
        public Task<double?> DiskRandomReadIopsAsync(TimeSpan d, CancellationToken ct) => Task.FromResult<double?>(12000);
        public Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<WinEvent>>([]);
    }

    [Fact]
    public void WheaEvents_UncorrectedEvent18AndCorrectedEvent19_RollUpInBsodHistoryAndCertificate()
    {
        Assert.Contains("Microsoft-Windows-WHEA-Logger", BsodHistoryModule.Query);
        Assert.True(BsodHistoryModule.Query.Length <= HostCapabilities.MaxXPathLength);

        var now = new DateTimeOffset(2026, 11, 12, 15, 0, 0, TimeSpan.Zero);

        var uncorrectedCpu = new WinEvent(
            now.AddDays(-2),
            "System",
            "Microsoft-Windows-WHEA-Logger",
            18,
            2,
            "A fatal hardware error has occurred. Reported by component: Processor Core. Error Source: Machine Check Exception. Error Type: Cache Hierarchy Error.",
            [],
            new Dictionary<string, string> { ["ProcessorAPICID"] = "4", ["ErrorType"] = "Cache Hierarchy Error" });

        Assert.True(BsodHistoryModule.IsWheaEvent(uncorrectedCpu));
        Assert.True(BsodHistoryModule.IsUncorrectedWheaEvent(uncorrectedCpu));
        Assert.Equal("Processor Core / Cache", BsodHistoryModule.WheaComponentHint(uncorrectedCpu));

        var fatalRep = BsodHistoryModule.Build([uncorrectedCpu], [], now);
        Assert.Equal(DiagnosticStatus.Error, fatalRep.Status);
        Assert.Contains("1 uncorrected WHEA hardware error", fatalRep.Summary);
        Assert.Equal(AreaLevel.Ok, fatalRep.Cards.Single(c => c.Id == "bsods").Level);
        Assert.Equal(AreaLevel.Ok, fatalRep.Cards.Single(c => c.Id == "power").Level);
        Assert.Equal(AreaLevel.Ok, fatalRep.Cards.Single(c => c.Id == "minidumps").Level);

        var wheaCard = fatalRep.Cards.Single(c => c.Id == "whea");
        Assert.Equal(AreaLevel.Error, wheaCard.Level);
        Assert.Equal("1 uncorrected error", wheaCard.Headline);
        Assert.Contains("Processor Core / Cache (Event 18)", wheaCard.Rows[0].Values[2]);

        // Recent corrected Event 19 -> Warning; older corrected PCIe Event 17 -> Neutral.
        var correctedRecent = new WinEvent(
            now.AddDays(-3),
            "System",
            "Microsoft-Windows-WHEA-Logger",
            19,
            3,
            "A corrected hardware error has occurred. Reported by component: Processor Core.",
            [],
            new Dictionary<string, string>());
        Assert.False(BsodHistoryModule.IsUncorrectedWheaEvent(correctedRecent));

        var warnRep = BsodHistoryModule.Build([correctedRecent], [], now);
        Assert.Equal(DiagnosticStatus.Warning, warnRep.Status);
        Assert.Equal(AreaLevel.Warning, warnRep.Cards.Single(c => c.Id == "whea").Level);

        var correctedOlderPcie = new WinEvent(
            now.AddDays(-18),
            "System",
            "Microsoft-Windows-WHEA-Logger",
            17,
            3,
            "A corrected hardware error has occurred. Component: PCI Express Root Port.",
            [],
            new Dictionary<string, string>());
        Assert.Equal("PCI Express Root Port", BsodHistoryModule.WheaComponentHint(correctedOlderPcie));
        var olderRep = BsodHistoryModule.Build([correctedOlderPcie], [], now);
        Assert.Equal(DiagnosticStatus.Ok, olderRep.Status);
        Assert.Equal(AreaLevel.Neutral, olderRep.Cards.Single(c => c.Id == "whea").Level);

        // Certificate stability roll-up ignores unrelated user app hangs on CrashesModule when system BSOD/power/WHEA cards are clean.
        var store = new ResultStore();
        store.Set(new DiagnosticResult(ModuleSlugs.Osquery, DiagnosticStatus.Ok, "Hardware collected", now));
        store.Set(new DiagnosticResult(ModuleSlugs.BatteryPower, DiagnosticStatus.Ok, "95% health", now));
        store.Set(new DiagnosticResult(ModuleSlugs.DriveHealth, DiagnosticStatus.Ok, "Healthy", now));
        store.Set(new DiagnosticResult(ModuleSlugs.Sensors, DiagnosticStatus.Ok, "Normal", now));

        var cleanSysRep = BsodHistoryModule.Build([], [], now);
        var crashesWithAppHang = new AreaReport(
            [
                new AreaCard("hangs", "Application hangs", AreaLevel.Warning, "2 hangs", "notepad.exe", ["When", "App"], []),
                .. cleanSysRep.Cards,
            ],
            "2 app hangs",
            DiagnosticStatus.Warning);
        store.Set(new DiagnosticResult(ModuleSlugs.Crashes, DiagnosticStatus.Warning, "2 app hangs", now, crashesWithAppHang));

        var cleanSnap = HardwareQaCertificate.Capture(store, "BENCH-01", now);
        var stabilityClean = cleanSnap.Items.Single(i => i.Id == "stability");
        Assert.Equal(DiagnosticStatus.Ok, stabilityClean.Status);
        Assert.Equal(HardwareQaVerdict.CertifiedPass, cleanSnap.Verdict);

        // Once an uncorrected WHEA error is present, the certificate flags AttentionRequired.
        store.Set(new DiagnosticResult(ModuleSlugs.Crashes, DiagnosticStatus.Error, fatalRep.Summary, now, fatalRep));
        var wheaFailSnap = HardwareQaCertificate.Capture(store, "BENCH-01", now);
        var stabilityFail = wheaFailSnap.Items.Single(i => i.Id == "stability");
        Assert.Equal(DiagnosticStatus.Error, stabilityFail.Status);
        Assert.Contains("WHEA: 1 uncorrected error", stabilityFail.Summary);
        Assert.Equal(HardwareQaVerdict.AttentionRequired, wheaFailSnap.Verdict);
    }

    [Fact]
    public void PhysicalBenchQa_KeyboardRolloverAndDisplayTouch_RollUpOntoCertificateAndChangeHash()
    {
        var now = new DateTimeOffset(2026, 11, 12, 16, 0, 0, TimeSpan.Zero);
        var store = new ResultStore();
        store.Set(new DiagnosticResult(ModuleSlugs.Osquery, DiagnosticStatus.Ok, "Hardware collected", now));
        store.Set(new DiagnosticResult(ModuleSlugs.BatteryPower, DiagnosticStatus.Ok, "91% health", now));
        store.Set(new DiagnosticResult(ModuleSlugs.DriveHealth, DiagnosticStatus.Ok, "Healthy", now));
        store.Set(new DiagnosticResult(ModuleSlugs.Sensors, DiagnosticStatus.Ok, "Temperatures normal", now));

        var svc = new PhysicalBenchQaService();
        int changedCount = 0;
        svc.Changed += () => Interlocked.Increment(ref changedCount);

        var baselineSnap = HardwareQaCertificate.Capture(store, "BENCH-02", now, physicalQa: svc.Current);
        Assert.Equal(HardwareQaVerdict.CertifiedPass, baselineSnap.Verdict);
        Assert.Equal(DiagnosticStatus.NotRun, baselineSnap.Items.Single(i => i.Id == "keyboard").Status);
        Assert.Equal(DiagnosticStatus.NotRun, baselineSnap.Items.Single(i => i.Id == "display").Status);

        svc.Update(s => s with
        {
            KeyboardOutcome = PhysicalCheckOutcome.Passed,
            UniqueKeysPressed = 48,
            PeakKeyRollover = 6,
            DisplayOutcome = PhysicalCheckOutcome.Passed,
            SolidColorsInspected = 6,
            MaxTouchPoints = 10,
        });
        Assert.True(changedCount >= 1);

        var passedSnap = HardwareQaCertificate.Capture(store, "BENCH-02", now, physicalQa: svc.Current);
        Assert.Equal(HardwareQaVerdict.CertifiedPass, passedSnap.Verdict);
        Assert.NotEqual(baselineSnap.VerificationHash, passedSnap.VerificationHash);

        var kbItem = passedSnap.Items.Single(i => i.Id == "keyboard");
        var dispItem = passedSnap.Items.Single(i => i.Id == "display");
        Assert.Equal(DiagnosticStatus.Ok, kbItem.Status);
        Assert.Equal(DiagnosticStatus.Ok, dispItem.Status);

        var decodedHtml = WebUtility.HtmlDecode(HardwareQaCertificate.BuildHtml(passedSnap));
        Assert.Contains("48 keys verified · 6-key rollover", decodedHtml);
        Assert.Contains("6 test patterns inspected · 10-point touch verified", decodedHtml);

        svc.Update(s => s with
        {
            DisplayOutcome = PhysicalCheckOutcome.PassedWithNote,
            DisplayNotes = "Faint 2mm pressure mark near bottom bezel",
        });
        var noteSnap = HardwareQaCertificate.Capture(store, "BENCH-02", now, physicalQa: svc.Current);
        Assert.Equal(HardwareQaVerdict.PassedWithNotes, noteSnap.Verdict);
        Assert.NotEqual(passedSnap.VerificationHash, noteSnap.VerificationHash);
        Assert.Contains("Faint 2mm pressure mark near bottom bezel", WebUtility.HtmlDecode(HardwareQaCertificate.BuildHtml(noteSnap)));

        svc.Update(s => s with { KeyboardOutcome = PhysicalCheckOutcome.Failed, KeyboardNotes = "Dead F8 & G keys" });
        var failSnap = HardwareQaCertificate.Capture(store, "BENCH-02", now, physicalQa: svc.Current);
        Assert.Equal(HardwareQaVerdict.AttentionRequired, failSnap.Verdict);
        Assert.NotEqual(noteSnap.VerificationHash, failSnap.VerificationHash);

        svc.Reset();
        Assert.False(svc.Current.HasAny);
    }

    [Fact]
    public async Task BenchQaRunner_ExecutesChecksIntegrityLocalStressAudioWebcam_SkipsNetworkTest_AndSavesCertificate()
    {
        var store = new ResultStore();
        var ran = new ConcurrentQueue<string>();

        IDiagnosticModule Quick(string slug) => new FakeModule(slug, _ =>
        {
            ran.Enqueue(slug);
            return Task.FromResult(FakeModule.Ok(slug));
        });

        IDiagnosticModule OnDemand(string slug) => new OnDemandFakeModule(slug, _ =>
        {
            ran.Enqueue(slug);
            return Task.FromResult(FakeModule.Ok(slug));
        });

        var cpuStress = new FakeStressModule(ModuleSlugs.CpuStress, "CPU", (_, _) => { ran.Enqueue(ModuleSlugs.CpuStress); return Task.FromResult(FakeModule.Ok(ModuleSlugs.CpuStress)); });
        var memStress = new FakeStressModule(ModuleSlugs.MemoryTest, "Memory", (_, _) => { ran.Enqueue(ModuleSlugs.MemoryTest); return Task.FromResult(FakeModule.Ok(ModuleSlugs.MemoryTest)); });
        var diskStress = new FakeStressModule(ModuleSlugs.DiskSpeed, "Disk", (_, _) => { ran.Enqueue(ModuleSlugs.DiskSpeed); return Task.FromResult(FakeModule.Ok(ModuleSlugs.DiskSpeed)); });
        var gpuStress = new FakeStressModule(ModuleSlugs.GpuStress, "GPU", (_, _) => { ran.Enqueue(ModuleSlugs.GpuStress); return Task.FromResult(FakeModule.Ok(ModuleSlugs.GpuStress)); });
        var netStress = new FakeStressModule(ModuleSlugs.NetworkTest, "Network", (_, _) => { ran.Enqueue(ModuleSlugs.NetworkTest); return Task.FromResult(FakeModule.Ok(ModuleSlugs.NetworkTest)); });

        var diag = new DiagnosticsService(store,
        [
            Quick(ModuleSlugs.Osquery),
            Quick(ModuleSlugs.BatteryPower),
            Quick(ModuleSlugs.DriveHealth),
            Quick(ModuleSlugs.Sensors),
            Quick(ModuleSlugs.Crashes),
            OnDemand(ModuleSlugs.WindowsIntegrity),
            cpuStress,
            memStress,
            diskStress,
            gpuStress,
            netStress,
            OnDemand(ModuleSlugs.SpeakerToMic),
            OnDemand(ModuleSlugs.Webcam),
        ]);

        var launcher = new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("""{"Count":0}"""));
        var rem = new RemediationService(new SystemCommandRunner(launcher), new SessionContext(SessionMode.Local), settings: new FakeSystemSettings());
        var bench = new BenchmarkService(new BenchmarkRunner(new FastProbes(), resolve: (_, _) => Task.CompletedTask), new NullBenchmarkStore());
        var sys = new CapturingWorkflowSystem();
        var prefs = new PreferencesService(new MemoryPreferencesStore());
        prefs.Update(p => p with
        {
            Branding = new ShopBranding { ShopName = "Summit Laptop Refurb", WarrantyFooter = "180-Day Bench QA Warranty" }.Normalized(),
        });

        var workflow = new WorkflowService(diag, store, rem, bench, sys, new NullWorkflowStore(), prefs: prefs, session: new SessionContext(SessionMode.Local));
        var physicalQa = new PhysicalBenchQaService();
        physicalQa.Update(s => s with
        {
            KeyboardOutcome = PhysicalCheckOutcome.Passed,
            UniqueKeysPressed = 52,
            PeakKeyRollover = 6,
            DisplayOutcome = PhysicalCheckOutcome.Passed,
            SolidColorsInspected = 6,
        });

        var runner = new BenchQaRunner(diag, store, workflow, prefs, physicalQa);
        await runner.RunIntakeAsync(includeStress: true, includeAudioCamera: true);

        Assert.False(runner.IsRunning);
        Assert.Equal(runner.TotalSteps, runner.CompletedSteps);
        Assert.Equal(1.0, runner.ProgressFraction);

        var executed = ran.ToArray();
        Assert.Contains(ModuleSlugs.Osquery, executed);
        Assert.Contains(ModuleSlugs.Crashes, executed);
        Assert.Contains(ModuleSlugs.WindowsIntegrity, executed);
        Assert.Contains(ModuleSlugs.CpuStress, executed);
        Assert.Contains(ModuleSlugs.MemoryTest, executed);
        Assert.Contains(ModuleSlugs.DiskSpeed, executed);
        Assert.Contains(ModuleSlugs.GpuStress, executed);
        Assert.Contains(ModuleSlugs.SpeakerToMic, executed);
        Assert.Contains(ModuleSlugs.Webcam, executed);

        // Offline refurbisher benches have no internet: NetworkTest must NOT be executed by BenchQaRunner.
        Assert.DoesNotContain(ModuleSlugs.NetworkTest, executed);
        Assert.Equal(DiagnosticStatus.NotRun, store.Get(ModuleSlugs.NetworkTest).Status);
        Assert.Equal(TimeSpan.FromMinutes(1), Assert.Single(cpuStress.DurationsSeen));

        Assert.NotNull(runner.LastSavedCertificatePath);
        Assert.Equal(sys.SavedPath, runner.LastSavedCertificatePath);
        Assert.NotNull(sys.SavedHtml);

        var decoded = WebUtility.HtmlDecode(sys.SavedHtml!);
        Assert.Contains("CERTIFIED HARDWARE PASS", decoded);
        Assert.Contains("Summit Laptop Refurb", decoded);
        Assert.NotNull(runner.LastSavedCertificateId);
        Assert.Contains(runner.LastSavedCertificateId, decoded);
        Assert.Contains("52 keys verified · 6-key rollover", decoded);
        Assert.Contains("6 test patterns inspected", decoded);
    }

    [Fact]
    public async Task BenchQaRunner_CancelMidRun_StopsCleanly()
    {
        var store = new ResultStore();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var slowCheck = new FakeModule(ModuleSlugs.Osquery, async ct =>
        {
            entered.TrySetResult();
            await Task.Delay(TimeSpan.FromSeconds(30), ct);
            return FakeModule.Ok(ModuleSlugs.Osquery);
        });

        var diag = new DiagnosticsService(store, [slowCheck]);
        var runner = new BenchQaRunner(diag, store);

        var runTask = runner.RunIntakeAsync(includeStress: false, includeAudioCamera: false);
        await entered.Task;
        Assert.True(runner.IsRunning);

        runner.Cancel();
        await runTask;

        Assert.False(runner.IsRunning);
        Assert.Equal("Bench QA intake stopped.", runner.Status);
    }

    [Fact]
    public void HardwareQaCertificate_IncludesSecurityAuditAndFixedTableLayoutCss()
    {
        var now = new DateTimeOffset(2026, 11, 14, 12, 0, 0, TimeSpan.Zero);
        var store = new ResultStore();
        store.Set(new DiagnosticResult(ModuleSlugs.Osquery, DiagnosticStatus.Ok, "Hardware collected", now));
        store.Set(new DiagnosticResult(ModuleSlugs.BatteryPower, DiagnosticStatus.Ok, "95% health", now));
        store.Set(new DiagnosticResult(ModuleSlugs.DriveHealth, DiagnosticStatus.Ok, "Healthy", now));
        store.Set(new DiagnosticResult(ModuleSlugs.Sensors, DiagnosticStatus.Ok, "Temps OK", now));

        // When not run
        var snapNotRun = HardwareQaCertificate.Capture(store, "BENCH-SEC-01", now);
        var secItemNotRun = snapNotRun.Items.Single(i => i.Id == "security");
        Assert.Equal(DiagnosticStatus.NotRun, secItemNotRun.Status);
        Assert.Equal("Not run", secItemNotRun.Summary);
        Assert.Equal(HardwareQaVerdict.CertifiedPass, snapNotRun.Verdict);

        // When security audit reports warnings
        store.Set(new DiagnosticResult(ModuleSlugs.SecurityAudit, DiagnosticStatus.Warning, "Score: 78 · 4 warnings", now));
        var snapWarn = HardwareQaCertificate.Capture(store, "BENCH-SEC-01", now);
        var secItemWarn = snapWarn.Items.Single(i => i.Id == "security");
        Assert.Equal(DiagnosticStatus.Warning, secItemWarn.Status);
        Assert.Equal("Score: 78 · 4 warnings", secItemWarn.Summary);
        Assert.Equal(HardwareQaVerdict.PassedWithNotes, snapWarn.Verdict);

        var html = HardwareQaCertificate.BuildHtml(snapWarn);
        Assert.Contains("table{width:100%;table-layout:fixed;border-collapse:collapse;font-size:12.5px}", html);
        Assert.Contains("th:nth-child(1),td:nth-child(1){width:32%}th:nth-child(2),td:nth-child(2){width:16%}th:nth-child(3),td:nth-child(3){width:52%}", html);
        Assert.Contains("td{text-align:left;padding:6px 8px;border-bottom:1px solid #e5e7eb;vertical-align:middle;overflow-wrap:anywhere;word-break:break-word;overflow:hidden}", html);
        Assert.Contains("body{overflow-x:hidden;", html);
        Assert.Contains(".cert-shell{overflow:hidden;", html);
        Assert.Contains(".qr-card{display:flex;align-items:center;gap:10px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:10px;padding:8px 10px;width:270px;flex-shrink:0}", html);
        Assert.Contains(".qr-box{width:84px;height:84px;flex-shrink:0}", html);
        Assert.Contains(WebUtility.HtmlEncode(TestNames.ForCertItem("security")), html);
    }

    [Fact]
    public async Task BenchQaRunner_runs_the_audit_once_when_Run_all_includes_it()
    {
        var store = new ResultStore();
        var ran = new ConcurrentQueue<string>();
        IDiagnosticModule Quick(string slug) => new FakeModule(slug, _ => { ran.Enqueue(slug); return Task.FromResult(FakeModule.Ok(slug)); });
        var runner = new BenchQaRunner(new DiagnosticsService(store, [Quick(ModuleSlugs.Osquery), Quick(ModuleSlugs.SecurityAudit)]), store);
        await runner.StartBenchQaAsync(includeStress: false, includeAudioCamera: false, includeSecurityAudit: true);
        Assert.Equal(runner.TotalSteps, runner.CompletedSteps);
        Assert.Single(ran, ModuleSlugs.SecurityAudit);
    }

    [Fact]
    public async Task BenchQaRunner_RunsSecurityAudit_WhenIncluded()
    {
        var store = new ResultStore();
        var ran = new ConcurrentQueue<string>();

        IDiagnosticModule Quick(string slug) => new FakeModule(slug, _ =>
        {
            ran.Enqueue(slug);
            return Task.FromResult(FakeModule.Ok(slug));
        });

        IDiagnosticModule OnDemand(string slug) => new OnDemandFakeModule(slug, _ =>
        {
            ran.Enqueue(slug);
            return Task.FromResult(FakeModule.Ok(slug));
        });

        var diag = new DiagnosticsService(store, [
            Quick(ModuleSlugs.Osquery),
            OnDemand(ModuleSlugs.SecurityAudit),
        ]);

        var runner = new BenchQaRunner(diag, store);
        var task = runner.StartBenchQaAsync(includeStress: false, includeAudioCamera: false, includeSecurityAudit: true);
        await task;

        Assert.False(runner.IsRunning);
        Assert.Equal(runner.TotalSteps, runner.CompletedSteps);
        var executed = ran.ToArray();
        Assert.Contains(ModuleSlugs.Osquery, executed);
        Assert.Contains(ModuleSlugs.SecurityAudit, executed);
        Assert.Equal(DiagnosticStatus.Ok, store.Get(ModuleSlugs.SecurityAudit).Status);
    }

    [Fact]
    public async Task BenchQaRunner_RunsOnlySelectedItems_AndCertificateRendersGroups()
    {
        var store = new ResultStore();
        var ran = new ConcurrentQueue<string>();

        IDiagnosticModule Quick(string slug) => new FakeModule(slug, _ =>
        {
            ran.Enqueue(slug);
            return Task.FromResult(FakeModule.Ok(slug));
        });

        IDiagnosticModule OnDemand(string slug) => new OnDemandFakeModule(slug, _ =>
        {
            ran.Enqueue(slug);
            return Task.FromResult(FakeModule.Ok(slug));
        });

        var diag = new DiagnosticsService(store, [
            Quick(ModuleSlugs.Osquery),
            Quick(ModuleSlugs.BatteryPower),
            OnDemand(ModuleSlugs.CpuStress),
            OnDemand(ModuleSlugs.GpuStress),
            OnDemand(ModuleSlugs.SpeakerToMic),
            OnDemand(ModuleSlugs.Webcam),
            OnDemand(ModuleSlugs.WindowsIntegrity),
        ]);

        var runner = new BenchQaRunner(diag, store);
        await runner.RunIntakeAsync(["cpu-stress", "webcam"]);

        var executed = ran.ToArray();
        Assert.Contains(ModuleSlugs.CpuStress, executed);
        Assert.Contains(ModuleSlugs.Webcam, executed);
        Assert.DoesNotContain(ModuleSlugs.GpuStress, executed);
        Assert.DoesNotContain(ModuleSlugs.SpeakerToMic, executed);
        Assert.DoesNotContain(ModuleSlugs.WindowsIntegrity, executed);
        Assert.DoesNotContain(ModuleSlugs.Osquery, executed);

        var snap = HardwareQaCertificate.Capture(store, "BENCH-GROUP-01");
        var html = HardwareQaCertificate.BuildHtml(snap);
        Assert.Contains("data-qa-group=\"Stress tests\"", html);
        Assert.Contains("data-qa-group=\"Audio &amp; camera\"", html);
        Assert.DoesNotContain("data-qa-group=\"Hardware &amp; health\"", html);
        Assert.DoesNotContain("data-qa-group=\"Interactive tests\"", html);
        Assert.DoesNotContain("data-qa-group=\"Windows &amp; security\"", html);
    }

    [Fact]
    public void Certificate_OmitsNotRun_ShowsProblemDetails_PlainEnglishIntegrity_AndIntakeStage()
    {
        var now = DateTimeOffset.Parse("2026-12-09T15:00:00Z");
        var store = new ResultStore();
        var driverCard = new AreaCard("problems", "Device Manager problems", AreaLevel.Error, "1 device with a problem", "",
            ["Device", "Category", "Problem"],
            [new AreaRow(AreaLevel.Error, ["Synaptics FS7605 Touch Fingerprint Sensor", "Biometric", "Device reported a problem and was stopped (Code 43)"])]);
        store.Set(new DiagnosticResult<AreaReport>(ModuleSlugs.DeviceDrivers, DiagnosticStatus.Error, "1 device problem · 158 drivers", now,
            new AreaReport([driverCard], "1 device problem · 158 drivers", DiagnosticStatus.Error)));
        store.Set(new DiagnosticResult(ModuleSlugs.WindowsIntegrity, DiagnosticStatus.Warning, "Integrity scan finished", now,
            new WindowsIntegrityResults(
                new DiagnosticResult(ModuleSlugs.DismScanHealth, DiagnosticStatus.Ok, "No corruption detected", now),
                new DiagnosticResult(ModuleSlugs.SfcVerifyOnly, DiagnosticStatus.Warning, "SFC found integrity violations in protected system files.", now))));

        var intakeSnap = HardwareQaCertificate.Capture(store, "BENCH-INTAKE", now, stage: HardwareQaStage.Intake);
        var html = WebUtility.HtmlDecode(HardwareQaCertificate.BuildHtml(intakeSnap));
        var json = HardwareQaCertificate.ToSnapshotJson(intakeSnap);

        Assert.Contains("Intake Diagnostic Report", html);
        Assert.Contains("INTAKE REPORT — 2 ISSUES FOUND", html);
        Assert.Contains("Synaptics FS7605 Touch Fingerprint Sensor (Device reported a problem and was stopped (Code 43))", html);
        Assert.Contains("Windows image & system files", html);
        Assert.Contains("Windows image: No corruption detected · System files: Found integrity violations in protected system files.", html);
        Assert.DoesNotContain("DISM:", html);
        Assert.DoesNotContain("SFC:", html);
        Assert.DoesNotContain("NOT RUN", html);
        Assert.DoesNotContain("cpu-stress", json);
        Assert.Contains("\"stage\":\"Intake\"", json);
    }

    [Fact]
    public void QaDraftStore_PersistsAcrossSessionsAndMergesBenchInteractiveTests()
    {
        var tempPath = Path.Combine(Path.GetTempPath(), "rpcd-qa-draft-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var now = DateTimeOffset.Parse("2026-12-09T15:00:00Z");
            var draftStore = new QaDraftStore(tempPath);

            // Session 1: remote pre-intake checks at customer's home
            var remoteStore = new ResultStore();
            remoteStore.Set(new DiagnosticResult(ModuleSlugs.CpuStress, DiagnosticStatus.Ok, "Stable 60s", now));
            remoteStore.Set(new DiagnosticResult(ModuleSlugs.WindowsIntegrity, DiagnosticStatus.Ok, "Windows integrity scan finished", now,
                new WindowsIntegrityResults(new DiagnosticResult(ModuleSlugs.DismScanHealth, DiagnosticStatus.Ok, "No corruption detected", now), null)));
            var remoteSnap = HardwareQaCertificate.Capture(remoteStore, "CUST-LAPTOP", now, stage: HardwareQaStage.Intake);
            draftStore.SaveFromSnapshot(remoteSnap, now);

            // Session 2: customer shut down and brought laptop to shop; fresh ResultStore + interactive tests on bench
            var loadedDraft = new QaDraftStore(tempPath).Load(now.AddHours(6));
            Assert.NotNull(loadedDraft);
            Assert.Equal(HardwareQaStage.Intake, loadedDraft!.Stage);

            var benchStore = new ResultStore();
            var benchQa = new PhysicalBenchQaSnapshot(
                KeyboardOutcome: PhysicalCheckOutcome.Passed,
                UniqueKeysPressed: 52,
                PeakKeyRollover: 6,
                DisplayOutcome: PhysicalCheckOutcome.Passed,
                SolidColorsInspected: 5);
            var combined = HardwareQaCertificate.Capture(benchStore, "CUST-LAPTOP", now.AddHours(6), physicalQa: benchQa, stage: loadedDraft.Stage, draft: loadedDraft);
            var html = WebUtility.HtmlDecode(HardwareQaCertificate.BuildHtml(combined));

            Assert.Contains("Stable 60s", html);
            Assert.Contains("Windows image: No corruption detected", html);
            Assert.Contains("52 keys verified · 6-key rollover", html);
            Assert.Contains("5 test patterns inspected", html);
            Assert.DoesNotContain("NOT RUN", html);

            // Clearing the draft resets for a fresh Final run
            draftStore.Clear();
            Assert.Null(draftStore.Load(now.AddHours(7)));
        }
        finally
        {
            try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
        }
    }

    [Fact]
    public void Certificate_lists_NPU_with_stress_tests_and_interactive_tests_in_their_own_group()
    {
        var now = DateTimeOffset.Parse("2026-12-02T10:00:00Z");
        var store = new ResultStore();
        store.Set(new DiagnosticResult(ModuleSlugs.GpuStress, DiagnosticStatus.Ok, "Stable", now));
        store.Set(new DiagnosticResult(ModuleSlugs.GpuMemory, DiagnosticStatus.Ok, "VRAM OK", now));
        store.Set(new DiagnosticResult(ModuleSlugs.NpuTest, DiagnosticStatus.Ok, "NPU responded", now));
        store.Set(new DiagnosticResult(ModuleSlugs.UsbPortCheck, DiagnosticStatus.Ok, "4 of 4 ports", now));

        var items = HardwareQaCertificate.Capture(store, "BENCH", now).Items;
        var ids = items.Select(i => i.Id).ToList();
        Assert.Equal("Stress tests", items.Single(i => i.Id == "npu").Group);
        Assert.Equal(ids.IndexOf("gpu-memory") + 1, ids.IndexOf("npu"));
        Assert.Equal("Interactive tests", items.Single(i => i.Id == "usb-port").Group);
        // Each group is one block, so the certificate prints each heading once.
        var blocks = items.Select(i => i.Group).Where((g, i) => i == 0 || g != items[i - 1].Group).ToList();
        Assert.Equal(blocks.Distinct().Count(), blocks.Count);
    }

    [Fact]
    public async Task BenchQaRunner_ExecutesKeyboardAndDisplayInteractiveChecks_WhenRequested()
    {
        var store = new ResultStore();
        var ran = new ConcurrentQueue<string>();
        var interactiveCalls = new List<string>();

        IDiagnosticModule Quick(string slug) => new FakeModule(slug, _ =>
        {
            ran.Enqueue(slug);
            return Task.FromResult(FakeModule.Ok(slug));
        });

        var diag = new DiagnosticsService(store, [Quick(ModuleSlugs.Osquery)]);
        var runner = new BenchQaRunner(diag, store);

        Task WaitInteractive(string section, CancellationToken ct)
        {
            interactiveCalls.Add(section);
            return Task.CompletedTask;
        }

        var task = runner.StartBenchQaAsync(
            includeStress: false,
            includeAudioCamera: false,
            includeSecurityAudit: false,
            includeKeyboard: true,
            includeDisplay: true,
            waitInteractive: WaitInteractive);

        await task;

        Assert.False(runner.IsRunning);
        Assert.Equal(3, runner.TotalSteps); // 1 (osquery) + 1 (keyboard) + 1 (display)
        Assert.Equal(3, runner.CompletedSteps);
        Assert.Equal(["keyboard", "display"], interactiveCalls);
    }

    [Fact]
    public async Task BenchQaRunner_WaitsOnThePersonItself()
    {
        var store = new ResultStore();
        var crashRuns = 0;
        var diag = new DiagnosticsService(store,
        [
            new FakeModule(ModuleSlugs.Osquery, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.Osquery))),
            new FakeModule(ModuleSlugs.Crashes, _ => { Interlocked.Increment(ref crashRuns); return Task.FromResult(FakeModule.Ok(ModuleSlugs.Crashes)); }),
        ]);
        var physicalQa = new PhysicalBenchQaService();
        var runner = new BenchQaRunner(diag, store, physicalQa: physicalQa);

        // No page callback: the run owns the wait, so closing the QA page can't stop it.
        var run = runner.StartBenchQaAsync(["hardware", "stability", "keyboard"]);
        await WaitUntil(() => runner.WaitingFor == "keyboard");
        Assert.True(runner.IsRunning);
        Assert.Equal(1, crashRuns);

        physicalQa.Update(s => s with { KeyboardOutcome = PhysicalCheckOutcome.Passed });
        await run.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.False(runner.IsRunning);
        Assert.Null(runner.WaitingFor);
        Assert.Equal(runner.TotalSteps, runner.CompletedSteps);
    }

    private static async Task WaitUntil(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline) throw new TimeoutException();
            await Task.Delay(10);
        }
    }

    [Fact]
    public async Task BenchQaRunner_CountsProgressInSelectedItems_AndListsTheOnesThatCantRun()
    {
        var store = new ResultStore();
        IDiagnosticModule Quick(string slug) => new FakeModule(slug, _ => Task.FromResult(FakeModule.Ok(slug)));
        IDiagnosticModule OnDemand(string slug) => new OnDemandFakeModule(slug, _ => Task.FromResult(FakeModule.Ok(slug)));

        // No webcam or speaker-to-mic module on this PC, so those two selected items can't run.
        var diag = new DiagnosticsService(store, [
            Quick(ModuleSlugs.Osquery),
            Quick(ModuleSlugs.BatteryPower),
            OnDemand(ModuleSlugs.CpuStress),
            OnDemand(ModuleSlugs.WindowsIntegrity),
        ]);
        var runner = new BenchQaRunner(diag, store);
        var progress = new List<(int Done, int Total)>();
        runner.Changed += () => progress.Add((runner.CompletedItems, runner.RunItemIds.Count));

        await runner.RunIntakeAsync(["hardware", "battery", "cpu-stress", "integrity", "audio", "webcam", "keyboard"]);

        Assert.Equal(["hardware", "battery", "cpu-stress", "keyboard", "integrity"], runner.RunItemIds);
        Assert.Equal(["audio", "webcam"], runner.SkippedItemIds);
        Assert.Equal(runner.RunItemIds.Count, runner.CompletedItems);
        Assert.Equal(1.0, runner.ItemProgressFraction);
        // Progress only goes up, never past the items this run checks; integrity (DISM + SFC, two steps) counts once.
        Assert.All(progress, p => Assert.Equal(5, p.Total));
        Assert.Equal(progress.Select(p => p.Done).Order(), progress.Select(p => p.Done));
    }
    [Fact]
    public void HardwareQaCatalog_HasTheAddedChecks_AndGuidedStepsStartOff()
    {
        var items = HardwareQaCertificate.Groups.SelectMany(g => g.Items).ToDictionary(i => i.Id);
        foreach (var id in new[] { "usb", "displays", "device-sensors", "drive-self-test", "gpu-memory" })
            Assert.True(items[id].DefaultSelected, id);
        foreach (var id in new[] { "cooling", "pointer", "charger", "usb-port", "video-output", "ethernet" })
            Assert.False(items[id].DefaultSelected, id);
        // Every item has a group on the certificate.
        Assert.All(items.Keys, id => Assert.NotEqual("", HardwareQaCertificate.GroupLabelFor(id)));
        // The long tests stay off the QA page.
        Assert.DoesNotContain(items.Keys, id => id.Contains("surface") || id.Contains("drain") || id.Contains("memdiag"));

    }

    [Fact]
    public async Task BenchQaRunner_RunsTheAddedChecks_AndWaitsOnGuidedStepsInOrder()
    {
        var store = new ResultStore();
        var ran = new ConcurrentQueue<string>();
        IDiagnosticModule Quick(string slug) => new FakeModule(slug, _ => { ran.Enqueue(slug); return Task.FromResult(FakeModule.Ok(slug)); });
        IDiagnosticModule OnDemand(string slug) => new OnDemandFakeModule(slug, _ => { ran.Enqueue(slug); return Task.FromResult(FakeModule.Ok(slug)); });
        var diag = new DiagnosticsService(store, [
            Quick(ModuleSlugs.Osquery),
            Quick(ModuleSlugs.UsbPorts),
            Quick(ModuleSlugs.Displays),
            Quick(ModuleSlugs.DeviceSensors),
            OnDemand(ModuleSlugs.DriveSelfTest),
            OnDemand(ModuleSlugs.GpuMemory),
            OnDemand(ModuleSlugs.UsbPortCheck),
            OnDemand(ModuleSlugs.EthernetPort),
        ]);
        var runner = new BenchQaRunner(diag, store);
        var waited = new List<string>();
        Task WaitInteractive(string section, CancellationToken ct) { waited.Add(section); return Task.CompletedTask; }

        await runner.RunIntakeAsync(
            ["hardware", "usb", "displays", "device-sensors", "drive-self-test", "gpu-memory", "ethernet", "usb-port", "keyboard", "video-output"],
            WaitInteractive);

        Assert.Equal(
            [ModuleSlugs.Osquery, ModuleSlugs.UsbPorts, ModuleSlugs.Displays, ModuleSlugs.DeviceSensors, ModuleSlugs.DriveSelfTest, ModuleSlugs.GpuMemory],
            ran.ToArray());
        // Keyboard first, then the other guided steps in their own order; the video output check has no module here, so it's skipped.
        Assert.Equal(["keyboard", "usb-port", "ethernet"], waited);
        Assert.Equal(["video-output"], runner.SkippedItemIds);
        Assert.Equal(runner.RunItemIds.Count, runner.CompletedItems);
        Assert.Equal(runner.TotalSteps, runner.CompletedSteps);

        var snap = HardwareQaCertificate.Capture(store, "BENCH-ADDED-01");
        foreach (var id in new[] { "usb", "displays", "device-sensors", "drive-self-test", "gpu-memory" })
            Assert.Equal(DiagnosticStatus.Ok, snap.Items.Single(i => i.Id == id).Status);
        Assert.Equal("Stress tests", snap.Items.Single(i => i.Id == "gpu-memory").Group);
        Assert.Equal("Hardware & health", snap.Items.Single(i => i.Id == "usb").Group);
    }

    [Fact]
    public async Task BenchQaRunner_GuidedStepEndsWhenItsCheckHasAResult_OrWhenSkipped()
    {
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [
            new OnDemandFakeModule(ModuleSlugs.DisplayOutputCheck, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.DisplayOutputCheck))),
            new OnDemandFakeModule(ModuleSlugs.UsbPortCheck, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.UsbPortCheck))),
        ]);
        var runner = new BenchQaRunner(diag, store);

        var run = runner.StartBenchQaAsync(["usb-port", "video-output"]);
        await WaitUntil(() => runner.WaitingFor == "usb-port");
        // Skip: the run goes on to the next step without a USB port result.
        runner.SkipWaiting();
        await WaitUntil(() => runner.WaitingFor == "video-output");
        Assert.True(runner.IsRunning);
        Assert.Equal(DiagnosticStatus.NotRun, store.Get(ModuleSlugs.UsbPortCheck).Status);

        // The check done on the Interactive tests page ends the wait.
        await diag.RunAsync(ModuleSlugs.DisplayOutputCheck);
        await run.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.False(runner.IsRunning);
        Assert.Null(runner.WaitingFor);
        Assert.Equal(2, runner.CompletedItems);
    }

    [Fact]
    public async Task BenchQaRunner_SoundStepsWaitForThePersonsAnswer_NotForTheSound()
    {
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [
            new OnDemandFakeModule(ModuleSlugs.SoundCheck, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.SoundCheck))),
            new OnDemandFakeModule(ModuleSlugs.AudioDevices, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.AudioDevices))),
        ]);
        var runner = new BenchQaRunner(diag, store);

        var run = runner.StartBenchQaAsync(["audio-devices", "sound-check"]);
        await WaitUntil(() => runner.WaitingFor == "sound-check");
        var played = new Core.Audio.SoundCheckReport("Speakers", 2, null);
        store.Set(Core.Audio.SoundCheck.ToResult(played));
        Assert.Equal("sound-check", runner.WaitingFor);
        store.Set(Core.Audio.SoundCheck.ToResult(played with { Answer = Core.Audio.SoundCheckAnswer.Both }));

        await WaitUntil(() => runner.WaitingFor == "audio-devices");
        // One speaker failed and the other isn't tested yet.
        Core.Audio.AudioDeviceRow Speaker(string id, Core.Audio.AudioDeviceOutcome outcome) =>
            new(id, id, Core.Audio.AudioFlow.Output, "Speakers", Core.Audio.AudioEndpointState.Active, false, false, 0.5, outcome, "");
        var devices = Core.Audio.AudioDevicesTest.ToResult(new([Speaker("a", Core.Audio.AudioDeviceOutcome.Failed), Speaker("b", Core.Audio.AudioDeviceOutcome.NotTested)]));
        store.Set(devices);
        Assert.Equal("audio-devices", runner.WaitingFor);
        // The person presses Fail without testing the rest.
        store.Set(new DiagnosticResult(ModuleSlugs.AudioDevices, DiagnosticStatus.Error, "Failed", DateTimeOffset.Now, devices.Payload));
        await run.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(2, runner.CompletedItems);
    }

    [Fact]
    public void HardwareQaCertificate_ListsAddedItemsOnlyOnceTheyRan_AndCouldntRunIsNotANote()
    {
        var store = new ResultStore();
        var before = HardwareQaCertificate.Capture(store, "BENCH-ADDED-02");
        foreach (var id in new[] { "usb", "displays", "device-sensors", "drive-self-test", "cooling", "gpu-memory", "pointer", "charger", "usb-port", "video-output", "ethernet" })
            Assert.DoesNotContain(before.Items, i => i.Id == id);

        foreach (var slug in new[] { ModuleSlugs.Osquery, ModuleSlugs.BatteryPower, ModuleSlugs.DriveHealth, ModuleSlugs.CpuStress, ModuleSlugs.UsbPorts })
            store.Set(FakeModule.Ok(slug));
        store.Set(ChargerReplug.ToResult(new(ReplugOutcome.NotApplicable, null, null, null, null)));
        var physical = new PhysicalBenchQaSnapshot(PointerOutcome: PhysicalCheckOutcome.Passed, PointerSummary: "Touchpad: 5 of 5 steps passed");

        var snap = HardwareQaCertificate.Capture(store, "BENCH-ADDED-02", physicalQa: physical);
        Assert.Equal(DiagnosticStatus.Ok, snap.Items.Single(i => i.Id == "usb").Status);
        var charger = snap.Items.Single(i => i.Id == "charger");
        Assert.Equal(DiagnosticStatus.NotRun, charger.Status);
        Assert.Contains("no battery", charger.Summary);
        var pointer = snap.Items.Single(i => i.Id == "pointer");
        Assert.Equal(DiagnosticStatus.Ok, pointer.Status);
        Assert.Equal("Touchpad: 5 of 5 steps passed", pointer.Summary);
        Assert.Equal(HardwareQaVerdict.CertifiedPass, snap.Verdict);
        Assert.DoesNotContain(snap.Items, i => i.Id == "displays");
    }

    [Fact]
    public void ShopQaDefaults_ResolveSelection_HonorsChecklistAndSkipPassingModes()
    {
        var existing = new Dictionary<string, DiagnosticStatus>(StringComparer.OrdinalIgnoreCase)
        {
            ["keyboard"] = DiagnosticStatus.Ok,
            ["display"] = DiagnosticStatus.Error,
            ["cpu-stress"] = DiagnosticStatus.Ok,
            ["integrity"] = DiagnosticStatus.Ok,
            ["battery"] = DiagnosticStatus.Ok,
            ["drivers"] = DiagnosticStatus.Warning,
        };

        var baseItems = new[] { "hardware", "battery", "cpu-stress", "integrity", "keyboard", "display", "drivers" };

        // 1. Interactive mode (default): skips passing keyboard, keeps failed display, keeps passing cpu-stress/integrity/battery
        var interactive = ShopQaDefaults.ResolveSelection(
            new ShopQaDefaults { SelectedItems = baseItems, SkipPassing = QaSkipPassingMode.Interactive },
            existing);
        Assert.DoesNotContain("keyboard", interactive);
        Assert.Contains("display", interactive);     // failed -> stays ticked
        Assert.Contains("cpu-stress", interactive);  // automated -> stays ticked
        Assert.Contains("battery", interactive);
        Assert.Contains("drivers", interactive);     // warning -> stays ticked

        // 2. InteractiveAndLong: also skips passing cpu-stress & integrity, but keeps fast checks (battery) & failed/warning items
        var interactiveAndLong = ShopQaDefaults.ResolveSelection(
            new ShopQaDefaults { SelectedItems = baseItems, SkipPassing = QaSkipPassingMode.InteractiveAndLong },
            existing);
        Assert.DoesNotContain("keyboard", interactiveAndLong);
        Assert.DoesNotContain("cpu-stress", interactiveAndLong);
        Assert.DoesNotContain("integrity", interactiveAndLong);
        Assert.Contains("battery", interactiveAndLong);
        Assert.Contains("hardware", interactiveAndLong);
        Assert.Contains("display", interactiveAndLong);
        Assert.Contains("drivers", interactiveAndLong);

        // 3. All: skips every passing item, keeps untested + failed + warning
        var skipAll = ShopQaDefaults.ResolveSelection(
            new ShopQaDefaults { SelectedItems = baseItems, SkipPassing = QaSkipPassingMode.All },
            existing);
        Assert.Equal(["display", "drivers", "hardware"], skipAll.OrderBy(x => x).ToArray());

        // 4. None: skips nothing
        var skipNone = ShopQaDefaults.ResolveSelection(
            new ShopQaDefaults { SelectedItems = baseItems, SkipPassing = QaSkipPassingMode.None },
            existing);
        Assert.Equal(baseItems.OrderBy(x => x), skipNone.OrderBy(x => x));
    }

    [Fact]
    public async Task ShopRelayClient_FetchBrandingAsync_ParsesTheShopTestListFromPortalPayload()
    {
        const string payload = """
            {
              "group": "acme-shop",
              "active": true,
              "shopName": "Acme PC Repair",
              "testPlan": {
                "revision": 7,
                "updatedBy": "Bud",
                "defaultPresetId": "bench",
                "presets": [ { "id": "bench", "name": "Bench", "tests": ["Osquery", "BatteryPower", "Benchmark", "KeyboardTest", "DeviceDrivers", "bogus-ignored"], "stressLength": "Extended" } ],
                "defaultStage": "intake",
                "skipPassing": "interactive_and_long",
                "autoPointerOnBattery": false,
                "cleanBootBeforeBenchmark": false
              }
            }
            """;
        using var http = new HttpClient(new StubJsonHandler(payload));
        var client = new ShopRelayClient(http);
        var res = await client.FetchBrandingAsync(new Uri("https://portal.example.test"), "acme-shop", TestContext.Current.CancellationToken);

        var found = Assert.IsType<ShopRelayBrandingResult.Found>(res);
        Assert.Equal("Acme PC Repair", found.Branding.ShopName);
        Assert.NotNull(found.TestPlan);
        Assert.Equal(7, found.TestPlan!.Revision);
        Assert.Equal(RemotePCDiagnostics.TestPlan.StressLength.Extended, found.TestPlan.Presets.Single().StressLength);

        // The PC's QA defaults come from the preset it follows: its tests that have a certificate row.
        var qa = ShopQaDefaults.From(new RemotePCDiagnostics.TestPlan.PcTestSettings().WithShop(found.TestPlan));
        Assert.Equal(QaSkipPassingMode.InteractiveAndLong, qa.SkipPassing);
        Assert.Equal(new[] { "hardware", "battery", "benchmark", "keyboard", "drivers" }.Order(), (qa.SelectedItems ?? []).Order());
    }

    [Fact]
    public void HardwareQaCertificate_PerformanceSection_RendersIntakeBaseline_FinalComparison_AndStandaloneFinalOnly()
    {
        var now = new DateTimeOffset(2026, 12, 9, 18, 0, 0, TimeSpan.Zero);
        var store = new ResultStore();
        foreach (var slug in new[] { ModuleSlugs.Osquery, ModuleSlugs.BatteryPower, ModuleSlugs.DriveHealth, ModuleSlugs.DeviceDrivers })
            store.Set(FakeModule.Ok(slug));

        var beforeRun = new BenchmarkRun(
            BenchmarkPhase.Before,
            now.AddHours(-2),
            new BenchmarkConditions(false, 48, "Balanced"),
            [
                new BenchmarkMeasurement(BenchmarkKind.BootTime, [44.0]),
                new BenchmarkMeasurement(BenchmarkKind.ProgramStart, [680, 690, 670]),
                new BenchmarkMeasurement(BenchmarkKind.MemoryUsedMb, [9200]),
                new BenchmarkMeasurement(BenchmarkKind.EnabledStartupApps, [14]),
            ]);

        var afterRun = new BenchmarkRun(
            BenchmarkPhase.After,
            now,
            new BenchmarkConditions(false, 46, "Balanced"),
            [
                new BenchmarkMeasurement(BenchmarkKind.BootTime, [19.5]),
                new BenchmarkMeasurement(BenchmarkKind.ProgramStart, [400, 410, 390]),
                new BenchmarkMeasurement(BenchmarkKind.MemoryUsedMb, [5400]),
                new BenchmarkMeasurement(BenchmarkKind.EnabledStartupApps, [4]),
            ]);

        var drafts = new QaDraftStore();

        // 1) Intake Report with Before baseline -> renders "Performance — Intake Baseline" and records IntakeBaselineRecorded
        var intakeSnap = HardwareQaCertificate.Capture(store, "CLIENT-PC", now, stage: HardwareQaStage.Intake, beforeBenchmark: beforeRun);
        Assert.NotNull(intakeSnap.Benchmark);
        Assert.Equal("baseline", intakeSnap.Benchmark!.Mode);
        Assert.True(intakeSnap.Benchmark.CleanBoot);
        var savedIntakeDraft = drafts.SaveFromSnapshot(intakeSnap, now)!;
        Assert.True(savedIntakeDraft.IntakeBaselineRecorded);

        var intakeHtml = HardwareQaCertificate.BuildHtml(intakeSnap);
        Assert.Contains("Intake Diagnostic Report", intakeHtml);
        Assert.Contains("data-testid=\"qa-performance\"", intakeHtml);
        Assert.Contains("4 measurements", intakeHtml);
        Assert.Contains("class=\"speed-table speed-once\"", intakeHtml);
        Assert.Contains("44.0 s", intakeHtml);
        Assert.DoesNotContain("data-qa-item=\"benchmark\"", intakeHtml); // on the speed page, not duplicated in subsystem table

        // 2) Switching Intake -> Final BEFORE After pass runs: benchmark is NOT marked completed yet so ResolveSelection keeps "benchmark" ticked!
        var preFinalDraft = drafts.SetStage(HardwareQaStage.Final, now)!;
        var preFinalSnap = HardwareQaCertificate.Capture(store, "CLIENT-PC", now, stage: HardwareQaStage.Final, draft: preFinalDraft, beforeBenchmark: beforeRun, afterBenchmark: null);
        Assert.Null(preFinalSnap.Benchmark);
        Assert.DoesNotContain(preFinalSnap.Items, i => i.Id == "benchmark");
        var finalSelection = ShopQaDefaults.ResolveSelection(
            new ShopQaDefaults { SelectedItems = ["hardware", "benchmark", "drivers"], SkipPassing = QaSkipPassingMode.InteractiveAndLong },
            ShopQaDefaults.StatusMapFrom(preFinalSnap));
        Assert.Contains("benchmark", finalSelection);

        // 3) Final QA Certificate AFTER After pass runs -> renders Before -> After comparison + overall % FASTER badge
        var finalSnap = HardwareQaCertificate.Capture(store, "CLIENT-PC", now, stage: HardwareQaStage.Final, draft: preFinalDraft, beforeBenchmark: beforeRun, afterBenchmark: afterRun);
        Assert.NotNull(finalSnap.Benchmark);
        Assert.Equal("comparison", finalSnap.Benchmark!.Mode);
        Assert.True(finalSnap.Benchmark.OverallPercent > 20);
        var finalHtml = HardwareQaCertificate.BuildHtml(finalSnap);
        Assert.Contains("Details on page 2", finalHtml);
        Assert.Contains("Speed before and after", finalHtml);
        Assert.Contains("Page 2 of 2", finalHtml);
        Assert.Contains($"{finalSnap.Benchmark.OverallPercent:0}% faster", finalHtml);
        Assert.Contains("<td>44.0 s</td><td>19.5 s</td>", finalHtml);
        Assert.Equal(4, finalHtml.Split("<tr data-perf-kind=").Length - 1);
        Assert.DoesNotContain("qa-speed-changes", finalHtml);
        var withChanges = HardwareQaCertificate.BuildHtml(finalSnap with { Changes = ["Time <sync> turned on"] });
        Assert.Contains("<h2>What was changed</h2><ul><li>Time &lt;sync&gt; turned on</li></ul>", withChanges);
        Assert.Contains("\"changes\":[\"Time", HardwareQaCertificate.ToSnapshotJson(finalSnap with { Changes = ["Time sync turned on"] }));
        if (Environment.GetEnvironmentVariable("RPCD_DUMP_PAGES") is { Length: > 0 } folder)
            File.WriteAllText(Path.Combine(folder, "certificate-speed.html"), withChanges);
        Assert.NotEqual(preFinalSnap.VerificationHash, finalSnap.VerificationHash);

        // 4) Standalone Refurbisher Final QA (no Intake baseline ever recorded, single pass) -> renders "final_only" verified numbers
        var refurbSnap = HardwareQaCertificate.Capture(store, "REFURB-PC", now, stage: HardwareQaStage.Final, draft: null, beforeBenchmark: beforeRun, afterBenchmark: null);
        Assert.NotNull(refurbSnap.Benchmark);
        Assert.Equal("final_only", refurbSnap.Benchmark!.Mode);
        var refurbHtml = HardwareQaCertificate.BuildHtml(refurbSnap);
        Assert.Contains("4 measurements", refurbHtml);
        Assert.DoesNotContain("Speed before and after", refurbHtml);
        Assert.Contains("44.0 s", refurbHtml);
    }

    [Fact]
    public async Task BenchQaRunner_RunsBenchmarkAtStepZeroBeforeStress_AndResumesRemainingItemsAfterCleanBoot()
    {
        var events = new List<string>();
        var store = new ResultStore();
        var diag = new DiagnosticsService(store,
        [
            new FakeModule(ModuleSlugs.Osquery, _ => { events.Add("check:hardware"); return Task.FromResult(FakeModule.Ok(ModuleSlugs.Osquery)); }),
            new OnDemandFakeModule(ModuleSlugs.CpuStress, _ => { events.Add("stress:cpu"); return Task.FromResult(FakeModule.Ok(ModuleSlugs.CpuStress)); }),
        ]);

        var probes = new RecordingBenchProbes(() => events.Add("bench:probe"));
        var benchStore = new InMemoryBenchStore();
        var launcher = new ScriptedLauncher((_, _) =>
        {
            events.Add("remediation:restart");
            return ScriptedLauncher.Ok("");
        });
        var remediation = new RemediationService(new SystemCommandRunner(launcher), new SessionContext(SessionMode.Local));
        var bench = new BenchmarkService(
            new BenchmarkRunner(probes, resolve: (_, _) => Task.CompletedTask),
            benchStore,
            remediation: remediation,
            delay: (_, _) => Task.CompletedTask)
        {
            Uptime = () => TimeSpan.Zero,
        };
        bench.UpdateSettings(new BenchmarkSettings
        {
            Enabled = [BenchmarkKind.ProgramStart],
            Runs = 1,
            IdleSample = TimeSpan.Zero,
            ResourceSamples = 1,
            ResourceSampleInterval = TimeSpan.Zero,
            SettleAfterRestart = TimeSpan.Zero,
        });

        var drafts = new QaDraftStore();
        var runner = new BenchQaRunner(diag, store, benchmarks: bench, draftStore: drafts);

        // Part A: In-place Intake QA run (cleanBoot: false) executes benchmark at Step 0 BEFORE hardware check & CPU stress
        await runner.RunIntakeAsync(["hardware", "benchmark", "cpu-stress"], stage: HardwareQaStage.Intake, cleanBoot: false, ct: TestContext.Current.CancellationToken);

        Assert.NotNull(bench.Before);
        Assert.Null(bench.After);
        Assert.True(events.IndexOf("bench:probe") >= 0);
        Assert.True(events.IndexOf("bench:probe") < events.IndexOf("check:hardware"));
        Assert.True(events.IndexOf("check:hardware") < events.IndexOf("stress:cpu"));
        Assert.True(drafts.Load()?.IntakeBaselineRecorded);

        // Part B: Clean-boot Final QA run (cleanBoot: true) schedules restart, saves pending items, and auto-resumes after ResumeAfterRestartAsync()
        events.Clear();
        probes.ProgramMs = 180;
        await runner.RunIntakeAsync(["hardware", "benchmark", "cpu-stress"], stage: HardwareQaStage.Final, cleanBoot: true, ct: TestContext.Current.CancellationToken);

        Assert.True(runner.PendingCleanBootRestart);
        Assert.True(bench.AfterPendingRestart);
        Assert.DoesNotContain("check:hardware", events);
        Assert.Equal(BenchmarkPhase.After, drafts.Load()?.PendingBenchmarkPhase);
        Assert.Equal(["hardware", "cpu-stress"], drafts.Load()?.PendingRunItems);

        // Simulate reboot completing -> MainWindow calls bench.ResumeAfterRestartAsync(), which runs After benchmark and triggers BenchQaRunner continuation!
        await bench.ResumeAfterRestartAsync(TestContext.Current.CancellationToken);
        await WaitUntil(() => !runner.IsRunning && events.Contains("stress:cpu"));

        Assert.False(runner.PendingCleanBootRestart);
        Assert.NotNull(bench.After);
        Assert.Null(drafts.Load()?.PendingBenchmarkPhase);
        Assert.True(events.IndexOf("bench:probe") < events.IndexOf("check:hardware"));
        Assert.Contains("stress:cpu", events);
    }

    private sealed class InMemoryBenchStore : IBenchmarkStore
    {
        public BenchmarkState? State;
        public BenchmarkState? Load() => State;
        public void Save(BenchmarkState state) => State = state;
    }

    private sealed class RecordingBenchProbes(Action onSample) : IBenchmarkProbes
    {
        public double ProgramMs { get; set; } = 420;
        public BenchmarkConditions ReadConditions() => new(false, 45, "Balanced");
        public Task<IdleSample?> SampleIdleAsync(TimeSpan duration, CancellationToken ct) => Task.FromResult<IdleSample?>(new(3, 10));
        public Task<double?> StartProgramAsync(BuiltInProgram program, CancellationToken ct)
        {
            onSample();
            return Task.FromResult<double?>(ProgramMs);
        }
        public Task<double?> DiskRandomReadIopsAsync(TimeSpan duration, CancellationToken ct) => Task.FromResult<double?>(8000);
        public Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<WinEvent>>([]);
    }

    [Fact]
    public void HardwareQaCertificate_OmitsPage2WithoutStressSeries_AndAutomaticallyIncludesPage2WithInlineSvgChartsWhenPresent()
    {
        var now = new DateTimeOffset(2026, 12, 11, 17, 0, 0, TimeSpan.Zero);
        var store = new ResultStore();
        foreach (var slug in new[] { ModuleSlugs.Osquery, ModuleSlugs.BatteryPower, ModuleSlugs.DriveHealth, ModuleSlugs.DeviceDrivers })
            store.Set(FakeModule.Ok(slug));

        // 1) No stress tests with time-series data -> 1-page certificate (no Page 2 appendix)
        var onePageSnap = HardwareQaCertificate.Capture(store, "BENCH-STRESS-P2", now);
        Assert.Null(onePageSnap.StressCharts);
        var onePageHtml = HardwareQaCertificate.BuildHtml(onePageSnap);
        Assert.Contains("data-testid=\"qa-certificate\"", onePageHtml);
        Assert.DoesNotContain("data-testid=\"qa-stress-appendix\"", onePageHtml);

        // 2) Populate CPU stress, GPU stress, NPU stress (GFLOPS fallback), Disk speed, and Cooling time-series data
        var cpuSeries = new RemotePCDiagnostics.Core.Stress.StressThermalSeries(
            PrimaryLabel: "CPU °C",
            LimitC: 100,
            LimitLabel: "Tj max (100 °C)",
            PlannedDurationSeconds: 60,
            Samples:
            [
                new(0, 48, null, 1800),
                new(20, 74, null, 3100),
                new(40, 82, null, 3800),
                new(60, 81, null, 3850),
            ]);
        var cpuReport = new RemotePCDiagnostics.Core.Stress.CpuStressReport(
            RemotePCDiagnostics.Core.Stress.CpuStressOutcome.Passed, TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(60), 8, 120_000, 0, 82, 2000, 1990, true)
        {
            ThermalSeries = cpuSeries,
        };
        store.Set(new DiagnosticResult<RemotePCDiagnostics.Core.Stress.CpuStressReport>(
            ModuleSlugs.CpuStress, DiagnosticStatus.Ok, "8 threads · 0 math errors · max 82°C", now, cpuReport));

        var gpuSeries = new RemotePCDiagnostics.Core.Stress.StressThermalSeries(
            PrimaryLabel: "GPU °C",
            LimitC: 95,
            LimitLabel: "Limit (95 °C)",
            SecondaryLabel: "CPU °C",
            PlannedDurationSeconds: 60,
            Samples:
            [
                new(0, 44, 49, 1400),
                new(30, 71, 66, 2600),
                new(60, 73, 68, 2750),
            ]);
        var gpuReport = new RemotePCDiagnostics.Core.Stress.GpuStressReport(
            RemotePCDiagnostics.Core.Stress.GpuStressOutcome.Passed, TimeSpan.FromSeconds(60), "NVIDIA RTX 4060", 120, 7680, 0, 73, 412.5, null, 68)
        {
            ThermalSeries = gpuSeries,
        };
        store.Set(new DiagnosticResult<RemotePCDiagnostics.Core.Stress.GpuStressReport>(
            ModuleSlugs.GpuStress, DiagnosticStatus.Ok, "NVIDIA RTX 4060 · 120 batches · 0 mismatches", now, gpuReport));

        var npuSeries = new RemotePCDiagnostics.Core.Stress.StressThermalSeries(
            PrimaryLabel: "NPU GFLOPS",
            LimitC: null,
            PlannedDurationSeconds: 60,
            Samples:
            [
                new(0, 410.5),
                new(30, 428.2),
                new(60, 425.0),
            ],
            PrimaryUnit: "GFLOPS");
        var npuDev = new RemotePCDiagnostics.Core.Npu.NpuDevice(
            "npu-0", "Intel(R) AI Boost", "Intel", "32.0.100.3104", "OK", 0,
            RemotePCDiagnostics.Core.Npu.NpuSource.Both, null, 1, RemotePCDiagnostics.Core.Npu.NpuComputeLevel.CoreCompute);
        var npuDevRep = new RemotePCDiagnostics.Core.Npu.NpuDeviceReport(
            npuDev, RemotePCDiagnostics.Core.Npu.NpuVerdict.Pass,
            "Passed: 2,400 matrix multiplies, 428.2 GFLOPS", RemotePCDiagnostics.Core.Npu.NpuWorkloadKind.MatMulComputeShader,
            1.2, 0.5, 2400, 428.2, 5.0, 0.1, 0, "Intel(R) AI Boost", null)
        {
            ThermalSeries = npuSeries,
        };
        var npuReport = new RemotePCDiagnostics.Core.Npu.NpuTestReport(
            [npuDevRep], 256, TimeSpan.FromMinutes(1), RemotePCDiagnostics.Core.Npu.NpuVerdict.Pass, null)
        {
            ThermalSeries = npuSeries,
        };
        store.Set(new DiagnosticResult<RemotePCDiagnostics.Core.Npu.NpuTestReport>(
            ModuleSlugs.NpuTest, DiagnosticStatus.Ok, npuDevRep.Message, now, npuReport));

        var coolingSamples = new RemotePCDiagnostics.Core.Cooling.CoolingSample[]
        {
            new(0, RemotePCDiagnostics.Core.Cooling.CoolingRules.Idle, 45, 5, 1600),
            new(30, RemotePCDiagnostics.Core.Cooling.CoolingRules.Load, 78, 98, 3400),
            new(90, RemotePCDiagnostics.Core.Cooling.CoolingRules.Load, 81, 99, 3900),
            new(120, RemotePCDiagnostics.Core.Cooling.CoolingRules.Cool, 52, 8, 2200),
        };
        var coolingArea = new AreaReport(
            [RemotePCDiagnostics.Core.Cooling.CoolingJudge.Samples(coolingSamples, RemotePCDiagnostics.Core.Cooling.CoolingRules.Default)],
            "Passed: fans rose from 1,600 RPM to 3,900 RPM and CPU leveled off at 81°C",
            DiagnosticStatus.Ok);
        store.Set(new DiagnosticResult<AreaReport>(ModuleSlugs.Cooling, DiagnosticStatus.Ok, coolingArea.Summary, now, coolingArea));

        var twoPageSnap = HardwareQaCertificate.Capture(store, "BENCH-STRESS-P2", now);
        Assert.NotNull(twoPageSnap.StressCharts);
        Assert.Equal(["cpu-stress", "gpu-stress", "npu", "cooling"], twoPageSnap.StressCharts!.Select(c => c.Id).ToArray());

        var twoPageHtml = HardwareQaCertificate.BuildHtml(twoPageSnap);
        Assert.Contains("data-testid=\"qa-stress-appendix\"", twoPageHtml);
        Assert.Contains("Detailed Stress &amp; Thermal Telemetry", twoPageHtml);
        Assert.Contains("Page 2 of 2", twoPageHtml);
        Assert.Contains("break-before:page", twoPageHtml);
        Assert.Contains("data-testid=\"qa-stress-chart-cpu-stress\"", twoPageHtml);
        Assert.Contains("data-testid=\"qa-stress-chart-gpu-stress\"", twoPageHtml);
        Assert.Contains("NVIDIA RTX 4060", twoPageHtml);
        Assert.Contains("data-testid=\"qa-stress-chart-npu\"", twoPageHtml);
        Assert.Contains("428.2 GFLOPS", twoPageHtml);
        Assert.DoesNotContain("CPU °C: start", twoPageHtml);
        Assert.DoesNotContain("NPU GFLOPS: start", twoPageHtml);
        Assert.Contains("data-testid=\"qa-stress-chart-cooling\"", twoPageHtml);
        Assert.Contains("Full load", twoPageHtml);
        AssertChartLabelsAreClearOfTheLines(twoPageHtml, limits: 3);

        var json = HardwareQaCertificate.ToSnapshotJson(twoPageSnap);
        Assert.Contains("\"stressCharts\":", json);

        // 3) Draft persistence preserves Page 2 charts across a clean-boot reboot when a fresh ResultStore hasn't re-run stress tests
        var drafts = new QaDraftStore();
        var savedDraft = drafts.SaveFromSnapshot(twoPageSnap, now);
        Assert.NotNull(savedDraft?.StressCharts);
        Assert.Equal(4, savedDraft!.StressCharts!.Count);

        var freshStore = new ResultStore();
        var restoredSnap = HardwareQaCertificate.Capture(freshStore, "BENCH-STRESS-P2", now.AddMinutes(10), draft: drafts.Load(now.AddMinutes(10)));
        Assert.NotNull(restoredSnap.StressCharts);
        Assert.Equal(["cpu-stress", "gpu-stress", "npu", "cooling"], restoredSnap.StressCharts!.Select(c => c.Id).ToArray());
    }

    /// <summary>The limit line used to run through its own label, and the axis label sat on the temperature curve.</summary>
    private static void AssertChartLabelsAreClearOfTheLines(string html, int limits)
    {
        const double FontSize = 8.5;
        var found = 0;
        foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(html, "<svg class=\"stress-svg\".*?</svg>", System.Text.RegularExpressions.RegexOptions.Singleline))
        {
            var svg = System.Xml.Linq.XElement.Parse(m.Value);
            static double N(System.Xml.Linq.XElement e, string name) => double.Parse(e.Attribute(name)!.Value, System.Globalization.CultureInfo.InvariantCulture);
            System.Xml.Linq.XElement? Of(string cls) => svg.Elements().SingleOrDefault(e => e.Attribute("class")?.Value == cls);

            var plotLeft = svg.Elements("line").Min(l => N(l, "x1"));
            Assert.True(N(Of("stress-axis")!, "x") < plotLeft, "the axis label ends left of the plot");

            if (Of("stress-limit") is not { } line) { Assert.Null(Of("stress-limit-label")); continue; }
            found++;
            var label = Of("stress-limit-label")!;
            Assert.True(N(label, "y") <= N(line, "y1") - 3, $"'{label.Value}' sits above its line");
            Assert.True(N(label, "y") - FontSize >= 0, $"'{label.Value}' isn't cut off at the top");
        }
        Assert.Equal(limits, found);
    }

    private sealed class StubJsonHandler(string json) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json"),
            });
    }
}
