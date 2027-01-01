using System.Text.Json;
using System.Collections.Concurrent;
using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Checks;
using RemotePCDiagnostics.Core.GpuMemory;
using RemotePCDiagnostics.Core.History;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Storage;
using RemotePCDiagnostics.Core.Stress;
using RemotePCDiagnostics.Core.VideoPlayback;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;

namespace RemotePCDiagnostics.Tests;

public class ChecksAndHistoryPageTests : BunitContext
{
    private sealed class FakeOnDemandModule(string name, Func<IProgress<string>?, CancellationToken, Task<DiagnosticResult>>? run = null) : IDiagnosticModule
    {
        public string Name => name;
        public Guid Id => TestIds.For(name);
        public bool IncludeInRunAll => false;
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) => Task.FromResult(ModuleAvailability.Available);
        public Task<DiagnosticResult> RefreshAsync(IProgress<string>? p, CancellationToken ct = default) =>
            run is not null ? run(p, ct) : Task.FromResult(FakeModule.Ok(name));
    }

    private sealed class FakeHistoryStore(Func<TimeSpan?, HistoryReadResult> read) : IHistoryStore
    {
        public int ReadCalls { get; private set; }
        public TimeSpan? LastWithin { get; private set; }
        public HistoryReadResult Read(TimeSpan? within)
        {
            ReadCalls++;
            LastWithin = within;
            return read(within);
        }
    }


    private sealed class FakeSelfTestSource : IDriveSelfTestSource
    {
        public Task<SelfTestReply> RunAsync(IReadOnlyList<string> args, CancellationToken ct) =>
            Task.FromResult(SelfTestReply.Failed("No drives in test fixture"));
    }

    private sealed class FakeElevation(bool hasAdmin) : IElevationContext
    {
        public bool IsProcessElevated => hasAdmin;
        public bool IsAdminHelperConnected => hasAdmin;
        public bool HasAdminCapabilities => hasAdmin;
        public event Action? Changed { add { } remove { } }
        public Task<ElevationResult> EnableAdminModeAsync(CancellationToken ct = default) =>
            Task.FromResult(new ElevationResult(hasAdmin, false, ""));
    }

    private (ResultStore Store, DiagnosticsService Diagnostics, ChecksScreenState Screen) RegisterChecksServices(
        IReadOnlyList<IDiagnosticModule> modules,
        Func<bool>? hasAgent = null,
        IHistoryStore? history = null,
        TestSettingsService? checkSettings = null,
        RemediationService? remediation = null,
        SessionMode sessionMode = SessionMode.Local)
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var store = new ResultStore();
        var diagnostics = new DiagnosticsService(store, modules, checks: checkSettings);
        var screen = new ChecksScreenState(diagnostics, store) { HasAgent = hasAgent };
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);
        Services.AddSingleton(screen);
        Services.AddSingleton<IHistoryStore>(history ?? new NullHistoryStore());
        Services.AddSingleton<ISessionContext>(new SessionContext(sessionMode));
        Services.AddSingleton(new AppServices(Remediation: remediation, TestSettings: checkSettings));
        return (store, diagnostics, screen);
    }

    private (ResultStore Store, DiagnosticsService Diagnostics, MemoryChangeJournal Journal) RegisterHistoryServices(
        IHistoryStore history,
        MemoryChangeJournal? journal = null,
        AppServices? appServices = null,
        params IDiagnosticModule[] modules)
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var store = new ResultStore();
        var diagnostics = new DiagnosticsService(store, modules);
        var j = journal ?? new MemoryChangeJournal();
        var commands = new SystemCommandRunner(new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("")));
        var undo = new UndoService(j, commands);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);
        Services.AddSingleton(history);
        Services.AddSingleton<IChangeJournal>(j);
        Services.AddSingleton(undo);
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Local));
        Services.AddSingleton(appServices ?? new AppServices());
        return (store, diagnostics, j);
    }

    private static HistoryEntry MakeEntry(
        DateTimeOffset timeUtc,
        string module,
        string test,
        string outcome,
        string summary,
        double? durationSeconds = 1.5,
        string? suite = null,
        IReadOnlyList<HistoryMeasurement>? measurements = null,
        IReadOnlyList<string>? details = null,
        string? instance = null) =>
        new(timeUtc, module, test, outcome, summary, durationSeconds, suite,
            measurements ?? [], "TEST-PC", "2.0.0", details)
        {
            ModuleId = TestIds.For(module),
            Format = 3,
            Instance = instance,
        };

    // ==================== ChecksPage.razor (/checks and /stress) ====================

    [Fact]
    public void ChecksPage_ChecksVsStressRoute_ListsOnlyMatchingModules()
    {
        RegisterChecksServices(
        [
            new FakeModule(ModuleSlugs.DriveHealth, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.DriveHealth))),
            new FakeModule(ModuleSlugs.BatteryPower, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.BatteryPower))),
            new FakeStressModule(ModuleSlugs.CpuStress, "CPU"),
            new FakeOnDemandModule(ModuleSlugs.Cooling),
            new FakeOnDemandModule(ModuleSlugs.DiskSurfaceScan),
        ]);

        var nav = Services.GetRequiredService<NavigationManager>();
        nav.NavigateTo("http://localhost/checks");
        var cut = Render<ChecksPage>();

        Assert.Equal("Checks", cut.Find("[data-testid='checks-title']").TextContent.Trim());
        Assert.Equal("checks", cut.Find("[data-testid='checks-title']").GetAttribute("data-rpcd-page"));
        Assert.NotNull(cut.Find("[data-testid='checks-settings-toggle']"));
        Assert.Empty(cut.FindAll("[data-testid='checks-settings']"));
        Assert.NotNull(cut.Find("[data-testid='checks-group-checks']"));
        Assert.Empty(cut.FindAll("[data-testid='checks-group-stress']"));

        // Rows are visible by default (no redundant expand-all step needed).
        Assert.NotNull(cut.Find("[data-testid='checks-row-drivehealth']"));
        Assert.NotNull(cut.Find("[data-testid='checks-row-batterypower']"));
        Assert.Empty(cut.FindAll("[data-testid='checks-row-cpustress']"));
        Assert.Empty(cut.FindAll("[data-testid='checks-row-cooling']"));
        Assert.Empty(cut.FindAll("[data-testid='checks-row-disksurfacescan']"));

        // Switching to /stress reuses the component instance and redraws via OnLocationChanged.
        nav.NavigateTo("http://localhost/stress");
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("Stress tests", cut.Find("[data-testid='checks-title']").TextContent.Trim());
            Assert.Equal("stress", cut.Find("[data-testid='checks-title']").GetAttribute("data-rpcd-page"));
        });
        Assert.Empty(cut.FindAll("[data-testid='checks-settings-toggle']"));
        Assert.Empty(cut.FindAll("[data-testid='checks-settings']"));
        Assert.NotNull(cut.Find("[data-testid='checks-group-stress']"));
        Assert.NotNull(cut.Find("[data-testid='stress-data']"));
        Assert.NotNull(cut.Find("[data-testid='checks-mode']"));

        Assert.NotNull(cut.Find("[data-testid='checks-row-cpustress']"));
        Assert.NotNull(cut.Find("[data-testid='checks-row-cooling']"));
        Assert.NotNull(cut.Find("[data-testid='checks-row-disksurfacescan']"));
        Assert.Empty(cut.FindAll("[data-testid='checks-row-drivehealth']"));
        Assert.Empty(cut.FindAll("[data-testid='checks-row-batterypower']"));
    }

    [Fact]
    public async Task ChecksPage_TriStateSelectAll_AndRunSelectedEnablement()
    {
        RegisterChecksServices(
        [
            new FakeModule(ModuleSlugs.DriveHealth, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.DriveHealth))),
            new FakeModule(ModuleSlugs.BatteryPower, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.BatteryPower))),
            new FakeStressModule(ModuleSlugs.CpuStress, "CPU"),
            new FakeOnDemandModule(ModuleSlugs.Cooling),
        ]);
        var nav = Services.GetRequiredService<NavigationManager>();
        nav.NavigateTo("http://localhost/checks");
        var cut = Render<ChecksPage>();

        // Checks start all selected and rows are visible by default.
        cut.WaitForAssertion(() =>
        {
            Assert.NotNull(cut.Find("[data-testid='checks-select-drivehealth']"));
            Assert.Equal("true", cut.Find("[data-testid='checks-selectall-checks']").GetAttribute("aria-checked"));
            Assert.Equal("2/2", cut.Find("[data-testid='checks-count-checks']").TextContent.Trim());
            Assert.False(cut.Find("[data-testid='checks-run-checks']").HasAttribute("disabled"));
        });

        // Deselect one -> mixed state.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-select-drivehealth']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("mixed", cut.Find("[data-testid='checks-selectall-checks']").GetAttribute("aria-checked"));
            Assert.Equal("1/2", cut.Find("[data-testid='checks-count-checks']").TextContent.Trim());
            Assert.False(cut.Find("[data-testid='checks-run-checks']").HasAttribute("disabled"));
        });

        // Click select-all from mixed -> selects all.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-selectall-checks']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("true", cut.Find("[data-testid='checks-selectall-checks']").GetAttribute("aria-checked"));
            Assert.Equal("2/2", cut.Find("[data-testid='checks-count-checks']").TextContent.Trim());
        });

        // Click select-all from all -> deselects all and disables Run selected.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-selectall-checks']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("false", cut.Find("[data-testid='checks-selectall-checks']").GetAttribute("aria-checked"));
            Assert.Equal("0/2", cut.Find("[data-testid='checks-count-checks']").TextContent.Trim());
            Assert.True(cut.Find("[data-testid='checks-run-checks']").HasAttribute("disabled"));
        });

        // On /stress: CpuStress is selected by default, Cooling (on-demand) is not -> starts mixed.
        nav.NavigateTo("http://localhost/stress");
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("mixed", cut.Find("[data-testid='checks-selectall-stress']").GetAttribute("aria-checked"));
            Assert.Equal("1/2", cut.Find("[data-testid='checks-count-stress']").TextContent.Trim());
        });

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-selectall-stress']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("true", cut.Find("[data-testid='checks-selectall-stress']").GetAttribute("aria-checked"));
            Assert.Equal("2/2", cut.Find("[data-testid='checks-count-stress']").TextContent.Trim());
        });
    }

    [Fact]
    public async Task ChecksPage_RowStates_DetailsDrawer_StatusFilters_AndNeedsAttention()
    {
        var (store, _, _) = RegisterChecksServices(
        [
            new FakeModule(ModuleSlugs.DriveHealth, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.DriveHealth))),
            new FakeModule(ModuleSlugs.BatteryPower, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.BatteryPower))),
            new FakeModule(ModuleSlugs.Crashes, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.Crashes))),
            new FakeModule(ModuleSlugs.Network, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.Network))),
            new FakeModule(ModuleSlugs.EventLog, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.EventLog))),
        ]);

        // Seed previous completed result for Network before cancelling it so LastCompleted is populated.
        store.Set(new DiagnosticResult(ModuleSlugs.Network, DiagnosticStatus.Ok, "Wi-Fi connected", DateTimeOffset.Now.AddMinutes(-2)));
        store.Set(new DiagnosticResult(ModuleSlugs.DriveHealth, DiagnosticStatus.Ok, "2 drives healthy", DateTimeOffset.Now));
        store.Set(new DiagnosticResult(ModuleSlugs.BatteryPower, DiagnosticStatus.Warning, "Battery wear 35%", DateTimeOffset.Now));
        store.Set(new DiagnosticResult(ModuleSlugs.Crashes, DiagnosticStatus.Error, "2 unexpected restarts", DateTimeOffset.Now));
        store.Set(new DiagnosticResult(ModuleSlugs.Network, DiagnosticStatus.Warning, "Cancelled", DateTimeOffset.Now) { Cancelled = true });
        // EventLog remains NotRun.

        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/checks");
        var cut = Render<ChecksPage>();

        // Critical + Warning are sorted first without redundant section subheadings.
        var rowIds = cut.FindAll("[data-testid^='checks-row-']").Select(e => e.GetAttribute("data-testid")).ToList();
        Assert.Equal("checks-row-crashes", rowIds[0]);
        Assert.Equal("checks-row-batterypower", rowIds[1]);

        // Row statuses match each state (unified Pass / Warning / Fail).
        Assert.Equal("Pass", cut.Find("[data-testid='checks-status-drivehealth']").TextContent.Trim());
        Assert.Equal("Warning", cut.Find("[data-testid='checks-status-batterypower']").TextContent.Trim());
        Assert.Equal("Fail", cut.Find("[data-testid='checks-status-crashes']").TextContent.Trim());
        Assert.Equal("Cancelled", cut.Find("[data-testid='checks-status-network']").TextContent.Trim());
        Assert.Equal("Not run", cut.Find("[data-testid='checks-status-eventlog']").TextContent.Trim());

        // Passed check: details drawer starts collapsed, toggle opens and closes it.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-drivehealth']").Click());
        Assert.Equal("false", cut.Find("[data-testid='checks-details-toggle']").GetAttribute("aria-expanded"));
        Assert.True(cut.Find("[data-testid='checks-detail-body']").HasAttribute("hidden"));

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-details-toggle']").Click());
        Assert.Equal("true", cut.Find("[data-testid='checks-details-toggle']").GetAttribute("aria-expanded"));
        Assert.False(cut.Find("[data-testid='checks-detail-body']").HasAttribute("hidden"));

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-details-toggle']").Click());
        Assert.Equal("false", cut.Find("[data-testid='checks-details-toggle']").GetAttribute("aria-expanded"));

        // Warning & Error checks: details drawer starts open.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-batterypower']").Click());
        Assert.Equal("true", cut.Find("[data-testid='checks-details-toggle']").GetAttribute("aria-expanded"));
        Assert.False(cut.Find("[data-testid='checks-detail-body']").HasAttribute("hidden"));

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-crashes']").Click());
        Assert.Equal("true", cut.Find("[data-testid='checks-details-toggle']").GetAttribute("aria-expanded"));

        // Cancelled check: shows last completed result note.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-network']").Click());
        Assert.Contains("Wi-Fi connected", cut.Find("[data-testid='checks-detail-last']").TextContent);

        // NotRun check: no details toggle.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-eventlog']").Click());
        Assert.Empty(cut.FindAll("[data-testid='checks-details-toggle']"));

        // Status filter pills narrow visible rows and Clear restores all.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-filter-warning']").Click());
        Assert.Equal("true", cut.Find("[data-testid='checks-filter-warning']").GetAttribute("aria-pressed"));
        Assert.NotNull(cut.Find("[data-testid='checks-row-batterypower']"));
        Assert.Empty(cut.FindAll("[data-testid='checks-row-drivehealth']"));

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-filter-failed']").Click());
        Assert.NotNull(cut.Find("[data-testid='checks-row-crashes']"));
        Assert.Empty(cut.FindAll("[data-testid='checks-row-batterypower']"));

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-filter-clear']").Click());
        Assert.NotNull(cut.Find("[data-testid='checks-row-drivehealth']"));
        Assert.NotNull(cut.Find("[data-testid='checks-row-batterypower']"));
        Assert.NotNull(cut.Find("[data-testid='checks-row-crashes']"));
    }

    [Fact]
    public async Task ChecksPage_RunSelected_with_warning_filter_runs_only_selected_visible_warnings()
    {
        var ran = new ConcurrentBag<string>();
        var modules = new IDiagnosticModule[]
        {
            new FakeModule(ModuleSlugs.DriveHealth, _ => { ran.Add(ModuleSlugs.DriveHealth); return Task.FromResult(FakeModule.Ok(ModuleSlugs.DriveHealth)); }),
            new FakeModule(ModuleSlugs.BatteryPower, _ => { ran.Add(ModuleSlugs.BatteryPower); return Task.FromResult(FakeModule.Ok(ModuleSlugs.BatteryPower)); }),
            new FakeModule(ModuleSlugs.Crashes, _ => { ran.Add(ModuleSlugs.Crashes); return Task.FromResult(FakeModule.Ok(ModuleSlugs.Crashes)); }),
        };
        var (store, _, screen) = RegisterChecksServices(modules);
        store.Set(new DiagnosticResult(ModuleSlugs.DriveHealth, DiagnosticStatus.Ok, "Pass", DateTimeOffset.UtcNow));
        store.Set(new DiagnosticResult(ModuleSlugs.BatteryPower, DiagnosticStatus.Warning, "Warning", DateTimeOffset.UtcNow));
        store.Set(new DiagnosticResult(ModuleSlugs.Crashes, DiagnosticStatus.Warning, "Warning", DateTimeOffset.UtcNow));
        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/checks");
        var cut = Render<ChecksPage>();

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-filter-warning']").Click());

        Assert.Equal("2/2", cut.Find("[data-testid='checks-count-checks']").TextContent.Trim());
        var runButton = cut.Find("[data-testid='checks-run-checks']");
        Assert.Equal($"{ModuleSlugs.BatteryPower} {ModuleSlugs.Crashes}", runButton.GetAttribute("data-selected-check-ids"));
        await cut.InvokeAsync(() => runButton.Click());
        cut.WaitForAssertion(() => Assert.False(screen.IsBusy));

        Assert.Equal(new[] { ModuleSlugs.BatteryPower, ModuleSlugs.Crashes }, ran.Order(StringComparer.OrdinalIgnoreCase));
        Assert.DoesNotContain(ModuleSlugs.DriveHealth, ran);
    }

    [Fact]
    public async Task StressPage_RunSelected_with_warning_filter_runs_only_selected_visible_warnings()
    {
        var ran = new ConcurrentBag<string>();
        var cpu = new FakeStressModule(ModuleSlugs.CpuStress, "CPU", (m, _) =>
        {
            ran.Add(m.Name);
            return Task.FromResult(FakeModule.Ok(m.Name));
        });
        var memory = new FakeStressModule(ModuleSlugs.MemoryTest, "Memory", (m, _) =>
        {
            ran.Add(m.Name);
            return Task.FromResult(FakeModule.Ok(m.Name));
        });
        var (store, _, screen) = RegisterChecksServices([cpu, memory]);
        store.Set(new DiagnosticResult(ModuleSlugs.CpuStress, DiagnosticStatus.Warning, "Warning", DateTimeOffset.UtcNow));
        store.Set(new DiagnosticResult(ModuleSlugs.MemoryTest, DiagnosticStatus.Ok, "Pass", DateTimeOffset.UtcNow));
        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/stress");
        var cut = Render<ChecksPage>();

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-filter-warning']").Click());

        Assert.Equal("1/1", cut.Find("[data-testid='checks-count-stress']").TextContent.Trim());
        var runButton = cut.Find("[data-testid='checks-run-stress']");
        Assert.Equal(ModuleSlugs.CpuStress, runButton.GetAttribute("data-selected-check-ids"));
        await cut.InvokeAsync(() => runButton.Click());
        cut.WaitForAssertion(() => Assert.False(screen.IsBusy));

        Assert.Equal(new[] { ModuleSlugs.CpuStress }, ran);
    }

    [Fact]
    public async Task ChecksPage_RunSingleCheck_ShowsRunningProgressThenFinalResult()
    {
        var gate = new TaskCompletionSource<DiagnosticResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        // The module runs off the render thread, so wait for it here: WaitForAssertion re-checks only after a render.
        var started = new TaskCompletionSource<IProgress<string>>(TaskCreationOptions.RunContinuationsAsynchronously);
        RegisterChecksServices(
        [
            new FakeModule(ModuleSlugs.DriveHealth, (progress, _) =>
            {
                started.TrySetResult(progress ?? throw new InvalidOperationException("The module did not supply a progress reporter."));
                return gate.Task;
            }),
        ]);
        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/checks");
        var cut = Render<ChecksPage>();

        Assert.Equal("Not run", cut.Find("[data-testid='checks-detail-status']").TextContent.Trim());

        // Start single check from detail card button.
        await ClickRunOneAsync(cut);
        var capturedProgress = await started.Task.WaitAsync(TimeSpan.FromSeconds(20));

        cut.WaitForAssertion(() =>
        {
            Assert.Equal("Running…", cut.Find("[data-testid='checks-detail-status']").TextContent.Trim());
            Assert.NotNull(cut.Find("[data-testid='checks-detail-progress']"));
            Assert.NotNull(cut.Find("[data-testid='checks-detail-visual']"));
            Assert.Contains("is-running", cut.Find("[data-testid='checks-row-drivehealth']").GetAttribute("class") ?? "");
        }, TimeSpan.FromSeconds(20));

        capturedProgress.ReportStep(2, 4, "Reading SMART data");
        cut.WaitForAssertion(() =>
        {
            Assert.Contains("Reading SMART data", cut.Find("[data-testid='checks-detail-progress-headline']").TextContent);
            Assert.NotNull(cut.Find("[data-testid='checks-progress-drivehealth']"));
        }, TimeSpan.FromSeconds(5));

        gate.SetResult(new DiagnosticResult(ModuleSlugs.DriveHealth, DiagnosticStatus.Ok, "NVMe healthy", DateTimeOffset.Now));
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("Pass", cut.Find("[data-testid='checks-detail-status']").TextContent.Trim());
            Assert.Contains("NVMe healthy", cut.Find("[data-testid='checks-detail-facts']").TextContent);
        });
    }

    [Fact]
    public async Task ChecksPage_RowKeyboardNavigation_MovesSelectionWithArrowsAndEnter()
    {
        RegisterChecksServices(
        [
            new FakeModule(ModuleSlugs.DriveHealth, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.DriveHealth))),
            new FakeModule(ModuleSlugs.BatteryPower, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.BatteryPower))),
            new FakeModule(ModuleSlugs.Network, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.Network))),
        ]);
        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/checks");
        var cut = Render<ChecksPage>();

        Assert.Equal(RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(ModuleSlugs.BatteryPower, ModuleSlugs.BatteryPower), cut.Find("[data-testid='checks-detail-title']").TextContent.Trim());

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-batterypower']").KeyDown(new KeyboardEventArgs { Key = "ArrowDown" }));
        cut.WaitForAssertion(() =>
            Assert.Equal(RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(ModuleSlugs.DriveHealth, ModuleSlugs.DriveHealth), cut.Find("[data-testid='checks-detail-title']").TextContent.Trim()));

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-drivehealth']").KeyDown(new KeyboardEventArgs { Key = "ArrowUp" }));
        cut.WaitForAssertion(() =>
            Assert.Equal(RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(ModuleSlugs.BatteryPower, ModuleSlugs.BatteryPower), cut.Find("[data-testid='checks-detail-title']").TextContent.Trim()));

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-network']").KeyDown(new KeyboardEventArgs { Key = "Enter" }));
        cut.WaitForAssertion(() =>
            Assert.Equal(RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(ModuleSlugs.Network, ModuleSlugs.Network), cut.Find("[data-testid='checks-detail-title']").TextContent.Trim()));
    }

    [Fact]
    public async Task ChecksPage_CheckSettingsPanel_PicksPresetsAndTogglesIndividualChecks()
    {
        var settings = new TestSettingsService(new MemoryTestSettingsStore());
        RegisterChecksServices(
        [
            new FakeModule(ModuleSlugs.DriveHealth, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.DriveHealth))),
            new FakeModule(ModuleSlugs.BatteryPower, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.BatteryPower))),
        ], checkSettings: settings);
        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/checks");
        var cut = Render<ChecksPage>();

        // Open "Which checks run" settings panel from Checks (2/2 ▾).
        Assert.Equal("false", cut.Find("[data-testid='checks-settings-toggle']").GetAttribute("aria-expanded"));
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-settings-toggle']").Click());
        cut.WaitLong(() => Assert.Equal("true", cut.Find("[data-testid='checks-settings-toggle']").GetAttribute("aria-expanded")));

        // Disable all -> 0/2; Enable all -> 2/2.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-disable-all']").Click());
        cut.WaitLong(() => Assert.Contains("0/2", cut.Find("[data-testid='checks-settings-toggle']").TextContent));

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-enable-all']").Click());
        cut.WaitLong(() => Assert.Contains("2/2", cut.Find("[data-testid='checks-settings-toggle']").TextContent));

        // Toggle one individual check checkbox off.
        await cut.InvokeAsync(() => cut.Find($"[data-testid='{CheckEnableRules.Control(ModuleSlugs.DriveHealth)}']").Change(false));
        cut.WaitLong(() => Assert.Contains("1/2", cut.Find("[data-testid='checks-settings-toggle']").TextContent));

        // The PC now differs from its preset: the toggle says so, and Reset goes back to the preset's ticks.
        cut.WaitLong(() => Assert.Contains("(changed)", cut.Find("[data-testid='checks-preset-name']").TextContent));
        Assert.Equal("true", cut.Find("[data-testid='tp-picker']").GetAttribute("data-changed"));
        await cut.InvokeAsync(() => cut.Find("[data-testid='tp-reset']").Click());
        cut.WaitLong(() => Assert.Contains("2/2", cut.Find("[data-testid='checks-settings-toggle']").TextContent));
        Assert.False(settings.Settings.IsChanged);
    }

    [Fact]
    public async Task ChecksPage_HistoryToggle_OpensAndClosesTrendPanel()
    {
        var history = new FakeHistoryStore(_ => new HistoryReadResult(
        [
            MakeEntry(DateTimeOffset.UtcNow.AddHours(-2), ModuleSlugs.DriveHealth, "Drive health & free space", "OK", "2 drives healthy"),
        ], true));
        RegisterChecksServices(
        [
            new FakeModule(ModuleSlugs.DriveHealth, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.DriveHealth))),
        ], history: history);
        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/checks");
        var cut = Render<ChecksPage>();

        cut.WaitForAssertion(() => Assert.Equal("false", cut.Find("[data-testid='checks-detail-history']").GetAttribute("aria-expanded")));

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-detail-history']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("true", cut.Find("[data-testid='checks-detail-history']").GetAttribute("aria-expanded"));
            Assert.NotNull(cut.Find($"#ct-trend-{ModuleSlugs.DriveHealth}"));
        });

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-detail-history']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("false", cut.Find("[data-testid='checks-detail-history']").GetAttribute("aria-expanded"));
            Assert.Empty(cut.FindAll($"#ct-trend-{ModuleSlugs.DriveHealth}"));
        });
    }

    [Fact]
    public async Task ChecksPage_NoAgentMode_HidesRequiresAgentModules_KeepsCpuStressAndCooling()
    {
        var commands = new SystemCommandRunner(new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("")));
        RegisterChecksServices(
        [
            new FakeStressModule(ModuleSlugs.CpuStress, "CPU"),
            new FakeOnDemandModule(ModuleSlugs.Cooling),
            new FakeOnDemandModule(ModuleSlugs.DiskSurfaceScan),
            new DriveSelfTestModule(new FakeSelfTestSource(), noAgent: () => true),
            new DismScanHealthModule(commands),
            new SfcVerifyOnlyModule(commands),
        ], hasAgent: () => false);

        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/stress");
        var cut = Render<ChecksPage>();
        await Task.CompletedTask;

        cut.WaitForAssertion(() =>
        {
            Assert.NotNull(cut.Find("[data-testid='checks-row-cpustress']"));
            Assert.NotNull(cut.Find("[data-testid='checks-row-cooling']"));
        });

        Assert.Empty(cut.FindAll("[data-testid='checks-row-disksurfacescan']"));
        Assert.Empty(cut.FindAll("[data-testid='checks-row-driveselftest']"));
        Assert.Empty(cut.FindAll("[data-testid='checks-row-dismscanhealth']"));
        Assert.Empty(cut.FindAll("[data-testid='checks-row-sfcverifyonly']"));
    }

    [Fact]
    public async Task ChecksPage_SpecialDetailPanes_RenderChoicesAndIntegrityFixes()
    {
        var commands = new SystemCommandRunner(new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("")));
        var remediation = new RemediationService(commands);
        var dism = new DismScanHealthModule(commands);
        Assert.False(((IDiagnosticModule)dism).IncludeInRunAll);
        Assert.False(((IDiagnosticModule)new SfcVerifyOnlyModule(commands)).IncludeInRunAll);
        var (store, _, _) = RegisterChecksServices(
        [
            new VideoPlaybackModule(new NoVideoPlaybackSource()),
            new DriveSelfTestModule(new FakeSelfTestSource()),
            new GpuMemoryModule(new NoGpuMemorySource()),
            new WindowsIntegrityDiagnosticModule(dism, new SfcVerifyOnlyModule(commands)),
        ], remediation: remediation);

        // Seed DISM with a repairable component-store report including CBS summary + remediation action.
        var dismReport = new AreaReport(
        [
            new AreaCard(
                "dism", "Component store", AreaLevel.Warning, "Component store can be repaired",
                "DISM found repairable corruption.",
                ["Item", "Detail"],
                [
                    new AreaRow(AreaLevel.Warning, ["CBS summary", "2 corrupted packages detected"]),
                    new AreaRow(AreaLevel.Neutral, ["Command", "dism /Online /Cleanup-Image /ScanHealth"]),
                ],
                Actions: [new AreaAction(RemediationKind.RepairComponentStore, "Repair component store")]),
        ], "Component store can be repaired", DiagnosticStatus.Warning);
        var sfcReport = new AreaReport(
        [
            new AreaCard("sfc", "Protected system files", AreaLevel.Warning, "SFC found integrity violations.", "SFC details are available.",
                ["Item", "Detail"], [new AreaRow(AreaLevel.Warning, ["SFC result", "Protected system files need repair."])],
                Actions: [new AreaAction(RemediationKind.RepairWindowsSystemFiles, "Repair system files")]),
        ], "Protected system files need repair", DiagnosticStatus.Warning);
        store.Set(new DiagnosticResult(ModuleSlugs.WindowsIntegrity, DiagnosticStatus.Warning, dismReport.Summary, DateTimeOffset.Now,
            new WindowsIntegrityResults(
                new DiagnosticResult<AreaReport>(ModuleSlugs.DismScanHealth, DiagnosticStatus.Warning, dismReport.Summary, DateTimeOffset.Now, dismReport),
                new DiagnosticResult<AreaReport>(ModuleSlugs.SfcVerifyOnly, DiagnosticStatus.Warning, sfcReport.Summary, DateTimeOffset.Now, sfcReport))));

        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/stress");
        var cut = Render<ChecksPage>();

        // VideoPlaybackChoices
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='checks-row-videoplayback']")));
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-videoplayback']").Click());
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='videoplayback-options']")));

        // DriveSelfTestOptions
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-driveselftest']").Click());
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='selftest-options']")));

        // GpuMemoryChoices
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-gpumemory']").Click());
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='gpumemory-options']")));

        // DISM and SFC belong on Checks, not Stress tests.
        Assert.Empty(cut.FindAll("[data-testid='checks-row-windowsintegrity']"));
        await cut.InvokeAsync(() => Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/checks"));
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='checks-row-windowsintegrity']")));

        // WindowsIntegrityModule detail pane with CBS summary and fix confirmation dialog.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-windowsintegrity']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Contains("CBS summary", cut.Find("[data-testid='checks-detail-body']").TextContent);
            Assert.Contains("2 corrupted packages detected", cut.Find("[data-testid='checks-detail-body']").TextContent);
            Assert.Contains("Protected system files need repair.", cut.Find("[data-testid='checks-detail-body']").TextContent);
            Assert.NotNull(cut.Find("[data-testid='checks-scan-fixes']"));
            Assert.NotNull(cut.Find("[data-testid='remediation-card-sfc-RepairWindowsSystemFiles']"));
        });

        await cut.InvokeAsync(() => cut.Find($"[data-testid='remediation-card-dism-{RemediationKind.RepairComponentStore}']").Click());
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='remediation-confirm']")));
    }

    [Fact]
    public async Task ChecksPage_StressModeSelector_RunningState_TuckedList_AndCancel()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var stressMod = new FakeStressModule(ModuleSlugs.CpuStress, "CPU", async (_, ct) =>
        {
            started.TrySetResult();
            await Task.Delay(Timeout.Infinite, ct);
            return FakeModule.Ok(ModuleSlugs.CpuStress);
        });
        var (_, _, screen) = RegisterChecksServices([stressMod]);

        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/stress");
        var cut = Render<ChecksPage>();

        // Mode switcher toggles Short (~1 min) / Extended (~5 min).
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("true", cut.Find("[data-testid='checks-mode-quick']").GetAttribute("aria-pressed"));
            Assert.Contains("~1 min", cut.Find("[data-testid='checks-row-cpustress']").TextContent);
        });

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-mode-extended']").Click());
        Assert.Equal(StressSuiteMode.Extended, screen.Mode);
        Assert.Equal("true", cut.Find("[data-testid='checks-mode-extended']").GetAttribute("aria-pressed"));
        Assert.Contains("~5 min", cut.Find("[data-testid='checks-row-cpustress']").TextContent);

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-mode-quick']").Click());
        Assert.Equal(StressSuiteMode.Short, screen.Mode);
        Assert.Contains("~1 min", cut.Find("[data-testid='checks-row-cpustress']").TextContent);

        // Start stress suite -> list tucks, banner shows Cancel button with same testid.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-run-stress']").Click());
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10));
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("tucked", cut.Find("[data-testid='checks-workspace']").GetAttribute("data-list-state"));
            Assert.Equal("cancel-run", cut.Find("[data-testid='checks-run-stress']").GetAttribute("data-action"));
            Assert.NotNull(cut.Find("[data-testid='checks-banner']"));
        });

        // Peek tucked list open during run.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-list-toggle']").Click());
        Assert.Equal("open", cut.Find("[data-testid='checks-workspace']").GetAttribute("data-list-state"));

        // Cancel stops the suite and restores the Run selected button.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-run-stress']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("run-selected", cut.Find("[data-testid='checks-run-stress']").GetAttribute("data-action"));
            Assert.Equal("open", cut.Find("[data-testid='checks-workspace']").GetAttribute("data-list-state"));
        });
    }

    private sealed class QuietCooling : RemotePCDiagnostics.Core.Cooling.ICoolingSource
    {
        public Task<RemotePCDiagnostics.Core.Cooling.CoolingReading> SampleAsync(CancellationToken ct) => Task.FromResult(new RemotePCDiagnostics.Core.Cooling.CoolingReading(null, null, null, null));
        public Task<RemotePCDiagnostics.Core.Cooling.CoolingModesReply> ModesAsync(IReadOnlyList<string> args, CancellationToken ct) =>
            Task.FromResult(RemotePCDiagnostics.Core.Cooling.CoolingModesReply.Failed("none"));
    }

    private sealed class NoCoolingLoad : RemotePCDiagnostics.Core.Cooling.ICoolingLoad
    {
        public IAsyncDisposable Start() => throw new InvalidOperationException();
    }

    [Fact]
    public async Task ChecksPage_StressSwitch_ShowsTheOpenTestsLength_WhenItHasOne()
    {
        var cpu = new FakeStressModule(ModuleSlugs.CpuStress, "CPU", (_, _) => Task.FromResult(FakeModule.Ok(ModuleSlugs.CpuStress)));
        var cooling = new RemotePCDiagnostics.Core.Cooling.CoolingTestModule(new QuietCooling(), new NoCoolingLoad());
        RegisterChecksServices([cpu, cooling]);
        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/stress");
        var cut = Render<ChecksPage>();

        // No test open: the page's general lengths.
        cut.WaitForAssertion(() => Assert.Equal("Short (~1 min)", cut.Find("[data-testid='checks-mode-quick']").TextContent.Trim()));

        // Cooling open: its own lengths, on the buttons.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-cooling']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("Short (~4 min)", cut.Find("[data-testid='checks-mode-quick']").TextContent.Trim());
            Assert.Equal("Extended (~7 min)", cut.Find("[data-testid='checks-mode-extended']").TextContent.Trim());
        });

        // A test without a known length keeps the general text.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-list-toggle']").Click());
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-cpustress']").Click());
        cut.WaitForAssertion(() => Assert.Equal("Extended (~5 min)", cut.Find("[data-testid='checks-mode-extended']").TextContent.Trim()));
    }

    // ==================== HistoryPage.razor ====================

    [Fact]
    public void HistoryPage_EmptyState_Available_Unavailable_AndThrowingStore()
    {
        // 1. Available but empty.
        RegisterHistoryServices(new FakeHistoryStore(_ => new HistoryReadResult([], true)));
        var cut = Render<HistoryPage>();
        cut.WaitForAssertion(() =>
            Assert.Contains("No results yet.", cut.Find("[data-testid='history-empty']").TextContent));
        Assert.Empty(cut.FindAll("[data-testid='history-table']"));
    }

    [Fact]
    public void HistoryPage_UnavailableEmpty_ShowsEventLogHint_UnlessNoAgent()
    {
        // Unavailable with Agent -> says how to set up the history in Windows' event log.
        RegisterHistoryServices(new FakeHistoryStore(_ => new HistoryReadResult([], false, "access denied")));
        var cut = Render<HistoryPage>();
        cut.WaitForAssertion(() =>
            Assert.Contains("There is no history in", cut.Find("[data-testid='history-empty']").TextContent));
    }

    [Fact]
    public void HistoryPage_NoAgentUnavailableEmpty_ShowsFriendlyNoResultsMessage()
    {
        // Unavailable with NoAgent=true -> friendly message without Event Log warning.
        using var monitor = new AgentModeMonitor(_ => AgentModeSnapshot.LocalOnly, startLoop: false);
        RegisterHistoryServices(
            new FakeHistoryStore(_ => new HistoryReadResult([], false)),
            appServices: new AppServices(Elevation: new FakeElevation(hasAdmin: false), AgentLink: monitor));
        var cut = Render<HistoryPage>();
        cut.WaitForAssertion(() =>
        {
            var text = cut.Find("[data-testid='history-empty']").TextContent;
            Assert.Contains("No results yet.", text);
            Assert.DoesNotContain("Admin Repair Mode", text);
        });
    }

    [Fact]
    public void HistoryPage_ThrowingStore_FallsBackGracefullyToEmptyUnavailable()
    {
        RegisterHistoryServices(new FakeHistoryStore(_ => throw new InvalidOperationException("boom")));
        var cut = Render<HistoryPage>();
        cut.WaitForAssertion(() =>
            Assert.NotNull(cut.Find("[data-testid='history-empty']")));
    }

    [Fact]
    public async Task HistoryPage_OpenThisTest_goes_to_the_page_the_test_is_on_with_its_list_tucked()
    {
        var now = DateTimeOffset.UtcNow;
        var battery = new FakeModule(ModuleSlugs.BatteryPower, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.BatteryPower)));
        var (store, diagnostics, _) = RegisterHistoryServices(new FakeHistoryStore(_ => new HistoryReadResult(
        [
            MakeEntry(now, ModuleSlugs.BatteryPower, "Battery", "OK", "fine"),
            MakeEntry(now.AddSeconds(-1), "GoneTest", "An old test", "OK", "fine"),
        ], true)), modules: battery);
        var screen = new ChecksScreenState(diagnostics, store);
        Services.AddSingleton(screen);
        var cut = Render<HistoryPage>();
        cut.WaitForAssertion(() => Assert.Equal(2, cut.FindAll("[data-testid='history-row']").Count));

        // A test this PC no longer has: nothing to open.
        await cut.InvokeAsync(() => cut.Find("[data-check-id='GoneTest']").Click());
        Assert.NotNull(cut.Find("[data-testid='history-details']"));
        Assert.Empty(cut.FindAll("[data-testid='history-open-check']"));

        await cut.InvokeAsync(() => cut.Find($"[data-check-id='{ModuleSlugs.BatteryPower}']").Click());
        await cut.InvokeAsync(() => cut.Find("[data-testid='history-open-check']").Click());

        Assert.EndsWith("/checks", Services.GetRequiredService<NavigationManager>().Uri);
        Assert.Equal(ModuleSlugs.BatteryPower, screen.SelectedModule);
        Assert.True(screen.TakeOpenFocused(CheckGroup.Checks));
    }

    [Fact]
    public async Task ChecksPage_offers_one_next_step_after_a_run_here_found_problems()
    {
        var finds = DiagnosticStatus.Warning;
        var module = new FakeModule(ModuleSlugs.BatteryPower, _ => Task.FromResult(new DiagnosticResult(ModuleSlugs.BatteryPower, finds, "worn", DateTimeOffset.UtcNow)));
        var (store, _, screen) = RegisterChecksServices([module]);
        store.Set(new DiagnosticResult(ModuleSlugs.BatteryPower, finds, "worn", DateTimeOffset.UtcNow));
        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/checks");
        var cut = Render<ChecksPage>();
        Assert.Empty(cut.FindAll("[data-testid='checks-next-step']")); // an earlier result, no run here yet

        await cut.InvokeAsync(() => screen.RunGroupAsync(CheckGroup.Checks));
        cut.WaitForAssertion(() => Assert.Equal("workflow", cut.Find("[data-testid='checks-next-step-service']").GetAttribute("href")));

        finds = DiagnosticStatus.Ok;
        await cut.InvokeAsync(() => screen.RunGroupAsync(CheckGroup.Checks));
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='checks-next-step']")));
    }

    [Fact]
    public void HistoryPage_PartialUnavailableWithEntries_ShowsPartialNoticeAndTable()
    {
        var now = DateTimeOffset.UtcNow;
        RegisterHistoryServices(new FakeHistoryStore(_ => new HistoryReadResult(
        [
            MakeEntry(now.AddMinutes(-5), ModuleSlugs.DriveHealth, "Drive health & free space", "OK", "C: healthy"),
        ], false, "partial")));

        var cut = Render<HistoryPage>();
        cut.WaitForAssertion(() =>
        {
            Assert.NotNull(cut.Find("[data-testid='history-partial']"));
            Assert.NotNull(cut.Find("[data-testid='history-table']"));
            Assert.Single(cut.FindAll("[data-testid='history-row']"));
        });
    }

    [Fact]
    public async Task HistoryPage_PopulatedTable_Badges_Trends_Sorting_DayGroups_AndDetails()
    {
        var now = new DateTimeOffset(DateTimeOffset.Now.Date.AddDays(-1).AddHours(12), DateTimeOffset.Now.Offset).ToUniversalTime();
        var today1 = now.AddMinutes(-10);
        var today2 = now.AddMinutes(-20);
        var today3 = now.AddMinutes(-30);
        var older = now.AddDays(-2);

        RegisterHistoryServices(new FakeHistoryStore(_ => new HistoryReadResult(
        [
            MakeEntry(today1, ModuleSlugs.DriveHealth, "Drive health & free space", "OK", "NVMe healthy", 1.5,
                measurements: [new("MaxDriveTemperatureC", "41")],
                details: ["SMART status: Healthy"],
                instance: "Samsung 990 PRO"),
            MakeEntry(today2, ModuleSlugs.Crashes, "Crashes & unexpected restarts", "Warning", "1 app fault", 12.0),
            MakeEntry(today3, ModuleSlugs.EventLog, "Windows error log", "Critical", "14 disk errors", 65.0),
            MakeEntry(older, ModuleSlugs.CpuStress, "CPU stress test", "OK", "Passed 1 min", 60.0,
                suite: "short run",
                measurements: [new("MaxCpuTemperatureC", "78")]),
            // Cancelled entries are stripped by HistoryQuery.WithoutCancelled.
            MakeEntry(now.AddMinutes(-5), ModuleSlugs.Network, "Network & Wi-Fi", "Cancelled", "Stopped by user", 2.0),
        ], true)));

        var cut = Render<HistoryPage>();

        cut.WaitForAssertion(() =>
        {
            Assert.NotNull(cut.Find("[data-testid='history-table']"));
            Assert.NotNull(cut.Find("[data-testid='history-summary-cards']"));
            Assert.NotNull(cut.Find("[data-testid='history-trends']"));
        });

        // Summary cards and AgentData JSON populated.
        Assert.Contains("4 diagnostic runs", cut.Find("[data-testid='history-summary-runs']").TextContent);
        var dataEl = cut.Find("[data-testid='history-data']");
        using var doc = JsonDocument.Parse(dataEl.GetAttribute("data-report")!);
        Assert.Equal(4, doc.RootElement.GetProperty("entryCount").GetInt32());
        Assert.Equal(4, doc.RootElement.GetProperty("entries").GetArrayLength());

        // Latest day is expanded by default (3 rows); older day is collapsed (1 row hidden).
        Assert.Equal(2, cut.FindAll("[data-testid='history-day']").Count);
        Assert.Equal(3, cut.FindAll("[data-testid='history-row']").Count);

        // Status badges: Pass (dot-ok), Warning (dot-warning), Fail (dot-error) + instance label.
        var rows = cut.FindAll("[data-testid='history-row']");
        Assert.Contains("Pass", rows[0].TextContent);
        Assert.NotNull(rows[0].QuerySelector(".dot-ok"));
        Assert.Contains("Samsung 990 PRO", rows[0].QuerySelector("[data-testid='history-instance']")?.TextContent ?? "");

        Assert.Contains("Warning", rows[1].TextContent);
        Assert.NotNull(rows[1].QuerySelector(".dot-warning"));

        Assert.Contains("Fail", rows[2].TextContent);
        Assert.NotNull(rows[2].QuerySelector(".dot-error"));

        // Expand row with measurements & details, then collapse.
        await cut.InvokeAsync(() => cut.FindAll("[data-testid='history-row']")[0].Click());
        var details = cut.Find("[data-testid='history-details']");
        Assert.Contains("TEST-PC", details.TextContent);
        Assert.Contains("Peak drive temperature", details.TextContent);
        Assert.Contains("SMART status: Healthy", cut.Find("[data-testid='history-details-lines']").TextContent);

        await cut.InvokeAsync(() => cut.FindAll("[data-testid='history-row']")[0].Click());
        Assert.Empty(cut.FindAll("[data-testid='history-details']"));

        // Expand row without measurements/details -> shows fallback note.
        await cut.InvokeAsync(() => cut.FindAll("[data-testid='history-row']")[1].Click());
        Assert.Contains("Detailed measurements were not recorded for this result.", cut.Find("[data-testid='history-details']").TextContent);

        // Expand all days -> shows all 4 rows; Collapse all -> shows 0 rows.
        await cut.InvokeAsync(() => cut.Find("[data-testid='history-expand-all']").Click());
        Assert.Equal(4, cut.FindAll("[data-testid='history-row']").Count);

        await cut.InvokeAsync(() => cut.Find("[data-testid='history-collapse-all']").Click());
        Assert.Empty(cut.FindAll("[data-testid='history-row']"));

        // Toggle day via keyboard Enter.
        await cut.InvokeAsync(() => cut.FindAll("[data-testid='history-day']")[0].KeyDown(new KeyboardEventArgs { Key = "Enter" }));
        Assert.Equal(3, cut.FindAll("[data-testid='history-row']").Count);

        // Sortable column header toggles aria-sort.
        Assert.Equal("none", cut.Find("[data-testid='history-th-test']").GetAttribute("aria-sort"));
        await cut.InvokeAsync(() => cut.Find("[data-testid='history-th-test'] button").Click());
        Assert.Equal("ascending", cut.Find("[data-testid='history-th-test']").GetAttribute("aria-sort"));
        await cut.InvokeAsync(() => cut.Find("[data-testid='history-th-test'] button").Click());
        Assert.Equal("descending", cut.Find("[data-testid='history-th-test']").GetAttribute("aria-sort"));
    }

    [Fact]
    public async Task HistoryPage_Filters_ByTest_ByOutcome_ByRange_AndRefresh()
    {
        var now = new DateTimeOffset(DateTimeOffset.Now.Date.AddDays(-1).AddHours(12), DateTimeOffset.Now.Offset).ToUniversalTime();
        var history = new FakeHistoryStore(_ => new HistoryReadResult(
        [
            MakeEntry(now.AddHours(-1), ModuleSlugs.DriveHealth, "Drive health & free space", "OK", "C: healthy"),
            MakeEntry(now.AddHours(-2), ModuleSlugs.Crashes, "Crashes & unexpected restarts", "Warning", "1 crash"),
            MakeEntry(now.AddHours(-3), ModuleSlugs.EventLog, "Windows error log", "Critical", "5 errors"),
        ], true));
        RegisterHistoryServices(history);

        var cut = Render<HistoryPage>();
        cut.WaitForAssertion(() => Assert.Equal(3, cut.FindAll("[data-testid='history-row']").Count), TimeSpan.FromSeconds(5));

        // Filter by test.
        await cut.InvokeAsync(() => cut.Find("[data-testid='history-filter-test']").Change(ModuleSlugs.Crashes));
        cut.WaitForAssertion(() =>
        {
            Assert.Single(cut.FindAll("[data-testid='history-row']"));
            Assert.Contains("1 crash", cut.Find("[data-testid='history-row']").TextContent);
        }, TimeSpan.FromSeconds(5));

        // Combine with non-matching outcome -> shows history-nomatch.
        await cut.InvokeAsync(() => cut.Find("[data-testid='history-filter-outcome']").Change("Critical"));
        cut.WaitForAssertion(() =>
        {
            Assert.Empty(cut.FindAll("[data-testid='history-row']"));
            Assert.NotNull(cut.Find("[data-testid='history-nomatch']"));
        }, TimeSpan.FromSeconds(5));

        // Reset test filter, keep Critical outcome -> shows EventLog row.
        await cut.InvokeAsync(() => cut.Find("[data-testid='history-filter-test']").Change(""));
        cut.WaitForAssertion(() =>
        {
            Assert.Single(cut.FindAll("[data-testid='history-row']"));
            Assert.Contains("5 errors", cut.Find("[data-testid='history-row']").TextContent);
        }, TimeSpan.FromSeconds(5));

        // Change range -> reloads from IHistoryStore with 24h span.
        var readsBefore = history.ReadCalls;
        await cut.InvokeAsync(() => cut.Find("[data-testid='history-filter-range']").Change("Last24Hours"));
        cut.WaitForAssertion(() =>
        {
            Assert.True(history.ReadCalls > readsBefore);
            Assert.Equal(TimeSpan.FromHours(24), history.LastWithin);
        }, TimeSpan.FromSeconds(5));

        // Refresh button reloads from IHistoryStore.
        var readsBeforeRefresh = history.ReadCalls;
        await cut.InvokeAsync(() => cut.Find("[data-testid='history-refresh']").Click());
        cut.WaitForAssertion(() => Assert.True(history.ReadCalls > readsBeforeRefresh), TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task HistoryPage_OutcomeChips_FilterAndToggle()
    {
        var now = new DateTimeOffset(DateTimeOffset.Now.Date.AddDays(-1).AddHours(12), DateTimeOffset.Now.Offset).ToUniversalTime();
        var older = now.AddDays(-2);
        var history = new FakeHistoryStore(_ => new HistoryReadResult(
        [
            MakeEntry(now.AddHours(-1), ModuleSlugs.DriveHealth, "Drive health & free space", "OK", "C: healthy"),
            MakeEntry(now.AddHours(-2), ModuleSlugs.Crashes, "Crashes & unexpected restarts", "Warning", "1 crash"),
            MakeEntry(now.AddHours(-3), ModuleSlugs.EventLog, "Windows error log", "Critical", "5 errors"),
            MakeEntry(older.AddHours(-1), ModuleSlugs.CpuStress, "CPU stress test", "OK", "Passed 1 min"),
            MakeEntry(older.AddHours(-2), ModuleSlugs.Network, "Network & Wi-Fi", "Warning", "Weak signal"),
        ], true));
        RegisterHistoryServices(history);

        var cut = Render<HistoryPage>();
        cut.WaitForAssertion(() => Assert.Equal(3, cut.FindAll("[data-testid='history-row']").Count), TimeSpan.FromSeconds(5));

        // Click Warning chip on the latest day -> filters only that day, leaves global dropdown empty, marks chip active.
        await cut.InvokeAsync(() => cut.FindAll("[data-testid='history-chip-warning']")[0].Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("", cut.Find("[data-testid='history-filter-outcome']").GetAttribute("value"));
            var warnChip = cut.FindAll("[data-testid='history-chip-warning']")[0];
            Assert.Equal("true", warnChip.GetAttribute("aria-pressed"));
            Assert.Contains("is-active", warnChip.GetAttribute("class"));
            var rows = cut.FindAll("[data-testid='history-row']");
            Assert.Single(rows);
            Assert.Contains("1 crash", rows[0].TextContent);
            // Older day stays in the list and its Warning chip is NOT active.
            Assert.Equal(2, cut.FindAll("[data-testid='history-day']").Count);
            Assert.Equal("false", cut.FindAll("[data-testid='history-chip-warning']")[1].GetAttribute("aria-pressed"));
        }, TimeSpan.FromSeconds(5));

        // Click OK chip on the older (collapsed) day -> expands and filters ONLY the older day; latest day stays Warning-filtered.
        await cut.InvokeAsync(() => cut.FindAll("[data-testid='history-chip-ok']")[1].Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("", cut.Find("[data-testid='history-filter-outcome']").GetAttribute("value"));
            var rows = cut.FindAll("[data-testid='history-row']");
            Assert.Equal(2, rows.Count);
            Assert.Contains("1 crash", rows[0].TextContent);
            Assert.Contains("Passed 1 min", rows[1].TextContent);
            Assert.DoesNotContain("Weak signal", cut.Find("[data-testid='history-table']").TextContent);
        }, TimeSpan.FromSeconds(5));

        // Click Critical chip on the latest day -> switches that day directly from Warning to Critical without affecting the older day.
        await cut.InvokeAsync(() => cut.Find("[data-testid='history-chip-critical']").Click());
        cut.WaitForAssertion(() =>
        {
            var rows = cut.FindAll("[data-testid='history-row']");
            Assert.Equal(2, rows.Count);
            Assert.Contains("5 errors", rows[0].TextContent);
            Assert.Contains("Passed 1 min", rows[1].TextContent);
        }, TimeSpan.FromSeconds(5));

        // Click Critical chip again -> clears only the latest day's filter (all 3 rows back), older day stays OK-filtered (1 row).
        await cut.InvokeAsync(() => cut.Find("[data-testid='history-chip-critical']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal(4, cut.FindAll("[data-testid='history-row']").Count);
            Assert.DoesNotContain("Weak signal", cut.Find("[data-testid='history-table']").TextContent);
        }, TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void HistoryPage_LinkedQueryParameters_PreselectsModuleAndOpensRun()
    {
        var now = DateTimeOffset.UtcNow;
        var targetTime = now.AddDays(-3);
        RegisterHistoryServices(new FakeHistoryStore(_ => new HistoryReadResult(
        [
            MakeEntry(now.AddMinutes(-10), ModuleSlugs.EventLog, "Windows error log", "OK", "Clean"),
            MakeEntry(targetTime, ModuleSlugs.DriveHealth, "Drive health & free space", "Warning", "Drive C 92% full",
                details: ["Free space: 18 GB"]),
        ], true)));

        var nav = Services.GetRequiredService<NavigationManager>();
        var uri = nav.GetUriWithQueryParameters("http://localhost/history", new Dictionary<string, object?>
        {
            ["module"] = ModuleSlugs.DriveHealth,
            ["run"] = targetTime.UtcTicks,
        });
        nav.NavigateTo(uri);
        var cut = Render<HistoryPage>();

        cut.WaitForAssertion(() =>
        {
            Assert.Single(cut.FindAll("[data-testid='history-row']"));
            var details = cut.Find("[data-testid='history-details']");
            Assert.Contains("Free space: 18 GB", details.TextContent);
        });
    }

    [Fact]
    public async Task HistoryPage_FixesTable_TogglesDayGroup_AndRunsUndo()
    {
        var now = DateTimeOffset.UtcNow;
        var journal = new MemoryChangeJournal();
        var change = ChangeRecord.New(ChangeKind.Transparency, "Transparency", "1", "Turned off window transparency", "Local user");
        journal.Add(change);

        var fixEntry = new HistoryEntry(
            now, HistorySummary.MemoryFixModuleId, "Memory optimization", "OK",
            "Turned off window transparency", null, null,
            [new("Actor", "Local user"), new("Kind", "TurnOffTransparency"), new("FreedMemoryBytes", "104857600")],
            "TEST-PC", "2.0.0")
        {
            ModuleId = HistoryIds.MemoryOptimization,
            Format = 3,
        };

        RegisterHistoryServices(new FakeHistoryStore(_ => new HistoryReadResult([fixEntry], true)), journal: journal);
        var cut = Render<HistoryPage>();

        cut.WaitForAssertion(() =>
        {
            Assert.NotNull(cut.Find("[data-testid='history-fixes-table']"));
            Assert.Single(cut.FindAll("[data-testid='history-fix-row']"));
        });

        // Collapse and re-expand the fix day group.
        await cut.InvokeAsync(() => cut.Find("[data-testid='history-fix-day']").Click());
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='history-fix-row']")));
        await cut.InvokeAsync(() => cut.Find("[data-testid='history-fix-day']").Click());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[data-testid='history-fix-row']")));

        // Undo button matched to the journal change runs UndoFix and shows result.
        await cut.InvokeAsync(() => cut.Find($"[data-testid='history-fix-undo-{change.Id}']").Click());
        cut.WaitForAssertion(() =>
            Assert.NotNull(cut.Find("[data-testid='history-fix-undo-result']")));
    }

    [Fact]
    public void HistoryPage_Dispose_UnsubscribesFromStoreAndJournal()
    {
        var history = new FakeHistoryStore(_ => new HistoryReadResult([], true));
        var (store, _, journal) = RegisterHistoryServices(history);
        var cut = Render<HistoryPage>();
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='history-empty']")));

        var readsAfterLoad = history.ReadCalls;
        cut.Instance.Dispose();

        // Firing Store.Changed and Journal.Changed after Dispose must not throw or trigger reloads.
        store.Set(new DiagnosticResult(ModuleSlugs.DriveHealth, DiagnosticStatus.Ok, "fine", DateTimeOffset.Now));
        journal.Add(ChangeRecord.New(ChangeKind.Transparency, "Transparency", "1", "Transparency off", "Local user"));
        Assert.Equal(readsAfterLoad, history.ReadCalls);
    }

    [Fact]
    public async Task HistoryPage_CollapsesSecurityAuditRechecks_AndShowsFailedItemsInline()
    {
        var now = new DateTimeOffset(DateTimeOffset.Now.Date.AddHours(9).AddMinutes(9), DateTimeOffset.Now.Offset).ToUniversalTime();
        RegisterHistoryServices(new FakeHistoryStore(_ => new HistoryReadResult(
        [
            MakeEntry(now.AddSeconds(30), ModuleSlugs.SecurityAudit, "Security audit", "Critical",
                "1 high-risk · 1 failed, 1 warning, 18 passed", 0.1,
                measurements: [new("Failed", "1"), new("Warnings", "1"), new("Passed", "18"), new("NotChecked", "0")],
                details: ["Failed=1 Warnings=1 Passed=18 NotChecked=0", "Failed: LNX-1004 System disk encryption (LUKS)", "Warning: LNX-1005 UEFI Secure Boot"]),
            MakeEntry(now.AddSeconds(15), ModuleSlugs.SecurityAudit, "Security audit", "Critical",
                "1 high-risk · 2 failed, 2 warnings, 16 passed", 0.1),
            MakeEntry(now, ModuleSlugs.SecurityAudit, "Security audit", "Critical",
                "2 high-risk · 5 failed, 2 warnings, 13 passed", 0.1),
        ], true)));

        var cut = Render<HistoryPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[data-testid='history-row']")));

        // Inline preview names the remaining failed and warning findings without needing to expand.
        var preview = cut.Find("[data-testid='history-failed-preview']").TextContent;
        Assert.Contains("Failed: System disk encryption (LUKS)", preview);
        Assert.Contains("Warning: UEFI Secure Boot", preview);

        // Clicking the collapsed row expands it and shows the initial audit summary + full failed list.
        await cut.InvokeAsync(() => cut.Find("[data-testid='history-row']").Click());
        var detailsText = cut.Find("[data-testid='history-details-lines']").TextContent;
        Assert.Contains("Initial audit", detailsText);
        Assert.Contains("5 failed", detailsText);
        Assert.Contains("Failed: LNX-1004 System disk encryption (LUKS)", detailsText);
    }

    [Fact]
    public async Task ChecksPage_UncheckingSelectedStressTest_LeavesDetailPaneBlank()
    {
        var stressMod = new FakeStressModule(ModuleSlugs.CpuStress, "CPU", (_, _) => Task.FromResult(FakeModule.Ok(ModuleSlugs.CpuStress)));
        RegisterChecksServices([stressMod]);

        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/stress");
        var cut = Render<ChecksPage>();

        // Initially CpuStress detail card is shown.
        cut.WaitForAssertion(() => Assert.NotEmpty(cut.Find("[data-testid='checks-detail']").Children));

        // Unchecking the currently-shown stress test leaves the right detail pane blank.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-cpustress'] [role='checkbox']").Click());
        cut.WaitForAssertion(() => Assert.Empty(cut.Find("[data-testid='checks-detail']").Children));

        // Clicking the row directly opens its detail pane on demand.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-cpustress']").Click());
        cut.WaitForAssertion(() => Assert.NotEmpty(cut.Find("[data-testid='checks-detail']").Children));
    }

    [Fact]
    public async Task InteractiveTestsPage_UncheckClearsDetailPane_And_UsesSharedHeaderTemplate()
    {
        RegisterChecksServices([
            new FakeOnDemandModule(ModuleSlugs.KeyboardTest),
            new FakeOnDemandModule(ModuleSlugs.DisplayTest),
            new FakeOnDemandModule(ModuleSlugs.PointerTest),
            new FakeOnDemandModule(ModuleSlugs.Webcam),
            new FakeOnDemandModule(ModuleSlugs.SpeakerToMic),
            new FakeOnDemandModule(ModuleSlugs.MicToSpeaker),
            new FakeOnDemandModule(ModuleSlugs.SoundCheck),
            new FakeOnDemandModule(ModuleSlugs.ChargerReplug),
            new FakeOnDemandModule(ModuleSlugs.WifiConnect),
            new FakeOnDemandModule(ModuleSlugs.EthernetPort),
            new FakeOnDemandModule(ModuleSlugs.UsbPortCheck),
            new FakeOnDemandModule(ModuleSlugs.AudioDevices),
            new FakeOnDemandModule(ModuleSlugs.DisplayOutputCheck),
            new FakeOnDemandModule(ModuleSlugs.DeviceSensors),
        ]);
        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/interactive");
        var cut = Render<InteractiveTestsPage>();

        // Initially keyboard pane is shown with shared InteractiveTestHeader: Start shows the keyboard (-> Stop), Stop toggles back to Start.
        Assert.Equal("Start", cut.Find("[data-testid='keyboard-capture-toggle']").TextContent.Trim());
        Assert.Empty(cut.FindAll("[data-testid='keyboard-test-zone']"));
        await cut.InvokeAsync(() => cut.Find("[data-testid='keyboard-capture-toggle']").Click());
        cut.WaitForAssertion(() => Assert.Equal("Stop", cut.Find("[data-testid='keyboard-capture-toggle']").TextContent.Trim()));
        await cut.InvokeAsync(() => cut.Find("[data-testid='keyboard-capture-toggle']").Click());
        cut.WaitForAssertion(() => Assert.Equal("Start", cut.Find("[data-testid='keyboard-capture-toggle']").TextContent.Trim()));

        // Unchecking the currently-shown test clears the right detail pane.
        await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-check-keyboard']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.NotNull(cut.Find("[data-testid='interactive-detail-empty']"));
            Assert.Empty(cut.FindAll("[data-testid='interactive-keyboard-pane']"));
        });

        // Clicking another row opens it on demand with the same shared header template and tucks the list like Checks / Stress tests.
        await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-row-charger']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.NotNull(cut.Find("[data-testid='interactive-charger-pane']"));
            Assert.Equal("Start", cut.Find("[data-testid='charger-start-btn']").TextContent.Trim());
            Assert.Equal("tucked", cut.Find("[data-testid='interactive-workspace']").GetAttribute("data-list-state"));
            Assert.NotNull(cut.Find("[data-testid='interactive-list-toggle']"));
        });

        // Since keyboard was unchecked (13/14 selected), first click selects all, second click selects none and clears the detail pane.
        await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-select-all']").Click());
        await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-select-all']").Click());
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='interactive-detail-empty']")));

        // Re-selecting all and starting Run selected tucks the left list with a Show tests toggle.
        await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-select-all']").Click());
        await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-run-selected']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("tucked", cut.Find("[data-testid='interactive-workspace']").GetAttribute("data-list-state"));
            Assert.NotNull(cut.Find("[data-testid='interactive-list-toggle']"));
        });

        // Clicking Show tests untucks the list while still running.
        await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-list-toggle']").Click());
        cut.WaitForAssertion(() =>
            Assert.Equal("open", cut.Find("[data-testid='interactive-workspace']").GetAttribute("data-list-state")));
    }

    /// <summary>A webcam run that gave frames; <paramref name="previewShown"/> = its picture was on the PC's screen (so the person is asked).</summary>
    private static Func<IProgress<string>?, CancellationToken, Task<DiagnosticResult>> CameraRun(bool previewShown) => (_, _) =>
    {
        var stats = new RemotePCDiagnostics.Core.Webcam.WebcamStats(150, TimeSpan.FromSeconds(5), 30, 128, 42.5, 0, 0, 0, 18.4, 0, TimeSpan.FromMilliseconds(33), 0);
        var rep = new RemotePCDiagnostics.Core.Webcam.WebcamReport(RemotePCDiagnostics.Core.Webcam.WebcamVerdict.Pass, "HP 5MP Camera",
            RemotePCDiagnostics.Core.Webcam.WebcamBus.BuiltIn, 1280, 720, 30, "NV12", TimeSpan.FromSeconds(5), stats, null) { PreviewShown = previewShown };
        return Task.FromResult<DiagnosticResult>(new DiagnosticResult<RemotePCDiagnostics.Core.Webcam.WebcamReport>(ModuleSlugs.Webcam, DiagnosticStatus.Ok, "Passed", DateTimeOffset.Now, rep));
    };

    [Fact]
    public async Task InteractiveTestsPage_RunSelected_without_a_camera_window_moves_past_the_webcam()
    {
        RegisterChecksServices([
            new FakeOnDemandModule(ModuleSlugs.Webcam, CameraRun(previewShown: false)),
            new FakeOnDemandModule(ModuleSlugs.ChargerReplug),
        ]);
        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/interactive");
        var cut = Render<InteractiveTestsPage>();
        await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-select-all']").Click());
        if (cut.FindAll("[data-testid='interactive-detail-empty']").Count == 0)
            await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-select-all']").Click());
        await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-check-webcam']").Click());
        await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-check-charger']").Click());

        await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-run-selected']").Click());

        // No picture was shown on the PC, so there is nothing to ask: the measured pass stands and the run goes on to the charger test.
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='interactive-charger-pane']")));
        Assert.Equal(DiagnosticStatus.Ok, Services.GetRequiredService<ResultStore>().Get(ModuleSlugs.Webcam).Status);
    }

    [Fact]
    public async Task InteractiveTestsPage_RunSelected_waits_on_the_webcam_until_Pass_or_Fail()
    {
        RegisterChecksServices([
            new FakeOnDemandModule(ModuleSlugs.Webcam, CameraRun(previewShown: true)),
            new FakeOnDemandModule(ModuleSlugs.ChargerReplug),
        ]);
        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/interactive");
        var cut = Render<InteractiveTestsPage>();

        // Only the webcam and the charger test: select none, then tick those two.
        await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-select-all']").Click());
        if (cut.FindAll("[data-testid='interactive-detail-empty']").Count == 0)
            await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-select-all']").Click());
        await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-check-webcam']").Click());
        await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-check-charger']").Click());

        await cut.InvokeAsync(() => cut.Find("[data-testid='interactive-run-selected']").Click());

        // The camera ran, but the person hasn't said how it looked: the run stays on the webcam.
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='interactive-webcam-pane']")));
        await Task.Delay(200);
        Assert.NotNull(cut.Find("[data-testid='interactive-webcam-pane']"));
        Assert.Equal("tucked", cut.Find("[data-testid='interactive-workspace']").GetAttribute("data-list-state"));
        // Run selected starts each test itself: the test shows no Start of its own while the run goes on.
        Assert.Empty(cut.FindAll("[data-testid='webcam-start-btn']"));

        // Pass moves on to the charger test, and the run then ends.
        await cut.InvokeAsync(() => cut.Find("[data-testid='webcam-pass']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.NotNull(cut.Find("[data-testid='interactive-charger-pane']"));
            Assert.NotEqual("tucked", cut.Find("[data-testid='interactive-workspace']").GetAttribute("data-list-state"));
            Assert.NotNull(cut.Find("[data-testid='charger-start-btn']"));
        });
    }

    [Theory]
    [InlineData("audio-heard", DiagnosticStatus.Ok)]
    [InlineData("audio-not-heard", DiagnosticStatus.Error)]
    public async Task InteractiveTestsPage_I_heard_it_is_the_verdict_and_moves_to_the_next_test(string answer, DiagnosticStatus expected)
    {
        var report = new RemotePCDiagnostics.Core.Audio.MicToSpeakerReport("Speakers", "Microphone", -10, -25, TimeSpan.FromSeconds(10), false, true,
            FeedbackDetected: false, GainReduced: false, MicHeardSomething: true, HeardByListener: null, Notice: null);
        RegisterChecksServices([
            new FakeOnDemandModule(ModuleSlugs.MicToSpeaker, (_, _) => Task.FromResult<DiagnosticResult>(
                new DiagnosticResult<RemotePCDiagnostics.Core.Audio.MicToSpeakerReport>(ModuleSlugs.MicToSpeaker, DiagnosticStatus.Warning, "Did you hear it?", DateTimeOffset.Now, report))),
        ]);
        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/interactive?test=mictospeaker");
        var cut = Render<InteractiveTestsPage>();

        await cut.InvokeAsync(() => cut.Find("[data-testid='mictospeaker-start-btn']").Click());
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find($"[data-testid='{answer}']")));
        await cut.InvokeAsync(() => cut.Find($"[data-testid='{answer}']").Click());

        // No Pass or Fail click: the answer is the verdict and the next test (sound check) opens.
        Assert.Equal(expected, Services.GetRequiredService<ResultStore>().Get(ModuleSlugs.MicToSpeaker).Status);
        cut.WaitForAssertion(() =>
        {
            Assert.Empty(cut.FindAll("[data-testid='interactive-mictospeaker-pane']"));
            Assert.NotNull(cut.Find("[data-testid='interactive-soundcheck-pane']"));
        });
    }

    [Fact]
    public void InteractiveTestHeader_RendersUniformStartCancelAndRunAgainStates()
    {
        var started = false;
        var stopped = false;

        var cut = Render<RemotePCDiagnostics.UI.Shared.InteractiveTestHeader>(p => p
            .Add(x => x.IconName, "cam")
            .Add(x => x.Title, "Webcam test")
            .Add(x => x.StatusText, "Not run")
            .Add(x => x.StatusChip, "na")
            .Add(x => x.StatusTestId, "webcam-status-chip")
            .Add(x => x.StartTestId, "webcam-start-btn")
            .Add(x => x.StopTestId, "webcam-cancel-btn")
            .Add(x => x.OnStart, () => started = true)
            .Add(x => x.OnStop, () => stopped = true));

        Assert.Equal("Start", cut.Find("[data-testid='webcam-start-btn']").TextContent.Trim());
        cut.Press("[data-testid='webcam-start-btn']");
        Assert.True(started);

        cut.Render(p => p
            .Add(x => x.IconName, "cam")
            .Add(x => x.Title, "Webcam test")
            .Add(x => x.Running, true)
            .Add(x => x.StartTestId, "webcam-start-btn")
            .Add(x => x.StopTestId, "webcam-cancel-btn")
            .Add(x => x.OnStart, () => started = true)
            .Add(x => x.OnStop, () => stopped = true));

        Assert.Equal("Cancel", cut.Find("[data-testid='webcam-cancel-btn']").TextContent.Trim());
        cut.Press("[data-testid='webcam-cancel-btn']");
        Assert.True(stopped);

        cut.Render(p => p
            .Add(x => x.IconName, "cam")
            .Add(x => x.Title, "Webcam test")
            .Add(x => x.Running, false)
            .Add(x => x.HasResult, true)
            .Add(x => x.StartTestId, "webcam-start-btn")
            .Add(x => x.StopTestId, "webcam-cancel-btn")
            .Add(x => x.OnStart, () => started = true)
            .Add(x => x.OnStop, () => stopped = true));

        Assert.Equal("Run again", cut.Find("[data-testid='webcam-start-btn']").TextContent.Trim());
    }

    [Fact]
    public async Task ChecksPage_RunningProgress_PinsLargeFilesBadge_AndRoundsScanPercent()
    {
        var gate = new TaskCompletionSource<DiagnosticResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var progressCaptured = new TaskCompletionSource<IProgress<string>>(TaskCreationOptions.RunContinuationsAsynchronously);
        RegisterChecksServices(
        [
            new FakeModule(ModuleSlugs.DiskSpace, (progress, _) =>
            {
                if (progress is not null) progressCaptured.TrySetResult(progress);
                return gate.Task;
            }),
        ]);
        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/checks");
        var cut = Render<ChecksPage>();

        await ClickRunOneAsync(cut);
        var capturedProgress = await progressCaptured.Task.WaitAsync(TimeSpan.FromSeconds(10));

        capturedProgress.ReportStep(2, 3, "Scanning x86_wpf-presentationhostproxy_31bf3856ad364e35_10.0.26100.1 (20 large files found)…");
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("20 large files", cut.Find("[data-testid='checks-detail-progress-count']").TextContent.Trim());
            Assert.Equal("Scanning x86_wpf-presentationhostproxy_31bf3856ad364e35_10.0.26100.1…", cut.Find("[data-testid='checks-detail-progress-headline']").TextContent.Trim());
        });

        gate.SetResult(FakeModule.Ok(ModuleSlugs.DiskSpace));
    }

    [Fact]
    public async Task ChecksPage_OpeningCheck_RunsFocusedCheckWithoutChangingSavedSelection()
    {
        var runCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        Task<DiagnosticResult> RunFake(string slug)
        {
            runCounts[slug] = runCounts.GetValueOrDefault(slug) + 1;
            return Task.FromResult(FakeModule.Ok(slug));
        }

        RegisterChecksServices(
        [
            new FakeModule(ModuleSlugs.DriveHealth, _ => RunFake(ModuleSlugs.DriveHealth)),
            new FakeModule(ModuleSlugs.BatteryPower, _ => RunFake(ModuleSlugs.BatteryPower)),
            new FakeModule(ModuleSlugs.Network, _ => RunFake(ModuleSlugs.Network)),
        ]);
        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/checks");
        var cut = Render<ChecksPage>();

        // Case 1: 0 checks selected -> opening DriveHealth switches the primary button to Run this check and runs only DriveHealth.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-selectall-checks']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("0/3", cut.Find("[data-testid='checks-count-checks']").TextContent.Trim());
            var btn = cut.Find("[data-testid='checks-run-checks']");
            Assert.Equal("run-selected", btn.GetAttribute("data-action"));
            Assert.True(btn.HasAttribute("disabled"));
        });

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-drivehealth']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("tucked", cut.Find("[data-testid='checks-workspace']").GetAttribute("data-list-state"));
            var btn = cut.Find("[data-testid='checks-run-checks']");
            Assert.Equal("run-check", btn.GetAttribute("data-action"));
            Assert.Equal(ModuleSlugs.DriveHealth, btn.GetAttribute("data-check-id"));
            Assert.False(btn.HasAttribute("disabled"));
            Assert.Contains("Run this check", btn.TextContent);
        });

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-run-checks']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal(1, runCounts.GetValueOrDefault(ModuleSlugs.DriveHealth));
            Assert.Equal(0, runCounts.GetValueOrDefault(ModuleSlugs.BatteryPower));
            Assert.Equal(0, runCounts.GetValueOrDefault(ModuleSlugs.Network));
        });

        // Returning to the list restores the untouched 0/3 selection and disabled Run selected button.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-list-toggle']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("open", cut.Find("[data-testid='checks-workspace']").GetAttribute("data-list-state"));
            Assert.Equal("0/3", cut.Find("[data-testid='checks-count-checks']").TextContent.Trim());
            var btn = cut.Find("[data-testid='checks-run-checks']");
            Assert.Equal("run-selected", btn.GetAttribute("data-action"));
            Assert.True(btn.HasAttribute("disabled"));
        });

        // Case 2: All checks selected -> opening BatteryPower runs only BatteryPower and preserves 3/3 when returning.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-selectall-checks']").Click());
        cut.WaitForAssertion(() => Assert.Equal("3/3", cut.Find("[data-testid='checks-count-checks']").TextContent.Trim()));

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-batterypower']").Click());
        cut.WaitForAssertion(() =>
        {
            var btn = cut.Find("[data-testid='checks-run-checks']");
            Assert.Equal("run-check", btn.GetAttribute("data-action"));
            Assert.Equal(ModuleSlugs.BatteryPower, btn.GetAttribute("data-check-id"));
        });

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-run-checks']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal(1, runCounts.GetValueOrDefault(ModuleSlugs.DriveHealth));
            Assert.Equal(1, runCounts.GetValueOrDefault(ModuleSlugs.BatteryPower));
            Assert.Equal(0, runCounts.GetValueOrDefault(ModuleSlugs.Network));
        });

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-list-toggle']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("3/3", cut.Find("[data-testid='checks-count-checks']").TextContent.Trim());
            var btn = cut.Find("[data-testid='checks-run-checks']");
            Assert.Equal("run-selected", btn.GetAttribute("data-action"));
            Assert.False(btn.HasAttribute("disabled"));
        });

        // Case 3: Custom subset selected (DriveHealth + Network) -> opening BatteryPower preserves the exact subset on return.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-select-batterypower']").Click());
        cut.WaitForAssertion(() => Assert.Equal("2/3", cut.Find("[data-testid='checks-count-checks']").TextContent.Trim()));

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-batterypower']").Click());
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-list-toggle']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("2/3", cut.Find("[data-testid='checks-count-checks']").TextContent.Trim());
            var selectedIds = cut.Find("[data-testid='checks-run-checks']").GetAttribute("data-selected-check-ids") ?? "";
            Assert.Contains(ModuleSlugs.DriveHealth, selectedIds);
            Assert.Contains(ModuleSlugs.Network, selectedIds);
            Assert.DoesNotContain(ModuleSlugs.BatteryPower, selectedIds);
        });
    }

    [Fact]
    public async Task ChecksPage_ClickingStressRow_TucksList_RunsOnlyThatTest_AndPreservesSelection()
    {
        var runCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        FakeStressModule Make(string name, string suiteName) => new(name, suiteName, (_, _) =>
        {
            runCounts[name] = runCounts.GetValueOrDefault(name) + 1;
            return Task.FromResult(FakeModule.Ok(name));
        });
        RegisterChecksServices([
            Make(ModuleSlugs.CpuStress, "CPU"),
            Make(ModuleSlugs.GpuStress, "GPU"),
        ]);

        var nav = Services.GetRequiredService<NavigationManager>();
        nav.NavigateTo("http://localhost/stress");
        var cut = Render<ChecksPage>();

        // Case 1: Nothing selected (0/2) -> clicking CpuStress tucks the list and runs only CpuStress.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-selectall-stress']").Click());
        cut.WaitForAssertion(() => Assert.Equal("0/2", cut.Find("[data-testid='checks-count-stress']").TextContent.Trim()));

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-cpustress']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("tucked", cut.Find("[data-testid='checks-workspace']").GetAttribute("data-list-state"));
            var btn = cut.Find("[data-testid='checks-run-stress']");
            Assert.Equal("run-check", btn.GetAttribute("data-action"));
            Assert.Equal(ModuleSlugs.CpuStress, btn.GetAttribute("data-check-id"));
            Assert.False(btn.HasAttribute("disabled"));
            Assert.Contains("Run this test", btn.TextContent);
        });

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-run-stress']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal(1, runCounts.GetValueOrDefault(ModuleSlugs.CpuStress));
            Assert.Equal(0, runCounts.GetValueOrDefault(ModuleSlugs.GpuStress));
        });

        // Returning to the list restores the untouched 0/2 selection and disabled Run selected button.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-list-toggle']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("open", cut.Find("[data-testid='checks-workspace']").GetAttribute("data-list-state"));
            Assert.Equal("0/2", cut.Find("[data-testid='checks-count-stress']").TextContent.Trim());
            var btn = cut.Find("[data-testid='checks-run-stress']");
            Assert.Equal("run-selected", btn.GetAttribute("data-action"));
            Assert.True(btn.HasAttribute("disabled"));
        });

        // Case 2: All stress tests selected (2/2) -> clicking GpuStress runs only GpuStress and preserves 2/2 on return.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-selectall-stress']").Click());
        cut.WaitForAssertion(() => Assert.Equal("2/2", cut.Find("[data-testid='checks-count-stress']").TextContent.Trim()));

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-gpustress']").Click());
        cut.WaitForAssertion(() =>
        {
            var btn = cut.Find("[data-testid='checks-run-stress']");
            Assert.Equal("run-check", btn.GetAttribute("data-action"));
            Assert.Equal(ModuleSlugs.GpuStress, btn.GetAttribute("data-check-id"));
        });

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-run-stress']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal(1, runCounts.GetValueOrDefault(ModuleSlugs.CpuStress));
            Assert.Equal(1, runCounts.GetValueOrDefault(ModuleSlugs.GpuStress));
        });

        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-list-toggle']").Click());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("2/2", cut.Find("[data-testid='checks-count-stress']").TextContent.Trim());
            var btn = cut.Find("[data-testid='checks-run-stress']");
            Assert.Equal("run-selected", btn.GetAttribute("data-action"));
            Assert.False(btn.HasAttribute("disabled"));
        });

        // Case 3: Navigating from tucked /stress to /checks starts /checks with its list open.
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-cpustress']").Click());
        cut.WaitForAssertion(() => Assert.Equal("tucked", cut.Find("[data-testid='checks-workspace']").GetAttribute("data-list-state")));
        await cut.InvokeAsync(() => nav.NavigateTo("http://localhost/checks"));
        cut.WaitForAssertion(() => Assert.Equal("open", cut.Find("[data-testid='checks-workspace']").GetAttribute("data-list-state")));
    }

    [Fact]
    public async Task RemediationActions_OpenSettings_RunsImmediatelyLocally_AndConfirmsWhenRemote()
    {
        var bitLocker = new AreaAction(
            RemediationKind.OpenSettings,
            "Open BitLocker",
            RemotePCDiagnostics.Core.Optimizations.MemoryCommandAllowlist.BitLockerPanelUri,
            "BitLocker Drive Encryption");

        // Local session: opens immediately with no confirmation dialog.
        string? localOpened = null;
        var localSvc = new RemediationService(new SystemCommandRunner(), new SessionContext(SessionMode.Local), openUri: u => localOpened = u);
        var localCut = Render<RemotePCDiagnostics.UI.Shared.RemediationActions>(p => p
            .Add(x => x.Actions, localSvc)
            .Add(x => x.Origin, ModuleSlugs.SecurityEssentials));

        await localCut.InvokeAsync(() => localCut.Instance.Ask(bitLocker, "encryption"));
        localCut.WaitForAssertion(() =>
        {
            Assert.Empty(localCut.FindAll("[data-testid='remediation-confirm']"));
            Assert.Equal(bitLocker.Target, localOpened);
        });

        // Remote session: prompts before opening on the remote PC's screen.
        string? remoteOpened = null;
        var remoteSvc = new RemediationService(new SystemCommandRunner(), new SessionContext(SessionMode.Remote), openUri: u => remoteOpened = u);
        var remoteCut = Render<RemotePCDiagnostics.UI.Shared.RemediationActions>(p => p
            .Add(x => x.Actions, remoteSvc)
            .Add(x => x.Origin, ModuleSlugs.SecurityEssentials));

        await remoteCut.InvokeAsync(() => remoteCut.Instance.Ask(bitLocker, "encryption"));
        remoteCut.WaitForAssertion(() =>
        {
            Assert.Null(remoteOpened);
            var dialog = remoteCut.Find("[data-testid='remediation-confirm']");
            Assert.Contains("remote PC's screen", remoteCut.Find("[data-testid='remediation-warning']").TextContent);
            Assert.Equal("Open on PC's screen", remoteCut.Find("[data-testid='remediation-confirm-go']").TextContent.Trim());
            Assert.Equal("OpenSettings", dialog.GetAttribute("data-action-kind"));
        });

        await remoteCut.InvokeAsync(() => remoteCut.Find("[data-testid='remediation-confirm-go']").Click());
        remoteCut.WaitForAssertion(() =>
        {
            Assert.Empty(remoteCut.FindAll("[data-testid='remediation-confirm']"));
            Assert.Equal(bitLocker.Target, remoteOpened);
        });
    }

    /// <summary>
    /// Clicks the detail card's Run button once the page has settled: the page can re-render right after its first render
    /// (the button is briefly disabled, or its handler id changes), which made a bare Find().Click() flaky on CI.
    /// </summary>
    private static async Task ClickRunOneAsync(IRenderedComponent<ChecksPage> cut)
    {
        cut.WaitForAssertion(() => Assert.False(cut.Find("[data-testid='checks-run-one']").HasAttribute("disabled")));
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-run-one']").Click());
    }
}
