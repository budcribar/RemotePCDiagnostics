using Bunit;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;

namespace RemotePCDiagnostics.Tests;

/// <summary>QA page: a guided step done on the Interactive tests page shows an Open link and Skip while the run waits on it.</summary>
public class QaGuidedStepsPageTests : BunitContext
{
    private sealed class OnDemand(string name) : IDiagnosticModule
    {
        public string Name => name;
        public Guid Id => TestIds.For(name);
        public bool IncludeInRunAll => false;
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) => Task.FromResult(ModuleAvailability.Available);
        public Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress, CancellationToken ct = default) => Task.FromResult(FakeModule.Ok(name));
    }

    [Fact]
    public async Task Waiting_on_the_USB_port_check_links_to_it_and_Skip_moves_on()
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [new OnDemand(ModuleSlugs.UsbPortCheck)]);
        var runner = new BenchQaRunner(diag, store);
        Services.AddSingleton(store);
        Services.AddSingleton(diag);
        Services.AddSingleton(new ChecksScreenState(diag, store));
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Local));
        Services.AddSingleton(new AppServices(BenchQa: runner));

        var run = runner.StartBenchQaAsync(["usb-port"]);
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (runner.WaitingFor != "usb-port")
        {
            if (DateTime.UtcNow > deadline) throw new TimeoutException();
            await Task.Delay(10);
        }

        var cut = Render<BrandingCertificatePage>();
        cut.WaitForAssertion(() => Assert.Equal("usb-port", cut.Find("[data-testid='qa-guided']").GetAttribute("data-step")));
        Assert.Equal("interactive?test=usbports", cut.Find("[data-testid='qa-guided-open']").GetAttribute("href"));
        Assert.Contains("USB port check", cut.Find("[data-testid='qa-guided-title']").TextContent);
        Assert.Contains("Waiting on the USB port check", cut.Find("[data-testid='qa-live-verdict']").TextContent);
        if (Environment.GetEnvironmentVariable("RPCD_DUMP_QA_MARKUP") is { Length: > 0 } dump) File.WriteAllText(dump, cut.Markup);

        await cut.Find("[data-testid='qa-guided-skip']").ClickAsync(new());
        await run.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.False(runner.IsRunning);
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='qa-guided']")));
    }

    [Fact]
    public async Task Shop_qa_defaults_skip_passing_interactive_tests_and_show_status_chips_in_tree()
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var store = new ResultStore();
        store.Set(FakeModule.Ok(ModuleSlugs.BatteryPower));
        var diag = new DiagnosticsService(store, []);
        var physical = new PhysicalBenchQaService();
        physical.Update(s => s with
        {
            KeyboardOutcome = PhysicalCheckOutcome.Passed,
            UniqueKeysPressed = 84,
            DisplayOutcome = PhysicalCheckOutcome.Failed,
        });
        var prefs = new Core.Preferences.PreferencesService(new Core.Preferences.MemoryPreferencesStore());
        prefs.Update(p => p with
        {
            QaDefaults = new ShopQaDefaults
            {
                DefaultStage = HardwareQaStage.Intake,
                SkipPassing = QaSkipPassingMode.Interactive,
                AutoPointerOnBattery = false,
                SelectedItems = ["hardware", "battery", "keyboard", "display"],
            },
        });
        var runner = new BenchQaRunner(diag, store, null, prefs, physical);

        Services.AddSingleton(store);
        Services.AddSingleton(diag);
        Services.AddSingleton(new ChecksScreenState(diag, store));
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Local));
        Services.AddSingleton(new AppServices(BenchQa: runner, PhysicalQa: physical, Preferences: prefs));

        var cut = Render<BrandingCertificatePage>();

        // Starts on shop's configured Intake stage
        Assert.Equal("Intake", cut.Find("[data-testid='qa-report-stage']").GetAttribute("value"));

        // Expand interactive & hardware-health groups to inspect checkboxes and status chips
        await cut.Find("[data-testid='bench-qa-toggle-interactive']").ClickAsync(new());
        await cut.Find("[data-testid='bench-qa-toggle-hardware-health']").ClickAsync(new());

        // Keyboard already passed -> unticked automatically, with a "Passed" chip shown
        Assert.False(cut.Find("[data-testid='bench-qa-include-keyboard']").HasAttribute("checked"));
        Assert.Equal("Passed", cut.Find("[data-testid='bench-qa-item-status-keyboard']").TextContent);

        // Display failed -> remains ticked so it gets re-verified, with a "FAIL" chip shown
        Assert.True(cut.Find("[data-testid='bench-qa-include-display']").HasAttribute("checked"));
        Assert.Equal("FAIL", cut.Find("[data-testid='bench-qa-item-status-display']").TextContent);

        // Battery passed, but under Interactive skip mode automated checks still stay ticked (with "Passed" chip)
        Assert.True(cut.Find("[data-testid='bench-qa-include-battery']").HasAttribute("checked"));
        Assert.Equal("Passed", cut.Find("[data-testid='bench-qa-item-status-battery']").TextContent);
    }

    [Fact]
    public async Task Clean_boot_checkbox_appears_when_benchmark_is_selected_and_honors_shop_default()
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, []);
        var prefs = new Core.Preferences.PreferencesService(new Core.Preferences.MemoryPreferencesStore());
        prefs.Update(p => p with
        {
            QaDefaults = new ShopQaDefaults
            {
                DefaultStage = HardwareQaStage.Intake,
                CleanBootBeforeBenchmark = true,
                SelectedItems = ["hardware", "benchmark"],
            },
        });
        var runner = new BenchQaRunner(diag, store, null, prefs);

        Services.AddSingleton(store);
        Services.AddSingleton(diag);
        Services.AddSingleton(new ChecksScreenState(diag, store));
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Local));
        Services.AddSingleton(new AppServices(BenchQa: runner, Preferences: prefs));

        var cut = Render<BrandingCertificatePage>();

        // Benchmark is selected via shop defaults -> clean-boot checkbox is visible and checked
        var cleanBootBox = cut.Find("[data-testid='bench-qa-clean-boot']");
        Assert.True(cleanBootBox.HasAttribute("checked"));

        // Expand Performance group and untick benchmark -> clean-boot checkbox disappears
        await cut.Find("[data-testid='bench-qa-toggle-performance']").ClickAsync(new());
        await cut.Find("[data-testid='bench-qa-include-benchmark']").ChangeAsync(false);
        Assert.Empty(cut.FindAll("[data-testid='bench-qa-clean-boot']"));
    }
}
