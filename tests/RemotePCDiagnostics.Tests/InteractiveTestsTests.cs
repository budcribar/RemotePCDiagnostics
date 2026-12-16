using Microsoft.AspNetCore.Components;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Audio;
using RemotePCDiagnostics.Core.Webcam;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.UI.Pages;

namespace RemotePCDiagnostics.Tests;

public class InteractiveTestsTests
{
    [Fact]
    public void InteractiveRoute_IsRegistered_AndCatalogDescriptorsPointToInteractive()
    {
        Assert.Equal("interactive", ChecksScreenState.InteractiveRoute);

        var webcamDesc = BuiltInModules.Descriptors.Single(d => d.Id == ModuleIds.Webcam);
        Assert.Equal("interactive", webcamDesc.Page);
        Assert.False(webcamDesc.OnStressPage);

        var spkToMicDesc = BuiltInModules.Descriptors.Single(d => d.Id == ModuleIds.SpeakerToMic);
        Assert.Equal("interactive", spkToMicDesc.Page);
        Assert.False(spkToMicDesc.OnStressPage);

        var micToSpkDesc = BuiltInModules.Descriptors.Single(d => d.Id == ModuleIds.MicToSpeaker);
        Assert.Equal("interactive", micToSpkDesc.Page);
        Assert.False(micToSpkDesc.OnStressPage);
    }

    [Fact]
    public void ChecksScreenState_RoutesInteractiveModulesToInteractive_AndExcludesFromStressModules()
    {
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [
            new FakeModule("CpuStress", _ => Task.FromResult(FakeModule.Ok("CpuStress"))),
            new WebcamTestModule(new FakeWebcamIo()),
            new SpeakerToMicModule(new NullAudioIo()),
            new MicToSpeakerModule(new NullAudioIo()),
        ]);

        var screen = new ChecksScreenState(diag, store);

        Assert.Equal("interactive", screen.PageFor(ModuleSlugs.Webcam));
        Assert.Equal("interactive", screen.PageFor(ModuleSlugs.SpeakerToMic));
        Assert.Equal("interactive", screen.PageFor(ModuleSlugs.MicToSpeaker));

        Assert.Null(screen.GroupOf(ModuleSlugs.Webcam));
        Assert.Null(screen.GroupOf(ModuleSlugs.SpeakerToMic));
        Assert.Null(screen.GroupOf(ModuleSlugs.MicToSpeaker));

        Assert.DoesNotContain(screen.StressModules, m => m.Name == ModuleSlugs.Webcam);
        Assert.DoesNotContain(screen.StressModules, m => m.Name == ModuleSlugs.SpeakerToMic);
        Assert.DoesNotContain(screen.StressModules, m => m.Name == ModuleSlugs.MicToSpeaker);
    }

    [Fact]
    public void InteractiveTestsPage_HasRouteAttribute_AndInheritsStoreAwareComponent()
    {
        var pageType = typeof(InteractiveTestsPage);
        var routeAttr = (RouteAttribute?)Attribute.GetCustomAttribute(pageType, typeof(RouteAttribute));
        Assert.NotNull(routeAttr);
        Assert.Equal("/interactive", routeAttr.Template);
        Assert.True(typeof(RemotePCDiagnostics.UI.Shared.StoreAwareComponent).IsAssignableFrom(pageType));
    }

    [Fact]
    public void NavRail_ContainsInteractiveNavLink_AfterStressTests()
    {
        var navRailPath = Path.Combine(FindRepoRoot(), "src", "RemotePCDiagnostics.UI", "Shared", "NavRail.razor");
        Assert.True(File.Exists(navRailPath));
        var content = File.ReadAllText(navRailPath);

        var stressIdx = content.IndexOf("data-testid=\"nav-stress\"", StringComparison.OrdinalIgnoreCase);
        var interactiveIdx = content.IndexOf("data-testid=\"nav-interactive\"", StringComparison.OrdinalIgnoreCase);

        Assert.True(stressIdx >= 0, "Stress nav link should exist");
        Assert.True(interactiveIdx >= 0, "Interactive nav link should exist");
        Assert.DoesNotContain("nav-security-audit", content); // one of the checks, no page of its own in the menu

        Assert.True(interactiveIdx > stressIdx, "Interactive tests should be placed after Stress tests");
        Assert.Contains("href=\"interactive\"", content);
    }

    [Fact]
    public void InteractiveTestsPage_MarkupContainsDisabledStateAndTooltipForRemoteDisplay()
    {
        var pagePath = Path.Combine(FindRepoRoot(), "src", "RemotePCDiagnostics.UI", "Pages", "InteractiveTestsPage.razor");
        Assert.True(File.Exists(pagePath));
        var content = File.ReadAllText(pagePath);

        // The technician in control can press Start: the tests hand control to the person at the PC (HandToPersonAsync) and give it back.
        Assert.Contains("Interactive.Ethernet.RemoteDisabledTitle", content); // Ethernet still needs the person at the PC
        Assert.Contains("Interactive tests must run locally on the physical machine", RemotePCDiagnostics.UI.Localization.UiText.L("Interactive.Ethernet.RemoteDisabledTitle"));
        Assert.Contains("disabled=\"@(selectedVisibleIds.Count == 0 || anyRunning)\"", content);
        Assert.Contains("title=\"@(_isRemoteDisplay ? HandOffTitle : null)\"", content);
        Assert.Contains("HandToPersonAsync(\"batch\")", content);
        Assert.Contains("ReturnControlAsync(\"batch\")", content);
        Assert.Contains("Interactive.Remote.TechnicianHasControl", content);
        Assert.Contains("Pressing Start on a test hands control to the person at the PC", RemotePCDiagnostics.UI.Localization.UiText.L("Interactive.Remote.TechnicianHasControl"));
        Assert.Contains("Interactive.Remote.LocalHasControl", content);
        Assert.Contains("Local user has control of the session", RemotePCDiagnostics.UI.Localization.UiText.L("Interactive.Remote.LocalHasControl"));
    }

    [Fact]
    public void PhysicalBenchQaCard_MarkupContainsDisabledStateAndTooltipForRemoteDisplay()
    {
        var cardPath = Path.Combine(FindRepoRoot(), "src", "RemotePCDiagnostics.UI", "Shared", "PhysicalBenchQaCard.razor");
        Assert.True(File.Exists(cardPath));
        var content = File.ReadAllText(cardPath);

        const string expectedTooltip = "Interactive tests must run locally on the physical machine";
        Assert.Contains("Pane.RemoteDisabledTooltip", content);
        Assert.Contains(expectedTooltip, RemotePCDiagnostics.UI.Localization.UiText.L("Pane.RemoteDisabledTooltip"));
        Assert.Contains("StartTestId=\"keyboard-capture-toggle\"", content);
        Assert.Contains("StartTestId=\"display-test-launch\"", content);
        Assert.Contains("StartDisabled=\"@Blocked\"", content);
        Assert.Contains("ReadyToStartAsync", content);

        // Overlay timing enforcement: mousemove must not prematurely show HUD
        Assert.DoesNotContain("@onmousemove=\"OnOverlayMouseMove\"", content);
        Assert.Contains("@onclick=\"OnOverlayClick\"", content);
        Assert.Contains("AutoLaunchDisplay", content);
    }

    [Fact]
    public void PhysicalBenchQaService_StateTransitions_SupportInteractiveBatchWorkflow()
    {
        var svc = new PhysicalBenchQaService();
        Assert.Equal(PhysicalCheckOutcome.NotRun, svc.Current.KeyboardOutcome);
        Assert.Equal(PhysicalCheckOutcome.NotRun, svc.Current.DisplayOutcome);

        var triggered = false;
        svc.Changed += () => triggered = true;

        svc.Update(s => s with { KeyboardOutcome = PhysicalCheckOutcome.Passed, UniqueKeysPressed = 84 });
        Assert.True(triggered);
        Assert.Equal(PhysicalCheckOutcome.Passed, svc.Current.KeyboardOutcome);
        Assert.Equal(84, svc.Current.UniqueKeysPressed);

        triggered = false;
        svc.Update(s => s with { KeyboardOutcome = PhysicalCheckOutcome.NotRun });
        Assert.True(triggered);
        Assert.Equal(PhysicalCheckOutcome.NotRun, svc.Current.KeyboardOutcome);

        svc.Update(s => s with { DisplayOutcome = PhysicalCheckOutcome.Passed, SolidColorsInspected = 6 });
        Assert.Equal(PhysicalCheckOutcome.Passed, svc.Current.DisplayOutcome);
        Assert.Equal(6, svc.Current.SolidColorsInspected);
    }

    [Fact]
    public void InteractiveTestsPage_MarkupContainsAllTestIds_AndRunsInCorrectSequence()
    {
        var pagePath = Path.Combine(FindRepoRoot(), "src", "RemotePCDiagnostics.UI", "Pages", "InteractiveTestsPage.razor");
        Assert.True(File.Exists(pagePath));
        var content = File.ReadAllText(pagePath);

        // A hidden/unavailable interactive test must not be counted or run from a stale selection.
        Assert.Contains("VisibleTestIds.Where(_selected.Contains)", content);
        Assert.Contains("foreach (var id in SelectedVisibleTestIds)", content);
        Assert.Contains("Diagnostics.RunAsync(ModuleSlugs.KeyboardTest, ct: ct)", content);
        Assert.Contains("Diagnostics.RunAsync(ModuleSlugs.DisplayTest, ct: ct)", content);
        Assert.Contains("AutoLaunchDisplay=\"_isBatchRunning\"", content);
    }

    [Fact]
    public void Guided_steps_show_the_bench_card_for_keyboard_and_display_and_Skip_for_the_others()
    {
        var guided = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "RemotePCDiagnostics.UI", "Shared", "QaGuidedStep.razor"));
        Assert.Contains("@if (waitingFor is \"keyboard\" or \"display\")", guided);
        Assert.Contains("data-testid=\"qa-guided-skip\"", guided);
        Assert.Contains("FilterSection=\"@waitingFor\"", guided);

        // dialogs.js provides the save and publish helpers the Service page uses.
        var js = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "RemotePCDiagnostics.UI", "wwwroot", "dialogs.js"));
        Assert.Contains("function saveAsFile(", js);
        Assert.Contains("function publishQaCertificate(", js);
        Assert.Contains("window.saveAsFile = saveAsFile", js);
    }

    private static string FindRepoRoot()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "RemotePCDiagnostics.sln")))
                return d.FullName;
        throw new DirectoryNotFoundException("Could not find RemotePCDiagnostics.sln above " + AppContext.BaseDirectory);
    }

    private sealed class FakeWebcamIo : IWebcamIo
    {
        public IReadOnlyList<WebcamDevice> ListDevices() => [new("cam1", "Test Cam", WebcamBus.BuiltIn)];
        public Task<WebcamCaptureResult> CaptureAsync(WebcamCaptureRequest req, CancellationToken ct) =>
            Task.FromResult(new WebcamCaptureResult(1280, 720, 30, "NV12", null));
        public bool IsCameraBlockedByPrivacy() => false;
    }
}
