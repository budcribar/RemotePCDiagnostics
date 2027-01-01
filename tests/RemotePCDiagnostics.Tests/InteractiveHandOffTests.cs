using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Audio;
using RemotePCDiagnostics.Core.Display;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Usb;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;

namespace RemotePCDiagnostics.Tests;

/// <summary>A technician starting an interactive test: control goes to the PC, stays until the person there has answered, then comes back.</summary>
public class InteractiveHandOffTests : BunitContext
{
    private const string Tech = "tech-1";

    private class Module(string name, Func<DiagnosticResult> run) : IDiagnosticModule
    {
        public string Name => name;
        public Guid Id => TestIds.For(name);
        public bool IncludeInRunAll => false;
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) => Task.FromResult(ModuleAvailability.Available);
        public Task<DiagnosticResult> RefreshAsync(IProgress<string>? p, CancellationToken ct = default) => Task.FromResult(run());
    }

    private sealed class Wifi() : Module(ModuleSlugs.WifiConnect, () => FakeModule.Ok(ModuleSlugs.WifiConnect)), IWifiConnectModule
    {
        public WifiConnectSettings Settings { get; } = new();
        public Task<WifiRadioReading> ScanAsync(CancellationToken ct) => Task.FromResult(new WifiRadioReading(
            [Network.WifiRadioTests.Adapter([new("Shop", "WPA2-Personal", -48, 90, 5180, HasProfile: true, Connected: true)])], AirplaneMode: false));
        public bool DropsSession(string interfaceId) => true;
    }

    private sealed class Io : IAudioIo
    {
        public int Played { get; private set; }
        public IReadOnlyList<AudioDevice> ListDevices() => [new("spk", "Speakers", AudioFlow.Output, AudioBus.Internal, true), new("mic", "Microphone", AudioFlow.Input, AudioBus.Internal, true)];
        public bool IsMicrophoneBlockedByPrivacy() => false;
        public Task<PlayCaptureResult> PlayAndCaptureAsync(PlayCaptureRequest r, CancellationToken ct) => throw new NotSupportedException();
        public Task<MonitorResult> MonitorAsync(MonitorRequest r, CancellationToken ct) => throw new NotSupportedException();
        public Task<int> PlayOnChannelAsync(PlayChannelRequest r, CancellationToken ct) { Played++; return Task.FromResult(2); }
        public Task<RecordResult> RecordAsync(RecordRequest r, CancellationToken ct) =>
            Task.FromResult(new RecordResult(Enumerable.Range(0, 48000).Select(i => (float)(0.1 * Math.Sin(i / 10.0))).ToArray(), 48000));
        public Task PlaySamplesAsync(PlaySamplesRequest r, CancellationToken ct) => Task.CompletedTask;
    }

    private (ResultStore Store, IRenderedComponent<InteractiveTestsPage> Page) Render(string test, params IDiagnosticModule[] modules)
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        JSInterop.Setup<string?>("rpdSession.handControlToLocal").SetResult(Tech);
        var store = new ResultStore();
        var diagnostics = new DiagnosticsService(store, modules);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);
        Services.AddSingleton(new ChecksScreenState(diagnostics, store));
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Remote));
        Services.AddSingleton(new AppServices(Remediation: new RemediationService(new SystemCommandRunner())));
        Services.GetRequiredService<NavigationManager>().NavigateTo("interactive?test=" + test);
        var page = Render<InteractiveTestsPage>();
        page.InvokeAsync(() => page.Instance.OnControlStateChanged(new InteractiveTestsPage.RemoteControlInfo { IsRemoteDisplay = true, HasRemoteSession = true, TechnicianHasControl = true }));
        return (store, page);
    }

    private int HandedOver => JSInterop.Invocations.Count(i => i.Identifier == "rpdSession.handControlToLocal");
    private int GivenBack => JSInterop.Invocations.Count(i => i.Identifier == "rpdSession.giveControlTo" && Equals(i.Arguments[0], Tech));

    private void ControlIsAtThePc(IRenderedComponent<InteractiveTestsPage> page)
    {
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='interactive-give-back']")));
        Assert.Equal((1, 0), (HandedOver, GivenBack));
    }

    private void ControlCameBack(IRenderedComponent<InteractiveTestsPage> page)
    {
        page.WaitForAssertion(() => Assert.Equal((1, 1), (HandedOver, GivenBack)));
        Assert.Empty(page.FindAll("[data-testid='interactive-give-back']"));
    }

    private static DiagnosticResult Waiting<T>(string slug, T report) => new DiagnosticResult<T>(slug, DiagnosticStatus.Warning, "Waiting", DateTimeOffset.Now, report);

    public static TheoryData<string, string, string> Questions => new()
    {
        { "soundcheck", "soundcheck-play-btn", "soundcheck-answer-both" },
        { "soundcheck", "soundcheck-play-btn", "soundcheck-fail" },
        { "mictospeaker", "mictospeaker-start-btn", "audio-heard" },
        { "usbports", "usbports-start-btn", "usbports-answer-yes" },
        { "displayoutputs", "displayoutputs-start-btn", "displayoutputs-answer-yes" },
    };

    private static Module Asking(string test) => test switch
    {
        "soundcheck" => new(ModuleSlugs.SoundCheck, () => Waiting(ModuleSlugs.SoundCheck, new SoundCheckReport("Speakers", 2, null))),
        "mictospeaker" => new(ModuleSlugs.MicToSpeaker, () => Waiting(ModuleSlugs.MicToSpeaker,
            new MicToSpeakerReport("Speakers", "Microphone", -10, -25, TimeSpan.FromSeconds(10), false, true, false, false, true, null, null))),
        "usbports" => new(ModuleSlugs.UsbPortCheck, () => UsbPortCheck.ToResult(new UsbPortCheckReport(
            [new(DateTimeOffset.Now, "USB\\1", "USB drive", "port1", "Left side", default, false, false, 0, null)], [], null, false))),
        _ => new(ModuleSlugs.DisplayOutputCheck, () => DisplayOutputCheck.ToResult(new DisplayOutputCheckReport(
            [new(DateTimeOffset.Now, "out1", "Monitor", "HDMI", "GPU", true, "1920 × 1080", 60, null, false)], [], false))),
    };

    [Theory]
    [MemberData(nameof(Questions))]
    public void Control_stays_at_the_pc_until_the_person_has_answered(string test, string start, string answer)
    {
        var (_, page) = Render(test, Asking(test));
        page.Press($"[data-testid='{start}']");
        page.WaitForAssertion(() => page.Find($"[data-testid='{answer}']"));
        ControlIsAtThePc(page);

        page.Press($"[data-testid='{answer}']");
        ControlCameBack(page);
    }

    [Fact]
    public void Leaving_a_test_that_waits_for_an_answer_gives_control_back()
    {
        var (_, page) = Render("soundcheck", Asking("soundcheck"));
        page.Press("[data-testid='soundcheck-play-btn']");
        page.WaitForAssertion(() => page.Find("[data-testid='soundcheck-answer-both']"));
        ControlIsAtThePc(page);

        page.Press("[data-testid='interactive-row-keyboard']");
        ControlCameBack(page);
    }

    [Fact]
    public void A_test_with_nothing_to_ask_gives_control_back_when_its_run_ends()
    {
        var (_, page) = Render("mictospeaker", new Module(ModuleSlugs.MicToSpeaker,
            () => new DiagnosticResult(ModuleSlugs.MicToSpeaker, DiagnosticStatus.Error, "Couldn't use the audio device", DateTimeOffset.Now)));
        page.Press("[data-testid='mictospeaker-start-btn']");
        ControlCameBack(page);
    }

    [Theory]
    [InlineData("audiodevices-play")]
    [InlineData("audiodevices-refresh")]
    public void Every_speaker_and_microphone_keeps_control_at_the_pc_until_each_device_is_tested(string first)
    {
        var io = new Io();
        var (_, page) = Render("audiodevices", new AudioDevicesModule(io));
        page.WaitForAssertion(() => page.Find("[data-testid='audiodevices-play']"));
        Assert.Equal(0, HandedOver); // opening the test only lists the devices

        page.Press($"[data-testid='{first}']");
        ControlIsAtThePc(page);
        if (first != "audiodevices-play")
        {
            Assert.Equal(0, io.Played);
            page.Press("[data-testid='audiodevices-play']");
        }
        page.WaitForAssertion(() => page.Find("[data-testid='audiodevices-answer-both']"));
        page.Press("[data-testid='audiodevices-answer-both']");
        page.WaitForAssertion(() => Assert.Equal("passed", page.Find("[data-device-id='spk']").GetAttribute("data-result")));
        ControlIsAtThePc(page);

        page.Press("[data-testid='audiodevices-record']");
        page.WaitForAssertion(() => Assert.Equal("passed", page.Find("[data-device-id='mic']").GetAttribute("data-result")));
        ControlCameBack(page);
    }

    [Fact]
    public void The_technician_can_start_the_wifi_test()
    {
        var wifi = new Wifi();
        var (store, page) = Render("wifi", wifi);
        page.WaitForAssertion(() => Assert.False(page.Find("[data-testid='wifi-start-btn']").HasAttribute("disabled")));
        Assert.Contains("person at the PC", page.Find("[data-testid='wifi-start-btn']").GetAttribute("title"));

        page.Press("[data-testid='wifi-start-btn']");
        page.WaitForAssertion(() => Assert.Equal(DiagnosticStatus.Ok, store.Get(ModuleSlugs.WifiConnect).Status));
        Assert.Equal("Shop", wifi.Settings.Ssid);
        ControlCameBack(page);
    }

    [Fact]
    public void The_display_tests_verdict_gives_control_back()
    {
        var (_, page) = Render("display");
        page.Press("[data-testid='display-blank-run']");
        ControlIsAtThePc(page);

        page.Press("[data-testid='display-pass']");
        ControlCameBack(page);
    }
}
