using System.Text.Json;
using AngleSharp.Dom;
using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Audio;
using RemotePCDiagnostics.Core.DeviceSensors;
using RemotePCDiagnostics.Core.Input;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Webcam;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.InteractiveTests;
using RemotePCDiagnostics.UI.Pages;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// Rules every interactive test keeps, checked on each test in <see cref="InteractiveTestSet"/>, so a new one is covered as soon as it is added.
/// A new test whose Start stays disabled without its module needs a stand-in in <see cref="Modules"/>.
/// </summary>
public class InteractiveTestSetTests
{
    private const string Tech = "tech-1";
    private const string HandOffHint = "person at the PC";

    private class Mod(string name, Action<string>? ran = null) : IDiagnosticModule
    {
        public string Name => name;
        public Guid Id => BuiltInModules.Find(name)?.Id ?? TestIds.For(name);
        public bool IncludeInRunAll => false;
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) => Task.FromResult(ModuleAvailability.Available);
        public Task<DiagnosticResult> RefreshAsync(IProgress<string>? p, CancellationToken ct = default)
        {
            ran?.Invoke(name);
            return Task.FromResult(FakeModule.Ok(name));
        }
    }

    private sealed class Wifi(Action<string>? ran) : Mod(ModuleSlugs.WifiConnect, ran), IWifiConnectModule
    {
        public WifiConnectSettings Settings { get; } = new();
        public Task<WifiRadioReading> ScanAsync(CancellationToken ct) => Task.FromResult(new WifiRadioReading(
            [Network.WifiRadioTests.Adapter([new("Shop", "WPA2-Personal", -48, 90, 5180, HasProfile: true, Connected: true),
                new("Guest", "WPA2-Personal", -58, 80, 5180, HasProfile: true, Connected: false)])], AirplaneMode: false));
        public bool DropsSession(string interfaceId) => false;
    }

    private sealed class Ethernet(Action<string>? ran) : Mod(ModuleSlugs.EthernetPort, ran), IEthernetPortModule
    {
        public EthernetPortSettings Settings { get; } = new();
        public Task<IReadOnlyList<EthernetPortChoice>> ListPortsAsync(CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<EthernetPortChoice>>([new("Ethernet", "I219", true), new("Ethernet 2", "I225", false)]);
        public bool DropsSession(string adapter) => false;
    }

    private sealed class UsbPorts(Action<string>? ran) : Mod(ModuleSlugs.UsbPortCheck, ran), Core.Usb.IUsbPortCheckModule
    {
        public Core.Usb.UsbPortCheckReport Live => Core.Usb.UsbPortCheckReport.Empty;
        public event EventHandler? Changed { add { } remove { } }
        public void Finish() { }
        public void Cancel() { }
    }

    private sealed class DisplayOutputs(Action<string>? ran) : Mod(ModuleSlugs.DisplayOutputCheck, ran), Core.Display.IDisplayOutputCheckModule
    {
        public Core.Display.DisplayOutputCheckReport Live => Core.Display.DisplayOutputCheckReport.Empty;
        public event EventHandler? Changed { add { } remove { } }
        public void Answer(string key, bool pictureAppeared) { }
        public void ReportNoSignal(string port) { }
        public void Finish() { }
        public void Cancel() { }
    }

    private sealed class Camera(Action<string>? ran) : Mod(ModuleSlugs.Webcam, ran), IWebcamTestModule
    {
        public string? DeviceId { get; set; }
        public TimeSpan Duration { get; set; } = TimeSpan.FromSeconds(5);
        public IReadOnlyList<WebcamDevice> Devices() => [new("cam1", "HP Camera", WebcamBus.BuiltIn), new("cam2", "USB Camera", WebcamBus.Usb)];
        public void Cancel() { }
        public Task<ModuleDetection> DetectAsync(CancellationToken ct) => Task.FromResult(ModuleDetection.For(Devices().Select(d => new ModuleInstance(InstanceKeys.From(d.Id), d.Label))));
        public Task<DiagnosticResult> RefreshAsync(ModuleInstance instance, IProgress<string>? progress, CancellationToken ct) => RefreshAsync(progress, ct);
    }

    private sealed class Io : IAudioIo
    {
        public IReadOnlyList<AudioDevice> ListDevices() => [new("spk", "Speakers", AudioFlow.Output, AudioBus.Internal, true), new("mic", "Microphone", AudioFlow.Input, AudioBus.Internal, true)];
        public bool IsMicrophoneBlockedByPrivacy() => false;
        public Task<PlayCaptureResult> PlayAndCaptureAsync(PlayCaptureRequest r, CancellationToken ct) => throw new NotSupportedException();
        public Task<MonitorResult> MonitorAsync(MonitorRequest r, CancellationToken ct) => throw new NotSupportedException();
        public Task<int> PlayOnChannelAsync(PlayChannelRequest r, CancellationToken ct) => Task.FromResult(2);
        public Task<RecordResult> RecordAsync(RecordRequest r, CancellationToken ct) => Task.FromResult(new RecordResult(new float[48000], 48000));
        public Task PlaySamplesAsync(PlaySamplesRequest r, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class Sensors : IDeviceSensorSource
    {
        public Task<DeviceSensorSnapshot> ReadAsync(CancellationToken ct = default) => Task.FromResult(new DeviceSensorSnapshot(
            [new("a", DeviceSensorTypes.Accelerometer3D, "Accelerometer", DeviceSensorStatus.Ready, Reading: new(0, 0, -1))]));
    }

    private static IDiagnosticModule[] Modules(Action<string>? ran)
    {
        var (drain, _, _, _) = BatteryDrainTests.Make(new BatteryDrainTests.FakeBattery());
        drain.ShutdownConfirmed = true;
        return [new Camera(ran), new Mod(ModuleSlugs.SpeakerToMic, ran), new Mod(ModuleSlugs.MicToSpeaker, ran), new Mod(ModuleSlugs.SoundCheck, ran), new Mod(ModuleSlugs.Sound),
            new Mod(ModuleSlugs.ChargerReplug, ran), drain, new Mod(ModuleSlugs.FingerprintReader, ran), new Wifi(ran), new Ethernet(ran), new UsbPorts(ran), new AudioDevicesModule(new Io()), new DisplayOutputs(ran)];
    }

    private sealed class Session : BunitContext
    {
        public Session(string link, bool technician, bool noAgent = false)
        {
            JSInterop.Mode = JSRuntimeMode.Loose;
            JSInterop.Setup<string?>("rpdSession.handControlToLocal").SetResult(Tech);
            Store = new ResultStore();
            var diagnostics = new DiagnosticsService(Store, Modules(slug => { lock (Runs) Runs.Add((slug, HandedOver)); }));
            Services.AddSingleton(Store);
            Services.AddSingleton(diagnostics);
            Services.AddSingleton(new ChecksScreenState(diagnostics, Store));
            Services.AddSingleton<ISessionContext>(new SessionContext(technician ? SessionMode.Remote : SessionMode.Local));
            var mouse = new FakePhysicalInput(new PointerDevice("USB\\1", "Mouse", PointerDeviceKind.Mouse));
            Services.AddSingleton(new AppServices(Remediation: new RemediationService(new SystemCommandRunner()), PhysicalInput: mouse,
                PointerTest: new PointerTestService(mouse), SensorTest: new DeviceSensorTestService(new Sensors(), autoPoll: false)));
            diagnostics.RedetectAsync().GetAwaiter().GetResult();
            Services.GetRequiredService<NavigationManager>().NavigateTo("interactive?test=" + link);
            Page = Render<InteractiveTestsPage>();
            if (technician)
                Page.InvokeAsync(() => Page.Instance.OnControlStateChanged(new InteractiveTestsPage.RemoteControlInfo { IsRemoteDisplay = true, HasRemoteSession = true, TechnicianHasControl = true }));
        }

        public ResultStore Store { get; }
        public IRenderedComponent<InteractiveTestsPage> Page { get; }
        /// <summary>Each run of a test's module, and how often control had been handed over by then.</summary>
        public List<(string Slug, int HandedOver)> Runs { get; } = [];
        public int HandedOver => JSInterop.Invocations.Count(i => i.Identifier == "rpdSession.handControlToLocal");
        public int GivenBack => JSInterop.Invocations.Count(i => i.Identifier == "rpdSession.giveControlTo" && Equals(i.Arguments[0], Tech));

        public IReadOnlyList<IElement> PaneButtons(bool starting) => Page.FindAll("[data-testid='interactive-detail'] button").Where(b =>
            !b.HasAttribute("disabled") && (b.GetAttribute("title") ?? "").Contains(HandOffHint) == starting).ToList();
        public void Press(bool starting, int index) => Page.InvokeAsync(() => PaneButtons(starting)[index].Click()).GetAwaiter().GetResult();
        public string OpenTest => JsonDocument.Parse(Page.Find("[data-testid='interactive-data']").GetAttribute("data-report")!).RootElement.GetProperty("selectedTestId").GetString()!;
    }

    private static InteractiveTestSet Tests()
    {
        var store = new ResultStore();
        return new InteractiveTestContext
        {
            Store = store, Diagnostics = new DiagnosticsService(store, []), App = new AppServices(), Session = new SessionContext(SessionMode.Local), Control = null!,
            InvokeAsync = run => run(), Redraw = () => { }, Show = _ => { }, PersonFinished = _ => { }, Hide = _ => { },
        }.Tests;
    }

    public static TheoryData<string> All => new(Tests().All.Select(t => t.Id));

    [Fact]
    public void Every_test_is_listed_once_with_a_pane_of_its_own_and_opens_from_its_id_or_its_module()
    {
        var tests = Tests();
        var written = typeof(InteractiveTest).Assembly.GetTypes().Where(t => !t.IsAbstract && t.IsSubclassOf(typeof(InteractiveTest)));
        Assert.Equal(written.Select(t => t.Name).Order(), tests.All.Select(t => t.GetType().Name).Order());
        Assert.Equal(tests.All.Count, tests.All.Select(t => t.Id).Distinct().Count());
        Assert.All(tests.All, t =>
        {
            Assert.True(t.Pane.IsSubclassOf(typeof(InteractiveTestPane<>).MakeGenericType(t.GetType())), $"{t.Id}: {t.Pane.Name} isn't an InteractiveTestPane<{t.GetType().Name}>");
            Assert.Same(t, tests.ForLink(t.Id.ToUpperInvariant()));
            Assert.Same(t, tests.ForLink(t.Slug));
        });
        Assert.Null(tests.ForLink("no-such-test"));
    }

    [Theory]
    [MemberData(nameof(All))]
    public void Every_start_button_hands_control_to_the_pc_and_it_comes_back(string test)
    {
        int buttons;
        using (var s = new Session(test, technician: true))
        {
            s.Page.WaitForAssertion(() => Assert.NotEmpty(s.PaneButtons(starting: true)));
            buttons = s.PaneButtons(starting: true).Count;
        }
        for (var i = 0; i < buttons; i++)
        {
            using var s = new Session(test, technician: true);
            s.Page.WaitForAssertion(() => Assert.Equal(buttons, s.PaneButtons(starting: true).Count));
            s.Press(starting: true, i);
            s.Page.WaitForAssertion(() => Assert.Equal(1, s.HandedOver));
            Assert.All(s.Runs, r => Assert.Equal(1, r.HandedOver)); // handed over before the test ran
            // Over by itself (nothing to ask), or still waiting for the person: opening another test ends it.
            if (s.GivenBack == 0 && test != "batterydrain") s.Page.Press($"[data-testid='interactive-row-{(test == "keyboard" ? "display" : "keyboard")}']");
            s.Page.WaitForAssertion(() => Assert.Equal((1, 1), (s.HandedOver, s.GivenBack)));
        }
    }

    [Theory]
    [MemberData(nameof(All))]
    public void No_other_button_starts_the_test_while_the_technician_has_control(string test)
    {
        int buttons;
        using (var s = Ready()) buttons = s.PaneButtons(starting: false).Count;
        for (var i = 0; i < buttons; i++)
        {
            using var s = Ready();
            s.Press(starting: false, i);
            Assert.All(s.Runs, r => Assert.Equal(1, r.HandedOver));
        }

        Session Ready() // the pane has read its devices, ports or networks
        {
            var s = new Session(test, technician: true);
            s.Page.WaitForAssertion(() => Assert.NotEmpty(s.PaneButtons(starting: true)));
            return s;
        }
    }

    [Fact]
    public void Notes_and_device_choices_survive_opening_another_test()
    {
        using var s = new Session("webcam", technician: false);
        void Type(string id, string text) => s.Page.InvokeAsync(() => s.Page.Find($"[data-testid='{id}']").Input(text)).GetAwaiter().GetResult();
        string? Picked(string id) => s.Page.Find($"[data-testid='{id}'] option[selected]").GetAttribute("value");
        void Open(string id) => s.Page.Press($"[data-testid='interactive-row-{id}']");

        s.Page.Set("[data-testid='webcam-device-select']", "cam2");
        s.Page.Set("[data-testid='webcam-duration-select']", "10");
        Type("webcam-notes", "scratched lens");
        Open("wifi");
        s.Page.WaitForAssertion(() => Assert.Equal("Shop", Picked("wifi-network-select")));
        s.Page.Set("[data-testid='wifi-network-select']", "Guest");
        Open("ethernet");
        s.Page.WaitForAssertion(() => Assert.Equal("Ethernet", Picked("ethernet-port-select")));
        s.Page.Set("[data-testid='ethernet-port-select']", "Ethernet 2");
        s.Page.Set("[data-testid='ethernet-mode-select']", "loopback");
        Open("soundcheck");
        Type("soundcheck-notes", "left is quiet");

        Open("webcam");
        Assert.Equal(("cam2", "10"), (Picked("webcam-device-select"), Picked("webcam-duration-select")));
        Assert.Equal("scratched lens", s.Page.Find("[data-testid='webcam-notes']").GetAttribute("value"));
        Open("wifi");
        Assert.Equal("Guest", Picked("wifi-network-select"));
        Open("ethernet");
        Assert.Equal(("Ethernet 2", "loopback"), (Picked("ethernet-port-select"), Picked("ethernet-mode-select")));
        Open("soundcheck");
        Assert.Equal("left is quiet", s.Page.Find("[data-testid='soundcheck-notes']").GetAttribute("value"));
    }

    [Fact]
    public void Run_selected_runs_the_ticked_tests_in_order_with_one_hand_off_and_never_the_battery_drain()
    {
        Assert.Equal(["keyboard", "display", "pointer", "webcam", "speakertomic", "mictospeaker", "soundcheck", "charger", "wifi", "ethernet", "usbports", "audiodevices", "displayoutputs",
            "devicesensors", "fingerprint"], Tests().RunOrder.Select(t => t.Id));

        using var s = new Session("keyboard", technician: true);
        string[] ticked = ["speakertomic", "charger", "wifi", "ethernet", "usbports", "fingerprint"];
        foreach (var id in Tests().RunOrder.Select(t => t.Id).Except(ticked)) s.Page.Press($"[data-testid='interactive-check-{id}']");
        Assert.Contains("6 of 15", s.Page.Find("[data-testid='interactive-selected-count']").TextContent);

        s.Page.Press("[data-testid='interactive-run-selected']");
        s.Page.WaitForAssertion(() => Assert.Equal((1, 1), (s.HandedOver, s.GivenBack)));
        Assert.Equal([ModuleSlugs.SpeakerToMic, ModuleSlugs.ChargerReplug, ModuleSlugs.WifiConnect, ModuleSlugs.EthernetPort, ModuleSlugs.UsbPortCheck, ModuleSlugs.FingerprintReader], s.Runs.Select(r => r.Slug));
        Assert.Equal("fingerprint", s.OpenTest);
        Assert.Equal(DiagnosticStatus.NotRun, s.Store.Get(ModuleSlugs.BatteryDrain).Status);
        Assert.True(s.Page.Find("[data-testid='interactive-check-batterydrain']").HasAttribute("disabled"));
    }

    [Fact]
    public void A_note_belongs_to_its_own_test()
    {
        using var s = new Session("speakertomic", technician: false);
        s.Page.InvokeAsync(() => s.Page.Find("[data-testid='speakertomic-notes']").Input("crackles")).GetAwaiter().GetResult();
        s.Page.Press("[data-testid='speakertomic-pass']");
        s.Page.WaitForAssertion(() => Assert.Equal("mictospeaker", s.OpenTest));
        Assert.Equal((DiagnosticStatus.Warning, "crackles"), (s.Store.Get(ModuleSlugs.SpeakerToMic).Status, s.Store.Get(ModuleSlugs.SpeakerToMic).Message));
        s.Page.Press("[data-testid='mictospeaker-pass']");
        Assert.Equal(DiagnosticStatus.Ok, s.Store.Get(ModuleSlugs.MicToSpeaker).Status);
    }

    /// <summary>The session script: each call to hand control over gets the next answer (null: control isn't with a technician).</summary>
    private sealed class Script(params string?[] answers) : Microsoft.JSInterop.IJSRuntime
    {
        private readonly Queue<string?> _answers = new(answers);
        public List<string> Calls { get; } = [];
        public ValueTask<T> InvokeAsync<T>(string identifier, object?[]? args) => InvokeAsync<T>(identifier, default, args);
        public ValueTask<T> InvokeAsync<T>(string identifier, CancellationToken ct, object?[]? args)
        {
            Calls.Add(identifier);
            return new(identifier == "rpdSession.handControlToLocal" ? (T)(object?)_answers.Dequeue()! : default!);
        }
        public int GivenBack => Calls.Count(c => c == "rpdSession.giveControlTo");
    }

    [Theory]
    [InlineData(null)] // control already reached the PC: nobody to hand over from
    [InlineData(Tech)] // still on its way, or the technician took it back at once: asked again
    public async Task A_late_control_update_during_Run_selected_neither_skips_the_test_nor_gives_control_back_early(string? second)
    {
        var script = new Script(Tech, second);
        var control = new ControlHandOff(script, () => Task.CompletedTask);
        control.Update(isRemoteDisplay: true, hasRemoteSession: true, technicianHasControl: true);
        Assert.True(await control.ToPersonAsync(ControlHandOff.RunSelected));
        control.Update(isRemoteDisplay: true, hasRemoteSession: true, technicianHasControl: true); // sent before the hand-off

        Assert.True(await control.ToPersonAsync("webcam"));
        Assert.True(control.AtThePc);
        await control.ReturnAsync("webcam");
        Assert.Equal(0, script.GivenBack);
        await control.ReturnAsync(ControlHandOff.RunSelected);
        Assert.Equal(1, script.GivenBack);
    }

    [Fact]
    public async Task A_technician_who_took_control_straight_back_hands_it_over_again_on_the_next_start()
    {
        var script = new Script(Tech, Tech);
        var control = new ControlHandOff(script, () => Task.CompletedTask);
        control.Update(true, true, true);
        await control.ToPersonAsync("webcam");
        control.Update(true, true, true); // the PC was never seen in control

        Assert.True(await control.ToPersonAsync("webcam"));
        Assert.Equal(2, script.Calls.Count(c => c == "rpdSession.handControlToLocal"));
    }

    [Theory]
    [InlineData("display")]
    [InlineData("keyboard")]
    [InlineData("webcam")]
    public void Verdict_buttons_only_highlight_the_selected_outcome(string testId)
    {
        using var s = new Session(testId, technician: false);

        void AssertButtons(bool passLit, bool failLit)
        {
            var pass = s.Page.Find($"[data-testid='{testId}-pass']");
            var fail = s.Page.Find($"[data-testid='{testId}-fail']");
            Assert.Equal(passLit, pass.ClassList.Contains("btn-primary"));
            Assert.Equal(passLit ? "true" : "false", pass.GetAttribute("aria-pressed"));
            Assert.Equal(failLit, fail.ClassList.Contains("btn-stop"));
            Assert.Equal(failLit ? "true" : "false", fail.GetAttribute("aria-pressed"));
        }

        // Neither Pass nor Fail is highlighted before the person chooses an outcome.
        AssertButtons(passLit: false, failLit: false);

        s.Page.Press($"[data-testid='{testId}-fail']");
        // Clicking Fail may advance to the next test; re-open this test to inspect its buttons.
        s.Page.Press($"[data-testid='interactive-row-{testId}']");
        AssertButtons(passLit: false, failLit: true);

        s.Page.Press($"[data-testid='{testId}-pass']");
        s.Page.Press($"[data-testid='interactive-row-{testId}']");
        AssertButtons(passLit: true, failLit: false);
    }
}
