using Bunit;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Audio;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Webcam;
using RemotePCDiagnostics.Modules.MicToSpeaker;
using RemotePCDiagnostics.Modules.SpeakerToMic;
using RemotePCDiagnostics.Modules.Webcam;

namespace RemotePCDiagnostics.Tests;

/// <summary>Unit tests covering branches in <see cref="SpeakerToMicModule"/>.</summary>
public sealed class SpeakerToMicModuleBranchTests
{
    private static readonly AudioDevice Speaker = new("spk-1", "Built-in Speaker", AudioFlow.Output, AudioBus.Internal, IsDefault: true);
    private static readonly AudioDevice Mic = new("mic-1", "Built-in Mic", AudioFlow.Input, AudioBus.Internal, IsDefault: true);

    private sealed class FakeAudioIo : IAudioIo
    {
        public IReadOnlyList<AudioDevice> DeviceList { get; set; } = [Speaker, Mic];
        public bool PrivacyBlocked { get; set; }
        public bool ThrowOnPrivacy { get; set; }
        public Func<PlayCaptureRequest, CancellationToken, Task<PlayCaptureResult>>? OnPlayCapture { get; set; }

        public IReadOnlyList<AudioDevice> ListDevices() => DeviceList;
        public bool IsMicrophoneBlockedByPrivacy() => ThrowOnPrivacy ? throw new InvalidOperationException("reg error") : PrivacyBlocked;
        public Task<PlayCaptureResult> PlayAndCaptureAsync(PlayCaptureRequest request, CancellationToken ct) =>
            OnPlayCapture is not null ? OnPlayCapture(request, ct) : Task.FromResult(new PlayCaptureResult([], 48000, null, 48000, true));
        public Task<MonitorResult> MonitorAsync(MonitorRequest request, CancellationToken ct) =>
            Task.FromResult(new MonitorResult(48000, true, false));
    }

    private sealed class FakeAudioStateSource(AudioState state) : IAudioStateSource
    {
        public Task<AudioState> ReadAsync(CancellationToken ct = default) => Task.FromResult(state);
    }

    private static float[] ToneSamples() => AudioMath.GenerateTone(SpeakerToMicModule.FrequencyHz, 48000, TimeSpan.FromMilliseconds(300));

    [Fact]
    public void Evaluate_covers_loopback_null_and_nonnull_privacy_and_raw_mic_notes()
    {
        var tone = ToneSamples();
        var silence = new float[4800];

        // Loopback non-null, raw mic applied, no note
        var pass = SpeakerToMicModule.Evaluate(new PlayCaptureResult(tone, 48000, tone, 48000, RawMicApplied: true, Note: null), "Out", "In", false, privacyDeny: false);
        Assert.Equal(AudioVerdict.Pass, pass.Verdict);
        Assert.NotNull(pass.Loopback);
        Assert.Null(pass.Notice);

        // Loopback null, raw mic applied, with note
        var withNote = SpeakerToMicModule.Evaluate(new PlayCaptureResult(tone, 48000, null, 48000, RawMicApplied: true, Note: "Custom note"), "Out", "In", true, privacyDeny: true);
        Assert.Equal(AudioVerdict.Pass, withNote.Verdict);
        Assert.Null(withNote.Loopback);
        Assert.Equal("Custom note", withNote.Notice);

        // Raw mic NOT applied, note null vs empty vs non-empty
        var noRaw = SpeakerToMicModule.Evaluate(new PlayCaptureResult(tone, 48000, tone, 48000, RawMicApplied: false, Note: null), "Out", "In", false, privacyDeny: false);
        Assert.Contains("Raw microphone mode isn't supported", noRaw.Notice);

        var noRawEmpty = SpeakerToMicModule.Evaluate(new PlayCaptureResult(tone, 48000, tone, 48000, RawMicApplied: false, Note: ""), "Out", "In", false, privacyDeny: false);
        Assert.Equal(noRaw.Notice, noRawEmpty.Notice);

        var noRawWithNote = SpeakerToMicModule.Evaluate(new PlayCaptureResult(tone, 48000, tone, 48000, RawMicApplied: false, Note: "Extra"), "Out", "In", false, privacyDeny: false);
        Assert.NotNull(noRawWithNote.Notice);
        Assert.EndsWith(" Extra", noRawWithNote.Notice);

        // privacyDeny && DigitalSilence => MicAccessDenied; privacyDeny false => NotHeardUnknownOutput
        var denied = SpeakerToMicModule.Evaluate(new PlayCaptureResult(silence, 48000, null, 48000, RawMicApplied: true), "Out", "In", false, privacyDeny: true);
        Assert.Equal(AudioVerdict.MicAccessDenied, denied.Verdict);

        var silentNoPrivacy = SpeakerToMicModule.Evaluate(new PlayCaptureResult(silence, 48000, null, 48000, RawMicApplied: true), "Out", "In", false, privacyDeny: false);
        Assert.Equal(AudioVerdict.NotHeardUnknownOutput, silentNoPrivacy.Verdict);
    }

    [Fact]
    public async Task RunCoreAsync_handles_missing_devices_both_output_only_and_input_only()
    {
        var io = new FakeAudioIo { DeviceList = [] };
        var mod = new SpeakerToMicModule(io);

        var bothMissing = await mod.RefreshAsync(null);
        var repBoth = Assert.IsType<SpeakerToMicReport>(bothMissing.Payload);
        Assert.Equal(AudioVerdict.NoDevice, repBoth.Verdict);
        Assert.Equal("No speaker and no microphone were found.", repBoth.Notice);

        io.DeviceList = [Mic];
        var outMissing = await mod.RefreshAsync(null);
        var repOut = Assert.IsType<SpeakerToMicReport>(outMissing.Payload);
        Assert.Equal(AudioVerdict.NoDevice, repOut.Verdict);
        Assert.Equal("No speaker / audio output was found.", repOut.Notice);

        io.DeviceList = [Speaker];
        var inMissing = await mod.RefreshAsync(null);
        var repIn = Assert.IsType<SpeakerToMicReport>(inMissing.Payload);
        Assert.Equal(AudioVerdict.NoDevice, repIn.Verdict);
        Assert.Equal("No microphone was found.", repIn.Notice);
    }

    [Fact]
    public async Task RunCoreAsync_handles_precheck_blocked_timeout_access_denied_and_errors()
    {
        // Pre-check blocked (disabled speaker)
        var disabledState = new AudioState(
            [new AudioEndpointInfo(Speaker.Id, Speaker.Name, AudioFlow.Output, AudioEndpointState.Disabled, AudioBus.Internal, "Speakers", "", [])],
            []);
        var blockedMod = new SpeakerToMicModule(new FakeAudioIo(), state: new FakeAudioStateSource(disabledState));
        var blockedRes = await blockedMod.RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Error, blockedRes.Status);
        Assert.Contains("is disabled", blockedRes.Message);
        Assert.Equal(AudioVerdict.NoOutput, Assert.IsType<SpeakerToMicReport>(blockedRes.Payload).Verdict);

        // Timeout (OperationCanceledException while outer token is not cancelled)
        var ioTimeout = new FakeAudioIo
        {
            ThrowOnPrivacy = true,
            OnPlayCapture = (_, _) => throw new OperationCanceledException("simulated timeout")
        };
        var timeoutRes = await new SpeakerToMicModule(ioTimeout).RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Error, timeoutRes.Status);
        Assert.Contains("didn't finish in time", timeoutRes.Message);
        Assert.Null(timeoutRes.Payload);

        // Access denied exception
        var ioDenied = new FakeAudioIo { OnPlayCapture = (_, _) => throw new AudioAccessDeniedException("denied") };
        var deniedRes = await new SpeakerToMicModule(ioDenied).RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Error, deniedRes.Status);
        Assert.Equal(AudioVerdicts.PrivacyMessage, deniedRes.Message);
        Assert.Equal(AudioVerdict.MicAccessDenied, Assert.IsType<SpeakerToMicReport>(deniedRes.Payload).Verdict);

        // Non-access-denied exception when privacy is blocked => treated as MicAccessDenied
        var ioPrivacyFail = new FakeAudioIo
        {
            PrivacyBlocked = true,
            OnPlayCapture = (_, _) => throw new AudioDeviceException("cannot open")
        };
        var privRes = await new SpeakerToMicModule(ioPrivacyFail).RefreshAsync(null);
        Assert.Equal(AudioVerdicts.PrivacyMessage, privRes.Message);
        Assert.Equal(AudioVerdict.MicAccessDenied, Assert.IsType<SpeakerToMicReport>(privRes.Payload).Verdict);

        // Non-access-denied exception when privacy is NOT blocked => NoOutput
        var ioDevFail = new FakeAudioIo
        {
            PrivacyBlocked = false,
            OnPlayCapture = (_, _) => throw new AudioDeviceException("unplugged")
        };
        var devRes = await new SpeakerToMicModule(ioDevFail).RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Error, devRes.Status);
        Assert.Contains("unplugged", devRes.Message);
        Assert.Equal(AudioVerdict.NoOutput, Assert.IsType<SpeakerToMicReport>(devRes.Payload).Verdict);
    }

    [Fact]
    public async Task RunCoreAsync_succeeds_with_and_without_loopback()
    {
        var tone = ToneSamples();
        var io = new FakeAudioIo
        {
            OnPlayCapture = (_, _) => Task.FromResult(new PlayCaptureResult(tone, 48000, tone, 48000, true, "ok"))
        };
        var mod = new SpeakerToMicModule(io);
        var r1 = await mod.RefreshAsync(new Progress<string>(_ => { }));
        Assert.Equal(DiagnosticStatus.Ok, r1.Status);
        Assert.NotNull(Assert.IsType<SpeakerToMicReport>(r1.Payload).Loopback);

        io.OnPlayCapture = (_, _) => Task.FromResult(new PlayCaptureResult(tone, 48000, null, 48000, false));
        var r2 = await mod.RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Ok, r2.Status);
        Assert.Null(Assert.IsType<SpeakerToMicReport>(r2.Payload).Loopback);
    }
}

/// <summary>bUnit tests for <see cref="SpeakerToMicPage"/>.</summary>
public sealed class SpeakerToMicPageTests : BunitContext
{
    private sealed class FakeAudioIo : IAudioIo
    {
        public IReadOnlyList<AudioDevice> DeviceList { get; set; } =
        [
            new("spk-1", "Realtek Speaker", AudioFlow.Output, AudioBus.Internal, true),
            new("spk-2", "USB Headset", AudioFlow.Output, AudioBus.Usb, false),
            new("mic-1", "Realtek Mic", AudioFlow.Input, AudioBus.Internal, true),
            new("mic-2", "USB Mic", AudioFlow.Input, AudioBus.Usb, false),
        ];

        public IReadOnlyList<AudioDevice> ListDevices() => DeviceList;
        public bool IsMicrophoneBlockedByPrivacy() => false;
        public Task<PlayCaptureResult> PlayAndCaptureAsync(PlayCaptureRequest request, CancellationToken ct) =>
            Task.FromResult(new PlayCaptureResult(AudioMath.GenerateTone(1000, 48000, TimeSpan.FromMilliseconds(200)), 48000, null, 48000, true));
        public Task<MonitorResult> MonitorAsync(MonitorRequest request, CancellationToken ct) =>
            Task.FromResult(new MonitorResult(48000, true, false));
    }

    private (ResultStore Store, SpeakerToMicModule Module, FakeAudioIo Io, IRenderedComponent<SpeakerToMicPage> Cut) RenderPage(bool withModule = true)
    {
        var io = new FakeAudioIo();
        var module = new SpeakerToMicModule(io);
        var store = new ResultStore();
        var diagnostics = new DiagnosticsService(store, withModule ? [module] : []);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);
        var cut = Render<SpeakerToMicPage>(p =>
        {
            if (withModule) p.Add(x => x.DiagnosticModule, module);
        });
        return (store, module, io, cut);
    }

    [Fact]
    public void Renders_missing_message_when_module_is_null()
    {
        var (_, _, _, cut) = RenderPage(withModule: false);
        Assert.Contains("isn't available", cut.Find("[data-testid='area-missing']").TextContent);
    }

    [Fact]
    public void Renders_not_run_running_and_error_without_report_states()
    {
        var (store, module, _, cut) = RenderPage();

        // NotRun
        Assert.Equal("Start", cut.Find("[data-testid='s2m-start']").TextContent.Trim());
        Assert.Contains("Not run. Press Start to begin.", cut.Find("[data-testid='s2m-status']").TextContent);
        Assert.Empty(cut.FindAll("[data-testid='s2m-run-progress']"));

        // Running
        store.Set(new DiagnosticResult(module.Name, DiagnosticStatus.Running, "Running", DateTimeOffset.Now));
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='s2m-cancel']")));
        Assert.Contains("is-running", cut.Find("[data-testid='s2m-status']").GetAttribute("class"));
        Assert.Contains("Playing the test tone and listening", cut.Find("[data-testid='s2m-status']").TextContent);
        Assert.NotNull(cut.Find("[data-testid='running-badge']"));
        Assert.NotNull(cut.Find("[data-testid='s2m-run-progress']"));
        cut.Press("[data-testid='s2m-cancel']");

        // Error without report
        store.Set(new DiagnosticResult(module.Name, DiagnosticStatus.Error, "Timed out", DateTimeOffset.Now));
        cut.WaitForAssertion(() => Assert.Contains("error-text", cut.Find("[data-testid='s2m-status']").GetAttribute("class")));
        Assert.Equal("Run again", cut.Find("[data-testid='s2m-start']").TextContent.Trim());
        Assert.Empty(cut.FindAll("[data-testid='s2m-table']"));
    }

    [Fact]
    public void Renders_report_cards_table_notice_offer_halfduplex_and_hidden_verdicts()
    {
        var (store, module, _, cut) = RenderPage();

        // Full duplex, raw mic true, loopback detected & clipped, mic not detected, notice + OfferHalfDuplex
        var loop = new ToneMeasurement(-0.05, -3.0, -3.0, -60.0, 57.0, ToneDetected: true, Clipped: true, DigitalSilence: false);
        var mic = new ToneMeasurement(-70.0, -80.0, -90.0, -80.0, -10.0, ToneDetected: false, Clipped: false, DigitalSilence: false);
        var rep = new SpeakerToMicReport(AudioVerdict.Feedback, "Speaker A", "Mic A", mic, loop, 1000, HalfDuplex: false, RawMic: true, Notice: "Driver note");
        store.Set(new DiagnosticResult<SpeakerToMicReport>(module.Name, DiagnosticStatus.Warning, "Feedback", DateTimeOffset.Now, rep));

        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='s2m-table']")));
        Assert.Equal("Driver note", cut.Find("[data-testid='s2m-notice']").TextContent);
        Assert.NotNull(cut.Find("[data-testid='s2m-offer-halfduplex']"));
        Assert.Contains("Tone found", cut.Find("[data-testid='s2m-card-loopback']").TextContent);
        Assert.Contains("distorted", cut.Find("[data-testid='s2m-card-loopback']").TextContent);
        Assert.Contains("No tone", cut.Find("[data-testid='s2m-card-mic']").TextContent);
        Assert.Contains(RemotePCDiagnostics.UI.Localization.UiText.L("Mod2.SpeakerToMic.ModeFullDuplex"), cut.Find("[data-testid='s2m-table']").TextContent);
        Assert.Contains("Yes", cut.Find("[data-testid='s2m-table']").TextContent);

        // Clicking "Run again in half-duplex" enables HalfDuplex on settings and runs the module
        cut.Press("[data-testid='s2m-offer-halfduplex'] button");
        Assert.True(module.Settings.HalfDuplex);
        cut.WaitForAssertion(() => Assert.Equal(DiagnosticStatus.Ok, store.Get(module.Name).Status));

        // Half-duplex true, raw mic false, loopback null, mic detected & not clipped
        var micOk = new ToneMeasurement(-12.0, -15.0, -15.0, -60.0, 45.0, ToneDetected: true, Clipped: false, DigitalSilence: false);
        var repHalf = new SpeakerToMicReport(AudioVerdict.Pass, "Speaker A", "Mic A", micOk, null, 1000, HalfDuplex: true, RawMic: false, Notice: null);
        store.Set(new DiagnosticResult<SpeakerToMicReport>(module.Name, DiagnosticStatus.Ok, "Passed", DateTimeOffset.Now, repHalf));

        cut.WaitForAssertion(() => Assert.Contains(RemotePCDiagnostics.UI.Localization.UiText.L("Mod2.SpeakerToMic.ModeHalfDuplex"), cut.Find("[data-testid='s2m-table']").TextContent));
        Assert.Empty(cut.FindAll("[data-testid='s2m-notice']"));
        Assert.Empty(cut.FindAll("[data-testid='s2m-offer-halfduplex']"));
        Assert.Contains("Not available", cut.Find("[data-testid='s2m-card-loopback']").TextContent);
        Assert.Contains("Tone found", cut.Find("[data-testid='s2m-card-mic']").TextContent);
        Assert.DoesNotContain("clipping", cut.Find("[data-testid='s2m-card-mic']").TextContent);
        Assert.Contains("Not supported by this driver", cut.Find("[data-testid='s2m-table']").TextContent);

        // NoDevice hides cards & table
        var repNoDev = repHalf with { Verdict = AudioVerdict.NoDevice };
        store.Set(new DiagnosticResult<SpeakerToMicReport>(module.Name, DiagnosticStatus.Warning, "No device", DateTimeOffset.Now, repNoDev));
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='s2m-table']")));

        // MicAccessDenied hides cards & table
        var repDenied = repHalf with { Verdict = AudioVerdict.MicAccessDenied };
        store.Set(new DiagnosticResult<SpeakerToMicReport>(module.Name, DiagnosticStatus.Error, "Denied", DateTimeOffset.Now, repDenied));
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='s2m-table']")));
    }

    [Fact]
    public void Device_selectors_halfduplex_toggle_and_refresh_update_module_settings()
    {
        var (_, module, io, cut) = RenderPage();

        cut.Set("[data-testid='s2m-output']", "spk-2");
        Assert.Equal("spk-2", module.Settings.OutputId);
        cut.Set("[data-testid='s2m-output']", "");
        Assert.Null(module.Settings.OutputId);

        cut.Set("[data-testid='s2m-input']", "mic-2");
        Assert.Equal("mic-2", module.Settings.InputId);

        cut.Set("[data-testid='s2m-halfduplex']", true);
        Assert.True(module.Settings.HalfDuplex);
        cut.Set("[data-testid='s2m-halfduplex']", false);
        Assert.False(module.Settings.HalfDuplex);

        io.DeviceList = [];
        cut.Press("[data-testid='s2m-refresh-devices']");
        Assert.Contains("None found", cut.Find("[data-testid='s2m-output']").TextContent);
    }
}

/// <summary>Unit tests covering branches in <see cref="WebcamTestModule"/>.</summary>
public sealed class WebcamModuleBranchTests
{
    private const int W = 32, H = 18;
    private static readonly WebcamDevice ColorCam = new("cam-1", "HP Wide Vision FHD Camera", WebcamBus.BuiltIn);
    private static readonly WebcamDevice IrCam = new(WebcamDevice.InfraredPrefix + "ir-1", "HP IR Camera", WebcamBus.BuiltIn, WebcamKind.Infrared);

    private static byte[] BrightFrame(int seed)
    {
        var rnd = new Random(seed);
        var b = new byte[W * H];
        for (var i = 0; i < b.Length; i++) b[i] = (byte)Math.Clamp(110 + (i % W) * 60 / W + rnd.Next(-4, 5), 0, 255);
        return b;
    }

    private sealed class FakeWebcamIo : IWebcamIo
    {
        public IReadOnlyList<WebcamDevice> DeviceList { get; set; } = [ColorCam, IrCam];
        public bool ThrowOnList { get; set; }
        public bool PrivacyBlocked { get; set; }
        public bool ThrowOnPrivacy { get; set; }
        public Func<WebcamCaptureRequest, CancellationToken, Task<WebcamCaptureResult>>? OnCapture { get; set; }

        public IReadOnlyList<WebcamDevice> ListDevices() => ThrowOnList ? throw new InvalidOperationException("enum failed") : DeviceList;
        public bool IsCameraBlockedByPrivacy() => ThrowOnPrivacy ? throw new InvalidOperationException("reg failed") : PrivacyBlocked;
        public Task<WebcamCaptureResult> CaptureAsync(WebcamCaptureRequest request, CancellationToken ct) =>
            OnCapture is not null ? OnCapture(request, ct) : Task.FromResult(new WebcamCaptureResult(1280, 720, 30, "NV12"));
    }

    private sealed class FakeRegistry(bool fail = false) : IRegistrySource
    {
        public Task<WmiQueryResult> ReadAsync(RegistryRead read, CancellationToken ct = default)
        {
            if (fail) throw new InvalidOperationException("registry denied");
            IReadOnlyList<WmiRow> rows = read.Path.EndsWith("NonPackaged", StringComparison.Ordinal)
                ? [WmiRow.From(new Dictionary<string, object?> { [RegistryRead.KeyColumn] = @"C:#Apps#Teams.exe", ["LastUsedTimeStart"] = 10L, ["LastUsedTimeStop"] = 0L })]
                : [];
            return Task.FromResult(new WmiQueryResult(read.Location, read.Describe(), rows));
        }
    }

    [Fact]
    public void ClampDuration_Devices_exception_and_DetectAsync_cover_all_branches()
    {
        Assert.Equal(WebcamTestModule.DefaultDuration, WebcamTestModule.ClampDuration(TimeSpan.Zero));
        Assert.Equal(WebcamTestModule.DefaultDuration, WebcamTestModule.ClampDuration(TimeSpan.FromSeconds(-3)));
        Assert.Equal(WebcamTestModule.MaxDuration, WebcamTestModule.ClampDuration(TimeSpan.FromSeconds(99)));
        Assert.Equal(TimeSpan.FromSeconds(10), WebcamTestModule.ClampDuration(TimeSpan.FromSeconds(10)));

        var io = new FakeWebcamIo { ThrowOnList = true };
        var mod = new WebcamTestModule(io);
        Assert.Empty(mod.Devices());
    }

    [Fact]
    public async Task DetectAsync_returns_not_applicable_when_empty_and_instances_when_present()
    {
        var io = new FakeWebcamIo { DeviceList = [] };
        var mod = new WebcamTestModule(io);
        var none = await mod.DetectAsync();
        Assert.False(none.Applies);

        io.DeviceList = [ColorCam, IrCam];
        var found = await mod.DetectAsync();
        Assert.True(found.Applies);
        Assert.Equal(2, found.Instances.Count);
    }

    [Fact]
    public void Evaluate_covers_privacy_override_and_empty_vs_nonempty_formats()
    {
        var capNoFormats = new WebcamCaptureResult(1280, 720, 30, "NV12");
        var noFrames = WebcamStats.Empty;
        var allBlack = new WebcamStats(30, TimeSpan.FromSeconds(1), 30, 2, 1, BlackFraction: 1.0, 0, 0, 0, 0, TimeSpan.Zero, 0);
        var goodStats = new WebcamStats(90, TimeSpan.FromSeconds(3), 30, 120, 40, 0, 0, 0, 20, 0, TimeSpan.FromMilliseconds(33), 0);

        // privacyDeny overrides NoFrames and AllBlack to AccessDenied, but not Pass
        Assert.Equal(WebcamVerdict.AccessDenied, WebcamTestModule.Evaluate(noFrames, ColorCam, capNoFormats, TimeSpan.FromSeconds(3), privacyDeny: true).Verdict);
        Assert.Equal(WebcamVerdict.AccessDenied, WebcamTestModule.Evaluate(allBlack, ColorCam, capNoFormats, TimeSpan.FromSeconds(3), privacyDeny: true).Verdict);
        Assert.Equal(WebcamVerdict.Pass, WebcamTestModule.Evaluate(goodStats, ColorCam, capNoFormats, TimeSpan.FromSeconds(3), privacyDeny: true).Verdict);
        Assert.Equal(WebcamVerdict.NoFrames, WebcamTestModule.Evaluate(noFrames, ColorCam, capNoFormats, TimeSpan.FromSeconds(3), privacyDeny: false).Verdict);
        Assert.Null(WebcamTestModule.Evaluate(goodStats, ColorCam, capNoFormats, TimeSpan.FromSeconds(3), privacyDeny: false).Capability);

        // Non-empty formats populate Capability (FHD camera with only 640x480 => FewerFormats)
        var capWithFormats = new WebcamCaptureResult(640, 480, 30, "YUY2") { Formats = [new(640, 480, 30, "YUY2")] };
        var rep = WebcamTestModule.Evaluate(goodStats, ColorCam, capWithFormats, TimeSpan.FromSeconds(3), privacyDeny: false);
        Assert.NotNull(rep.Capability);
        Assert.Equal(WebcamVerdict.FewerFormats, rep.Verdict);
    }

    [Fact]
    public async Task RunCoreAsync_covers_no_device_color_ir_timeout_busy_and_shared_note_holders()
    {
        // No device
        var emptyMod = new WebcamTestModule(new FakeWebcamIo { DeviceList = [] });
        var noDev = await emptyMod.RefreshAsync(null);
        Assert.Equal(WebcamVerdict.NoDevice, Assert.IsType<WebcamReport>(noDev.Payload).Verdict);

        // Color camera with shared-mode Note => reads Holders from registry
        var ioColor = new FakeWebcamIo
        {
            ThrowOnPrivacy = true,
            OnCapture = (r, _) =>
            {
                for (var i = 0; i < 60; i++) r.OnFrame(new WebcamFrame(W, H, BrightFrame(i), TimeSpan.FromSeconds(i / 30.0)));
                return Task.FromResult(new WebcamCaptureResult(1280, 720, 30, "NV12", Note: "Shared mode"));
            }
        };
        var colorMod = new WebcamTestModule(ioColor, registry: new FakeRegistry()) { Duration = TimeSpan.FromSeconds(2) };
        var colorRes = await colorMod.RefreshAsync(null);
        var colorRep = Assert.IsType<WebcamReport>(colorRes.Payload);
        Assert.Equal(WebcamVerdict.Pass, colorRep.Verdict);
        Assert.Equal("Shared mode", colorRep.Notice);
        Assert.Single(colorRep.Holders);
        Assert.Equal("Teams.exe", colorRep.Holders[0].App);

        // IR camera via RefreshAsync(ModuleInstance, ...)
        var ioIr = new FakeWebcamIo
        {
            OnCapture = (r, _) =>
            {
                for (var i = 0; i < 14; i++) r.OnFrame(new WebcamFrame(W, H, BrightFrame(i), TimeSpan.FromSeconds(i / 7.0)));
                return Task.FromResult(new WebcamCaptureResult(340, 340, 7, "L8"));
            }
        };
        var irMod = new WebcamTestModule(ioIr) { Duration = TimeSpan.FromSeconds(2) };
        var irRes = await irMod.RefreshAsync(WebcamTestModule.InstanceOf(IrCam), null);
        var irRep = Assert.IsType<WebcamReport>(irRes.Payload);
        Assert.Equal(WebcamKind.Infrared, irRep.Kind);
        Assert.Equal(WebcamVerdict.Pass, irRep.Verdict);

        // Timeout
        var ioTimeout = new FakeWebcamIo { OnCapture = (_, _) => throw new OperationCanceledException("timed out") };
        var timeoutRes = await new WebcamTestModule(ioTimeout).RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Error, timeoutRes.Status);
        Assert.Contains("didn't finish in time", timeoutRes.Message);

        // Busy exception with holders from registry
        var ioBusy = new FakeWebcamIo { OnCapture = (_, _) => throw new WebcamBusyException("in use") };
        var busyRes = await new WebcamTestModule(ioBusy, registry: new FakeRegistry()).RefreshAsync(null);
        var busyRep = Assert.IsType<WebcamReport>(busyRes.Payload);
        Assert.Equal(WebcamVerdict.Busy, busyRep.Verdict);
        Assert.Single(busyRep.Holders);

        // Busy exception when registry fails => empty holders (swallowed)
        var busyRegFail = await new WebcamTestModule(ioBusy, registry: new FakeRegistry(fail: true)).RefreshAsync(null);
        Assert.Empty(Assert.IsType<WebcamReport>(busyRegFail.Payload).Holders);

        // Non-busy exception => DeviceError, empty holders
        var ioErr = new FakeWebcamIo { OnCapture = (_, _) => throw new WebcamDeviceException("unplugged") };
        var errRes = await new WebcamTestModule(ioErr, registry: new FakeRegistry()).RefreshAsync(null);
        var errRep = Assert.IsType<WebcamReport>(errRes.Payload);
        Assert.Equal(WebcamVerdict.DeviceError, errRep.Verdict);
        Assert.Empty(errRep.Holders);
    }
}

/// <summary>bUnit tests for <see cref="WebcamTestPage"/>.</summary>
public sealed class WebcamTestPageTests : BunitContext
{
    private static readonly WebcamDevice BuiltInCam = new("cam-1", "Integrated Camera", WebcamBus.BuiltIn);
    private static readonly WebcamDevice UsbCam = new("cam-2", "Logitech USB Cam", WebcamBus.Usb);

    private sealed class FakeWebcamIo(IReadOnlyList<WebcamDevice> devices) : IWebcamIo
    {
        public IReadOnlyList<WebcamDevice> DeviceList { get; set; } = devices;
        public IReadOnlyList<WebcamDevice> ListDevices() => DeviceList;
        public bool IsCameraBlockedByPrivacy() => false;
        public Task<WebcamCaptureResult> CaptureAsync(WebcamCaptureRequest request, CancellationToken ct) =>
            Task.FromResult(new WebcamCaptureResult(1280, 720, 30, "NV12"));
    }

    private (ResultStore Store, DiagnosticsService Diagnostics, WebcamTestModule Module, FakeWebcamIo Io, IRenderedComponent<WebcamTestPage> Cut)
        RenderPage(IReadOnlyList<WebcamDevice>? devices = null, bool withModule = true)
    {
        var io = new FakeWebcamIo(devices ?? [BuiltInCam, UsbCam]);
        var module = new WebcamTestModule(io);
        var store = new ResultStore();
        var diagnostics = new DiagnosticsService(store, withModule ? [module] : []);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);
        var cut = Render<WebcamTestPage>(p =>
        {
            if (withModule) p.Add(x => x.DiagnosticModule, module);
        });
        return (store, diagnostics, module, io, cut);
    }

    [Fact]
    public void Renders_missing_message_when_module_is_null()
    {
        var (_, _, _, _, cut) = RenderPage(withModule: false);
        Assert.Contains("isn't available", cut.Find("[data-testid='area-missing']").TextContent);
    }

    [Fact]
    public async Task Renders_zero_devices_and_starts_module_run()
    {
        var (storeEmpty, _, modEmpty, _, cutEmpty) = RenderPage(devices: []);
        cutEmpty.WaitForAssertion(() => Assert.Contains("None found", cutEmpty.Find("[data-testid='cam-device']").TextContent));
        await cutEmpty.InvokeAsync(() => cutEmpty.Find("[data-testid='cam-start']").Click());
        cutEmpty.WaitForAssertion(() => Assert.NotNull(storeEmpty.Get(modEmpty.Name)));
    }

    [Fact]
    public async Task Renders_multiple_devices_with_controls()
    {
        var (_, _, module, io, cut) = RenderPage(devices: [BuiltInCam, UsbCam]);
        var options = cut.FindAll("[data-testid='cam-device'] option").Select(o => o.TextContent.Trim()).ToList();
        Assert.Equal([BuiltInCam.Label, UsbCam.Label], options);

        await cut.InvokeAsync(() => cut.Find("[data-testid='cam-device']").Change("cam-2"));
        cut.WaitForAssertion(() => Assert.Equal("cam-2", module.DeviceId));
        await cut.InvokeAsync(() => cut.Find("[data-testid='cam-device']").Change(""));
        cut.WaitForAssertion(() => Assert.Null(module.DeviceId));

        await cut.InvokeAsync(() => cut.Find("[data-testid='cam-duration']").Change("10"));
        cut.WaitForAssertion(() => Assert.Equal(TimeSpan.FromSeconds(10), module.Duration));

        io.DeviceList = [BuiltInCam];
        await cut.InvokeAsync(() => cut.Find("[data-testid='cam-refresh-devices']").ClickAsync(new()));
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[data-testid='cam-device'] option")));
    }

    [Fact]
    public void Renders_running_error_and_completed_reports_with_bus_format_fps_notice_and_details()
    {
        var (store, _, module, _, cut) = RenderPage();

        // Running
        store.Set(new DiagnosticResult(module.Name, DiagnosticStatus.Running, "Running", DateTimeOffset.Now));
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='cam-cancel']")));
        Assert.Contains("Capturing from the camera", cut.Find("[data-testid='cam-status']").TextContent);
        Assert.NotNull(cut.Find("[data-testid='running-badge']"));
        Assert.NotNull(cut.Find("[data-testid='cam-run-progress']"));
        cut.Press("[data-testid='cam-cancel']");

        // Error without report
        store.Set(new DiagnosticResult(module.Name, DiagnosticStatus.Error, "Timed out", DateTimeOffset.Now));
        cut.WaitForAssertion(() => Assert.Contains("error-text", cut.Find("[data-testid='cam-status']").GetAttribute("class")));
        Assert.Equal("Run again", cut.Find("[data-testid='cam-start']").TextContent.Trim());

        // InstanceResults on module with no instance result for selected camera => NotRun
        store.Set(new DiagnosticResult(module.Name, DiagnosticStatus.Ok, "All passed", DateTimeOffset.Now, new InstanceResults([])));
        cut.WaitForAssertion(() => Assert.Contains("Not run. Press Start to begin.", cut.Find("[data-testid='cam-status']").TextContent));

        // BuiltIn + Format + RequestedFps > 0 + Notice + WebcamReportDetails answer
        var stats = new WebcamStats(150, TimeSpan.FromSeconds(5), 30, 128, 42.5, 0, 0, 0, 18.4, 0, TimeSpan.FromMilliseconds(33), 0);
        var builtInRep = new WebcamReport(WebcamVerdict.Pass, BuiltInCam.Name, WebcamBus.BuiltIn, 1280, 720, 30, "NV12", TimeSpan.FromSeconds(5), stats, "Shared preview") { PreviewShown = true };
        var key1 = WebcamTestModule.InstanceOf(BuiltInCam).Key;
        var inst1 = new DiagnosticResult<WebcamReport>(module.Name, DiagnosticStatus.Ok, "Passed", DateTimeOffset.Now, builtInRep)
        {
            InstanceKey = key1,
            InstanceLabel = BuiltInCam.Label,
        };
        store.Set(inst1);
        store.Set(new DiagnosticResult(module.Name, DiagnosticStatus.Ok, "Passed", DateTimeOffset.Now, new InstanceResults([inst1])));

        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='cam-table']")));
        Assert.Equal("Shared preview", cut.Find("[data-testid='cam-notice']").TextContent);
        var tableText = cut.Find("[data-testid='cam-table']").TextContent;
        Assert.Contains("(built-in)", tableText);
        Assert.Contains("(NV12)", tableText);
        Assert.Contains("30 fps requested", tableText);

        // Answer "Do you see yourself?" via WebcamReportDetails
        cut.Press("[data-testid='cam-sees-yes']");
        cut.WaitForAssertion(() => Assert.Equal("true", cut.Find("[data-testid='cam-sees-yes']").GetAttribute("data-selected")));
        Assert.True(Assert.IsType<WebcamReport>(store.GetInstance(module.Name, key1)!.Payload).PersonSawPicture);

        // Usb bus, Format null, RequestedFps 0, Notice null
        var usbRep = new WebcamReport(WebcamVerdict.Pass, UsbCam.Name, WebcamBus.Usb, 640, 480, 0, null, TimeSpan.FromSeconds(5), stats, null);
        store.Set(new DiagnosticResult<WebcamReport>(module.Name, DiagnosticStatus.Ok, "Passed", DateTimeOffset.Now, usbRep));
        store.Set(new DiagnosticResult<WebcamReport>(module.Name, DiagnosticStatus.Ok, "Passed", DateTimeOffset.Now, usbRep) { InstanceKey = key1, InstanceLabel = UsbCam.Label });
        store.Touch(module.Name);
        cut.WaitForAssertion(() => Assert.Contains("(USB)", cut.Find("[data-testid='cam-table']").TextContent));
        Assert.DoesNotContain("fps requested", cut.Find("[data-testid='cam-table']").TextContent);
        Assert.Empty(cut.FindAll("[data-testid='cam-notice']"));

        // Unknown bus
        var unkRep = usbRep with { Bus = WebcamBus.Unknown };
        store.Set(new DiagnosticResult<WebcamReport>(module.Name, DiagnosticStatus.Ok, "Passed", DateTimeOffset.Now, unkRep) { InstanceKey = key1, InstanceLabel = "Generic Cam" });
        store.Touch(module.Name);
        cut.WaitForAssertion(() => Assert.DoesNotContain("(USB)", cut.Find("[data-testid='cam-table']").TextContent));
        Assert.DoesNotContain("(built-in)", cut.Find("[data-testid='cam-table']").TextContent);
    }
}

/// <summary>Unit tests covering branches in <see cref="MicToSpeakerModule"/>.</summary>
public sealed class MicToSpeakerModuleBranchTests
{
    private static readonly AudioDevice Speaker = new("spk-1", "Speaker", AudioFlow.Output, AudioBus.Internal, true);
    private static readonly AudioDevice Mic = new("mic-1", "Microphone", AudioFlow.Input, AudioBus.Internal, true);

    private sealed class FakeAudioIo : IAudioIo
    {
        public IReadOnlyList<AudioDevice> DeviceList { get; set; } = [Speaker, Mic];
        public bool PrivacyBlocked { get; set; }
        public bool ThrowOnPrivacy { get; set; }
        public Func<MonitorRequest, CancellationToken, Task<MonitorResult>>? OnMonitor { get; set; }

        public IReadOnlyList<AudioDevice> ListDevices() => DeviceList;
        public bool IsMicrophoneBlockedByPrivacy() => ThrowOnPrivacy ? throw new InvalidOperationException("reg error") : PrivacyBlocked;
        public Task<PlayCaptureResult> PlayAndCaptureAsync(PlayCaptureRequest request, CancellationToken ct) =>
            Task.FromResult(new PlayCaptureResult([], 48000, null, 48000, true));
        public Task<MonitorResult> MonitorAsync(MonitorRequest request, CancellationToken ct) =>
            OnMonitor is not null ? OnMonitor(request, ct) : Task.FromResult(new MonitorResult(48000, true, false));
    }

    private sealed class FakeAudioStateSource(AudioState state) : IAudioStateSource
    {
        public Task<AudioState> ReadAsync(CancellationToken ct = default) => Task.FromResult(state);
    }

    private static float[] SpeechBlock()
    {
        var b = new float[2400];
        b[0] = 0.3f; // loud peak (-10.5 dBFS), low RMS (-44 dBFS) => heard, not tonal, not loud sustained
        return b;
    }

    private static float[] HowlBlock()
    {
        // 0.33s > 250ms at 48 kHz with amplitude 0.95 (> -3 dBFS) => triggers HowlAction.Stop
        var b = new float[16000];
        Array.Fill(b, 0.95f);
        return b;
    }

    [Fact]
    public void Evaluate_covers_null_ctl_privacy_silence_and_heard_audio()
    {
        var res = new MonitorResult(48000, RawMicApplied: true, StoppedEarly: false, Note: "Note A");

        // ctl null + privacy false
        var noCtl = MicToSpeakerModule.Evaluate(null, "Out", "In", TimeSpan.FromSeconds(5), false, res, privacyDeny: false);
        Assert.Equal(AudioMath.SilenceDbfs, noCtl.MicPeakDbfs);
        Assert.False(noCtl.MicHeardSomething);
        Assert.Equal("Note A", noCtl.Notice);

        // ctl null + privacy true => PrivacyMessage
        var noCtlPriv = MicToSpeakerModule.Evaluate(null, "Out", "In", TimeSpan.FromSeconds(5), false, res, privacyDeny: true);
        Assert.Equal(AudioVerdicts.PrivacyMessage, noCtlPriv.Notice);

        // ctl with heard speech + privacy true => NOT overridden to PrivacyMessage
        var ctl = new MonitorController(48000, AudioMath.MaxMonitorGain);
        ctl.Process(SpeechBlock());
        var heard = MicToSpeakerModule.Evaluate(ctl, "Out", "In", TimeSpan.FromSeconds(5), true, res, privacyDeny: true);
        Assert.True(heard.MicHeardSomething);
        Assert.Equal("Note A", heard.Notice);
        Assert.False(heard.FeedbackDetected);
    }

    [Fact]
    public void ToResult_covers_all_six_switch_arms_and_Confirm_covers_all_guards()
    {
        var mod = new MicToSpeakerModule(new FakeAudioIo());
        var baseRep = new MicToSpeakerReport("Out", "In", -10, -25, TimeSpan.FromSeconds(10), false, true,
            FeedbackDetected: false, GainReduced: false, MicHeardSomething: true, HeardByListener: null, Notice: null);

        // 1. PrivacyMessage
        var r1 = mod.ToResult(baseRep with { Notice = AudioVerdicts.PrivacyMessage });
        Assert.Equal(DiagnosticStatus.Error, r1.Status);
        Assert.Equal(AudioVerdicts.PrivacyMessage, r1.Message);

        // 2. FeedbackDetected
        var r2 = mod.ToResult(baseRep with { FeedbackDetected = true });
        Assert.Equal(DiagnosticStatus.Warning, r2.Status);
        Assert.Equal(AudioVerdicts.MessageOf(AudioVerdict.Feedback), r2.Message);

        // 3. MicHeardSomething == false
        var r3 = mod.ToResult(baseRep with { MicHeardSomething = false });
        Assert.Equal(DiagnosticStatus.Error, r3.Status);
        Assert.Contains("picked up no sound", r3.Message);

        // 4. HeardByListener == true
        var r4 = mod.ToResult(baseRep with { HeardByListener = true });
        Assert.Equal(DiagnosticStatus.Ok, r4.Status);
        Assert.Contains("Passed", r4.Message);

        // 5. HeardByListener == false
        var r5 = mod.ToResult(baseRep with { HeardByListener = false });
        Assert.Equal(DiagnosticStatus.Error, r5.Status);
        Assert.Contains("wasn't heard", r5.Message);

        // 6. HeardByListener == null (default)
        var r6 = mod.ToResult(baseRep);
        Assert.Equal(DiagnosticStatus.Warning, r6.Status);
        Assert.Contains("Did you hear it", r6.Message);

        // Confirm guards: wrong payload, feedback, silent
        Assert.Null(mod.Confirm(new DiagnosticResult(mod.Name, DiagnosticStatus.Ok, "x", DateTimeOffset.Now, "wrong"), true));
        Assert.Null(mod.Confirm(r2, true));
        Assert.Null(mod.Confirm(r3, true));

        // Confirm valid: updates HeardByListener and raises Updated
        DiagnosticResult? raised = null;
        mod.Updated += (_, x) => raised = x;

        var cTrue = mod.Confirm(r6, true);
        Assert.NotNull(cTrue);
        Assert.Equal(DiagnosticStatus.Ok, cTrue.Status);
        Assert.True(Assert.IsType<MicToSpeakerReport>(cTrue.Payload).HeardByListener);
        Assert.Same(cTrue, raised);

        var cFalse = mod.Confirm(r6, false);
        Assert.NotNull(cFalse);
        Assert.Equal(DiagnosticStatus.Error, cFalse.Status);
        Assert.False(Assert.IsType<MicToSpeakerReport>(cFalse.Payload).HeardByListener);
    }

    [Fact]
    public async Task RunCoreAsync_handles_missing_devices_duration_clamping_precheck_and_errors()
    {
        var io = new FakeAudioIo { DeviceList = [] };
        var mod = new MicToSpeakerModule(io) { Duration = TimeSpan.Zero };

        // Both missing + duration <= 0 clamped to DefaultDuration
        var both = await mod.RefreshAsync(null);
        var repBoth = Assert.IsType<MicToSpeakerReport>(both.Payload);
        Assert.Equal(MicToSpeakerModule.DefaultDuration, repBoth.Duration);
        Assert.Equal("No speaker and no microphone were found.", repBoth.Notice);

        // Output missing + duration > 2 min clamped to 2 min
        io.DeviceList = [Mic];
        mod.Duration = TimeSpan.FromMinutes(5);
        var noOut = await mod.RefreshAsync(null);
        var repOut = Assert.IsType<MicToSpeakerReport>(noOut.Payload);
        Assert.Equal(TimeSpan.FromMinutes(2), repOut.Duration);
        Assert.Equal("No speaker / audio output was found.", repOut.Notice);

        // Input missing
        io.DeviceList = [Speaker];
        mod.Duration = TimeSpan.FromSeconds(15);
        var noIn = await mod.RefreshAsync(null);
        Assert.Equal("No microphone was found.", Assert.IsType<MicToSpeakerReport>(noIn.Payload).Notice);

        // PreCheck blocked
        var disabled = new AudioState(
            [new AudioEndpointInfo(Mic.Id, Mic.Name, AudioFlow.Input, AudioEndpointState.Disabled, AudioBus.Internal, "Microphone", "", [])],
            []);
        var preRes = await new MicToSpeakerModule(new FakeAudioIo(), state: new FakeAudioStateSource(disabled)).RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Error, preRes.Status);
        Assert.Contains("is disabled", preRes.Message);

        // Timeout
        var ioTimeout = new FakeAudioIo { ThrowOnPrivacy = true, OnMonitor = (_, _) => throw new OperationCanceledException("timeout") };
        var timeRes = await new MicToSpeakerModule(ioTimeout).RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Error, timeRes.Status);
        Assert.Contains("didn't finish in time", timeRes.Message);

        // Access denied
        var ioDenied = new FakeAudioIo { OnMonitor = (_, _) => throw new AudioAccessDeniedException("denied") };
        var denRes = await new MicToSpeakerModule(ioDenied).RefreshAsync(null);
        Assert.Equal(AudioVerdicts.PrivacyMessage, denRes.Message);

        // Generic error without privacy
        var ioErr = new FakeAudioIo { OnMonitor = (_, _) => throw new AudioDeviceException("broken") };
        var errRes = await new MicToSpeakerModule(ioErr).RefreshAsync(null);
        Assert.Contains("broken", errRes.Message);
    }

    [Fact]
    public async Task RunCoreAsync_retries_half_duplex_on_feedback_and_handles_retry_outcomes()
    {
        var calls = 0;
        var io = new FakeAudioIo
        {
            OnMonitor = (req, _) =>
            {
                calls++;
                if (calls == 1)
                {
                    Assert.False(req.HalfDuplex);
                    req.ProcessBlock(HowlBlock(), 48000);
                    return Task.FromResult(new MonitorResult(48000, true, StoppedEarly: true));
                }
                Assert.True(req.HalfDuplex);
                req.ProcessBlock(SpeechBlock(), 48000);
                return Task.FromResult(new MonitorResult(48000, true, StoppedEarly: false, Note: "Extra note"));
            }
        };

        var mod = new MicToSpeakerModule(io);
        var res = await mod.RefreshAsync(new Progress<string>(_ => { }));
        var rep = Assert.IsType<MicToSpeakerReport>(res.Payload);
        Assert.Equal(2, calls);
        Assert.True(rep.HalfDuplex);
        Assert.Contains(MicToSpeakerModule.FeedbackRetriedNotice, rep.Notice);
        Assert.Contains("Extra note", rep.Notice);

        // Retry times out
        calls = 0;
        io.OnMonitor = (req, _) =>
        {
            calls++;
            if (calls == 1) { req.ProcessBlock(HowlBlock(), 48000); return Task.FromResult(new MonitorResult(48000, true, true)); }
            throw new OperationCanceledException("retry timeout");
        };
        var retryTimeout = await mod.RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Error, retryTimeout.Status);
        Assert.Contains("didn't finish in time", retryTimeout.Message);

        // Retry throws device error
        calls = 0;
        io.OnMonitor = (req, _) =>
        {
            calls++;
            if (calls == 1) { req.ProcessBlock(HowlBlock(), 48000); return Task.FromResult(new MonitorResult(48000, true, true)); }
            throw new AudioDeviceException("retry failed");
        };
        var retryErr = await mod.RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Error, retryErr.Status);
        Assert.Contains("retry failed", retryErr.Message);
    }
}

/// <summary>bUnit tests for <see cref="MicToSpeakerPage"/>.</summary>
public sealed class MicToSpeakerPageTests : BunitContext
{
    private sealed class FakeAudioIo : IAudioIo
    {
        public IReadOnlyList<AudioDevice> DeviceList { get; set; } =
        [
            new("spk-1", "Speaker 1", AudioFlow.Output, AudioBus.Internal, true),
            new("spk-2", "Speaker 2", AudioFlow.Output, AudioBus.Usb, false),
            new("mic-1", "Mic 1", AudioFlow.Input, AudioBus.Internal, true),
            new("mic-2", "Mic 2", AudioFlow.Input, AudioBus.Usb, false),
        ];

        public IReadOnlyList<AudioDevice> ListDevices() => DeviceList;
        public bool IsMicrophoneBlockedByPrivacy() => false;
        public Task<PlayCaptureResult> PlayAndCaptureAsync(PlayCaptureRequest request, CancellationToken ct) =>
            Task.FromResult(new PlayCaptureResult([], 48000, null, 48000, true));
        public Task<MonitorResult> MonitorAsync(MonitorRequest request, CancellationToken ct) =>
            Task.FromResult(new MonitorResult(48000, true, false));
    }

    private (ResultStore Store, MicToSpeakerModule Module, FakeAudioIo Io, IRenderedComponent<MicToSpeakerPage> Cut) RenderPage(bool withModule = true)
    {
        var io = new FakeAudioIo();
        var module = new MicToSpeakerModule(io);
        var store = new ResultStore();
        var diagnostics = new DiagnosticsService(store, withModule ? [module] : []);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);
        var cut = Render<MicToSpeakerPage>(p =>
        {
            if (withModule) p.Add(x => x.DiagnosticModule, module);
        });
        return (store, module, io, cut);
    }

    [Fact]
    public void Renders_missing_message_when_module_is_null()
    {
        var (_, _, _, cut) = RenderPage(withModule: false);
        Assert.Contains("isn't available", cut.Find("[data-testid='area-missing']").TextContent);
    }

    [Fact]
    public void Renders_not_run_running_full_and_half_duplex_and_error_without_report()
    {
        var (store, module, _, cut) = RenderPage();

        // NotRun
        Assert.Equal("Start", cut.Find("[data-testid='m2s-start']").TextContent.Trim());
        Assert.Contains("Not run. Press Start to begin.", cut.Find("[data-testid='m2s-status']").TextContent);

        // Running in full duplex
        module.Settings.HalfDuplex = false;
        store.Set(new DiagnosticResult(module.Name, DiagnosticStatus.Running, "Running", DateTimeOffset.Now));
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='m2s-cancel']")));
        Assert.Contains("Playing the microphone through the speaker", cut.Find("[data-testid='m2s-status']").TextContent);
        Assert.Contains("Monitoring microphone", cut.Find("[data-testid='m2s-live-progress']").TextContent);
        Assert.NotNull(cut.Find("[data-testid='running-badge']"));

        // Running in half-duplex
        module.Settings.HalfDuplex = true;
        store.Touch(module.Name);
        cut.WaitForAssertion(() => Assert.Contains("Recording, then playing it back", cut.Find("[data-testid='m2s-status']").TextContent));
        Assert.Contains("Recording, then playing back", cut.Find("[data-testid='m2s-live-progress']").TextContent);
        cut.Press("[data-testid='m2s-cancel']");

        // Error without report
        store.Set(new DiagnosticResult(module.Name, DiagnosticStatus.Error, "Timed out", DateTimeOffset.Now));
        cut.WaitForAssertion(() => Assert.Contains("error-text", cut.Find("[data-testid='m2s-status']").GetAttribute("class")));
        Assert.Equal("Run again", cut.Find("[data-testid='m2s-start']").TextContent.Trim());
    }

    [Fact]
    public void Renders_notice_offer_halfduplex_level_card_variants_and_confirmation_buttons()
    {
        var (store, module, _, cut) = RenderPage();

        // Feedback detected + HalfDuplex false => Notice + OfferHalfDuplex + Feedback text + no confirm buttons
        var fbRep = new MicToSpeakerReport("Speaker 1", "Mic 1", -2, -10, TimeSpan.FromSeconds(10), HalfDuplex: false, RawMic: true,
            FeedbackDetected: true, GainReduced: false, MicHeardSomething: true, HeardByListener: null, Notice: "Feedback note");
        store.Set(module.ToResult(fbRep));
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='m2s-offer-halfduplex']")));
        Assert.Equal("Feedback note", cut.Find("[data-testid='m2s-notice']").TextContent);
        Assert.Contains("Stopped: feedback detected", cut.Find("[data-testid='m2s-card-level']").TextContent);
        Assert.Empty(cut.FindAll("[data-testid='m2s-heard']"));

        // Clicking OfferHalfDuplex button sets HalfDuplex = true and runs the module
        cut.Press("[data-testid='m2s-offer-halfduplex'] button");
        Assert.True(module.Settings.HalfDuplex);
        cut.WaitForAssertion(() => Assert.Equal(DiagnosticStatus.Error, store.Get(module.Name).Status));

        // GainReduced true + MicHeardSomething true + no feedback => shows ducked text and confirm buttons
        var duckRep = fbRep with { FeedbackDetected = false, GainReduced = true, HalfDuplex = true, Notice = null };
        store.Set(module.ToResult(duckRep));
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='m2s-heard']")));
        Assert.Contains("Volume was turned down automatically", cut.Find("[data-testid='m2s-card-level']").TextContent);

        // Click "I heard it" -> confirms true, button gets class "on"
        cut.Press("[data-testid='m2s-heard']");
        cut.WaitForAssertion(() => Assert.Equal("on", cut.Find("[data-testid='m2s-heard']").GetAttribute("class")));
        Assert.Equal(DiagnosticStatus.Ok, store.Get(module.Name).Status);

        // Click "I didn't hear it" -> confirms false, button gets class "on"
        cut.Press("[data-testid='m2s-not-heard']");
        cut.WaitForAssertion(() => Assert.Equal("on", cut.Find("[data-testid='m2s-not-heard']").GetAttribute("class")));
        Assert.Equal(DiagnosticStatus.Error, store.Get(module.Name).Status);

        // MicHeardSomething false => Error card, no confirm buttons
        var silentRep = duckRep with { MicHeardSomething = false, GainReduced = false, HeardByListener = null };
        store.Set(module.ToResult(silentRep));
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='m2s-heard']")));
        Assert.NotNull(cut.Find("[data-testid='m2s-card-level']"));

        // PrivacyMessage hides level card
        var privRep = silentRep with { Notice = AudioVerdicts.PrivacyMessage };
        store.Set(module.ToResult(privRep));
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='m2s-card-level']")));
    }

    [Fact]
    public void Controls_update_settings_duration_and_refresh_devices()
    {
        var (_, module, io, cut) = RenderPage();

        cut.Set("[data-testid='m2s-output']", "spk-2");
        Assert.Equal("spk-2", module.Settings.OutputId);

        cut.Set("[data-testid='m2s-input']", "mic-2");
        Assert.Equal("mic-2", module.Settings.InputId);

        cut.Set("[data-testid='m2s-duration']", "20");
        Assert.Equal(TimeSpan.FromSeconds(20), module.Duration);

        cut.Set("[data-testid='m2s-halfduplex']", true);
        Assert.True(module.Settings.HalfDuplex);

        io.DeviceList = [];
        cut.Press("[data-testid='m2s-refresh-devices']");
        Assert.Contains("None found", cut.Find("[data-testid='m2s-input']").TextContent);
    }
}
