using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Webcam;
using RemotePCDiagnostics.Core.Logging;

namespace RemotePCDiagnostics.Tests;

public class WebcamTests
{
    private const int W = 32, H = 18;

    /// <summary>Synthetic frame: gradient + per-frame noise (live scene) or fixed pixels.</summary>
    private static byte[] Scene(int seed, int baseLevel = 100, int noise = 4, int span = 80)
    {
        var rnd = new Random(seed);
        var b = new byte[W * H];
        for (var y = 0; y < H; y++)
            for (var x = 0; x < W; x++)
                b[y * W + x] = (byte)Math.Clamp(baseLevel + x * span / W + (noise > 0 ? rnd.Next(-noise, noise + 1) : 0), 0, 255);
        return b;
    }

    private static WebcamStats Run(int frames, double fps, Func<int, byte[]> frame, Func<int, double>? time = null)
    {
        var a = new WebcamAnalyzer(30);
        for (var i = 0; i < frames; i++) a.Add(new WebcamFrame(W, H, frame(i), TimeSpan.FromSeconds(time?.Invoke(i) ?? i / fps)));
        return a.Result(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void Live_scene_passes()
    {
        var s = Run(150, 30, i => Scene(i));
        Assert.Equal(150, s.Frames);
        Assert.InRange(s.Fps, 29.5, 30.5);
        Assert.Equal(0, s.FrozenFraction);
        Assert.Equal(0, s.BlackFraction);
        Assert.Equal(0, s.Stalls);
        Assert.InRange(s.MeanBrightness, 130, 150);
        Assert.True(s.MeanContrast > 10);
        Assert.True(s.Sharpness > 0);
        Assert.Equal(WebcamVerdict.Pass, WebcamVerdicts.Decide(s));
    }

    [Fact]
    public void Black_frames_are_flagged_with_shutter_hint()
    {
        var s = Run(150, 30, i => Scene(i, baseLevel: 2, noise: 2, span: 0));
        Assert.True(s.BlackFraction > 0.99);
        var v = WebcamVerdicts.Decide(s);
        Assert.Equal(WebcamVerdict.AllBlack, v);
        Assert.Equal(DiagnosticStatus.Warning, WebcamVerdicts.StatusOf(v));
        Assert.Contains("privacy shutter", WebcamVerdicts.MessageOf(v));
    }

    [Fact]
    public void Identical_frames_are_frozen()
    {
        var still = Scene(7);
        var s = Run(150, 30, _ => still);
        Assert.Equal(1, s.FrozenFraction);
        Assert.Equal(WebcamVerdict.Frozen, WebcamVerdicts.Decide(s));
        Assert.Equal(DiagnosticStatus.Error, WebcamVerdicts.StatusOf(WebcamVerdict.Frozen));
    }

    [Fact]
    public void Low_fps_and_stalls_and_drops_are_detected()
    {
        Assert.Equal(WebcamVerdict.LowFps, WebcamVerdicts.Decide(Run(25, 5, i => Scene(i))));
        // 30 fps with a 1.5 s hole in the middle.
        var s = Run(120, 30, i => Scene(i), i => i / 30.0 + (i >= 60 ? 1.5 : 0));
        Assert.Equal(1, s.Stalls);
        Assert.True(s.LongestGap > TimeSpan.FromSeconds(1.4));
        Assert.InRange(s.EstimatedDropped, 40, 50);
        Assert.Equal(WebcamVerdict.Stalled, WebcamVerdicts.Decide(s));
    }

    [Fact]
    public void Overexposed_and_dark_are_warnings()
    {
        var over = Run(60, 30, i => Scene(i, baseLevel: 252, noise: 1, span: 0));
        Assert.Equal(WebcamVerdict.Overexposed, WebcamVerdicts.Decide(over));
        var dark = Run(60, 30, i => Scene(i, baseLevel: 15, noise: 8, span: 20));
        Assert.Equal(WebcamVerdict.Dark, WebcamVerdicts.Decide(dark));
        Assert.Equal(DiagnosticStatus.Warning, WebcamVerdicts.StatusOf(WebcamVerdict.Dark));
    }

    [Fact]
    public void No_frames_fails()
    {
        var s = new WebcamAnalyzer(30).Result(TimeSpan.FromSeconds(5));
        Assert.Equal(WebcamVerdict.NoFrames, WebcamVerdicts.Decide(s));
        Assert.Equal(DiagnosticStatus.Error, WebcamVerdicts.StatusOf(WebcamVerdict.NoFrames));
    }

    [Fact]
    public void Exceptions_map_to_clear_verdicts()
    {
        Assert.Equal(WebcamVerdict.AccessDenied, WebcamVerdicts.FromException(new UnauthorizedAccessException(), false));
        Assert.Equal(WebcamVerdict.AccessDenied, WebcamVerdicts.FromException(new WebcamAccessDeniedException("x"), false));
        Assert.Equal(WebcamVerdict.AccessDenied, WebcamVerdicts.FromException(new Exception("x"), true));
        Assert.Equal(WebcamVerdict.Busy, WebcamVerdicts.FromException(new WebcamBusyException("x"), false));
        Assert.Equal(WebcamVerdict.Busy, WebcamVerdicts.FromException(new Exception("x") { HResult = unchecked((int)0xC00DABE5) }, false));
        Assert.Equal(WebcamVerdict.DeviceError, WebcamVerdicts.FromException(new WebcamDeviceException("x"), false));
        Assert.StartsWith("Camera access is blocked", WebcamVerdicts.MessageOf(WebcamVerdict.AccessDenied));
    }

    [Fact]
    public void Luma_downsample_is_bounded_and_correct()
    {
        int w = 1280, h = 720;
        var bgra = new byte[w * h * 4];
        for (var i = 0; i < bgra.Length; i += 4) { bgra[i] = 255; bgra[i + 1] = 255; bgra[i + 2] = 255; bgra[i + 3] = 255; }
        var dest = new byte[WebcamMath.ThumbWidth * WebcamMath.ThumbHeight(w, h)];
        var (tw, th) = WebcamMath.LumaFromBgra(bgra, w, h, w * 4, dest);
        Assert.Equal((160, 90), (tw, th));
        Assert.All(dest, v => Assert.InRange(v, 254, 255));
        Assert.Equal(WebcamBus.Usb, WebcamDevice.GuessBus(@"\\?\USB#VID_046D&PID_085B", false));
        Assert.Equal(WebcamBus.BuiltIn, WebcamDevice.GuessBus("x", true));
    }

    private const string PhoneId = @"\\?\SWD#VCAMDEVAPI#2BF55FD44246C055EE8C15AA26E2701E516C2A4ACAEC9EBA213584B4632EA46E#{65e8773d-8f56-11d0-a3b9-00a0c9223196}\global";

    private sealed class ListIo(params WebcamDevice[] devices) : IWebcamIo
    {
        public List<string> Opened { get; } = [];
        public IReadOnlyList<WebcamDevice> ListDevices() => devices;
        public bool IsCameraBlockedByPrivacy() => false;
        public Task<WebcamCaptureResult> CaptureAsync(WebcamCaptureRequest r, CancellationToken ct)
        {
            Opened.Add(r.DeviceId);
            return Task.FromResult(new WebcamCaptureResult(640, 480, 30, "YUY2"));
        }
    }

    [Fact]
    public async Task A_phone_or_app_camera_is_not_listed_or_opened()
    {
        var real = new WebcamDevice(@"\\?\DISPLAY#QCOM_AVStream_8380#3&5c2cba&0&UID32768#{65e8773d-8f56-11d0-a3b9-00a0c9223196}\front", "HP 5MP Camera", WebcamBus.BuiltIn);
        var io = new ListIo(real, new WebcamDevice(PhoneId, "bud's S24+ (Windows Virtual Camera)", WebcamBus.Unknown),
            new WebcamDevice(WebcamDevice.InfraredPrefix + PhoneId, "Virtual IR", WebcamBus.Unknown, WebcamKind.Infrared));
        var module = new WebcamTestModule(io) { DeviceId = PhoneId }; // picked before this version

        Assert.Equal([real], module.Devices());
        Assert.Equal("HP 5MP Camera (built-in)", Assert.Single((await module.DetectAsync(TestContext.Current.CancellationToken)).Instances).Label);
        await module.RefreshAsync(null, TestContext.Current.CancellationToken);
        Assert.Equal([real.Id], io.Opened);
    }

    [Fact]
    public async Task A_pc_with_only_virtual_cameras_does_not_show_the_test()
    {
        var module = new WebcamTestModule(new ListIo(new WebcamDevice(PhoneId, "Phone", WebcamBus.Unknown)));
        Assert.Equal("No camera found", (await module.DetectAsync(TestContext.Current.CancellationToken)).NotApplicableReason);
    }

    private sealed class FakeIo(Func<WebcamCaptureRequest, CancellationToken, Task<WebcamCaptureResult>> capture, bool privacy = false) : IWebcamIo
    {
        public WebcamCaptureRequest? Seen;
        public IReadOnlyList<WebcamDevice> ListDevices() => [new("cam1", "Integrated Camera", WebcamBus.BuiltIn), new("cam2", "USB Cam", WebcamBus.Usb)];
        public bool IsCameraBlockedByPrivacy() => privacy;
        public Task<WebcamCaptureResult> CaptureAsync(WebcamCaptureRequest r, CancellationToken ct) { Seen = r; return capture(r, ct); }
    }

    private static Task<WebcamCaptureResult> Feed(WebcamCaptureRequest r, Func<int, byte[]> frame, int n = 90)
    {
        for (var i = 0; i < n; i++) r.OnFrame(new WebcamFrame(W, H, frame(i), TimeSpan.FromSeconds(i / 30.0)));
        return Task.FromResult(new WebcamCaptureResult(1280, 720, 30, "NV12"));
    }

    [Fact]
    public async Task Module_passes_with_fake_camera_and_caps_request()
    {
        var io = new FakeIo((r, _) => Feed(r, i => Scene(i)));
        var m = new WebcamTestModule(io) { Duration = TimeSpan.FromMinutes(10), DeviceId = "cam2" };
        var res = await m.RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Ok, res.Status);
        Assert.Equal("cam2", io.Seen!.DeviceId);
        Assert.Equal(WebcamTestModule.MaxDuration, io.Seen.Duration);
        Assert.True(io.Seen.MaxWidth <= 1280 && io.Seen.MaxHeight <= 720 && io.Seen.MaxFps <= 30);
        var rep = Assert.IsType<WebcamReport>(res.Payload);
        Assert.Equal(1280, rep.Width);
    }

    [Fact]
    public async Task Module_maps_privacy_busy_and_no_device()
    {
        var denied = await new WebcamTestModule(new FakeIo((_, _) => throw new UnauthorizedAccessException())).RefreshAsync(null);
        Assert.Equal(WebcamVerdicts.PrivacyMessage, denied.Message);
        var busy = await new WebcamTestModule(new FakeIo((_, _) => throw new WebcamBusyException("in use"))).RefreshAsync(null);
        Assert.Equal(WebcamVerdicts.BusyMessage, busy.Message);
        // A busy camera never ran: History shows "Couldn't run", not "Critical".
        Assert.Equal(CouldNotRun.OutcomeText, ResultEventLogger.Outcome(busy));
        // Privacy Deny + black frames (some drivers) => privacy message, not "covered lens".
        var black = await new WebcamTestModule(new FakeIo((r, _) => Feed(r, i => Scene(i, 0, 0, 0)), privacy: true)).RefreshAsync(null);
        Assert.Equal(WebcamVerdicts.PrivacyMessage, black.Message);
        var none = await new WebcamTestModule(new NullWebcamIo()).RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Warning, none.Status);
        Assert.StartsWith("Skipped", none.Message);
    }

    [Fact]
    public async Task Module_cancel_stops_capture()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var m = new WebcamTestModule(new FakeIo(async (_, ct) =>
        {
            started.TrySetResult();
            await Task.Delay(Timeout.Infinite, ct);
            return null!;
        }));
        var t = m.RefreshAsync(null);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        m.Cancel();
        var r = await t.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(r.Cancelled);
    }

    [Fact]
    public async Task Webcam_is_on_interactive_page_and_not_on_stress()
    {
        var store = new ResultStore();
        var svc = new DiagnosticsService(store, [new WebcamTestModule(new FakeIo((r, _) => Feed(r, i => Scene(i)))), new RemotePCDiagnostics.Core.Audio.SpeakerToMicModule(new RemotePCDiagnostics.Core.Audio.NullAudioIo())]);
        await svc.RedetectAsync();
        Assert.Empty(await svc.RunAllAsync());
        var screen = new ChecksScreenState(svc, store);
        Assert.DoesNotContain(screen.StressModules, m => m.Name == WebcamTestModule.ModuleName);
        Assert.DoesNotContain(screen.StressModules, m => m.Name == RemotePCDiagnostics.Core.Audio.SpeakerToMicModule.ModuleName);
        Assert.Equal("interactive", screen.PageFor(WebcamTestModule.ModuleName));
        Assert.Equal("interactive", screen.PageFor(RemotePCDiagnostics.Core.Audio.SpeakerToMicModule.ModuleName));
        Assert.False(screen.IsSelected(WebcamTestModule.ModuleName));
        Assert.True(ChecksScreenState.IsSeparateStep(svc.Modules[0]));
    }

    [Fact]
    public async Task Each_camera_is_an_instance_and_a_PC_without_one_hides_the_test()
    {
        var none = new DiagnosticsService(new ResultStore(), [new WebcamTestModule(new NullWebcamIo())]);
        await none.RedetectAsync();
        Assert.Empty(none.Modules);

        var cam = new WebcamTestModule(new FakeIo((r, _) => Feed(r, i => Scene(i))));
        var svc = new DiagnosticsService(new ResultStore(), [cam]);
        await svc.RedetectAsync();
        var instances = svc.InstancesOf(svc.Modules.Single());
        Assert.Equal(["Integrated Camera (built-in)", "USB Cam (USB)"], instances.Select(i => i.Label));
        Assert.Equal(WebcamTestModule.InstanceOf(new("cam2", "renamed", WebcamBus.Usb)).Key, instances[1].Key); // keyed on the device id only
    }

    [Fact]
    public async Task RunInstanceAsync_tests_only_the_picked_camera()
    {
        var io = new FakeIo((r, _) => Feed(r, i => Scene(i)));
        var store = new ResultStore();
        var svc = new DiagnosticsService(store, [new WebcamTestModule(io)]);
        await svc.RedetectAsync();
        var usb = svc.InstancesOf(svc.Modules.Single())[1];

        var r = await svc.RunInstanceAsync(WebcamTestModule.ModuleName, usb.Key);
        Assert.Equal("cam2", io.Seen!.DeviceId);
        var own = store.GetInstance(WebcamTestModule.ModuleName, usb.Key);
        Assert.IsType<WebcamReport>(own!.Payload);
        Assert.Equal("USB Cam (USB)", own.InstanceLabel);
        Assert.Single(Assert.IsType<InstanceResults>(r.Payload).Results); // the built-in camera hasn't run yet
    }
}
