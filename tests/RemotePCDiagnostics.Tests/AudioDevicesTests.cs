using System.Text.Json;
using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Audio;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;

namespace RemotePCDiagnostics.Tests;

/// <summary>Every speaker and microphone: device rows, judging a recording, the module's steps, the page and interactive-data.</summary>
public class AudioDevicesTests : BunitContext
{
    private const string SpkId = "{0.0.0.00000000}.{11111111-1111-1111-1111-111111111111}";
    private const string HdmiId = "{0.0.0.00000000}.{22222222-2222-2222-2222-222222222222}";
    private const string HeadphonesId = "{0.0.0.00000000}.{33333333-3333-3333-3333-333333333333}";
    private const string GoneId = "{0.0.0.00000000}.{55555555-5555-5555-5555-555555555555}";
    private const string MicId = "{0.0.1.00000000}.{44444444-4444-4444-4444-444444444444}";
    private const string HeadsetMicId = "{0.0.1.00000000}.{66666666-6666-6666-6666-666666666666}";
    private static readonly string[] AllRoles = [AudioEndpointInfo.Console, AudioEndpointInfo.Multimedia, AudioEndpointInfo.Communications];

    private static AudioState State(bool spkMuted = false, double micLevel = 0.8, bool micBusy = false) => new(
    [
        new(SpkId, "Speakers (Realtek(R) Audio)", AudioFlow.Output, AudioEndpointState.Active, AudioBus.Internal, "Speakers", "", AllRoles, spkMuted, 0.5, Probe: AudioProbeOutcome.Ok),
        new(HdmiId, "LG TV (HDMI)", AudioFlow.Output, AudioEndpointState.Unplugged, AudioBus.Internal, "DigitalAudioDisplayDevice", "", []),
        new(HeadphonesId, "Headphones", AudioFlow.Output, AudioEndpointState.Disabled, AudioBus.Internal, "Headphones", "", []),
        new(GoneId, "Old USB speaker", AudioFlow.Output, AudioEndpointState.NotPresent, AudioBus.Usb, "Speakers", "", []),
        new(MicId, "Microphone Array", AudioFlow.Input, AudioEndpointState.Active, AudioBus.Internal, "Microphone", "", AllRoles, false, micLevel,
            Probe: micBusy ? AudioProbeOutcome.DeviceInUse : AudioProbeOutcome.Ok),
        new(HeadsetMicId, "Headset Microphone", AudioFlow.Input, AudioEndpointState.Active, AudioBus.Usb, "Headset", "", [], true, 0.1),
    ], []);

    private static float[] Speech(double dbfs, int rate = 48000, double seconds = 3)
    {
        var amp = AudioMath.FromDbfs(dbfs) * Math.Sqrt(2);
        var n = (int)(rate * seconds);
        var s = new float[n];
        for (var i = n / 3; i < 2 * n / 3; i++) s[i] = (float)(amp * Math.Sin(2 * Math.PI * 300 * i / rate));
        return s;
    }

    [Fact]
    public void Rows_list_every_device_with_its_state_and_fixes()
    {
        var r = AudioDevicesTest.Build(State(spkMuted: true));

        Assert.Equal([SpkId, HeadphonesId, HdmiId, MicId, HeadsetMicId], r.Devices.Select(d => d.Id));
        var spk = r.Devices[0];
        Assert.Equal(AudioDeviceOutcome.NotTested, spk.Outcome);
        Assert.True(spk.IsDefault);
        Assert.Equal(RemediationKind.UnmuteAudioEndpoint, Assert.Single(spk.Actions!).Kind);

        var off = r.Devices.Single(d => d.Id == HeadphonesId);
        Assert.Equal(AudioDeviceOutcome.Skipped, off.Outcome);
        Assert.Equal("Disabled", off.Result);
        Assert.Equal(RemediationKind.EnableAudioEndpoint, Assert.Single(off.Actions!).Kind);

        var hdmi = r.Devices.Single(d => d.Id == HdmiId);
        Assert.Equal("HDMI or DisplayPort", hdmi.Kind);
        Assert.Equal(AudioDeviceOutcome.Skipped, hdmi.Outcome);
        Assert.Contains("monitor or TV with speakers", hdmi.Hint);

        var headset = r.Devices.Single(d => d.Id == HeadsetMicId);
        Assert.Equal("Headset · USB", headset.Kind);
        Assert.Equal([RemediationKind.UnmuteAudioEndpoint, RemediationKind.RaiseAudioVolume], headset.Actions!.Select(a => a.Kind));
        Assert.Equal(3, r.Untested);
    }

    private static AudioState Headset(bool connected) => new(
    [
        new(SpkId, "Speakers (Qualcomm(R) Aqstic(TM) Audio Adapter Device)", AudioFlow.Output, AudioEndpointState.Active, AudioBus.Internal, "Speakers", "", AllRoles, false, 0.3),
        new(HeadphonesId, "Headphones (Qualcomm(R) Aqstic(TM))", AudioFlow.Output, AudioEndpointState.Unplugged, AudioBus.Internal, "Headphones", "", []),
        // The same WH-1000XM4 three times on the output side: an older copy whose bus couldn't be read, the stereo endpoint and the call endpoint.
        new("bt-old", "Headphones (WH-1000XM4)", AudioFlow.Output, AudioEndpointState.Unplugged, AudioBus.Unknown, "Headphones", "", []),
        new("bt-stereo", "Headphones (WH-1000XM4)", AudioFlow.Output, connected ? AudioEndpointState.Active : AudioEndpointState.Unplugged, AudioBus.Bluetooth, "Headphones", "", [], false, 0.5),
        new("bt-call", "Headset (WH-1000XM4 Hands-Free)", AudioFlow.Output, connected ? AudioEndpointState.Active : AudioEndpointState.Unplugged, AudioBus.Bluetooth, "Headset", "", [AudioEndpointInfo.Communications], false, 0.5),
        new(MicId, "Microphone Array (Qualcomm(R) Aqstic(TM))", AudioFlow.Input, AudioEndpointState.Active, AudioBus.Internal, "Microphone", "", AllRoles, false, 0.8),
        new("bt-mic", "Headset (WH-1000XM4 Hands-Free)", AudioFlow.Input, connected ? AudioEndpointState.Active : AudioEndpointState.Unplugged, AudioBus.Bluetooth, "Headset", "", [], false, 0.8),
    ], []);

    [Fact]
    public void A_bluetooth_headset_that_is_off_has_no_rows_but_an_empty_jack_stays()
    {
        var r = AudioDevicesTest.Build(Headset(connected: false));
        Assert.Equal([SpkId, HeadphonesId, MicId], r.Devices.Select(d => d.Id));
        Assert.Equal("Nothing plugged in", r.Devices.Single(d => d.Id == HeadphonesId).Result);
    }

    [Fact]
    public void A_connected_bluetooth_headset_is_one_output_and_one_microphone()
    {
        var r = AudioDevicesTest.Build(Headset(connected: true));
        Assert.Equal([SpkId, "bt-stereo", HeadphonesId, MicId, "bt-mic"], r.Devices.Select(d => d.Id));
        var card = r.Devices.Single(d => d.Id == "bt-stereo");
        Assert.Equal("Headphones · Bluetooth", card.Kind);
        Assert.True(card.Testable);
        Assert.Equal(4, r.Untested);
    }

    [Fact]
    public void A_leftover_copy_with_an_unknown_bus_still_shows_as_the_headset_when_it_is_the_one_that_works()
    {
        var s = Headset(connected: false);
        s = s with { Endpoints = s.Endpoints.Select(e => e.Id == "bt-old" ? e with { State = AudioEndpointState.Active } : e).ToList() };
        var r = AudioDevicesTest.Build(s);
        var card = Assert.Single(r.Outputs, d => d.Name.Contains("WH-1000XM4"));
        Assert.Equal("bt-old", card.Id);
        Assert.Equal("Headphones · Bluetooth", card.Kind);
    }

    [Theory]
    [InlineData("Headphones (WH-1000XM4)", "WH-1000XM4")]
    [InlineData("Headset (WH-1000XM4 Hands-Free)", "WH-1000XM4")]
    [InlineData("Headset (Bose QC35 II Hands-Free AG Audio)", "Bose QC35 II")]
    [InlineData("Speakers (Realtek(R) Audio)", "Realtek(R) Audio")]
    [InlineData("My earbuds", "My earbuds")]
    public void Headset_name_is_read_from_the_endpoint_name(string endpoint, string headset) =>
        Assert.Equal(headset, AudioDevicesTest.HeadsetName(endpoint));

    [Fact]
    public void Fixes_are_hidden_when_windows_wont_let_the_app_change_devices()
    {
        var r = AudioDevicesTest.Build(State() with { CanChangeSettings = false });
        Assert.Null(r.Devices.Single(d => d.Id == HeadphonesId).Actions);
    }

    [Theory]
    [InlineData(-90, AudioDeviceOutcome.Failed, AudioDevicesTest.NoSignal)]
    [InlineData(-50, AudioDeviceOutcome.Warning, "Very low level")]
    [InlineData(-25, AudioDeviceOutcome.Passed, "Picked up sound")]
    public void A_recording_is_judged_by_its_loudest_moment(double dbfs, AudioDeviceOutcome outcome, string result)
    {
        var row = AudioDevicesTest.Build(State()).Devices.Single(d => d.Id == MicId);
        var level = AudioDevicesTest.Measure(Speech(dbfs), 48000);
        Assert.InRange(level.LevelDbfs, dbfs - 1, dbfs + 1);

        var judged = AudioDevicesTest.Judge(row, level, privacyBlocked: false);
        Assert.Equal(outcome, judged.Outcome);
        Assert.Equal(result, judged.Result);
    }

    [Fact]
    public void Silence_on_a_muted_mic_says_unmute_and_privacy_says_privacy()
    {
        var reportRows = AudioDevicesTest.Build(State()).Devices;
        var silent = AudioDevicesTest.Measure(new float[48000], 48000);
        Assert.True(silent.DigitalSilence);

        var muted = AudioDevicesTest.Judge(reportRows.Single(d => d.Id == HeadsetMicId), silent, false);
        Assert.Equal(AudioDeviceOutcome.Failed, muted.Outcome);
        Assert.Contains("muted", muted.Hint);

        var blocked = AudioDevicesTest.Judge(reportRows.Single(d => d.Id == MicId), silent, true);
        Assert.Equal("Blocked by privacy settings", blocked.Result);
        Assert.Equal(AudioVerdicts.PrivacyMessage, blocked.Hint);
    }

    [Fact]
    public void Clipping_is_a_warning()
    {
        var s = Speech(-1);
        s[100] = 1f;
        var judged = AudioDevicesTest.Judge(AudioDevicesTest.Build(State()).Devices.Single(d => d.Id == MicId), AudioDevicesTest.Measure(s, 48000), false);
        Assert.Equal(AudioDeviceOutcome.Warning, judged.Outcome);
        Assert.Contains("clipping", judged.Result);
    }

    [Fact]
    public async Task Play_answer_and_record_each_device_then_the_test_passes()
    {
        var io = new DeviceIo(Speech(-25));
        var m = new AudioDevicesModule(io, state: new FakeAudio(State()));
        var listed = await m.RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Warning, listed.Status);
        Assert.Contains("3 devices to test", listed.Message);

        await m.PlayAsync(SpkId);
        Assert.Equal([AudioChannel.Left, AudioChannel.Right], io.Played.Select(p => p.Channel));
        Assert.All(io.Played, p => Assert.Equal(SpkId, p.OutputId));
        Assert.True(m.Report.Devices[0].WaitingForAnswer);
        Assert.NotNull(m.Answer(SpkId, SoundCheckAnswer.Both));
        Assert.Equal(AudioDeviceOutcome.Passed, m.Report.Devices[0].Outcome);

        await m.RecordAsync(MicId);
        Assert.Equal(MicId, io.Recorded.Single().InputId);
        Assert.True(m.HasRecording(MicId));
        Assert.Equal(AudioDeviceOutcome.Passed, m.Report.Devices.Single(d => d.Id == MicId).Outcome);

        await m.PlayBackAsync(MicId);
        Assert.Single(io.PlayedBack);

        var last = await m.RecordAsync(HeadsetMicId);
        Assert.Equal(DiagnosticStatus.Ok, last.Status);
        Assert.StartsWith("Passed: all 3", last.Message);
    }

    [Fact]
    public async Task One_side_heard_fails_the_device_and_a_refresh_keeps_results()
    {
        var m = new AudioDevicesModule(new DeviceIo(Speech(-25)), state: new FakeAudio(State()));
        await m.RefreshAsync(null);
        await m.PlayAsync(SpkId);
        var r = m.Answer(SpkId, SoundCheckAnswer.OnlyLeft)!;
        Assert.Equal(DiagnosticStatus.Error, r.Status);
        Assert.Contains("Speakers (Realtek(R) Audio)", r.Message);

        await m.RefreshAsync(null);
        Assert.Equal("Only the left side was heard", m.Report.Devices[0].Result);
        Assert.Equal(AudioDeviceOutcome.NotTested, m.Reset().Payload is AudioDevicesReport rep ? rep.Devices[0].Outcome : AudioDeviceOutcome.Failed);
    }

    [Fact]
    public async Task A_busy_microphone_is_not_recorded_and_says_why()
    {
        var io = new DeviceIo(Speech(-25));
        var m = new AudioDevicesModule(io, state: new FakeAudio(State(micBusy: true)));
        await m.RefreshAsync(null);
        await m.RecordAsync(MicId);
        Assert.Empty(io.Recorded);
        var row = m.Report.Devices.Single(d => d.Id == MicId);
        Assert.Equal(AudioDeviceOutcome.Failed, row.Outcome);
        Assert.Contains("exclusive mode", row.Hint);
    }

    [Fact]
    public async Task Disabled_and_unplugged_devices_are_never_played()
    {
        var io = new DeviceIo(Speech(-25));
        var m = new AudioDevicesModule(io, state: new FakeAudio(State()));
        await m.RefreshAsync(null);
        await m.PlayAsync(HeadphonesId);
        await m.PlayAsync(HdmiId);
        Assert.Empty(io.Played);
        Assert.Null(m.Answer(HeadphonesId, SoundCheckAnswer.Both));
    }

    [Fact]
    public async Task Without_core_audio_it_lists_the_connected_devices()
    {
        var m = new AudioDevicesModule(new DeviceIo(Speech(-25)), state: new FakeAudio(AudioState.Unavailable("no")));
        var r = await m.RefreshAsync(null);
        Assert.Equal(2, m.Report.Devices.Count);
        Assert.NotNull(m.Report.Notice);
        Assert.Equal(DiagnosticStatus.Warning, r.Status);
    }

    [Fact]
    public async Task Interactive_data_lists_each_device_with_result_and_fixes()
    {
        var m = new AudioDevicesModule(new DeviceIo(Speech(-50)), state: new FakeAudio(State(spkMuted: true)));
        await m.RefreshAsync(null);
        await m.PlayAsync(SpkId);
        await m.RecordAsync(MicId);
        var result = AudioDevicesTest.ToResult(m.Report);

        var json = InteractiveExport.ToJson(new InteractiveExport.PageState("audiodevices", ["audiodevices"], false, false, false, false),
            new PhysicalBenchQaSnapshot(), New(ModuleSlugs.Webcam), New(ModuleSlugs.SpeakerToMic), New(ModuleSlugs.MicToSpeaker),
            audioDevices: new InteractiveExport.ModuleState(result, false));
        using var doc = JsonDocument.Parse(json);
        var test = doc.RootElement.GetProperty("tests").EnumerateArray().Single(t => t.GetProperty("id").GetString() == "audiodevices");
        Assert.Equal("waiting-for-person-verdict", test.GetProperty("state").GetString());
        var devices = test.GetProperty("devices").EnumerateArray().ToList();
        Assert.Equal(5, devices.Count);
        var spk = devices[0];
        Assert.True(spk.GetProperty("waitingForAnswer").GetBoolean());
        Assert.Equal(2, spk.GetProperty("measured").GetProperty("channels").GetInt32());
        Assert.Equal("UnmuteAudioEndpoint", spk.GetProperty("fixes")[0].GetProperty("kind").GetString());
        var mic = devices.Single(d => d.GetProperty("id").GetString() == MicId);
        Assert.Equal("warning", mic.GetProperty("result").GetString());
        Assert.InRange(mic.GetProperty("measured").GetProperty("levelDbfs").GetDouble(), -51, -49);
        Assert.Equal("skipped", devices.Single(d => d.GetProperty("id").GetString() == HeadphonesId).GetProperty("result").GetString());
    }

    private static InteractiveExport.ModuleState New(string slug) => new(DiagnosticResult.NotRun(slug), false);

    /// <param name="saved">A result from an earlier app session, saved to and restored from last-results.json before the page opens.</param>
    private (ResultStore Store, IRenderedComponent<InteractiveTestsPage> Page, DeviceIo Io) Render(AudioState state, AudioDevicesReport? saved = null) =>
        Render(new FakeAudio(state), saved);

    private (ResultStore Store, IRenderedComponent<InteractiveTestsPage> Page, DeviceIo Io) Render(IAudioStateSource source, AudioDevicesReport? saved = null)
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var store = new ResultStore();
        if (saved is not null) SaveAndRestore(saved, store);
        var io = new DeviceIo(Speech(-25));
        var diagnostics = new DiagnosticsService(store, [new AudioDevicesModule(io, state: source)]);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);
        Services.AddSingleton(new ChecksScreenState(diagnostics, store));
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Local));
        Services.AddSingleton(new AppServices(Remediation: new RemediationService(new SystemCommandRunner())));
        Services.GetRequiredService<NavigationManager>().NavigateTo("interactive?test=audiodevices");
        return (store, Render<InteractiveTestsPage>(), io);
    }

    private static void SaveAndRestore(AudioDevicesReport report, ResultStore into)
    {
        var path = Path.Combine(Path.GetTempPath(), $"audio-devices-{Guid.NewGuid():N}.json");
        try
        {
            var earlier = new ResultStore();
            earlier.Set(AudioDevicesTest.ToResult(report));
            new ResultStorePersistence(path).SaveSnapshot(earlier);
            Assert.Equal(1, new ResultStorePersistence(path).LoadInto(into));
            Assert.True(into.IsRestored(ModuleSlugs.AudioDevices));
        }
        finally { File.Delete(path); }
    }

    private static void WaitForRead(ResultStore store, IRenderedComponent<InteractiveTestsPage> page) => page.WaitForAssertion(() =>
    {
        Assert.False(store.IsRestored(ModuleSlugs.AudioDevices));
        Assert.NotEqual(DiagnosticStatus.Running, store.Get(ModuleSlugs.AudioDevices).Status);
    });

    [Fact]
    public void A_restored_result_can_be_played_and_recorded()
    {
        var (store, page, io) = Render(State(), AudioDevicesTest.Build(State()));
        WaitForRead(store, page);

        page.Press($"[data-device-id='{SpkId}'] [data-testid='audiodevices-play']");
        page.WaitForAssertion(() => page.Find($"[data-device-id='{SpkId}'] [data-testid='audiodevices-answer-both']"));
        Assert.NotEmpty(io.Played);

        page.Press($"[data-device-id='{MicId}'] [data-testid='audiodevices-record']");
        page.WaitForAssertion(() => Assert.Equal("passed", page.Find($"[data-device-id='{MicId}']").GetAttribute("data-result")));
        Assert.Single(io.Recorded);
    }

    [Fact]
    public void A_restored_result_lists_the_devices_there_now_and_keeps_their_results()
    {
        // Saved with the headset mic connected and the headphones off. Since then the headset was unplugged and the headphones turned on.
        var saved = AudioDevicesTest.Build(State());
        saved = AudioDevicesTest.Replace(saved, AudioDevicesTest.Answer(saved.Devices.Single(d => d.Id == SpkId) with { Channels = 2 }, SoundCheckAnswer.Both));
        var now = new AudioState(State().Endpoints.Where(e => e.Id != HeadsetMicId)
            .Select(e => e.Id == HeadphonesId ? e with { State = AudioEndpointState.Active } : e).ToList(), []);

        var (store, page, _) = Render(now, saved);
        WaitForRead(store, page);

        page.WaitForAssertion(() => Assert.Empty(page.FindAll($"[data-device-id='{HeadsetMicId}']")));
        Assert.NotNull(page.Find($"[data-device-id='{HeadphonesId}']").QuerySelector("[data-testid='audiodevices-play']"));
        Assert.Equal("passed", page.Find($"[data-device-id='{SpkId}']").GetAttribute("data-result"));
    }

    [Fact]
    public void With_no_devices_opening_the_test_again_keeps_the_persons_fail()
    {
        var (store, page, _) = Render(new AudioState([], []), new AudioDevicesReport([]));
        WaitForRead(store, page);

        page.Press("[data-testid='audiodevices-fail']");
        var entered = store.Get(ModuleSlugs.AudioDevices);
        page.Press("[data-testid='interactive-row-audiodevices']"); // a new read would mark it Running before this returns
        Assert.Same(entered, store.Get(ModuleSlugs.AudioDevices));
    }

    [Fact]
    public void Page_lists_devices_and_runs_each_one()
    {
        var (store, page, io) = Render(State(spkMuted: true));
        page.WaitForAssertion(() => Assert.Equal(5, page.FindAll("[data-testid='audiodevices-device']").Count));
        Assert.NotNull(page.Find("[data-testid='interactive-row-audiodevices']"));

        var spk = page.Find($"[data-device-id='{SpkId}']");
        Assert.Equal("UnmuteAudioEndpoint", spk.QuerySelector("[data-action='remediate']")!.GetAttribute("data-action-kind"));
        Assert.Contains("Muted", spk.TextContent);
        Assert.Null(page.Find($"[data-device-id='{HeadphonesId}']").QuerySelector("[data-testid='audiodevices-play']"));
        Assert.NotNull(page.Find($"[data-device-id='{HeadphonesId}']").QuerySelector("[data-testid='audiodevices-fix-EnableAudioEndpoint']"));

        page.Press($"[data-device-id='{SpkId}'] [data-testid='audiodevices-play']");
        page.WaitForAssertion(() => page.Find($"[data-device-id='{SpkId}'] [data-testid='audiodevices-answer-both']"));
        Assert.Equal("Waiting for answer", page.Find("[data-testid='interactive-status-audiodevices']").TextContent.Trim());
        page.Press($"[data-device-id='{SpkId}'] [data-testid='audiodevices-answer-both']");
        page.WaitForAssertion(() => Assert.Equal("passed", page.Find($"[data-device-id='{SpkId}']").GetAttribute("data-result")));

        page.Press($"[data-device-id='{MicId}'] [data-testid='audiodevices-record']");
        page.WaitForAssertion(() => Assert.Equal("passed", page.Find($"[data-device-id='{MicId}']").GetAttribute("data-result")));
        Assert.NotNull(page.Find($"[data-device-id='{MicId}'] [data-testid='audiodevices-playback']"));
        Assert.Contains("Level", page.Find($"[data-device-id='{MicId}'] [data-testid='audiodevices-level']").TextContent);

        var data = page.Find("[data-testid='interactive-data']").GetAttribute("data-report") ?? "";
        Assert.Contains("\"id\":\"audiodevices\"", data);
        Assert.Equal(DiagnosticStatus.Warning, store.Get(ModuleSlugs.AudioDevices).Status);
    }

    [Theory]
    [InlineData(float.NaN)]
    [InlineData(float.PositiveInfinity)]
    [InlineData(float.NegativeInfinity)]
    public void Non_finite_samples_never_pass_and_export_cleanly_to_json(float badSample)
    {
        var samples = new float[4800];
        Array.Fill(samples, badSample);
        var level = AudioDevicesTest.Measure(samples, 48000);
        Assert.True(double.IsFinite(level.LevelDbfs));
        Assert.True(double.IsFinite(level.PeakDbfs));
        Assert.Equal(AudioMath.SilenceDbfs, level.LevelDbfs);
        Assert.Equal(AudioMath.SilenceDbfs, level.PeakDbfs);
        Assert.False(level.Clipped);

        var report = AudioDevicesTest.Build(State());
        var mic = report.Devices.Single(d => d.Id == MicId);
        var judged = AudioDevicesTest.Judge(mic, level, privacyBlocked: false);
        Assert.Equal(AudioDeviceOutcome.Failed, judged.Outcome);
        Assert.Equal(AudioDevicesTest.NoSignal, judged.Result);

        var updated = AudioDevicesTest.Replace(report, judged);
        var json = InteractiveExport.ToJson(new InteractiveExport.PageState("audiodevices", ["audiodevices"], false, false, false, false),
            new PhysicalBenchQaSnapshot(), New(ModuleSlugs.Webcam), New(ModuleSlugs.SpeakerToMic), New(ModuleSlugs.MicToSpeaker),
            audioDevices: new InteractiveExport.ModuleState(AudioDevicesTest.ToResult(updated), false));
        using var doc = JsonDocument.Parse(json);
        var exportedMic = doc.RootElement.GetProperty("tests").EnumerateArray()
            .Single(t => t.GetProperty("id").GetString() == "audiodevices")
            .GetProperty("devices").EnumerateArray()
            .Single(d => d.GetProperty("id").GetString() == MicId);
        Assert.Equal("failed", exportedMic.GetProperty("result").GetString());
        Assert.Equal(AudioMath.SilenceDbfs, exportedMic.GetProperty("measured").GetProperty("levelDbfs").GetDouble());
    }

    [Fact]
    public async Task Stale_hints_and_recordings_clear_on_retry_and_refresh()
    {
        var io = new DeviceIo(Speech(-25));
        var stateSource = new MutableAudio(State(spkMuted: true));
        var m = new AudioDevicesModule(io, state: stateSource);
        await m.RefreshAsync(null);

        // Play muted speaker and answer Nothing -> sets muted hint
        await m.PlayAsync(SpkId);
        m.Answer(SpkId, SoundCheckAnswer.Nothing);
        Assert.Contains("muted", m.Report.Devices.Single(d => d.Id == SpkId).Hint);

        // Unmute and refresh -> stale muted hint is cleared
        stateSource.Current = State(spkMuted: false);
        await m.RefreshAsync(null);
        Assert.Null(m.Report.Devices.Single(d => d.Id == SpkId).Hint);

        // Fail play with a device error -> sets error hint, then retry succeeds -> hint cleared
        io.ThrowOnPlay = new AudioDeviceException("temporarily unavailable");
        await m.PlayAsync(SpkId);
        Assert.Contains("temporarily unavailable", m.Report.Devices.Single(d => d.Id == SpkId).Hint);
        io.ThrowOnPlay = null;
        await m.PlayAsync(SpkId);
        Assert.Null(m.Report.Devices.Single(d => d.Id == SpkId).Hint);

        // Record mic successfully -> has level and recording; subsequent blocked/failed record clears them
        await m.RecordAsync(MicId);
        Assert.True(m.HasRecording(MicId));
        Assert.NotNull(m.Report.Devices.Single(d => d.Id == MicId).LevelDbfs);

        stateSource.Current = State(micBusy: true);
        await m.RecordAsync(MicId);
        Assert.False(m.HasRecording(MicId));
        var failedMic = m.Report.Devices.Single(d => d.Id == MicId);
        Assert.Equal(AudioDeviceOutcome.Failed, failedMic.Outcome);
        Assert.Null(failedMic.LevelDbfs);
        Assert.Null(failedMic.PeakDbfs);
    }

    [Fact]
    public void Plugging_in_a_device_updates_the_list_automatically_and_keeps_existing_results()
    {
        var source = new MutableAudio(State());
        var (store, page, _) = Render(source);
        WaitForRead(store, page);
        Assert.Null(page.Find($"[data-device-id='{HeadphonesId}']").QuerySelector("[data-testid='audiodevices-play']"));

        // Test Speakers first so we can verify its Pass verdict survives the hot-plug refresh.
        page.Press($"[data-device-id='{SpkId}'] [data-testid='audiodevices-play']");
        page.WaitForAssertion(() => page.Find($"[data-device-id='{SpkId}'] [data-testid='audiodevices-answer-both']"));
        page.Press($"[data-device-id='{SpkId}'] [data-testid='audiodevices-answer-both']");
        page.WaitForAssertion(() => Assert.Equal("passed", page.Find($"[data-device-id='{SpkId}']").GetAttribute("data-result")));

        var readsBefore = source.ReadCount;
        // Simulate plugging in headphones: WASAPI typically fires a burst of events.
        source.Current = new AudioState(
            State().Endpoints.Select(e => e.Id == HeadphonesId ? e with { State = AudioEndpointState.Active, Volume = 0.6, Muted = false } : e).ToList(), []);
        source.NotifyChanged();
        source.NotifyChanged();
        source.NotifyChanged();

        page.WaitForAssertion(() =>
        {
            Assert.NotNull(page.Find($"[data-device-id='{HeadphonesId}']").QuerySelector("[data-testid='audiodevices-play']"));
            Assert.Equal("passed", page.Find($"[data-device-id='{SpkId}']").GetAttribute("data-result"));
        }, timeout: TimeSpan.FromSeconds(3));
        Assert.Equal(readsBefore + 1, source.ReadCount);
    }

    [Fact]
    public async Task Device_change_while_playing_is_deferred_until_the_step_finishes()
    {
        var source = new MutableAudio(State());
        var (store, page, io) = Render(source);
        WaitForRead(store, page);

        var playStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allowPlayFinish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        io.PlayGate = async ct =>
        {
            playStarted.TrySetResult();
            await allowPlayFinish.Task.WaitAsync(ct);
        };

        var playClick = page.InvokeAsync(() => page.Find($"[data-device-id='{SpkId}'] [data-testid='audiodevices-play']").Click());
        await playStarted.Task.WaitAsync(TimeSpan.FromSeconds(3));

        var readsWhileBusy = source.ReadCount;
        source.Current = new AudioState(
            State().Endpoints.Select(e => e.Id == HeadphonesId ? e with { State = AudioEndpointState.Active, Volume = 0.6, Muted = false } : e).ToList(), []);
        source.NotifyChanged();

        // Wait past the debounce window while playback is still running: must not refresh mid-step.
        await Task.Delay(500);
        Assert.Equal(readsWhileBusy, source.ReadCount);

        allowPlayFinish.TrySetResult();
        await playClick;

        page.WaitForAssertion(() =>
            Assert.NotNull(page.Find($"[data-device-id='{HeadphonesId}']").QuerySelector("[data-testid='audiodevices-play']")),
            timeout: TimeSpan.FromSeconds(3));
    }

    [Fact]
    public void Switching_to_another_test_stops_watching_audio_devices()
    {
        var source = new MutableAudio(State());
        var (store, page, _) = Render(source);
        WaitForRead(store, page);
        Assert.Equal(1, source.WatchCount);
        Assert.Equal(0, source.DisposedWatchCount);

        page.Press("[data-testid='interactive-row-keyboard']");
        page.WaitForAssertion(() => Assert.Equal(1, source.DisposedWatchCount));
    }

    /// <summary>Speakers, headphones and the built-in microphone, with the headphones in <paramref name="headphones"/> state.</summary>
    private static AudioState WithHeadphones(AudioEndpointState headphones) => new(State().Endpoints.Where(e => e.Id != HeadsetMicId)
        .Select(e => e.Id == HeadphonesId ? e with { State = headphones, Volume = 0.6, Muted = false } : e).ToList(), []);

    private static string? ResultOf(IRenderedComponent<InteractiveTestsPage> page, string id) => page.Find($"[data-device-id='{id}']").GetAttribute("data-result");

    private static void PlayAndAnswer(IRenderedComponent<InteractiveTestsPage> page, string id, string answer)
    {
        page.Press($"[data-device-id='{id}'] [data-testid='audiodevices-play']");
        page.WaitForAssertion(() => page.Find($"[data-device-id='{id}'] [data-testid='audiodevices-answer-{answer}']"));
        page.Press($"[data-device-id='{id}'] [data-testid='audiodevices-answer-{answer}']");
    }

    private static void RecordMic(IRenderedComponent<InteractiveTestsPage> page)
    {
        page.Press($"[data-device-id='{MicId}'] [data-testid='audiodevices-record']");
        page.WaitForAssertion(() => Assert.Equal("passed", ResultOf(page, MicId)));
    }

    [Theory]
    [InlineData(AudioEndpointState.Unplugged)]
    [InlineData(AudioEndpointState.NotPresent)] // a USB or Bluetooth device: Windows no longer lists it
    public void Unplugging_a_failed_device_keeps_the_failure_until_check_again(AudioEndpointState gone)
    {
        var source = new MutableAudio(WithHeadphones(AudioEndpointState.Active));
        var (store, page, _) = Render(source);
        WaitForRead(store, page);
        PlayAndAnswer(page, SpkId, "both");
        PlayAndAnswer(page, HeadphonesId, "nothing");
        RecordMic(page);

        source.Current = WithHeadphones(gone);
        source.NotifyChanged();
        page.WaitForAssertion(() => Assert.Empty(page.FindAll($"[data-device-id='{HeadphonesId}'] [data-testid='audiodevices-play']")), TimeSpan.FromSeconds(3));
        Assert.Equal("failed", ResultOf(page, HeadphonesId));
        Assert.Equal(DiagnosticStatus.Error, store.Get(ModuleSlugs.AudioDevices).Status);

        source.Current = WithHeadphones(AudioEndpointState.Active);
        source.NotifyChanged();
        page.WaitForAssertion(() => page.Find($"[data-device-id='{HeadphonesId}'] [data-testid='audiodevices-play']"), TimeSpan.FromSeconds(3));
        Assert.Equal("failed", ResultOf(page, HeadphonesId));

        source.Current = WithHeadphones(gone);
        page.Press("[data-testid='audiodevices-refresh']");
        page.WaitForAssertion(() => Assert.Equal("nottested", ResultOf(page, SpkId)));
        page.WaitForAssertion(() => Assert.Empty(page.FindAll("[data-device-id][data-result='failed']")));
    }

    [Fact]
    public async Task A_passed_device_that_was_the_only_one_still_passes_after_it_is_unplugged()
    {
        var only = State().Endpoints.Single(e => e.Id == SpkId);
        var source = new MutableAudio(new AudioState([only], []));
        var m = new AudioDevicesModule(new DeviceIo(Speech(-25)), state: source);
        await m.RefreshAsync(null);
        await m.PlayAsync(SpkId);
        m.Answer(SpkId, SoundCheckAnswer.Both);
        source.Current = new AudioState([only with { State = AudioEndpointState.Unplugged }], []);
        await m.RefreshDevicesAsync(() => true);
        Assert.Equal(DiagnosticStatus.Ok, AudioDevicesTest.ToResult(m.Report).Status);
        Assert.False(Assert.Single(m.Report.Devices).Testable);
    }

    [Fact]
    public async Task A_list_read_that_fails_after_a_device_change_keeps_every_result()
    {
        var source = new MutableAudio(State());
        var m = new AudioDevicesModule(new DeviceIo(Speech(-25)), state: source);
        await m.RefreshAsync(null);
        await m.PlayAsync(SpkId);
        m.Answer(SpkId, SoundCheckAnswer.Both);
        var before = m.Report;
        source.Current = AudioState.Unavailable("no");
        await m.RefreshDevicesAsync(() => true);
        Assert.Same(before, m.Report);
    }

    [Fact]
    public async Task A_verdict_entered_while_the_list_is_read_again_stays()
    {
        var source = new MutableAudio(State());
        var (store, page, _) = Render(source);
        WaitForRead(store, page);
        // Only this test ticked, so the page stays on it after the verdict.
        page.Press("[data-testid='interactive-select-all']");
        if (page.Find("[data-testid='interactive-select-all']").GetAttribute("aria-checked") == "true") page.Press("[data-testid='interactive-select-all']");
        page.Press("[data-testid='interactive-row-audiodevices']");
        var gate = source.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var reads = source.ReadCount;
        source.NotifyChanged();
        for (var i = 0; i < 60 && source.ReadCount == reads; i++) await Task.Delay(50); // the read draws nothing, so WaitForAssertion would not look again
        Assert.Equal(reads + 1, source.ReadCount);

        page.Press("[data-testid='audiodevices-fail']");
        var entered = store.Get(ModuleSlugs.AudioDevices);
        Assert.NotEmpty(page.FindAll("[data-testid='interactive-audiodevices-pane']"));
        gate.SetResult();
        await Task.Delay(300);
        Assert.Same(entered, store.Get(ModuleSlugs.AudioDevices));
    }

    [Fact]
    public async Task A_device_change_during_check_again_shows_once_it_has_finished()
    {
        var source = new MutableAudio(WithHeadphones(AudioEndpointState.Unplugged));
        var (store, page, _) = Render(source);
        WaitForRead(store, page);
        var gate = source.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var reads = source.ReadCount;
        page.Press("[data-testid='audiodevices-refresh']");
        page.WaitForAssertion(() => Assert.Equal(reads + 1, source.ReadCount));

        source.Current = WithHeadphones(AudioEndpointState.Active); // the read going on took its list already
        source.NotifyChanged();
        await Task.Delay(500); // past the debounce: the refresh found the test busy
        Assert.Equal(reads + 1, source.ReadCount);
        source.Gate = null;
        gate.SetResult();
        page.WaitForAssertion(() => page.Find($"[data-device-id='{HeadphonesId}'] [data-testid='audiodevices-play']"), TimeSpan.FromSeconds(3));
    }

    [Fact]
    public async Task Unplugging_the_last_untested_device_gives_control_back()
    {
        JSInterop.Setup<string?>("rpdSession.handControlToLocal").SetResult("tech-1");
        var source = new MutableAudio(WithHeadphones(AudioEndpointState.Active));
        var (store, page, _) = Render(source);
        WaitForRead(store, page);
        await page.InvokeAsync(() => page.Instance.OnControlStateChanged(new InteractiveTestsPage.RemoteControlInfo { IsRemoteDisplay = true, HasRemoteSession = true, TechnicianHasControl = true }));
        int GivenBack() => JSInterop.Invocations.Count(i => i.Identifier == "rpdSession.giveControlTo");
        PlayAndAnswer(page, SpkId, "both");
        RecordMic(page);
        Assert.Equal(0, GivenBack());

        source.Current = WithHeadphones(AudioEndpointState.Unplugged);
        source.NotifyChanged();
        page.WaitForAssertion(() => Assert.Equal(1, GivenBack()), TimeSpan.FromSeconds(3));
    }

    private sealed class DeviceIo(float[] recording) : IAudioIo
    {
        public Exception? ThrowOnPlay { get; set; }
        public Func<CancellationToken, Task>? PlayGate { get; set; }
        public List<PlayChannelRequest> Played { get; } = [];
        public List<RecordRequest> Recorded { get; } = [];
        public List<PlaySamplesRequest> PlayedBack { get; } = [];
        public IReadOnlyList<AudioDevice> ListDevices() =>
            [new(SpkId, "Speakers", AudioFlow.Output, AudioBus.Internal, true), new(MicId, "Microphone Array", AudioFlow.Input, AudioBus.Internal, true)];
        public bool IsMicrophoneBlockedByPrivacy() => false;
        public Task<PlayCaptureResult> PlayAndCaptureAsync(PlayCaptureRequest r, CancellationToken ct) => throw new NotSupportedException();
        public Task<MonitorResult> MonitorAsync(MonitorRequest r, CancellationToken ct) => throw new NotSupportedException();
        public async Task<int> PlayOnChannelAsync(PlayChannelRequest r, CancellationToken ct)
        {
            if (ThrowOnPlay is { } ex) throw ex;
            if (PlayGate is { } gate) await gate(ct);
            Played.Add(r);
            return 2;
        }
        public Task<RecordResult> RecordAsync(RecordRequest r, CancellationToken ct)
        {
            Recorded.Add(r);
            r.OnLevel?.Invoke(-30);
            return Task.FromResult(new RecordResult(recording, 48000));
        }
        public Task PlaySamplesAsync(PlaySamplesRequest r, CancellationToken ct) { PlayedBack.Add(r); return Task.CompletedTask; }
    }

    private sealed class FakeAudio(AudioState state) : IAudioStateSource
    {
        public Task<AudioState> ReadAsync(CancellationToken ct = default) => Task.FromResult(state);
    }

    private sealed class MutableAudio(AudioState state) : IAudioStateSource
    {
        private readonly object _lock = new();
        private readonly List<Action> _listeners = [];
        public AudioState Current { get; set; } = state;
        /// <summary>Holds reads back until it completes.</summary>
        public TaskCompletionSource? Gate { get; set; }
        public int ReadCount { get; private set; }
        public int WatchCount { get; private set; }
        public int DisposedWatchCount { get; private set; }

        public Task<AudioState> ReadAsync(CancellationToken ct = default)
        {
            ReadCount++;
            var read = Current;
            return Gate is { } gate ? gate.Task.ContinueWith(_ => read, TaskScheduler.Default).WaitAsync(ct) : Task.FromResult(read);
        }

        public IDisposable Watch(Action onChanged)
        {
            lock (_lock)
            {
                WatchCount++;
                _listeners.Add(onChanged);
            }
            return new Sub(this, onChanged);
        }

        public void NotifyChanged()
        {
            Action[] copy;
            lock (_lock) copy = _listeners.ToArray();
            foreach (var l in copy) l();
        }

        private sealed class Sub(MutableAudio owner, Action cb) : IDisposable
        {
            private int _disposed;
            public void Dispose()
            {
                if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
                lock (owner._lock)
                {
                    owner._listeners.Remove(cb);
                    owner.DisposedWatchCount++;
                }
            }
        }
    }
}
