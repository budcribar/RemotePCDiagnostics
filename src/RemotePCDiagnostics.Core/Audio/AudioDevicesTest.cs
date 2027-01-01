using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Core.Audio;

/// <summary>One device's result in the per-device test.</summary>
public enum AudioDeviceOutcome { NotTested, Passed, Warning, Failed, Skipped }

/// <summary>
/// One speaker or microphone in the "Every speaker and microphone" test: what Windows says about it (state, mute, level) and what the
/// test found. Outputs are judged by the person (they heard the chime on the left and the right); microphones by the recorded level.
/// </summary>
/// <param name="Kind">Plain words for the device: "Speakers", "Headphones", "HDMI or DisplayPort", "Microphone", "Line in"…, with "Bluetooth" or "USB".</param>
/// <param name="Result">One line for the row ("Heard on both sides", "No signal", "Disabled", "Not tested").</param>
/// <param name="Heard">Outputs: what the person heard; null until they answer.</param>
/// <param name="Channels">Outputs: the channel count the chime played on (1 = it can't play left and right apart); null until played.</param>
/// <param name="LevelDbfs">Microphones: the loudest 100 ms of the recording (RMS, dBFS); null until recorded.</param>
/// <param name="PeakDbfs">Microphones: the recording's peak (dBFS); null until recorded.</param>
/// <param name="Hint">What to do next, for the person ("Speak closer", "Connect a monitor with speakers"); null when nothing.</param>
/// <param name="Actions">The Sound fixes for this device (turn on, unmute, raise the level), as on the Sound check.</param>
public sealed record AudioDeviceRow(
    string Id, string Name, AudioFlow Flow, string Kind, AudioEndpointState State, bool IsDefault, bool? Muted, double? Volume,
    AudioDeviceOutcome Outcome, string Result, SoundCheckAnswer? Heard = null, int? Channels = null, double? LevelDbfs = null,
    double? PeakDbfs = null, string? Hint = null, IReadOnlyList<AreaAction>? Actions = null)
{
    public bool IsActive => State == AudioEndpointState.Active;
    /// <summary>The device can be tested now (active). Disabled and unplugged devices are Skipped with the reason.</summary>
    public bool Testable => IsActive;
    /// <summary>The test judged it. The result stands after the device is unplugged.</summary>
    public bool IsTested => Outcome is AudioDeviceOutcome.Passed or AudioDeviceOutcome.Warning or AudioDeviceOutcome.Failed;
    /// <summary>An output that was played and is waiting for the person's answer.</summary>
    public bool WaitingForAnswer => Flow == AudioFlow.Output && Channels is not null && Heard is null && Outcome == AudioDeviceOutcome.NotTested;
}

/// <param name="Devices">Every output, then every input, the Windows default first in each.</param>
/// <param name="Notice">Why the device list is incomplete (Core Audio couldn't be read); null when it's complete.</param>
public sealed record AudioDevicesReport(IReadOnlyList<AudioDeviceRow> Devices, string? Notice = null)
{
    public IEnumerable<AudioDeviceRow> Outputs => Devices.Where(d => d.Flow == AudioFlow.Output);
    public IEnumerable<AudioDeviceRow> Inputs => Devices.Where(d => d.Flow == AudioFlow.Input);
    public int Tested => Devices.Count(d => d.IsTested);
    public int Untested => Devices.Count(d => d.Testable && d.Outcome == AudioDeviceOutcome.NotTested);
}

/// <summary>What a microphone recording sounded like.</summary>
public sealed record MicLevel(double LevelDbfs, double PeakDbfs, bool DigitalSilence, bool Clipped);

/// <summary>The per-device test's rules: device rows from the Sound check's reader, judging a recording, and the overall verdict.</summary>
public static class AudioDevicesTest
{
    public const string DisplayName = "Every speaker and microphone";
    public static readonly TimeSpan RecordLength = TimeSpan.FromSeconds(3);

    /// <summary>The loudest 100 ms below this: the microphone gave no signal (Failed).</summary>
    public const double NoSignalDbfs = -60;
    /// <summary>…below this: very quiet, "speak closer" (Warning). Normal speech at arm's length is about -35 to -20 dBFS.</summary>
    public const double LowLevelDbfs = -45;
    /// <summary>The same low-volume thresholds as the Sound check: outputs under 10%, microphones under 25%.</summary>
    public const double LowOutputVolume = 0.10, LowInputVolume = 0.25;

    public const string NoSignal = "No signal";
    public const string NotTested = "Not tested";

    /// <summary>Plain words for a Core Audio form factor and bus.</summary>
    public static string KindOf(AudioEndpointInfo e)
    {
        var kind = e.FormFactor switch
        {
            "Speakers" => "Speakers",
            "Headphones" => "Headphones",
            "Headset" => "Headset",
            "Handset" => "Handset",
            "LineLevel" => e.Flow == AudioFlow.Output ? "Line out" : "Line in",
            "DigitalAudioDisplayDevice" => "HDMI or DisplayPort",
            "Spdif" => "S/PDIF (digital)",
            "Microphone" => "Microphone",
            _ => e.Flow == AudioFlow.Output ? "Speaker" : "Microphone",
        };
        return e.Bus switch { AudioBus.Bluetooth => kind + " · Bluetooth", AudioBus.Usb => kind + " · USB", _ => kind };
    }

    /// <summary>Every endpoint the Sound check's reader lists, as rows: active ones Not tested, the rest Skipped with the reason.</summary>
    /// <param name="previous">The last report: a device still present and active keeps its result (a fix in between doesn't wipe it).</param>
    /// <param name="keepDisconnected">A tested device that is unplugged or gone keeps its row and result too, so unplugging a failed device never
    /// turns the test into a pass. False for a report from an earlier app session: its devices may be long gone.</param>
    public static AudioDevicesReport Build(AudioState state, AudioDevicesReport? previous = null, bool keepDisconnected = false)
    {
        if (!state.Available) return new([], state.Error);
        var policy = state.CanChangeSettings != false;
        var rows = new List<AudioDeviceRow>();
        foreach (var flow in new[] { AudioFlow.Output, AudioFlow.Input })
        {
            // NotPresent endpoints are leftovers of devices removed long ago (Windows keeps them): not worth a row.
            foreach (var e in TidyBluetooth(state.Endpoints.Where(e => e.State != AudioEndpointState.NotPresent).ToList()).Where(e => e.Flow == flow)
                         .OrderByDescending(e => e.IsActive).ThenByDescending(e => e.IsDefault).ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase))
            {
                var row = Row(e, policy);
                if (previous?.Devices.FirstOrDefault(p => p.Id == e.Id) is { } old
                    && (row.IsActive ? old.IsActive || old.IsTested : keepDisconnected && old.IsTested))
                    row = row with { Outcome = old.Outcome, Result = old.Result, Heard = old.Heard, Channels = old.Channels, LevelDbfs = old.LevelDbfs,
                        PeakDbfs = old.PeakDbfs, Hint = row.IsActive ? KeepHint(old, row) : old.Hint };
                rows.Add(row);
            }
            // A USB device or Bluetooth headset that is off has no row of its own any more.
            if (keepDisconnected && previous is not null)
                rows.AddRange(previous.Devices.Where(p => p.Flow == flow && p.IsTested && rows.All(r => r.Id != p.Id))
                    .Select(p => p with { State = AudioEndpointState.NotPresent, IsDefault = false, Muted = null, Volume = null, Actions = null }));
        }
        return new(rows);
    }

    /// <summary>
    /// One row per Bluetooth headset, and none while it's off: Windows keeps a stereo endpoint, a call ("Hands-Free") endpoint and often an
    /// older copy of each for every headset ever paired, and none of them can be tested while it's disconnected. A headset with an active
    /// endpoint keeps one output (the active stereo one first) and one microphone; a headset with none is left out. Endpoints are matched by
    /// the headset's own name, so a leftover copy whose bus couldn't be read still joins its headset (an internal or USB device never does).
    /// </summary>
    public static IReadOnlyList<AudioEndpointInfo> TidyBluetooth(IReadOnlyList<AudioEndpointInfo> endpoints)
    {
        var headsets = endpoints.Where(e => e.Bus == AudioBus.Bluetooth).Select(e => HeadsetName(e.Name))
            .Where(n => n.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (headsets.Count == 0) return endpoints;
        string? HeadsetOf(AudioEndpointInfo e) =>
            e.Bus is AudioBus.Bluetooth or AudioBus.Unknown && HeadsetName(e.Name) is { Length: > 0 } n && headsets.Contains(n) ? n : null;

        var kept = endpoints.Where(e => HeadsetOf(e) is null).ToList();
        foreach (var headset in endpoints.Where(e => HeadsetOf(e) is not null).GroupBy(e => HeadsetOf(e)!, StringComparer.OrdinalIgnoreCase))
        {
            if (!headset.Any(e => e.IsActive)) continue;
            foreach (var flow in new[] { AudioFlow.Output, AudioFlow.Input })
            {
                var best = headset.Where(e => e.Flow == flow).OrderByDescending(e => e.IsActive).ThenBy(e => e.IsBluetoothHandsFree)
                    .ThenByDescending(e => e.IsDefault).FirstOrDefault();
                if (best is not null) kept.Add(best with { Bus = AudioBus.Bluetooth });
            }
        }
        return kept;
    }

    /// <summary>The headset's own name in a Bluetooth endpoint's name: "Headphones (WH-1000XM4)" and "Headset (WH-1000XM4 Hands-Free)" both give "WH-1000XM4".</summary>
    public static string HeadsetName(string endpointName)
    {
        var name = endpointName.Trim();
        var open = name.IndexOf('(');
        if (open >= 0 && name.EndsWith(')')) name = name[(open + 1)..^1];
        foreach (var mode in new[] { "Hands-Free", "Hands Free", "Stereo" })
        {
            var at = name.IndexOf(mode, StringComparison.OrdinalIgnoreCase);
            if (at > 0) name = name[..at];
        }
        return name.Trim();
    }

    private static string? KeepHint(AudioDeviceRow old, AudioDeviceRow updated)
    {
        if (old.Hint is null) return updated.Hint;
        if (updated.Muted != true && Localization.CoreText.SaysAny(old.Hint, "Core.Audio.HintMicMuted", "Core.Audio.HintSpeakerMuted"))
            return updated.Hint;
        var low = updated.Flow == AudioFlow.Output ? LowOutputVolume : LowInputVolume;
        if ((updated.Volume is not { } nv || nv >= low) && Localization.CoreText.SaysAny(old.Hint, "Core.Audio.HintMicLow", "Core.Audio.HintSpeakerLow"))
            return updated.Hint;
        return old.Hint;
    }

    /// <summary>Rows from the plain device list, when Core Audio's full reader isn't there (only active devices, no mute or level).</summary>
    public static AudioDevicesReport FromDevices(IReadOnlyList<AudioDevice> devices, string? notice) =>
        new(devices.OrderBy(d => d.Flow).ThenByDescending(d => d.IsDefault).Select(d => new AudioDeviceRow(d.Id, d.Name, d.Flow,
            d.Flow == AudioFlow.Output ? "Speaker" : "Microphone", AudioEndpointState.Active, d.IsDefault, null, null, AudioDeviceOutcome.NotTested, NotTested)).ToList(),
            notice);

    private static AudioDeviceRow Row(AudioEndpointInfo e, bool policy)
    {
        var output = e.Flow == AudioFlow.Output;
        var kind = KindOf(e);
        if (!e.IsActive)
        {
            var hint = e.IsDisplayAudio && e.State != AudioEndpointState.Disabled
                ? Localization.CoreText.L("Core.Audio.HintConnectDisplaySpeakers")
                : e.Reconnect;
            IReadOnlyList<AreaAction>? on = policy && e.State == AudioEndpointState.Disabled
                ? [new AreaAction(RemediationKind.EnableAudioEndpoint, $"Turn on {e.Name}", e.Id, e.Name)]
                : null;
            return new(e.Id, e.Name, e.Flow, kind, e.State, e.IsDefault, null, null, AudioDeviceOutcome.Skipped, e.FriendlyState, Hint: hint, Actions: on);
        }
        var actions = new List<AreaAction>();
        if (e.Muted == true) actions.Add(new AreaAction(RemediationKind.UnmuteAudioEndpoint, "Unmute", e.Id, e.Name));
        if (e.Volume is { } v && v < (output ? LowOutputVolume : LowInputVolume))
            actions.Add(new AreaAction(RemediationKind.RaiseAudioVolume, output ? "Raise volume to 50%" : "Raise level to 80%", e.Id, e.Name));
        var hintActive = e.IsDisplayAudio ? Localization.CoreText.L("Core.Audio.HintDisplayAudioActive") : null;
        return new(e.Id, e.Name, e.Flow, kind, e.State, e.IsDefault, e.Muted, e.Volume, AudioDeviceOutcome.NotTested, NotTested, Hint: hintActive,
            Actions: actions.Count > 0 ? actions : null);
    }

    /// <summary>The loudest 100 ms (RMS) and the peak of a recording.</summary>
    public static MicLevel Measure(ReadOnlySpan<float> s, int sampleRate)
    {
        if (s.IsEmpty || sampleRate <= 0) return new(AudioMath.SilenceDbfs, AudioMath.SilenceDbfs, true, false);
        var block = Math.Max(16, sampleRate / 10);
        double loudest = 0;
        for (var o = 0; o < s.Length; o += block)
            loudest = Math.Max(loudest, AudioMath.Rms(s.Slice(o, Math.Min(block, s.Length - o))));
        var peak = AudioMath.Peak(s);
        var levelDb = AudioMath.ToDbfs(loudest);
        var peakDb = AudioMath.ToDbfs(peak);
        return new(Math.Round(levelDb, 1), Math.Round(peakDb, 1), peak == 0, peakDb >= ToneAnalyzer.ClipDbfs);
    }

    /// <summary>A microphone's result from its recording: no signal (Failed), very low (Warning, speak closer), clipping (Warning) or OK.</summary>
    public static AudioDeviceRow Judge(AudioDeviceRow row, MicLevel level, bool privacyBlocked)
    {
        row = row with { LevelDbfs = level.LevelDbfs, PeakDbfs = level.PeakDbfs };
        if (privacyBlocked && level.DigitalSilence)
            return row with { Outcome = AudioDeviceOutcome.Failed, Result = "Blocked by privacy settings", Hint = AudioVerdicts.PrivacyMessage };
        if (level.LevelDbfs < NoSignalDbfs)
            return row with
            {
                Outcome = AudioDeviceOutcome.Failed, Result = NoSignal,
                Hint = row.Muted == true ? Localization.CoreText.L("Core.Audio.HintMicMuted")
                    : row.Volume is { } v && v < LowInputVolume ? Localization.CoreText.L("Core.Audio.HintMicLow")
                    : Localization.CoreText.L("Core.Audio.HintMicNoSignal"),
            };
        if (level.LevelDbfs < LowLevelDbfs)
            return row with { Outcome = AudioDeviceOutcome.Warning, Result = "Very low level", Hint = Localization.CoreText.L("Core.Audio.HintSpeakCloser") };
        if (level.Clipped)
            return row with { Outcome = AudioDeviceOutcome.Warning, Result = "Too loud (clipping)", Hint = Localization.CoreText.L("Core.Audio.HintSpeakFurther") };
        return row with { Outcome = AudioDeviceOutcome.Passed, Result = "Picked up sound", Hint = null };
    }

    /// <summary>An output's result from what the person heard.</summary>
    public static AudioDeviceRow Answer(AudioDeviceRow row, SoundCheckAnswer heard)
    {
        var mono = row.Channels == 1;
        return heard switch
        {
            SoundCheckAnswer.Both => row with { Heard = heard, Outcome = AudioDeviceOutcome.Passed, Result = mono ? "Heard (one channel)" : "Heard on both sides", Hint = null },
            SoundCheckAnswer.OnlyLeft => row with { Heard = heard, Outcome = AudioDeviceOutcome.Failed, Result = Localization.CoreText.L("Core.Audio.ResultOnlyLeft"),
                Hint = Localization.CoreText.L("Core.Audio.HintOnlyLeft") },
            SoundCheckAnswer.OnlyRight => row with { Heard = heard, Outcome = AudioDeviceOutcome.Failed, Result = Localization.CoreText.L("Core.Audio.ResultOnlyRight"),
                Hint = Localization.CoreText.L("Core.Audio.HintOnlyRight") },
            _ => row with { Heard = heard, Outcome = AudioDeviceOutcome.Failed, Result = "Not heard",
                Hint = row.Muted == true ? Localization.CoreText.L("Core.Audio.HintSpeakerMuted")
                    : row.Volume is { } v && v < LowOutputVolume ? Localization.CoreText.L("Core.Audio.HintSpeakerLow")
                    : row.Kind.StartsWith("HDMI", StringComparison.Ordinal) ? "Check the monitor or TV has speakers and its own volume is up."
                    : Localization.CoreText.L("Core.Audio.HintUseCantHearSound") },
        };
    }

    /// <summary>The test's verdict: any device Failed is Failed, any Warning is Warning, devices left to test is Warning (waiting), else Passed.</summary>
    public static (DiagnosticStatus Status, string Message) Outcome(AudioDevicesReport r)
    {
        var testable = r.Devices.Count(d => d.Testable);
        if (r.Devices.Count == 0) return (DiagnosticStatus.Error, r.Notice ?? Localization.CoreText.L("Core.Audio.NoDevicesFound"));
        if (testable == 0 && r.Tested == 0) return (DiagnosticStatus.Error, Localization.CoreText.L("Core.Audio.NoActiveDevice"));
        var failed = r.Devices.Where(d => d.Outcome == AudioDeviceOutcome.Failed).ToList();
        var warned = r.Devices.Where(d => d.Outcome == AudioDeviceOutcome.Warning).ToList();
        var left = r.Untested;
        string Names(IEnumerable<AudioDeviceRow> rows) => string.Join(", ", rows.Select(d => d.Name));
        if (failed.Count > 0) return (DiagnosticStatus.Error, $"{AreaModuleBase.Plural(failed.Count, "device")} failed: {Names(failed)}.");
        if (warned.Count > 0) return (DiagnosticStatus.Warning, $"{AreaModuleBase.Plural(warned.Count, "device")} need a look: {Names(warned)}.");
        if (left > 0)
            return (DiagnosticStatus.Warning, r.Tested == 0
                ? $"{AreaModuleBase.Plural(testable, "device")} to test. Play each speaker and record each microphone."
                : $"{r.Tested} of {r.Tested + left} devices tested. {AreaModuleBase.Plural(left, "device")} left.");
        return (DiagnosticStatus.Ok, $"Passed: all {AreaModuleBase.Plural(r.Tested, "speaker and microphone", "speakers and microphones")} worked.");
    }

    public static DiagnosticResult ToResult(AudioDevicesReport r)
    {
        var (status, msg) = Outcome(r);
        var awaiting = r.Devices.Count > 0 && r.Devices.Any(d => d.Testable)
            && !r.Devices.Any(d => d.Outcome is AudioDeviceOutcome.Failed or AudioDeviceOutcome.Warning)
            && r.Untested > 0;
        return new DiagnosticResult<AudioDevicesReport>(ModuleSlugs.AudioDevices, status, msg, DateTimeOffset.Now, r) { AwaitingUser = awaiting };
    }

    public static AudioDevicesReport Replace(AudioDevicesReport r, AudioDeviceRow row) =>
        r with { Devices = r.Devices.Select(d => d.Id == row.Id ? row : d).ToList() };
}

/// <summary>The per-device sound test as the Interactive tests page drives it (the module lives in its own DLL).</summary>
public interface IAudioDevicesTestModule : IAudioTestModule
{
    /// <summary>The device being played or recorded now; null when idle.</summary>
    string? BusyId { get; }
    /// <summary>The live microphone level while recording (dBFS), for the meter.</summary>
    double LiveLevelDbfs { get; }
    /// <summary>Raised on each meter update while recording (on the capture thread).</summary>
    event Action? LevelChanged;
    AudioDevicesReport Report { get; }
    bool HasRecording(string inputId);
    Task<DiagnosticResult> PlayAsync(string outputId, CancellationToken cancellationToken = default);
    DiagnosticResult? Answer(string outputId, SoundCheckAnswer heard);
    Task<DiagnosticResult> RecordAsync(string inputId, CancellationToken cancellationToken = default);
    Task<DiagnosticResult> PlayBackAsync(string inputId, string? outputId = null, CancellationToken cancellationToken = default);
    DiagnosticResult Reset();
    /// <summary>Seeds the module's in-memory device list from a result restored into <see cref="ResultStore"/> across restarts.</summary>
    void Restore(AudioDevicesReport report) { }
    /// <summary>Watches for audio devices being plugged in, unplugged, enabled, or disabled. Dispose to stop.</summary>
    IDisposable WatchDevices(Action onChanged) => AudioNoOpWatch.Instance;
    /// <summary>
    /// Re-reads the device list in place (keeping existing results) without entering a Running state. Call it on the page's thread: after the
    /// read it continues there, asks <paramref name="stillWanted"/> and stores the list in one go, so nothing the person pressed meanwhile is
    /// overwritten. A read that fails changes nothing.
    /// </summary>
    Task RefreshDevicesAsync(Func<bool> stillWanted, CancellationToken cancellationToken = default) => Task.CompletedTask;
}
