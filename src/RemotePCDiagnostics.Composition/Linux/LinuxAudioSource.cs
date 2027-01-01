using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Audio;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Reads Linux audio outputs, inputs, defaults, mute/volume, and active streams via PipeWire/PulseAudio (<c>pactl</c>),
/// falling back to ALSA (<c>/proc/asound/cards</c>) when no session audio daemon is reachable.
/// </summary>
public sealed partial class LinuxAudioStateSource(LinuxSystemFiles? files = null, SystemCommandRunner? commands = null) : IAudioStateSource
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);
    private readonly LinuxSystemFiles _files = files ?? LinuxSystemFiles.Live;

    public async Task<AudioState> ReadAsync(CancellationToken ct = default)
    {
        if (commands is not null)
        {
            var info = await RunTextAsync("pactl", ["info"], ct).ConfigureAwait(false);
            if (info is not null)
            {
                var defaultSink = ExtractColon(info, "Default Sink");
                var defaultSource = ExtractColon(info, "Default Source");
                var sinksText = await RunTextAsync("pactl", ["list", "sinks"], ct).ConfigureAwait(false) ?? "";
                var sourcesText = await RunTextAsync("pactl", ["list", "sources"], ct).ConfigureAwait(false) ?? "";
                var inputsText = await RunTextAsync("pactl", ["list", "sink-inputs"], ct).ConfigureAwait(false) ?? "";

                var endpoints = new List<AudioEndpointInfo>();
                endpoints.AddRange(ParsePactlEndpoints(sinksText, AudioFlow.Output, defaultSink));
                endpoints.AddRange(ParsePactlEndpoints(sourcesText, AudioFlow.Input, defaultSource));
                var sessions = ParsePactlSinkInputs(inputsText);

                if (endpoints.Count > 0)
                    return new AudioState(endpoints, sessions, CanChangeSettings: false);
            }
        }

        // Fallback to ALSA /proc/asound/cards
        var alsa = ParseAlsaCards(_files.Lines("/proc/asound/cards"));
        if (alsa.Count > 0)
            return new AudioState(alsa, [], CanChangeSettings: false);

        return AudioState.Unavailable(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Audio.NoDevices"));
    }

    private async Task<string?> RunTextAsync(string tool, IReadOnlyList<string> args, CancellationToken ct)
    {
        if (commands is null) return null;
        var res = await commands.RunAsync(tool, args, Timeout, ct).ConfigureAwait(false);
        return res is { TimedOut: false, ExitCode: 0 } ? res.StdOut : null;
    }

    public static IReadOnlyList<AudioEndpointInfo> ParsePactlEndpoints(string text, AudioFlow flow, string? defaultName)
    {
        var list = new List<AudioEndpointInfo>();
        if (string.IsNullOrWhiteSpace(text)) return list;

        var prefix = flow == AudioFlow.Output ? "Sink #" : "Source #";
        var blocks = SplitBlocks(text, prefix);
        foreach (var block in blocks)
        {
            var name = ExtractColon(block, "Name");
            if (string.IsNullOrWhiteSpace(name)) continue;
            // Skip monitor sources (loopback of output sinks) from microphone list
            if (flow == AudioFlow.Input && name.EndsWith(".monitor", StringComparison.OrdinalIgnoreCase)) continue;

            var desc = ExtractColon(block, "Description") ?? name;
            var stateText = ExtractColon(block, "State") ?? "";
            var muteText = ExtractColon(block, "Mute");
            var muted = muteText is not null ? muteText.Equals("yes", StringComparison.OrdinalIgnoreCase) : (bool?)null;
            var volume = ParsePactlVolume(block);
            var format = ExtractColon(block, "Sample Specification");
            var bus = GuessLinuxBus(name, desc);
            var formFactor = GuessFormFactor(flow, name, desc);
            var isDefault = !string.IsNullOrWhiteSpace(defaultName) && string.Equals(name, defaultName, StringComparison.Ordinal);

            var state = stateText.Equals("SUSPENDED", StringComparison.OrdinalIgnoreCase)
                || stateText.Equals("IDLE", StringComparison.OrdinalIgnoreCase)
                || stateText.Equals("RUNNING", StringComparison.OrdinalIgnoreCase)
                ? AudioEndpointState.Active
                : AudioEndpointState.Active;

            var roles = isDefault
                ? new[] { AudioEndpointInfo.Console, AudioEndpointInfo.Multimedia, AudioEndpointInfo.Communications }
                : Array.Empty<string>();

            list.Add(new AudioEndpointInfo(
                Id: name,
                Name: desc,
                Flow: flow,
                State: state,
                Bus: bus,
                FormFactor: formFactor,
                InstanceId: name,
                DefaultFor: roles,
                Muted: muted,
                Volume: volume,
                DeviceFormat: format,
                Probe: AudioProbeOutcome.Ok));
        }
        return list;
    }

    public static IReadOnlyList<AudioSessionInfo> ParsePactlSinkInputs(string text)
    {
        var list = new List<AudioSessionInfo>();
        if (string.IsNullOrWhiteSpace(text)) return list;

        foreach (var block in SplitBlocks(text, "Sink Input #"))
        {
            var appName = ExtractProp(block, "application.name") ?? ExtractProp(block, "media.name") ?? "Unknown app";
            var pidStr = ExtractProp(block, "application.process.id");
            var pid = int.TryParse(pidStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out var p) ? p : 0;
            var muted = ExtractColon(block, "Mute")?.Equals("yes", StringComparison.OrdinalIgnoreCase) == true;
            var vol = ParsePactlVolume(block) ?? 1.0;
            var corked = ExtractColon(block, "Corked")?.Equals("yes", StringComparison.OrdinalIgnoreCase) == true;
            list.Add(new AudioSessionInfo(appName, pid, muted, vol, !corked));
        }
        return list;
    }

    public static IReadOnlyList<AudioEndpointInfo> ParseAlsaCards(IReadOnlyList<string> lines)
    {
        var list = new List<AudioEndpointInfo>();
        foreach (var raw in lines)
        {
            var m = AlsaCardRegex().Match(raw);
            if (!m.Success) continue;
            var index = m.Groups[1].Value;
            var shortName = m.Groups[2].Value.Trim();
            var desc = m.Groups[3].Value.Trim();
            var name = string.IsNullOrWhiteSpace(desc) ? shortName : desc;
            var bus = GuessLinuxBus(shortName, name);
            var isFirst = list.Count == 0;
            list.Add(new AudioEndpointInfo(
                Id: $"plughw:{index},0",
                Name: name,
                Flow: AudioFlow.Output,
                State: AudioEndpointState.Active,
                Bus: bus,
                FormFactor: GuessFormFactor(AudioFlow.Output, shortName, name),
                InstanceId: $"alsa:card{index}",
                DefaultFor: isFirst ? [AudioEndpointInfo.Console, AudioEndpointInfo.Multimedia] : [],
                Probe: AudioProbeOutcome.Ok));
        }
        return list;
    }

    private static List<string> SplitBlocks(string text, string headerPrefix)
    {
        var blocks = new List<string>();
        var current = new StringBuilder();
        foreach (var raw in text.Split('\n'))
        {
            if (raw.StartsWith(headerPrefix, StringComparison.Ordinal))
            {
                if (current.Length > 0) blocks.Add(current.ToString());
                current.Clear();
            }
            current.AppendLine(raw);
        }
        if (current.Length > 0) blocks.Add(current.ToString());
        return blocks;
    }

    private static string? ExtractColon(string text, string key)
    {
        var prefix = key + ":";
        foreach (var raw in text.Split('\n'))
        {
            var trimmed = raw.Trim();
            if (trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                var val = trimmed[prefix.Length..].Trim();
                return val.Length > 0 ? val : null;
            }
        }
        return null;
    }

    private static string? ExtractProp(string text, string propKey)
    {
        var prefix = propKey + " = ";
        foreach (var raw in text.Split('\n'))
        {
            var trimmed = raw.Trim();
            if (trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return trimmed[prefix.Length..].Trim().Trim('"');
        }
        return null;
    }

    private static double? ParsePactlVolume(string block)
    {
        var volLine = ExtractColon(block, "Volume");
        if (volLine is null) return null;
        var m = PercentRegex().Match(volLine);
        if (!m.Success) return null;
        return int.TryParse(m.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var pct)
            ? Math.Clamp(pct / 100.0, 0.0, 1.5)
            : null;
    }

    private static AudioBus GuessLinuxBus(string id, string name)
    {
        if (id.Contains("bluez", StringComparison.OrdinalIgnoreCase) || name.Contains("Bluetooth", StringComparison.OrdinalIgnoreCase))
            return AudioBus.Bluetooth;
        if (id.Contains("usb", StringComparison.OrdinalIgnoreCase) || name.Contains("USB", StringComparison.OrdinalIgnoreCase))
            return AudioBus.Usb;
        if (id.Contains("pci", StringComparison.OrdinalIgnoreCase) || id.Contains("hda", StringComparison.OrdinalIgnoreCase)
            || name.Contains("Built-in", StringComparison.OrdinalIgnoreCase) || name.Contains("HDMI", StringComparison.OrdinalIgnoreCase))
            return AudioBus.Internal;
        return AudioBus.Unknown;
    }

    private static string GuessFormFactor(AudioFlow flow, string id, string name)
    {
        if (flow == AudioFlow.Input) return "Microphone";
        if (id.Contains("hdmi", StringComparison.OrdinalIgnoreCase) || name.Contains("HDMI", StringComparison.OrdinalIgnoreCase)
            || name.Contains("DisplayPort", StringComparison.OrdinalIgnoreCase))
            return "DigitalAudioDisplayDevice";
        if (name.Contains("Headphone", StringComparison.OrdinalIgnoreCase)) return "Headphones";
        if (name.Contains("Headset", StringComparison.OrdinalIgnoreCase)) return "Headset";
        return "Speakers";
    }

    [GeneratedRegex(@"^\s*(\d+)\s+\[([^\]]+)\]:\s*(.+)$")]
    private static partial Regex AlsaCardRegex();

    [GeneratedRegex(@"(\d+)%")]
    private static partial Regex PercentRegex();
}

/// <summary>
/// Linux audio playback and capture using PipeWire/PulseAudio CLI tools (<c>paplay</c>/<c>parecord</c> or <c>aplay</c>/<c>arecord</c>).
/// </summary>
public sealed class LinuxAudioIo(IAudioStateSource stateSource, SystemCommandRunner? commands = null) : IAudioIo
{
    public IReadOnlyList<AudioDevice> ListDevices()
    {
        try
        {
            var state = stateSource.ReadAsync().GetAwaiter().GetResult();
            return state.Endpoints
                .Where(e => e.IsActive)
                .Select(e => new AudioDevice(e.Id, e.Name, e.Flow, e.Bus, e.IsDefault))
                .ToList();
        }
        catch { return []; }
    }

    public bool IsMicrophoneBlockedByPrivacy() => false;

    public async Task<int> PlayOnChannelAsync(PlayChannelRequest request, CancellationToken ct)
    {
        var stereo = new float[request.Tone.Length * 2];
        var offset = request.Channel == AudioChannel.Left ? 0 : 1;
        for (var i = 0; i < request.Tone.Length; i++)
            stereo[i * 2 + offset] = request.Tone[i];

        await PlayWavAsync(request.OutputId, stereo, request.SampleRate, channels: 2, ct).ConfigureAwait(false);
        return 2;
    }

    public Task PlaySamplesAsync(PlaySamplesRequest request, CancellationToken ct) =>
        PlayWavAsync(request.OutputId, request.Samples, request.SampleRate, channels: 1, ct);

    public async Task<RecordResult> RecordAsync(RecordRequest request, CancellationToken ct)
    {
        const int sampleRate = 48000;
        var samples = await RecordWavAsync(request.InputId, request.Duration, sampleRate, ct).ConfigureAwait(false);
        if (request.OnLevel is not null && samples.Length > 0)
        {
            double sum = 0;
            foreach (var s in samples) sum += s * s;
            var rms = Math.Sqrt(sum / samples.Length);
            var dbfs = rms > 1e-9 ? 20.0 * Math.Log10(rms) : -96.0;
            request.OnLevel(dbfs);
        }
        return new RecordResult(samples, sampleRate);
    }

    public async Task<PlayCaptureResult> PlayAndCaptureAsync(PlayCaptureRequest request, CancellationToken ct)
    {
        var toneDuration = TimeSpan.FromSeconds((double)request.Tone.Length / Math.Max(1, request.SampleRate));
        var totalDuration = request.LeadIn + toneDuration + request.Tail;
        if (totalDuration < TimeSpan.FromMilliseconds(500)) totalDuration = TimeSpan.FromMilliseconds(500);

        if (request.HalfDuplex)
        {
            await PlayWavAsync(request.OutputId, request.Tone, request.SampleRate, channels: 1, ct).ConfigureAwait(false);
            var mic = await RecordWavAsync(request.InputId, totalDuration, request.SampleRate, ct).ConfigureAwait(false);
            return new PlayCaptureResult(mic, request.SampleRate, null, request.SampleRate, false);
        }

        var recordTask = RecordWavAsync(request.InputId, totalDuration, request.SampleRate, ct);
        if (request.LeadIn > TimeSpan.Zero)
            await Task.Delay(request.LeadIn, ct).ConfigureAwait(false);
        await PlayWavAsync(request.OutputId, request.Tone, request.SampleRate, channels: 1, ct).ConfigureAwait(false);
        var captured = await recordTask.ConfigureAwait(false);
        return new PlayCaptureResult(captured, request.SampleRate, null, request.SampleRate, false);
    }

    /// <summary>
    /// Records the microphone for the whole time, then plays it back (the command-line tools can't pass sound through live, so it can't
    /// feed back either). The recording goes through the test's controller in 10 ms blocks, as a live stream would, so its levels and
    /// gain are judged the same way.
    /// </summary>
    public async Task<MonitorResult> MonitorAsync(MonitorRequest request, CancellationToken ct)
    {
        const int sampleRate = 48000;
        const int blockSize = sampleRate / 100;
        var recorded = await RecordWavAsync(request.InputId, request.Duration, sampleRate, ct).ConfigureAwait(false);
        var played = new List<float>(recorded.Length);
        var stoppedEarly = false;
        for (var start = 0; start < recorded.Length; start += blockSize)
        {
            var block = recorded.AsSpan(start, Math.Min(blockSize, recorded.Length - start)).ToArray();
            var gain = request.ProcessBlock(block, sampleRate);
            if (gain <= 0) { stoppedEarly = true; break; }
            foreach (var x in block) played.Add(Math.Clamp(x * gain, -1f, 1f));
        }
        if (played.Count > 0)
            await PlayWavAsync(request.OutputId, played.ToArray(), sampleRate, channels: 1, ct).ConfigureAwait(false);
        return new MonitorResult(sampleRate, false, stoppedEarly,
            request.HalfDuplex ? null : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Audio.RecordThenPlayNote"));
    }

    private async Task PlayWavAsync(string? outputId, float[] samples, int sampleRate, int channels, CancellationToken ct)
    {
        var temp = Path.Combine(Path.GetTempPath(), $"rpcd-audio-{Guid.NewGuid():N}.wav");
        try
        {
            WriteWav16(temp, samples, sampleRate, channels);
            var timeout = TimeSpan.FromSeconds(Math.Max(10, samples.Length / (double)Math.Max(1, sampleRate * channels) + 8));

            if (commands is not null)
            {
                var args = new List<string>();
                if (!string.IsNullOrWhiteSpace(outputId) && !outputId.StartsWith("plughw:", StringComparison.Ordinal))
                    args.AddRange(["--device", outputId]);
                args.Add(temp);

                var res = await commands.RunAsync("paplay", args, timeout, ct).ConfigureAwait(false);
                if (res is { TimedOut: false, ExitCode: 0 }) return;

                var aplayArgs = new List<string> { "-q" };
                if (!string.IsNullOrWhiteSpace(outputId) && outputId.StartsWith("plughw:", StringComparison.Ordinal))
                    aplayArgs.AddRange(["-D", outputId]);
                aplayArgs.Add(temp);
                var ares = await commands.RunAsync("aplay", aplayArgs, timeout, ct).ConfigureAwait(false);
                if (ares is { TimedOut: false, ExitCode: 0 }) return;

                var err = res?.StdErr.Trim() is { Length: > 0 } e ? e : ares?.StdErr.Trim();
                throw new AudioDeviceException(string.IsNullOrWhiteSpace(err) ? "Could not play audio (paplay/aplay unavailable)." : err);
            }
            throw new AudioDeviceException("No command runner available to play audio.");
        }
        finally
        {
            try { File.Delete(temp); } catch { }
        }
    }

    private async Task<float[]> RecordWavAsync(string? inputId, TimeSpan duration, int sampleRate, CancellationToken ct)
    {
        var temp = Path.Combine(Path.GetTempPath(), $"rpcd-rec-{Guid.NewGuid():N}.wav");
        try
        {
            var secs = Math.Max(1, (int)Math.Ceiling(duration.TotalSeconds));
            var timeout = TimeSpan.FromSeconds(secs + 8);
            if (commands is not null)
            {
                // Try arecord first since it natively supports -d <seconds> cleanly without SIGINT handling
                var arecordArgs = new List<string> { "-q", "-f", "S16_LE", "-c", "1", "-r", sampleRate.ToString(CultureInfo.InvariantCulture), "-d", secs.ToString(CultureInfo.InvariantCulture), temp };
                if (!string.IsNullOrWhiteSpace(inputId) && inputId.StartsWith("plughw:", StringComparison.Ordinal))
                    arecordArgs.InsertRange(0, ["-D", inputId]);
                var ares = await commands.RunAsync("arecord", arecordArgs, timeout, ct).ConfigureAwait(false);
                if (ares is { TimedOut: false, ExitCode: 0 } && File.Exists(temp))
                    return ReadWav16(temp);

                // Fallback to parecord with timeout
                var paArgs = new List<string> { "--file-format=wav", "--format=s16le", "--channels=1", $"--rate={sampleRate}" };
                if (!string.IsNullOrWhiteSpace(inputId) && !inputId.StartsWith("plughw:", StringComparison.Ordinal))
                    paArgs.Add($"--device={inputId}");
                paArgs.Add(temp);
                await commands.RunAsync("parecord", paArgs, duration + TimeSpan.FromMilliseconds(300), ct).ConfigureAwait(false);
                if (File.Exists(temp) && new FileInfo(temp).Length > 44)
                    return ReadWav16(temp);

                throw new AudioDeviceException("Could not record from microphone (arecord/parecord unavailable or failed).");
            }
            throw new AudioDeviceException("No command runner available to record audio.");
        }
        finally
        {
            try { File.Delete(temp); } catch { }
        }
    }

    public static void WriteWav16(string path, float[] samples, int sampleRate, int channels)
    {
        using var fs = File.Create(path);
        using var bw = new BinaryWriter(fs);
        var dataBytes = samples.Length * 2;
        bw.Write("RIFF"u8);
        bw.Write(36 + dataBytes);
        bw.Write("WAVE"u8);
        bw.Write("fmt "u8);
        bw.Write(16);
        bw.Write((short)1); // PCM
        bw.Write((short)channels);
        bw.Write(sampleRate);
        bw.Write(sampleRate * channels * 2);
        bw.Write((short)(channels * 2));
        bw.Write((short)16);
        bw.Write("data"u8);
        bw.Write(dataBytes);
        foreach (var s in samples)
            bw.Write((short)Math.Clamp((int)Math.Round(s * 32767f), short.MinValue, short.MaxValue));
    }

    public static float[] ReadWav16(string path)
    {
        var bytes = File.ReadAllBytes(path);
        if (bytes.Length <= 44) return [];
        var count = (bytes.Length - 44) / 2;
        var samples = new float[count];
        for (var i = 0; i < count; i++)
        {
            var sample = BitConverter.ToInt16(bytes, 44 + i * 2);
            samples[i] = sample / 32768f;
        }
        return samples;
    }
}
