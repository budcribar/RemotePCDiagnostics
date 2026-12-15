using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Simulation;
using RemotePCDiagnostics.Core.VideoPlayback;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Linux backend for <see cref="VideoPlaybackModule"/>: decodes the bundled 1080p30 H.264 clip in a loop via <c>ffmpeg</c>
/// (using VA-API hardware decode when available, else software decode), measures video decode engine load from DRM fdinfo
/// (<c>/proc/&lt;pid&gt;/fdinfo/*</c>) or <c>nvidia-smi</c>, and probes running media apps via <c>/proc</c> and <c>playerctl</c>.
/// </summary>
[HardwareAccess]
public sealed class LinuxVideoPlaybackSource : IVideoPlaybackSource
{
    public const string RelativeClipPath = "media/playback-test-1080p30.mp4";

    private readonly LinuxSystemFiles _files;
    private readonly SystemCommandRunner? _commands;
    private readonly string? _clipPathOverride;
    private readonly ConcurrentDictionary<int, byte> _activeChildPids = new();
    private readonly object _probeGate = new();
    private readonly object _installGate = new();
    private bool _vaapiProbed;
    private bool _ffmpegInstallAttempted;
    private IReadOnlyList<string>? _hwFormats;
    private string? _vaapiDevice;

    public LinuxVideoPlaybackSource(LinuxSystemFiles? files = null, SystemCommandRunner? commands = null, string? clipPathOverride = null)
    {
        _files = files ?? LinuxSystemFiles.Live;
        _commands = commands;
        _clipPathOverride = clipPathOverride;
    }

    public int SelfProcessId => Environment.ProcessId;
    public int LogicalProcessors => Environment.ProcessorCount;

    public VideoClipInfo? Clip
    {
        get
        {
            var path = _clipPathOverride ?? Path.Combine(AppContext.BaseDirectory, RelativeClipPath);
            if (!File.Exists(path)) return null;
            return new VideoClipInfo(path, VideoFormats.H264, 1920, 1080, 30.0, TimeSpan.FromSeconds(8), HasAudio: false);
        }
    }

    public IReadOnlyList<string>? ReadHardwareDecodeFormats()
    {
        EnsureVaapiProbed();
        return _hwFormats;
    }

    public IVideoStreamDecoder OpenStream(int index)
    {
        var clip = Clip ?? throw new VideoPlaybackUnavailableException("The test video is missing from this install. Reinstall the app.", notSupported: false);
        EnsureVaapiProbed();
        var useVaapi = _vaapiDevice is not null && _hwFormats?.Contains(VideoFormats.H264) == true;
        try
        {
            return new FfmpegVideoStreamDecoder(clip, useVaapi ? _vaapiDevice : null, _activeChildPids);
        }
        catch (VideoPlaybackUnavailableException) when (TryInstallFfmpeg())
        {
            return new FfmpegVideoStreamDecoder(clip, useVaapi ? _vaapiDevice : null, _activeChildPids);
        }
    }

    private bool TryInstallFfmpeg()
    {
        if (_commands is null || !_commands.HasAdminRights)
            return false;

        lock (_installGate)
        {
            if (_ffmpegInstallAttempted)
                return false;
            _ffmpegInstallAttempted = true;

            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(5));
                var updateTimeout = TimeSpan.FromMinutes(2);
                var installTimeout = TimeSpan.FromMinutes(3);
                if (File.Exists("/usr/bin/apt-get") || File.Exists("/bin/apt-get"))
                {
                    _ = _commands.RunAdminToolAsync("apt-get", ["update"], updateTimeout, cts.Token).GetAwaiter().GetResult();
                    var res = _commands.RunAdminToolAsync("apt-get", ["install", "-y", "ffmpeg"], installTimeout, cts.Token).GetAwaiter().GetResult();
                    return res is { ExitCode: 0 };
                }
                if (File.Exists("/usr/bin/dnf") || File.Exists("/bin/dnf"))
                {
                    var res = _commands.RunAdminToolAsync("dnf", ["install", "-y", "ffmpeg"], installTimeout, cts.Token).GetAwaiter().GetResult();
                    return res is { ExitCode: 0 };
                }
                if (File.Exists("/usr/bin/pacman") || File.Exists("/bin/pacman"))
                {
                    var res = _commands.RunAdminToolAsync("pacman", ["-S", "--noconfirm", "ffmpeg"], installTimeout, cts.Token).GetAwaiter().GetResult();
                    return res is { ExitCode: 0 };
                }
                if (File.Exists("/usr/bin/zypper") || File.Exists("/bin/zypper"))
                {
                    var res = _commands.RunAdminToolAsync("zypper", ["--non-interactive", "install", "ffmpeg"], installTimeout, cts.Token).GetAwaiter().GetResult();
                    return res is { ExitCode: 0 };
                }
            }
            catch
            {
                // Fall through and surface the missing-ffmpeg message.
            }
            return false;
        }
    }

    public IGpuEngineMeter OpenEngineMeter() => new LinuxVideoEngineMeter(_files, _commands, SelfProcessId, _activeChildPids);

    public IReadOnlyList<MediaProcess> ReadProcesses()
    {
        var list = new List<MediaProcess>();
        foreach (var entry in _files.Names("/proc"))
        {
            if (!int.TryParse(entry, NumberStyles.None, CultureInfo.InvariantCulture, out var pid) || pid <= 0)
                continue;
            var comm = _files.Text($"/proc/{pid}/comm");
            if (string.IsNullOrWhiteSpace(comm)) continue;
            var stat = _files.Text($"/proc/{pid}/stat");
            if (ParseProcStatCpuSeconds(stat) is not { } cpuSec) continue;
            list.Add(new MediaProcess(pid, comm.Trim(), TimeSpan.FromSeconds(cpuSec)));
        }
        return list;
    }

    public IReadOnlyList<MediaSessionInfo> ReadMediaSessions()
    {
        if (_commands is null) return [];
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            var res = _commands.RunAsync("playerctl", ["-a", "metadata", "--format", "{{playerName}}|{{status}}"],
                TimeSpan.FromSeconds(2), cts.Token).GetAwaiter().GetResult();
            if (res is not { ExitCode: 0 } || string.IsNullOrWhiteSpace(res.StdOut))
                return [];
            return ParsePlayerctlSessions(res.StdOut);
        }
        catch
        {
            return [];
        }
    }

    private void EnsureVaapiProbed()
    {
        lock (_probeGate)
        {
            if (_vaapiProbed) return;
            _vaapiProbed = true;

            foreach (var node in _files.Names("/dev/dri"))
            {
                if (node.StartsWith("renderD", StringComparison.Ordinal))
                {
                    _vaapiDevice = "/dev/dri/" + node;
                    break;
                }
            }

            if (_commands is null) return;
            if (_vaapiDevice is null) return;
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                var args = new[] { "--display", "drm", "--device", _vaapiDevice };
                var res = _commands.RunAsync("vainfo", args, TimeSpan.FromSeconds(3), cts.Token).GetAwaiter().GetResult();
                if (res is { ExitCode: 0 })
                    _hwFormats = ParseVaapiFormats(res.StdOut + "\n" + res.StdErr);
                if (_hwFormats?.Contains(VideoFormats.H264, StringComparer.OrdinalIgnoreCase) != true
                    && Clip is { } clip && ProbeH264Vaapi(clip, _vaapiDevice))
                    _hwFormats = [.. (_hwFormats ?? []).Append(VideoFormats.H264).Distinct(StringComparer.OrdinalIgnoreCase)];
            }
            catch { }
        }
    }

    private bool ProbeH264Vaapi(VideoClipInfo clip, string device)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var args = new[]
            {
                "-hide_banner", "-loglevel", "error", "-hwaccel", "vaapi", "-hwaccel_device", device,
                "-i", clip.Path, "-frames:v", "1", "-f", "null", "-",
            };
            var result = _commands!.RunAsync("ffmpeg", args, TimeSpan.FromSeconds(5), cts.Token).GetAwaiter().GetResult();
            return result is { ExitCode: 0, TimedOut: false };
        }
        catch { return false; }
    }

    /// <summary>Parses <c>vainfo</c> stdout into <see cref="VideoFormats"/> names supported for hardware decode.</summary>
    public static IReadOnlyList<string> ParseVaapiFormats(string? vainfoOutput)
    {
        if (string.IsNullOrWhiteSpace(vainfoOutput)) return [];
        var list = new List<string>();
        void Check(string name, string token)
        {
            if (vainfoOutput.Contains(token, StringComparison.OrdinalIgnoreCase))
                list.Add(name);
        }
        Check(VideoFormats.H264, "VAProfileH264");
        Check(VideoFormats.Hevc, "VAProfileHEVC");
        Check(VideoFormats.Vp9, "VAProfileVP9");
        Check(VideoFormats.Av1, "VAProfileAV1");
        return list;
    }

    /// <summary>Parses <c>playerctl -a metadata --format '{{playerName}}|{{status}}'</c> lines.</summary>
    public static IReadOnlyList<MediaSessionInfo> ParsePlayerctlSessions(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return [];
        var list = new List<MediaSessionInfo>();
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var sep = raw.IndexOf('|');
            if (sep <= 0) continue;
            var name = raw[..sep].Trim();
            var status = raw[(sep + 1)..].Trim();
            if (name.Length > 0)
                list.Add(new MediaSessionInfo(name, string.Equals(status, "Playing", StringComparison.OrdinalIgnoreCase)));
        }
        return list;
    }

    /// <summary>Extracts user+system CPU seconds from a Linux <c>/proc/&lt;pid&gt;/stat</c> line (assuming 100 Hz USER_HZ).</summary>
    internal static double? ParseProcStatCpuSeconds(string? stat)
    {
        if (string.IsNullOrWhiteSpace(stat)) return null;
        var close = stat.LastIndexOf(')');
        if (close < 0 || close + 2 >= stat.Length) return null;
        var fields = stat[(close + 2)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        // After ')': field 0 = state (3), ..., field 11 = utime (14), field 12 = stime (15).
        if (fields.Length <= 12) return null;
        if (!long.TryParse(fields[11], NumberStyles.Integer, CultureInfo.InvariantCulture, out var utime)) return null;
        if (!long.TryParse(fields[12], NumberStyles.Integer, CultureInfo.InvariantCulture, out var stime)) return null;
        return (utime + stime) / 100.0;
    }

    private sealed class FfmpegVideoStreamDecoder : IVideoStreamDecoder
    {
        private readonly VideoClipInfo _clip;
        private readonly bool _hwDecode;
        private readonly ConcurrentDictionary<int, byte> _activePids;
        private readonly Process _process;
        private readonly int _pid;
        private long _emittedFrames;
        private long _decodedFrames;
        private long _initialFrameOffset = -1;
        private volatile bool _disposed;

        public VideoStreamInfo Info { get; }

        public FfmpegVideoStreamDecoder(VideoClipInfo clip, string? vaapiDevice, ConcurrentDictionary<int, byte> activePids)
        {
            _clip = clip;
            _hwDecode = !string.IsNullOrWhiteSpace(vaapiDevice);
            _activePids = activePids;

            var psi = new ProcessStartInfo("ffmpeg")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            psi.ArgumentList.Add("-hide_banner");
            psi.ArgumentList.Add("-loglevel");
            psi.ArgumentList.Add("error");
            psi.ArgumentList.Add("-stats_period");
            psi.ArgumentList.Add("0.03");
            psi.ArgumentList.Add("-progress");
            psi.ArgumentList.Add("pipe:1");
            if (_hwDecode)
            {
                psi.ArgumentList.Add("-hwaccel");
                psi.ArgumentList.Add("vaapi");
                psi.ArgumentList.Add("-hwaccel_device");
                psi.ArgumentList.Add(vaapiDevice!);
            }
            psi.ArgumentList.Add("-re");
            psi.ArgumentList.Add("-stream_loop");
            psi.ArgumentList.Add("-1");
            psi.ArgumentList.Add("-i");
            psi.ArgumentList.Add(clip.Path);
            psi.ArgumentList.Add("-an");
            psi.ArgumentList.Add("-f");
            psi.ArgumentList.Add("null");
            psi.ArgumentList.Add("-");

            try
            {
                _process = Process.Start(psi) ?? throw new VideoPlaybackUnavailableException("Couldn't start ffmpeg.", notSupported: false);
            }
            catch (Win32Exception)
            {
                throw new VideoPlaybackUnavailableException("FFmpeg isn't installed on this Linux PC. Install ffmpeg to run the video playback test.", notSupported: false);
            }
            catch (FileNotFoundException)
            {
                throw new VideoPlaybackUnavailableException("FFmpeg isn't installed on this Linux PC. Install ffmpeg to run the video playback test.", notSupported: false);
            }

            try { _process.StandardInput.Close(); } catch { }
            _pid = _process.Id;
            _activePids[_pid] = 0;
            Info = new VideoStreamInfo(_hwDecode ? "VA-API H.264 (ffmpeg)" : "FFmpeg H.264 (software)", _hwDecode, clip.FramesPerSecond);
        }

        public DecodedSample Next()
        {
            while (_emittedFrames >= _decodedFrames)
            {
                if (_disposed)
                    throw new ObjectDisposedException(nameof(FfmpegVideoStreamDecoder));

                var line = _process.StandardOutput.ReadLine();
                if (line is null)
                {
                    if (_disposed)
                        throw new ObjectDisposedException(nameof(FfmpegVideoStreamDecoder));
                    var err = "";
                    try { err = _process.StandardError.ReadToEnd().Trim(); } catch { }
                    throw new InvalidOperationException(err.Length > 0 ? $"ffmpeg exited: {err}" : "ffmpeg stopped unexpectedly.");
                }

                if (line.StartsWith("frame=", StringComparison.OrdinalIgnoreCase)
                    && long.TryParse(line["frame=".Length..].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var frame)
                    && frame > _decodedFrames)
                {
                    if (_initialFrameOffset < 0)
                    {
                        // Start timestamps at the live edge of the first progress report so pre-roll frames decoded
                        // during ffmpeg startup aren't emitted in a burst with stale timestamps.
                        _initialFrameOffset = frame - 1;
                        _emittedFrames = _initialFrameOffset;
                    }
                    _decodedFrames = frame;
                }
            }

            var index = _emittedFrames++ - Math.Max(0, _initialFrameOffset);
            var ts = TimeSpan.FromSeconds(index / _clip.FramesPerSecond);
            return new DecodedSample(DecodedSampleKind.Video, ts, _hwDecode);
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            _activePids.TryRemove(_pid, out _);
            try { if (!_process.HasExited) _process.Kill(entireProcessTree: true); } catch { }
            try { _process.Dispose(); } catch { }
        }
    }

    internal sealed class LinuxVideoEngineMeter : IGpuEngineMeter
    {
        private readonly LinuxSystemFiles _files;
        private readonly SystemCommandRunner? _commands;
        private readonly int _selfPid;
        private readonly ConcurrentDictionary<int, byte> _childPids;
        private readonly Func<long> _nowNs;
        private Dictionary<string, LinuxGpuLoadSampler.FdinfoEngineSample>? _prev;
        private long _prevNs;
        private bool _nvidiaUnavailable;

        public LinuxVideoEngineMeter(
            LinuxSystemFiles files,
            SystemCommandRunner? commands,
            int selfPid,
            ConcurrentDictionary<int, byte> childPids,
            Func<long>? nowNs = null)
        {
            _files = files;
            _commands = commands;
            _selfPid = selfPid;
            _childPids = childPids;
            _nowNs = nowNs ?? (() => (long)(Stopwatch.GetTimestamp() * (1_000_000_000.0 / Stopwatch.Frequency)));
        }

        public IReadOnlyList<GpuEngineLoad> Sample()
        {
            var now = _nowNs();
            var current = ReadVideoEngines();
            var prev = _prev;
            var prevNs = _prevNs;
            _prev = current;
            _prevNs = now;

            if (prev is not null && current.Count > 0)
            {
                var dtNs = now - prevNs;
                double? bestDecode = null;
                foreach (var (key, cur) in current)
                {
                    if (!prev.TryGetValue(key, out var old)) continue;
                    double? pct = null;
                    if (cur.Cycles is { } c1 && old.Cycles is { } c0
                        && cur.TotalCycles is { } t1 && old.TotalCycles is { } t0
                        && t1 > t0 && c1 >= c0)
                    {
                        pct = (c1 - c0) * 100.0 / (t1 - t0);
                    }
                    else if (cur.TimeNs is { } n1 && old.TimeNs is { } n0 && n1 >= n0 && dtNs > 0)
                    {
                        pct = (n1 - n0) * 100.0 / dtNs;
                    }
                    if (pct is { } v && double.IsFinite(v))
                    {
                        var clamped = Math.Clamp(v, 0, 100);
                        bestDecode = bestDecode is { } b ? Math.Max(b, clamped) : clamped;
                    }
                }
                if (bestDecode is { } load)
                    return [new GpuEngineLoad(_selfPid, "VideoDecode", Math.Round(load, 1))];
            }

            if (_commands is not null && !_nvidiaUnavailable && ReadNvidiaDecoderPercent() is { } nvPct)
                return [new GpuEngineLoad(_selfPid, "VideoDecode", Math.Round(nvPct, 1))];

            return [];
        }

        private Dictionary<string, LinuxGpuLoadSampler.FdinfoEngineSample> ReadVideoEngines()
        {
            var pids = new HashSet<int> { _selfPid };
            foreach (var p in _childPids.Keys) pids.Add(p);

            var totals = new Dictionary<string, LinuxGpuLoadSampler.FdinfoEngineSample>(StringComparer.OrdinalIgnoreCase);
            var seenClients = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var pid in pids)
            {
                var dir = $"/proc/{pid}/fdinfo";
                foreach (var fd in _files.Names(dir))
                {
                    var lines = _files.Lines($"{dir}/{fd}");
                    if (lines.Count == 0) continue;
                    string? driver = null;
                    string? clientId = null;
                    Dictionary<string, long>? engineNs = null;
                    Dictionary<string, long>? cycles = null;
                    Dictionary<string, long>? totalCycles = null;

                    foreach (var raw in lines)
                    {
                        var colon = raw.IndexOf(':');
                        if (colon <= 0) continue;
                        var key = raw[..colon].Trim();
                        var val = raw[(colon + 1)..].Trim();

                        if (key.Equals("drm-driver", StringComparison.OrdinalIgnoreCase)) driver = val;
                        else if (key.Equals("drm-client-id", StringComparison.OrdinalIgnoreCase)) clientId = val;
                        else if (key.StartsWith("drm-engine-", StringComparison.OrdinalIgnoreCase))
                        {
                            var eng = key["drm-engine-".Length..];
                            if (IsVideoEngine(eng) && TryFirstLong(val, out var ns))
                                (engineNs ??= new(StringComparer.OrdinalIgnoreCase))[eng] = ns;
                        }
                        else if (key.StartsWith("drm-cycles-", StringComparison.OrdinalIgnoreCase))
                        {
                            var eng = key["drm-cycles-".Length..];
                            if (IsVideoEngine(eng) && TryFirstLong(val, out var c))
                                (cycles ??= new(StringComparer.OrdinalIgnoreCase))[eng] = c;
                        }
                        else if (key.StartsWith("drm-total-cycles-", StringComparison.OrdinalIgnoreCase))
                        {
                            var eng = key["drm-total-cycles-".Length..];
                            if (IsVideoEngine(eng) && TryFirstLong(val, out var tc))
                                (totalCycles ??= new(StringComparer.OrdinalIgnoreCase))[eng] = tc;
                        }
                    }

                    if (engineNs is null && (cycles is null || totalCycles is null)) continue;
                    if (!string.IsNullOrWhiteSpace(clientId) && !seenClients.Add($"{driver ?? ""}|{clientId}")) continue;

                    if (engineNs is not null)
                    {
                        foreach (var (eng, ns) in engineNs)
                        {
                            var k = $"{driver ?? "drm"}:{eng}";
                            totals[k] = totals.TryGetValue(k, out var existing)
                                ? existing with { TimeNs = (existing.TimeNs ?? 0) + ns }
                                : new LinuxGpuLoadSampler.FdinfoEngineSample(ns, null, null);
                        }
                    }
                    if (cycles is not null && totalCycles is not null)
                    {
                        foreach (var (eng, c) in cycles)
                        {
                            if (!totalCycles.TryGetValue(eng, out var tc)) continue;
                            var k = $"{driver ?? "drm"}:{eng}";
                            totals[k] = totals.TryGetValue(k, out var existing)
                                ? existing with { Cycles = (existing.Cycles ?? 0) + c, TotalCycles = Math.Max(existing.TotalCycles ?? 0, tc) }
                                : new LinuxGpuLoadSampler.FdinfoEngineSample(null, c, tc);
                        }
                    }
                }
            }
            return totals;
        }

        private static bool IsVideoEngine(string engine) =>
            engine.Contains("video", StringComparison.OrdinalIgnoreCase)
            || engine.Contains("vcs", StringComparison.OrdinalIgnoreCase)
            || engine.Contains("vcn", StringComparison.OrdinalIgnoreCase)
            || engine.Contains("dec", StringComparison.OrdinalIgnoreCase)
            || engine.Contains("uvd", StringComparison.OrdinalIgnoreCase);

        private double? ReadNvidiaDecoderPercent()
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                var res = _commands!.RunAsync("nvidia-smi", ["dmon", "-c", "1", "-s", "u"], TimeSpan.FromSeconds(2), cts.Token).GetAwaiter().GetResult();
                if (res is not { ExitCode: 0 } || string.IsNullOrWhiteSpace(res.StdOut))
                {
                    _nvidiaUnavailable = true;
                    return null;
                }
                foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (raw.StartsWith('#')) continue;
                    var cols = raw.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    // dmon -s u columns: gpu sm mem enc dec jpg ofa
                    if (cols.Length >= 5 && double.TryParse(cols[4], NumberStyles.Float, CultureInfo.InvariantCulture, out var dec) && dec is >= 0 and <= 100)
                        return dec;
                }
                return null;
            }
            catch
            {
                _nvidiaUnavailable = true;
                return null;
            }
        }

        private static bool TryFirstLong(string text, out long value)
        {
            value = 0;
            var span = text.Trim();
            var len = 0;
            while (len < span.Length && char.IsAsciiDigit(span[len])) len++;
            return len > 0 && long.TryParse(span[..len], NumberStyles.None, CultureInfo.InvariantCulture, out value);
        }

        public void Dispose() { }
    }
}
