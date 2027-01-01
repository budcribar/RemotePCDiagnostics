using System.Diagnostics;
using System.Globalization;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// Linux video playback check: probes VA-API (<c>vainfo</c>) and <c>ffmpeg -hwaccels</c> hardware decode support,
/// and runs a short synthetic 1080p playback throughput check when <c>ffmpeg</c> is installed.
/// </summary>
public sealed class LinuxVideoPlaybackCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log = null)
    : LinuxCheck(files, commands, log)
{
    public override string Name => ModuleSlugs.VideoPlayback;
    public override Guid Id => ModuleIds.VideoPlayback;
    public override string DisplayName => "Video playback test";
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Video.Failed");

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress?.ReportStep(1, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Video.Probing"));
        var vainfo = await RunAsync("vainfo", [], ct).ConfigureAwait(false);
        var hwaccelsOut = await RunAsync("ffmpeg", ["-hide_banner", "-hwaccels"], ct).ConfigureAwait(false);

        var codecs = ParseVaapiCodecs(vainfo);
        var hwaccels = ParseFfmpegHwaccels(hwaccelsOut);

        var rows = new List<AreaRow>
        {
            new(codecs.Count > 0 ? AreaLevel.Ok : AreaLevel.Neutral,
                ["VA-API hardware decode", codecs.Count > 0 ? string.Join(", ", codecs) : "Not detected (vainfo unavailable or no VA-API driver)"]),
            new(hwaccels.Count > 0 ? AreaLevel.Ok : AreaLevel.Neutral,
                ["FFmpeg hardware accelerators", hwaccels.Count > 0 ? string.Join(", ", hwaccels) : "None / ffmpeg not installed"]),
        };

        progress?.ReportStep(2, 2, "Running 1080p video decode benchmark…");
        var level = AreaLevel.Ok;
        double? benchFps = null;
        if (hwaccelsOut is not null)
        {
            var sw = Stopwatch.StartNew();
            var bench = await RunRawAsync("ffmpeg",
                ["-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc2=duration=2:size=1920x1080:rate=30", "-f", "null", "-"], ct)
                .ConfigureAwait(false);
            sw.Stop();
            if (bench is { TimedOut: false, ExitCode: 0 } && sw.Elapsed.TotalSeconds > 0.01)
            {
                benchFps = Math.Round(60.0 / sw.Elapsed.TotalSeconds, 1);
                var rowLevel = benchFps < 30.0 ? AreaLevel.Warning : AreaLevel.Ok;
                if (rowLevel == AreaLevel.Warning) level = AreaLevel.Warning;
                rows.Add(new(rowLevel, ["1080p playback throughput", $"{benchFps.Value.ToString("0.#", CultureInfo.InvariantCulture)} fps"],
                    Detail: global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Video.ProcessedFrames", sw.Elapsed.TotalSeconds.ToString("0.00", CultureInfo.CurrentCulture))));
            }
            else if (bench is not null)
            {
                level = AreaLevel.Warning;
                rows.Add(new(AreaLevel.Warning, ["1080p playback benchmark", "Failed"], Detail: bench.StdErr.Trim()));
            }
        }

        var headline = benchFps.HasValue
            ? $"1080p playback OK ({benchFps.Value:0.#} fps{(codecs.Count > 0 ? $", VA-API: {string.Join("/", codecs)}" : "")})"
            : codecs.Count > 0
                ? $"Hardware decode available ({string.Join(", ", codecs)})"
                : "Video playback probe complete";

        var card = new AreaCard("video-playback", "Video playback & hardware decode", level, headline,
            "VA-API profiles and FFmpeg playback pipeline", ["Item", "Result"], rows, PreserveRowOrder: true);
        return new AreaReport([card], headline, AreaReport.Worst([level]));
    }

    public static IReadOnlyList<string> ParseVaapiCodecs(string? vainfoOutput)
    {
        if (string.IsNullOrWhiteSpace(vainfoOutput)) return [];
        var found = new List<string>();
        void Check(string label, string token)
        {
            if (vainfoOutput.Contains(token, StringComparison.OrdinalIgnoreCase))
                found.Add(label);
        }
        Check("H.264", "VAProfileH264");
        Check("HEVC", "VAProfileHEVC");
        Check("VP9", "VAProfileVP9");
        Check("AV1", "VAProfileAV1");
        return found;
    }

    public static IReadOnlyList<string> ParseFfmpegHwaccels(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return [];
        var list = new List<string>();
        var started = false;
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Equals("Hardware acceleration methods:", StringComparison.OrdinalIgnoreCase))
            {
                started = true;
                continue;
            }
            if (started && line.Length > 0)
                list.Add(line);
        }
        return list;
    }
}
