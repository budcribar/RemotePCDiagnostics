using System.Globalization;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Audio;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// Linux Sound check: reports PipeWire/PulseAudio or ALSA audio outputs and inputs, default devices,
/// mute/volume state, and active audio streams.
/// </summary>
public sealed class LinuxSoundCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log = null)
    : LinuxCheck(files, commands, log)
{
    public override string Name => ModuleSlugs.Sound;
    public override Guid Id => ModuleIds.Sound;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Sound check");
    protected override string FailedMessage => "Audio devices couldn't be read.";

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress?.ReportStep(1, 1, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.Audio"));
        var source = new LinuxAudioStateSource(Files, Commands);
        var state = await source.ReadAsync(ct).ConfigureAwait(false);

        if (!state.Available)
        {
            var card = new AreaCard("sound-outputs", "Audio devices", AreaLevel.Warning, "No audio devices",
                state.Error ?? "Audio state couldn't be read.", ["Device", "Status"], []);
            return new AreaReport([card], state.Error ?? "No audio devices found", DiagnosticStatus.Warning);
        }

        var outputs = state.Endpoints.Where(e => e.Flow == AudioFlow.Output).ToList();
        var inputs = state.Endpoints.Where(e => e.Flow == AudioFlow.Input).ToList();
        var defaultOut = outputs.FirstOrDefault(e => e.IsDefault) ?? outputs.FirstOrDefault();
        var defaultIn = inputs.FirstOrDefault(e => e.IsDefault) ?? inputs.FirstOrDefault();

        var warnings = new List<string>();
        if (outputs.Count == 0) warnings.Add("No audio output devices found");
        if (defaultOut?.Muted == true) warnings.Add($"Default output ({defaultOut.Name}) is muted");
        if (defaultOut?.Volume is < 0.05) warnings.Add(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Sound.LowVolume", Math.Round(defaultOut.Volume.Value * 100)));
        if (defaultIn?.Muted == true) warnings.Add($"Default microphone ({defaultIn.Name}) is muted");

        var cards = new List<AreaCard>
        {
            new("sound-outputs", "Playback devices (outputs)",
                outputs.Count == 0 || defaultOut?.Muted == true ? AreaLevel.Warning : AreaLevel.Ok,
                AreaModuleBase.Plural(outputs.Count, "output"),
                defaultOut is not null ? $"Default: {defaultOut.Name}" : "No default output",
                ["Device", "State"],
                outputs.Select(ToRow).ToList(),
                EmptyText: "No audio outputs detected."),
            new("sound-inputs", "Recording devices (microphones)",
                defaultIn?.Muted == true ? AreaLevel.Warning : AreaLevel.Ok,
                AreaModuleBase.Plural(inputs.Count, "microphone"),
                defaultIn is not null ? $"Default: {defaultIn.Name}" : "No default microphone",
                ["Device", "State"],
                inputs.Select(ToRow).ToList(),
                EmptyText: "No microphones detected."),
        };

        if (state.Sessions.Count > 0)
        {
            cards.Add(new AreaCard(
                "sound-sessions", "Active audio streams", AreaLevel.Neutral,
                AreaModuleBase.Plural(state.Sessions.Count, "stream"),
                "PipeWire / PulseAudio",
                ["App", "Volume"],
                state.Sessions.Select(s => new AreaRow(
                    AreaLevel.Neutral,
                    [s.ProcessName, $"{Math.Round(s.Volume * 100).ToString(CultureInfo.InvariantCulture)}%{(s.Muted ? " (muted)" : "")}{(s.Active ? "" : " (paused)")}"])).ToList()));
        }

        var summary = warnings.Count > 0
            ? warnings[0]
            : $"{AreaModuleBase.Plural(outputs.Count, "output")}, {AreaModuleBase.Plural(inputs.Count, "microphone")} ready";

        return new AreaReport(cards, summary, AreaReport.Worst(cards.Select(c => c.Level)));
    }

    private static AreaRow ToRow(AudioEndpointInfo e)
    {
        var vol = e.Volume.HasValue ? $"{Math.Round(e.Volume.Value * 100).ToString(CultureInfo.InvariantCulture)}%" : "";
        var status = e.Muted == true ? "Muted" : (vol.Length > 0 ? vol : e.FriendlyState);
        if (e.IsDefault) status += " (Default)";
        var level = e.IsDefault && e.Muted == true ? AreaLevel.Warning : AreaLevel.Ok;
        return new AreaRow(level, [e.Name, status], Detail: e.DeviceFormat);
    }
}
