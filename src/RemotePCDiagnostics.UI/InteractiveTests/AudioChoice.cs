using Microsoft.AspNetCore.Components;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Audio;
using RemotePCDiagnostics.Core.Localization;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>The speaker and microphone picked on the page: one choice for Speaker to microphone, Microphone to speaker and the Sound check.</summary>
public sealed class AudioChoice(InteractiveTestContext page)
{
    private IReadOnlyList<AudioDevice> _outputs = [];
    private IReadOnlyList<AudioDevice> _inputs = [];

    public string? OutputId { get; private set; }
    public string? InputId { get; private set; }
    public bool HalfDuplex { get; set; }
    public RenderFragment Outputs => Options(_outputs, OutputId);
    public RenderFragment Inputs => Options(_inputs, InputId);

    private IAudioTestModule? MicToSpeaker => page.Module<IAudioTestModule>(ModuleSlugs.MicToSpeaker);
    private IAudioTestModule? SpeakerToMic => page.Module<IAudioTestModule>(ModuleSlugs.SpeakerToMic);

    /// <summary>Lists the devices. Any of the three tests can list them.</summary>
    public void Load()
    {
        if ((MicToSpeaker ?? SpeakerToMic) is { } both)
        {
            _outputs = both.Devices(AudioFlow.Output);
            _inputs = both.Devices(AudioFlow.Input);
            OutputId ??= both.Settings.OutputId;
            InputId ??= both.Settings.InputId;
            HalfDuplex = both.Settings.HalfDuplex;
        }
        else if (page.Module<IAudioTestModule>(ModuleSlugs.SoundCheck) is { } soundCheck)
        {
            _outputs = soundCheck.Devices(AudioFlow.Output);
            OutputId ??= soundCheck.Settings.OutputId;
        }
    }

    public async Task RefreshAsync()
    {
        Load();
        await page.Diagnostics.RedetectAsync();
    }

    public void PickOutput(ChangeEventArgs e)
    {
        OutputId = e.Value?.ToString() is { Length: > 0 } v ? v : null;
        if (MicToSpeaker is { } m2s) m2s.Settings.OutputId = OutputId;
        if (SpeakerToMic is { } s2m) s2m.Settings.OutputId = OutputId;
    }

    public void PickInput(ChangeEventArgs e)
    {
        InputId = e.Value?.ToString() is { Length: > 0 } v ? v : null;
        if (MicToSpeaker is { } m2s) m2s.Settings.InputId = InputId;
        if (SpeakerToMic is { } s2m) s2m.Settings.InputId = InputId;
    }

    /// <summary>Tells a test which devices to use.</summary>
    public void ApplyTo(IAudioTestModule? module)
    {
        if (module is null) return;
        module.Settings.OutputId = OutputId;
        module.Settings.InputId = InputId;
        module.Settings.HalfDuplex = HalfDuplex;
    }

    private static RenderFragment Options(IReadOnlyList<AudioDevice> devices, string? selected) => builder =>
    {
        if (devices.Count == 0)
        {
            builder.OpenElement(0, "option");
            builder.AddAttribute(1, "value", "");
            builder.AddContent(2, L("Interactive.Device.NoneFound"));
            builder.CloseElement();
        }
        else
        {
            builder.OpenElement(3, "option");
            builder.AddAttribute(4, "value", "");
            builder.AddAttribute(5, "selected", selected is null);
            builder.AddContent(6, L("Interactive.Device.WindowsDefault"));
            builder.CloseElement();
            foreach (var d in devices)
            {
                builder.OpenElement(7, "option");
                builder.AddAttribute(8, "value", d.Id);
                builder.AddAttribute(9, "selected", d.Id == selected);
                builder.AddContent(10, OsTerminology.Adapt(d.Label));
                builder.CloseElement();
            }
        }
    };
}
