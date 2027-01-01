using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Audio;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

public sealed class SpeakerToMicInteractiveTest(InteractiveTestContext page, AudioChoice audio) : InteractiveTest(page)
{
    public override string Id => "speakertomic";
    public override string Slug => ModuleSlugs.SpeakerToMic;
    public override string Icon => "sound";
    public override Type Pane => typeof(SpeakerToMicPane);
    public override InteractiveTestStatus Status => FromResult(L("Interactive.SpeakerToMic.SummaryDefault"), L("Interactive.SpeakerToMic.SummaryRunning"));

    private IAudioTestModule? Module => Page.Module<IAudioTestModule>(Slug);

    protected override Task RunAsync()
    {
        audio.ApplyTo(Module);
        return base.RunAsync();
    }

    public override void Cancel() => Module?.Cancel();
}
