using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Audio;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

public sealed class MicToSpeakerInteractiveTest(InteractiveTestContext page, AudioChoice audio) : InteractiveTest(page)
{
    public override string Id => "mictospeaker";
    public override string Slug => ModuleSlugs.MicToSpeaker;
    public override string Icon => "sound";
    public override Type Pane => typeof(MicToSpeakerPane);
    public override InteractiveTestStatus Status => FromResult(L("Interactive.MicToSpeaker.SummaryDefault"), L("Interactive.MicToSpeaker.SummaryRunning"));

    public override bool WaitsForPerson => EndedWithoutVerdict;
    /// <summary>Without a report (the audio device couldn't be used) there is nothing to ask.</summary>
    public override bool AwaitsAnswer => WaitsForPerson && Result.Payload is MicToSpeakerReport;

    private IAudioTestModule? Module => Page.Module<IAudioTestModule>(Slug);

    protected override Task RunAsync()
    {
        audio.ApplyTo(Module);
        return base.RunAsync();
    }

    public override void Cancel() => Module?.Cancel();

    /// <summary>"I heard it" passes and "I didn't hear it" fails: either one is the verdict, so no Pass or Fail click is needed after it.</summary>
    public void Answer(bool heard)
    {
        var status = heard ? DiagnosticStatus.Ok : DiagnosticStatus.Error;
        if (Result.Payload is MicToSpeakerReport rep)
            Store.Set(new DiagnosticResult<MicToSpeakerReport>(Slug, status, heard ? L("Interactive.MicToSpeaker.HeardPassed") : L("Interactive.MicToSpeaker.HeardFailed"),
                DateTimeOffset.Now, rep with { HeardByListener = heard }));
        else
            Store.Set(new DiagnosticResult(Slug, status, heard ? L("Interactive.MicToSpeaker.HeardPassedShort") : L("Interactive.MicToSpeaker.HeardFailedShort"), DateTimeOffset.Now));
        Page.PersonResults[Slug] = Result;
        Page.PersonFinished(this);
    }
}
