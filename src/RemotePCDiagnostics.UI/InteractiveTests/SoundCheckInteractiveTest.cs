using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Audio;
using RemotePCDiagnostics.Core.Localization;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>Plays left, then right; the person says what they heard. Hearing one side or nothing opens a list of things to try.</summary>
public sealed class SoundCheckInteractiveTest(InteractiveTestContext page, AudioChoice audio) : InteractiveTest(page)
{
    public override string Id => "soundcheck";
    public override string Slug => ModuleSlugs.SoundCheck;
    public override string Icon => "sound";
    public override Type Pane => typeof(SoundCheckPane);

    public SoundCheckReport? Report => Result.Payload as SoundCheckReport;
    private bool Asking => Result is { Status: DiagnosticStatus.Warning, Payload: SoundCheckReport { Answer: null } };

    public override InteractiveTestStatus Status => Asking
        ? Waiting(Result.Message)
        : FromResult(L("Interactive.SoundCheck.SummaryDefault"), L("Interactive.SoundCheck.StatusPlaying"));

    public override bool WaitsForPerson => EndedWithoutVerdict;
    public override bool AwaitsAnswer => WaitsForPerson && Asking;

    /// <summary>The list of things to try: "cant-hear", "one-side" or null.</summary>
    public string? Help { get; private set; }
    /// <summary>The PC's sound settings, read for the list.</summary>
    public DiagnosticResult SoundResult => Store.Get(ModuleSlugs.Sound);
    public AreaReport? Sound => SoundResult.Report() as AreaReport;
    public bool ReadingSound => SoundResult.Status == DiagnosticStatus.Running;
    public bool ServicesOk => Sound is { } sound && SoundCheck.ServicesOk(sound);
    public IReadOnlyList<SoundCheckStep> Steps =>
        Sound is not { } sound || Help is null ? [] : Help == "one-side" ? SoundCheck.OneSideSteps(sound) : SoundCheck.CantHearSteps(sound);

    private IAudioTestModule? Module => Page.Module<IAudioTestModule>(Slug);

    protected override void ClearForNewRun()
    {
        base.ClearForNewRun();
        Help = null;
    }

    protected override Task RunAsync()
    {
        if (Module is { } m) m.Settings.OutputId = audio.OutputId;
        return base.RunAsync();
    }

    public override void Cancel() => Module?.Cancel();

    /// <summary>Plays the sound again from the list of things to try, which stays open.</summary>
    public async Task PlayAgainAsync()
    {
        if (Diagnostics.IsStressSuiteRunning) return;
        await AtThePcAsync(() => { Page.PersonResults.Remove(Slug); return RunAsync(); });
    }

    /// <summary>Records what the person heard. Only one side opens the balance list; Nothing opens Can't hear sound.</summary>
    public async Task AnswerAsync(SoundCheckAnswer answer)
    {
        if (SoundCheck.Answer(Result, answer) is not { } updated) return;
        Store.Set(updated);
        Page.PersonResults.Remove(Slug);
        Help = answer switch { SoundCheckAnswer.OnlyLeft or SoundCheckAnswer.OnlyRight => "one-side", SoundCheckAnswer.Nothing => "cant-hear", _ => null };
        if (Help is not null) await ReadSoundAsync();
        else Page.PersonFinished(this); // heard both sides: nothing left to do here
    }

    /// <summary>Opens this test with Can't hear sound and reads the PC's sound settings again, so the list is current.</summary>
    public async Task OpenCantHearAsync()
    {
        Help = "cant-hear";
        Page.Show(this);
        await Page.RenderAsync();
        await ReadSoundAsync();
    }

    public async Task RunSpeakerToMicAsync()
    {
        await Page.Tests.SpeakerToMic.StartAsync();
        await ReadSoundAsync();
    }

    public Task ReadSoundAsync() => Diagnostics.RunAsync(ModuleSlugs.Sound);
}
