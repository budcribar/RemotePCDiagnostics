using RemotePCDiagnostics.Core.Audio;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

internal static class AudioText
{
    public static string Db(double v) => v <= AudioMath.SilenceDbfs ? L("Interactive.Audio.Silent") : L("Interactive.Units.Dbfs", v.ToString("0.0"));
}

/// <summary>The answers to "What did you hear?", with their texts and element ids.</summary>
internal static class SoundCheckAnswers
{
    public static readonly (SoundCheckAnswer Answer, string Key, string Id)[] Mono =
        [(SoundCheckAnswer.Both, "Interactive.SoundCheck.AnswerHeardIt", "both"), (SoundCheckAnswer.Nothing, "Interactive.SoundCheck.AnswerNothing", "nothing")];
    public static readonly (SoundCheckAnswer Answer, string Key, string Id)[] Stereo =
        [(SoundCheckAnswer.Both, "Interactive.SoundCheck.AnswerHeardBoth", "both"), (SoundCheckAnswer.OnlyLeft, "Interactive.SoundCheck.AnswerOnlyLeft", "only-left"),
         (SoundCheckAnswer.OnlyRight, "Interactive.SoundCheck.AnswerOnlyRight", "only-right"), (SoundCheckAnswer.Nothing, "Interactive.SoundCheck.AnswerNothing", "nothing")];
}
