namespace RemotePCDiagnostics.Agent.Core;

public enum ConsentOutcome { Allowed, Declined, TimedOut, Failed }

/// <summary>Whether to ask the person at the PC, and how the <c>consent</c> prompt reports its answer.</summary>
public static class ConsentPolicy
{
    /// <summary>Exit codes of <c>RemotePCDiagnostics.Agent.exe consent</c>.</summary>
    public const int ExitAllowed = 0, ExitDeclined = 1, ExitTimedOut = 2, ExitFailed = 3;

    public const string Caption = "Remote PC Diagnostics";

    /// <summary>
    /// Ask unless both sides allow skipping it: the local ceiling is <see cref="ConsentCeiling.Unattended"/> AND the relay didn't ask for
    /// consent. The relay and remote users can only make it stricter.
    /// </summary>
    public static bool MustAsk(ConsentCeiling ceiling, bool requireConsent) => requireConsent || ceiling != ConsentCeiling.Unattended;

    public static string PromptText(string? requester, System.Globalization.CultureInfo? culture = null)
    {
        var lang = AgentTrayPolicy.LangCode(culture);
        var who = AgentCommandLine.CleanRequester(requester);
        if (who.Length == 0)
        {
            who = lang switch
            {
                "de" => "Jemand",
                "es" => "Alguien",
                "fr" => "Quelqu'un",
                "pt" => "Alguém",
                "ja" => "誰か",
                "zh" => "有人",
                _ => "Someone",
            };
        }
        return lang switch
        {
            "de" => $"{who} möchte eine Remote PC Diagnostics-Sitzung auf diesem Computer starten. Zulassen?",
            "es" => $"{who} quiere iniciar una sesión de Remote PC Diagnostics en este equipo. ¿Permitir?",
            "fr" => $"{who} souhaite démarrer une session Remote PC Diagnostics sur cet ordinateur. Autoriser ?",
            "pt" => $"{who} deseja iniciar uma sessão do Remote PC Diagnostics neste computador. Permitir?",
            "ja" => $"{who} がこのコンピューターで Remote PC Diagnostics セッションを開始しようとしています。許可しますか？",
            "zh" => $"{who} 想要在此计算机上启动 Remote PC Diagnostics 会话。是否允许？",
            _ => $"{who} wants to start a Remote PC Diagnostics session on this computer. Allow?",
        };
    }

    public static ConsentOutcome FromExitCode(int exitCode) => exitCode switch
    {
        ExitAllowed => ConsentOutcome.Allowed,
        ExitDeclined => ConsentOutcome.Declined,
        ExitTimedOut => ConsentOutcome.TimedOut,
        _ => ConsentOutcome.Failed,
    };

    /// <summary>Win32 MessageBox results: IDYES = 6, IDNO = 7, MB_TIMEDOUT = 32000. Anything else (0 = the box couldn't be shown) is a failure.</summary>
    public static int ExitCodeForMessageBoxResult(int result) => result switch
    {
        6 => ExitAllowed,
        7 => ExitDeclined,
        32000 => ExitTimedOut,
        _ => ExitFailed,
    };
}
