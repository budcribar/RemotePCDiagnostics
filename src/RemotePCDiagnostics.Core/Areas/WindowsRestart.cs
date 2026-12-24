using System.Runtime.Versioning;
using Microsoft.Win32;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>How Windows answered a restart request.</summary>
/// <param name="Result">The last shutdown.exe call: the accepted one, or the plain restart that failed too.</param>
/// <param name="AsksToSignBackIn">Windows accepted /g, the restart that signs the same user back in. False for a plain /r.</param>
/// <param name="Refusal">The first refused /g, when a plain restart was used instead.</param>
/// <param name="NoticeSetAside">The Agent took Windows' sign-in notice off for this restart and puts it back afterwards.</param>
public sealed record WindowsRestartResult(ProcessResult? Result, bool AsksToSignBackIn, ProcessResult? Refusal = null, bool NoticeSetAside = false)
{
    public bool Accepted => Result is { ExitCode: 0 };
}

/// <summary>Restarts Windows so the signed-in user is signed back in where Windows allows it, and says when someone has to do it by hand.</summary>
public static class WindowsRestart
{
    internal const string WinlogonKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    internal const string PolicyKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";

    /// <summary>
    /// Restarts Windows after the delay. When only a sign-in notice would keep Windows from signing back in, the Agent takes it off for
    /// this restart first (<see cref="AgentSignInNotice"/>); where it can't, the restart goes ahead and the notice stays.
    /// </summary>
    public static async Task<WindowsRestartResult> RequestAsync(SystemCommandRunner commands, int seconds, string message, CancellationToken ct,
        Func<RestartSignInStatus>? readSignIn = null)
    {
        var signIn = (readSignIn ?? (() => ReadSignIn()))();
        var aside = signIn.SignInNotice && (signIn.AlreadyAutomatic || signIn.RestartSignOn != false)
            && await NoticeAsync(commands, SignInNoticeAction.SetAside, ct).ConfigureAwait(false);
        var keepOff = false;
        try
        {
            var restart = await AskAsync(commands, seconds, message, ct).ConfigureAwait(false);
            keepOff = aside && restart.Accepted && (restart.AsksToSignBackIn || signIn.AlreadyAutomatic);
            return restart with { NoticeSetAside = keepOff };
        }
        finally
        {
            // No restart, or one that leaves the PC at the sign-in screen: the notice belongs there.
            if (aside && !keepOff) await NoticeAsync(commands, SignInNoticeAction.Restore, CancellationToken.None).ConfigureAwait(false);
        }
    }

    /// <summary>Cancels a restart that is still counting down (shutdown /a) and puts back a sign-in notice taken off for it.</summary>
    public static async Task<ProcessResult?> CancelAsync(SystemCommandRunner commands, CancellationToken ct)
    {
        var cancelled = await commands.RunAsync(SystemCommandRunner.SystemTool("shutdown.exe"), ["/a"], ct).ConfigureAwait(false);
        if (cancelled is { ExitCode: 0 }) await NoticeAsync(commands, SignInNoticeAction.Restore, ct).ConfigureAwait(false);
        return cancelled;
    }

    private static async Task<bool> NoticeAsync(SystemCommandRunner commands, string verb, CancellationToken ct) =>
        await commands.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.SignInNotice, verb), TimeSpan.FromSeconds(15), ct).ConfigureAwait(false) is { ExitCode: 0 };

    /// <summary>
    /// Asks for shutdown /g (= /r plus Automatic Restart Sign-On) as the signed-in user first. The Agent runs as SYSTEM, for which the
    /// signed-in user is "another user", and Windows can refuse /g then (1191, other users are signed in). The Agent is asked next, for a
    /// user who may not restart the PC, and a plain /r comes last: it leaves the PC at the sign-in screen.
    /// </summary>
    private static async Task<WindowsRestartResult> AskAsync(SystemCommandRunner commands, int seconds, string message, CancellationToken ct)
    {
        var exe = SystemCommandRunner.SystemTool("shutdown.exe");
        var delay = seconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
        string[] signBackIn = ["/g", "/t", delay, "/c", message];

        var asUser = await commands.RunAsCurrentUserAsync(exe, signBackIn, ct).ConfigureAwait(false);
        if (asUser is { ExitCode: 0 }) return new(asUser, true);
        if (commands.ElevatedBridge is { IsConnected: true } && !commands.IsProcessElevated)
        {
            var asAgent = await commands.RunAsync(exe, signBackIn, ct).ConfigureAwait(false);
            if (asAgent is { ExitCode: 0 }) return new(asAgent, true);
        }
        var plain = await commands.RunAsync(exe, ["/r", "/t", delay, "/c", message], ct).ConfigureAwait(false);
        return new(plain, false, asUser);
    }

    /// <summary>What to tell people about signing in after an accepted restart.</summary>
    public static string SignInNote(WindowsRestartResult restart, RestartSignInStatus signIn)
    {
        if (restart.NoticeSetAside)
            return "Windows' sign-in notice is off for this restart and comes back once someone is signed in. "
                + SignInNote(restart with { NoticeSetAside = false }, signIn with { SignInNotice = false });
        if (signIn.SignInNotice)
            return "Someone must press OK at the PC after the restart: Windows shows a sign-in notice there and signs nobody in until then.";
        if (signIn.AlreadyAutomatic)
            return "Windows is set to sign in by itself after every restart.";
        if (!restart.AsksToSignBackIn)
        {
            var code = restart.Refusal is { } refused ? $" (code {refused.ExitCode})" : "";
            return $"Someone must sign in at the PC after the restart: Windows refused a restart that signs back in{code}, so this is a plain restart.";
        }
        return signIn.RestartSignOn == false
            ? "Someone must sign in at the PC after the restart: signing back in after a restart is turned off in Windows."
            // Never a promise: a PC with every setting right was still left at the sign-in screen after an accepted /g.
            : "Windows was asked to sign the same user back in. If the PC still stops at the sign-in screen, someone must sign in there.";
    }

    /// <summary>
    /// Read-only (HKLM values every user can read). Automatic Restart Sign-On is off when policy turns it off
    /// (DisableAutomaticRestartSignOn=1) or the user turned off "Use my sign-in info..." (Winlogon\UserARSO\{SID} OptOut=1). With no
    /// choice saved, Windows signs back in on a PC nobody manages; on a domain PC it can't be told (null).
    /// </summary>
    public static RestartSignInStatus ReadSignIn(Action<string>? log = null)
    {
        if (!OperatingSystem.IsWindows()) return new(false, null);
        try
        {
            using var winlogon = Registry.LocalMachine.OpenSubKey(WinlogonKey);
            using var policy = Registry.LocalMachine.OpenSubKey(PolicyKey);
            return new((winlogon?.GetValue("AutoAdminLogon") as string) == "1", RestartSignOn(winlogon, policy), HasNotice(policy) || HasNotice(winlogon));
        }
        catch (Exception ex) { log?.Invoke("restart sign-on status: " + ex.Message); return new(false, null); }
    }

    [SupportedOSPlatform("windows")]
    private static bool HasNotice(RegistryKey? key) => IsNotice(key?.GetValue("LegalNoticeCaption")) || IsNotice(key?.GetValue("LegalNoticeText"));

    /// <summary>The value is REG_SZ, or REG_MULTI_SZ when a security policy wrote it. Windows keeps both values, empty, on a PC without a notice.</summary>
    internal static bool IsNotice(object? value) => value switch
    {
        string text => HasText(text),
        string[] lines => lines.Any(HasText),
        _ => false,
    };

    /// <summary>An empty notice can be stored as a single null character, which isn't white space (seen on a real PC's policy value).</summary>
    internal static bool HasText(string? value) => value?.Any(c => c != '\0' && !char.IsWhiteSpace(c)) == true;

    [SupportedOSPlatform("windows")]
    private static bool? RestartSignOn(RegistryKey? winlogon, RegistryKey? policy)
    {
        if (policy?.GetValue("DisableAutomaticRestartSignOn") is int disabled)
            return disabled == 0;
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        using var user = identity.User?.Value is { } sid ? winlogon?.OpenSubKey(@"UserARSO\" + sid) : null;
        if (user?.GetValue("OptOut") is int optOut)
            return optOut == 0;
        return string.Equals(Environment.UserDomainName, Environment.MachineName, StringComparison.OrdinalIgnoreCase) ? true : null;
    }
}
