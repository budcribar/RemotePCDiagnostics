using System.Runtime.Versioning;
using Microsoft.Win32;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>How Windows answered a restart request.</summary>
/// <param name="Result">The last shutdown.exe call: the accepted one, or the plain restart that failed too.</param>
/// <param name="AsksToSignBackIn">Windows accepted /g, the restart that signs the same user back in. False for a plain /r.</param>
/// <param name="Refusal">The first refused /g, when a plain restart was used instead.</param>
public sealed record WindowsRestartResult(ProcessResult? Result, bool AsksToSignBackIn, ProcessResult? Refusal = null)
{
    public bool Accepted => Result is { ExitCode: 0 };
}

/// <summary>Restarts Windows so the signed-in user is signed back in where Windows allows it, and says when someone has to do it by hand.</summary>
public static class WindowsRestart
{
    private const string WinlogonKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    private const string PolicyKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";

    /// <summary>
    /// Asks for shutdown /g (= /r plus Automatic Restart Sign-On) as the signed-in user first. The Agent runs as SYSTEM, for which the
    /// signed-in user is "another user", and Windows can refuse /g then (1191, other users are signed in). The Agent is asked next, for a
    /// user who may not restart the PC, and a plain /r comes last: it leaves the PC at the sign-in screen.
    /// </summary>
    public static async Task<WindowsRestartResult> RequestAsync(SystemCommandRunner commands, int seconds, string message, CancellationToken ct)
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
        string text => !string.IsNullOrWhiteSpace(text),
        string[] lines => lines.Any(l => !string.IsNullOrWhiteSpace(l)),
        _ => false,
    };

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
