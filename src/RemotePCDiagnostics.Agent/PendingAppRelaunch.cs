using System.Security.AccessControl;
using System.Security.Principal;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// Brings an unattended session's app back after an in-app update that the agent service ran. The service is SYSTEM on
/// Session 0, so Setup cannot start the app on the user's desktop itself. Instead the service saves the app's restart command
/// line here, and starts the app in the user's session when Setup is done. If Setup's Agent MSI step replaced the service
/// meanwhile, the new service finds the file when it starts and does it instead. Whoever claims the file first starts the app.
/// </summary>
internal static class PendingAppRelaunch
{
    /// <summary>A request older than this is from an update that never finished; it is dropped.</summary>
    public static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(15);

    /// <summary>Lives in the update staging folder, which <c>AgentSelfUpdater</c> locks down to Administrators and SYSTEM.</summary>
    public static string FilePath(string stagingDir) => AppRelaunchFile.PathIn(stagingDir);

    public static void Save(string stagingDir, IReadOnlyList<string> arguments) => AppRelaunchFile.Save(stagingDir, arguments);

    /// <summary>
    /// Starts the app with the saved command line when there is a fresh, trusted request. <paramref name="configuredServer"/>
    /// is the agent's own relay: the app is only started against that relay, never one named only in the file.
    /// </summary>
    public static void TryResume(string stagingDir, string? configuredServer, Func<string, string, string?> startHost, Action<string>? log) =>
        TryResume(stagingDir, configuredServer, AgentPaths.TryFindLocalInstalledHostExe, IsOwnedByAdministratorsOrSystem, MaxAge, startHost, log, "update-relaunch");

    /// <summary>
    /// The same for any folder: <paramref name="findHost"/> names the app to start, <paramref name="trusted"/> decides whether the claimed file
    /// was written by someone allowed to (the update staging folder: Administrators or SYSTEM; a simulated PC's own folder: its user).
    /// <paramref name="alsoAllowed"/> names switches the line may carry beyond a session restart's own.
    /// </summary>
    public static void TryResume(string folder, string? configuredServer, Func<string?> findHost, Func<string, bool> trusted, TimeSpan maxAge,
        Func<string, string, string?> startHost, Action<string>? log, string tag, IReadOnlyCollection<string>? alsoAllowed = null)
    {
        var path = AppRelaunchFile.PathIn(folder);
        if (!File.Exists(path))
            return;

        // Claim the file so the old and the new service cannot both start the app.
        var claimed = $"{path}.{Environment.ProcessId}.claimed";
        try { File.Move(path, claimed); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return; }

        try
        {
            if (!trusted(claimed))
            {
                log?.Invoke($"[{tag}] Ignoring a relaunch request not written by the agent.");
                return;
            }

            var request = AppRelaunchFile.Read(claimed);
            if (request is null || !AppRelaunchFile.IsFresh(request, DateTimeOffset.UtcNow, maxAge))
            {
                log?.Invoke($"[{tag}] Ignoring a stale relaunch request.");
                return;
            }

            var args = request.Arguments;
            // alsoAllowed: switches a caller may add to a session restart (a simulated PC's resume continues the workflow).
            if (!SessionLaunchOptions.IsRestartCommandLine(args.Where(a => alsoAllowed?.Contains(a) != true).ToList()))
            {
                log?.Invoke($"[{tag}] Ignoring a relaunch request that is not a session restart.");
                return;
            }

            var server = ValueOf(args, "-u=");
            var session = ValueOf(args, "-i=");
            if (server is null || session is null)
            {
                log?.Invoke($"[{tag}] The relaunch request has no relay or session id; not starting the app.");
                return;
            }

            var invalid = LaunchRules.Validate(session, server, out _, out _, configuredServer);
            if (invalid is not null)
            {
                log?.Invoke($"[{tag}] Not starting the app: {invalid}");
                return;
            }

            var hostExe = findHost();
            if (hostExe is null)
            {
                log?.Invoke($"[{tag}] The app was not found.");
                return;
            }

            var error = startHost(hostExe, WindowsCommandLine.Join([hostExe, .. args]));
            log?.Invoke(error is null
                ? $"[{tag}] Started {hostExe} for session {session}."
                : $"[{tag}] Could not start the app: {error}");
        }
        catch (Exception ex)
        {
            log?.Invoke($"[{tag}] Relaunch failed: {ex.Message}");
        }
        finally
        {
            try { File.Delete(claimed); } catch { }
        }
    }

    private static string? ValueOf(IReadOnlyList<string> args, string prefix) =>
        args.FirstOrDefault(a => a.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) is { } hit ? hit[prefix.Length..] : null;

    private static bool IsOwnedByAdministratorsOrSystem(string path)
    {
        if (!OperatingSystem.IsWindows())
            return true;
        var owner = new FileInfo(path).GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        return owner is not null
            && (owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) || owner.IsWellKnown(WellKnownSidType.LocalSystemSid));
    }
}
