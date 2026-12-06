using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Composition.Unix;

/// <summary>
/// The relay's Restart button on Linux. The Windows app starts a fresh copy of itself on the same session and closes; on Linux the new copy
/// needs its own virtual display, which only the Agent can give it. So the app saves its restart command line in the simulated PC's Agent
/// folder (<see cref="AppRelaunchFile"/>) and exits with <see cref="AppRelaunchFile.RestartExitCode"/>; the Agent starts the new copy.
/// </summary>
public static class UnixAppRestart
{
    /// <summary>The Agent's folder (where its agent.json is), or null when no Agent started this app.</summary>
    public static string? AgentFolder(Func<string, string?>? env = null) =>
        (env ?? Environment.GetEnvironmentVariable)(AgentLayout.ConfigPathEnvVar) is { Length: > 0 } config && Path.IsPathRooted(config)
            ? Path.GetDirectoryName(config)
            : null;

    /// <summary>Saves the request for the Agent. False (and nothing saved) when no Agent started this app, which then can't restart.</summary>
    public static bool HandOver(IReadOnlyList<string> restartArguments, Action<string> log, Func<string, string?>? env = null)
    {
        if (AgentFolder(env) is not { } folder)
        {
            log("Restart requested, but no Agent started this app, so nothing can start the new copy.");
            return false;
        }
        try
        {
            AppRelaunchFile.Save(folder, restartArguments);
            log($"Restart requested from a browser: the Agent starts a new copy ({string.Join(' ', restartArguments)}); this one exits.");
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            log($"Restart requested, but the request couldn't be saved for the Agent: {ex.Message}");
            return false;
        }
    }
}
