using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Composition.Unix;

/// <summary>
/// The relay's Restart button on Linux. The Windows app starts a fresh copy of itself on the same session and closes; on Linux the new copy
/// needs its own virtual display, which only the Agent can give it. So the app saves its restart command line in the simulated PC's Agent
/// folder (<see cref="AppRelaunchFile"/>) and exits with <see cref="AppRelaunchFile.RestartExitCode"/>; the Agent starts the new copy.
/// </summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("Restarts the app process itself on real desktop Linux; simulated PCs use HandOver instead.")]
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

    /// <summary>
    /// Starts a fresh copy of this app directly in the current desktop session (real Linux PCs, where the app already has
    /// DISPLAY / WAYLAND_DISPLAY and doesn't need the Simulator's Xvfb wrapper).
    /// </summary>
    public static bool StartDirect(IReadOnlyList<string> restartArguments, Action<string> log, string? executablePath = null)
    {
        var exe = executablePath ?? Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exe))
        {
            log("Restart requested, but the current executable path is unknown.");
            return false;
        }
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo(exe)
            {
                UseShellExecute = false,
                WorkingDirectory = Path.GetDirectoryName(exe) ?? Environment.CurrentDirectory,
            };
            foreach (var arg in restartArguments)
                psi.ArgumentList.Add(arg);
            using var started = System.Diagnostics.Process.Start(psi);
            if (started is null)
            {
                log("Restart requested, but the new copy did not start.");
                return false;
            }
            log($"Restart requested from a browser: started a new copy ({string.Join(' ', restartArguments)}); this one exits.");
            return true;
        }
        catch (Exception ex)
        {
            log($"Restart requested, but starting the new copy failed: {ex.Message}");
            return false;
        }
    }
}
