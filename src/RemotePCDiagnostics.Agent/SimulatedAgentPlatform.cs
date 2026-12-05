using System.Diagnostics;
using PeakSWC.RemoteWebView.Agent;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// The simulated PC's Agent platform (docs/simulation.md), registered by <see cref="AgentRunLoop"/> in place of the real one. It runs as the
/// signed-in user: it reports the simulated PC's name, starts the Simulator's own app with the --simulate switches as that user, and
/// serves no admin pipe, because the simulated app's Agent bridge is simulated too. Status reads (Windows version, signed-in user, idle
/// time, power) and the relay check come from the real platform.
/// </summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("starts the Simulator's own app as the signed-in user; changes nothing on the PC")]
internal sealed class SimulatedAgentPlatform(IAgentPlatform real, AgentSimulationSettings simulation, string? appFolder = null,
    string? recordedOs = null, string? configuredServer = null, Action<string>? log = null, Func<string, string?>? env = null) : IAgentPlatform
{
    private readonly Func<string, string?> _env = env ?? Environment.GetEnvironmentVariable;
    /// <summary>How long after the app saved its restart request the Agent still starts the app when it comes back: a VM's reboot is minutes.</summary>
    public static readonly TimeSpan ResumeMaxAge = TimeSpan.FromMinutes(30);

    private readonly string _appFolder = appFolder ?? AppContext.BaseDirectory;
    private readonly object _relaunchGate = new();
    private (IAgentLaunchedProcess Process, string SessionId)? _relaunched;

    public string MachineName => simulation.Name;
    public bool Simulated => true;
    public IReadOnlyList<string> ExtraHostArguments => AgentSimulation.HostArguments(simulation);

    /// <summary>The recording's Windows version, as the simulated app shows it; never the computer that runs the simulation (a Linux server).</summary>
    public string GetOsVersion() => recordedOs ?? real.GetOsVersion();
    public string GetActiveSignedInUser() => real.GetActiveSignedInUser();
    public string GetAgentVersion() => real.GetAgentVersion();
    public string GetCachedOrInstalledAppVersion() => real.GetAgentVersion(); // the Simulator's app and Agent ship together
    public DateTimeOffset? GetBootTime() => real.GetBootTime();
    public PowerReading GetPowerSource() => real.GetPowerSource();
    public DateTimeOffset GetLocalNow() => real.GetLocalNow();
    public bool IsSessionLocked() => real.IsSessionLocked();
    public Task<int?> GetUserIdleSecondsAsync(CancellationToken ct) => real.GetUserIdleSecondsAsync(ct);
    public Task<ConsentOutcome> RequestConsentAsync(string requester, int timeoutSeconds, CancellationToken ct) => real.RequestConsentAsync(requester, timeoutSeconds, ct);
    public Task<bool?> CheckRelaySessionConnectedAsync(string statusUrl, CancellationToken ct) => real.CheckRelaySessionConnectedAsync(statusUrl, ct);

    /// <summary>The Simulator's own app, next to this Agent; never the real install and never a download.</summary>
    public Task<(string? ExePath, string? Error)> ResolveHostExecutableAsync(Func<LaunchStage, string, int, Task> reportStageAsync, CancellationToken ct)
    {
        var host = HostPath;
        return Task.FromResult<(string?, string?)>(File.Exists(host) ? (host, null) : (null, $"The Simulator's app isn't at {host}."));
    }

    /// <summary>Starts the app as this (signed-in) user, with no admin pipe; on a server with no display, inside its own virtual display.</summary>
    public (IAgentLaunchedProcess? Process, string? Error) StartHostProcess(string hostExePath, string fullCommandLine)
    {
        try
        {
            var (file, arguments) = HostStart(hostExePath, CommandLineArguments(hostExePath, fullCommandLine), _env);
            var psi = new ProcessStartInfo(file, arguments)
            {
                UseShellExecute = false,
                WorkingDirectory = Path.GetDirectoryName(hostExePath) ?? _appFolder,
            };
            var process = Process.Start(psi);
            return process is null ? (null, "The Simulator's app didn't start.") : (new LaunchedApp(process), null);
        }
        catch (Exception ex) { return (null, $"The Simulator's app didn't start: {ex.Message}"); }
    }

    /// <summary>
    /// What to run for the app. With no real display and xvfb-run named by the unit (<see cref="SystemdUserAutostart.XvfbRunVariable"/>),
    /// xvfb-run starts a virtual display for this app only and closes it when the app exits; stopping the app stops the whole tree.
    /// </summary>
    internal static (string File, string Arguments) HostStart(string hostExePath, string arguments, Func<string, string?> env)
    {
        var hasDisplay = env("DISPLAY") is { Length: > 0 } || env("WAYLAND_DISPLAY") is { Length: > 0 };
        if (hasDisplay || env(SystemdUserAutostart.XvfbRunVariable) is not { Length: > 0 } xvfbRun) return (hostExePath, arguments);
        var wrapped = WindowsCommandLine.Join(["-a", "-s", SystemdUserAutostart.XvfbScreen, hostExePath]);
        return (xvfbRun, arguments.Length == 0 ? wrapped : wrapped + " " + arguments);
    }

    /// <summary>The arguments of a full command line that starts with the (possibly quoted) exe path.</summary>
    internal static string CommandLineArguments(string exePath, string fullCommandLine)
    {
        var line = fullCommandLine.TrimStart();
        foreach (var prefix in new[] { $"\"{exePath}\"", exePath })
            if (line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return line[prefix.Length..].TrimStart();
        return line;
    }

    /// <summary>A simulated PC stays installed after a session.</summary>
    public Task RemoveSelfAfterSessionAsync() => Task.CompletedTask;

    /// <summary>True when the Simulator's own app is open (a real copy of RPCD doesn't count).</summary>
    public bool IsAppRunning()
    {
        var expected = HostPath;
        foreach (var p in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(AgentLayout.HostExeName))) // a process name never has ".exe"
        {
            using (p)
            {
                try { if (string.Equals(p.MainModule?.FileName, expected, StringComparison.OrdinalIgnoreCase)) return true; }
                catch { } // another user's process
            }
        }
        return false;
    }

    /// <summary>The Simulator's app next to this Agent: RemotePCDiagnostics.Host.exe on Windows, RemotePCDiagnostics.Host on Linux and macOS.</summary>
    private string HostPath => Path.Combine(_appFolder, AgentLayout.HostFileName);

    /// <summary>
    /// After the computer restarted: when the app asked to come back (it saved its session's restart command line in this simulated PC's Agent
    /// folder before the restart, <see cref="AppRelaunchFile"/>), starts it again in the same session, and the worker follows it
    /// (<see cref="TakeRelaunchedApp"/>). The folder is the simulated PC's own, under the user's profile, so its user wrote the file.
    /// </summary>
    public void ResumeAfterRestart() =>
        PendingAppRelaunch.TryResume(AgentSimulation.AgentFolder(simulation.State), configuredServer, () => File.Exists(HostPath) ? HostPath : null,
            trusted: _ => true, ResumeMaxAge,
            (hostExe, cmdLine) =>
            {
                var (process, error) = StartHostProcess(hostExe, AppendSimulation(cmdLine));
                if (process is null) return error ?? "The Simulator's app didn't start.";
                var session = RestartedCopy.SessionIdFrom(cmdLine);
                lock (_relaunchGate)
                    if (_relaunched is null && !string.IsNullOrEmpty(session)) _relaunched = (process, session);
                return null;
            },
            log, "restart-resume", alsoAllowed: [SessionLaunchOptions.WorkflowArg]);

    /// <summary>The saved line plus this PC's --simulate switches (the app saves only its session's own arguments).</summary>
    private string AppendSimulation(string commandLine) =>
        commandLine + " " + WindowsCommandLine.Join(ExtraHostArguments);

    public (IAgentLaunchedProcess Process, string SessionId)? TakeRelaunchedApp()
    {
        lock (_relaunchGate)
        {
            var taken = _relaunched;
            _relaunched = null;
            return taken;
        }
    }

    private sealed class LaunchedApp(Process process) : IAgentLaunchedProcess
    {
        public bool HasExited { get { try { return process.HasExited; } catch { return true; } } }
        public uint ExitCode { get { try { return unchecked((uint)process.ExitCode); } catch { return 0; } } }
        public Task WaitForExitAsync(CancellationToken ct) => process.WaitForExitAsync(ct);
        public void Kill() { try { process.Kill(entireProcessTree: true); } catch { } }
        public void Dispose() => process.Dispose();
    }
}
