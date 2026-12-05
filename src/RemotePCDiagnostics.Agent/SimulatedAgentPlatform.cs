using System.Diagnostics;
using PeakSWC.RemoteWebView.Agent;
using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// The simulated PC's Agent platform (docs/simulation.md), registered by <see cref="AgentRunLoop"/> in place of the real one. It runs as the
/// signed-in user: it reports the simulated PC's name, starts the Simulator's own app with the --simulate switches as that user, and
/// serves no admin pipe, because the simulated app's Agent bridge is simulated too. Status reads (Windows version, signed-in user, idle
/// time, power) and the relay check come from the real platform.
/// </summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("starts the Simulator's own app as the signed-in user; changes nothing on the PC")]
internal sealed class SimulatedAgentPlatform(IAgentPlatform real, AgentSimulationSettings simulation, string? appFolder = null) : IAgentPlatform
{
    private readonly string _appFolder = appFolder ?? AppContext.BaseDirectory;

    public string MachineName => simulation.Name;
    public bool Simulated => true;
    public IReadOnlyList<string> ExtraHostArguments => AgentSimulation.HostArguments(simulation);

    public string GetOsVersion() => real.GetOsVersion();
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
        var host = Path.Combine(_appFolder, AgentLayout.HostExeName);
        return Task.FromResult<(string?, string?)>(File.Exists(host) ? (host, null) : (null, $"The Simulator's app isn't at {host}."));
    }

    /// <summary>Starts the app as this (signed-in) user, with no admin pipe.</summary>
    public (IAgentLaunchedProcess? Process, string? Error) StartHostProcess(string hostExePath, string fullCommandLine)
    {
        try
        {
            var psi = new ProcessStartInfo(hostExePath, CommandLineArguments(hostExePath, fullCommandLine))
            {
                UseShellExecute = false,
                WorkingDirectory = Path.GetDirectoryName(hostExePath) ?? _appFolder,
            };
            var process = Process.Start(psi);
            return process is null ? (null, "The Simulator's app didn't start.") : (new LaunchedApp(process), null);
        }
        catch (Exception ex) { return (null, $"The Simulator's app didn't start: {ex.Message}"); }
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
        var expected = Path.Combine(_appFolder, AgentLayout.HostExeName);
        foreach (var p in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(AgentLayout.HostExeName)))
        {
            using (p)
            {
                try { if (string.Equals(p.MainModule?.FileName, expected, StringComparison.OrdinalIgnoreCase)) return true; }
                catch { } // another user's process
            }
        }
        return false;
    }

    public (IAgentLaunchedProcess Process, string SessionId)? TakeRelaunchedApp() => null;

    private sealed class LaunchedApp(Process process) : IAgentLaunchedProcess
    {
        public bool HasExited { get { try { return process.HasExited; } catch { return true; } } }
        public uint ExitCode { get { try { return unchecked((uint)process.ExitCode); } catch { return 0; } } }
        public Task WaitForExitAsync(CancellationToken ct) => process.WaitForExitAsync(ct);
        public void Kill() { try { process.Kill(entireProcessTree: true); } catch { } }
        public void Dispose() => process.Dispose();
    }
}
