using System.Diagnostics;
using Microsoft.Win32;
using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent;

/// <summary>What <see cref="ISimulatedPcAutostart.Register"/> did: whether the Agent already runs under the system's own start-up, and a note for the person.</summary>
internal sealed record AutostartResult(bool StartedNow, string? Note = null);

/// <summary>
/// How a simulated PC's Agent starts with the computer, per operating system (docs/simulation.md, docs/linux.md): a Run value under HKCU on
/// Windows, a systemd user unit on Linux; macOS (launchd) is not written yet. Also how Admin's uninstall removes the simulated PC.
/// </summary>
internal interface ISimulatedPcAutostart
{
    /// <summary>Starts the Agent with the computer (and, where the system starts it, now).</summary>
    AutostartResult Register(AgentSimulationSettings simulation, string agentExe, string configPath);

    /// <summary>No longer starts it, and stops it where the system runs it.</summary>
    void Unregister(AgentSimulationSettings simulation);

    /// <summary><c>uninstall_rpcd</c> from Admin: removes the simulated PC for real. Called inside the running Agent.</summary>
    Task<RpcdRemoteUninstaller.UninstallExecutionResult> RemoteUninstallAsync(
        RpcdRemoteUninstaller.UninstallTargets targets, string agentExe, string configPath, Action<string>? log, CancellationToken ct);

    static ISimulatedPcAutostart ForThisComputer() =>
        OperatingSystem.IsWindows() ? new WindowsRunValueAutostart()
        : OperatingSystem.IsLinux() ? new SystemdUserAutostart()
        : new NoAutostart();

    /// <summary>The answer when only saved state was asked to go: a simulated PC's results are its state.</summary>
    static RpcdRemoteUninstaller.UninstallExecutionResult? RefuseStateOnly(RpcdRemoteUninstaller.UninstallTargets targets) =>
        !targets.RemoveApp && !targets.RemoveAgent
            ? new RpcdRemoteUninstaller.UninstallExecutionResult(false,
                Error: "Not simulated: clearing saved results alone. Uninstall the app or the Agent to remove the simulated PC.")
            : null;
}

/// <summary>Windows: a value under HKCU\...\Run starts the Agent at sign-in; Admin's uninstall runs the Simulator's own uninstaller.</summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("adds and removes the simulated PC's own Run value under HKCU and runs the Simulator's own uninstaller")]
internal sealed class WindowsRunValueAutostart : ISimulatedPcAutostart
{
    public AutostartResult Register(AgentSimulationSettings simulation, string agentExe, string configPath)
    {
        if (OperatingSystem.IsWindows())
        {
            using var run = Registry.CurrentUser.CreateSubKey(AgentSimulation.RunKeyPath, writable: true);
            run.SetValue(AgentSimulation.RunValueName(simulation.Name), AgentSimulation.RunCommand(agentExe, configPath), RegistryValueKind.String);
        }
        return new AutostartResult(StartedNow: false);
    }

    public void Unregister(AgentSimulationSettings simulation)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var run = Registry.CurrentUser.OpenSubKey(AgentSimulation.RunKeyPath, writable: true);
        run?.DeleteValue(AgentSimulation.RunValueName(simulation.Name), throwOnMissingValue: false);
    }

    /// <summary>The Simulator's Inno Setup uninstaller, next to this Agent in the Simulator's folder.</summary>
    internal static string UninstallerPath(string agentFolder) => Path.Combine(agentFolder, "unins000.exe");

    /// <summary>
    /// The Simulator's own uninstaller runs (its CurUninstallStepChanged stops this Agent and removes the Run value), so the computer goes
    /// offline in Admin as a real one would. The simulated app and Agent are one install, so removing either removes both. "Remove saved
    /// state" passes /CLEANSTATE, which deletes the simulated PC's folder too.
    /// </summary>
    public Task<RpcdRemoteUninstaller.UninstallExecutionResult> RemoteUninstallAsync(
        RpcdRemoteUninstaller.UninstallTargets targets, string agentExe, string configPath, Action<string>? log, CancellationToken ct)
    {
        if (ISimulatedPcAutostart.RefuseStateOnly(targets) is { } refused) return Task.FromResult(refused);
        var uninstaller = UninstallerPath(Path.GetDirectoryName(agentExe) ?? AppContext.BaseDirectory);
        if (!File.Exists(uninstaller))
            return Task.FromResult(new RpcdRemoteUninstaller.UninstallExecutionResult(false,
                Error: $"The Simulator's uninstaller isn't at {uninstaller}."));
        var arguments = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART" + (targets.RemoveSavedState ? " /CLEANSTATE" : "");
        var folder = Path.GetDirectoryName(uninstaller)!;
        if (JobBreakawayProcess.TryStart(uninstaller, arguments, folder, out var process)) process?.Dispose();
        else
        {
            using var started = Process.Start(new ProcessStartInfo(uninstaller, arguments) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = folder });
        }
        log?.Invoke($"[rpcd-uninstall] Simulated PC: started \"{uninstaller}\" {arguments}.");
        return Task.FromResult(new RpcdRemoteUninstaller.UninstallExecutionResult(true,
            Detail: "Uninstalling the simulated PC (app and Agent).", AgentWillDisconnect: true));
    }
}

/// <summary>macOS (launchd) is not written yet: the Agent runs only while started by hand.</summary>
internal sealed class NoAutostart : ISimulatedPcAutostart
{
    public AutostartResult Register(AgentSimulationSettings simulation, string agentExe, string configPath) =>
        new(StartedNow: false, Note: "Starting with the computer isn't supported on this system yet: start the simulated PC's Agent by hand.");

    public void Unregister(AgentSimulationSettings simulation) { }

    public Task<RpcdRemoteUninstaller.UninstallExecutionResult> RemoteUninstallAsync(
        RpcdRemoteUninstaller.UninstallTargets targets, string agentExe, string configPath, Action<string>? log, CancellationToken ct) =>
        Task.FromResult(ISimulatedPcAutostart.RefuseStateOnly(targets)
            ?? new RpcdRemoteUninstaller.UninstallExecutionResult(false, Error: "Not simulated on this system yet."));
}
