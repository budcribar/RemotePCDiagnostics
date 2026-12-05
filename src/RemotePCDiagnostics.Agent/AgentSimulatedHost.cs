using System.Diagnostics;
using Microsoft.Win32;
using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// A simulated PC's Agent (docs/simulation.md): <c>simulate-install</c>, <c>simulate</c> and <c>simulate-uninstall</c>. Everything runs as the
/// signed-in user, without administrator rights: no Windows service, a value under HKCU\...\Run that starts the Agent at sign-in,
/// and its files in the simulated PC's own folder. The real Agent, if the PC has one, is never touched.
/// </summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("installs and removes the simulated PC's own Agent: its Run value under HKCU and its folder")]
internal static class AgentSimulatedHost
{
    private const int ExitOk = Program.ExitOk, ExitError = Program.ExitError;

    /// <summary>Points every Agent file (status, sessions, log) at the simulated PC's folder, for this process and the app it starts.</summary>
    private static void UseConfig(string configPath) => Environment.SetEnvironmentVariable(AgentLayout.ConfigPathEnvVar, configPath);

    public static int Install(AgentArgs args)
    {
        var settings = AgentSimulation.SettingsFrom(args);
        if (!Directory.Exists(settings.Recording))
        {
            Console.Error.WriteLine($"The recording folder '{settings.Recording}' doesn't exist.");
            return ExitError;
        }
        var configPath = AgentSimulation.ConfigPath(settings.State);
        UseConfig(configPath);
        var existing = AgentPaths.TryLoadConfig(out _);
        var config = AgentSimulation.ForInstall(existing, args, settings);
        AgentPaths.WriteSecuredConfig(config);

        var agentExe = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, AgentLayout.AgentExeName);
        if (OperatingSystem.IsWindows())
        {
            using var run = Registry.CurrentUser.CreateSubKey(AgentSimulation.RunKeyPath, writable: true);
            run.SetValue(AgentSimulation.RunValueName(settings.Name), AgentSimulation.RunCommand(agentExe, configPath), RegistryValueKind.String);
        }
        Console.WriteLine($"Installed the simulated PC \"{settings.Name}\" (machine {config.MachineId}) in {settings.State}.");

        // Start it now, as the same user, detached; it keeps running after Setup exits.
        try
        {
            var psi = new ProcessStartInfo(agentExe) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = AppContext.BaseDirectory };
            psi.ArgumentList.Add("simulate");
            psi.ArgumentList.Add("--config=" + configPath);
            using var _ = Process.Start(psi);
        }
        catch (Exception ex) { Console.Error.WriteLine($"Installed, but couldn't start the simulated Agent now ({ex.Message}). It starts at the next sign-in."); }
        return ExitOk;
    }

    public static async Task<int> RunAsync(AgentArgs args)
    {
        UseConfig(args.ConfigPath!);
        var config = AgentPaths.TryLoadConfig(out var error);
        if (config?.Simulation is not { } simulation)
        {
            Console.Error.WriteLine(error ?? $"'{args.ConfigPath}' isn't a simulated PC's agent.json.");
            return ExitError;
        }
        // Every guarded hardware call in this process refuses from here on (SimulatedPcException).
        RemotePCDiagnostics.Core.Simulation.SimulationMode.TurnOn(simulation.Name);

        using var mutex = new Mutex(initiallyOwned: true, AgentSimulation.MutexName(simulation.State), out var createdNew);
        if (!createdNew) return ExitOk; // this simulated PC's Agent is already running for this user

        var logFile = AgentLayout.AgentLogPath();
        void Log(string line) => AgentWindowsService.AppendLogLineSafe(logFile, line);
        try { File.WriteAllText(AgentSimulation.PidPath(simulation.State), Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture)); }
        catch (Exception ex) { Log($"Couldn't write the pid file: {ex.Message}"); }
        Log($"{DateTimeOffset.Now:O} Simulated PC \"{simulation.Name}\" Agent started (machine {config.MachineId}, recording {simulation.Recording}).");

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; try { cts.Cancel(); } catch { } };
        try
        {
            await AgentRunLoop.RunAsync(config, Log, cts.Token).ConfigureAwait(false);
            return ExitOk;
        }
        finally
        {
            try { File.Delete(AgentSimulation.PidPath(simulation.State)); } catch { }
        }
    }

    public static int Uninstall(AgentArgs args)
    {
        UseConfig(args.ConfigPath!);
        var config = AgentPaths.TryLoadConfig(out var error);
        if (config?.Simulation is not { } simulation)
        {
            Console.Error.WriteLine(error ?? $"'{args.ConfigPath}' isn't a simulated PC's agent.json.");
            return ExitError;
        }
        if (OperatingSystem.IsWindows())
        {
            using var run = Registry.CurrentUser.OpenSubKey(AgentSimulation.RunKeyPath, writable: true);
            run?.DeleteValue(AgentSimulation.RunValueName(simulation.Name), throwOnMissingValue: false);
        }
        StopRunningAgent(simulation.State);
        // Without --remove-saved-state the folder stays, agent.json included: a reinstall is the same computer in Admin, with its changes and History.
        if (args.RemoveSavedState)
        {
            try { Directory.Delete(simulation.State, recursive: true); }
            catch (Exception ex) { Console.Error.WriteLine($"Couldn't remove {simulation.State}: {ex.Message}"); }
        }
        Console.WriteLine($"Removed the simulated PC \"{simulation.Name}\".");
        return ExitOk;
    }

    /// <summary>The Simulator's Inno Setup uninstaller, next to this Agent in the Simulator's folder.</summary>
    internal static string UninstallerPath(string agentFolder) => Path.Combine(agentFolder, "unins000.exe");

    /// <summary>
    /// <c>uninstall_rpcd</c> on a simulated PC really uninstalls it: the Simulator's own uninstaller runs (its [UninstallRun] stops this
    /// Agent and removes the Run value), so the computer goes offline in Admin as a real one would. The simulated app and Agent are one
    /// install, so removing either removes both. "Remove saved state" passes /CLEANSTATE, which deletes the simulated PC's folder too.
    /// </summary>
    internal static Task<RpcdRemoteUninstaller.UninstallExecutionResult> RemoteUninstallAsync(
        RpcdRemoteUninstaller.UninstallTargets targets, Action<string>? log, CancellationToken ct)
    {
        if (!targets.RemoveApp && !targets.RemoveAgent)
            return Task.FromResult(new RpcdRemoteUninstaller.UninstallExecutionResult(false,
                Error: "Not simulated: clearing saved results alone. Uninstall the app or the Agent to remove the simulated PC."));
        var uninstaller = UninstallerPath(AppContext.BaseDirectory);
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

    /// <summary><c>update_rpcd</c> on a simulated PC: not simulated yet (the release has no Simulator Setup to install).</summary>
    internal static Task RefuseUpdateAsync(PeakSWC.RemoteWebView.Agent.UpdateRpcdCommand command,
        Func<PeakSWC.RemoteWebView.Agent.UpdateRpcdProgress, CancellationToken, Task> reportAsync, CancellationToken ct) =>
        reportAsync(new PeakSWC.RemoteWebView.Agent.UpdateRpcdProgress
        {
            RequestId = command.RequestId ?? "",
            Stage = "failed",
            Terminal = true,
            Error = UpdateNotSimulated,
            Detail = UpdateNotSimulated,
            Channel = command.Channel ?? "",
        }, ct);

    internal const string UpdateNotSimulated = "Not simulated yet: updating a simulated PC needs a Simulator Setup in the release. Reinstall the Simulator instead.";

    /// <summary>Stops this simulated PC's running Agent: the process named in its pid file, only if it is this Agent's exe.</summary>
    private static void StopRunningAgent(string state)
    {
        try
        {
            if (!int.TryParse(File.ReadAllText(AgentSimulation.PidPath(state)).Trim(), out var pid) || pid == Environment.ProcessId) return;
            using var p = Process.GetProcessById(pid);
            if (!string.Equals(p.ProcessName, Path.GetFileNameWithoutExtension(AgentLayout.AgentExeName), StringComparison.OrdinalIgnoreCase)) return;
            p.Kill();
            p.WaitForExit(5000);
        }
        catch { } // not running
    }
}
