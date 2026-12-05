using System.Diagnostics;
using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// A simulated PC's Agent (docs/simulation.md): <c>simulate-install</c>, <c>simulate</c> and <c>simulate-uninstall</c>. Everything runs as the
/// signed-in user, without administrator rights: no Windows service, it starts with the computer the way <see cref="ISimulatedPcAutostart"/>
/// does it here (a value under HKCU\...\Run on Windows, a systemd user unit on Linux), and its files are in the simulated PC's own folder. The real Agent, if the PC has one, is never touched.
/// </summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("installs and removes the simulated PC's own Agent: how it starts with the computer, and its folder")]
internal static class AgentSimulatedHost
{
    private const int ExitOk = Program.ExitOk, ExitError = Program.ExitError;

    /// <summary>Points every Agent file (status, sessions, log) at the simulated PC's folder, for this process and the app it starts.</summary>
    private static void UseConfig(string configPath) => Environment.SetEnvironmentVariable(AgentLayout.ConfigPathEnvVar, configPath);

    /// <summary>simulate-install prints this, then the simulated PC's agent.json, on a line of its own.</summary>
    public const string ConfigLinePrefix = "Config: ";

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

        var agentExe = AgentExe();
        var autostart = ISimulatedPcAutostart.ForThisComputer().Register(settings, agentExe, configPath);
        Console.WriteLine($"Installed the simulated PC \"{settings.Name}\" (machine {config.MachineId}) in {settings.State}.");
        Console.WriteLine(ConfigLinePrefix + configPath); // read by the Linux package's rpcd-simulator-setup
        if (autostart.Note is { } note) Console.WriteLine(note);
        if (autostart.StartedNow) return ExitOk; // the system runs it (systemd)

        // Start it now, as the same user, detached; it keeps running after Setup exits.
        try
        {
            using var _ = Process.Start(DetachedStart(agentExe, configPath, OperatingSystem.IsWindows()));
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

        using var instance = SimulatedAgentInstance.TryClaim(simulation.State);
        if (instance is null) return ExitOk; // this simulated PC's Agent is already running for this user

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
        ISimulatedPcAutostart.ForThisComputer().Unregister(simulation);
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

    /// <summary>
    /// Starts the simulated Agent so it outlives simulate-install. On Linux and macOS through sh with its input and output on /dev/null:
    /// otherwise it keeps simulate-install's output pipe open, and a caller that reads that output (rpcd-simulator-setup) never finishes.
    /// </summary>
    internal static ProcessStartInfo DetachedStart(string agentExe, string configPath, bool windows)
    {
        var psi = windows
            ? new ProcessStartInfo(agentExe) { UseShellExecute = false, CreateNoWindow = true }
            : new ProcessStartInfo("sh") { UseShellExecute = false };
        if (!windows)
        {
            psi.ArgumentList.Add("-c");
            psi.ArgumentList.Add("exec \"$0\" \"$@\" </dev/null >/dev/null 2>&1");
            psi.ArgumentList.Add(agentExe);
        }
        psi.ArgumentList.Add("simulate");
        psi.ArgumentList.Add("--config=" + configPath);
        psi.WorkingDirectory = AppContext.BaseDirectory;
        return psi;
    }

    /// <summary>This Agent's own file.</summary>
    internal static string AgentExe() => Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, AgentLayout.AgentFileName);

    /// <summary>
    /// <c>uninstall_rpcd</c> on a simulated PC really removes it, the way this computer installed it (<see cref="ISimulatedPcAutostart"/>): the
    /// Simulator's uninstaller on Windows, <c>simulate-uninstall</c> outside the Agent's systemd unit on Linux. The computer goes offline in
    /// Admin as a real one would. "Remove saved state" deletes the simulated PC's folder too.
    /// </summary>
    internal static Task<RpcdRemoteUninstaller.UninstallExecutionResult> RemoteUninstallAsync(
        RpcdRemoteUninstaller.UninstallTargets targets, Action<string>? log, CancellationToken ct, ISimulatedPcAutostart? autostart = null) =>
        (autostart ?? ISimulatedPcAutostart.ForThisComputer()).RemoteUninstallAsync(targets, AgentExe(),
            Environment.GetEnvironmentVariable(AgentLayout.ConfigPathEnvVar) ?? "", log, ct);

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

/// <summary>
/// One Agent per simulated PC. Windows: a Local\ mutex (per sign-in session). Linux and macOS: an exclusive lock on a file in the simulated PC's
/// Agent folder, because .NET scopes a Local\ mutex there to the Unix session (setsid, each systemd unit), so two copies of the same PC
/// both got one and took turns on the relay. The system drops the lock when the process ends.
/// </summary>
internal sealed class SimulatedAgentInstance : IDisposable
{
    public const string LockFileName = "agent.lock";
    private readonly IDisposable _held;

    private SimulatedAgentInstance(IDisposable held) => _held = held;

    public static SimulatedAgentInstance? TryClaim(string state, bool? windows = null)
    {
        if (windows ?? OperatingSystem.IsWindows())
        {
            var mutex = new Mutex(initiallyOwned: true, AgentSimulation.MutexName(state), out var createdNew);
            if (createdNew) return new SimulatedAgentInstance(mutex);
            mutex.Dispose();
            return null;
        }
        var folder = AgentSimulation.AgentFolder(state);
        Directory.CreateDirectory(folder);
        try { return new SimulatedAgentInstance(new FileStream(Path.Combine(folder, LockFileName), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None)); }
        catch (IOException) { return null; }
    }

    public void Dispose() => _held.Dispose();
}
