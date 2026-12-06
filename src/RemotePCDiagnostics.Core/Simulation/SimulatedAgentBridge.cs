using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Simulation;

/// <summary>
/// The Agent as the simulated app sees it: always connected, with no rights at all. Commands it would run elevated go to the simulated
/// launcher; WMI it would read goes to the simulated state; its saved state files live in the simulated copy's folder. Every other Agent
/// operation keeps the interface's default answer ("not connected"), so it fails without touching the PC.
/// </summary>
public sealed class SimulatedAgentBridge(IProcessLauncher launcher, IWmiSource wmi, string? stateFolder) : IElevatedCommandBridge
{
    public bool IsConnected => true;

    public async Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct,
        Action<string>? outputLine = null)
    {
        var result = await launcher.RunAsync(fileName, arguments, timeout, ct).ConfigureAwait(false);
        if (outputLine is not null)
            foreach (var line in result.StdOut.Split('\n')) outputLine(line.TrimEnd('\r'));
        return result;
    }

    /// <summary>The tool name an Agent script has in fix-effects.json: tool "agent", args = the script's name, then its arguments.</summary>
    public const string AgentTool = "agent";

    /// <summary>The Agent's own scripts (Security, HP battery, ...) answer from fix-effects.json like any command: tool "agent", then the name.</summary>
    public async Task<ProcessResult> RunAgentScriptAsync(AdminPipeScript script, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null)
    {
        var result = await launcher.RunAsync(AgentTool, [script.Name, .. script.Args ?? []], timeout, ct).ConfigureAwait(false);
        if (outputLine is not null)
            foreach (var line in result.StdOut.Split('\n')) outputLine(line.TrimEnd('\r'));
        return result;
    }

    public Task<SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) => Task.FromResult<SensorSnapshot?>(null);

    public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DriveHealth>?>(null);

    public Task<WmiQueryResult> QueryWmiAsync(string wmiNamespace, string wql, CancellationToken ct = default) => wmi.QueryAsync(wmiNamespace, wql, ct);

    public async Task<AgentStateRead> ReadStateFileAsync(string name, CancellationToken ct = default)
    {
        if (StatePath(name) is not { } path) return AgentStateRead.Failed;
        if (!File.Exists(path)) return new AgentStateRead(true, null);
        return new AgentStateRead(true, await File.ReadAllTextAsync(path, ct).ConfigureAwait(false));
    }

    public async Task<bool> WriteStateFileAsync(string name, string? json, CancellationToken ct = default)
    {
        if (StatePath(name) is not { } path) return false;
        if (json is null)
        {
            File.Delete(path);
            return true;
        }
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        await File.WriteAllTextAsync(path, json, ct).ConfigureAwait(false);
        return true;
    }

    /// <summary>A state file's path in the simulated copy's agent-state folder; null for a name that isn't a plain file name.</summary>
    private string? StatePath(string name)
    {
        if (stateFolder is null || string.IsNullOrWhiteSpace(name) || name != Path.GetFileName(name)) return null;
        return Path.Combine(AgentStateFolder(stateFolder), name);
    }

    /// <summary>Where a simulated copy keeps the state files the real Agent keeps in %ProgramData%: its own Agent reads activity.json there.</summary>
    public static string AgentStateFolder(string simulationState) => Path.Combine(simulationState, "agent-state");
}
