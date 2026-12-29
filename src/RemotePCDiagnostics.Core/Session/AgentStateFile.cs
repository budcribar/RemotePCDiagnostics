using RemotePCDiagnostics.TestPlan;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Checks;
using RemotePCDiagnostics.Core.Logging;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Core.Session;

/// <summary>
/// One state file (<see cref="ProtectedStateFiles.AgentManaged"/>) in the state folder only administrators can open, read and saved by
/// the Agent for the app, which isn't elevated. While the Agent isn't connected, it reads and saves the file itself only when this
/// process can open it (an app the restart-resume task started with administrator rights); otherwise nothing is read or saved.
/// </summary>
public sealed class AgentStateFile(IElevatedCommandBridge agent, string name, string? fallbackPath = null, ILogger? log = null)
{
    public string Name => name;
    public bool AgentConnected => agent.IsConnected;

    /// <summary>The error reported by the Agent on the last failed <see cref="Write"/> call, or null when the Agent wasn't connected or succeeded.</summary>
    public string? LastError { get; private set; }

    private static readonly TimeSpan PipeTimeout = TimeSpan.FromSeconds(5);

    /// <summary>The file's JSON, or null when there is none or it couldn't be read.</summary>
    public string? Read() => TryRead(out var json) ? json : null;

    /// <summary>False when the file couldn't be read just now; true with null when there is none.</summary>
    public bool TryRead(out string? json)
    {
        json = null;
        var agentFailed = false;
        if (agent.IsConnected)
        {
            try
            {
                using var cts = new CancellationTokenSource(PipeTimeout);
                var r = Task.Run(() => agent.ReadStateFileAsync(name, cts.Token)).GetAwaiter().GetResult();
                if (r.Ok) { json = r.Json; return true; }
            }
            catch (Exception ex) { log.Warn($"[state] The Agent couldn't read {name}: {ex.Message}"); }
            agentFailed = true;
        }
        if (string.IsNullOrEmpty(fallbackPath)) return false;
        // Opening it (rather than File.Exists, which says "no" for a folder this user can't open) tells "none" from "not allowed".
        try { json = AtomicFile.ReadAllTextOrNull(fallbackPath); return json is not null || !agentFailed; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    /// <summary>Saves the JSON (null deletes the file). False when it couldn't be saved.</summary>
    public bool Write(string? json)
    {
        LastError = null;
        string? agentError = null;
        var agentAttempted = agent.IsConnected;
        if (agentAttempted)
        {
            try
            {
                using var cts = new CancellationTokenSource(PipeTimeout);
                if (Task.Run(() => agent.WriteStateFileAsync(name, json, cts.Token)).GetAwaiter().GetResult()) return true;
                agentError = agent.LastCommandError;
                log.Warn($"[state] The Agent couldn't save {name}: {agentError ?? "no details returned"}");
            }
            catch (Exception ex)
            {
                agentError = ex.Message;
                log.Warn($"[state] The Agent couldn't save {name}: {ex.Message}");
            }
        }
        if (!string.IsNullOrEmpty(fallbackPath))
        {
            try
            {
                // Never creates the folder: only the secured one (administrators only) may hold these files.
                if (Directory.Exists(Path.GetDirectoryName(fallbackPath)))
                {
                    if (json is null)
                    {
                        if (File.Exists(fallbackPath))
                        {
                            File.Delete(fallbackPath);
                        }
                        return true;
                    }
                    AtomicFile.WriteAllText(fallbackPath, json);
                    return true;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        LastError = agentError;
        if (!agentAttempted)
            log.Warn($"[state] {name} wasn't saved: {ElevationService.AdminRepairHint}");
        return false;
    }
}

/// <summary>The service workflow's state, kept by the Agent (see <see cref="AgentStateFile"/>).</summary>
public sealed class AgentWorkflowStore(AgentStateFile file) : IWorkflowStore
{
    public AgentWorkflowStore(IElevatedCommandBridge agent, ILogger? log = null)
        : this(new AgentStateFile(agent, ProtectedState.WorkflowFile, FileWorkflowStore.DefaultPath(), log)) { }

    public WorkflowState? Load() => WorkflowState.FromJson(file.Read());
    public void Save(WorkflowState state) => file.Write(state.ToJson());
}

/// <summary>The benchmarks' state, kept by the Agent (see <see cref="AgentStateFile"/>).</summary>
public sealed class AgentBenchmarkStore(AgentStateFile file) : IBenchmarkStore
{
    public AgentBenchmarkStore(IElevatedCommandBridge agent, ILogger? log = null)
        : this(new AgentStateFile(agent, ProtectedState.BenchmarksFile, FileBenchmarkStore.DefaultPath(), log)) { }

    public string? LastError => file.LastError;
    public BenchmarkState? Load() => BenchmarkState.FromJson(file.Read());
    public void Save(BenchmarkState state) => file.Write(state.ToJson());
}

/// <summary>Which tests this PC runs (the shop's test list and this PC's preset), kept by the Agent (see <see cref="AgentStateFile"/>).</summary>
public sealed class AgentTestSettingsStore(AgentStateFile file) : ITestSettingsStore
{
    public AgentTestSettingsStore(IElevatedCommandBridge agent, ILogger? log = null)
        : this(new AgentStateFile(agent, ProtectedState.TestSettingsFile, FileTestSettingsStore.DefaultPath(), log)) { }

    public PcTestSettings? Load() => PcTestSettingsJson.FromJson(file.Read());

    public bool TryLoad(out PcTestSettings? settings)
    {
        var read = file.TryRead(out var json);
        settings = PcTestSettingsJson.FromJson(json);
        return read;
    }
    public void Save(PcTestSettings settings) => file.Write(PcTestSettingsJson.ToJson(settings));
}
