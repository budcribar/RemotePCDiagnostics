using System.Text.Json;
using AgentGrpcSpike.V1;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Grpc.Net.Client;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Session;

namespace AgentGrpcSpike;

/// <summary>
/// Full vertical-slice <see cref="IElevatedCommandBridge"/> backed by gRPC over local IPC,
/// covering all 3 RPC groups: read-only/ReadOnlyOps, elevated mutations, and streaming/BIOS jobs.
/// </summary>
internal sealed class GrpcElevatedCommandBridge(GrpcChannel channel) : IElevatedCommandBridge, IDisposable
{
    private readonly AgentControlSpike.AgentControlSpikeClient _client = new(channel);
    private string? _lastError;

    public bool IsConnected => true;
    public string? LastCommandError => _lastError;

    // ---- Read-only / ReadOnlyOps ----

    public async Task<AgentEnrollmentFacts?> ReadAgentEnrollmentAsync(CancellationToken ct = default)
    {
        var resp = await _client.GetEnrollmentAsync(new Empty(), cancellationToken: ct).ConfigureAwait(false);
        return new AgentEnrollmentFacts(resp.HasMachineId ? resp.MachineId : null, resp.HasGroup ? resp.Group : null);
    }

    public async Task<WmiQueryResult> QueryWmiAsync(string wmiNamespace, string wql, CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.QueryWmiAsync(new WmiQueryRequest { WmiNamespace = wmiNamespace, Wql = wql }, cancellationToken: ct).ConfigureAwait(false);
            if (!resp.Ok)
                return WmiQueryResult.Failed(wmiNamespace, wql, resp.Error);
            var rows = resp.Rows
                .Select(r => new WmiRow(r.Fields.ToDictionary(kv => kv.Key, kv => JsonSerializer.SerializeToElement(kv.Value.StringValue))))
                .ToList();
            return new WmiQueryResult(wmiNamespace, wql, rows);
        }
        catch (RpcException ex)
        {
            _lastError = ex.Status.Detail;
            return WmiQueryResult.Failed(wmiNamespace, wql, ex.Status.Detail);
        }
    }

    public async Task<AgentStateRead> ReadStateFileAsync(string name, CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.ReadStateAsync(new ReadStateRequest { Name = name }, cancellationToken: ct).ConfigureAwait(false);
            return resp.Ok ? new AgentStateRead(true, resp.HasJson ? resp.Json : null) : AgentStateRead.Failed;
        }
        catch (RpcException ex)
        {
            _lastError = ex.Status.Detail;
            return AgentStateRead.Failed;
        }
    }

    public async Task<IReadOnlyList<ChangeRecord>?> ReadChangeJournalAsync(CancellationToken ct = default)
    {
        var resp = await _client.ListJournalEntriesAsync(new Empty(), cancellationToken: ct).ConfigureAwait(false);
        if (!resp.Ok) return null;
        return resp.ChangeJson
            .Select(j => JsonSerializer.Deserialize<ChangeRecord>(j))
            .Where(r => r is not null)
            .Cast<ChangeRecord>()
            .ToList();
    }

    // ---- Elevated mutations ----

    public async Task<bool> WriteStateFileAsync(string name, string? json, CancellationToken ct = default)
    {
        try
        {
            var req = new WriteStateRequest { OperationId = Guid.NewGuid().ToString("N"), Name = name };
            if (json is not null) req.Json = json;
            return (await _client.WriteStateAsync(req, cancellationToken: ct).ConfigureAwait(false)).Ok;
        }
        catch (RpcException ex)
        {
            _lastError = ex.Status.Detail;
            return false;
        }
    }

    public async Task<bool> AddJournalChangeAsync(ChangeRecord change, CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.AddJournalEntryAsync(new AddJournalEntryRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                ChangeJson = JsonSerializer.Serialize(change),
            }, cancellationToken: ct).ConfigureAwait(false);
            return resp.Ok;
        }
        catch (RpcException ex)
        {
            _lastError = ex.Status.Detail;
            return false;
        }
    }

    public async Task<bool> RemoveJournalChangeAsync(Guid id, CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.RemoveJournalEntryAsync(new RemoveJournalEntryRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                ChangeId = id.ToString(),
            }, cancellationToken: ct).ConfigureAwait(false);
            return resp.Ok;
        }
        catch (RpcException ex)
        {
            _lastError = ex.Status.Detail;
            return false;
        }
    }

    public async Task<(bool Success, string Message)> SetPowerSettingAsync(string target, int value, bool activateIfActive, CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.SetPowerSettingAsync(new PowerSettingRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                Target = target,
                Value = value,
                ActivateIfActive = activateIfActive,
            }, cancellationToken: ct).ConfigureAwait(false);
            return (resp.Ok, resp.Message);
        }
        catch (RpcException ex)
        {
            _lastError = ex.Status.Detail;
            return (false, ex.Status.Detail);
        }
    }

    public async Task<AppRemovalAgent.Result> SetScheduledTaskEnabledAsync(string path, bool enabled, CancellationToken ct = default)
    {
        var resp = await _client.SetScheduledTaskAsync(new SetScheduledTaskRequest
        {
            OperationId = Guid.NewGuid().ToString("N"),
            TaskPath = path,
            Enabled = enabled,
        }, cancellationToken: ct).ConfigureAwait(false);
        return new AppRemovalAgent.Result(resp.Result.Ok, resp.Result.Message, TaskState: resp.TaskState);
    }

    // ---- Streaming & BIOS ----

    public async Task<ProcessResult?> RunElevatedAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        CancellationToken ct,
        Action<string>? outputLine = null)
    {
        var req = MapToTypedRepair(fileName, arguments);
        if (req is null)
        {
            _lastError = $"Vertical slice only supports sfc.exe/dism.exe, got '{fileName}'.";
            return null;
        }

        using var call = _client.RunSystemFileRepair(req, cancellationToken: ct);
        return await DrainStreamAsync(call.ResponseStream, outputLine, ct).ConfigureAwait(false);
    }

    public Task<SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) =>
        Task.FromResult<SensorSnapshot?>(null);

    public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<DriveHealth>?>(null);

    public async Task<OperationResult?> StreamSecurityAuditAsync(CancellationToken ct, Action<string>? outputLine = null)
    {
        using var call = _client.RunSecurityAudit(new SecurityAuditRequest { OperationId = Guid.NewGuid().ToString("N") }, cancellationToken: ct);
        OperationResult? last = null;
        await foreach (var u in call.ResponseStream.ReadAllAsync(ct).ConfigureAwait(false))
        {
            if (!string.IsNullOrEmpty(u.OutputLine)) outputLine?.Invoke(u.OutputLine);
            if (u.Result is not null) last = u.Result;
        }
        return last;
    }

    public async Task<(string JobId, BiosJobStatusResponse Status)> RunBiosInstallerAndCheckAsync(CancellationToken ct)
    {
        var opId = Guid.NewGuid().ToString("N");
        using var call = _client.RunBiosInstaller(new BiosInstallerRequest { OperationId = opId, InstallJson = "{}" }, cancellationToken: ct);
        await foreach (var _ in call.ResponseStream.ReadAllAsync(ct).ConfigureAwait(false)) { }
        var status = await _client.GetBiosJobStatusAsync(new JobIdRequest { JobId = opId }, cancellationToken: ct).ConfigureAwait(false);
        return (opId, status);
    }

    private async Task<ProcessResult?> DrainStreamAsync(
        IAsyncStreamReader<OperationUpdate> stream,
        Action<string>? outputLine,
        CancellationToken ct)
    {
        OperationResult? finalResult = null;
        var stdout = new List<string>();
        try
        {
            await foreach (var update in stream.ReadAllAsync(ct).ConfigureAwait(false))
            {
                if (!string.IsNullOrEmpty(update.OutputLine))
                {
                    stdout.Add(update.OutputLine);
                    outputLine?.Invoke(update.OutputLine);
                }
                if (update.Result is not null)
                    finalResult = update.Result;
            }
        }
        catch (RpcException ex)
        {
            _lastError = ex.Status.Detail;
            if (ex.StatusCode == StatusCode.Cancelled)
                throw new OperationCanceledException(ex.Status.Detail, ex, ct);
            return null;
        }

        return new ProcessResult(
            ExitCode: finalResult?.Ok == true ? 0 : -1,
            StdOut: string.Join(Environment.NewLine, stdout),
            StdErr: finalResult?.Ok == true ? "" : finalResult?.Message ?? "",
            TimedOut: false);
    }

    private static SystemFileRepairRequest? MapToTypedRepair(string fileName, IReadOnlyList<string> args)
    {
        var leaf = Path.GetFileName(fileName).ToLowerInvariant();
        if (leaf == "sfc.exe")
        {
            var mode = args.Any(a => a.Equals("/verifyonly", StringComparison.OrdinalIgnoreCase))
                ? SfcAction.Types.Mode.VerifyOnly
                : args.Any(a => a.Equals("/scannow", StringComparison.OrdinalIgnoreCase))
                    ? SfcAction.Types.Mode.ScanNow
                    : SfcAction.Types.Mode.Unspecified;
            return mode == SfcAction.Types.Mode.Unspecified
                ? null
                : new SystemFileRepairRequest { OperationId = Guid.NewGuid().ToString("N"), Sfc = new SfcAction { Mode = mode }, TotalSteps = 3, StepDelayMs = 15 };
        }

        if (leaf == "dism.exe")
        {
            var mode = args.Any(a => a.Equals("/ScanHealth", StringComparison.OrdinalIgnoreCase))
                ? DismAction.Types.Mode.ScanHealth
                : args.Any(a => a.Equals("/RestoreHealth", StringComparison.OrdinalIgnoreCase))
                    ? DismAction.Types.Mode.RestoreHealth
                    : DismAction.Types.Mode.Unspecified;
            return mode == DismAction.Types.Mode.Unspecified
                ? null
                : new SystemFileRepairRequest { OperationId = Guid.NewGuid().ToString("N"), Dism = new DismAction { Mode = mode }, TotalSteps = 3, StepDelayMs = 15 };
        }

        return null;
    }

    public void Dispose() => channel.Dispose();
}
