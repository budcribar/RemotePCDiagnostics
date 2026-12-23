using AgentGrpcSpike.V1;
using Grpc.Core;
using Grpc.Net.Client;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Session;

namespace AgentGrpcSpike;

/// <summary>
/// Vertical-slice <see cref="IElevatedCommandBridge"/> backed by gRPC over local IPC.
/// Demonstrates switching Host callers to typed gRPC RPCs behind the existing abstraction:
/// - <see cref="ReadStateFileAsync"/> (read-only unary)
/// - <see cref="WriteStateFileAsync"/> (mutating unary with operation_id + unset=delete)
/// - <see cref="RunElevatedAsync"/> (typed DISM/SFC server stream)
/// </summary>
internal sealed class GrpcElevatedCommandBridge(GrpcChannel channel) : IElevatedCommandBridge, IDisposable
{
    private readonly AgentControlSpike.AgentControlSpikeClient _client = new(channel);
    private string? _lastError;

    public bool IsConnected => true;
    public string? LastCommandError => _lastError;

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

    public async Task<bool> WriteStateFileAsync(string name, string? json, CancellationToken ct = default)
    {
        try
        {
            var req = new WriteStateRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                Name = name,
            };
            if (json is not null)
                req.Json = json;

            var resp = await _client.WriteStateAsync(req, cancellationToken: ct).ConfigureAwait(false);
            return resp.Ok;
        }
        catch (RpcException ex)
        {
            _lastError = ex.Status.Detail;
            return false;
        }
    }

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
        OperationResult? finalResult = null;
        var stdout = new List<string>();
        try
        {
            await foreach (var update in call.ResponseStream.ReadAllAsync(ct).ConfigureAwait(false))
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

    public Task<SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) =>
        Task.FromResult<SensorSnapshot?>(null);

    public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<DriveHealth>?>(null);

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
