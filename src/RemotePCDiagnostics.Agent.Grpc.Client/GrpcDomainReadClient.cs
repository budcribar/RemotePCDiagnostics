using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Grpc.Core.Interceptors;
using Grpc.Net.Client;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Client;

/// <summary>
/// Result envelope for OS-neutral domain snapshot read RPCs.
/// Distinguishes complete transport/RPC failures (<see cref="Snapshot"/> is <c>null</c>,
/// <see cref="GrpcStatusCode"/> is set) from partial reads (<see cref="Snapshot"/> is populated
/// with <see cref="Problems"/> listing any fields that could not be read).
/// </summary>
public sealed record DomainReadResult<TSnapshot>(
    bool Ok,
    TSnapshot? Snapshot,
    IReadOnlyList<ReadProblem> Problems,
    string? Error,
    StatusCode? GrpcStatusCode)
    where TSnapshot : class
{
    /// <summary><c>true</c> when the snapshot was returned with one or more field-level <see cref="ReadProblem"/> entries.</summary>
    public bool IsPartial => Snapshot is not null && Problems.Count > 0;

    /// <summary><c>true</c> when the RPC itself failed (no snapshot was returned).</summary>
    public bool IsRpcFailure => Snapshot is null && GrpcStatusCode.HasValue;

    /// <summary>Checks whether a specific snapshot field reported a <see cref="ReadProblem"/>.</summary>
    public bool HasProblem(string field)
    {
        if (string.IsNullOrWhiteSpace(field))
            return false;

        foreach (var problem in Problems)
        {
            if (string.Equals(problem.Field, field, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    /// <summary>Returns the error message for a specific snapshot field problem, or <c>null</c> if none was recorded.</summary>
    public string? GetProblemError(string field)
    {
        if (string.IsNullOrWhiteSpace(field))
            return null;

        foreach (var problem in Problems)
        {
            if (string.Equals(problem.Field, field, StringComparison.OrdinalIgnoreCase))
                return problem.Error;
        }

        return null;
    }
}

/// <summary>
/// Typed client for all 9 OS-neutral domain read RPCs in <c>Protos/agent_control.proto</c>,
/// handling <see cref="ReadProblem"/> partial reads and gRPC <see cref="RpcException"/> failures cleanly.
/// </summary>
public sealed class GrpcDomainReadClient : IDisposable
{
    private readonly AgentControl.AgentControlClient _client;
    private readonly GrpcChannel? _channel;
    private readonly bool _ownsChannel;

    public GrpcDomainReadClient(GrpcChannel channel, bool ownsChannel = true)
    {
        ArgumentNullException.ThrowIfNull(channel);
        _channel = channel;
        _ownsChannel = ownsChannel;
        _client = new AgentControl.AgentControlClient(channel.Intercept(new LanguageClientInterceptor()));
    }

    public GrpcDomainReadClient(AgentControl.AgentControlClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        _client = client;
        _ownsChannel = false;
    }

    public static GrpcDomainReadClient Create(string endpoint, IpcChannelOptions? options = null) =>
        new(IpcChannelFactory.Create(endpoint, options), ownsChannel: true);

    public Task<DomainReadResult<HardwareInventorySnapshot>> ReadHardwareInventoryAsync(CancellationToken ct = default) =>
        InvokeAsync(
            token => _client.ReadHardwareInventoryAsync(new ReadHardwareInventoryRequest(), cancellationToken: token).ResponseAsync,
            s => (s.Ok, s.Problems, s.HasError ? s.Error : null),
            ct);

    public Task<DomainReadResult<DeviceDriversSnapshot>> ReadDeviceDriversAsync(CancellationToken ct = default) =>
        InvokeAsync(
            token => _client.ReadDeviceDriversAsync(new ReadDeviceDriversRequest(), cancellationToken: token).ResponseAsync,
            s => (s.Ok, s.Problems, s.HasError ? s.Error : null),
            ct);

    public Task<DomainReadResult<ResourceUsageSnapshot>> ReadResourceUsageAsync(CancellationToken ct = default) =>
        InvokeAsync(
            token => _client.ReadResourceUsageAsync(new ReadResourceUsageRequest(), cancellationToken: token).ResponseAsync,
            s => (s.Ok, s.Problems, s.HasError ? s.Error : null),
            ct);

    public Task<DomainReadResult<NetworkAdaptersSnapshot>> ReadNetworkAdaptersAsync(CancellationToken ct = default) =>
        InvokeAsync(
            token => _client.ReadNetworkAdaptersAsync(new ReadNetworkAdaptersRequest(), cancellationToken: token).ResponseAsync,
            s => (s.Ok, s.Problems, s.HasError ? s.Error : null),
            ct);

    public Task<DomainReadResult<CrashInfoSnapshot>> ReadCrashInfoAsync(CancellationToken ct = default) =>
        InvokeAsync(
            token => _client.ReadCrashInfoAsync(new ReadCrashInfoRequest(), cancellationToken: token).ResponseAsync,
            s => (s.Ok, s.Problems, s.HasError ? s.Error : null),
            ct);

    public Task<DomainReadResult<BatteryInfoSnapshot>> ReadBatteryInfoAsync(CancellationToken ct = default) =>
        InvokeAsync(
            token => _client.ReadBatteryInfoAsync(new ReadBatteryInfoRequest(), cancellationToken: token).ResponseAsync,
            s => (s.Ok, s.Problems, s.HasError ? s.Error : null),
            ct);

    public Task<DomainReadResult<SecurityPostureSnapshot>> ReadSecurityPostureAsync(CancellationToken ct = default) =>
        InvokeAsync(
            token => _client.ReadSecurityPostureAsync(new ReadSecurityPostureRequest(), cancellationToken: token).ResponseAsync,
            s => (s.Ok, s.Problems, s.HasError ? s.Error : null),
            ct);

    public Task<DomainReadResult<BiosSettingsSnapshot>> ReadBiosSettingsAsync(CancellationToken ct = default) =>
        InvokeAsync(
            token => _client.ReadBiosSettingsAsync(new ReadBiosSettingsRequest(), cancellationToken: token).ResponseAsync,
            s => (s.Ok, s.Problems, s.HasError ? s.Error : null),
            ct);

    public Task<DomainReadResult<RestorePointsResponse>> ListRestorePointsAsync(CancellationToken ct = default) =>
        InvokeAsync(
            token => _client.ListRestorePointsAsync(new ListRestorePointsRequest(), cancellationToken: token).ResponseAsync,
            s => (s.Ok, s.Problems, s.HasError ? s.Error : null),
            ct);

    public Task<DomainReadResult<StartupTasksResponse>> ReadStartupTasksAsync(CancellationToken ct = default) =>
        InvokeAsync(
            token => _client.ReadStartupTasksAsync(new ReadStartupTasksRequest(), cancellationToken: token).ResponseAsync,
            s => (s.Ok, s.Problems, s.HasError ? s.Error : null),
            ct);

    public void Dispose()
    {
        if (_ownsChannel)
            _channel?.Dispose();
    }

    private static async Task<DomainReadResult<TSnapshot>> InvokeAsync<TSnapshot>(
        Func<CancellationToken, Task<TSnapshot>> call,
        Func<TSnapshot, (bool Ok, IReadOnlyList<ReadProblem> Problems, string? Error)> inspect,
        CancellationToken ct)
        where TSnapshot : class
    {
        try
        {
            var snapshot = await call(ct).ConfigureAwait(false);
            var (ok, problems, error) = inspect(snapshot);
            var problemList = problems.Count > 0 ? problems.ToList() : [];
            return new DomainReadResult<TSnapshot>(
                Ok: ok && problemList.Count == 0,
                Snapshot: snapshot,
                Problems: problemList,
                Error: error,
                GrpcStatusCode: null);
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.Cancelled && ct.IsCancellationRequested)
        {
            throw new OperationCanceledException(ex.Status.Detail, ex, ct);
        }
        catch (RpcException ex)
        {
            var mapped = OperationOutcomeMapper.FromRpcException(ex);
            return new DomainReadResult<TSnapshot>(
                Ok: false,
                Snapshot: null,
                Problems: [],
                Error: string.IsNullOrEmpty(mapped.Error) ? ex.StatusCode.ToString() : mapped.Error,
                GrpcStatusCode: ex.StatusCode);
        }
    }
}
