using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.Transport;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Server;

/// <summary>
/// Injectable OS/domain handler delegates for <see cref="AgentControlGrpcService"/> so
/// <c>RemotePCDiagnostics.Agent</c> (and tests) can plug in platform-specific implementations.
/// Unset delegates fail with <see cref="StatusCode.Unimplemented"/>.
/// </summary>
public sealed class AgentControlHandlers
{
    public const uint DefaultContractVersion = 1;

    public uint ContractVersion { get; init; } = DefaultContractVersion;
    public string Version { get; init; } = "1.4.0";
    public bool Elevated { get; init; } = true;
    public int HelperPid { get; init; } = Environment.ProcessId;
    public DateTimeOffset StartedAt { get; init; } = DateTimeOffset.UtcNow;
    public IReadOnlyList<string> Capabilities { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Optional override for resolving the caller's <see cref="PeerInfo"/>.
    /// When null, reads from <c>IConnectionItemsFeature</c> populated by <see cref="IpcConnectionListenerFactory"/>.
    /// </summary>
    public Func<ServerCallContext, PeerInfo?>? PeerResolver { get; init; }

    public Func<CancellationToken, Task<SensorSnapshot>>? ReadSensorsAsync { get; init; }
    public Func<CancellationToken, Task<DriveListResponse>>? ReadDrivesAsync { get; init; }
    public Func<CancellationToken, Task<DeviceEncryptionSupport>>? ReadDeviceEncryptionSupportAsync { get; init; }
    public Func<CancellationToken, Task<DefenderStatus>>? ReadDefenderStatusAsync { get; init; }
    public Func<string, CancellationToken, Task<ServiceState>>? GetServiceStateAsync { get; init; }

    public Func<string, CancellationToken, Task<string?>>? ReadStateAsync { get; init; }
    public Func<string, string?, CancellationToken, Task<OperationOutcome>>? WriteStateAsync { get; init; }

    public Func<CancellationToken, Task<JournalListResponse>>? ListJournalEntriesAsync { get; init; }
    public Func<ChangeRecord, CancellationToken, Task<OperationOutcome>>? AddJournalEntryAsync { get; init; }
    public Func<string, CancellationToken, Task<OperationOutcome>>? RemoveJournalEntryAsync { get; init; }

    /// <summary>
    /// Executes a typed SFC or DISM repair request. The callback reports progress
    /// <c>(percent, outputLine)</c> into <see cref="Operations.OperationTracker"/>.
    /// </summary>
    public Func<SystemFileRepairRequest, Action<int?, string?>, CancellationToken, Task<OperationOutcome>>? RunSystemFileRepairAsync { get; init; }
}
