using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Sensors;

namespace RemotePCDiagnostics.Core.Session;

/// <summary>Connection, enrollment, and machine-setup status for the local Agent.</summary>
public interface IAgentStatusClient
{
    bool IsConnected { get; }
    string? LastCommandError { get; }
    Task<AgentEnrollmentFacts?> ReadAgentEnrollmentAsync(CancellationToken ct = default);
    Task<MachineSetupResult?> PrepareMachineAsync(CancellationToken ct = default);
}

/// <summary>Protected Agent-managed state file reads and writes.</summary>
public interface IAgentStateClient
{
    Task<AgentStateRead> ReadStateFileAsync(string name, CancellationToken ct = default);
    Task<bool> WriteStateFileAsync(string name, string? json, CancellationToken ct = default);
}

/// <summary>Undo change journal reads and updates owned by the Agent.</summary>
public interface IAgentJournalClient
{
    Task<IReadOnlyList<ChangeRecord>?> ReadChangeJournalAsync(CancellationToken ct = default);
    Task<bool> AddJournalChangeAsync(ChangeRecord change, CancellationToken ct = default);
    Task<bool> RemoveJournalChangeAsync(Guid id, CancellationToken ct = default);
}

/// <summary>Keep-awake lease coordination on the Agent.</summary>
public interface IAgentAwakeClient
{
    Task<KeepAwakeSnapshot?> AcquireAwakeLeaseAsync(AwakeLeaseRequest request, CancellationToken ct = default);
    Task<KeepAwakeSnapshot?> ReleaseAwakeLeaseAsync(string workId, CancellationToken ct = default);
    Task<KeepAwakeSnapshot?> GetAwakeStatusAsync(CancellationToken ct = default);
}

/// <summary>Agent-driven RPCD self-update and release update operations.</summary>
public interface IAgentUpdateClient
{
    Task<AppUpdateResult?> SelfUpdateAsync(
        AppUpdateChannel channel,
        IReadOnlyList<string>? relaunchArguments = null,
        CancellationToken ct = default);

    Task<RpcdUpdateStatus?> StartRpcdUpdateAsync(
        RpcdUpdateRequest request,
        IReadOnlyList<string>? relaunchArguments = null,
        CancellationToken ct = default);

    Task<RpcdUpdateStatus?> GetRpcdUpdateStatusAsync(
        string? requestId = null,
        CancellationToken ct = default);
}

/// <summary>Elevated firmware and BitLocker suspension operations performed by the Agent.</summary>
public interface IAgentFirmwareClient
{
    Task<BiosAgentBitLockerResult> SuspendBitLockerAsync(string systemDrive, CancellationToken ct = default);
    Task<BiosAgentInstallResult> RunBiosInstallerAsync(BiosAgentInstallRequest request, CancellationToken ct = default);
    Task<BiosWuaInstallOutcome> InstallBiosWindowsUpdateAsync(
        Guid updateId,
        TimeSpan? timeout = null,
        CancellationToken ct = default);
}

/// <summary>OS-neutral diagnostic reads fulfilled by the Agent without raw WQL or pipe-era payloads.</summary>
public interface IAgentDiagnosticsReadClient
{
    Task<SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default);
    Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default);
    Task<Security.DeviceEncryptionSupport?> ReadDeviceEncryptionSupportAsync(CancellationToken ct = default);
}

/// <summary>
/// Incremental adapter exposing <see cref="IElevatedCommandBridge"/> through the slim,
/// transport-neutral Agent domain client interfaces.
/// </summary>
public sealed class AgentDomainClientAdapter :
    IAgentStatusClient,
    IAgentStateClient,
    IAgentJournalClient,
    IAgentAwakeClient,
    IAgentUpdateClient,
    IAgentFirmwareClient,
    IAgentDiagnosticsReadClient
{
    private readonly IElevatedCommandBridge _bridge;

    public AgentDomainClientAdapter(IElevatedCommandBridge bridge)
    {
        ArgumentNullException.ThrowIfNull(bridge);
        _bridge = bridge;
    }

    public bool IsConnected => _bridge.IsConnected;
    public string? LastCommandError => _bridge.LastCommandError;

    public Task<AgentEnrollmentFacts?> ReadAgentEnrollmentAsync(CancellationToken ct = default) =>
        _bridge.ReadAgentEnrollmentAsync(ct);

    public Task<MachineSetupResult?> PrepareMachineAsync(CancellationToken ct = default) =>
        _bridge.PrepareMachineAsync(ct);

    public Task<AgentStateRead> ReadStateFileAsync(string name, CancellationToken ct = default) =>
        _bridge.ReadStateFileAsync(name, ct);

    public Task<bool> WriteStateFileAsync(string name, string? json, CancellationToken ct = default) =>
        _bridge.WriteStateFileAsync(name, json, ct);

    public Task<IReadOnlyList<ChangeRecord>?> ReadChangeJournalAsync(CancellationToken ct = default) =>
        _bridge.ReadChangeJournalAsync(ct);

    public Task<bool> AddJournalChangeAsync(ChangeRecord change, CancellationToken ct = default) =>
        _bridge.AddJournalChangeAsync(change, ct);

    public Task<bool> RemoveJournalChangeAsync(Guid id, CancellationToken ct = default) =>
        _bridge.RemoveJournalChangeAsync(id, ct);

    public Task<KeepAwakeSnapshot?> AcquireAwakeLeaseAsync(AwakeLeaseRequest request, CancellationToken ct = default) =>
        _bridge.AcquireAwakeLeaseAsync(request, ct);

    public Task<KeepAwakeSnapshot?> ReleaseAwakeLeaseAsync(string workId, CancellationToken ct = default) =>
        _bridge.ReleaseAwakeLeaseAsync(workId, ct);

    public Task<KeepAwakeSnapshot?> GetAwakeStatusAsync(CancellationToken ct = default) =>
        _bridge.GetAwakeStatusAsync(ct);

    public Task<AppUpdateResult?> SelfUpdateAsync(
        AppUpdateChannel channel,
        IReadOnlyList<string>? relaunchArguments = null,
        CancellationToken ct = default) =>
        _bridge.SelfUpdateAsync(channel, relaunchArguments, ct);

    public Task<RpcdUpdateStatus?> StartRpcdUpdateAsync(
        RpcdUpdateRequest request,
        IReadOnlyList<string>? relaunchArguments = null,
        CancellationToken ct = default) =>
        _bridge.StartRpcdUpdateAsync(request, relaunchArguments, ct);

    public Task<RpcdUpdateStatus?> GetRpcdUpdateStatusAsync(
        string? requestId = null,
        CancellationToken ct = default) =>
        _bridge.GetRpcdUpdateStatusAsync(requestId, ct);

    public Task<BiosAgentBitLockerResult> SuspendBitLockerAsync(string systemDrive, CancellationToken ct = default) =>
        _bridge.SuspendBitLockerAsync(systemDrive, ct);

    public Task<BiosAgentInstallResult> RunBiosInstallerAsync(BiosAgentInstallRequest request, CancellationToken ct = default) =>
        _bridge.RunBiosInstallerAsync(request, ct);

    public Task<BiosWuaInstallOutcome> InstallBiosWindowsUpdateAsync(
        Guid updateId,
        TimeSpan? timeout = null,
        CancellationToken ct = default) =>
        _bridge.InstallBiosWindowsUpdateAsync(updateId, timeout, ct);

    public Task<SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) =>
        _bridge.ReadSensorsAsync(ct);

    public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) =>
        _bridge.ReadDrivesAsync(ct);

    public Task<Security.DeviceEncryptionSupport?> ReadDeviceEncryptionSupportAsync(CancellationToken ct = default) =>
        _bridge.ReadDeviceEncryptionSupportAsync(ct);
}
