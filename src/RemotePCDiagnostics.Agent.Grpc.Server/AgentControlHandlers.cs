using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.Operations;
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

    // Status, enrollment, update status
    public Func<CancellationToken, Task<EnrollmentFacts>>? GetEnrollmentAsync { get; init; }
    public Func<UpdateStatusRequest, CancellationToken, Task<RpcdUpdateStatus>>? GetUpdateStatusAsync { get; init; }
    public Func<UploadBenchmarkRequest, CancellationToken, Task<UploadBenchmarkResponse>>? UploadBenchmarkAsync { get; init; }
    public Func<PublishReportRequest, CancellationToken, Task<PublishReportResponse>>? PublishReportAsync { get; init; }

    // OS-neutral domain reads
    public Func<CancellationToken, Task<HardwareInventorySnapshot>>? ReadHardwareInventoryAsync { get; init; }
    public Func<CancellationToken, Task<DeviceDriversSnapshot>>? ReadDeviceDriversAsync { get; init; }
    public Func<CancellationToken, Task<ResourceUsageSnapshot>>? ReadResourceUsageAsync { get; init; }
    public Func<CancellationToken, Task<NetworkAdaptersSnapshot>>? ReadNetworkAdaptersAsync { get; init; }
    public Func<CancellationToken, Task<SensorSnapshot>>? ReadSensorsAsync { get; init; }
    public Func<CancellationToken, Task<DriveListResponse>>? ReadDrivesAsync { get; init; }
    public Func<CancellationToken, Task<CrashInfoSnapshot>>? ReadCrashInfoAsync { get; init; }
    public Func<CancellationToken, Task<BatteryInfoSnapshot>>? ReadBatteryInfoAsync { get; init; }
    public Func<CancellationToken, Task<SecurityPostureSnapshot>>? ReadSecurityPostureAsync { get; init; }
    public Func<CancellationToken, Task<BiosSettingsSnapshot>>? ReadBiosSettingsAsync { get; init; }
    public Func<CancellationToken, Task<RestorePointsResponse>>? ListRestorePointsAsync { get; init; }
    public Func<CancellationToken, Task<DeviceEncryptionSupport>>? ReadDeviceEncryptionSupportAsync { get; init; }

    // Elevated reads
    public Func<CancellationToken, Task<DefenderStatus>>? ReadDefenderStatusAsync { get; init; }
    public Func<string, CancellationToken, Task<ServiceState>>? GetServiceStateAsync { get; init; }
    public Func<CancellationToken, Task<StartupTasksResponse>>? ReadStartupTasksAsync { get; init; }

    // Protected state & undo journal
    public Func<string, CancellationToken, Task<string?>>? ReadStateAsync { get; init; }
    public Func<string, string?, CancellationToken, Task<OperationOutcome>>? WriteStateAsync { get; init; }
    public Func<CancellationToken, Task<JournalListResponse>>? ListJournalEntriesAsync { get; init; }
    public Func<ChangeRecord, CancellationToken, Task<OperationOutcome>>? AddJournalEntryAsync { get; init; }
    public Func<string, CancellationToken, Task<OperationOutcome>>? RemoveJournalEntryAsync { get; init; }

    // Keep-awake leases (scoped to authenticated caller)
    public Func<OperationCallerIdentity, CancellationToken, Task<KeepAwakeSnapshot>>? GetAwakeStatusAsync { get; init; }
    public Func<OperationCallerIdentity, AwakeLeaseRequest, CancellationToken, Task<KeepAwakeSnapshot>>? AcquireAwakeLeaseAsync { get; init; }
    public Func<OperationCallerIdentity, AwakeReleaseRequest, CancellationToken, Task<KeepAwakeSnapshot>>? ReleaseAwakeLeaseAsync { get; init; }

    // Machine setup, settings, tweaks, time, shutdown
    public Func<PrepareMachineRequest, CancellationToken, Task<OperationOutcome>>? PrepareMachineAsync { get; init; }
    public Func<ManageServiceRequest, CancellationToken, Task<OperationOutcome>>? ManageServiceAsync { get; init; }
    public Func<SystemSettingRequest, CancellationToken, Task<OperationOutcome>>? ApplySystemSettingAsync { get; init; }
    public Func<MachineTweakRequest, CancellationToken, Task<OperationOutcome>>? ApplyMachineTweakAsync { get; init; }
    public Func<PowerSettingRequest, CancellationToken, Task<OperationOutcome>>? SetPowerSettingAsync { get; init; }
    public Func<SyncSystemTimeRequest, CancellationToken, Task<OperationOutcome>>? SyncSystemTimeAsync { get; init; }
    public Func<ShutdownRequest, CancellationToken, Task<OperationOutcome>>? ManageShutdownAsync { get; init; }

    // App removal, audit, updates, module host
    public Func<RemoveAppxRequest, CancellationToken, Task<OperationOutcome>>? RemoveAppxAsync { get; init; }
    public Func<KeepReinstalledAppxRequest, CancellationToken, Task<OperationOutcome>>? KeepReinstalledAppxAsync { get; init; }
    public Func<RunUninstallerRequest, CancellationToken, Task<OperationOutcome>>? RunUninstallerAsync { get; init; }
    public Func<SetScheduledTaskRequest, CancellationToken, Task<OperationOutcome>>? SetScheduledTaskAsync { get; init; }
    public Func<TaskWakeToRunRequest, CancellationToken, Task<OperationOutcome>>? SetTaskWakeToRunAsync { get; init; }
    public Func<ResumeTaskRequest, CancellationToken, Task<OperationOutcome>>? ManageResumeTaskAsync { get; init; }
    public Func<SecurityAuditRequest, Action<int?, string?>, CancellationToken, Task<OperationOutcome>>? RunSecurityAuditAsync { get; init; }
    public Func<SelfUpdateRequest, CancellationToken, Task<OperationOutcome>>? SelfUpdateAsync { get; init; }
    public Func<UpdateRpcdRequest, Action<int?, string?, RpcdUpdateStatus?>, CancellationToken, Task<OperationOutcome>>? UpdateRpcdAsync { get; init; }
    public Func<StartModuleHostRequest, CancellationToken, Task<StartModuleHostResponse>>? StartModuleHostAsync { get; init; }

    // Elevated domain actions (replaces untyped RunAgentScript)
    public Func<SecuritySettingRequest, CancellationToken, Task<OperationOutcome>>? ManageSecuritySettingAsync { get; init; }
    public Func<LinuxHardeningRequest, CancellationToken, Task<OperationOutcome>>? ApplyLinuxHardeningAsync { get; init; }
    public Func<OptimizeVolumesRequest, Action<int?, string?>, CancellationToken, Task<OperationOutcome>>? OptimizeVolumesAsync { get; init; }
    public Func<OsUpdateRequest, Action<int?, string?>, CancellationToken, Task<OperationOutcome>>? InstallOsUpdatesAsync { get; init; }
    public Func<CleanTempRequest, CancellationToken, Task<OperationOutcome>>? CleanTempFilesAsync { get; init; }
    public Func<StopProcessRequest, CancellationToken, Task<OperationOutcome>>? StopProcessAsync { get; init; }
    public Func<CrashDumpAnalysisRequest, Action<int?, string?>, CancellationToken, Task<OperationOutcome>>? AnalyzeCrashDumpAsync { get; init; }
    public Func<CapturePrivacyRequest, CancellationToken, Task<OperationOutcome>>? SetCapturePrivacyAsync { get; init; }
    public Func<AudioServicesRequest, CancellationToken, Task<OperationOutcome>>? ManageAudioServicesAsync { get; init; }
    public Func<InstallDotNetSdkRequest, Action<int?, string?>, CancellationToken, Task<OperationOutcome>>? InstallDotNetSdkAsync { get; init; }
    public Func<HpBatteryChargeRequest, CancellationToken, Task<OperationOutcome>>? ManageHpBatteryChargeAsync { get; init; }
    public Func<MemoryDiagnosticRequest, CancellationToken, Task<OperationOutcome>>? ManageMemoryDiagnosticAsync { get; init; }
    public Func<DiskReadScanRequest, CancellationToken, Task<OperationOutcome>>? ManageDiskReadScanAsync { get; init; }
    public Func<DriveSelfTestRequest, CancellationToken, Task<OperationOutcome>>? ManageDriveSelfTestAsync { get; init; }
    public Func<CoolingModesRequest, CancellationToken, Task<OperationOutcome>>? ManageCoolingModesAsync { get; init; }
    public Func<BatteryDrainPowerRequest, CancellationToken, Task<OperationOutcome>>? ManageBatteryDrainPowerAsync { get; init; }
    public Func<SleepStudyRequest, Action<int?, string?>, CancellationToken, Task<OperationOutcome>>? RunSleepStudyAsync { get; init; }
    public Func<ListAllUsersPackagesRequest, CancellationToken, Task<OperationOutcome>>? ListAllUsersPackagesAsync { get; init; }
    public Func<VendorDriverRequest, Action<int?, string?>, CancellationToken, Task<OperationOutcome>>? ManageVendorDriverAsync { get; init; }
    public Func<SystemProtectionRequest, CancellationToken, Task<OperationOutcome>>? ManageSystemProtectionAsync { get; init; }
    public Func<ShadowStorageRequest, CancellationToken, Task<OperationOutcome>>? ManageShadowStorageAsync { get; init; }

    // OS tools (Windows & Linux)
    public Func<SystemFileRepairRequest, Action<int?, string?>, CancellationToken, Task<OperationOutcome>>? RunSystemFileRepairAsync { get; init; }
    public Func<NetworkToolRequest, CancellationToken, Task<OperationOutcome>>? RunNetworkToolAsync { get; init; }
    public Func<PowerCfgRequest, CancellationToken, Task<OperationOutcome>>? RunPowerCfgAsync { get; init; }
    public Func<EventLogQueryRequest, CancellationToken, Task<OperationOutcome>>? QueryEventLogAsync { get; init; }
    public Func<PnpToolRequest, CancellationToken, Task<OperationOutcome>>? RunPnpToolAsync { get; init; }
    public Func<SystemInfoToolRequest, CancellationToken, Task<OperationOutcome>>? GetSystemInfoToolAsync { get; init; }
    public Func<DiskCleanupRequest, Action<int?, string?>, CancellationToken, Task<OperationOutcome>>? RunDiskCleanupAsync { get; init; }
    public Func<EnableFirewallRequest, CancellationToken, Task<OperationOutcome>>? EnableFirewallAsync { get; init; }
    public Func<LinuxPackageActionRequest, Action<int?, string?>, CancellationToken, Task<OperationOutcome>>? RunLinuxPackageActionAsync { get; init; }
    public Func<SmartCtlRequest, CancellationToken, Task<OperationOutcome>>? RunSmartCtlAsync { get; init; }
    public Func<SurfaceSampleRequest, CancellationToken, Task<OperationOutcome>>? SampleBlockDeviceSurfaceAsync { get; init; }

    // Firmware & BitLocker
    public Func<SuspendBitLockerRequest, CancellationToken, Task<OperationOutcome>>? SuspendBitLockerAsync { get; init; }
    public Func<RefreshFirmwareCatalogRequest, CancellationToken, Task<OperationOutcome>>? RefreshFirmwareCatalogAsync { get; init; }
    /// <summary>Whether this Agent can install firmware from the source; null means every source <c>InstallFirmwareAsync</c> knows.</summary>
    public Func<InstallFirmwareRequest.SourceOneofCase, bool>? HandlesFirmwareSource { get; init; }
    public Func<InstallFirmwareRequest, Action<int?, string?>, CancellationToken, Task<OperationOutcome>>? InstallFirmwareAsync { get; init; }
}
