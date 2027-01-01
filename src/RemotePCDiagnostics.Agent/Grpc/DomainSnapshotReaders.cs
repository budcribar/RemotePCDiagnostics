using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.Server;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.DataSources;
using ILogger = Microsoft.Extensions.Logging.ILogger;

namespace RemotePCDiagnostics.Agent.Grpc;

/// <summary>
/// OS-neutral domain snapshot readers for the 9 typed read RPCs in <c>agent_control.proto</c>.
/// On Windows they come from <see cref="WindowsSnapshotReader"/>.
/// Elsewhere the call fails as UNIMPLEMENTED: an empty snapshot would say that the PC has no disks, drivers or problems.
/// </summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("Elevated Agent WMI domain snapshot reader; simulation replaces IAgentDomainReadSource in the Host.")]
public static class DomainSnapshotReaders
{
    /// <summary>
    /// Returns a copy of <paramref name="handlers"/> with any unset OS-neutral domain read
    /// delegates populated by <see cref="DomainSnapshotReaders"/>. Existing non-null delegates
    /// on <paramref name="handlers"/> are preserved.
    /// </summary>
    /// <param name="log">Gets how long the driver list took, or why it failed.</param>
    public static AgentControlHandlers Apply(AgentControlHandlers handlers, ILogger? log = null)
    {
        ArgumentNullException.ThrowIfNull(handlers);

        return new AgentControlHandlers
        {
            ContractVersion = handlers.ContractVersion,
            Version = handlers.Version,
            Elevated = handlers.Elevated,
            HelperPid = handlers.HelperPid,
            StartedAt = handlers.StartedAt,
            Capabilities = handlers.Capabilities,
            PeerResolver = handlers.PeerResolver,

            GetEnrollmentAsync = handlers.GetEnrollmentAsync,
            GetUpdateStatusAsync = handlers.GetUpdateStatusAsync,
            UploadBenchmarkAsync = handlers.UploadBenchmarkAsync,
            PublishReportAsync = handlers.PublishReportAsync,

            ReadHardwareInventoryAsync = handlers.ReadHardwareInventoryAsync ?? ReadHardwareInventoryAsync,
            ReadDeviceDriversAsync = handlers.ReadDeviceDriversAsync ?? (ct => ReadDeviceDriversAsync(log, ct)),
            ReadResourceUsageAsync = handlers.ReadResourceUsageAsync ?? ReadResourceUsageAsync,
            ReadNetworkAdaptersAsync = handlers.ReadNetworkAdaptersAsync ?? ReadNetworkAdaptersAsync,
            ReadSensorsAsync = handlers.ReadSensorsAsync,
            ReadDrivesAsync = handlers.ReadDrivesAsync,
            ReadCrashInfoAsync = handlers.ReadCrashInfoAsync ?? ReadCrashInfoAsync,
            ReadBatteryInfoAsync = handlers.ReadBatteryInfoAsync ?? ReadBatteryInfoAsync,
            ReadSecurityPostureAsync = handlers.ReadSecurityPostureAsync ?? ReadSecurityPostureAsync,
            ReadBiosSettingsAsync = handlers.ReadBiosSettingsAsync ?? ReadBiosSettingsAsync,
            ListRestorePointsAsync = handlers.ListRestorePointsAsync ?? ListRestorePointsAsync,
            ReadDeviceEncryptionSupportAsync = handlers.ReadDeviceEncryptionSupportAsync,

            ReadDefenderStatusAsync = handlers.ReadDefenderStatusAsync,
            GetServiceStateAsync = handlers.GetServiceStateAsync,
            ReadStartupTasksAsync = handlers.ReadStartupTasksAsync ?? ReadStartupTasksAsync,

            ReadStateAsync = handlers.ReadStateAsync,
            WriteStateAsync = handlers.WriteStateAsync,
            ListJournalEntriesAsync = handlers.ListJournalEntriesAsync,
            AddJournalEntryAsync = handlers.AddJournalEntryAsync,
            RemoveJournalEntryAsync = handlers.RemoveJournalEntryAsync,

            GetAwakeStatusAsync = handlers.GetAwakeStatusAsync,
            AcquireAwakeLeaseAsync = handlers.AcquireAwakeLeaseAsync,
            ReleaseAwakeLeaseAsync = handlers.ReleaseAwakeLeaseAsync,

            PrepareMachineAsync = handlers.PrepareMachineAsync,
            ManageServiceAsync = handlers.ManageServiceAsync,
            ApplySystemSettingAsync = handlers.ApplySystemSettingAsync,
            ApplyMachineTweakAsync = handlers.ApplyMachineTweakAsync,
            SetPowerSettingAsync = handlers.SetPowerSettingAsync,
            SyncSystemTimeAsync = handlers.SyncSystemTimeAsync,
            ManageShutdownAsync = handlers.ManageShutdownAsync,

            RemoveAppxAsync = handlers.RemoveAppxAsync,
            KeepReinstalledAppxAsync = handlers.KeepReinstalledAppxAsync,
            RunUninstallerAsync = handlers.RunUninstallerAsync,
            SetScheduledTaskAsync = handlers.SetScheduledTaskAsync,
            SetTaskWakeToRunAsync = handlers.SetTaskWakeToRunAsync,
            ManageResumeTaskAsync = handlers.ManageResumeTaskAsync,
            RunSecurityAuditAsync = handlers.RunSecurityAuditAsync,
            SelfUpdateAsync = handlers.SelfUpdateAsync,
            UpdateRpcdAsync = handlers.UpdateRpcdAsync,
            StartModuleHostAsync = handlers.StartModuleHostAsync,

            ManageSecuritySettingAsync = handlers.ManageSecuritySettingAsync,
            ApplyLinuxHardeningAsync = handlers.ApplyLinuxHardeningAsync,
            OptimizeVolumesAsync = handlers.OptimizeVolumesAsync,
            InstallOsUpdatesAsync = handlers.InstallOsUpdatesAsync,
            CleanTempFilesAsync = handlers.CleanTempFilesAsync,
            StopProcessAsync = handlers.StopProcessAsync,
            AnalyzeCrashDumpAsync = handlers.AnalyzeCrashDumpAsync,
            SetCapturePrivacyAsync = handlers.SetCapturePrivacyAsync,
            ManageAudioServicesAsync = handlers.ManageAudioServicesAsync,
            InstallDotNetSdkAsync = handlers.InstallDotNetSdkAsync,
            ManageHpBatteryChargeAsync = handlers.ManageHpBatteryChargeAsync,
            ManageMemoryDiagnosticAsync = handlers.ManageMemoryDiagnosticAsync,
            ManageDiskReadScanAsync = handlers.ManageDiskReadScanAsync,
            ManageDriveSelfTestAsync = handlers.ManageDriveSelfTestAsync,
            ManageCoolingModesAsync = handlers.ManageCoolingModesAsync,
            ManageBatteryDrainPowerAsync = handlers.ManageBatteryDrainPowerAsync,
            RunSleepStudyAsync = handlers.RunSleepStudyAsync,
            ListAllUsersPackagesAsync = handlers.ListAllUsersPackagesAsync,
            ManageVendorDriverAsync = handlers.ManageVendorDriverAsync,
            ManageSystemProtectionAsync = handlers.ManageSystemProtectionAsync,
            ManageShadowStorageAsync = handlers.ManageShadowStorageAsync,

            RunSystemFileRepairAsync = handlers.RunSystemFileRepairAsync,
            RunNetworkToolAsync = handlers.RunNetworkToolAsync,
            RunPowerCfgAsync = handlers.RunPowerCfgAsync,
            QueryEventLogAsync = handlers.QueryEventLogAsync,
            RunPnpToolAsync = handlers.RunPnpToolAsync,
            GetSystemInfoToolAsync = handlers.GetSystemInfoToolAsync,
            RunDiskCleanupAsync = handlers.RunDiskCleanupAsync,
            EnableFirewallAsync = handlers.EnableFirewallAsync,
            RunLinuxPackageActionAsync = handlers.RunLinuxPackageActionAsync,
            RunSmartCtlAsync = handlers.RunSmartCtlAsync,
            SampleBlockDeviceSurfaceAsync = handlers.SampleBlockDeviceSurfaceAsync,

            SuspendBitLockerAsync = handlers.SuspendBitLockerAsync,
            RefreshFirmwareCatalogAsync = handlers.RefreshFirmwareCatalogAsync,
            HandlesFirmwareSource = handlers.HandlesFirmwareSource,
            InstallFirmwareAsync = handlers.InstallFirmwareAsync,
        };
    }

    private static readonly WindowsSnapshotReader Windows = new(new SystemWmiSource());

    public static Task<HardwareInventorySnapshot> ReadHardwareInventoryAsync(CancellationToken ct) => ReadAsync(nameof(AgentControl.AgentControlBase.ReadHardwareInventory), Windows.ReadHardwareInventoryAsync, ct);

    public static Task<DeviceDriversSnapshot> ReadDeviceDriversAsync(ILogger? log, CancellationToken ct) => ReadAsync(nameof(AgentControl.AgentControlBase.ReadDeviceDrivers),
        new WindowsSnapshotReader(new SystemWmiSource(log), driverList: DriverListSource.ForThisPc(log)).ReadDeviceDriversAsync, ct);

    public static Task<ResourceUsageSnapshot> ReadResourceUsageAsync(CancellationToken ct) => ReadAsync(nameof(AgentControl.AgentControlBase.ReadResourceUsage), Windows.ReadResourceUsageAsync, ct);

    public static Task<NetworkAdaptersSnapshot> ReadNetworkAdaptersAsync(CancellationToken ct) => ReadAsync(nameof(AgentControl.AgentControlBase.ReadNetworkAdapters), Windows.ReadNetworkAdaptersAsync, ct);

    public static Task<CrashInfoSnapshot> ReadCrashInfoAsync(CancellationToken ct) => ReadAsync(nameof(AgentControl.AgentControlBase.ReadCrashInfo), Windows.ReadCrashInfoAsync, ct);

    public static Task<BatteryInfoSnapshot> ReadBatteryInfoAsync(CancellationToken ct) => ReadAsync(nameof(AgentControl.AgentControlBase.ReadBatteryInfo), Windows.ReadBatteryInfoAsync, ct);

    public static Task<SecurityPostureSnapshot> ReadSecurityPostureAsync(CancellationToken ct) => ReadAsync(nameof(AgentControl.AgentControlBase.ReadSecurityPosture), Windows.ReadSecurityPostureAsync, ct);

    public static Task<BiosSettingsSnapshot> ReadBiosSettingsAsync(CancellationToken ct) => ReadAsync(nameof(AgentControl.AgentControlBase.ReadBiosSettings), Windows.ReadBiosSettingsAsync, ct);

    public static Task<RestorePointsResponse> ListRestorePointsAsync(CancellationToken ct) => ReadAsync(nameof(AgentControl.AgentControlBase.ListRestorePoints), Windows.ListRestorePointsAsync, ct);

    public static Task<StartupTasksResponse> ReadStartupTasksAsync(CancellationToken ct) => ReadAsync(nameof(AgentControl.AgentControlBase.ReadStartupTasks), Windows.ReadStartupTasksAsync, ct);

    private static Task<T> ReadAsync<T>(string rpcName, Func<CancellationToken, Task<T>> read, CancellationToken ct) =>
        OperatingSystem.IsWindows() ? read(ct) : throw new RpcException(new Status(StatusCode.Unimplemented, $"{rpcName} is not available on this operating system."));
}
