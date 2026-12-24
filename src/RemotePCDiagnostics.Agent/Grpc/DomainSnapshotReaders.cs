using RemotePCDiagnostics.Agent.Grpc.Reads;
using RemotePCDiagnostics.Agent.Grpc.Server;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc;

/// <summary>
/// OS-neutral domain snapshot readers for the 9 typed read RPCs in <c>agent_control.proto</c>.
/// On Windows they come from <see cref="WindowsSnapshotReader"/>.
/// On non-Windows platforms, returns empty snapshots safely.
/// </summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("Elevated Agent WMI domain snapshot reader; simulation replaces IAgentDomainReadSource in the Host.")]
public static class DomainSnapshotReaders
{
    /// <summary>
    /// Returns a copy of <paramref name="handlers"/> with any unset OS-neutral domain read
    /// delegates populated by <see cref="DomainSnapshotReaders"/>. Existing non-null delegates
    /// on <paramref name="handlers"/> are preserved.
    /// </summary>
    public static AgentControlHandlers Apply(AgentControlHandlers handlers)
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

            ReadHardwareInventoryAsync = handlers.ReadHardwareInventoryAsync ?? ReadHardwareInventoryAsync,
            ReadDeviceDriversAsync = handlers.ReadDeviceDriversAsync ?? ReadDeviceDriversAsync,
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

    private static readonly WindowsSnapshotReader Windows = new(new RemotePCDiagnostics.Core.DataSources.SystemWmiSource());

    public static Task<HardwareInventorySnapshot> ReadHardwareInventoryAsync(CancellationToken ct) =>
        OperatingSystem.IsWindows() ? Windows.ReadHardwareInventoryAsync(ct) : Task.FromResult(DomainSnapshotBuilders.BuildHardwareInventory());

    public static Task<DeviceDriversSnapshot> ReadDeviceDriversAsync(CancellationToken ct) =>
        OperatingSystem.IsWindows() ? Windows.ReadDeviceDriversAsync(ct) : Task.FromResult(DomainSnapshotBuilders.BuildDeviceDrivers());

    public static Task<ResourceUsageSnapshot> ReadResourceUsageAsync(CancellationToken ct) =>
        OperatingSystem.IsWindows() ? Windows.ReadResourceUsageAsync(ct) : Task.FromResult(DomainSnapshotBuilders.BuildResourceUsage(logicalProcessorCount: Environment.ProcessorCount));

    public static Task<NetworkAdaptersSnapshot> ReadNetworkAdaptersAsync(CancellationToken ct) =>
        OperatingSystem.IsWindows() ? Windows.ReadNetworkAdaptersAsync(ct) : Task.FromResult(DomainSnapshotBuilders.BuildNetworkAdapters());

    public static Task<CrashInfoSnapshot> ReadCrashInfoAsync(CancellationToken ct) =>
        OperatingSystem.IsWindows() ? Windows.ReadCrashInfoAsync(ct) : Task.FromResult(DomainSnapshotBuilders.BuildCrashInfo());

    public static Task<BatteryInfoSnapshot> ReadBatteryInfoAsync(CancellationToken ct) =>
        OperatingSystem.IsWindows() ? Windows.ReadBatteryInfoAsync(ct) : Task.FromResult(DomainSnapshotBuilders.BuildBatteryInfo());

    public static Task<SecurityPostureSnapshot> ReadSecurityPostureAsync(CancellationToken ct) =>
        OperatingSystem.IsWindows() ? Windows.ReadSecurityPostureAsync(ct) : Task.FromResult(DomainSnapshotBuilders.BuildSecurityPosture(deviceEncryption: (DeviceEncryptionSupport?)null));

    public static Task<BiosSettingsSnapshot> ReadBiosSettingsAsync(CancellationToken ct) =>
        OperatingSystem.IsWindows() ? Windows.ReadBiosSettingsAsync(ct) : Task.FromResult(DomainSnapshotBuilders.BuildBiosSettings());

    public static Task<RestorePointsResponse> ListRestorePointsAsync(CancellationToken ct) =>
        OperatingSystem.IsWindows() ? Windows.ListRestorePointsAsync(ct) : Task.FromResult(DomainSnapshotBuilders.BuildRestorePoints());
}
