using RemotePCDiagnostics.Core.Security;

namespace RemotePCDiagnostics.Core.Session;

/// <summary>Names a single field that could not be read during a partial domain snapshot read.</summary>
public sealed record DomainReadProblem(string Field, string Error);

/// <summary>
/// Transport-neutral envelope for an OS-neutral domain snapshot read.
/// When the read fails completely, <see cref="Ok"/> is <c>false</c> and <see cref="Data"/> is <c>null</c>.
/// When the read succeeds only in part, <see cref="Data"/> contains the fields that succeeded and
/// <see cref="Problems"/> lists each field that failed.
/// </summary>
public sealed record DomainReadSnapshot<T>(
    bool Ok,
    T? Data,
    IReadOnlyList<DomainReadProblem> Problems,
    string? Error = null)
    where T : class
{
    public bool IsPartial => Data is not null && Problems.Count > 0;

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
/// Transport-neutral interface for the 9 OS-neutral domain snapshot reads fulfilled by the Agent.
/// Free of gRPC, protobuf, and WMI/WQL types.
/// </summary>
public interface IAgentDomainReadSource
{
    Task<DomainReadSnapshot<HardwareInventoryData>> ReadHardwareInventoryAsync(CancellationToken ct = default);
    Task<DomainReadSnapshot<DeviceDriversData>> ReadDeviceDriversAsync(CancellationToken ct = default);
    Task<DomainReadSnapshot<ResourceUsageData>> ReadResourceUsageAsync(CancellationToken ct = default);
    Task<DomainReadSnapshot<NetworkAdaptersData>> ReadNetworkAdaptersAsync(CancellationToken ct = default);
    Task<DomainReadSnapshot<CrashInfoData>> ReadCrashInfoAsync(CancellationToken ct = default);
    Task<DomainReadSnapshot<BatteryInfoData>> ReadBatteryInfoAsync(CancellationToken ct = default);
    Task<DomainReadSnapshot<SecurityPostureData>> ReadSecurityPostureAsync(CancellationToken ct = default);
    Task<DomainReadSnapshot<BiosSettingsData>> ReadBiosSettingsAsync(CancellationToken ct = default);
    Task<DomainReadSnapshot<RestorePointsData>> ListRestorePointsAsync(CancellationToken ct = default);
    /// <summary>What a source without <see cref="ReadStartupTasksAsync"/> (an older Agent) answers.</summary>
    const string NoStartupTasks = "This Agent can't list scheduled tasks. Update the Agent.";

    /// <summary>The scheduled tasks that start at sign-in or when Windows starts (<see cref="Platform.StartupTaskList"/>). Administrator callers only.</summary>
    Task<DomainReadSnapshot<StartupTasksData>> ReadStartupTasksAsync(CancellationToken ct = default) =>
        Task.FromResult(new DomainReadSnapshot<StartupTasksData>(false, null, [], NoStartupTasks));
}

// ----------------------------------------------------------------------------
// HardwareInventoryData
// ----------------------------------------------------------------------------

public sealed record HardwareInventoryData(
    ComputerSystemFact? Computer,
    ComputerProductFact? Product,
    BaseboardFact? Baseboard,
    BiosFact? Bios,
    IReadOnlyList<int> ChassisTypes,
    IReadOnlyList<CpuFact> Cpus,
    IReadOnlyList<MemoryModuleFact> MemoryModules,
    IReadOnlyList<DiskDriveFact> DiskDrives,
    IReadOnlyList<LogicalDiskFact> LogicalDisks,
    IReadOnlyList<GpuFact> Gpus,
    IReadOnlyList<NetworkAdapterInventoryFact> NetworkAdapters,
    OsFact? Os,
    IReadOnlyList<InstalledUpdateFact> InstalledUpdates,
    IReadOnlyList<SystemServiceFact> Services);

public sealed record ComputerSystemFact(
    string Manufacturer,
    string Model,
    long? TotalPhysicalMemoryBytes,
    string Domain,
    string SystemFamily)
{
    public string Name { get; init; } = "";
    public string DnsHostName { get; init; } = "";
    public string SystemSku { get; init; } = "";
}

public sealed record ComputerProductFact(
    string Name,
    string Vendor,
    string IdentifyingNumber,
    string SkuNumber,
    string Version)
{
    /// <summary>The SMBIOS UUID.</summary>
    public string Uuid { get; init; } = "";
}

public sealed record BaseboardFact(
    string Manufacturer,
    string Product,
    string Version,
    string SerialNumber);

public sealed record BiosFact(
    string Manufacturer,
    string Version,
    string ReleaseDate,
    string SerialNumber,
    string SmbiosBiosVersion)
{
    public int? SystemBiosMajor { get; init; }
    public int? SystemBiosMinor { get; init; }
}

public sealed record CpuFact(
    string Name,
    string Manufacturer,
    int Cores,
    int LogicalProcessors,
    int MaxClockMhz,
    int? CurrentClockMhz)
{
    public string DeviceId { get; init; } = "";
    public string ProcessorType { get; init; } = "";
    public string Socket { get; init; } = "";
    public int? LoadPercent { get; init; }
    public int? AddressWidth { get; init; }
    public int? Architecture { get; init; }
}

public sealed record MemoryModuleFact(
    string Manufacturer,
    string PartNumber,
    string Locator,
    string BankLabel,
    long CapacityBytes,
    int SpeedMhz,
    int? ConfiguredClockSpeedMhz,
    int FormFactor,
    int SmbiosMemoryType)
{
    public string SerialNumber { get; init; } = "";
}

public sealed record DiskDriveFact(
    string Model,
    string SerialNumber,
    string InterfaceType,
    string MediaType,
    long? SizeBytes,
    string Status,
    int Index)
{
    public string DeviceId { get; init; } = "";
    public string Name { get; init; } = "";
    public string Manufacturer { get; init; } = "";
    public string Description { get; init; } = "";
    public int? Partitions { get; init; }
}

public sealed record LogicalDiskFact(
    string DeviceId,
    string VolumeName,
    string FileSystem,
    long? SizeBytes,
    long? FreeSpaceBytes,
    int DriveType);

public sealed record GpuFact(
    string Name,
    string DriverVersion,
    string DriverDate,
    long? AdapterRamBytes,
    string VideoProcessor,
    string Status,
    string PnpDeviceId)
{
    /// <summary>The maker.</summary>
    public string AdapterCompatibility { get; init; } = "";
    public string VideoModeDescription { get; init; } = "";
}

public sealed record NetworkAdapterInventoryFact(
    string Name,
    string Description,
    string Manufacturer,
    string MacAddress,
    bool? PhysicalAdapter,
    string NetConnectionId,
    int? NetConnectionStatus,
    long? SpeedBps)
{
    public string AdapterType { get; init; } = "";
    public bool? NetEnabled { get; init; }
}

public sealed record OsFact(
    string Caption,
    string Version,
    string BuildNumber,
    string Architecture,
    string OsSku,
    string SystemDrive,
    DateTimeOffset? InstallDate,
    DateTimeOffset? LastBootAt);

public sealed record InstalledUpdateFact(
    string HotFixId,
    string Description,
    string InstalledOn);

public sealed record SystemServiceFact(
    string Name,
    string DisplayName,
    string State,
    string StartMode,
    string PathName,
    int? ExitCode,
    int? ProcessId)
{
    /// <summary>The account it runs as.</summary>
    public string StartName { get; init; } = "";
    public string Description { get; init; } = "";
}

// ----------------------------------------------------------------------------
// DeviceDriversData
// ----------------------------------------------------------------------------

public sealed record DeviceDriversData(
    IReadOnlyList<DeviceDriverFact> ProblemDevices,
    IReadOnlyList<DeviceDriverFact> SignedDrivers,
    IReadOnlyList<DeviceDriverFact> SoundDrivers,
    IReadOnlyList<DeviceDriverFact> SensorDevices);

public sealed record DeviceDriverFact(
    string DeviceName,
    string DeviceId,
    string DeviceClass,
    string Manufacturer,
    string DriverProvider,
    string DriverVersion,
    string DriverDate,
    bool? IsSigned,
    string Status,
    int ConfigManagerErrorCode,
    IReadOnlyList<string> HardwareIds)
{
    public string Description { get; init; } = "";
    public string InfName { get; init; } = "";
}

// ----------------------------------------------------------------------------
// ResourceUsageData
// ----------------------------------------------------------------------------

public sealed record ResourceUsageData(
    DateTimeOffset? LastBootAt,
    long? TotalVisibleMemoryBytes,
    long? FreePhysicalMemoryBytes,
    long? InstalledMemoryBytes,
    int LogicalProcessorCount,
    IReadOnlyList<PageFileUsageFact> PageFiles,
    IReadOnlyList<ProcessUsageFact> Processes)
{
    /// <summary>The PC's clock at the read: uptime is this minus <see cref="LastBootAt"/>.</summary>
    public DateTimeOffset? CapturedAt { get; init; }
    /// <summary>The commit limit.</summary>
    public long? TotalVirtualMemoryBytes { get; init; }
    public long? FreeVirtualMemoryBytes { get; init; }
}

public sealed record PageFileUsageFact(
    string Name,
    long AllocatedBaseBytes,
    long CurrentUsageBytes,
    long PeakUsageBytes);

public sealed record ProcessUsageFact(
    int Pid,
    string Name,
    long WorkingSetBytes,
    long PrivatePageBytes,
    ulong KernelModeTime,
    ulong UserModeTime,
    int HandleCount,
    int ThreadCount)
{
    public int ParentPid { get; init; }
    public DateTimeOffset? StartedAt { get; init; }
    public ulong ReadBytes { get; init; }
    public ulong WriteBytes { get; init; }
}

// ----------------------------------------------------------------------------
// NetworkAdaptersData
// ----------------------------------------------------------------------------

public sealed record NetworkAdaptersData(
    IReadOnlyList<NetworkAdapterFact> Adapters,
    IReadOnlyList<DeviceDriverFact> ProblemDevices,
    IReadOnlyList<NicResourceFact> DeviceResources)
{
    /// <summary>Every network device, with or without a problem.</summary>
    public IReadOnlyList<DeviceDriverFact> NetworkDevices { get; init; } = [];
}

public sealed record NetworkAdapterFact(
    string Name,
    string InterfaceAlias,
    string Description,
    string MacAddress,
    string Status,
    bool Connected,
    long? LinkSpeedBps,
    string SpeedDuplex,
    IReadOnlyList<string> IpAddresses,
    IReadOnlyList<string> Gateways,
    IReadOnlyList<string> DnsServers,
    bool DhcpEnabled,
    string PnpDeviceId,
    ulong? ReceiveErrors,
    ulong? TransmitErrors,
    ulong? ReceiveDiscards,
    ulong? TransmitDiscards)
{
    public string InterfaceGuid { get; init; } = "";
    public string Manufacturer { get; init; } = "";
    public bool? PhysicalAdapter { get; init; }
    public bool? NetEnabled { get; init; }
    public int? NetConnectionStatus { get; init; }
    public bool Hidden { get; init; }
    public bool Virtual { get; init; }
    public Areas.NicMedium? Medium { get; init; }
    /// <summary>The burned-in address; <see cref="MacAddress"/> is the one in use.</summary>
    public string PermanentAddress { get; init; } = "";
    public bool? MediaConnected { get; init; }
    public bool? FullDuplex { get; init; }
    public long? ReceiveLinkSpeedBps { get; init; }
    public long? TransmitLinkSpeedBps { get; init; }
    public string SpeedDuplexRegistryValue { get; init; } = "";
    /// <summary>The speed and duplex settings the driver offers, as (registry value, shown value).</summary>
    public IReadOnlyList<(string RegistryValue, string DisplayValue)> SpeedDuplexChoices { get; init; } = [];
    public ulong? ReceivedPackets { get; init; }
    public ulong? SentPackets { get; init; }
}

public sealed record NicResourceFact(
    string DeviceId,
    string ResourceName,
    string ResourceType);

// ----------------------------------------------------------------------------
// CrashInfoData
// ----------------------------------------------------------------------------

public sealed record CrashInfoData(
    IReadOnlyList<CrashDumpFileFact> Minidumps,
    CrashDumpFileFact? MemoryDump,
    IReadOnlyList<CrashDumpFileFact> LiveKernelReports,
    IReadOnlyList<string> LiveKernelFolders);

public sealed record CrashDumpFileFact(
    string Name,
    string Folder,
    long SizeBytes,
    DateTimeOffset? LastModifiedAt);

// ----------------------------------------------------------------------------
// BatteryInfoData
// ----------------------------------------------------------------------------

public sealed record BatteryInfoData(
    IReadOnlyList<BatteryUnitFact> Batteries,
    bool? AcOnline,
    string? ActivePowerPlanGuid,
    string? ActivePowerPlanName,
    int? ProcessorPerfPercent,
    int? ProcessorMaxFrequencyPercent,
    IReadOnlyList<BiosAttributeFact> HpBatterySettings,
    IReadOnlyList<DeviceDriverFact> AcAdapterDevices,
    IReadOnlyList<DeviceDriverFact> UsbCPowerDevices);

public sealed record BatteryUnitFact(
    string InstanceName,
    string Name,
    string Manufacturer,
    string SerialNumber,
    string Chemistry,
    int? ChargePercent,
    int? DesignCapacityMwh,
    int? FullChargeCapacityMwh,
    int? RemainingCapacityMwh,
    int? CycleCount,
    int? ChargeRateMw,
    int? DischargeRateMw,
    bool? Charging,
    bool? Discharging,
    bool? PowerOnline,
    int? VoltageMv,
    double? TemperatureC,
    string? HealthHint)
{
    /// <summary>The percentage Windows shows.</summary>
    public int? WindowsChargePercent { get; init; }
    public int? DesignVoltageMv { get; init; }
    public bool? Critical { get; init; }
    /// <summary>As the battery gives it.</summary>
    public string ManufactureDate { get; init; } = "";
    public string WindowsStatus { get; init; } = "";
    public string WindowsDeviceId { get; init; } = "";
    public uint? Capabilities { get; init; }
    /// <summary>The driver's raw value, also when it is 0 or "unknown".</summary>
    public long? ReportedFullCharge { get; init; }
}

// ----------------------------------------------------------------------------
// SecurityPostureData
// ----------------------------------------------------------------------------

public sealed record SecurityPostureData(
    string SystemDrive,
    DeviceEncryptionSupport? DeviceEncryption,
    DefenderStatusFact? Defender,
    IReadOnlyList<AntivirusProductFact> AntivirusProducts,
    IReadOnlyList<VolumeEncryptionFact> EncryptedVolumes,
    IReadOnlyList<FirewallProfileFact> FirewallProfiles,
    IReadOnlyList<LogicalDiskFact> LogicalDisks);

public sealed record DefenderStatusFact(
    bool On,
    string RunningMode,
    bool ExclusionsReadable,
    IReadOnlyList<string> ExcludedFolders,
    IReadOnlyList<string> ExcludedProcesses)
{
    public bool? RealTimeProtection { get; init; }
    public bool? TamperProtected { get; init; }
    public int? PuaProtection { get; init; }
    public int? NetworkProtection { get; init; }
    public int? CloudProtection { get; init; }
    /// <summary>The attack surface reduction rules: the rule's GUID and its action (0 off, 1 block, 2 audit, 6 warn).</summary>
    public IReadOnlyList<(string Id, int Action)> AsrRules { get; init; } = [];
}

public sealed record AntivirusProductFact(
    string DisplayName,
    uint ProductState);

public sealed record VolumeEncryptionFact(
    string MountPoint,
    bool Protected,
    int? ProtectionStatus,
    int? ConversionStatus)
{
    /// <summary>False: encrypted, but no key protector yet.</summary>
    public bool? InitializedForProtection { get; init; }
}

public sealed record FirewallProfileFact(
    string Name,
    bool Enabled);

// ----------------------------------------------------------------------------
// BiosSettingsData
// ----------------------------------------------------------------------------

/// <param name="Vendor">"hp", "dell" or "lenovo"; empty when this maker's settings can't be read.</param>
public sealed record BiosSettingsData(
    string Vendor,
    IReadOnlyList<BiosAttributeFact> Attributes);

public sealed record BiosAttributeFact(
    string Name,
    string CurrentValue,
    IReadOnlyList<string> PossibleValues)
{
    /// <summary>Dell: the name shown in setup.</summary>
    public string DisplayName { get; init; } = "";
}

// ----------------------------------------------------------------------------
// RestorePointsData
// ----------------------------------------------------------------------------

public sealed record RestorePointsData(
    IReadOnlyList<RestorePointFact> RestorePoints);

public sealed record RestorePointFact(
    int SequenceNumber,
    string Description,
    DateTimeOffset? CreatedAt,
    string RestorePointType);

// ----------------------------------------------------------------------------
// StartupTasksData
// ----------------------------------------------------------------------------

public sealed record StartupTasksData(IReadOnlyList<StartupTaskFact> Tasks);

/// <summary>A scheduled task with a sign-in or startup trigger that is on.</summary>
/// <param name="Path">Full Task Scheduler path, such as <c>\Lenovo\LenovoNowTask</c>.</param>
/// <param name="Command">The program and arguments it runs; empty when it runs a COM handler.</param>
/// <param name="AtSignIn">Starts when someone signs in.</param>
/// <param name="AtBoot">Starts when Windows starts.</param>
public sealed record StartupTaskFact(string Path, string Author, string Command, bool Enabled, bool AtSignIn, bool AtBoot);
