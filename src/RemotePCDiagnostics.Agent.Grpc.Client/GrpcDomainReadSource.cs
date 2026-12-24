using Google.Protobuf.WellKnownTypes;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Session;
using V1 = RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Client;

/// <summary>
/// Implements <see cref="IAgentDomainReadSource"/> backed by <see cref="GrpcDomainReadClient"/>,
/// mapping <c>rpcd.agent.v1</c> protobuf snapshots and <see cref="V1.ReadProblem"/> entries into
/// transport-neutral <c>RemotePCDiagnostics.Core.Session</c> DTOs.
/// </summary>
public sealed class GrpcDomainReadSource : IAgentDomainReadSource, IDisposable
{
    private readonly GrpcDomainReadClient _client;
    private readonly bool _ownsClient;

    public GrpcDomainReadSource(GrpcDomainReadClient client, bool ownsClient = true)
    {
        ArgumentNullException.ThrowIfNull(client);
        _client = client;
        _ownsClient = ownsClient;
    }

    public static GrpcDomainReadSource Create(string endpoint, IpcChannelOptions? options = null) =>
        new(GrpcDomainReadClient.Create(endpoint, options), ownsClient: true);

    public async Task<DomainReadSnapshot<HardwareInventoryData>> ReadHardwareInventoryAsync(CancellationToken ct = default) =>
        Map(await _client.ReadHardwareInventoryAsync(ct).ConfigureAwait(false), MapHardwareInventory);

    public async Task<DomainReadSnapshot<DeviceDriversData>> ReadDeviceDriversAsync(CancellationToken ct = default) =>
        Map(await _client.ReadDeviceDriversAsync(ct).ConfigureAwait(false), MapDeviceDrivers);

    public async Task<DomainReadSnapshot<ResourceUsageData>> ReadResourceUsageAsync(CancellationToken ct = default) =>
        Map(await _client.ReadResourceUsageAsync(ct).ConfigureAwait(false), MapResourceUsage);

    public async Task<DomainReadSnapshot<NetworkAdaptersData>> ReadNetworkAdaptersAsync(CancellationToken ct = default) =>
        Map(await _client.ReadNetworkAdaptersAsync(ct).ConfigureAwait(false), MapNetworkAdapters);

    public async Task<DomainReadSnapshot<CrashInfoData>> ReadCrashInfoAsync(CancellationToken ct = default) =>
        Map(await _client.ReadCrashInfoAsync(ct).ConfigureAwait(false), MapCrashInfo);

    public async Task<DomainReadSnapshot<BatteryInfoData>> ReadBatteryInfoAsync(CancellationToken ct = default) =>
        Map(await _client.ReadBatteryInfoAsync(ct).ConfigureAwait(false), MapBatteryInfo);

    public async Task<DomainReadSnapshot<SecurityPostureData>> ReadSecurityPostureAsync(CancellationToken ct = default) =>
        Map(await _client.ReadSecurityPostureAsync(ct).ConfigureAwait(false), MapSecurityPosture);

    public async Task<DomainReadSnapshot<BiosSettingsData>> ReadBiosSettingsAsync(CancellationToken ct = default) =>
        Map(await _client.ReadBiosSettingsAsync(ct).ConfigureAwait(false), MapBiosSettings);

    public async Task<DomainReadSnapshot<RestorePointsData>> ListRestorePointsAsync(CancellationToken ct = default) =>
        Map(await _client.ListRestorePointsAsync(ct).ConfigureAwait(false), MapRestorePoints);

    public void Dispose()
    {
        if (_ownsClient)
            _client.Dispose();
    }

    private static DomainReadSnapshot<TTarget> Map<TProto, TTarget>(
        DomainReadResult<TProto> result,
        Func<TProto, TTarget> mapper)
        where TProto : class
        where TTarget : class
    {
        var problems = result.Problems.Count == 0
            ? []
            : result.Problems.Select(p => new DomainReadProblem(p.Field, p.Error)).ToList();

        return new DomainReadSnapshot<TTarget>(
            Ok: result.Ok,
            Data: result.Snapshot is null ? null : mapper(result.Snapshot),
            Problems: problems,
            Error: result.Error);
    }

    private static DateTimeOffset? ToDto(Timestamp? ts) =>
        ts?.ToDateTimeOffset().ToUniversalTime();

    private static HardwareInventoryData MapHardwareInventory(V1.HardwareInventorySnapshot s) => new(
        Computer: s.Computer is null ? null : new ComputerSystemFact(
            s.Computer.Manufacturer,
            s.Computer.Model,
            s.Computer.HasTotalPhysicalMemoryBytes ? s.Computer.TotalPhysicalMemoryBytes : null,
            s.Computer.Domain,
            s.Computer.SystemFamily),
        Product: s.Product is null ? null : new ComputerProductFact(
            s.Product.Name,
            s.Product.Vendor,
            s.Product.IdentifyingNumber,
            s.Product.SkuNumber,
            s.Product.Version),
        Baseboard: s.Baseboard is null ? null : new BaseboardFact(
            s.Baseboard.Manufacturer,
            s.Baseboard.Product,
            s.Baseboard.Version,
            s.Baseboard.SerialNumber),
        Bios: s.Bios is null ? null : new BiosFact(
            s.Bios.Manufacturer,
            s.Bios.Version,
            s.Bios.ReleaseDate,
            s.Bios.SerialNumber,
            s.Bios.SmbiosBiosVersion),
        ChassisTypes: s.ChassisTypes.ToList(),
        Cpus: s.Cpus.Select(c => new CpuFact(
            c.Name,
            c.Manufacturer,
            c.Cores,
            c.LogicalProcessors,
            c.MaxClockMhz,
            c.HasCurrentClockMhz ? c.CurrentClockMhz : null)).ToList(),
        MemoryModules: s.MemoryModules.Select(m => new MemoryModuleFact(
            m.Manufacturer,
            m.PartNumber,
            m.Locator,
            m.BankLabel,
            m.CapacityBytes,
            m.SpeedMhz,
            m.HasConfiguredClockSpeedMhz ? m.ConfiguredClockSpeedMhz : null,
            m.FormFactor,
            m.SmbiosMemoryType)).ToList(),
        DiskDrives: s.DiskDrives.Select(d => new DiskDriveFact(
            d.Model,
            d.SerialNumber,
            d.InterfaceType,
            d.MediaType,
            d.HasSizeBytes ? d.SizeBytes : null,
            d.Status,
            d.Index)).ToList(),
        LogicalDisks: s.LogicalDisks.Select(MapLogicalDisk).ToList(),
        Gpus: s.Gpus.Select(g => new GpuFact(
            g.Name,
            g.DriverVersion,
            g.DriverDate,
            g.HasAdapterRamBytes ? g.AdapterRamBytes : null,
            g.VideoProcessor,
            g.Status,
            g.PnpDeviceId)).ToList(),
        NetworkAdapters: s.NetworkAdapters.Select(n => new NetworkAdapterInventoryFact(
            n.Name,
            n.Description,
            n.Manufacturer,
            n.MacAddress,
            n.PhysicalAdapter,
            n.NetConnectionId,
            n.HasNetConnectionStatus ? n.NetConnectionStatus : null,
            n.HasSpeedBps ? n.SpeedBps : null)).ToList(),
        Os: s.Os is null ? null : new OsFact(
            s.Os.Caption,
            s.Os.Version,
            s.Os.BuildNumber,
            s.Os.Architecture,
            s.Os.OsSku,
            s.Os.SystemDrive,
            ToDto(s.Os.InstallDate),
            ToDto(s.Os.LastBootAt)),
        InstalledUpdates: s.InstalledUpdates.Select(u => new InstalledUpdateFact(
            u.HotFixId,
            u.Description,
            u.InstalledOn)).ToList(),
        Services: s.Services.Select(svc => new SystemServiceFact(
            svc.Name,
            svc.DisplayName,
            svc.State,
            svc.StartMode,
            svc.PathName,
            svc.HasExitCode ? svc.ExitCode : null,
            svc.HasProcessId ? svc.ProcessId : null)).ToList());

    private static LogicalDiskFact MapLogicalDisk(V1.LogicalDiskInfo d) => new(
        d.DeviceId,
        d.VolumeName,
        d.FileSystem,
        d.HasSizeBytes ? d.SizeBytes : null,
        d.HasFreeSpaceBytes ? d.FreeSpaceBytes : null,
        d.DriveType);

    private static DeviceDriversData MapDeviceDrivers(V1.DeviceDriversSnapshot s) => new(
        ProblemDevices: s.ProblemDevices.Select(MapDriver).ToList(),
        SignedDrivers: s.SignedDrivers.Select(MapDriver).ToList(),
        SoundDrivers: s.SoundDrivers.Select(MapDriver).ToList(),
        SensorDevices: s.SensorDevices.Select(MapDriver).ToList());

    private static DeviceDriverFact MapDriver(V1.DeviceDriverEntry e) => new(
        e.DeviceName,
        e.DeviceId,
        e.DeviceClass,
        e.Manufacturer,
        e.DriverProvider,
        e.DriverVersion,
        e.DriverDate,
        e.IsSigned,
        e.Status,
        e.ConfigManagerErrorCode,
        e.HardwareIds.ToList());

    private static ResourceUsageData MapResourceUsage(V1.ResourceUsageSnapshot s) => new(
        LastBootAt: ToDto(s.LastBootAt),
        TotalVisibleMemoryBytes: s.HasTotalVisibleMemoryBytes ? s.TotalVisibleMemoryBytes : null,
        FreePhysicalMemoryBytes: s.HasFreePhysicalMemoryBytes ? s.FreePhysicalMemoryBytes : null,
        InstalledMemoryBytes: s.HasInstalledMemoryBytes ? s.InstalledMemoryBytes : null,
        LogicalProcessorCount: s.LogicalProcessorCount,
        PageFiles: s.PageFiles.Select(p => new PageFileUsageFact(
            p.Name,
            p.AllocatedBaseBytes,
            p.CurrentUsageBytes,
            p.PeakUsageBytes)).ToList(),
        Processes: s.Processes.Select(p => new ProcessUsageFact(
            p.Pid,
            p.Name,
            p.WorkingSetBytes,
            p.PrivatePageBytes,
            p.KernelModeTime,
            p.UserModeTime,
            p.HandleCount,
            p.ThreadCount)).ToList());

    private static NetworkAdaptersData MapNetworkAdapters(V1.NetworkAdaptersSnapshot s) => new(
        Adapters: s.Adapters.Select(a => new NetworkAdapterFact(
            a.Name,
            a.InterfaceAlias,
            a.Description,
            a.MacAddress,
            a.Status,
            a.Connected,
            a.HasLinkSpeedBps ? a.LinkSpeedBps : null,
            a.SpeedDuplex,
            a.IpAddresses.ToList(),
            a.Gateways.ToList(),
            a.DnsServers.ToList(),
            a.DhcpEnabled,
            a.DriverVersion,
            a.PnpDeviceId,
            a.HasReceivedBytes ? a.ReceivedBytes : null,
            a.HasSentBytes ? a.SentBytes : null,
            a.HasReceiveErrors ? a.ReceiveErrors : null,
            a.HasTransmitErrors ? a.TransmitErrors : null,
            a.HasReceiveDiscards ? a.ReceiveDiscards : null,
            a.HasTransmitDiscards ? a.TransmitDiscards : null)).ToList(),
        ProblemDevices: s.ProblemDevices.Select(MapDriver).ToList(),
        DeviceResources: s.DeviceResources.Select(r => new NicResourceFact(
            r.DeviceId,
            r.ResourceName,
            r.ResourceType)).ToList());

    private static CrashInfoData MapCrashInfo(V1.CrashInfoSnapshot s) => new(
        Minidumps: s.Minidumps.Select(MapDump).ToList(),
        MemoryDump: s.MemoryDump is null ? null : MapDump(s.MemoryDump),
        LiveKernelReports: s.LiveKernelReports.Select(MapDump).ToList(),
        LiveKernelFolders: s.LiveKernelFolders.ToList());

    private static CrashDumpFileFact MapDump(V1.CrashDumpFileInfo f) => new(
        f.Name,
        f.Folder,
        f.SizeBytes,
        ToDto(f.LastModifiedAt));

    private static BatteryInfoData MapBatteryInfo(V1.BatteryInfoSnapshot s) => new(
        Batteries: s.Batteries.Select(b => new BatteryUnitFact(
            b.InstanceName,
            b.Name,
            b.Manufacturer,
            b.SerialNumber,
            b.Chemistry,
            b.HasChargePercent ? b.ChargePercent : null,
            b.HasDesignCapacityMwh ? b.DesignCapacityMwh : null,
            b.HasFullChargeCapacityMwh ? b.FullChargeCapacityMwh : null,
            b.HasRemainingCapacityMwh ? b.RemainingCapacityMwh : null,
            b.HasCycleCount ? b.CycleCount : null,
            b.HasChargeRateMw ? b.ChargeRateMw : null,
            b.HasDischargeRateMw ? b.DischargeRateMw : null,
            b.HasCharging ? b.Charging : null,
            b.HasDischarging ? b.Discharging : null,
            b.HasPowerOnline ? b.PowerOnline : null,
            b.HasVoltageMv ? b.VoltageMv : null,
            b.HasTemperatureC ? b.TemperatureC : null,
            b.HasHealthHint ? b.HealthHint : null)).ToList(),
        AcOnline: s.HasAcOnline ? s.AcOnline : null,
        ActivePowerPlanGuid: s.HasActivePowerPlanGuid ? s.ActivePowerPlanGuid : null,
        ActivePowerPlanName: s.HasActivePowerPlanName ? s.ActivePowerPlanName : null,
        ProcessorPerfPercent: s.HasProcessorPerfPercent ? s.ProcessorPerfPercent : null,
        ProcessorMaxFrequencyPercent: s.HasProcessorMaxFrequencyPercent ? s.ProcessorMaxFrequencyPercent : null,
        HpBatterySettings: s.HpBatterySettings.Select(MapBiosAttribute).ToList(),
        AcAdapterDevices: s.AcAdapterDevices.Select(MapDriver).ToList(),
        UsbCPowerDevices: s.UsbCPowerDevices.Select(MapDriver).ToList());

    private static SecurityPostureData MapSecurityPosture(V1.SecurityPostureSnapshot s) => new(
        SystemDrive: s.SystemDrive,
        DeviceEncryption: s.DeviceEncryption is null ? null : new DeviceEncryptionSupport(
            s.DeviceEncryption.QueryResult,
            s.DeviceEncryption.SupportStatus,
            s.DeviceEncryption.SupportFlags,
            s.DeviceEncryption.HasWinReEnabled ? s.DeviceEncryption.WinReEnabled : null),
        Defender: s.Defender is null ? null : new DefenderStatusFact(
            s.Defender.On,
            s.Defender.RunningMode,
            s.Defender.ExclusionsReadable,
            s.Defender.ExcludedFolders.ToList(),
            s.Defender.ExcludedProcesses.ToList()),
        AntivirusProducts: s.AntivirusProducts.Select(a => new AntivirusProductFact(
            a.DisplayName,
            a.ProductState)).ToList(),
        EncryptedVolumes: s.EncryptedVolumes.Select(v => new VolumeEncryptionFact(
            v.MountPoint,
            v.Protected,
            v.EncryptionMethod,
            v.HasProtectionStatus ? v.ProtectionStatus : null,
            v.HasConversionStatus ? v.ConversionStatus : null)).ToList(),
        FirewallProfiles: s.FirewallProfiles.Select(f => new FirewallProfileFact(
            f.Name,
            f.Enabled)).ToList(),
        LogicalDisks: s.LogicalDisks.Select(MapLogicalDisk).ToList());

    private static BiosSettingsData MapBiosSettings(V1.BiosSettingsSnapshot s) => new(
        Vendor: s.Vendor,
        Attributes: s.Attributes.Select(MapBiosAttribute).ToList());

    private static BiosAttributeFact MapBiosAttribute(V1.BiosAttribute a) => new(
        a.Name,
        a.CurrentValue,
        a.PossibleValues.ToList(),
        a.ReadOnly);

    private static RestorePointsData MapRestorePoints(V1.RestorePointsResponse s) => new(
        RestorePoints: s.RestorePoints.Select(r => new RestorePointFact(
            r.SequenceNumber,
            r.Description,
            ToDto(r.CreatedAt),
            r.RestorePointType)).ToList());
}
