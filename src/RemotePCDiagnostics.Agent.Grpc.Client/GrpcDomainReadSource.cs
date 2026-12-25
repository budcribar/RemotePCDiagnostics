using System.Globalization;
using RemotePCDiagnostics.Core.Areas;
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

    public async Task<DomainReadSnapshot<StartupTasksData>> ReadStartupTasksAsync(CancellationToken ct = default)
    {
        var read = await _client.ReadStartupTasksAsync(ct).ConfigureAwait(false);
        if (read.GrpcStatusCode == global::Grpc.Core.StatusCode.Unimplemented) return new(false, null, [], IAgentDomainReadSource.NoStartupTasks);
        return Map(read, s => new StartupTasksData(
            s.Tasks.Select(t => new StartupTaskFact(t.Path, t.Author, t.Command, t.Enabled, t.AtSignIn, t.AtBoot)).ToList()));
    }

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
            s.Computer.SystemFamily)
        {
            Name = s.Computer.Name,
            DnsHostName = s.Computer.DnsHostName,
            SystemSku = s.Computer.SystemSku,
        },
        Product: s.Product is null ? null : new ComputerProductFact(
            s.Product.Name,
            s.Product.Vendor,
            s.Product.IdentifyingNumber,
            s.Product.SkuNumber,
            s.Product.Version)
        {
            Uuid = s.Product.Uuid,
        },
        Baseboard: s.Baseboard is null ? null : new BaseboardFact(
            s.Baseboard.Manufacturer,
            s.Baseboard.Product,
            s.Baseboard.Version,
            s.Baseboard.SerialNumber),
        Bios: s.Bios is null ? null : new BiosFact(
            s.Bios.Manufacturer,
            s.Bios.Version,
            CimDate(s.Bios.ReleaseDate),
            s.Bios.SerialNumber,
            s.Bios.SmbiosBiosVersion)
        {
            SystemBiosMajor = s.Bios.HasSystemBiosMajor ? s.Bios.SystemBiosMajor : null,
            SystemBiosMinor = s.Bios.HasSystemBiosMinor ? s.Bios.SystemBiosMinor : null,
        },
        ChassisTypes: s.ChassisTypes.ToList(),
        Cpus: s.Cpus.Select(c => new CpuFact(
            c.Name,
            c.Manufacturer,
            c.Cores,
            c.LogicalProcessors,
            c.MaxClockMhz,
            c.HasCurrentClockMhz ? c.CurrentClockMhz : null)
        {
            DeviceId = c.DeviceId,
            ProcessorType = c.HasProcessorType ? c.ProcessorType.ToString(CultureInfo.InvariantCulture) : "",
            Socket = c.Socket,
            LoadPercent = c.HasLoadPercent ? c.LoadPercent : null,
            AddressWidth = c.HasAddressWidth ? c.AddressWidth : null,
            Architecture = ContractValues.ToWindows(c.Architecture),
        }).ToList(),
        MemoryModules: s.MemoryModules.Select(m => new MemoryModuleFact(
            m.Manufacturer,
            m.PartNumber,
            m.Locator,
            m.BankLabel,
            m.CapacityBytes,
            m.SpeedMhz,
            m.HasConfiguredClockSpeedMhz ? m.ConfiguredClockSpeedMhz : null,
            m.FormFactor,
            m.SmbiosMemoryType)
        {
            SerialNumber = m.SerialNumber,
        }).ToList(),
        DiskDrives: s.DiskDrives.Select(d => new DiskDriveFact(
            d.Model,
            d.SerialNumber,
            d.InterfaceType,
            d.MediaType,
            d.HasSizeBytes ? d.SizeBytes : null,
            d.Status,
            d.Index)
        {
            DeviceId = d.DeviceId,
            Name = d.Name,
            Manufacturer = d.Manufacturer,
            Description = d.Description,
            Partitions = d.HasPartitions ? d.Partitions : null,
        }).ToList(),
        LogicalDisks: s.LogicalDisks.Select(MapLogicalDisk).ToList(),
        Gpus: s.Gpus.Select(g => new GpuFact(
            g.Name,
            g.DriverVersion,
            CimDate(g.DriverDate),
            g.HasAdapterRamBytes ? g.AdapterRamBytes : null,
            g.VideoProcessor,
            g.Status,
            g.PnpDeviceId)
        {
            AdapterCompatibility = g.AdapterCompatibility,
            VideoModeDescription = g.VideoModeDescription,
        }).ToList(),
        NetworkAdapters: s.NetworkAdapters.Select(n => new NetworkAdapterInventoryFact(
            n.Name,
            n.Description,
            n.Manufacturer,
            n.MacAddress,
            n.HasPhysicalAdapter ? n.PhysicalAdapter : null,
            n.NetConnectionId,
            ContractValues.ToWindows(n.ConnectionState),
            n.HasSpeedBps ? n.SpeedBps : null)
        {
            AdapterType = n.AdapterType,
            NetEnabled = n.HasNetEnabled ? n.NetEnabled : null,
        }).ToList(),
        Os: s.Os is null ? null : new OsFact(
            s.Os.Caption,
            s.Os.Version,
            s.Os.BuildNumber,
            s.Os.Architecture,
            s.Os.HasOsSku ? s.Os.OsSku.ToString(CultureInfo.InvariantCulture) : "",
            s.Os.SystemDrive,
            ToDto(s.Os.InstalledAt),
            ToDto(s.Os.LastBootAt)),
        InstalledUpdates: s.InstalledUpdates.Select(u => new InstalledUpdateFact(
            u.HotFixId,
            u.Description,
            ContractValues.ToDate(u.InstalledOn)?.ToString("M/d/yyyy", CultureInfo.InvariantCulture) ?? "")).ToList(),
        Services: s.Services.Select(svc => new SystemServiceFact(
            svc.Name,
            svc.DisplayName,
            svc.State,
            svc.StartMode,
            svc.PathName,
            svc.HasExitCode ? svc.ExitCode : null,
            svc.HasProcessId ? svc.ProcessId : null)
        {
            StartName = svc.StartName,
            Description = svc.Description,
        }).ToList());

    /// <summary>The date as WMI writes a day without a time, which is what the checks read; empty when the Agent had none.</summary>
    private static string CimDate(V1.CalendarDate? date) =>
        ContractValues.ToDate(date) is { } day ? day.ToString("yyyyMMdd", CultureInfo.InvariantCulture) + "000000.000000+000" : "";

    private static LogicalDiskFact MapLogicalDisk(V1.LogicalDiskInfo d) => new(
        d.DeviceId,
        d.VolumeName,
        d.FileSystem,
        d.HasSizeBytes ? d.SizeBytes : null,
        d.HasFreeSpaceBytes ? d.FreeSpaceBytes : null,
        (int)d.Kind);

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
        CimDate(e.DriverDate),
        e.HasIsSigned ? e.IsSigned : null,
        e.Status,
        e.ConfigManagerErrorCode,
        e.HardwareIds.ToList())
    {
        Description = e.Description,
        InfName = e.InfName,
    };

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
            p.KernelModeTime100Ns,
            p.UserModeTime100Ns,
            p.HandleCount,
            p.ThreadCount)
        {
            ParentPid = p.ParentPid,
            StartedAt = ToDto(p.StartedAt),
            ReadBytes = p.ReadBytes,
            WriteBytes = p.WriteBytes,
        }).ToList())
    {
        CapturedAt = ToDto(s.CapturedAt),
        TotalVirtualMemoryBytes = s.HasTotalVirtualMemoryBytes ? s.TotalVirtualMemoryBytes : null,
        FreeVirtualMemoryBytes = s.HasFreeVirtualMemoryBytes ? s.FreeVirtualMemoryBytes : null,
    };

    private static NetworkAdaptersData MapNetworkAdapters(V1.NetworkAdaptersSnapshot s) => new(
        Adapters: s.Adapters.Select(a => new NetworkAdapterFact(
            a.Name,
            a.InterfaceAlias,
            a.Description,
            a.MacAddress,
            ContractValues.ToWindows(a.ConnectionState)?.ToString(CultureInfo.InvariantCulture) ?? "",
            a.Connected,
            a.HasLinkSpeedBps ? a.LinkSpeedBps : null,
            a.SpeedDuplex,
            a.IpAddresses.ToList(),
            a.Gateways.ToList(),
            a.DnsServers.ToList(),
            a.DhcpEnabled,
            a.PnpDeviceId,
            a.HasReceiveErrors ? a.ReceiveErrors : null,
            a.HasTransmitErrors ? a.TransmitErrors : null,
            a.HasReceiveDiscards ? a.ReceiveDiscards : null,
            a.HasTransmitDiscards ? a.TransmitDiscards : null)
        {
            InterfaceGuid = a.InterfaceGuid,
            Manufacturer = a.Manufacturer,
            PhysicalAdapter = a.HasPhysicalAdapter ? a.PhysicalAdapter : null,
            NetEnabled = a.HasNetEnabled ? a.NetEnabled : null,
            NetConnectionStatus = ContractValues.ToWindows(a.ConnectionState),
            Hidden = a.Hidden,
            Virtual = a.Virtual,
            Medium = a.Medium switch
            {
                V1.NetworkMedium.Ethernet => NicMedium.Ethernet,
                V1.NetworkMedium.Wifi => NicMedium.WiFi,
                V1.NetworkMedium.Other => NicMedium.Other,
                _ => null,
            },
            PermanentAddress = a.PermanentAddress,
            MediaConnected = a.HasMediaConnected ? a.MediaConnected : null,
            FullDuplex = a.HasFullDuplex ? a.FullDuplex : null,
            ReceiveLinkSpeedBps = a.HasReceiveLinkSpeedBps ? a.ReceiveLinkSpeedBps : null,
            TransmitLinkSpeedBps = a.HasTransmitLinkSpeedBps ? a.TransmitLinkSpeedBps : null,
            SpeedDuplexRegistryValue = a.SpeedDuplexRegistryValue,
            SpeedDuplexChoices = a.SpeedDuplexChoices.Select(c => (c.RegistryValue, c.DisplayValue)).ToList(),
            ReceivedPackets = a.HasReceivedPackets ? a.ReceivedPackets : null,
            SentPackets = a.HasSentPackets ? a.SentPackets : null,
        }).ToList(),
        ProblemDevices: s.ProblemDevices.Select(MapDriver).ToList(),
        DeviceResources: s.DeviceResources.Select(r => new NicResourceFact(
            r.DeviceId,
            r.ResourceName,
            ContractValues.ToResourceType(r.ResourceType))).ToList())
    {
        NetworkDevices = s.NetworkDevices.Select(MapDriver).ToList(),
    };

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
            b.HasHealthHint ? b.HealthHint : null)
        {
            WindowsChargePercent = b.HasWindowsChargePercent ? b.WindowsChargePercent : null,
            DesignVoltageMv = b.HasDesignVoltageMv ? b.DesignVoltageMv : null,
            Critical = b.HasCritical ? b.Critical : null,
            ManufactureDate = CimDate(b.ManufactureDate),
            WindowsStatus = b.WindowsStatus,
            WindowsDeviceId = b.WindowsDeviceId,
            Capabilities = b.HasCapabilities ? b.Capabilities : null,
            ReportedFullCharge = b.HasReportedFullCharge ? b.ReportedFullCharge : null,
        }).ToList(),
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
        DeviceEncryption: null,
        Defender: s.Defender is null ? null : new DefenderStatusFact(
            s.Defender.On,
            s.Defender.RunningMode,
            s.Defender.ExclusionsReadable,
            s.Defender.ExcludedFolders.ToList(),
            s.Defender.ExcludedProcesses.ToList())
        {
            RealTimeProtection = s.Defender.HasRealTimeProtection ? s.Defender.RealTimeProtection : null,
            TamperProtected = s.Defender.HasTamperProtected ? s.Defender.TamperProtected : null,
            PuaProtection = ContractValues.ToWindows(s.Defender.PuaProtection),
            NetworkProtection = ContractValues.ToWindows(s.Defender.NetworkProtection),
            CloudProtection = ContractValues.ToWindows(s.Defender.CloudProtection),
            AsrRules = s.Defender.AsrRules.Select(r => (r.Id, Action: ContractValues.ToWindows(r.Mode)))
                .Where(r => r.Action is not null).Select(r => (r.Id, r.Action!.Value)).ToList(),
        },
        AntivirusProducts: s.AntivirusProducts.Select(a => new AntivirusProductFact(
            a.DisplayName,
            ContractValues.ToWindows(a))).ToList(),
        EncryptedVolumes: s.EncryptedVolumes.Select(v => new VolumeEncryptionFact(
            v.MountPoint,
            v.Protected,
            v.HasProtectionStatus ? v.ProtectionStatus : null,
            v.HasConversionStatus ? v.ConversionStatus : null)
        {
            InitializedForProtection = v.HasInitializedForProtection ? v.InitializedForProtection : null,
        }).ToList(),
        FirewallProfiles: s.FirewallProfiles
            .Select(f => new FirewallProfileFact(ContractValues.ToWindows(f.Profile), f.Enabled))
            .Where(f => f.Name.Length > 0)
            .ToList(),
        LogicalDisks: s.LogicalDisks.Select(MapLogicalDisk).ToList());

    private static BiosSettingsData MapBiosSettings(V1.BiosSettingsSnapshot s) => new(
        Vendor: ContractValues.ToVendorId(s.Vendor),
        Attributes: s.Attributes.Select(MapBiosAttribute).ToList());

    private static BiosAttributeFact MapBiosAttribute(V1.BiosAttribute a) => new(
        a.Name,
        a.CurrentValue,
        a.PossibleValues.ToList())
    {
        DisplayName = a.DisplayName,
    };

    private static RestorePointsData MapRestorePoints(V1.RestorePointsResponse s) => new(
        RestorePoints: s.RestorePoints.Select(r => new RestorePointFact(
            r.SequenceNumber,
            r.Description,
            ToDto(r.CreatedAt),
            r.HasRestorePointType ? r.RestorePointType.ToString(CultureInfo.InvariantCulture) : "")).ToList());
}
