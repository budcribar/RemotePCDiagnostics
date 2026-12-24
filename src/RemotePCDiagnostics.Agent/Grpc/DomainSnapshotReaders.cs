using System.Globalization;
using System.Management;
using System.Runtime.Versioning;
using RemotePCDiagnostics.Agent.Grpc.Reads;
using RemotePCDiagnostics.Agent.Grpc.Server;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc;

/// <summary>
/// OS-neutral domain snapshot readers for the 9 typed read RPCs in <c>agent_control.proto</c>.
/// On Windows, queries WMI/CIM and filesystem metadata, recording partial failures in
/// <c>problems</c> via <see cref="DomainSnapshotBuilders.CreateProblem"/>.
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
            InstallFirmwareAsync = handlers.InstallFirmwareAsync,
        };
    }

    public static Task<HardwareInventorySnapshot> ReadHardwareInventoryAsync(CancellationToken ct) =>
        Task.Run(() => OperatingSystem.IsWindows() ? ReadHardwareInventoryWindows() : DomainSnapshotBuilders.BuildHardwareInventory(), ct);

    public static Task<DeviceDriversSnapshot> ReadDeviceDriversAsync(CancellationToken ct) =>
        Task.Run(() => OperatingSystem.IsWindows() ? ReadDeviceDriversWindows() : DomainSnapshotBuilders.BuildDeviceDrivers(), ct);

    public static Task<ResourceUsageSnapshot> ReadResourceUsageAsync(CancellationToken ct) =>
        Task.Run(() => OperatingSystem.IsWindows() ? ReadResourceUsageWindows() : DomainSnapshotBuilders.BuildResourceUsage(
            logicalProcessorCount: Environment.ProcessorCount), ct);

    public static Task<NetworkAdaptersSnapshot> ReadNetworkAdaptersAsync(CancellationToken ct) =>
        Task.Run(() => OperatingSystem.IsWindows() ? ReadNetworkAdaptersWindows() : DomainSnapshotBuilders.BuildNetworkAdapters(), ct);

    public static Task<CrashInfoSnapshot> ReadCrashInfoAsync(CancellationToken ct) =>
        Task.Run(() => OperatingSystem.IsWindows() ? ReadCrashInfoWindows() : DomainSnapshotBuilders.BuildCrashInfo(), ct);

    public static Task<BatteryInfoSnapshot> ReadBatteryInfoAsync(CancellationToken ct) =>
        Task.Run(() => OperatingSystem.IsWindows() ? ReadBatteryInfoWindows() : DomainSnapshotBuilders.BuildBatteryInfo(), ct);

    public static Task<SecurityPostureSnapshot> ReadSecurityPostureAsync(CancellationToken ct) =>
        Task.Run(() => OperatingSystem.IsWindows() ? ReadSecurityPostureWindows() : DomainSnapshotBuilders.BuildSecurityPosture(deviceEncryption: (DeviceEncryptionSupport?)null), ct);

    public static Task<BiosSettingsSnapshot> ReadBiosSettingsAsync(CancellationToken ct) =>
        Task.Run(() => OperatingSystem.IsWindows() ? ReadBiosSettingsWindows() : DomainSnapshotBuilders.BuildBiosSettings(), ct);

    public static Task<RestorePointsResponse> ListRestorePointsAsync(CancellationToken ct) =>
        Task.Run(() => OperatingSystem.IsWindows() ? ListRestorePointsWindows() : DomainSnapshotBuilders.BuildRestorePoints(), ct);

    [SupportedOSPlatform("windows")]
    private static HardwareInventorySnapshot ReadHardwareInventoryWindows()
    {
        var problems = new List<ReadProblem>();

        ComputerSystemInfo? computer = TryQueryFirst(problems, "computer", "root\\cimv2",
            "SELECT Manufacturer, Model, TotalPhysicalMemory, Domain, SystemFamily FROM Win32_ComputerSystem",
            obj =>
            {
                var info = new ComputerSystemInfo
                {
                    Manufacturer = Str(obj, "Manufacturer"),
                    Model = Str(obj, "Model"),
                    Domain = Str(obj, "Domain"),
                    SystemFamily = Str(obj, "SystemFamily"),
                };
                if (Long(obj, "TotalPhysicalMemory") is { } mem) info.TotalPhysicalMemoryBytes = mem;
                return info;
            });

        ComputerProductInfo? product = TryQueryFirst(problems, "product", "root\\cimv2",
            "SELECT Name, Vendor, IdentifyingNumber, SKUNumber, Version FROM Win32_ComputerSystemProduct",
            obj => new ComputerProductInfo
            {
                Name = Str(obj, "Name"),
                Vendor = Str(obj, "Vendor"),
                IdentifyingNumber = Str(obj, "IdentifyingNumber"),
                SkuNumber = Str(obj, "SKUNumber"),
                Version = Str(obj, "Version"),
            });

        BaseboardInfo? baseboard = TryQueryFirst(problems, "baseboard", "root\\cimv2",
            "SELECT Manufacturer, Product, Version, SerialNumber FROM Win32_BaseBoard",
            obj => new BaseboardInfo
            {
                Manufacturer = Str(obj, "Manufacturer"),
                Product = Str(obj, "Product"),
                Version = Str(obj, "Version"),
                SerialNumber = Str(obj, "SerialNumber"),
            });

        BiosInfo? bios = TryQueryFirst(problems, "bios", "root\\cimv2",
            "SELECT Manufacturer, Version, ReleaseDate, SerialNumber, SMBIOSBIOSVersion FROM Win32_BIOS",
            obj => new BiosInfo
            {
                Manufacturer = Str(obj, "Manufacturer"),
                Version = Str(obj, "Version"),
                ReleaseDate = Str(obj, "ReleaseDate"),
                SerialNumber = Str(obj, "SerialNumber"),
                SmbiosBiosVersion = Str(obj, "SMBIOSBIOSVersion"),
            });

        var chassisTypes = new List<int>();
        TryQueryAll(problems, "chassis_types", "root\\cimv2",
            "SELECT ChassisTypes FROM Win32_SystemEnclosure",
            obj =>
            {
                if (obj["ChassisTypes"] is Array arr)
                {
                    foreach (var item in arr)
                        if (item is not null && int.TryParse(item.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var ct))
                            chassisTypes.Add(ct);
                }
                return 0;
            });

        var cpus = TryQueryAll(problems, "cpus", "root\\cimv2",
            "SELECT Name, Manufacturer, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed, CurrentClockSpeed FROM Win32_Processor",
            obj =>
            {
                var info = new CpuInfo
                {
                    Name = Str(obj, "Name"),
                    Manufacturer = Str(obj, "Manufacturer"),
                    Cores = Int(obj, "NumberOfCores") ?? 0,
                    LogicalProcessors = Int(obj, "NumberOfLogicalProcessors") ?? 0,
                    MaxClockMhz = Int(obj, "MaxClockSpeed") ?? 0,
                };
                if (Int(obj, "CurrentClockSpeed") is { } cur) info.CurrentClockMhz = cur;
                return info;
            });

        var memoryModules = TryQueryAll(problems, "memory_modules", "root\\cimv2",
            "SELECT Manufacturer, PartNumber, DeviceLocator, BankLabel, Capacity, Speed, ConfiguredClockSpeed, FormFactor, SMBIOSMemoryType FROM Win32_PhysicalMemory",
            obj =>
            {
                var info = new MemoryModuleInfo
                {
                    Manufacturer = Str(obj, "Manufacturer"),
                    PartNumber = Str(obj, "PartNumber"),
                    Locator = Str(obj, "DeviceLocator"),
                    BankLabel = Str(obj, "BankLabel"),
                    CapacityBytes = Long(obj, "Capacity") ?? 0,
                    SpeedMhz = Int(obj, "Speed") ?? 0,
                    FormFactor = Int(obj, "FormFactor") ?? 0,
                    SmbiosMemoryType = Int(obj, "SMBIOSMemoryType") ?? 0,
                };
                if (Int(obj, "ConfiguredClockSpeed") is { } cfg) info.ConfiguredClockSpeedMhz = cfg;
                return info;
            });

        var diskDrives = TryQueryAll(problems, "disk_drives", "root\\cimv2",
            "SELECT Model, SerialNumber, InterfaceType, MediaType, Size, Status, Index FROM Win32_DiskDrive",
            obj =>
            {
                var info = new DiskDriveInfo
                {
                    Model = Str(obj, "Model"),
                    SerialNumber = Str(obj, "SerialNumber"),
                    InterfaceType = Str(obj, "InterfaceType"),
                    MediaType = Str(obj, "MediaType"),
                    Status = Str(obj, "Status"),
                    Index = Int(obj, "Index") ?? 0,
                };
                if (Long(obj, "Size") is { } size) info.SizeBytes = size;
                return info;
            });

        var logicalDisks = TryQueryAll(problems, "logical_disks", "root\\cimv2",
            "SELECT DeviceID, VolumeName, FileSystem, Size, FreeSpace, DriveType FROM Win32_LogicalDisk",
            ReadLogicalDisk);

        var gpus = TryQueryAll(problems, "gpus", "root\\cimv2",
            "SELECT Name, DriverVersion, DriverDate, AdapterRAM, VideoProcessor, Status, PNPDeviceID FROM Win32_VideoController",
            obj =>
            {
                var info = new GpuInfo
                {
                    Name = Str(obj, "Name"),
                    DriverVersion = Str(obj, "DriverVersion"),
                    DriverDate = Str(obj, "DriverDate"),
                    VideoProcessor = Str(obj, "VideoProcessor"),
                    Status = Str(obj, "Status"),
                    PnpDeviceId = Str(obj, "PNPDeviceID"),
                };
                if (Long(obj, "AdapterRAM") is { } ram) info.AdapterRamBytes = ram;
                return info;
            });

        var nics = TryQueryAll(problems, "network_adapters", "root\\cimv2",
            "SELECT Name, Description, Manufacturer, MACAddress, PhysicalAdapter, NetConnectionID, NetConnectionStatus, Speed FROM Win32_NetworkAdapter",
            obj =>
            {
                var info = new NetworkAdapterInventoryInfo
                {
                    Name = Str(obj, "Name"),
                    Description = Str(obj, "Description"),
                    Manufacturer = Str(obj, "Manufacturer"),
                    MacAddress = Str(obj, "MACAddress"),
                    PhysicalAdapter = Bool(obj, "PhysicalAdapter") ?? false,
                    NetConnectionId = Str(obj, "NetConnectionID"),
                };
                if (Int(obj, "NetConnectionStatus") is { } status) info.NetConnectionStatus = status;
                if (Long(obj, "Speed") is { } speed) info.SpeedBps = speed;
                return info;
            });

        OsInfo? os = TryQueryFirst(problems, "os", "root\\cimv2",
            "SELECT Caption, Version, BuildNumber, OSArchitecture, OperatingSystemSKU, SystemDrive, InstallDate, LastBootUpTime FROM Win32_OperatingSystem",
            obj =>
            {
                var info = new OsInfo
                {
                    Caption = Str(obj, "Caption"),
                    Version = Str(obj, "Version"),
                    BuildNumber = Str(obj, "BuildNumber"),
                    Architecture = Str(obj, "OSArchitecture"),
                    OsSku = Str(obj, "OperatingSystemSKU"),
                    SystemDrive = Str(obj, "SystemDrive"),
                };
                if (DomainSnapshotBuilders.ToTimestamp(WmiDate(obj, "InstallDate")) is { } installTs) info.InstallDate = installTs;
                if (DomainSnapshotBuilders.ToTimestamp(WmiDate(obj, "LastBootUpTime")) is { } bootTs) info.LastBootAt = bootTs;
                return info;
            });

        var updates = TryQueryAll(problems, "installed_updates", "root\\cimv2",
            "SELECT HotFixID, Description, InstalledOn FROM Win32_QuickFixEngineering",
            obj => new InstalledUpdateInfo
            {
                HotFixId = Str(obj, "HotFixID"),
                Description = Str(obj, "Description"),
                InstalledOn = Str(obj, "InstalledOn"),
            });

        var services = TryQueryAll(problems, "services", "root\\cimv2",
            "SELECT Name, DisplayName, State, StartMode, PathName, ExitCode, ProcessId FROM Win32_Service",
            obj =>
            {
                var info = new SystemServiceInfo
                {
                    Name = Str(obj, "Name"),
                    DisplayName = Str(obj, "DisplayName"),
                    State = Str(obj, "State"),
                    StartMode = Str(obj, "StartMode"),
                    PathName = Str(obj, "PathName"),
                };
                if (Int(obj, "ExitCode") is { } ec) info.ExitCode = ec;
                if (Int(obj, "ProcessId") is { } pid) info.ProcessId = pid;
                return info;
            });

        return DomainSnapshotBuilders.BuildHardwareInventory(
            computer: computer,
            product: product,
            baseboard: baseboard,
            bios: bios,
            chassisTypes: chassisTypes,
            cpus: cpus,
            memoryModules: memoryModules,
            diskDrives: diskDrives,
            logicalDisks: logicalDisks,
            gpus: gpus,
            networkAdapters: nics,
            os: os,
            installedUpdates: updates,
            services: services,
            problems: problems);
    }

    [SupportedOSPlatform("windows")]
    private static DeviceDriversSnapshot ReadDeviceDriversWindows()
    {
        var problems = new List<ReadProblem>();

        var problemDevices = TryQueryAll(problems, "problem_devices", "root\\cimv2",
            "SELECT Name, DeviceID, PNPClass, Manufacturer, Status, ConfigManagerErrorCode, HardwareID FROM Win32_PnPEntity WHERE ConfigManagerErrorCode <> 0",
            ReadPnpDriverEntry);

        var signedDrivers = TryQueryAll(problems, "signed_drivers", "root\\cimv2",
            "SELECT DeviceName, DeviceID, DeviceClass, Manufacturer, DriverProviderName, DriverVersion, DriverDate, IsSigned FROM Win32_PnPSignedDriver",
            obj => new DeviceDriverEntry
            {
                DeviceName = Str(obj, "DeviceName"),
                DeviceId = Str(obj, "DeviceID"),
                DeviceClass = Str(obj, "DeviceClass"),
                Manufacturer = Str(obj, "Manufacturer"),
                DriverProvider = Str(obj, "DriverProviderName"),
                DriverVersion = Str(obj, "DriverVersion"),
                DriverDate = Str(obj, "DriverDate"),
                IsSigned = Bool(obj, "IsSigned") ?? false,
            });

        var soundDrivers = TryQueryAll(problems, "sound_drivers", "root\\cimv2",
            "SELECT Name, DeviceID, Manufacturer, Status, ConfigManagerErrorCode FROM Win32_SoundDevice",
            ReadPnpDriverEntry);

        var sensorDevices = TryQueryAll(problems, "sensor_devices", "root\\cimv2",
            "SELECT Name, DeviceID, PNPClass, Manufacturer, Status, ConfigManagerErrorCode, HardwareID FROM Win32_PnPEntity WHERE PNPClass = 'Sensor'",
            ReadPnpDriverEntry);

        return DomainSnapshotBuilders.BuildDeviceDrivers(
            problemDevices: problemDevices,
            signedDrivers: signedDrivers,
            soundDrivers: soundDrivers,
            sensorDevices: sensorDevices,
            problems: problems);
    }

    [SupportedOSPlatform("windows")]
    private static ResourceUsageSnapshot ReadResourceUsageWindows()
    {
        var problems = new List<ReadProblem>();
        DateTimeOffset? lastBootAt = null;
        long? totalVisible = null;
        long? freePhysical = null;
        long? installedMemory = null;
        int logicalProcessors = Environment.ProcessorCount;

        TryQueryFirst(problems, "os_memory", "root\\cimv2",
            "SELECT LastBootUpTime, TotalVisibleMemorySize, FreePhysicalMemory FROM Win32_OperatingSystem",
            obj =>
            {
                lastBootAt = WmiDate(obj, "LastBootUpTime");
                if (Long(obj, "TotalVisibleMemorySize") is { } tv) totalVisible = tv * 1024L;
                if (Long(obj, "FreePhysicalMemory") is { } fp) freePhysical = fp * 1024L;
                return 0;
            });

        TryQueryFirst(problems, "installed_memory_bytes", "root\\cimv2",
            "SELECT TotalPhysicalMemory, NumberOfLogicalProcessors FROM Win32_ComputerSystem",
            obj =>
            {
                installedMemory = Long(obj, "TotalPhysicalMemory");
                if (Int(obj, "NumberOfLogicalProcessors") is { } lp && lp > 0) logicalProcessors = lp;
                return 0;
            });

        var pageFiles = TryQueryAll(problems, "page_files", "root\\cimv2",
            "SELECT Name, AllocatedBaseSize, CurrentUsage, PeakUsage FROM Win32_PageFileUsage",
            obj => new PageFileUsageInfo
            {
                Name = Str(obj, "Name"),
                AllocatedBaseBytes = (Long(obj, "AllocatedBaseSize") ?? 0) * 1024L * 1024L,
                CurrentUsageBytes = (Long(obj, "CurrentUsage") ?? 0) * 1024L * 1024L,
                PeakUsageBytes = (Long(obj, "PeakUsage") ?? 0) * 1024L * 1024L,
            });

        var processes = TryQueryAll(problems, "processes", "root\\cimv2",
            "SELECT ProcessId, Name, WorkingSetSize, PrivatePageCount, KernelModeTime, UserModeTime, HandleCount, ThreadCount FROM Win32_Process",
            obj => new ProcessUsageEntry
            {
                Pid = Int(obj, "ProcessId") ?? 0,
                Name = Str(obj, "Name"),
                WorkingSetBytes = Long(obj, "WorkingSetSize") ?? 0,
                PrivatePageBytes = Long(obj, "PrivatePageCount") ?? 0,
                KernelModeTime = ULong(obj, "KernelModeTime") ?? 0,
                UserModeTime = ULong(obj, "UserModeTime") ?? 0,
                HandleCount = Int(obj, "HandleCount") ?? 0,
                ThreadCount = Int(obj, "ThreadCount") ?? 0,
            });

        return DomainSnapshotBuilders.BuildResourceUsage(
            lastBootAt: lastBootAt,
            totalVisibleMemoryBytes: totalVisible,
            freePhysicalMemoryBytes: freePhysical,
            installedMemoryBytes: installedMemory,
            logicalProcessorCount: logicalProcessors,
            pageFiles: pageFiles,
            processes: processes,
            problems: problems);
    }

    [SupportedOSPlatform("windows")]
    private static NetworkAdaptersSnapshot ReadNetworkAdaptersWindows()
    {
        var problems = new List<ReadProblem>();

        var configByIndex = new Dictionary<int, ManagementBaseObject>();
        TryQueryAll(problems, "adapter_configs", "root\\cimv2",
            "SELECT InterfaceIndex, IPAddress, DefaultIPGateway, DNSServerSearchOrder, DHCPEnabled FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = TRUE",
            obj =>
            {
                if (Int(obj, "InterfaceIndex") is { } idx)
                    configByIndex[idx] = obj;
                return 0;
            });

        var adapters = TryQueryAll(problems, "adapters", "root\\cimv2",
            "SELECT Name, NetConnectionID, Description, MACAddress, NetConnectionStatus, Speed, InterfaceIndex, PNPDeviceID FROM Win32_NetworkAdapter WHERE PhysicalAdapter = TRUE",
            obj =>
            {
                var statusCode = Int(obj, "NetConnectionStatus");
                var info = new NetworkAdapterInfo
                {
                    Name = Str(obj, "Name"),
                    InterfaceAlias = Str(obj, "NetConnectionID"),
                    Description = Str(obj, "Description"),
                    MacAddress = Str(obj, "MACAddress"),
                    Status = statusCode?.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
                    Connected = statusCode == 2,
                    PnpDeviceId = Str(obj, "PNPDeviceID"),
                };
                if (Long(obj, "Speed") is { } speed) info.LinkSpeedBps = speed;
                if (Int(obj, "InterfaceIndex") is { } idx && configByIndex.TryGetValue(idx, out var cfg))
                {
                    info.DhcpEnabled = Bool(cfg, "DHCPEnabled") ?? false;
                    DomainSnapshotBuilders.AddStringsNonNull(info.IpAddresses, StringArray(cfg, "IPAddress"));
                    DomainSnapshotBuilders.AddStringsNonNull(info.Gateways, StringArray(cfg, "DefaultIPGateway"));
                    DomainSnapshotBuilders.AddStringsNonNull(info.DnsServers, StringArray(cfg, "DNSServerSearchOrder"));
                }
                return info;
            });

        var problemDevices = TryQueryAll(problems, "problem_devices", "root\\cimv2",
            "SELECT Name, DeviceID, PNPClass, Manufacturer, Status, ConfigManagerErrorCode, HardwareID FROM Win32_PnPEntity WHERE PNPClass = 'Net' AND ConfigManagerErrorCode <> 0",
            ReadPnpDriverEntry);

        return DomainSnapshotBuilders.BuildNetworkAdapters(
            adapters: adapters,
            problemDevices: problemDevices,
            problems: problems);
    }

    [SupportedOSPlatform("windows")]
    private static CrashInfoSnapshot ReadCrashInfoWindows()
    {
        var problems = new List<ReadProblem>();
        var windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(windowsDir))
            return DomainSnapshotBuilders.BuildCrashInfo();

        var minidumps = new List<CrashDumpFileInfo>();
        try
        {
            var miniDir = Path.Combine(windowsDir, "Minidump");
            if (Directory.Exists(miniDir))
            {
                foreach (var fi in new DirectoryInfo(miniDir).EnumerateFiles("*.dmp"))
                    minidumps.Add(ToDumpInfo(fi));
            }
        }
        catch (Exception ex)
        {
            problems.Add(DomainSnapshotBuilders.CreateProblem("minidumps", ex.Message));
        }

        CrashDumpFileInfo? memoryDump = null;
        try
        {
            var dumpPath = Path.Combine(windowsDir, "MEMORY.DMP");
            if (File.Exists(dumpPath))
                memoryDump = ToDumpInfo(new FileInfo(dumpPath));
        }
        catch (Exception ex)
        {
            problems.Add(DomainSnapshotBuilders.CreateProblem("memory_dump", ex.Message));
        }

        var liveReports = new List<CrashDumpFileInfo>();
        var liveFolders = new List<string>();
        try
        {
            var liveDir = Path.Combine(windowsDir, "LiveKernelReports");
            if (Directory.Exists(liveDir))
            {
                foreach (var sub in new DirectoryInfo(liveDir).EnumerateDirectories())
                    liveFolders.Add(sub.Name);
                foreach (var fi in new DirectoryInfo(liveDir).EnumerateFiles("*.dmp", SearchOption.AllDirectories))
                    liveReports.Add(ToDumpInfo(fi));
            }
        }
        catch (Exception ex)
        {
            problems.Add(DomainSnapshotBuilders.CreateProblem("live_kernel_reports", ex.Message));
        }

        return DomainSnapshotBuilders.BuildCrashInfo(
            minidumps: minidumps,
            memoryDump: memoryDump,
            liveKernelReports: liveReports,
            liveKernelFolders: liveFolders,
            problems: problems);
    }

    [SupportedOSPlatform("windows")]
    private static BatteryInfoSnapshot ReadBatteryInfoWindows()
    {
        var problems = new List<ReadProblem>();
        bool? acOnline = null;

        var batteries = TryQueryAll(problems, "batteries", "root\\cimv2",
            "SELECT DeviceID, Name, EstimatedChargeRemaining, DesignCapacity, FullChargeCapacity, Chemistry FROM Win32_Battery",
            obj =>
            {
                var unit = new BatteryUnit
                {
                    InstanceName = Str(obj, "DeviceID"),
                    Name = Str(obj, "Name"),
                    Chemistry = Str(obj, "Chemistry"),
                };
                if (Int(obj, "EstimatedChargeRemaining") is { } pct) unit.ChargePercent = pct;
                if (Int(obj, "DesignCapacity") is { } dc) unit.DesignCapacityMwh = dc;
                if (Int(obj, "FullChargeCapacity") is { } fc) unit.FullChargeCapacityMwh = fc;
                return unit;
            });

        TryQueryFirst(problems, "ac_online", "root\\wmi",
            "SELECT PowerOnline FROM BatteryStatus",
            obj =>
            {
                acOnline = Bool(obj, "PowerOnline");
                return 0;
            });

        var acAdapters = TryQueryAll(problems, "ac_adapter_devices", "root\\cimv2",
            "SELECT Name, DeviceID, PNPClass, Manufacturer, Status, ConfigManagerErrorCode, HardwareID FROM Win32_PnPEntity WHERE PNPClass = 'Battery'",
            ReadPnpDriverEntry);

        return DomainSnapshotBuilders.BuildBatteryInfo(
            batteries: batteries,
            acOnline: acOnline,
            acAdapterDevices: acAdapters,
            problems: problems);
    }

    [SupportedOSPlatform("windows")]
    private static SecurityPostureSnapshot ReadSecurityPostureWindows()
    {
        var problems = new List<ReadProblem>();
        var systemDrive = Environment.GetEnvironmentVariable("SystemDrive") ?? "C:";

        var avProducts = TryQueryAll(problems, "antivirus_products", "root\\SecurityCenter2",
            "SELECT displayName, productState FROM AntiVirusProduct",
            obj => new AntivirusProduct
            {
                DisplayName = Str(obj, "displayName"),
                ProductState = (uint)(Long(obj, "productState") ?? 0),
            });

        var encryptedVolumes = TryQueryAll(problems, "encrypted_volumes", "root\\CIMV2\\Security\\MicrosoftVolumeEncryption",
            "SELECT DriveLetter, ProtectionStatus, ConversionStatus FROM Win32_EncryptableVolume",
            obj =>
            {
                var ps = Int(obj, "ProtectionStatus");
                var cs = Int(obj, "ConversionStatus");
                var info = new VolumeEncryptionStatus
                {
                    MountPoint = Str(obj, "DriveLetter"),
                    Protected = ps == 1,
                };
                if (ps.HasValue) info.ProtectionStatus = ps.Value;
                if (cs.HasValue) info.ConversionStatus = cs.Value;
                return info;
            });

        var logicalDisks = TryQueryAll(problems, "logical_disks", "root\\cimv2",
            "SELECT DeviceID, VolumeName, FileSystem, Size, FreeSpace, DriveType FROM Win32_LogicalDisk",
            ReadLogicalDisk);

        var snapshot = DomainSnapshotBuilders.BuildSecurityPosture(
            systemDrive: systemDrive,
            deviceEncryption: (DeviceEncryptionSupport?)null,
            antivirusProducts: avProducts,
            encryptedVolumes: encryptedVolumes,
            problems: problems);
        DomainSnapshotBuilders.AddRangeNonNull(snapshot.LogicalDisks, logicalDisks);
        return snapshot;
    }

    [SupportedOSPlatform("windows")]
    private static BiosSettingsSnapshot ReadBiosSettingsWindows()
    {
        var problems = new List<ReadProblem>();
        var vendor = TryQueryFirst(problems, "vendor", "root\\cimv2",
            "SELECT Manufacturer FROM Win32_BIOS",
            obj => Str(obj, "Manufacturer")) ?? string.Empty;

        return DomainSnapshotBuilders.BuildBiosSettings(
            vendor: vendor,
            attributes: [],
            problems: problems);
    }

    [SupportedOSPlatform("windows")]
    private static RestorePointsResponse ListRestorePointsWindows()
    {
        var problems = new List<ReadProblem>();
        var points = TryQueryAll(problems, "restore_points", "root\\default",
            "SELECT SequenceNumber, Description, CreationTime, RestorePointType FROM SystemRestore",
            obj =>
            {
                var info = new RestorePointInfo
                {
                    SequenceNumber = Int(obj, "SequenceNumber") ?? 0,
                    Description = Str(obj, "Description"),
                    RestorePointType = Str(obj, "RestorePointType"),
                };
                if (DomainSnapshotBuilders.ToTimestamp(WmiDate(obj, "CreationTime")) is { } ts) info.CreatedAt = ts;
                return info;
            });

        return DomainSnapshotBuilders.BuildRestorePoints(
            restorePoints: points,
            problems: problems);
    }

    [SupportedOSPlatform("windows")]
    private static LogicalDiskInfo ReadLogicalDisk(ManagementBaseObject obj)
    {
        var info = new LogicalDiskInfo
        {
            DeviceId = Str(obj, "DeviceID"),
            VolumeName = Str(obj, "VolumeName"),
            FileSystem = Str(obj, "FileSystem"),
            DriveType = Int(obj, "DriveType") ?? 0,
        };
        if (Long(obj, "Size") is { } size) info.SizeBytes = size;
        if (Long(obj, "FreeSpace") is { } free) info.FreeSpaceBytes = free;
        return info;
    }

    [SupportedOSPlatform("windows")]
    private static DeviceDriverEntry ReadPnpDriverEntry(ManagementBaseObject obj)
    {
        var entry = new DeviceDriverEntry
        {
            DeviceName = Str(obj, "Name"),
            DeviceId = Str(obj, "DeviceID"),
            DeviceClass = Str(obj, "PNPClass"),
            Manufacturer = Str(obj, "Manufacturer"),
            Status = Str(obj, "Status"),
            ConfigManagerErrorCode = Int(obj, "ConfigManagerErrorCode") ?? 0,
        };
        DomainSnapshotBuilders.AddStringsNonNull(entry.HardwareIds, StringArray(obj, "HardwareID"));
        return entry;
    }

    private static CrashDumpFileInfo ToDumpInfo(FileInfo fi)
    {
        var info = new CrashDumpFileInfo
        {
            Name = fi.Name,
            Folder = fi.DirectoryName ?? string.Empty,
            SizeBytes = fi.Length,
        };
        if (DomainSnapshotBuilders.ToTimestamp(new DateTimeOffset(fi.LastWriteTimeUtc, TimeSpan.Zero)) is { } ts)
            info.LastModifiedAt = ts;
        return info;
    }

    [SupportedOSPlatform("windows")]
    private static T? TryQueryFirst<T>(List<ReadProblem> problems, string field, string ns, string query, Func<ManagementBaseObject, T> map)
    {
        var list = TryQueryAll(problems, field, ns, query, map);
        return list.Count > 0 ? list[0] : default;
    }

    [SupportedOSPlatform("windows")]
    private static List<T> TryQueryAll<T>(List<ReadProblem> problems, string field, string ns, string query, Func<ManagementBaseObject, T> map)
    {
        var results = new List<T>();
        try
        {
            using var searcher = new ManagementObjectSearcher(ns, query);
            using var collection = searcher.Get();
            foreach (ManagementBaseObject obj in collection)
            {
                using (obj)
                    results.Add(map(obj));
            }
        }
        catch (Exception ex)
        {
            problems.Add(DomainSnapshotBuilders.CreateProblem(field, ex.Message));
        }

        return results;
    }

    [SupportedOSPlatform("windows")]
    private static string Str(ManagementBaseObject obj, string prop)
    {
        try { return obj[prop]?.ToString()?.Trim() ?? string.Empty; }
        catch { return string.Empty; }
    }

    [SupportedOSPlatform("windows")]
    private static int? Int(ManagementBaseObject obj, string prop)
    {
        try
        {
            var val = obj[prop];
            return val is null ? null : Convert.ToInt32(val, CultureInfo.InvariantCulture);
        }
        catch { return null; }
    }

    [SupportedOSPlatform("windows")]
    private static long? Long(ManagementBaseObject obj, string prop)
    {
        try
        {
            var val = obj[prop];
            return val is null ? null : Convert.ToInt64(val, CultureInfo.InvariantCulture);
        }
        catch { return null; }
    }

    [SupportedOSPlatform("windows")]
    private static ulong? ULong(ManagementBaseObject obj, string prop)
    {
        try
        {
            var val = obj[prop];
            return val is null ? null : Convert.ToUInt64(val, CultureInfo.InvariantCulture);
        }
        catch { return null; }
    }

    [SupportedOSPlatform("windows")]
    private static bool? Bool(ManagementBaseObject obj, string prop)
    {
        try
        {
            var val = obj[prop];
            return val is null ? null : Convert.ToBoolean(val, CultureInfo.InvariantCulture);
        }
        catch { return null; }
    }

    [SupportedOSPlatform("windows")]
    private static DateTimeOffset? WmiDate(ManagementBaseObject obj, string prop)
    {
        try
        {
            var raw = obj[prop]?.ToString();
            if (string.IsNullOrWhiteSpace(raw)) return null;
            return new DateTimeOffset(ManagementDateTimeConverter.ToDateTime(raw).ToUniversalTime(), TimeSpan.Zero);
        }
        catch { return null; }
    }

    [SupportedOSPlatform("windows")]
    private static IEnumerable<string> StringArray(ManagementBaseObject obj, string prop)
    {
        try
        {
            if (obj[prop] is IEnumerable<string> strings)
                return strings;
            if (obj[prop] is Array arr)
            {
                var list = new List<string>(arr.Length);
                foreach (var item in arr)
                    if (item is not null) list.Add(item.ToString() ?? string.Empty);
                return list;
            }
        }
        catch { }

        return [];
    }
}
