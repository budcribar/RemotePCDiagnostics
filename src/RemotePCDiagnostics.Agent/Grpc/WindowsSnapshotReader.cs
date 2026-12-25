using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json;
using RemotePCDiagnostics.Agent.Grpc.Reads;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Battery;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.DeviceSensors;
using RemotePCDiagnostics.Core.Platform;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Usb;

namespace RemotePCDiagnostics.Agent.Grpc;

/// <summary>
/// Builds the contract's typed snapshots from a Windows PC's WMI and dump folders. The reads go through <see cref="IWmiSource"/>, so a
/// recorded PC can stand in for this one in tests. A part that can't be read is named in the snapshot's <c>problems</c> with WMI's own error;
/// a value WMI doesn't give is left unset, never sent as 0 or false.
/// </summary>
/// <param name="windowsFolder">The Windows folder the crash dumps are in; this PC's when null.</param>
/// <param name="driverList">Lists the installed drivers, which can take longer than any other query; <paramref name="wmi"/> when null.</param>
public sealed class WindowsSnapshotReader(IWmiSource wmi, string? windowsFolder = null, IWmiSource? driverList = null)
{
    private const string Cimv2 = WmiHardwareInventorySource.Cimv2;

    // Boot-static hardware facts cached per reader instance (one instance per Agent process, fresh per test):
    // avoids re-querying Win32_PhysicalMemory / Win32_ComputerSystem on every resource usage, battery, or BIOS read.
    private bool _makerKnown;
    private string? _cachedMaker;
    private long? _cachedInstalledMemoryBytes;
    private int? _cachedLogicalProcessorCount;

    /// <summary>One snapshot's reads: they run side by side, and each failure becomes a problem.</summary>
    private sealed class Reads(IWmiSource wmi, CancellationToken ct)
    {
        private readonly ConcurrentQueue<ReadProblem> _problems = new();

        public IReadOnlyList<ReadProblem> Problems => [.. _problems.OrderBy(p => p.Field, StringComparer.Ordinal)];

        public void Problem(string field, string error) => _problems.Enqueue(DomainSnapshotBuilders.CreateProblem(field, error));

        /// <summary>The query's rows, or null (and a problem) when it failed. An error <paramref name="none"/> accepts means there are none.</summary>
        public Task<IReadOnlyList<WmiRow>?> Rows(string field, string ns, string wql, Func<string?, bool>? none = null) =>
            Rows(wmi, field, ns, wql, none);

        private async Task<IReadOnlyList<WmiRow>?> Rows(IWmiSource source, string field, string ns, string wql, Func<string?, bool>? none = null)
        {
            var answer = await source.QueryAsync(ns, wql, ct).ConfigureAwait(false);
            if (answer.Rows is { } rows) return rows;
            if (none?.Invoke(answer.Error) == true) return [];
            Problem(field, answer.Error ?? "The query failed.");
            return null;
        }

        public Task<List<T>> List<T>(string field, string ns, string wql, Func<WmiRow, T> map) => List(wmi, field, ns, wql, map);

        public async Task<List<T>> List<T>(IWmiSource source, string field, string ns, string wql, Func<WmiRow, T> map) =>
            (await Rows(source, field, ns, wql).ConfigureAwait(false) ?? []).Select(map).ToList();

        public async Task<T?> First<T>(string field, string ns, string wql, Func<WmiRow, T> map) where T : class =>
            (await Rows(field, ns, wql).ConfigureAwait(false))?.Select(map).FirstOrDefault();
    }

    public async Task<HardwareInventorySnapshot> ReadHardwareInventoryAsync(CancellationToken ct)
    {
        var reads = new Reads(wmi, ct);
        var computer = reads.First("computer", Cimv2,
            "SELECT Name, DNSHostName, Manufacturer, Model, TotalPhysicalMemory, Domain, SystemFamily, SystemSKUNumber FROM Win32_ComputerSystem", Computer);
        var product = reads.First("product", Cimv2,
            "SELECT Name, Vendor, IdentifyingNumber, SKUNumber, Version, UUID FROM Win32_ComputerSystemProduct", r => new ComputerProductInfo
            {
                Name = r.Str("Name"),
                Vendor = r.Str("Vendor"),
                IdentifyingNumber = r.Str("IdentifyingNumber"),
                SkuNumber = r.Str("SKUNumber"),
                Version = r.Str("Version"),
                Uuid = r.Str("UUID"),
            });
        var baseboard = reads.First("baseboard", Cimv2, WmiHardwareInventorySource.BoardSql, r => new BaseboardInfo
        {
            Manufacturer = r.Str("Manufacturer"),
            Product = r.Str("Product"),
            Version = r.Str("Version"),
            SerialNumber = r.Str("SerialNumber"),
        });
        var bios = reads.First("bios", Cimv2,
            "SELECT Manufacturer, Version, ReleaseDate, SerialNumber, SMBIOSBIOSVersion, SystemBiosMajorVersion, SystemBiosMinorVersion FROM Win32_BIOS", Bios);
        var chassis = reads.Rows("chassis_types", Cimv2, "SELECT ChassisTypes FROM Win32_SystemEnclosure");
        var cpus = reads.List("cpus", Cimv2, WmiHardwareInventorySource.CpuSql, Cpu);
        var memory = reads.List("memory_modules", Cimv2, WmiHardwareInventorySource.MemorySql, MemoryModule);
        var disks = reads.List("disk_drives", Cimv2,
            "SELECT Index, DeviceID, Name, InterfaceType, MediaType, Manufacturer, Model, SerialNumber, Description, Size, Partitions, Status FROM Win32_DiskDrive", DiskDrive);
        var volumes = LogicalDisks(reads);
        var gpus = reads.List("gpus", Cimv2,
            "SELECT Name, AdapterCompatibility, VideoProcessor, VideoModeDescription, DriverVersion, DriverDate, AdapterRAM, Status, PNPDeviceID FROM Win32_VideoController", Gpu);
        var nics = reads.List("network_adapters", Cimv2,
            "SELECT Name, Description, Manufacturer, AdapterType, MACAddress, PhysicalAdapter, NetEnabled, NetConnectionID, NetConnectionStatus, Speed FROM Win32_NetworkAdapter", InventoryAdapter);
        var os = reads.First("os", Cimv2,
            "SELECT Caption, Version, BuildNumber, OSArchitecture, OperatingSystemSKU, SystemDrive, InstallDate, LastBootUpTime FROM Win32_OperatingSystem", r =>
            {
                var info = new OsInfo
                {
                    Caption = r.Str("Caption"),
                    Version = r.Str("Version"),
                    BuildNumber = r.Str("BuildNumber"),
                    Architecture = r.Str("OSArchitecture"),
                    SystemDrive = r.Str("SystemDrive"),
                    InstalledAt = Date(r, "InstallDate"),
                    LastBootAt = Date(r, "LastBootUpTime"),
                };
                if (Int(r, "OperatingSystemSKU") is { } sku) info.OsSku = sku;
                return info;
            });
        var updates = reads.List("installed_updates", Cimv2, "SELECT HotFixID, Description, InstalledOn FROM Win32_QuickFixEngineering", r => new InstalledUpdateInfo
        {
            HotFixId = r.Str("HotFixID"),
            Description = r.Str("Description"),
            InstalledOn = ContractValues.ToCalendarDate(OsqueryDates.Parse(r.Str("InstalledOn"))),
        });
        var services = reads.List("services", Cimv2,
            "SELECT Name, DisplayName, State, StartMode, StartName, Description, PathName, ExitCode, ProcessId FROM Win32_Service", Service);

        return DomainSnapshotBuilders.BuildHardwareInventory(
            computer: await computer.ConfigureAwait(false),
            product: await product.ConfigureAwait(false),
            baseboard: await baseboard.ConfigureAwait(false),
            bios: await bios.ConfigureAwait(false),
            chassisTypes: (await chassis.ConfigureAwait(false) ?? []).SelectMany(r => Numbers(r, "ChassisTypes")),
            cpus: await cpus.ConfigureAwait(false),
            memoryModules: await memory.ConfigureAwait(false),
            diskDrives: await disks.ConfigureAwait(false),
            logicalDisks: await volumes.ConfigureAwait(false),
            gpus: await gpus.ConfigureAwait(false),
            networkAdapters: await nics.ConfigureAwait(false),
            os: await os.ConfigureAwait(false),
            installedUpdates: await updates.ConfigureAwait(false),
            services: await services.ConfigureAwait(false),
            problems: reads.Problems);
    }

    public async Task<DeviceDriversSnapshot> ReadDeviceDriversAsync(CancellationToken ct)
    {
        var reads = new Reads(wmi, ct);
        var problemDevices = reads.List("problem_devices", Cimv2, DeviceSelect + " WHERE ConfigManagerErrorCode <> 0", Device);
        var signed = reads.List(driverList ?? wmi, "signed_drivers", Cimv2,
            "SELECT DeviceName, Description, DeviceID, HardWareID, DeviceClass, InfName, Manufacturer, DriverProviderName, DriverVersion, DriverDate, IsSigned FROM Win32_PnPSignedDriver", SignedDriver);
        var sound = reads.List("sound_drivers", Cimv2, "SELECT Name, DeviceID, Manufacturer, Status, ConfigManagerErrorCode FROM Win32_SoundDevice", Device);
        // The Sensor class, the sensor hubs and the lid switch: the rows the Device sensors check asks for.
        var sensors = reads.List("sensor_devices", Cimv2, DeviceSelect + Where(SensorDevices.Sql), Device);
        return DomainSnapshotBuilders.BuildDeviceDrivers(
            problemDevices: await problemDevices.ConfigureAwait(false),
            signedDrivers: await signed.ConfigureAwait(false),
            soundDrivers: await sound.ConfigureAwait(false),
            sensorDevices: await sensors.ConfigureAwait(false),
            problems: reads.Problems);
    }

    public async Task<ResourceUsageSnapshot> ReadResourceUsageAsync(CancellationToken ct)
    {
        var reads = new Reads(wmi, ct);
        var osRead = reads.Rows("os_memory", Cimv2,
            "SELECT LastBootUpTime, LocalDateTime, TotalVisibleMemorySize, FreePhysicalMemory, TotalVirtualMemorySize, FreeVirtualMemory FROM Win32_OperatingSystem");
        var modules = _cachedInstalledMemoryBytes is null
            ? reads.Rows("installed_memory_bytes", Cimv2, WmiResourceHogsSource.InstalledMemorySql)
            : null;
        var computer = _cachedLogicalProcessorCount is null
            ? reads.Rows("logical_processor_count", Cimv2, WmiResourceHogsSource.ProcessorsSql)
            : null;
        var pageFiles = reads.List("page_files", Cimv2, "SELECT Name, AllocatedBaseSize, CurrentUsage, PeakUsage FROM Win32_PageFileUsage", r => new PageFileUsageInfo
        {
            Name = r.Str("Name"),
            AllocatedBaseBytes = (r.Long("AllocatedBaseSize") ?? 0) * 1024 * 1024,
            CurrentUsageBytes = (r.Long("CurrentUsage") ?? 0) * 1024 * 1024,
            PeakUsageBytes = (r.Long("PeakUsage") ?? 0) * 1024 * 1024,
        });
        var processes = reads.List("processes", Cimv2,
            "SELECT ProcessId, ParentProcessId, Name, CreationDate, WorkingSetSize, PrivatePageCount, UserModeTime, KernelModeTime, ReadTransferCount, WriteTransferCount, HandleCount, ThreadCount FROM Win32_Process", Process);

        var os = (await osRead.ConfigureAwait(false))?.FirstOrDefault();
        var installed = _cachedInstalledMemoryBytes;
        if (installed is null && modules is not null)
        {
            var sum = (await modules.ConfigureAwait(false))?.Sum(r => r.Long("Capacity") ?? 0);
            if (sum is > 0)
            {
                installed = sum;
                _cachedInstalledMemoryBytes = sum;
            }
        }
        var logicalProcessors = _cachedLogicalProcessorCount;
        if (logicalProcessors is null && computer is not null)
        {
            var count = Int((await computer.ConfigureAwait(false))?.FirstOrDefault(), "NumberOfLogicalProcessors");
            if (count is > 0)
            {
                logicalProcessors = count;
                _cachedLogicalProcessorCount = count;
            }
        }
        var snapshot = DomainSnapshotBuilders.BuildResourceUsage(
            installedMemoryBytes: installed,
            logicalProcessorCount: logicalProcessors ?? Environment.ProcessorCount,
            pageFiles: await pageFiles.ConfigureAwait(false),
            processes: await processes.ConfigureAwait(false),
            problems: reads.Problems);
        if (os is null) return snapshot;
        snapshot.LastBootAt = Date(os, "LastBootUpTime");
        snapshot.CapturedAt = Date(os, "LocalDateTime");
        // Win32_OperatingSystem counts in KB.
        if (os.Long("TotalVisibleMemorySize") is { } visible) snapshot.TotalVisibleMemoryBytes = visible * 1024;
        if (os.Long("FreePhysicalMemory") is { } free) snapshot.FreePhysicalMemoryBytes = free * 1024;
        if (os.Long("TotalVirtualMemorySize") is { } limit) snapshot.TotalVirtualMemoryBytes = limit * 1024;
        if (os.Long("FreeVirtualMemory") is { } uncommitted) snapshot.FreeVirtualMemoryBytes = uncommitted * 1024;
        return snapshot;
    }

    public async Task<NetworkAdaptersSnapshot> ReadNetworkAdaptersAsync(CancellationToken ct)
    {
        var reads = new Reads(wmi, ct);
        // MSFT_NetAdapter is what Get-NetAdapter lists; it names adapters Win32_NetworkAdapter leaves out (WmiNetworkSource.NetAdaptersSql).
        var adaptersRead = reads.Rows("adapters", WmiNetworkSource.StandardCimv2,
            "SELECT Name, InterfaceDescription, DeviceID, PnPDeviceID, InterfaceOperationalStatus, HardwareInterface, Hidden, Virtual, NdisPhysicalMedium, InterfaceType, " +
            "PermanentAddress, NetworkAddresses, MediaConnectState, MediaDuplexState, ReceiveLinkSpeed, TransmitLinkSpeed FROM MSFT_NetAdapter");
        var countersRead = reads.Rows("adapters.statistics", WmiNetworkSource.StandardCimv2, WmiNetworkSource.StatisticsSql);
        var speedRead = reads.Rows("adapters.speed_duplex", WmiNetworkSource.StandardCimv2, WmiNicHardwareSource.SpeedDuplexSql);
        var configRead = reads.Rows("adapters.ip_configuration", Cimv2,
            "SELECT SettingID, IPAddress, DefaultIPGateway, DNSServerSearchOrder, DHCPEnabled FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = TRUE");
        var win32Read = reads.Rows("adapters.connection", Cimv2,
            "SELECT GUID, Manufacturer, MACAddress, NetEnabled, NetConnectionID, NetConnectionStatus, Speed FROM Win32_NetworkAdapter");
        var devicesRead = reads.List("network_devices", Cimv2, DeviceSelect + " WHERE PNPClass = 'Net'", Device);
        var resourcesRead = reads.Rows("device_resources", Cimv2, WmiNicHardwareSource.ResourcesSql);

        var counters = ByKey(await countersRead.ConfigureAwait(false), "Name");
        var speeds = ByKey(await speedRead.ConfigureAwait(false), "Name");
        var configs = ByKey(await configRead.ConfigureAwait(false), "SettingID");
        var win32 = await win32Read.ConfigureAwait(false);
        var byGuid = ByKey(win32, "GUID");
        var byConnection = ByKey(win32, "NetConnectionID");
        var devices = await devicesRead.ConfigureAwait(false);
        var interrupts = WmiNicHardwareSource.Interrupts(await resourcesRead.ConfigureAwait(false) ?? []);

        var snapshot = DomainSnapshotBuilders.BuildNetworkAdapters(
            adapters: (await adaptersRead.ConfigureAwait(false) ?? []).Select(r => Adapter(r,
                byGuid.GetValueOrDefault(r.Str("DeviceID")) ?? byConnection.GetValueOrDefault(r.Str("Name")),
                configs.GetValueOrDefault(r.Str("DeviceID")), counters.GetValueOrDefault(r.Str("Name")), speeds.GetValueOrDefault(r.Str("Name")))),
            problemDevices: devices.Where(d => d.ConfigManagerErrorCode != 0),
            // Every device's interrupts: without them the app couldn't tell "this card has none" from "none were read".
            deviceResources: interrupts.SelectMany(device => device.Value.Select(irq => new NicResourceEntry
            {
                DeviceId = device.Key,
                ResourceType = NicResourceKind.Irq,
                ResourceName = irq.ToString(CultureInfo.InvariantCulture),
            })),
            problems: reads.Problems);
        snapshot.NetworkDevices.Add(devices);
        return snapshot;
    }

    public Task<CrashInfoSnapshot> ReadCrashInfoAsync(CancellationToken ct) => Task.Run(() =>
    {
        var reads = new Reads(wmi, ct);
        var windows = windowsFolder ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(windows)) throw new InvalidOperationException("The Windows folder couldn't be found.");

        T? Try<T>(string field, Func<T?> read) where T : class
        {
            try { return read(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                reads.Problem(field, ex.Message);
                return null;
            }
        }
        static List<CrashDumpFileInfo> Dumps(string folder, SearchOption depth) => Directory.Exists(folder)
            ? new DirectoryInfo(folder).EnumerateFiles("*.dmp", depth).Select(Dump).ToList() : [];

        var live = Path.Combine(windows, "LiveKernelReports");
        var memory = new FileInfo(Path.Combine(windows, "MEMORY.DMP"));
        return DomainSnapshotBuilders.BuildCrashInfo(
            minidumps: Try("minidumps", () => Dumps(Path.Combine(windows, "Minidump"), SearchOption.TopDirectoryOnly)),
            memoryDump: Try("memory_dump", () => memory.Exists ? Dump(memory) : null),
            liveKernelReports: Try("live_kernel_reports", () => Dumps(live, SearchOption.AllDirectories)),
            liveKernelFolders: Try("live_kernel_folders", () => Directory.Exists(live) ? new DirectoryInfo(live).EnumerateDirectories().Select(d => d.Name).ToList() : []),
            problems: reads.Problems);
    }, ct);

    public async Task<BatteryInfoSnapshot> ReadBatteryInfoAsync(CancellationToken ct)
    {
        var reads = new Reads(wmi, ct);
        // A PC without a battery answers "Not supported" to the battery driver's classes, and so does a battery that lacks one of them.
        Task<IReadOnlyList<WmiRow>?> Driver(string field, string sql) => reads.Rows(field, BatteryReader.WmiNamespace, sql, BatteryReader.IsNoBattery);

        var listed = Driver("batteries",
            "SELECT InstanceName, Capabilities, Chemistry, DesignedCapacity, DeviceName, ManufactureName, SerialNumber, ManufactureDate FROM BatteryStaticData");
        var full = Driver("batteries.full_charge", BatteryReader.FullChargeSql);
        var cycles = Driver("batteries.cycle_count", BatteryReader.CycleCountSql);
        var status = Driver("batteries.status",
            "SELECT InstanceName, PowerOnline, Charging, Discharging, RemainingCapacity, DischargeRate, ChargeRate, Voltage, Critical FROM BatteryStatus");
        var temperature = Driver("batteries.temperature", BatteryReader.TemperatureSql);
        var windows = reads.Rows("batteries.windows", Cimv2, "SELECT DeviceID, Name, DesignVoltage, EstimatedChargeRemaining, Status FROM Win32_Battery");
        var plan = reads.Rows("active_power_plan_name", WmiBatteryPowerSource.PowerPlanNamespace, "SELECT InstanceID, ElementName FROM Win32_PowerPlan WHERE IsActive = TRUE");
        var performance = reads.Rows("processor_perf_percent", Cimv2, BatteryReader.ProcessorPerformanceSql);
        var chargers = reads.List("ac_adapter_devices", Cimv2, DeviceSelect + Where(ChargerCheck.AdapterSql), Device);
        var usbC = reads.List("usb_c_power_devices", Cimv2, DeviceSelect + Where(ChargerCheck.UsbCSql), Device);

        var maker = await MakerAsync(ct).ConfigureAwait(false);
        var hp = maker == "HP" ? reads.List("hp_battery_settings", HpBatteryCharge.Namespace, HpBatteryCharge.ReadSql, HpAttribute) : Task.FromResult(new List<BiosAttribute>());
        var lenovo = maker == "Lenovo" ? await Driver("batteries.health_hint", BatteryReader.LenovoSql).ConfigureAwait(false) : null;

        var driverRows = await listed.ConfigureAwait(false) ?? [];
        var windowsRows = await windows.ConfigureAwait(false) ?? [];
        var fullRows = await full.ConfigureAwait(false);
        var cycleRows = await cycles.ConfigureAwait(false);
        var statusRows = await status.ConfigureAwait(false);
        var temperatureRows = await temperature.ConfigureAwait(false);
        // Win32_Battery has no instance name: matched by position, and so only when both list the same number of batteries.
        var paired = windowsRows.Count == driverRows.Count;
        var batteries = driverRows.Select((r, i) =>
        {
            var name = r.Str("InstanceName");
            var unit = Battery(r, BatteryReader.Match(fullRows, name), BatteryReader.Match(cycleRows, name), BatteryReader.Match(statusRows, name),
                BatteryReader.Match(temperatureRows, name), lenovo);
            if (paired) AddWindows(unit, windowsRows[i]);
            return unit;
        }).ToList();
        if (!paired) batteries.AddRange(windowsRows.Select(r => { var unit = new BatteryUnit { Name = r.Str("Name") }; AddWindows(unit, r); return unit; }));

        var online = (statusRows ?? []).Select(r => r.Bool("PowerOnline")).OfType<bool>().ToList();
        var activePlan = (await plan.ConfigureAwait(false))?.FirstOrDefault();
        var speed = (await performance.ConfigureAwait(false))?.FirstOrDefault();
        var hpSettings = await hp.ConfigureAwait(false);
        var chargerDevices = await chargers.ConfigureAwait(false);
        var usbCDevices = await usbC.ConfigureAwait(false);
        var snapshot = DomainSnapshotBuilders.BuildBatteryInfo(
            batteries: batteries,
            acOnline: online.Count > 0 ? online.Contains(true) : null,
            activePowerPlanGuid: activePlan is null ? null : PlanGuid(activePlan.Str("InstanceID")),
            activePowerPlanName: activePlan?.Str("ElementName"),
            processorPerfPercent: Int(speed, "PercentPerformanceLimit"),
            hpBatterySettings: hpSettings,
            acAdapterDevices: chargerDevices,
            usbCPowerDevices: usbCDevices,
            problems: reads.Problems);
        if (Int(speed, "PercentofMaximumFrequency") is { } frequency) snapshot.ProcessorMaxFrequencyPercent = frequency;
        return snapshot;
    }

    public async Task<SecurityPostureSnapshot> ReadSecurityPostureAsync(CancellationToken ct)
    {
        var reads = new Reads(wmi, ct);
        var antivirus = reads.List("antivirus_products", WmiSecurityEssentialsSource.SecurityCenterNamespace, "SELECT displayName, productState FROM AntiVirusProduct",
            r => ContractValues.ToAntivirusProduct(r.Str("displayName"), r.Long("productState")));
        var volumes = reads.List("encrypted_volumes", WmiSecurityEssentialsSource.BitLockerNamespace, WmiSecurityEssentialsSource.EncryptionSql, r =>
        {
            var volume = new VolumeEncryptionStatus { MountPoint = r.Str("DriveLetter") };
            if (Int(r, "ProtectionStatus") is { } protection)
            {
                volume.ProtectionStatus = protection;
                if (protection is 0 or 1) volume.Protected = protection == 1;
            }
            if (Int(r, "ConversionStatus") is { } conversion) volume.ConversionStatus = conversion;
            if (r.Bool("IsVolumeInitializedForProtection") is { } initialized) volume.InitializedForProtection = initialized;
            return volume;
        });
        var status = reads.Rows("defender", WmiSecurityEssentialsSource.DefenderNamespace, WmiSecurityEssentialsSource.DefenderStatusSql);
        var preferences = reads.Rows("defender.preferences", WmiSecurityEssentialsSource.DefenderNamespace, WmiSecurityEssentialsSource.DefenderPreferenceSql);
        var firewall = reads.Rows("firewall_profiles", WmiSecurityEssentialsSource.FirewallNamespace, WmiSecurityEssentialsSource.FirewallSql);
        var disks = LogicalDisks(reads);

        var snapshot = DomainSnapshotBuilders.BuildSecurityPosture(
            systemDrive: Environment.GetEnvironmentVariable("SystemDrive") ?? "C:",
            defender: Defender((await status.ConfigureAwait(false))?.FirstOrDefault(), (await preferences.ConfigureAwait(false))?.FirstOrDefault()),
            antivirusProducts: await antivirus.ConfigureAwait(false),
            encryptedVolumes: await volumes.ConfigureAwait(false),
            firewallProfiles: WmiSecurityEssentialsSource.Firewall(await firewall.ConfigureAwait(false))
                .Select(p => new FirewallProfileStatus { Profile = ContractValues.ToFirewallProfile(p.Key), Enabled = p.Value })
                .Where(p => p.Profile != FirewallProfileKind.Unspecified));
        snapshot.LogicalDisks.Add(await disks.ConfigureAwait(false));
        return WithProblems(snapshot, reads.Problems);
    }

    public async Task<BiosSettingsSnapshot> ReadBiosSettingsAsync(CancellationToken ct)
    {
        var reads = new Reads(wmi, ct);
        var maker = await MakerAsync(ct).ConfigureAwait(false);
        var attributes = maker switch
        {
            "HP" => await reads.List("attributes", UsbFirmwarePorts.HpNamespace, "SELECT Name, CurrentValue, PossibleValues FROM HP_BIOSEnumeration", HpAttribute).ConfigureAwait(false),
            "Lenovo" => (await reads.Rows("attributes", UsbFirmwarePorts.LenovoNamespace, UsbFirmwarePorts.LenovoSql).ConfigureAwait(false) ?? [])
                .Select(r => UsbFirmwarePorts.Lenovo(r.Str("CurrentSetting"))).OfType<UsbFirmwareSetting>()
                .Select(s => new BiosAttribute { Name = s.Name, CurrentValue = s.Value }).ToList(),
            "Dell" => await reads.List("attributes", UsbFirmwarePorts.DellNamespace,
                "SELECT AttributeName, DisplayName, CurrentValue, PossibleValue FROM EnumerationAttribute", r => Attribute(r, "AttributeName", "PossibleValue", r.Str("DisplayName"))).ConfigureAwait(false),
            _ => [],
        };
        return DomainSnapshotBuilders.BuildBiosSettings(vendor: ContractValues.ToBiosVendor(maker), attributes: attributes, problems: reads.Problems);
    }

    public async Task<RestorePointsResponse> ListRestorePointsAsync(CancellationToken ct)
    {
        var reads = new Reads(wmi, ct);
        var points = await reads.List("restore_points", @"root\default", "SELECT SequenceNumber, Description, CreationTime, RestorePointType FROM SystemRestore", r =>
        {
            var info = new RestorePointInfo
            {
                SequenceNumber = Int(r, "SequenceNumber") ?? 0,
                Description = r.Str("Description"),
                CreatedAt = Date(r, "CreationTime"),
            };
            if (Int(r, "RestorePointType") is { } kind) info.RestorePointType = kind;
            return info;
        }).ConfigureAwait(false);
        return DomainSnapshotBuilders.BuildRestorePoints(restorePoints: points, problems: reads.Problems);
    }

    /// <summary>The tasks that start at sign-in or with Windows (Task Scheduler, through <see cref="StartupTaskList"/>).</summary>
    public async Task<StartupTasksResponse> ReadStartupTasksAsync(CancellationToken ct)
    {
        var reads = new Reads(wmi, ct);
        var tasks = await reads.List("tasks", StartupTaskList.Namespace, StartupTaskList.Query, StartupTaskList.FromRow).ConfigureAwait(false);
        var response = new StartupTasksResponse { Ok = reads.Problems.Count == 0 };
        response.Problems.AddRange(reads.Problems);
        response.Tasks.AddRange(tasks.Select(t => new StartupTaskInfo
        {
            Path = t.Path, Author = t.Author, Command = t.Command, Enabled = t.Enabled, AtSignIn = t.AtSignIn, AtBoot = t.AtBoot,
        }));
        return response;
    }

    // ---- One row each ----

    private const string DeviceSelect = "SELECT Name, DeviceID, PNPClass, Description, Manufacturer, Status, ConfigManagerErrorCode, HardwareID FROM Win32_PnPEntity";

    private static string Where(string sql) => sql[sql.IndexOf(" WHERE ", StringComparison.Ordinal)..];

    /// <summary>HP, Lenovo or Dell; null for other makers (their BIOS settings can't be read).</summary>
    private async Task<string?> MakerAsync(CancellationToken ct)
    {
        if (_makerKnown) return _cachedMaker;
        var answer = await wmi.QueryAsync(Cimv2, "SELECT Manufacturer FROM Win32_ComputerSystem", ct).ConfigureAwait(false);
        if (answer.Rows is null) return null;
        var maker = UsbFirmwarePorts.Maker(answer.Rows.FirstOrDefault()?.Str("Manufacturer"));
        _cachedMaker = maker;
        _makerKnown = true;
        return maker;
    }

    private static Task<List<LogicalDiskInfo>> LogicalDisks(Reads reads) =>
        reads.List("logical_disks", Cimv2, "SELECT DeviceID, VolumeName, FileSystem, Size, FreeSpace, DriveType FROM Win32_LogicalDisk", r =>
        {
            var disk = new LogicalDiskInfo
            {
                DeviceId = r.Str("DeviceID"),
                VolumeName = r.Str("VolumeName"),
                FileSystem = r.Str("FileSystem"),
                Kind = ContractValues.ToVolumeKind(Int(r, "DriveType")),
            };
            if (r.Long("Size") is { } size) disk.SizeBytes = size;
            if (r.Long("FreeSpace") is { } free) disk.FreeSpaceBytes = free;
            return disk;
        });

    private static ComputerSystemInfo Computer(WmiRow r)
    {
        var info = new ComputerSystemInfo
        {
            Name = r.Str("Name"),
            DnsHostName = r.Str("DNSHostName"),
            Manufacturer = r.Str("Manufacturer"),
            Model = r.Str("Model"),
            Domain = r.Str("Domain"),
            SystemFamily = r.Str("SystemFamily"),
            SystemSku = r.Str("SystemSKUNumber"),
        };
        if (r.Long("TotalPhysicalMemory") is { } memory) info.TotalPhysicalMemoryBytes = memory;
        return info;
    }

    private static BiosInfo Bios(WmiRow r)
    {
        var info = new BiosInfo
        {
            Manufacturer = r.Str("Manufacturer"),
            Version = r.Str("Version"),
            ReleaseDate = Day(r, "ReleaseDate"),
            SerialNumber = r.Str("SerialNumber"),
            SmbiosBiosVersion = r.Str("SMBIOSBIOSVersion"),
        };
        if (Int(r, "SystemBiosMajorVersion") is { } major) info.SystemBiosMajor = major;
        if (Int(r, "SystemBiosMinorVersion") is { } minor) info.SystemBiosMinor = minor;
        return info;
    }

    private static CpuInfo Cpu(WmiRow r)
    {
        var info = new CpuInfo { DeviceId = r.Str("DeviceID"), Name = r.Str("Name"), Manufacturer = r.Str("Manufacturer"), Socket = r.Str("SocketDesignation") };
        if (Int(r, "ProcessorType") is { } processorType) info.ProcessorType = processorType;
        if (Int(r, "NumberOfCores") is { } cores) info.Cores = cores;
        if (Int(r, "NumberOfLogicalProcessors") is { } logical) info.LogicalProcessors = logical;
        if (Int(r, "MaxClockSpeed") is { } max) info.MaxClockMhz = max;
        if (Int(r, "CurrentClockSpeed") is { } current) info.CurrentClockMhz = current;
        if (Int(r, "LoadPercentage") is { } load) info.LoadPercent = load;
        if (Int(r, "AddressWidth") is { } width) info.AddressWidth = width;
        info.Architecture = ContractValues.ToCpuArchitecture(Int(r, "Architecture"));
        return info;
    }

    private static MemoryModuleInfo MemoryModule(WmiRow r)
    {
        var info = new MemoryModuleInfo
        {
            Manufacturer = r.Str("Manufacturer"),
            PartNumber = r.Str("PartNumber"),
            SerialNumber = r.Str("SerialNumber"),
            Locator = r.Str("DeviceLocator"),
            BankLabel = r.Str("BankLabel"),
        };
        if (r.Long("Capacity") is { } capacity) info.CapacityBytes = capacity;
        if (Int(r, "Speed") is { } speed) info.SpeedMhz = speed;
        if (Int(r, "ConfiguredClockSpeed") is { } configured) info.ConfiguredClockSpeedMhz = configured;
        if (Int(r, "FormFactor") is { } form) info.FormFactor = form;
        if (Int(r, "SMBIOSMemoryType") is { } type) info.SmbiosMemoryType = type;
        return info;
    }

    private static DiskDriveInfo DiskDrive(WmiRow r)
    {
        var info = new DiskDriveInfo
        {
            DeviceId = r.Str("DeviceID"),
            Name = r.Str("Name"),
            Manufacturer = r.Str("Manufacturer"),
            Description = r.Str("Description"),
            Model = r.Str("Model"),
            SerialNumber = r.Str("SerialNumber"),
            InterfaceType = r.Str("InterfaceType"),
            MediaType = r.Str("MediaType"),
            Status = r.Str("Status"),
        };
        if (Int(r, "Index") is { } index) info.Index = index;
        if (Int(r, "Partitions") is { } partitions) info.Partitions = partitions;
        if (r.Long("Size") is { } size) info.SizeBytes = size;
        return info;
    }

    private static GpuInfo Gpu(WmiRow r)
    {
        var info = new GpuInfo
        {
            Name = r.Str("Name"),
            AdapterCompatibility = r.Str("AdapterCompatibility"),
            VideoProcessor = r.Str("VideoProcessor"),
            VideoModeDescription = r.Str("VideoModeDescription"),
            DriverVersion = r.Str("DriverVersion"),
            DriverDate = Day(r, "DriverDate"),
            Status = r.Str("Status"),
            PnpDeviceId = r.Str("PNPDeviceID"),
        };
        if (r.Long("AdapterRAM") is { } memory) info.AdapterRamBytes = memory;
        return info;
    }

    private static NetworkAdapterInventoryInfo InventoryAdapter(WmiRow r)
    {
        var info = new NetworkAdapterInventoryInfo
        {
            Name = r.Str("Name"),
            Description = r.Str("Description"),
            Manufacturer = r.Str("Manufacturer"),
            AdapterType = r.Str("AdapterType"),
            MacAddress = r.Str("MACAddress"),
            NetConnectionId = r.Str("NetConnectionID"),
        };
        if (r.Bool("PhysicalAdapter") is { } physical) info.PhysicalAdapter = physical;
        if (r.Bool("NetEnabled") is { } enabled) info.NetEnabled = enabled;
        info.ConnectionState = ContractValues.ToConnectionState(Int(r, "NetConnectionStatus"));
        if (r.Long("Speed") is { } speed) info.SpeedBps = speed;
        return info;
    }

    private static SystemServiceInfo Service(WmiRow r)
    {
        var info = new SystemServiceInfo
        {
            Name = r.Str("Name"),
            DisplayName = r.Str("DisplayName"),
            State = r.Str("State"),
            StartMode = r.Str("StartMode"),
            StartName = r.Str("StartName"),
            Description = r.Str("Description"),
            PathName = r.Str("PathName"),
        };
        if (r.Long("ExitCode") is { } code) info.ExitCode = unchecked((int)code); // a DWORD, often an HRESULT
        if (Int(r, "ProcessId") is { } pid) info.ProcessId = pid;
        return info;
    }

    private static DeviceDriverEntry Device(WmiRow r)
    {
        var device = new DeviceDriverEntry
        {
            DeviceName = r.Str("Name"),
            DeviceId = r.Str("DeviceID"),
            DeviceClass = r.Str("PNPClass"),
            Description = r.Str("Description"),
            Manufacturer = r.Str("Manufacturer"),
            Status = r.Str("Status"),
        };
        if (Int(r, "ConfigManagerErrorCode") is { } code) device.ConfigManagerErrorCode = code;
        device.HardwareIds.Add(Texts(r, "HardwareID"));
        return device;
    }

    private static DeviceDriverEntry SignedDriver(WmiRow r)
    {
        var driver = new DeviceDriverEntry
        {
            DeviceName = r.Str("DeviceName"),
            DeviceId = r.Str("DeviceID"),
            DeviceClass = r.Str("DeviceClass"),
            Description = r.Str("Description"),
            InfName = r.Str("InfName"),
            Manufacturer = r.Str("Manufacturer"),
            DriverProvider = r.Str("DriverProviderName"),
            DriverVersion = r.Str("DriverVersion"),
            DriverDate = Day(r, "DriverDate"),
        };
        if (r.Bool("IsSigned") is { } isSigned) driver.IsSigned = isSigned;
        driver.HardwareIds.Add(Texts(r, "HardWareID"));
        return driver;
    }

    private static ProcessUsageEntry Process(WmiRow r) => new()
    {
        Pid = Int(r, "ProcessId") ?? 0,
        ParentPid = Int(r, "ParentProcessId") ?? 0,
        Name = r.Str("Name"),
        StartedAt = Date(r, "CreationDate"),
        WorkingSetBytes = r.Long("WorkingSetSize") ?? 0,
        PrivatePageBytes = r.Long("PrivatePageCount") ?? 0,
        UserModeTime100Ns = Count(r, "UserModeTime") ?? 0,
        KernelModeTime100Ns = Count(r, "KernelModeTime") ?? 0,
        ReadBytes = Count(r, "ReadTransferCount") ?? 0,
        WriteBytes = Count(r, "WriteTransferCount") ?? 0,
        HandleCount = Int(r, "HandleCount") ?? 0,
        ThreadCount = Int(r, "ThreadCount") ?? 0,
    };

    private static NetworkAdapterInfo Adapter(WmiRow r, WmiRow? win32, WmiRow? config, WmiRow? counters, WmiRow? speed)
    {
        var hardware = WmiNicHardwareSource.Adapter(r);
        var info = new NetworkAdapterInfo
        {
            Name = hardware.Name,
            InterfaceAlias = hardware.Name,
            Description = hardware.Description,
            InterfaceGuid = r.Str("DeviceID"),
            PnpDeviceId = hardware.PnpDeviceId,
            MacAddress = hardware.CurrentAddress.Length > 0 ? hardware.CurrentAddress : win32?.Str("MACAddress") ?? "",
            PermanentAddress = hardware.PermanentAddress,
            Manufacturer = win32?.Str("Manufacturer") ?? "",
            Connected = r.Long("InterfaceOperationalStatus") == 1,
            Hidden = r.Bool("Hidden") == true,
            Virtual = r.Bool("Virtual") == true,
            Medium = hardware.Medium switch { NicMedium.Ethernet => NetworkMedium.Ethernet, NicMedium.WiFi => NetworkMedium.Wifi, _ => NetworkMedium.Other },
        };
        if (r.Bool("HardwareInterface") is { } physical) info.PhysicalAdapter = physical;
        if (win32?.Bool("NetEnabled") is { } enabled) info.NetEnabled = enabled;
        info.ConnectionState = ContractValues.ToConnectionState(Int(win32, "NetConnectionStatus"));
        if (hardware.Connected is { } media) info.MediaConnected = media;
        if (hardware.FullDuplex is { } full) info.FullDuplex = full;
        if (hardware.ReceiveBps is { } receive) info.ReceiveLinkSpeedBps = receive;
        if (hardware.TransmitBps is { } transmit) info.TransmitLinkSpeedBps = transmit;
        if (NetworkAdapter.Positive(win32?.Long("Speed")) is { } link) info.LinkSpeedBps = link;

        if (config is not null)
        {
            if (config.Bool("DHCPEnabled") is { } dhcp) info.DhcpEnabled = dhcp;
            info.IpAddresses.Add(Texts(config, "IPAddress"));
            info.Gateways.Add(Texts(config, "DefaultIPGateway"));
            info.DnsServers.Add(Texts(config, "DNSServerSearchOrder"));
        }
        if (counters is not null)
        {
            var all = WmiNetworkSource.WithCounters(WmiNetworkSource.Adapter(r), counters);
            if (all.PacketsIn is { } packetsIn) info.ReceivedPackets = (ulong)packetsIn;
            if (all.PacketsOut is { } packetsOut) info.SentPackets = (ulong)packetsOut;
            if (all.ErrorsIn is { } errorsIn) info.ReceiveErrors = (ulong)errorsIn;
            if (all.ErrorsOut is { } errorsOut) info.TransmitErrors = (ulong)errorsOut;
            if (all.DropsIn is { } dropsIn) info.ReceiveDiscards = (ulong)dropsIn;
            if (all.DropsOut is { } dropsOut) info.TransmitDiscards = (ulong)dropsOut;
        }
        if (speed is not null)
        {
            var setting = WmiNicHardwareSource.Speed(speed);
            info.SpeedDuplex = setting.DisplayValue;
            info.SpeedDuplexRegistryValue = setting.Value;
            info.SpeedDuplexChoices.Add(setting.ValidValues.Select((value, i) =>
                new SpeedDuplexChoice { RegistryValue = value, DisplayValue = i < setting.ValidDisplayValues.Count ? setting.ValidDisplayValues[i] : "" }));
        }
        return info;
    }

    private static BatteryUnit Battery(WmiRow r, WmiRow? full, WmiRow? cycles, WmiRow? status, WmiRow? temperature, IReadOnlyList<WmiRow>? lenovo)
    {
        var name = r.Str("InstanceName");
        var unit = new BatteryUnit
        {
            InstanceName = name,
            Name = r.Str("DeviceName"),
            Manufacturer = r.Str("ManufactureName"),
            SerialNumber = r.Str("SerialNumber"),
            Chemistry = BatteryReader.Chemistry(r.Long("Chemistry")),
            ManufactureDate = Day(r, "ManufactureDate"),
        };
        if (r.Long("Capabilities") is >= 0 and <= uint.MaxValue and var capabilities) unit.Capabilities = (uint)capabilities;
        if (BatteryReader.Capacity(r.Long("DesignedCapacity")) is { } design) unit.DesignCapacityMwh = (int)design;
        var fullCharge = full?.Long("FullChargedCapacity");
        if (fullCharge is { } reported) unit.ReportedFullCharge = reported;
        if (BatteryReader.Capacity(fullCharge) is { } usable) unit.FullChargeCapacityMwh = (int)usable;
        if (Int(cycles, "CycleCount") is { } count) unit.CycleCount = count;
        // Tenths of a kelvin. Not rounded, so the app sees the battery's own reading.
        if (temperature?.Long("Temperature") is > 0 and var kelvins) unit.TemperatureC = kelvins / 10.0 - 273.15;
        if (status is not null)
        {
            if (status.Bool("PowerOnline") is { } online) unit.PowerOnline = online;
            if (status.Bool("Charging") is { } charging) unit.Charging = charging;
            if (status.Bool("Discharging") is { } discharging) unit.Discharging = discharging;
            if (status.Bool("Critical") is { } critical) unit.Critical = critical;
            if (BatteryReader.Capacity(status.Long("RemainingCapacity")) is { } remaining)
            {
                unit.RemainingCapacityMwh = (int)remaining;
                if (unit.HasFullChargeCapacityMwh) unit.ChargePercent = (int)Math.Round(Math.Clamp(remaining * 100.0 / unit.FullChargeCapacityMwh, 0, 100));
            }
            if (BatteryReader.RateMw(status.Long("ChargeRate")) is { } charge) unit.ChargeRateMw = charge;
            if (BatteryReader.RateMw(status.Long("DischargeRate")) is { } discharge) unit.DischargeRateMw = discharge;
            if (BatteryReader.Millivolts(status.Long("Voltage")) is { } voltage) unit.VoltageMv = voltage;
        }
        if (lenovo is not null)
        {
            var mine = lenovo.Where(l => l.Str("InstanceName").Equals(name, StringComparison.OrdinalIgnoreCase)).ToList();
            var hint = string.Join('\n', (mine.Count > 0 ? mine : lenovo).Select(l => l.Str("CurrentSetting")).Where(s => s.Length > 0));
            if (hint.Length > 0) unit.HealthHint = hint;
        }
        return unit;
    }

    private static void AddWindows(BatteryUnit unit, WmiRow r)
    {
        unit.WindowsDeviceId = r.Str("DeviceID");
        unit.WindowsStatus = r.Str("Status");
        if (Int(r, "EstimatedChargeRemaining") is { } percent) unit.WindowsChargePercent = percent;
        if (Int(r, "DesignVoltage") is { } voltage) unit.DesignVoltageMv = voltage;
    }

    /// <summary>"Microsoft:PowerPlan\{381b4222-…}" as the plan's GUID.</summary>
    private static string PlanGuid(string instanceId)
    {
        var open = instanceId.IndexOf('{');
        var close = instanceId.IndexOf('}');
        return open >= 0 && close > open ? instanceId[(open + 1)..close] : instanceId;
    }

    private static DefenderStatus? Defender(WmiRow? status, WmiRow? preferences)
    {
        if (status is null && preferences is null) return null;
        var defender = new DefenderStatus { RunningMode = status?.Str("AMRunningMode") ?? "", On = status?.Bool("RealTimeProtectionEnabled") == true };
        if (status?.Bool("RealTimeProtectionEnabled") is { } realTime) defender.RealTimeProtection = realTime;
        if (status?.Bool("IsTamperProtected") is { } tamper) defender.TamperProtected = tamper;
        if (preferences is null) return defender;
        defender.PuaProtection = ContractValues.ToDefenderMode(Int(preferences, "PUAProtection"));
        defender.NetworkProtection = ContractValues.ToDefenderMode(Int(preferences, "EnableNetworkProtection"));
        defender.CloudProtection = ContractValues.ToCloudProtection(Int(preferences, "MAPSReporting"));
        defender.AsrRules.Add(WmiSecurityEssentialsSource.Asr(preferences).Select(rule => new AsrRule { Id = rule.Key, Mode = ContractValues.ToDefenderMode(rule.Value) }));
        return defender;
    }

    private static BiosAttribute HpAttribute(WmiRow r) => Attribute(r, "Name", "PossibleValues");

    private static BiosAttribute Attribute(WmiRow r, string name, string possible, string displayName = "")
    {
        var attribute = new BiosAttribute { Name = r.Str(name), DisplayName = displayName, CurrentValue = Texts(r, "CurrentValue").FirstOrDefault() ?? "" };
        attribute.PossibleValues.Add(Texts(r, possible));
        return attribute;
    }

    private static CrashDumpFileInfo Dump(FileInfo file) => new()
    {
        Name = file.Name,
        Folder = file.DirectoryName ?? "",
        SizeBytes = file.Length,
        LastModifiedAt = DomainSnapshotBuilders.ToTimestamp(new DateTimeOffset(file.LastWriteTimeUtc, TimeSpan.Zero)),
    };

    private static SecurityPostureSnapshot WithProblems(SecurityPostureSnapshot snapshot, IReadOnlyList<ReadProblem> problems)
    {
        if (problems.Count == 0) return snapshot;
        snapshot.Problems.Add(problems);
        snapshot.Ok = false;
        snapshot.Error = DomainSnapshotBuilders.SummarizeProblems(problems);
        return snapshot;
    }

    // ---- Values ----

    private static Dictionary<string, WmiRow> ByKey(IReadOnlyList<WmiRow>? rows, string property)
    {
        var map = new Dictionary<string, WmiRow>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in rows ?? [])
            if (row.Str(property) is { Length: > 0 } key) map.TryAdd(key, row);
        return map;
    }

    /// <summary>A whole number that fits the contract's int32; null when missing or one of WMI's out-of-range "unknown" values.</summary>
    private static int? Int(WmiRow? r, string name) => r?.Long(name) is >= int.MinValue and <= int.MaxValue and var value ? (int)value : null;

    private static ulong? Count(WmiRow r, string name) => r.Long(name) is >= 0 and var value ? (ulong)value : null;

    private static Google.Protobuf.WellKnownTypes.Timestamp? Date(WmiRow r, string name) => DomainSnapshotBuilders.ToTimestamp(CimDateTime.Parse(r.Str(name)));

    private static CalendarDate? Day(WmiRow r, string name) => ContractValues.ToCalendarDate(CimDates.Parse(r.Str(name)));

    private static IEnumerable<int> Numbers(WmiRow r, string name) => Items(r, name).Where(v => v.ValueKind == JsonValueKind.Number).Select(v => v.TryGetInt32(out var n) ? n : 0);

    /// <summary>A list of text; one text is a list of one.</summary>
    private static IEnumerable<string> Texts(WmiRow r, string name) => Items(r, name).Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()!.Trim());

    private static IEnumerable<JsonElement> Items(WmiRow r, string name) =>
        !r.Values.TryGetValue(name, out var value) ? [] : value.ValueKind == JsonValueKind.Array ? value.EnumerateArray() : [value];
}
