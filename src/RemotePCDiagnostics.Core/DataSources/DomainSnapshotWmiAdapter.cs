using System.Globalization;
using System.Text.Json;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Battery;
using RemotePCDiagnostics.Core.Platform;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.DataSources;

/// <summary>
/// Implements <see cref="IWmiSource"/> over the transport-neutral <see cref="IAgentDomainReadSource"/>, so checks written against WMI rows
/// work over the Agent's OS-neutral snapshots. No WQL or namespace crosses the wire: the query is read here (<see cref="WqlQuery"/>), and its
/// WHERE clause is applied to the snapshot's rows. A query the snapshots can't answer in full fails with the reason: it never answers with
/// rows the query didn't ask for, or leaves out a property without saying so.
/// </summary>
/// <param name="readDrives">Where the drives come from; the Agent's own drive read when <paramref name="domainReads"/> is the Agent's bridge.</param>
public sealed class DomainSnapshotWmiAdapter(
    IAgentDomainReadSource domainReads,
    Func<CancellationToken, Task<IReadOnlyList<DriveHealth>?>>? readDrives = null,
    TimeProvider? clock = null) : IWmiSource
{
    // Per-domain reuse windows measured from snapshot completion: slow/semi-static domains span a multi-check sweep
    // (avoiding duplicate Win32_PnPSignedDriver / Win32_QuickFixEngineering reads across checks and vendor catalog scans),
    // while live metrics refresh quickly. A read that failed is never kept, and one with a field that
    // couldn't be read is kept only as long as one check's questions take.
    private static readonly TimeSpan ReuseSlow = TimeSpan.FromSeconds(20);
    private static readonly TimeSpan ReuseMedium = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan ReuseLive = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan ReusePartial = TimeSpan.FromSeconds(2);

    private readonly IAgentDomainReadSource _reads = domainReads ?? throw new ArgumentNullException(nameof(domainReads));
    private readonly Snapshot<HardwareInventoryData> _hardware = new(domainReads.ReadHardwareInventoryAsync, ReuseSlow, clock);
    private readonly Snapshot<DeviceDriversData> _drivers = new(domainReads.ReadDeviceDriversAsync, ReuseSlow, clock,
        // Longer than the Agent's own limit, so its answer (or its reason) comes first.
        SystemWmiSource.DriverListTimeout + TimeSpan.FromSeconds(15));
    private readonly Snapshot<ResourceUsageData> _usage = new(domainReads.ReadResourceUsageAsync, ReuseLive, clock);
    private readonly Snapshot<NetworkAdaptersData> _network = new(domainReads.ReadNetworkAdaptersAsync, ReuseMedium, clock);
    private readonly Snapshot<CrashInfoData> _crashes = new(domainReads.ReadCrashInfoAsync, ReuseSlow, clock);
    private readonly Snapshot<BatteryInfoData> _battery = new(domainReads.ReadBatteryInfoAsync, ReuseLive, clock);
    private readonly Snapshot<SecurityPostureData> _security = new(domainReads.ReadSecurityPostureAsync, ReuseMedium, clock);
    private readonly Snapshot<BiosSettingsData> _bios = new(domainReads.ReadBiosSettingsAsync, ReuseSlow, clock);
    private readonly Snapshot<RestorePointsData> _restorePoints = new(domainReads.ListRestorePointsAsync, ReuseSlow, clock);
    private readonly Snapshot<StartupTasksData> _startupTasks = new(domainReads.ReadStartupTasksAsync, ReuseMedium, clock);
    private readonly Snapshot<DriveRows> _drives = new(async ct =>
    {
        var read = readDrives ?? (domainReads is IElevatedCommandBridge agent ? agent.ReadDrivesAsync : null);
        var drives = read is null ? null : await read(ct).ConfigureAwait(false);
        return drives is null
            ? new DomainReadSnapshot<DriveRows>(false, null, [], (domainReads as IElevatedCommandBridge)?.LastCommandError ?? "The Agent couldn't read the drives.")
            : new DomainReadSnapshot<DriveRows>(true, new DriveRows(drives), []);
    }, ReuseMedium, clock);

    /// <summary>Clears cached domain snapshots so the next query reads fresh state (e.g. after a mutating fix).</summary>
    public void Invalidate()
    {
        _hardware.Invalidate();
        _drivers.Invalidate();
        _usage.Invalidate();
        _network.Invalidate();
        _crashes.Invalidate();
        _battery.Invalidate();
        _security.Invalidate();
        _bios.Invalidate();
        _restorePoints.Invalidate();
        _startupTasks.Invalidate();
        _drives.Invalidate();
    }

    private sealed record DriveRows(IReadOnlyList<DriveHealth> Drives);

    public async Task<WmiQueryResult> QueryAsync(string wmiNamespace, string wql, CancellationToken ct = default)
    {
        WmiQueryResult Fail(string error) => WmiQueryResult.Failed(wmiNamespace, wql, error);

        if (wql.StartsWith("ASSOCIATORS OF {MSFT_PhysicalDisk.", StringComparison.OrdinalIgnoreCase))
        {
            var counters = await From(_drives, "drives", d => CounterRows(d.Drives, wql), ct).ConfigureAwait(false);
            return counters.Rows is { } found ? new WmiQueryResult(wmiNamespace, wql, found) : Fail(counters.Error!);
        }
        if (WqlQuery.Parse(wql) is not { } query)
            return Fail("Unable to read the WMI query for domain snapshot dispatch.");

        var (rows, error) = await RowsAsync(query, ct).ConfigureAwait(false);
        if (rows is null) return Fail(error!);
        if (rows.Count > 0 && query.NamedProperties.FirstOrDefault(p => !rows[0].Values.ContainsKey(p)) is { } missing)
            return Fail($"The Agent's snapshot of {query.ClassName} doesn't include {missing}.");

        var matching = query.Where is { } where ? rows.Where(where.Matches) : rows;
        return new WmiQueryResult(wmiNamespace, wql, (query.Properties.Count == 0
            ? matching
            : matching.Select(r => new WmiRow(query.Properties.Distinct(StringComparer.OrdinalIgnoreCase).ToDictionary(p => p, p => r.Values[p])))).ToList());
    }

    private readonly record struct Answer(IReadOnlyList<WmiRow>? Rows, string? Error);

    private Task<Answer> RowsAsync(WqlQuery query, CancellationToken ct) => query.ClassName.ToLowerInvariant() switch
    {
        "win32_computersystem" => ComputerSystemAsync(query, ct),

        "win32_computersystemproduct" => From(_hardware, "product", d => d.Product is not { } p ? [] : [Row(
            ("Name", p.Name),
            ("Vendor", p.Vendor),
            ("IdentifyingNumber", p.IdentifyingNumber),
            ("SKUNumber", p.SkuNumber),
            ("Version", p.Version),
            ("UUID", p.Uuid))], ct),

        "win32_baseboard" => From(_hardware, "baseboard", d => d.Baseboard is not { } b ? [] : [Row(
            ("Manufacturer", b.Manufacturer),
            ("Product", b.Product),
            ("Version", b.Version),
            ("SerialNumber", b.SerialNumber))], ct),

        "win32_bios" => From(_hardware, "bios", d => d.Bios is not { } b ? [] : [Row(
            ("Manufacturer", b.Manufacturer),
            ("Version", b.Version),
            ("ReleaseDate", b.ReleaseDate),
            ("SerialNumber", b.SerialNumber),
            ("SMBIOSBIOSVersion", b.SmbiosBiosVersion),
            ("SystemBiosMajorVersion", b.SystemBiosMajor),
            ("SystemBiosMinorVersion", b.SystemBiosMinor))], ct),

        "win32_systemenclosure" => From(_hardware, "chassis_types", d => d.ChassisTypes.Count == 0 ? [] : [Row(
            ("ChassisTypes", d.ChassisTypes.ToArray()))], ct),

        "win32_processor" => From(_hardware, "cpus", d => d.Cpus.Select(c => Row(
            ("DeviceID", c.DeviceId),
            ("Name", c.Name),
            ("Manufacturer", c.Manufacturer),
            ("ProcessorType", c.ProcessorType),
            ("SocketDesignation", c.Socket),
            ("NumberOfCores", Known(c.Cores)),
            ("NumberOfLogicalProcessors", Known(c.LogicalProcessors)),
            ("MaxClockSpeed", Known(c.MaxClockMhz)),
            ("CurrentClockSpeed", c.CurrentClockMhz),
            ("LoadPercentage", c.LoadPercent),
            ("AddressWidth", c.AddressWidth),
            ("Architecture", c.Architecture))), ct),

        "win32_physicalmemory" => From(_hardware, "memory_modules", d => d.MemoryModules.Select(m => Row(
            ("Manufacturer", m.Manufacturer),
            ("PartNumber", m.PartNumber),
            ("SerialNumber", m.SerialNumber),
            ("DeviceLocator", m.Locator),
            ("BankLabel", m.BankLabel),
            ("Capacity", Known(m.CapacityBytes)),
            ("Speed", Known(m.SpeedMhz)),
            ("ConfiguredClockSpeed", m.ConfiguredClockSpeedMhz),
            ("FormFactor", m.FormFactor),
            ("SMBIOSMemoryType", m.SmbiosMemoryType))), ct),

        "win32_diskdrive" => From(_hardware, "disk_drives", d => d.DiskDrives.Select(dd => Row(
            ("DeviceID", dd.DeviceId),
            ("Name", dd.Name),
            ("Manufacturer", dd.Manufacturer),
            ("Description", dd.Description),
            ("Partitions", dd.Partitions),
            ("Model", dd.Model),
            ("SerialNumber", dd.SerialNumber),
            ("InterfaceType", dd.InterfaceType),
            ("MediaType", dd.MediaType),
            ("Size", dd.SizeBytes),
            ("Status", dd.Status),
            ("Index", dd.Index))), ct),

        "win32_logicaldisk" => SecurityOrInventoryAsync("logical_disks",
            d => d.LogicalDisks.Select(LogicalDiskRow), d => d.LogicalDisks.Select(LogicalDiskRow), ct),

        "win32_videocontroller" => From(_hardware, "gpus", d => d.Gpus.Select(g => Row(
            ("Name", g.Name),
            ("Caption", g.Name),
            ("AdapterCompatibility", g.AdapterCompatibility),
            ("VideoModeDescription", g.VideoModeDescription),
            ("DriverVersion", g.DriverVersion),
            ("DriverDate", g.DriverDate),
            ("AdapterRAM", g.AdapterRamBytes),
            ("VideoProcessor", g.VideoProcessor),
            ("Status", g.Status),
            ("PNPDeviceID", g.PnpDeviceId))), ct),

        "win32_networkadapter" => From(_hardware, "network_adapters", d => d.NetworkAdapters.Select(n => Row(
            ("DeviceID", null), // an index in WMI, which the contract leaves out: checks only name an adapter by it when it has no other name
            ("Name", n.Name),
            ("Description", n.Description),
            ("Manufacturer", n.Manufacturer),
            ("AdapterType", n.AdapterType),
            ("MACAddress", n.MacAddress),
            ("PhysicalAdapter", n.PhysicalAdapter),
            ("NetEnabled", n.NetEnabled),
            ("NetConnectionID", n.NetConnectionId),
            ("NetConnectionStatus", n.NetConnectionStatus),
            ("Speed", n.SpeedBps))), ct),

        "win32_operatingsystem" => OperatingSystemAsync(query, ct),

        "win32_quickfixengineering" => From(_hardware, "installed_updates", d => d.InstalledUpdates.Select(u => Row(
            ("HotFixID", u.HotFixId),
            ("Description", u.Description),
            ("InstalledOn", u.InstalledOn))), ct),

        "win32_service" => From(_hardware, "services", d => d.Services.Select(s => Row(
            ("Name", s.Name),
            ("DisplayName", s.DisplayName),
            ("State", s.State),
            ("StartMode", s.StartMode),
            ("StartName", s.StartName),
            ("Description", s.Description),
            ("PathName", s.PathName),
            ("ExitCode", s.ExitCode),
            ("ProcessId", s.ProcessId))), ct),

        "win32_pnpentity" => DevicesAsync(query, ct),

        "win32_pnpsigneddriver" => From(_drivers, "signed_drivers", d => d.SignedDrivers.Select(s => Row(
            ("DeviceName", s.DeviceName),
            ("Description", s.Description),
            ("DeviceID", s.DeviceId),
            ("HardWareID", s.HardwareIds.FirstOrDefault()), // one ID here, a list in Win32_PnPEntity
            ("DeviceClass", s.DeviceClass),
            ("InfName", s.InfName),
            ("Manufacturer", s.Manufacturer),
            ("DriverProviderName", s.DriverProvider),
            ("DriverVersion", s.DriverVersion),
            ("DriverDate", s.DriverDate),
            ("IsSigned", s.IsSigned))), ct),

        "win32_sounddevice" => From(_drivers, "sound_drivers", d => d.SoundDrivers.Select(DeviceRow), ct),

        "win32_pagefileusage" => From(_usage, "page_files", d => d.PageFiles.Select(p => Row(
            ("Name", p.Name),
            ("AllocatedBaseSize", p.AllocatedBaseBytes / (1024L * 1024L)),
            ("CurrentUsage", p.CurrentUsageBytes / (1024L * 1024L)),
            ("PeakUsage", p.PeakUsageBytes / (1024L * 1024L)))), ct),

        "win32_process" => From(_usage, "processes", d => d.Processes.Select(p => Row(
            ("ProcessId", p.Pid),
            ("ParentProcessId", p.ParentPid),
            ("Name", p.Name),
            ("CreationDate", CimDateTime.Format(p.StartedAt)),
            ("WorkingSetSize", p.WorkingSetBytes),
            ("PrivatePageCount", p.PrivatePageBytes),
            ("KernelModeTime", p.KernelModeTime),
            ("UserModeTime", p.UserModeTime),
            ("ReadTransferCount", p.ReadBytes),
            ("WriteTransferCount", p.WriteBytes),
            ("HandleCount", p.HandleCount),
            ("ThreadCount", p.ThreadCount))), ct),

        "win32_networkadapterconfiguration" => From(_network, "adapters.ip_configuration", d => d.Adapters.Select(a => Row(
            ("Index", null),
            ("SettingID", a.InterfaceGuid),
            ("Description", a.Description),
            ("MACAddress", a.MacAddress),
            ("IPEnabled", a.IpAddresses.Count > 0),
            ("IPAddress", a.IpAddresses.ToArray()),
            ("DefaultIPGateway", a.Gateways.ToArray()),
            ("DNSServerSearchOrder", a.DnsServers.ToArray()),
            ("DHCPEnabled", a.DhcpEnabled))), ct),

        "msft_netadapter" => From(_network, "adapters", d => d.Adapters.Select(NetAdapterRow), ct),

        "msft_netadapterstatisticssettingdata" => From(_network, "adapters.statistics", d => d.Adapters
            .Where(a => a.ReceivedPackets is not null || a.SentPackets is not null || a.ReceiveErrors is not null)
            .Select(a => Row(
                ("Name", a.InterfaceAlias),
                // The Agent sends each direction's total, which is what checks add the three kinds up to.
                ("ReceivedUnicastPackets", a.ReceivedPackets),
                ("ReceivedMulticastPackets", null),
                ("ReceivedBroadcastPackets", null),
                ("SentUnicastPackets", a.SentPackets),
                ("SentMulticastPackets", null),
                ("SentBroadcastPackets", null),
                ("ReceivedPacketErrors", a.ReceiveErrors),
                ("OutboundPacketErrors", a.TransmitErrors),
                ("ReceivedDiscardedPackets", a.ReceiveDiscards),
                ("OutboundDiscardedPackets", a.TransmitDiscards))), ct),

        "msft_netadapteradvancedpropertysettingdata" => From(_network, "adapters.speed_duplex", d => d.Adapters
            .Where(a => a.SpeedDuplex.Length > 0 || a.SpeedDuplexRegistryValue.Length > 0)
            .Select(a => Row(
                ("Name", a.InterfaceAlias),
                ("RegistryKeyword", "*SpeedDuplex"),
                ("RegistryValue", new[] { a.SpeedDuplexRegistryValue }),
                ("DisplayValue", a.SpeedDuplex),
                ("ValidRegistryValues", a.SpeedDuplexChoices.Select(c => c.RegistryValue).ToArray()),
                ("ValidDisplayValues", a.SpeedDuplexChoices.Select(c => c.DisplayValue).ToArray()))), ct),

        "win32_pnpallocatedresource" => From(_network, "device_resources", d => d.DeviceResources
            .Where(r => r.ResourceType == "irq")
            .Select(r => Row(
                ("Antecedent", "Win32_IRQResource.IRQNumber=" + r.ResourceName),
                ("Dependent", "Win32_PnPEntity.DeviceID=\"" + r.DeviceId.Replace(@"\", @"\\") + "\""))), ct),

        "win32_battery" => From(_battery, "batteries.windows", d => d.Batteries
            .Where(b => b.WindowsDeviceId.Length > 0 || d.Batteries.All(o => o.WindowsDeviceId.Length == 0))
            .Select(b => Row(
                ("DeviceID", b.WindowsDeviceId.Length > 0 ? b.WindowsDeviceId : b.InstanceName),
                ("Name", b.Name),
                ("Chemistry", b.Chemistry),
                ("EstimatedChargeRemaining", b.WindowsChargePercent ?? b.ChargePercent),
                ("DesignVoltage", b.DesignVoltageMv),
                ("Status", b.WindowsStatus),
                ("DesignCapacity", b.DesignCapacityMwh),
                ("FullChargeCapacity", b.FullChargeCapacityMwh))), ct),

        "batterystaticdata" => FromDriverBatteries("batteries", b => true, b => Row(
            ("InstanceName", b.InstanceName),
            ("Capabilities", b.Capabilities),
            ("Chemistry", BatteryReader.PackChemistry(b.Chemistry)),
            ("ManufactureName", b.Manufacturer),
            ("DeviceName", b.Name),
            ("SerialNumber", b.SerialNumber),
            ("ManufactureDate", b.ManufactureDate),
            ("DesignedCapacity", b.DesignCapacityMwh)), ct),

        "batteryfullchargedcapacity" => FromDriverBatteries("batteries.full_charge", b => (b.ReportedFullCharge ?? b.FullChargeCapacityMwh) is not null, b => Row(
            ("InstanceName", b.InstanceName),
            ("FullChargedCapacity", b.ReportedFullCharge ?? b.FullChargeCapacityMwh)), ct),

        "batterycyclecount" => FromDriverBatteries("batteries.cycle_count", b => b.CycleCount is not null, b => Row(
            ("InstanceName", b.InstanceName),
            ("CycleCount", b.CycleCount)), ct),

        "batterytemperature" => FromDriverBatteries("batteries.temperature", b => b.TemperatureC is not null, b => Row(
            ("InstanceName", b.InstanceName),
            ("Temperature", (long)Math.Round((b.TemperatureC!.Value + 273.15) * 10))), ct), // tenths of a kelvin

        "batterystatus" => From(_battery, "batteries.status", d => d.Batteries.Any(b => b.PowerOnline is not null)
            ? d.Batteries.Where(b => b.PowerOnline is not null).Select(BatteryStatusRow)
            : d.AcOnline is { } online ? [BatteryStatusRow(new BatteryUnitFact("", "", "", "", "", null, null, null, null, null, null, null, null, null, online, null, null, null))] : [], ct),

        "lenovo_batteryinformation" => From(_battery, "batteries.health_hint", d => d.Batteries.SelectMany(b =>
            (b.HealthHint ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(setting => Row(
                ("InstanceName", b.InstanceName),
                ("CurrentSetting", setting)))), ct),

        "win32_powerplan" => From(_battery, "active_power_plan_name", d => string.IsNullOrEmpty(d.ActivePowerPlanName) && string.IsNullOrEmpty(d.ActivePowerPlanGuid)
            ? []
            : [Row(("ElementName", d.ActivePowerPlanName), ("InstanceID", d.ActivePowerPlanGuid), ("IsActive", true))], ct),

        "win32_perfformatteddata_counters_processorinformation" => From(_battery, "processor_perf_percent", d =>
            d.ProcessorPerfPercent is null && d.ProcessorMaxFrequencyPercent is null
                ? []
                : [Row(("Name", "_Total"), ("PercentPerformanceLimit", d.ProcessorPerfPercent), ("PercentofMaximumFrequency", d.ProcessorMaxFrequencyPercent))], ct),

        "antivirusproduct" => From(_security, "antivirus_products", d => d.AntivirusProducts.Select(a => Row(
            ("displayName", a.DisplayName),
            ("productState", a.ProductState))), ct),

        "win32_encryptablevolume" => From(_security, "encrypted_volumes", d => d.EncryptedVolumes.Select(v => Row(
            ("DriveLetter", v.MountPoint),
            ("ProtectionStatus", v.ProtectionStatus),
            ("ConversionStatus", v.ConversionStatus),
            ("IsVolumeInitializedForProtection", v.InitializedForProtection))), ct),

        "msft_mpcomputerstatus" => From(_security, "defender", d => d.Defender is not { } m ? [] : [Row(
            ("AMRunningMode", m.RunningMode),
            ("RealTimeProtectionEnabled", m.RealTimeProtection ?? m.On),
            ("IsTamperProtected", m.TamperProtected))], ct),

        "msft_mppreference" => From(_security, "defender.preferences", d => d.Defender is not { } m ? [] : [Row(
            ("PUAProtection", m.PuaProtection),
            ("EnableNetworkProtection", m.NetworkProtection),
            ("MAPSReporting", m.CloudProtection),
            ("AttackSurfaceReductionRules_Ids", m.AsrRules.Select(r => r.Id).ToArray()),
            ("AttackSurfaceReductionRules_Actions", m.AsrRules.Select(r => r.Action).ToArray()))], ct),

        "msft_netfirewallprofile" => From(_security, "firewall_profiles", d => d.FirewallProfiles.Select(f => Row(
            ("Name", f.Name),
            ("Enabled", f.Enabled ? 1 : 0))), ct),

        // The battery settings come with the battery snapshot: the whole BIOS list takes HP's provider several seconds.
        "hp_biosenumeration" => query.Where?.Leaves.All(c => c is { Property: "Name", Operator: "=" } && HpBatteryCharge.IsSetting(c.Value as string)) == true
            ? From(_battery, "hp_battery_settings", d => d.HpBatterySettings.Select(HpSettingRow), ct)
            : From(_bios, "attributes", d => d.Attributes.Select(HpSettingRow), ct),

        "lenovo_biossetting" => From(_bios, "attributes", d => d.Attributes.Select(a => Row(
            ("CurrentSetting", a.Name + "," + a.CurrentValue))), ct),

        "enumerationattribute" => From(_bios, "attributes", d => d.Attributes.Select(a => Row(
            ("AttributeName", a.Name),
            ("DisplayName", a.DisplayName),
            ("CurrentValue", new[] { a.CurrentValue }),
            ("PossibleValue", a.PossibleValues.ToArray()))), ct),

        "msft_physicaldisk" => From(_drives, "drives", d => d.Drives.Select((drive, i) => Row(
            ("ObjectId", DriveObjectId(i)),
            ("DeviceId", drive.DiskNumber?.ToString(CultureInfo.InvariantCulture)),
            ("UniqueId", drive.UniqueId),
            ("FriendlyName", drive.Name),
            ("SerialNumber", drive.Serial),
            ("MediaType", DriveReader.MediaTypeCode(drive.MediaType)),
            ("SpindleSpeed", drive.SpindleSpeedRpm),
            ("BusType", DriveReader.BusTypeCode(drive.BusType)),
            ("HealthStatus", DriveReader.HealthCode(drive.Health)),
            ("OperationalStatus", DriveReader.OperationalCodes(drive.Operational).ToArray()),
            ("Size", drive.SizeBytes))), ct),

        "msft_partition" => From(_drives, "drives", d => d.Drives.Where(drive => drive.DiskNumber is not null)
            .SelectMany(drive => drive.Letters.Select(letter => Row(
                ("DiskNumber", drive.DiskNumber),
                ("DriveLetter", letter.ToString())))), ct),

        "cim_datafile" => DumpFilesAsync(query, ct),
        "win32_directory" => DumpFoldersAsync(query, ct),

        "systemrestore" => RestorePointsAsync(ct),

        StartupTaskList.ClassNameLower => From(_startupTasks, "tasks", d => d.Tasks.Select(StartupTaskList.ToRow), ct),

        _ => Task.FromResult(new Answer(null, $"WMI class '{query.ClassName}' is not mapped to an OS-neutral domain read RPC.")),
    };

    private static async Task<Answer> From<T>(Snapshot<T> snapshot, string field, Func<T, IEnumerable<WmiRow>> map, CancellationToken ct)
        where T : class => ToAnswer(await snapshot.ReadAsync(ct).ConfigureAwait(false), field, map);

    private static Answer ToAnswer<T>(DomainReadSnapshot<T> read, string field, Func<T, IEnumerable<WmiRow>> map) where T : class
    {
        if (read.Data is not { } data) return new(null, read.Error ?? "Domain snapshot read failed.");
        if (read.GetProblemError(field) is { } problem) return new(null, problem);
        return new(map(data).ToList(), null);
    }

    /// <summary>
    /// Facts that both the security snapshot and the hardware inventory have. The inventory also lists installed updates and services, which
    /// takes about 10 seconds on some PCs, so it answers only when it's already read (or being read), or when the security snapshot has no answer.
    /// </summary>
    private async Task<Answer> SecurityOrInventoryAsync(string field, Func<SecurityPostureData, IEnumerable<WmiRow>> fromSecurity,
        Func<HardwareInventoryData, IEnumerable<WmiRow>> fromInventory, CancellationToken ct)
    {
        if (!_hardware.IsAtHand)
        {
            var answer = await From(_security, field, fromSecurity, ct).ConfigureAwait(false);
            if (answer.Rows is { Count: > 0 }) return answer;
        }
        return await From(_hardware, field, fromInventory, ct).ConfigureAwait(false);
    }

    /// <summary>The batteries the battery driver lists (Win32_Battery alone has no instance name).</summary>
    private Task<Answer> FromDriverBatteries(string field, Func<BatteryUnitFact, bool> has, Func<BatteryUnitFact, WmiRow> map, CancellationToken ct) =>
        From(_battery, field, d => d.Batteries.Where(b => b.InstanceName.Length > 0 && has(b)).Select(map), ct);

    private async Task<Answer> ComputerSystemAsync(WqlQuery query, CancellationToken ct)
    {
        // The processor count is in the resource usage snapshot; the rest is in the inventory. A check rarely needs both.
        const string processors = "NumberOfLogicalProcessors";
        var usesCount = query.Properties.Count == 0 || query.NamedProperties.Contains(processors, StringComparer.OrdinalIgnoreCase);
        int? count = null;
        if (usesCount)
        {
            var usage = await _usage.ReadAsync(ct).ConfigureAwait(false);
            if (usage.Data is null) return new(null, usage.Error ?? "Domain snapshot read failed.");
            count = Known(usage.Data.LogicalProcessorCount);
            if (query.Properties.Count > 0 && query.NamedProperties.All(p => p.Equals(processors, StringComparison.OrdinalIgnoreCase)))
                return new([Row((processors, count))], null);
        }
        return await From(_hardware, "computer", d => d.Computer is not { } c ? [] : [usesCount ? Row([.. Computer(c), (processors, count)]) : Row(Computer(c))], ct).ConfigureAwait(false);

        static (string, object?)[] Computer(ComputerSystemFact c) =>
        [
            ("Name", c.Name),
            ("DNSHostName", c.DnsHostName),
            ("Manufacturer", c.Manufacturer),
            ("Model", c.Model),
            ("SystemSKUNumber", c.SystemSku),
            ("TotalPhysicalMemory", c.TotalPhysicalMemoryBytes),
            ("Domain", c.Domain),
            ("SystemFamily", c.SystemFamily),
        ];
    }

    private static readonly string[] LiveOsProperties =
        ["LocalDateTime", "TotalVisibleMemorySize", "FreePhysicalMemory", "TotalVirtualMemorySize", "FreeVirtualMemory"];

    private async Task<Answer> OperatingSystemAsync(WqlQuery query, CancellationToken ct)
    {
        // Security essentials asks only for the system drive, which its own snapshot has.
        if (query.Properties.Count > 0 && query.NamedProperties.All(p => p.Equals("SystemDrive", StringComparison.OrdinalIgnoreCase)))
            return await SecurityOrInventoryAsync("os",
                d => d.SystemDrive.Length == 0 ? [] : [Row(("SystemDrive", d.SystemDrive))],
                d => d.Os is not { } os ? [] : [Row(("SystemDrive", os.SystemDrive))], ct).ConfigureAwait(false);

        // The clock and the memory counters are live values, in the resource usage snapshot.
        if (!query.NamedProperties.Any(p => LiveOsProperties.Contains(p, StringComparer.OrdinalIgnoreCase)))
            return await From(_hardware, "os", d => d.Os is not { } os ? [] : [Row(
                ("Caption", os.Caption),
                ("Version", os.Version),
                ("BuildNumber", os.BuildNumber),
                ("OSArchitecture", os.Architecture),
                ("OperatingSystemSKU", os.OsSku),
                ("SystemDrive", os.SystemDrive),
                ("InstallDate", CimDateTime.Format(os.InstallDate)),
                ("LastBootUpTime", CimDateTime.Format(os.LastBootAt)))], ct).ConfigureAwait(false);
        return await From(_usage, "os_memory", d => d.LastBootAt is null && d.TotalVisibleMemoryBytes is null ? [] : [Row(
            ("LastBootUpTime", CimDateTime.Format(d.LastBootAt)),
            ("LocalDateTime", CimDateTime.Format(d.CapturedAt)),
            // Win32_OperatingSystem counts in KB.
            ("TotalVisibleMemorySize", d.TotalVisibleMemoryBytes / 1024),
            ("FreePhysicalMemory", d.FreePhysicalMemoryBytes / 1024),
            ("TotalVirtualMemorySize", d.TotalVirtualMemoryBytes / 1024),
            ("FreeVirtualMemory", d.FreeVirtualMemoryBytes / 1024))], ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Device Manager's devices. The snapshots hold a few lists of them, each complete for one question; a query that needs devices outside
    /// those lists fails, as a partial list would read as "this PC has no such device".
    /// </summary>
    private Task<Answer> DevicesAsync(WqlQuery query, CancellationToken ct)
    {
        bool Needs(string property, string op, object value) => query.Where?.Requires(c => c.Property.Equals(property, StringComparison.OrdinalIgnoreCase)
            && c.Operator == op && (c.Value is string s && value is string v ? s.Equals(v, StringComparison.OrdinalIgnoreCase) : Equals(c.Value, value))) == true;

        if (Needs("ConfigManagerErrorCode", "<>", 0m)) return From(_drivers, "problem_devices", d => d.ProblemDevices.Select(DeviceRow), ct);
        if (Needs("PNPClass", "=", "Net")) return From(_network, "network_devices", d => d.NetworkDevices.Select(DeviceRow), ct);
        if (Needs("PNPDeviceID", "LIKE", @"ACPI\ACPI0003%")) return From(_battery, "ac_adapter_devices", d => d.AcAdapterDevices.Select(DeviceRow), ct);
        if (Needs("Name", "LIKE", "%UCSI%")) return From(_battery, "usb_c_power_devices", d => d.UsbCPowerDevices.Select(DeviceRow), ct);
        // The sensor list also has the sensor hubs and the lid switch (SensorDevices.Sql).
        if (query.Where?.Leaves.Any(c => c.Property.Equals("PNPClass", StringComparison.OrdinalIgnoreCase) && c.Operator == "="
                && string.Equals(c.Value as string, "Sensor", StringComparison.OrdinalIgnoreCase)) == true)
            return From(_drivers, "sensor_devices", d => d.SensorDevices.Select(DeviceRow), ct);
        return Task.FromResult(new Answer(null, "The Agent's snapshots don't list the devices this Win32_PnPEntity query asks for."));
    }

    private Task<Answer> DumpFilesAsync(WqlQuery query, CancellationToken ct)
    {
        string? Wanted(string property) => query.Where?.Leaves.FirstOrDefault(c => c.Property.Equals(property, StringComparison.OrdinalIgnoreCase) && c.Operator == "=")?.Value as string;
        var path = Wanted("Path") ?? "";
        if (path.EndsWith(@"\Minidump\", StringComparison.OrdinalIgnoreCase))
            return From(_crashes, "minidumps", d => d.Minidumps.Select(DumpRow), ct);
        if (path.Contains(@"\LiveKernelReports\", StringComparison.OrdinalIgnoreCase))
            return From(_crashes, "live_kernel_reports", d => d.LiveKernelReports.Select(DumpRow), ct);
        if (Wanted("Name")?.EndsWith(@"\MEMORY.DMP", StringComparison.OrdinalIgnoreCase) == true)
            return From(_crashes, "memory_dump", d => d.MemoryDump is { } m ? [DumpRow(m)] : [], ct);
        return Task.FromResult(new Answer(null, "The Agent's snapshots only list crash dump files."));
    }

    private Task<Answer> DumpFoldersAsync(WqlQuery query, CancellationToken ct)
    {
        string? Wanted(string property) => query.Where?.Leaves.FirstOrDefault(c => c.Property.Equals(property, StringComparison.OrdinalIgnoreCase) && c.Operator == "=")?.Value as string;
        if (Wanted("Drive") is not { } drive || Wanted("Path") is not { } path || !path.EndsWith(@"\LiveKernelReports\", StringComparison.OrdinalIgnoreCase))
            return Task.FromResult(new Answer(null, "The Agent's snapshots only list the crash report folders."));
        return From(_crashes, "live_kernel_folders", d => d.LiveKernelFolders.Select(name => Row(
            ("Name", drive + path + name), ("Drive", drive), ("Path", path))), ct);
    }

    private Task<Answer> RestorePointsAsync(CancellationToken ct) =>
        From(_restorePoints, "restore_points", d => d.RestorePoints.Select(r => Row(
            ("SequenceNumber", r.SequenceNumber),
            ("Description", r.Description),
            ("CreationTime", CimDateTime.Format(r.CreatedAt)),
            ("RestorePointType", r.RestorePointType))), ct);

    private static WmiRow DumpRow(CrashDumpFileFact f)
    {
        var folder = f.Folder.TrimEnd('\\');
        var dot = f.Name.LastIndexOf('.');
        return Row(
            ("Name", folder + "\\" + f.Name),
            ("Drive", folder.Length >= 2 ? folder[..2] : ""),
            ("Path", (folder.Length >= 2 ? folder[2..] : "") + "\\"),
            ("Extension", dot < 0 ? "" : f.Name[(dot + 1)..]),
            ("FileSize", f.SizeBytes),
            ("LastModified", CimDateTime.Format(f.LastModifiedAt)));
    }

    private static string DriveObjectId(int index) => "rpcd-drive-" + index.ToString(CultureInfo.InvariantCulture);

    private static IEnumerable<WmiRow> CounterRows(IReadOnlyList<DriveHealth> drives, string wql) =>
        drives.Where((_, i) => DriveReader.CounterSql(DriveObjectId(i)).Equals(wql, StringComparison.OrdinalIgnoreCase))
            .Where(d => (d.TemperatureC ?? d.Wear ?? d.ReadErrors ?? d.WriteErrors ?? d.PowerOnHours) is not null)
            .Select(d => Row(
                ("DeviceId", d.DiskNumber?.ToString(CultureInfo.InvariantCulture)),
                ("Temperature", d.TemperatureC),
                ("Wear", d.Wear),
                ("ReadErrorsUncorrected", d.ReadErrors),
                ("WriteErrorsUncorrected", d.WriteErrors),
                ("PowerOnHours", d.PowerOnHours)));

    private static WmiRow NetAdapterRow(NetworkAdapterFact a) => Row(
        ("Name", a.InterfaceAlias),
        ("InterfaceDescription", a.Description),
        ("DeviceID", a.InterfaceGuid),
        ("PnPDeviceID", a.PnpDeviceId),
        ("InterfaceOperationalStatus", a.Connected ? 1 : 2), // IF-MIB: up, down
        ("HardwareInterface", a.PhysicalAdapter),
        ("Hidden", a.Hidden),
        ("Virtual", a.Virtual),
        ("NdisPhysicalMedium", a.Medium switch { NicMedium.Ethernet => 14, NicMedium.WiFi => 9, _ => null }),
        ("InterfaceType", a.Medium == NicMedium.Ethernet ? 6 : null),
        ("PermanentAddress", a.PermanentAddress),
        ("NetworkAddresses", a.MacAddress.Length > 0 ? new[] { a.MacAddress } : Array.Empty<string>()),
        ("MediaConnectState", a.MediaConnected switch { true => 1, false => 2, null => 0 }),
        ("MediaDuplexState", a.FullDuplex switch { true => 2, false => 1, null => 0 }),
        ("ReceiveLinkSpeed", a.ReceiveLinkSpeedBps),
        ("TransmitLinkSpeed", a.TransmitLinkSpeedBps));

    private static WmiRow BatteryStatusRow(BatteryUnitFact b) => Row(
        ("InstanceName", b.InstanceName),
        ("PowerOnline", b.PowerOnline),
        ("Charging", b.Charging),
        ("Discharging", b.Discharging),
        ("RemainingCapacity", b.RemainingCapacityMwh),
        ("ChargeRate", b.ChargeRateMw),
        ("DischargeRate", b.DischargeRateMw),
        ("Voltage", b.VoltageMv),
        ("Critical", b.Critical));

    private static WmiRow HpSettingRow(BiosAttributeFact a) => Row(
        ("Name", a.Name),
        ("CurrentValue", a.CurrentValue),
        ("PossibleValues", a.PossibleValues.ToArray()));

    private static WmiRow LogicalDiskRow(LogicalDiskFact d) => Row(
        ("DeviceID", d.DeviceId),
        ("VolumeName", d.VolumeName),
        ("FileSystem", d.FileSystem),
        ("Size", d.SizeBytes),
        ("FreeSpace", d.FreeSpaceBytes),
        ("DriveType", d.DriveType));

    private static WmiRow DeviceRow(DeviceDriverFact d) => Row(
        ("Name", d.DeviceName),
        ("DeviceID", d.DeviceId),
        ("PNPDeviceID", d.DeviceId),
        ("PNPClass", d.DeviceClass),
        ("Description", d.Description),
        ("Manufacturer", d.Manufacturer),
        ("Status", d.Status),
        ("ConfigManagerErrorCode", d.ConfigManagerErrorCode),
        ("HardwareID", d.HardwareIds.ToArray()));

    /// <summary>A count, or null for the 0 that stands for "not given".</summary>
    private static int? Known(int value) => value > 0 ? value : null;
    private static long? Known(long value) => value > 0 ? value : null;

    private static WmiRow Row(params (string Key, object? Value)[] props)
    {
        var dict = new Dictionary<string, JsonElement>(props.Length, StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in props)
            dict[key] = JsonSerializer.SerializeToElement(value is "" ? null : value); // the contract's empty text is WMI's null
        return new WmiRow(dict);
    }

    /// <summary>
    /// One of the Agent's snapshots: concurrent callers share a single in-flight read with caller-isolated cancellation,
    /// and successful reads are reused for <paramref name="reuse"/> measured from completion time (<see cref="ReusePartial"/> when a field
    /// failed in a way that may work next time).
    /// </summary>
    private sealed class Snapshot<T>(Func<CancellationToken, Task<DomainReadSnapshot<T>>> read, TimeSpan reuse, TimeProvider? clock,
        TimeSpan? readTimeout = null) where T : class
    {
        private readonly TimeSpan _readTimeout = readTimeout ?? TimeSpan.FromSeconds(60);

        private readonly TimeProvider _clock = clock ?? TimeProvider.System;
        private readonly Lock _gate = new();
        private DomainReadSnapshot<T>? _last;
        private long _completedAt;
        private Task<DomainReadSnapshot<T>>? _inFlight;

        /// <summary>A read that can still be reused, or one already under way.</summary>
        public bool IsAtHand
        {
            get
            {
                lock (_gate)
                    return _last is { } last && _clock.GetElapsedTime(_completedAt) < KeepFor(last) || _inFlight is { IsCompleted: false };
            }
        }

        public void Invalidate()
        {
            lock (_gate)
            {
                _last = null;
                _completedAt = 0;
                _inFlight = null;
            }
        }

        public async Task<DomainReadSnapshot<T>> ReadAsync(CancellationToken ct)
        {
            Task<DomainReadSnapshot<T>> shared;
            TaskCompletionSource<DomainReadSnapshot<T>>? ownerTcs = null;

            lock (_gate)
            {
                if (_last is { } last && _clock.GetElapsedTime(_completedAt) < KeepFor(last))
                    return last;

                if (_inFlight is { IsCompleted: false } running)
                {
                    shared = running;
                }
                else
                {
                    ownerTcs = new TaskCompletionSource<DomainReadSnapshot<T>>(TaskCreationOptions.RunContinuationsAsynchronously);
                    shared = ownerTcs.Task;
                    _inFlight = shared;
                }
            }

            if (ownerTcs is null)
                return await shared.WaitAsync(ct).ConfigureAwait(false);

            // Run the shared read on an internal bounded timeout so one caller cancelling doesn't abort sibling waiters.
            _ = ExecuteSharedReadAsync(shared, ownerTcs);
            return await shared.WaitAsync(ct).ConfigureAwait(false);
        }

        private async Task ExecuteSharedReadAsync(
            Task<DomainReadSnapshot<T>> shared,
            TaskCompletionSource<DomainReadSnapshot<T>> ownerTcs)
        {
            try
            {
                using var readCts = new CancellationTokenSource(_readTimeout, _clock);
                var result = await read(readCts.Token).ConfigureAwait(false);
                lock (_gate)
                {
                    // A read that failed (or was invalidated while in flight) is not kept: the next question tries again.
                    if (ReferenceEquals(_inFlight, shared))
                    {
                        _last = result.Data is null ? null : result;
                        _completedAt = _clock.GetTimestamp();
                        _inFlight = null;
                    }
                }
                ownerTcs.TrySetResult(result);
            }
            catch (Exception ex)
            {
                lock (_gate)
                {
                    if (ReferenceEquals(_inFlight, shared))
                        _inFlight = null;
                }
                ownerTcs.TrySetException(ex);
                _ = shared.Exception; // seen, also when every caller has stopped waiting
            }
        }

        /// <summary>A class this PC doesn't have stays missing, so it doesn't shorten the reuse; a timeout or a busy provider does.</summary>
        private TimeSpan KeepFor(DomainReadSnapshot<T> result) =>
            reuse > ReusePartial && result.Problems.Any(p => !NotOnThisPc.IsMissing(p.Error)) ? ReusePartial : reuse;
    }
}
