using System.Text.Json;
using System.Text.RegularExpressions;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.DataSources;

/// <summary>
/// Implements <see cref="IWmiSource"/> over the transport-neutral <see cref="IAgentDomainReadSource"/>
/// so existing WMI-based checks work over gRPC's 9 OS-neutral domain snapshot RPCs without sending
/// WQL or namespaces across the wire.
/// </summary>
public sealed partial class DomainSnapshotWmiAdapter(IAgentDomainReadSource domainReads) : IWmiSource
{
    private readonly IAgentDomainReadSource _reads = domainReads ?? throw new ArgumentNullException(nameof(domainReads));

    [GeneratedRegex(@"\bFROM\s+([A-Za-z0-9_]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FromClassRegex();

    public async Task<WmiQueryResult> QueryAsync(string wmiNamespace, string wql, CancellationToken ct = default)
    {
        var className = ExtractClassName(wql);
        if (className is null)
            return WmiQueryResult.Failed(wmiNamespace, wql, "Unable to determine WMI class for domain snapshot dispatch.");

        return className.ToLowerInvariant() switch
        {
            "win32_computersystem" => await FromHardware(wmiNamespace, wql, "computer", d => d.Computer is null ? [] : [Row(
                ("Manufacturer", d.Computer.Manufacturer),
                ("Model", d.Computer.Model),
                ("TotalPhysicalMemory", d.Computer.TotalPhysicalMemoryBytes),
                ("Domain", d.Computer.Domain),
                ("SystemFamily", d.Computer.SystemFamily))], ct).ConfigureAwait(false),

            "win32_computersystemproduct" => await FromHardware(wmiNamespace, wql, "product", d => d.Product is null ? [] : [Row(
                ("Name", d.Product.Name),
                ("Vendor", d.Product.Vendor),
                ("IdentifyingNumber", d.Product.IdentifyingNumber),
                ("SKUNumber", d.Product.SkuNumber),
                ("Version", d.Product.Version))], ct).ConfigureAwait(false),

            "win32_baseboard" => await FromHardware(wmiNamespace, wql, "baseboard", d => d.Baseboard is null ? [] : [Row(
                ("Manufacturer", d.Baseboard.Manufacturer),
                ("Product", d.Baseboard.Product),
                ("Version", d.Baseboard.Version),
                ("SerialNumber", d.Baseboard.SerialNumber))], ct).ConfigureAwait(false),

            "win32_bios" => await FromHardware(wmiNamespace, wql, "bios", d => d.Bios is null ? [] : [Row(
                ("Manufacturer", d.Bios.Manufacturer),
                ("Version", d.Bios.Version),
                ("ReleaseDate", d.Bios.ReleaseDate),
                ("SerialNumber", d.Bios.SerialNumber),
                ("SMBIOSBIOSVersion", d.Bios.SmbiosBiosVersion))], ct).ConfigureAwait(false),

            "win32_systemenclosure" => await FromHardware(wmiNamespace, wql, "chassis_types", d => d.ChassisTypes.Count == 0 ? [] : [Row(
                ("ChassisTypes", d.ChassisTypes.ToArray()))], ct).ConfigureAwait(false),

            "win32_processor" => await FromHardware(wmiNamespace, wql, "cpus", d => d.Cpus.Select(c => Row(
                ("Name", c.Name),
                ("Manufacturer", c.Manufacturer),
                ("NumberOfCores", c.Cores),
                ("NumberOfLogicalProcessors", c.LogicalProcessors),
                ("MaxClockSpeed", c.MaxClockMhz),
                ("CurrentClockSpeed", c.CurrentClockMhz))).ToList(), ct).ConfigureAwait(false),

            "win32_physicalmemory" => await FromHardware(wmiNamespace, wql, "memory_modules", d => d.MemoryModules.Select(m => Row(
                ("Manufacturer", m.Manufacturer),
                ("PartNumber", m.PartNumber),
                ("DeviceLocator", m.Locator),
                ("BankLabel", m.BankLabel),
                ("Capacity", m.CapacityBytes),
                ("Speed", m.SpeedMhz),
                ("ConfiguredClockSpeed", m.ConfiguredClockSpeedMhz),
                ("FormFactor", m.FormFactor),
                ("SMBIOSMemoryType", m.SmbiosMemoryType))).ToList(), ct).ConfigureAwait(false),

            "win32_diskdrive" => await FromHardware(wmiNamespace, wql, "disk_drives", d => d.DiskDrives.Select(dd => Row(
                ("Model", dd.Model),
                ("SerialNumber", dd.SerialNumber),
                ("InterfaceType", dd.InterfaceType),
                ("MediaType", dd.MediaType),
                ("Size", dd.SizeBytes),
                ("Status", dd.Status),
                ("Index", dd.Index))).ToList(), ct).ConfigureAwait(false),

            "win32_logicaldisk" => await FromHardware(wmiNamespace, wql, "logical_disks", d => d.LogicalDisks.Select(ld => Row(
                ("DeviceID", ld.DeviceId),
                ("VolumeName", ld.VolumeName),
                ("FileSystem", ld.FileSystem),
                ("Size", ld.SizeBytes),
                ("FreeSpace", ld.FreeSpaceBytes),
                ("DriveType", ld.DriveType))).ToList(), ct).ConfigureAwait(false),

            "win32_videocontroller" => await FromHardware(wmiNamespace, wql, "gpus", d => d.Gpus.Select(g => Row(
                ("Name", g.Name),
                ("DriverVersion", g.DriverVersion),
                ("DriverDate", g.DriverDate),
                ("AdapterRAM", g.AdapterRamBytes),
                ("VideoProcessor", g.VideoProcessor),
                ("Status", g.Status),
                ("PNPDeviceID", g.PnpDeviceId))).ToList(), ct).ConfigureAwait(false),

            "win32_networkadapter" => await FromHardware(wmiNamespace, wql, "network_adapters", d => d.NetworkAdapters.Select(n => Row(
                ("Name", n.Name),
                ("Description", n.Description),
                ("Manufacturer", n.Manufacturer),
                ("MACAddress", n.MacAddress),
                ("PhysicalAdapter", n.PhysicalAdapter),
                ("NetConnectionID", n.NetConnectionId),
                ("NetConnectionStatus", n.NetConnectionStatus),
                ("Speed", n.SpeedBps))).ToList(), ct).ConfigureAwait(false),

            "win32_operatingsystem" => await FromHardware(wmiNamespace, wql, "os", d => d.Os is null ? [] : [Row(
                ("Caption", d.Os.Caption),
                ("Version", d.Os.Version),
                ("BuildNumber", d.Os.BuildNumber),
                ("OSArchitecture", d.Os.Architecture),
                ("OperatingSystemSKU", d.Os.OsSku),
                ("SystemDrive", d.Os.SystemDrive),
                ("InstallDate", d.Os.InstallDate?.ToString("O")),
                ("LastBootUpTime", d.Os.LastBootAt?.ToString("O")))], ct).ConfigureAwait(false),

            "win32_quickfixengineering" => await FromHardware(wmiNamespace, wql, "installed_updates", d => d.InstalledUpdates.Select(u => Row(
                ("HotFixID", u.HotFixId),
                ("Description", u.Description),
                ("InstalledOn", u.InstalledOn))).ToList(), ct).ConfigureAwait(false),

            "win32_service" => await FromHardware(wmiNamespace, wql, "services", d => d.Services.Select(s => Row(
                ("Name", s.Name),
                ("DisplayName", s.DisplayName),
                ("State", s.State),
                ("StartMode", s.StartMode),
                ("PathName", s.PathName),
                ("ExitCode", s.ExitCode),
                ("ProcessId", s.ProcessId))).ToList(), ct).ConfigureAwait(false),

            "win32_pnpentity" => await FromDrivers(wmiNamespace, wql, d =>
            {
                var source = wql.Contains("Sensor", StringComparison.OrdinalIgnoreCase)
                    ? d.SensorDevices
                    : d.ProblemDevices;
                return source.Select(MapDriverRow).ToList();
            }, wql.Contains("Sensor", StringComparison.OrdinalIgnoreCase) ? "sensor_devices" : "problem_devices", ct).ConfigureAwait(false),

            "win32_pnpsigneddriver" => await FromDrivers(wmiNamespace, wql, d => d.SignedDrivers.Select(MapDriverRow).ToList(), "signed_drivers", ct).ConfigureAwait(false),

            "win32_sounddevice" => await FromDrivers(wmiNamespace, wql, d => d.SoundDrivers.Select(MapDriverRow).ToList(), "sound_drivers", ct).ConfigureAwait(false),

            "win32_pagefileusage" => await FromResourceUsage(wmiNamespace, wql, "page_files", d => d.PageFiles.Select(p => Row(
                ("Name", p.Name),
                ("AllocatedBaseSize", p.AllocatedBaseBytes / (1024L * 1024L)),
                ("CurrentUsage", p.CurrentUsageBytes / (1024L * 1024L)),
                ("PeakUsage", p.PeakUsageBytes / (1024L * 1024L)))).ToList(), ct).ConfigureAwait(false),

            "win32_process" => await FromResourceUsage(wmiNamespace, wql, "processes", d => d.Processes.Select(p => Row(
                ("ProcessId", p.Pid),
                ("Name", p.Name),
                ("WorkingSetSize", p.WorkingSetBytes),
                ("PrivatePageCount", p.PrivatePageBytes),
                ("KernelModeTime", p.KernelModeTime),
                ("UserModeTime", p.UserModeTime),
                ("HandleCount", p.HandleCount),
                ("ThreadCount", p.ThreadCount))).ToList(), ct).ConfigureAwait(false),

            "win32_networkadapterconfiguration" => await FromNetwork(wmiNamespace, wql, "adapters", d => d.Adapters.Select(a => Row(
                ("Description", a.Description),
                ("MACAddress", a.MacAddress),
                ("IPAddress", a.IpAddresses.ToArray()),
                ("DefaultIPGateway", a.Gateways.ToArray()),
                ("DNSServerSearchOrder", a.DnsServers.ToArray()),
                ("DHCPEnabled", a.DhcpEnabled))).ToList(), ct).ConfigureAwait(false),

            "win32_battery" => await FromBattery(wmiNamespace, wql, "batteries", d => d.Batteries.Select(b => Row(
                ("DeviceID", b.InstanceName),
                ("Name", b.Name),
                ("Chemistry", b.Chemistry),
                ("EstimatedChargeRemaining", b.ChargePercent),
                ("DesignCapacity", b.DesignCapacityMwh),
                ("FullChargeCapacity", b.FullChargeCapacityMwh))).ToList(), ct).ConfigureAwait(false),

            "win32_powerplan" => await FromBattery(wmiNamespace, wql, "active_power_plan", d =>
                string.IsNullOrEmpty(d.ActivePowerPlanName) && string.IsNullOrEmpty(d.ActivePowerPlanGuid)
                    ? []
                    : [Row(("ElementName", d.ActivePowerPlanName), ("InstanceID", d.ActivePowerPlanGuid), ("IsActive", true))], ct).ConfigureAwait(false),

            "batterystaticdata" => await FromBattery(wmiNamespace, wql, "batteries", d => d.Batteries.Select(b => Row(
                ("InstanceName", b.InstanceName),
                ("ManufactureName", b.Manufacturer),
                ("DeviceName", b.Name),
                ("SerialNumber", b.SerialNumber),
                ("DesignedCapacity", b.DesignCapacityMwh))).ToList(), ct).ConfigureAwait(false),

            "batterystatus" => await FromBattery(wmiNamespace, wql, "ac_online", d => d.AcOnline.HasValue ? [Row(
                ("PowerOnline", d.AcOnline.Value))] : [], ct).ConfigureAwait(false),

            "antivirusproduct" => await FromSecurity(wmiNamespace, wql, "antivirus_products", d => d.AntivirusProducts.Select(a => Row(
                ("displayName", a.DisplayName),
                ("productState", a.ProductState))).ToList(), ct).ConfigureAwait(false),

            "win32_encryptablevolume" => await FromSecurity(wmiNamespace, wql, "encrypted_volumes", d => d.EncryptedVolumes.Select(v => Row(
                ("DriveLetter", v.MountPoint),
                ("ProtectionStatus", v.ProtectionStatus),
                ("ConversionStatus", v.ConversionStatus))).ToList(), ct).ConfigureAwait(false),

            "systemrestore" => await FromRestorePoints(wmiNamespace, wql, ct).ConfigureAwait(false),

            _ => WmiQueryResult.Failed(wmiNamespace, wql, $"WMI class '{className}' is not mapped to an OS-neutral domain read RPC."),
        };
    }

    private static string? ExtractClassName(string wql)
    {
        if (string.IsNullOrWhiteSpace(wql))
            return null;

        var m = FromClassRegex().Match(wql);
        return m.Success ? m.Groups[1].Value : null;
    }

    private async Task<WmiQueryResult> FromHardware(string ns, string wql, string field, Func<HardwareInventoryData, IReadOnlyList<WmiRow>> map, CancellationToken ct) =>
        ToResult(ns, wql, field, await _reads.ReadHardwareInventoryAsync(ct).ConfigureAwait(false), map);

    private async Task<WmiQueryResult> FromDrivers(string ns, string wql, Func<DeviceDriversData, IReadOnlyList<WmiRow>> map, string field, CancellationToken ct) =>
        ToResult(ns, wql, field, await _reads.ReadDeviceDriversAsync(ct).ConfigureAwait(false), map);

    private async Task<WmiQueryResult> FromResourceUsage(string ns, string wql, string field, Func<ResourceUsageData, IReadOnlyList<WmiRow>> map, CancellationToken ct) =>
        ToResult(ns, wql, field, await _reads.ReadResourceUsageAsync(ct).ConfigureAwait(false), map);

    private async Task<WmiQueryResult> FromNetwork(string ns, string wql, string field, Func<NetworkAdaptersData, IReadOnlyList<WmiRow>> map, CancellationToken ct) =>
        ToResult(ns, wql, field, await _reads.ReadNetworkAdaptersAsync(ct).ConfigureAwait(false), map);

    private async Task<WmiQueryResult> FromBattery(string ns, string wql, string field, Func<BatteryInfoData, IReadOnlyList<WmiRow>> map, CancellationToken ct) =>
        ToResult(ns, wql, field, await _reads.ReadBatteryInfoAsync(ct).ConfigureAwait(false), map);

    private async Task<WmiQueryResult> FromSecurity(string ns, string wql, string field, Func<SecurityPostureData, IReadOnlyList<WmiRow>> map, CancellationToken ct) =>
        ToResult(ns, wql, field, await _reads.ReadSecurityPostureAsync(ct).ConfigureAwait(false), map);

    private async Task<WmiQueryResult> FromRestorePoints(string ns, string wql, CancellationToken ct) =>
        ToResult(ns, wql, "restore_points", await _reads.ListRestorePointsAsync(ct).ConfigureAwait(false), d => d.RestorePoints.Select(r => Row(
            ("SequenceNumber", r.SequenceNumber),
            ("Description", r.Description),
            ("CreationTime", r.CreatedAt?.ToString("O")),
            ("RestorePointType", r.RestorePointType))).ToList());

    private static WmiQueryResult ToResult<T>(
        string ns,
        string wql,
        string field,
        DomainReadSnapshot<T> snapshot,
        Func<T, IReadOnlyList<WmiRow>> map)
        where T : class
    {
        if (snapshot.Data is null)
            return WmiQueryResult.Failed(ns, wql, snapshot.Error ?? "Domain snapshot read failed.");

        if (snapshot.GetProblemError(field) is { } problemError)
            return WmiQueryResult.Failed(ns, wql, problemError);

        return new WmiQueryResult(ns, wql, map(snapshot.Data));
    }

    private static WmiRow MapDriverRow(DeviceDriverFact d) => Row(
        ("Name", d.DeviceName),
        ("DeviceName", d.DeviceName),
        ("DeviceID", d.DeviceId),
        ("DeviceClass", d.DeviceClass),
        ("PNPClass", d.DeviceClass),
        ("Manufacturer", d.Manufacturer),
        ("DriverProviderName", d.DriverProvider),
        ("DriverVersion", d.DriverVersion),
        ("DriverDate", d.DriverDate),
        ("IsSigned", d.IsSigned),
        ("Status", d.Status),
        ("ConfigManagerErrorCode", d.ConfigManagerErrorCode),
        ("HardwareID", d.HardwareIds.ToArray()));

    private static WmiRow Row(params (string Key, object? Value)[] props)
    {
        var dict = new Dictionary<string, JsonElement>(props.Length, StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in props)
            dict[key] = JsonSerializer.SerializeToElement(value);
        return new WmiRow(dict);
    }
}
