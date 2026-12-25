using System.Text.Json;
using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Agent.Grpc.Reads;
using RemotePCDiagnostics.Agent.Grpc.Server;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Battery;
using RemotePCDiagnostics.Core.Checks;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.DeviceSensors;
using RemotePCDiagnostics.Core.Drivers;
using RemotePCDiagnostics.Core.Recording;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Usb;
using RemotePCDiagnostics.Tests.Replay;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// The whole way a check's WMI question goes in the app: <see cref="DomainSnapshotWmiAdapter"/>, the gRPC connection, the Agent's typed
/// snapshots and <see cref="WindowsSnapshotReader"/> reading WMI. The answer must be the one WMI itself gives.
/// </summary>
public sealed class AgentSnapshotWmiTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Every query the app's checks ask through <see cref="IWmiSource"/>, except the crash dump files (their own test below).</summary>
    public static TheoryData<string, string> Queries => new()
    {
        { BatteryReader.WmiNamespace, BatteryReader.StaticSql },
        { BatteryReader.WmiNamespace, BatteryReader.FullChargeSql },
        { BatteryReader.WmiNamespace, BatteryReader.CycleCountSql },
        { BatteryReader.WmiNamespace, BatteryReader.StatusSql },
        { BatteryReader.WmiNamespace, BatteryReader.StatusDetailSql },
        { BatteryReader.WmiNamespace, BatteryReader.IdentitySql },
        { BatteryReader.WmiNamespace, BatteryReader.TemperatureSql },
        { BatteryReader.Win32Namespace, BatteryReader.Win32Sql },
        { BatteryReader.ProcessorPerformanceNamespace, BatteryReader.ProcessorPerformanceSql },
        { WmiBatteryPowerSource.PowerPlanNamespace, WmiBatteryPowerSource.ActivePlanSql },
        { BatteryReader.WmiNamespace, WmiBatteryDrainReadings.StatusSql },
        { WmiBatteryDrainReadings.PercentNamespace, WmiBatteryDrainReadings.PercentSql },
        { HpBatteryCharge.Namespace, HpBatteryCharge.ReadSql },
        { WmiHardwareInventorySource.Cimv2, ChargerCheck.AdapterSql },
        { WmiHardwareInventorySource.Cimv2, ChargerCheck.UsbCSql },
        { DriveReader.StorageNamespace, DriveReader.PartitionSql },
        { WmiHardwareInventorySource.Cimv2, WmiHardwareInventorySource.ComputerSql },
        { WmiHardwareInventorySource.Cimv2, WmiHardwareInventorySource.ProductSql },
        { WmiHardwareInventorySource.Cimv2, WmiHardwareInventorySource.BoardSql },
        { WmiHardwareInventorySource.Cimv2, WmiHardwareInventorySource.CpuSql },
        { WmiHardwareInventorySource.Cimv2, WmiHardwareInventorySource.MemorySql },
        { WmiHardwareInventorySource.Cimv2, WmiHardwareInventorySource.DiskSql },
        { WmiHardwareInventorySource.Cimv2, WmiHardwareInventorySource.GpuSql },
        { WmiHardwareInventorySource.Cimv2, WmiHardwareInventorySource.NetworkSql },
        { WmiHardwareInventorySource.Cimv2, WmiHardwareInventorySource.BiosSql },
        { WmiHardwareInventorySource.Cimv2, WmiHardwareInventorySource.LogicalDrivesSql },
        { WmiHardwareInventorySource.Cimv2, WmiServiceSource.Sql },
        { WmiHardwareInventorySource.Cimv2, WmiDeviceDriverSource.ProblemDevicesSql },
        { WmiHardwareInventorySource.Cimv2, WmiDeviceDriverSource.DriversSql },
        { WmiHardwareInventorySource.Cimv2, WmiProgramsSource.OsSql },
        { WmiHardwareInventorySource.Cimv2, WmiProgramsSource.UpdatesSql },
        { WmiHardwareInventorySource.Cimv2, PcKindReader.ChassisSql },
        { WmiHardwareInventorySource.Cimv2, PcKindReader.GraphicsSql },
        { WmiHardwareInventorySource.Cimv2, WindowsDriverInventory.DriversSql },
        { WmiHardwareInventorySource.Cimv2, Modules.Sound.SoundModule.DriversSql },
        { WmiHardwareInventorySource.Cimv2, SensorDevices.Sql },
        { WmiHardwareInventorySource.Cimv2, "SELECT Manufacturer, Model, SystemSKUNumber, SystemFamily FROM Win32_ComputerSystem" },
        { WmiHardwareInventorySource.Cimv2, "SELECT UUID, Name, Version FROM Win32_ComputerSystemProduct" },
        { WmiResourceHogsSource.Cimv2, WmiResourceHogsSource.UptimeSql },
        { WmiResourceHogsSource.Cimv2, WmiResourceHogsSource.MemorySql },
        { WmiResourceHogsSource.Cimv2, WmiResourceHogsSource.InstalledMemorySql },
        { WmiResourceHogsSource.Cimv2, WmiResourceHogsSource.PageFileSql },
        { WmiResourceHogsSource.Cimv2, WmiResourceHogsSource.ProcessorsSql },
        { WmiResourceHogsSource.Cimv2, WmiResourceHogsSource.ProcessesSql },
        { WmiNetworkSource.StandardCimv2, WmiNetworkSource.NetAdaptersSql },
        { WmiHardwareInventorySource.Cimv2, WmiNetworkSource.ProblemDevicesSql },
        { WmiNetworkSource.StandardCimv2, WmiNicHardwareSource.AdaptersSql },
        { WmiNetworkSource.StandardCimv2, WmiNicHardwareSource.SpeedDuplexSql },
        { WmiHardwareInventorySource.Cimv2, WmiNicHardwareSource.DevicesSql },
        { WmiHardwareInventorySource.Cimv2, WmiNicHardwareSource.ResourcesSql },
        { WmiSecurityEssentialsSource.Cimv2, WmiSecurityEssentialsSource.OsSql },
        { WmiSecurityEssentialsSource.BitLockerNamespace, WmiSecurityEssentialsSource.EncryptionSql },
        { WmiSecurityEssentialsSource.DefenderNamespace, WmiSecurityEssentialsSource.DefenderStatusSql },
        { WmiSecurityEssentialsSource.DefenderNamespace, WmiSecurityEssentialsSource.DefenderPreferenceSql },
        { WmiSecurityEssentialsSource.SecurityCenterNamespace, WmiSecurityEssentialsSource.AntivirusSql },
        { WmiSecurityEssentialsSource.FirewallNamespace, WmiSecurityEssentialsSource.FirewallSql },
        { UsbFirmwarePorts.HpNamespace, UsbFirmwarePorts.HpSql },
        { @"root\default", "SELECT SequenceNumber, Description, CreationTime FROM SystemRestore" },
    };

    [Theory]
    [MemberData(nameof(Queries))]
    public async Task A_check_gets_the_rows_WMI_has(string ns, string wql)
    {
        var pc = SamplePc.Hp();
        await using var agent = await StartAsync(pc);
        await SameRowsAsync(pc, new DomainSnapshotWmiAdapter(agent.Bridge), ns, wql);
    }

    [Theory]
    [InlineData("LENOVO", UsbFirmwarePorts.LenovoNamespace, UsbFirmwarePorts.LenovoSql)]
    [InlineData("LENOVO", BatteryReader.WmiNamespace, BatteryReader.LenovoSql)]
    [InlineData("Dell Inc.", UsbFirmwarePorts.DellNamespace, UsbFirmwarePorts.DellSql)]
    public async Task The_makers_own_classes_are_read_on_its_PCs(string maker, string ns, string wql)
    {
        var pc = SamplePc.Hp();
        pc.Set(@"root\cimv2", "Win32_ComputerSystem", "Manufacturer", maker);
        await using var agent = await StartAsync(pc);
        await SameRowsAsync(pc, new DomainSnapshotWmiAdapter(agent.Bridge), ns, wql);
    }

    [Fact]
    public async Task The_checks_read_the_same_facts_as_from_WMI_itself()
    {
        var pc = SamplePc.Hp();
        await using var agent = await StartAsync(pc);
        var adapter = new DomainSnapshotWmiAdapter(agent.Bridge);
        var registry = new RecordingReplay([]).Registry;

        await SameAsync(pc, adapter, w => BatteryReader.ReadWmiAsync(w, Ct));
        await SameAsync(pc, adapter, w => DriveReader.ReadWmiAsync(w, Ct));
        await SameAsync(pc, adapter, w => HpBatteryCharge.ReadAsync(w, Ct));
        await SameAsync(pc, adapter, w => new WmiNicHardwareSource(w).ReadAsync(Ct));
        await SameAsync(pc, adapter, w => new WmiNetworkSource(w, registry).ReadAdaptersAsync(Ct));
        await SameAsync(pc, adapter, w => new WmiNetworkSource(w, registry).ReadIpConfigAsync(Ct));
        await SameAsync(pc, adapter, w => new WmiHardwareInventorySource(w).ReadAsync(null, Ct));
        await SameAsync(pc, adapter, w => SensorDevices.ReadAsync(w, Ct));
        await SameAsync(pc, adapter, w => new WmiResourceHogsSource(w, registry).ReadProcessesAsync(Ct));
        await SameAsync(pc, adapter, w => new WmiResourceHogsSource(w, registry).ReadMemoryAsync(Ct));
    }

    /// <summary>The recorded PC's checks, with the recording standing in for the PC the Agent runs on.</summary>
    [Fact]
    public async Task A_recorded_PCs_checks_read_the_same_facts_through_the_agent()
    {
        var recording = RecordingLibrary.Load("sample/sample-laptop");
        var direct = new RecordingReplay(recording);
        await using var agent = await StartAsync(TableWmi.From(recording));
        var adapter = new DomainSnapshotWmiAdapter(agent.Bridge);

        async Task Same<T>(Func<IWmiSource, Task<T>> read) =>
            Assert.Equal(Json(await read(direct.Wmi)), Json(await read(adapter)));

        await Same(w => BatteryReader.ReadWmiAsync(w, Ct));
        await Same(w => BatteryReader.ReadProcessorPerformanceWmiAsync(w, Ct));
        await Same(w => new WmiBatteryPowerSource(w, readPowerPolicy: () => null, isHp: () => false, isLenovo: () => false).ReadActivePlanAsync(Ct));
        await Same(w => DriveReader.ReadWmiAsync(w, Ct));
        await Same(w => new WmiNetworkSource(w, direct.Registry).ReadAdaptersAsync(Ct));
        await Same(w => new WmiNetworkSource(w, direct.Registry).ReadIpConfigAsync(Ct));
        await Same(w => new WmiDeviceDriverSource(w).ReadProblemDevicesAsync(Ct));
        await Same(w => new WmiDeviceDriverSource(w).ReadDriversAsync(Ct));
        await Same(w => new WmiResourceHogsSource(w, direct.Registry).ReadUptimeAsync(Ct));
        await Same(w => new WmiResourceHogsSource(w, direct.Registry).ReadMemoryAsync(Ct));
        // The recorded rule actions are bytes, as Defender gives them.
        await Same(async w => WmiSecurityEssentialsSource.Asr((await w.QueryAsync(WmiSecurityEssentialsSource.DefenderNamespace, WmiSecurityEssentialsSource.DefenderPreferenceSql, Ct)).Rows![0]));
        foreach (var (ns, sql) in new[]
                 {
                     (WmiSecurityEssentialsSource.Cimv2, WmiSecurityEssentialsSource.OsSql),
                     (WmiSecurityEssentialsSource.Cimv2, WmiSecurityEssentialsSource.DrivesSql),
                     (WmiSecurityEssentialsSource.BitLockerNamespace, WmiSecurityEssentialsSource.EncryptionSql),
                     (WmiSecurityEssentialsSource.DefenderNamespace, WmiSecurityEssentialsSource.DefenderStatusSql),
                     (WmiSecurityEssentialsSource.SecurityCenterNamespace, WmiSecurityEssentialsSource.AntivirusSql),
                     (WmiSecurityEssentialsSource.FirewallNamespace, WmiSecurityEssentialsSource.FirewallSql),
                 })
            await SameRowsAsync(direct.Wmi, adapter, ns, sql);
    }

    [Fact]
    public async Task A_PC_without_a_battery_has_none_rather_than_a_failed_read()
    {
        var pc = SamplePc.Hp();
        foreach (var c in new[] { "BatteryStaticData", "BatteryFullChargedCapacity", "BatteryCycleCount", "BatteryStatus", "BatteryTemperature" })
            pc.Fail(@"root\wmi", c, "NotSupported (0x8004100C): Not supported");
        pc.Add(@"root\cimv2", "Win32_Battery");
        await using var agent = await StartAsync(pc);

        Assert.Empty((await BatteryReader.ReadWmiAsync(new DomainSnapshotWmiAdapter(agent.Bridge), Ct))!);
    }

    [Fact]
    public async Task A_part_that_cannot_be_read_fails_with_WMIs_own_error_and_leaves_the_rest()
    {
        var pc = SamplePc.Hp();
        const string missing = "InvalidClass (0x80041010): Invalid class";
        pc.Fail(WmiSecurityEssentialsSource.DefenderNamespace, "MSFT_MpPreference", missing);
        await using var agent = await StartAsync(pc);
        var adapter = new DomainSnapshotWmiAdapter(agent.Bridge);

        var preferences = await adapter.QueryAsync(WmiSecurityEssentialsSource.DefenderNamespace, WmiSecurityEssentialsSource.DefenderPreferenceSql, Ct);
        Assert.Equal(missing, preferences.Error);
        Assert.True((await adapter.QueryAsync(WmiSecurityEssentialsSource.DefenderNamespace, WmiSecurityEssentialsSource.DefenderStatusSql, Ct)).Success);
        Assert.True((await adapter.QueryAsync(WmiSecurityEssentialsSource.FirewallNamespace, WmiSecurityEssentialsSource.FirewallSql, Ct)).Success);
    }

    [Fact]
    public async Task Drives_the_agent_cannot_list_are_a_failed_read_not_an_empty_one()
    {
        var pc = SamplePc.Hp();
        pc.Fail(DriveReader.StorageNamespace, "MSFT_PhysicalDisk", "Access denied");
        await using var agent = await StartAsync(pc);

        Assert.Null(await agent.Bridge.ReadDrivesAsync(Ct));
        Assert.False((await new DomainSnapshotWmiAdapter(agent.Bridge).QueryAsync(DriveReader.StorageNamespace, DriveReader.DiskSql, Ct)).Success);
    }

    [Fact]
    public async Task Crash_dumps_are_listed_from_the_windows_folder()
    {
        var windows = Directory.CreateTempSubdirectory("rpd-crash-").FullName;
        try
        {
            void Write(params string[] path)
            {
                var file = Path.Combine([windows, .. path]);
                Directory.CreateDirectory(Path.GetDirectoryName(file)!);
                File.WriteAllText(file, "dump");
            }
            Write("Minidump", "122326-1.dmp");
            Write("Minidump", "notes.txt");
            Write("MEMORY.DMP");
            Write("LiveKernelReports", "WATCHDOG", "WATCHDOG-1.dmp");

            var crashes = await new WindowsSnapshotReader(SamplePc.Hp(), windows).ReadCrashInfoAsync(Ct);

            Assert.True(crashes.Ok, crashes.Error);
            Assert.Equal("122326-1.dmp", Assert.Single(crashes.Minidumps).Name);
            Assert.Equal(4, crashes.MemoryDump.SizeBytes);
            Assert.Equal("WATCHDOG", Assert.Single(crashes.LiveKernelFolders));
            Assert.EndsWith("WATCHDOG", Assert.Single(crashes.LiveKernelReports).Folder);
        }
        finally { Directory.Delete(windows, recursive: true); }
    }

    [Fact]
    public async Task The_crash_check_finds_the_dumps_the_agent_listed()
    {
        var when = new DateTimeOffset(2026, 12, 20, 8, 30, 0, TimeSpan.Zero);
        Agent.Grpc.V1.CrashDumpFileInfo Dump(string folder, string name) => new()
            { Folder = folder, Name = name, SizeBytes = 1234, LastModifiedAt = DomainSnapshotBuilders.ToTimestamp(when) };
        await using var agent = await GrpcTestHarness.StartAsync(new AgentControlHandlerDependencies(), Ct, customHandlers: new AgentControlHandlers
        {
            ReadCrashInfoAsync = _ => Task.FromResult(DomainSnapshotBuilders.BuildCrashInfo(
                minidumps: [Dump(@"C:\WINDOWS\Minidump", "122026-1.dmp")],
                memoryDump: Dump(@"C:\WINDOWS", "MEMORY.DMP"),
                liveKernelReports: [Dump(@"C:\WINDOWS\LiveKernelReports\WATCHDOG", "WATCHDOG-1.dmp"), Dump(@"C:\WINDOWS\LiveKernelReports\USBHUB3", "USB-1.dmp")],
                liveKernelFolders: ["WATCHDOG", "USBHUB3"])),
        });
        var source = new WmiCrashDumpSource(new DomainSnapshotWmiAdapter(agent.Bridge), @"C:\Windows");

        var dumps = await source.ReadMinidumpsAsync(Ct);
        Assert.Equal(["122026-1.dmp", "MEMORY.DMP"], dumps.Select(d => d.FileName).Order(StringComparer.Ordinal));
        Assert.All(dumps, d => Assert.Equal(when, d.Created));
        Assert.Equal("WATCHDOG-1.dmp", Assert.Single(await source.ReadLiveKernelReportsAsync(Ct)).FileName);
    }

    [Theory]
    [InlineData("SELECT Name FROM Win32_PnPEntity")] // the snapshots only hold some of the devices
    [InlineData("SELECT Name FROM Win32_PnPEntity WHERE PNPClass = 'Camera'")]
    [InlineData("SELECT Name, NoSuchProperty FROM Win32_Service")]
    [InlineData("SELECT Name FROM CIM_DataFile WHERE Drive = 'C:' AND Path = '\\\\Users\\\\'")]
    public async Task A_question_the_snapshots_cannot_answer_in_full_fails(string wql)
    {
        await using var agent = await StartAsync(SamplePc.Hp());
        var answer = await new DomainSnapshotWmiAdapter(agent.Bridge).QueryAsync(@"root\cimv2", wql, Ct);
        Assert.False(answer.Success);
        Assert.NotEmpty(answer.Error!);
    }

    [Fact]
    public async Task On_other_systems_the_agent_says_the_snapshots_are_not_available()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Windows has the snapshots.");
        await using var agent = await GrpcTestHarness.StartAsync(new AgentControlHandlerDependencies(), Ct);
        using var client = GrpcDomainReadClient.Create(agent.EndPoint.Address);

        async Task NotAvailable<T>(Task<DomainReadResult<T>> read) where T : class
        {
            var answer = await read;
            Assert.Equal(StatusCode.Unimplemented, answer.GrpcStatusCode);
            Assert.Null(answer.Snapshot);
            Assert.Contains("not available on this operating system", answer.Error);
        }

        await NotAvailable(client.ReadHardwareInventoryAsync(Ct));
        await NotAvailable(client.ReadDeviceDriversAsync(Ct));
        await NotAvailable(client.ReadResourceUsageAsync(Ct));
        await NotAvailable(client.ReadNetworkAdaptersAsync(Ct));
        await NotAvailable(client.ReadCrashInfoAsync(Ct));
        await NotAvailable(client.ReadBatteryInfoAsync(Ct));
        await NotAvailable(client.ReadSecurityPostureAsync(Ct));
        await NotAvailable(client.ReadBiosSettingsAsync(Ct));
        await NotAvailable(client.ListRestorePointsAsync(Ct));
    }

    private static Task<GrpcTestHarness> StartAsync(IWmiSource pc)
    {
        var reader = new WindowsSnapshotReader(pc);
        return GrpcTestHarness.StartAsync(new AgentControlHandlerDependencies(), Ct, customHandlers: new AgentControlHandlers
        {
            ReadHardwareInventoryAsync = reader.ReadHardwareInventoryAsync,
            ReadDeviceDriversAsync = reader.ReadDeviceDriversAsync,
            ReadResourceUsageAsync = reader.ReadResourceUsageAsync,
            ReadNetworkAdaptersAsync = reader.ReadNetworkAdaptersAsync,
            ReadBatteryInfoAsync = reader.ReadBatteryInfoAsync,
            ReadSecurityPostureAsync = reader.ReadSecurityPostureAsync,
            ReadBiosSettingsAsync = reader.ReadBiosSettingsAsync,
            ListRestorePointsAsync = reader.ListRestorePointsAsync,
            ReadDrivesAsync = AgentControlHandlerFactory.Create(new AgentControlHandlerDependencies { DriveReader = ct => DriveReader.ReadWmiAsync(pc, ct) }).ReadDrivesAsync,
        });
    }

    private static async Task SameAsync<T>(IWmiSource pc, IWmiSource throughAgent, Func<IWmiSource, Task<T>> read) =>
        Assert.Equal(Json(await read(pc)), Json(await read(throughAgent)));

    private static async Task SameRowsAsync(IWmiSource pc, IWmiSource throughAgent, string ns, string wql)
    {
        var expected = await pc.QueryAsync(ns, wql, Ct);
        var actual = await throughAgent.QueryAsync(ns, wql, Ct);
        Assert.True(expected.Success, expected.Error);
        Assert.True(actual.Success, actual.Error);
        Assert.NotEmpty(expected.Rows!);
        Assert.Equal(Text(expected.Rows!), Text(actual.Rows!));
    }

    private static string Json<T>(T value) => JsonSerializer.Serialize(value, new JsonSerializerOptions { WriteIndented = true });

    /// <summary>Rows as text, property by property. To a check (<see cref="WmiRow"/>) empty text is no value, a number as text is the number, and dates are moments (a day without a time, written with asterisks, is its midnight).</summary>
    private static string Text(IReadOnlyList<WmiRow> rows) => string.Join("\n", rows
        .Select(r => string.Join(" | ", r.Values.OrderBy(v => v.Key, StringComparer.OrdinalIgnoreCase)
            .Select(v => v.Key + "=" + (CimDateTime.Parse(r.Str(v.Key).Replace("******+***", "000000+000")) is { } date && r.Str(v.Key).Length == 25 ? date.ToUniversalTime().ToString("u")
                : v.Value.ValueKind is JsonValueKind.Null || v.Value.ValueKind == JsonValueKind.String && v.Value.GetString()!.Trim() == "" ? ""
                : v.Value.ValueKind == JsonValueKind.String ? v.Value.GetString()!.Trim() : v.Value.GetRawText()))))
        .Order(StringComparer.Ordinal));
}

/// <summary>A PC's WMI as tables: each class's rows with all their properties, answering any query on them.</summary>
internal sealed class TableWmi : IWmiSource
{
    private readonly Dictionary<string, List<Dictionary<string, object?>>> _tables = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _failures = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, WmiQueryResult> _exact = new(StringComparer.OrdinalIgnoreCase);

    private static string Key(string ns, string className) => ns + ":" + className;

    public void Add(string ns, string className, params Dictionary<string, object?>[] rows)
    {
        _failures.Remove(Key(ns, className));
        _tables[Key(ns, className)] = rows.Select(r => new Dictionary<string, object?>(r, StringComparer.OrdinalIgnoreCase)).ToList();
    }

    public void Fail(string ns, string className, string error) => _failures[Key(ns, className)] = error;

    public void Set(string ns, string className, string property, object? value) => _tables[Key(ns, className)][0][property] = value;

    public void Exact(string ns, string wql, WmiQueryResult answer) => _exact[Key(ns, wql)] = answer;

    public Task<WmiQueryResult> QueryAsync(string wmiNamespace, string wql, CancellationToken ct = default) => Task.FromResult(Answer(wmiNamespace, wql));

    private WmiQueryResult Answer(string ns, string wql)
    {
        if (_exact.TryGetValue(Key(ns, wql), out var exact)) return exact;
        if (WqlQuery.Parse(wql) is not { } query) return WmiQueryResult.Failed(ns, wql, "InvalidQuery (0x80041017): Invalid query");
        if (_failures.TryGetValue(Key(ns, query.ClassName), out var error)) return WmiQueryResult.Failed(ns, wql, error);
        if (!_tables.TryGetValue(Key(ns, query.ClassName), out var table)) return WmiQueryResult.Failed(ns, wql, "InvalidClass (0x80041010): Invalid class");
        var rows = table.Select(WmiRow.From).Where(r => query.Where?.Matches(r) != false);
        return new(ns, wql, rows.Select(r => new WmiRow(query.Properties.ToDictionary(p => p, p => r.Values.TryGetValue(p, out var v) ? v : JsonSerializer.SerializeToElement<object?>(null)))).ToList());
    }

    /// <summary>A recording's WMI answers as tables: a class several queries asked for gets all their properties, joined row by row.</summary>
    public static TableWmi From(MachineRecording recording)
    {
        var pc = new TableWmi();
        foreach (var call in recording.Calls.Where(c => c.Kind == RecordedCall.WmiKind).DistinctBy(c => c.Query))
        {
            var answer = call.ToWmiResult();
            if (WqlQuery.Parse(call.Query) is not { } query) { pc.Exact(call.Namespace!, call.Query!, answer); continue; }
            var key = Key(call.Namespace!, query.ClassName);
            if (answer.Rows is null) { pc._failures.TryAdd(key, answer.Error!); continue; }
            if (!pc._tables.TryGetValue(key, out var table)) pc._tables[key] = table = [];
            while (table.Count < answer.Rows.Count) table.Add(new(StringComparer.OrdinalIgnoreCase));
            for (var i = 0; i < answer.Rows.Count; i++)
            {
                foreach (var (name, value) in answer.Rows[i].Values) table[i][name] = value;
                // What every row of a filtered query has.
                foreach (var c in query.Where is { } where ? where.Leaves.Where(l => l.Operator == "=") : []) table[i].TryAdd(c.Property, c.Value);
            }
        }
        return pc;
    }
}

/// <summary>A made-up HP laptop, with every class and property the app's checks ask for.</summary>
internal static class SamplePc
{
    private const string Cimv2 = @"root\cimv2";
    private const string Wmi = @"root\wmi";
    private const string Net = @"root\StandardCimv2";
    private const string DiskId = @"{1}\\PC1\root/Microsoft/Windows/Storage/Providers_v2\SPACES_PhysicalDisk.ObjectId=""{dd282e87-0000-0000-0000-000000000000}:PD:{12d8ecbc-0000-0000-0000-000000000000}""";

    private static Dictionary<string, object?> Row(params (string Name, object? Value)[] values) => values.ToDictionary(v => v.Name, v => v.Value);

    public static TableWmi Hp()
    {
        var pc = new TableWmi();
        const string battery = @"ACPI\PNP0C0A\1_0";
        pc.Add(Wmi, "BatteryStaticData", Row(("InstanceName", battery), ("Capabilities", 0x80000005), ("Chemistry", 0x4E4F494CL), ("DesignedCapacity", 60000), ("DeviceName", "Primary"),
            ("ManufactureName", "333-54-2C-A"), ("SerialNumber", "BAT-1"), ("ManufactureDate", "20240115000000.000000-000")));
        pc.Add(Wmi, "BatteryFullChargedCapacity", Row(("InstanceName", battery), ("FullChargedCapacity", 48000)));
        pc.Add(Wmi, "BatteryCycleCount", Row(("InstanceName", battery), ("CycleCount", 212)));
        pc.Add(Wmi, "BatteryStatus", Row(("InstanceName", battery), ("PowerOnline", false), ("Charging", false), ("Discharging", true), ("RemainingCapacity", 24000), ("DischargeRate", 9100),
            ("ChargeRate", null), ("Voltage", 11400), ("Critical", false)));
        pc.Add(Wmi, "BatteryTemperature", Row(("InstanceName", battery), ("Temperature", 3042)));
        pc.Add(Wmi, "Lenovo_BatteryInformation", Row(("InstanceName", battery), ("CurrentSetting", "Condition,Good")), Row(("InstanceName", battery), ("CurrentSetting", "Mode,Conservation")));
        pc.Add(Wmi, "Lenovo_BiosSetting", Row(("CurrentSetting", "USBPortAccess,Enable")), Row(("CurrentSetting", "WakeOnLAN,ACOnly")));
        pc.Add(Cimv2, "Win32_Battery", Row(("DeviceID", "SMP-1"), ("Name", "Primary"), ("DesignVoltage", 11550), ("EstimatedChargeRemaining", 51), ("Status", "OK")));
        pc.Add(@"root\cimv2\power", "Win32_PowerPlan",
            Row(("InstanceID", @"Microsoft:PowerPlan\{381b4222-f694-41f0-9685-ff5bb260df2e}"), ("ElementName", "Balanced"), ("IsActive", true)),
            Row(("InstanceID", @"Microsoft:PowerPlan\{a1841308-3541-4fab-bc81-f71556f20b4a}"), ("ElementName", "Power saver"), ("IsActive", false)));
        pc.Add(Cimv2, "Win32_PerfFormattedData_Counters_ProcessorInformation",
            Row(("Name", "0,0"), ("PercentPerformanceLimit", 1), ("PercentofMaximumFrequency", 1)),
            Row(("Name", "_Total"), ("PercentPerformanceLimit", 100), ("PercentofMaximumFrequency", 87)));
        pc.Add(@"root\HP\InstrumentedBIOS", "HP_BIOSEnumeration",
            Row(("Name", "Battery Health Manager"), ("CurrentValue", "Let HP manage my battery charging"), ("PossibleValues", new[] { "Let HP manage my battery charging", "Maximize my battery health" })),
            Row(("Name", "USB Port"), ("CurrentValue", "Disable"), ("PossibleValues", new[] { "Disable", "Enable" })));
        pc.Add(@"root\dcim\sysman\biosattributes", "EnumerationAttribute",
            Row(("AttributeName", "UsbPortsFront"), ("DisplayName", "Front USB Ports"), ("CurrentValue", new[] { "Enabled" }), ("PossibleValue", new[] { "Enabled", "Disabled" })));

        Dictionary<string, object?> Device(string name, string id, string? kind, int code = 0) => Row(("Name", name), ("DeviceID", id), ("PNPDeviceID", id), ("PNPClass", kind),
            ("Description", name), ("Manufacturer", "Maker"), ("Status", code == 0 ? "OK" : "Error"), ("ConfigManagerErrorCode", code), ("HardwareID", new[] { id }));
        const string wifi = @"PCI\VEN_8086&DEV_7E40\3&11583659";
        const string ethernet = @"PCI\VEN_10EC&DEV_8168\4&1D81E16";
        pc.Add(Cimv2, "Win32_PnPEntity",
            Device("Microsoft AC Adapter", @"ACPI\ACPI0003\1", "Battery"),
            Device("UCM-UCSI ACPI Device", @"ACPI\USBC000\0", "UCM"),
            Device("HID Sensor Collection V2", @"HID\VID_8087&PID_0AC2\6", "Sensor"),
            Device("ACPI Lid", @"ACPI\PNP0C0D\2", "System"),
            Device("Intel(R) Integrated Sensor Solution", @"PCI\VEN_8086&DEV_7E45\3", "System"),
            Device("Unknown device", @"ACPI\HPIC0004\3", null, 28),
            Device("Intel(R) Wi-Fi 6E AX211", wifi, "Net", 10),
            Device("Realtek PCIe GbE Family Controller", ethernet, "Net"),
            Device("HP Webcam", @"USB\VID_04F2&PID_B7E8\7", "Camera"));

        pc.Add(DriveReader.StorageNamespace, "MSFT_PhysicalDisk", Row(("ObjectId", DiskId), ("DeviceId", "0"), ("UniqueId", "eui.0025"), ("FriendlyName", "SAMSUNG MZVL21T0"), ("SerialNumber", "S1"),
            ("MediaType", 4), ("SpindleSpeed", 0), ("BusType", 17), ("HealthStatus", 1), ("OperationalStatus", new[] { 5, 3 }), ("Size", 1024209543168)));
        pc.Add(DriveReader.StorageNamespace, "MSFT_Partition", Row(("DiskNumber", 0), ("DriveLetter", "C")), Row(("DiskNumber", 0), ("DriveLetter", "D")));
        pc.Exact(DriveReader.StorageNamespace, DriveReader.CounterSql(DiskId), new(DriveReader.StorageNamespace, "", [WmiRow.From(Row(
            ("DeviceId", "0"), ("Temperature", 41), ("Wear", 7), ("ReadErrorsUncorrected", 0), ("WriteErrorsUncorrected", 2), ("PowerOnHours", 3120)))]));

        pc.Add(Cimv2, "Win32_ComputerSystem", Row(("Name", "PC1"), ("DNSHostName", "pc1"), ("Manufacturer", "HP"), ("Model", "HP OmniBook"), ("TotalPhysicalMemory", 34000000000), ("Domain", "WORKGROUP"),
            ("SystemFamily", "OmniBook"), ("SystemSKUNumber", "A1B2C3"), ("NumberOfLogicalProcessors", 16)));
        pc.Add(Cimv2, "Win32_ComputerSystemProduct", Row(("Name", "HP OmniBook"), ("Vendor", "HP"), ("IdentifyingNumber", "SN1"), ("SKUNumber", "A1"), ("Version", "SBKPF"), ("UUID", "11111111-2222")));
        pc.Add(Cimv2, "Win32_BaseBoard", Row(("Manufacturer", "HP"), ("Product", "8CBE"), ("Version", "KBC 1"), ("SerialNumber", "B1")));
        pc.Add(Cimv2, "Win32_BIOS", Row(("Manufacturer", "HP"), ("Version", "HPQOEM - 1"), ("ReleaseDate", "20251101000000.000000+000"), ("SerialNumber", "SN1"), ("SMBIOSBIOSVersion", "W73 Ver. 01.05"),
            ("SystemBiosMajorVersion", 5), ("SystemBiosMinorVersion", 27)));
        pc.Add(Cimv2, "Win32_SystemEnclosure", Row(("ChassisTypes", new[] { 10 })));
        pc.Add(Cimv2, "Win32_Processor", Row(("DeviceID", "CPU0"), ("Name", "Intel Core Ultra 7"), ("Manufacturer", "GenuineIntel"), ("ProcessorType", 3), ("SocketDesignation", "U3E1"), ("NumberOfCores", 12),
            ("NumberOfLogicalProcessors", 16), ("CurrentClockSpeed", 1700), ("MaxClockSpeed", 2100), ("LoadPercentage", 0), ("AddressWidth", 64), ("Architecture", 9)));
        pc.Add(Cimv2, "Win32_PhysicalMemory", Row(("DeviceLocator", "DIMM 0"), ("BankLabel", "BANK 0"), ("FormFactor", 12), ("SMBIOSMemoryType", 34), ("Capacity", 17179869184), ("Speed", 5600),
            ("ConfiguredClockSpeed", 5200), ("Manufacturer", "Samsung"), ("PartNumber", "M425"), ("SerialNumber", "M1")));
        pc.Add(Cimv2, "Win32_DiskDrive", Row(("Index", 0), ("DeviceID", @"\\.\PHYSICALDRIVE0"), ("Name", @"\\.\PHYSICALDRIVE0"), ("InterfaceType", "SCSI"), ("MediaType", "Fixed hard disk media"),
            ("Manufacturer", "(Standard disk drives)"), ("Model", "SAMSUNG MZVL21T0"), ("SerialNumber", "S1"), ("Description", "Disk drive"), ("Size", 1024203640320), ("Partitions", 3), ("Status", "OK")));
        pc.Add(Cimv2, "Win32_LogicalDisk", Row(("DeviceID", "C:"), ("VolumeName", "Windows"), ("FileSystem", "NTFS"), ("Size", 1000000000000), ("FreeSpace", 400000000000), ("DriveType", 3)),
            Row(("DeviceID", "E:"), ("DriveType", 5)));
        pc.Add(Cimv2, "Win32_VideoController", Row(("Name", "Intel Arc"), ("Caption", "Intel Arc"), ("AdapterCompatibility", "Intel Corporation"), ("VideoProcessor", "Arc"),
            ("VideoModeDescription", "2880 x 1800 x 4294967296 colors"), ("DriverVersion", "32.0.101.6129"), ("DriverDate", "20251001000000.000000-000"), ("AdapterRAM", 2147479552), ("Status", "OK"), ("PNPDeviceID", @"PCI\VEN_8086")));
        pc.Add(Cimv2, "Win32_NetworkAdapter",
            Row(("DeviceID", "1"), ("GUID", "{AAAA}"), ("Name", "Intel(R) Wi-Fi 6E AX211"), ("Description", "Intel(R) Wi-Fi 6E AX211"), ("Manufacturer", "Intel Corporation"), ("AdapterType", "Ethernet 802.3"),
                ("MACAddress", "02:00:00:00:00:01"), ("PhysicalAdapter", true), ("NetEnabled", true), ("NetConnectionID", "Wi-Fi"), ("NetConnectionStatus", 2), ("Speed", 1200000000)),
            Row(("DeviceID", "2"), ("GUID", "{CCCC}"), ("Name", "WAN Miniport (IP)"), ("Description", "WAN Miniport (IP)"), ("Manufacturer", "Microsoft"), ("PhysicalAdapter", false)));
        pc.Add(Cimv2, "Win32_OperatingSystem", Row(("Caption", "Microsoft Windows 11 Pro"), ("Version", "10.0.26200"), ("BuildNumber", "26200"), ("OSArchitecture", "64-bit"), ("OperatingSystemSKU", 48), ("SystemDrive", "C:"),
            ("InstallDate", "20250310093015.000000-420"), ("LastBootUpTime", "20261220071500.500000-420"), ("LocalDateTime", "20261223223000.123000-420"),
            ("TotalVisibleMemorySize", 33203125), ("FreePhysicalMemory", 12000000), ("TotalVirtualMemorySize", 40000000), ("FreeVirtualMemory", 9000000)));
        pc.Add(Cimv2, "Win32_QuickFixEngineering", Row(("HotFixID", "KB5070001"), ("Description", "Security Update"), ("InstalledOn", "12/10/2026")));
        pc.Add(Cimv2, "Win32_Service",
            Row(("Name", "Audiosrv"), ("DisplayName", "Windows Audio"), ("State", "Running"), ("StartMode", "Auto"), ("StartName", @"NT AUTHORITY\LocalService"), ("Description", "Manages audio."),
                ("PathName", @"C:\WINDOWS\System32\svchost.exe"), ("ExitCode", 0), ("ProcessId", 2100)),
            Row(("Name", "WSearch"), ("DisplayName", "Windows Search"), ("State", "Stopped"), ("StartMode", "Disabled"), ("StartName", "LocalSystem"), ("Description", ""), ("ExitCode", 2147943467), ("ProcessId", 0)));
        pc.Add(Cimv2, "Win32_PnPSignedDriver",
            Row(("DeviceName", "Realtek Audio"), ("Description", "Realtek Audio"), ("DeviceID", @"HDAUDIO\FUNC_01"), ("HardWareID", @"HDAUDIO\FUNC_01&VEN_10EC"), ("DeviceClass", "MEDIA"), ("InfName", "oem5.inf"),
                ("Manufacturer", "Realtek"), ("DriverProviderName", "Realtek"), ("DriverVersion", "6.0.1"), ("DriverDate", "20250101000000.******+***"), ("IsSigned", true)),
            Row(("DeviceName", "Volume"), ("DeviceID", @"STORAGE\VOLUME"), ("DeviceClass", "VOLUME"), ("IsSigned", null)));
        pc.Add(Cimv2, "Win32_SoundDevice", Row(("Name", "Realtek Audio"), ("DeviceID", @"HDAUDIO\FUNC_01"), ("Manufacturer", "Realtek"), ("Status", "OK"), ("ConfigManagerErrorCode", 0)));
        pc.Add(Cimv2, "Win32_PageFileUsage", Row(("Name", @"C:\pagefile.sys"), ("AllocatedBaseSize", 8192), ("CurrentUsage", 310), ("PeakUsage", 900)));
        pc.Add(Cimv2, "Win32_Process",
            Row(("ProcessId", 4), ("ParentProcessId", 0), ("Name", "System"), ("WorkingSetSize", 1), ("PrivatePageCount", 1), ("UserModeTime", 0), ("KernelModeTime", 5), ("ReadTransferCount", 1), ("WriteTransferCount", 1), ("HandleCount", 9), ("ThreadCount", 3)),
            Row(("ProcessId", 5120), ("ParentProcessId", 900), ("Name", "chrome.exe"), ("CreationDate", "20261223080000.000000-420"), ("WorkingSetSize", 734003200), ("PrivatePageCount", 612368384), ("UserModeTime", 98000000000),
                ("KernelModeTime", 12000000000), ("ReadTransferCount", 5000000000), ("WriteTransferCount", 700000), ("HandleCount", 1200), ("ThreadCount", 44)));

        pc.Add(Cimv2, "Win32_NetworkAdapterConfiguration", Row(("SettingID", "{AAAA}"), ("Description", "Intel(R) Wi-Fi 6E AX211"), ("IPEnabled", true), ("IPAddress", new[] { "192.168.1.20", "fe80::1" }),
            ("DefaultIPGateway", new[] { "192.168.1.1" }), ("DNSServerSearchOrder", new[] { "1.1.1.1" }), ("DHCPEnabled", true)));
        Dictionary<string, object?> Adapter(string name, string guid, string description, string pnp, int medium, bool up, bool hardware) => Row(("Name", name), ("InterfaceDescription", description), ("DeviceID", guid),
            ("PnPDeviceID", pnp), ("InterfaceOperationalStatus", up ? 1 : 2), ("HardwareInterface", hardware), ("Hidden", !hardware), ("Virtual", !hardware), ("NdisPhysicalMedium", medium), ("InterfaceType", medium == 14 ? 6 : null),
            ("PermanentAddress", "020000000001"), ("NetworkAddresses", new[] { "020000000002" }), ("MediaConnectState", up ? 1 : 2), ("MediaDuplexState", up ? 2 : 0),
            ("ReceiveLinkSpeed", up ? 1200000000 : null), ("TransmitLinkSpeed", up ? 1200000000 : null));
        pc.Add(Net, "MSFT_NetAdapter",
            Adapter("Wi-Fi", "{AAAA}", "Intel(R) Wi-Fi 6E AX211", wifi, 9, true, true),
            Adapter("Ethernet", "{BBBB}", "Realtek PCIe GbE Family Controller", ethernet, 14, false, true),
            Adapter("Local Area Connection* 1", "{CCCC}", "WAN Miniport (IP)", @"SWD\MSRRAS\MS_NDISWANIP", 9, true, false));
        pc.Add(Net, "MSFT_NetAdapterStatisticsSettingData", Row(("Name", "Wi-Fi"), ("ReceivedUnicastPackets", 900), ("ReceivedMulticastPackets", 90), ("ReceivedBroadcastPackets", 9), ("SentUnicastPackets", 500),
            ("SentMulticastPackets", 50), ("SentBroadcastPackets", 5), ("ReceivedPacketErrors", 3), ("OutboundPacketErrors", 0), ("ReceivedDiscardedPackets", 1), ("OutboundDiscardedPackets", 0)));
        pc.Add(Net, "MSFT_NetAdapterAdvancedPropertySettingData",
            Row(("Name", "Ethernet"), ("RegistryKeyword", "*SpeedDuplex"), ("RegistryValue", new[] { "0" }), ("DisplayValue", "Auto Negotiation"), ("ValidRegistryValues", new[] { "0", "6" }), ("ValidDisplayValues", new[] { "Auto Negotiation", "1.0 Gbps Full Duplex" })),
            Row(("Name", "Ethernet"), ("RegistryKeyword", "*FlowControl"), ("RegistryValue", new[] { "3" }), ("DisplayValue", "On")));
        pc.Add(Cimv2, "Win32_PnPAllocatedResource",
            Row(("Antecedent", "Win32_IRQResource.IRQNumber=17"), ("Dependent", "Win32_PnPEntity.DeviceID=\"" + ethernet.Replace(@"\", @"\\") + "\"")),
            Row(("Antecedent", "Win32_IRQResource.IRQNumber=4294967280"), ("Dependent", "Win32_PnPEntity.DeviceID=\"" + wifi.Replace(@"\", @"\\") + "\"")));

        pc.Add(@"root\SecurityCenter2", "AntiVirusProduct", Row(("displayName", "Windows Defender"), ("productState", 397568)));
        pc.Add(@"root\cimv2\Security\MicrosoftVolumeEncryption", "Win32_EncryptableVolume", Row(("DriveLetter", "C:"), ("ProtectionStatus", 0), ("ConversionStatus", 1), ("IsVolumeInitializedForProtection", false)));
        pc.Add(@"root\Microsoft\Windows\Defender", "MSFT_MpComputerStatus", Row(("AMRunningMode", "Normal"), ("RealTimeProtectionEnabled", true), ("IsTamperProtected", false)));
        pc.Add(@"root\Microsoft\Windows\Defender", "MSFT_MpPreference", Row(("PUAProtection", 1), ("EnableNetworkProtection", 0), ("MAPSReporting", 2),
            ("AttackSurfaceReductionRules_Ids", new[] { "56a863a9-875e-4185-98a7-b882c64b5ce5" }), ("AttackSurfaceReductionRules_Actions", new[] { 1 })));
        pc.Add(Net, "MSFT_NetFirewallProfile", Row(("Name", "Domain"), ("Enabled", 1)), Row(("Name", "Private"), ("Enabled", 1)), Row(("Name", "Public"), ("Enabled", 0)));
        pc.Add(@"root\default", "SystemRestore", Row(("SequenceNumber", 12), ("Description", "Windows Update"), ("CreationTime", "20261220090000.000000-000"), ("RestorePointType", 0)));
        return pc;
    }
}
