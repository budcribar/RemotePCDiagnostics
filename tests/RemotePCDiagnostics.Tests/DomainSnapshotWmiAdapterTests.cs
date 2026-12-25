using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

public sealed class DomainSnapshotWmiAdapterTests
{
    [Fact]
    public async Task DispatchesHardwareDriversResourcesNetworkBatterySecurityAndRestorePoints()
    {
        var adapter = new DomainSnapshotWmiAdapter(new FakeDomainReadSource());

        var cs = await adapter.QueryAsync(@"root\cimv2", "SELECT Manufacturer, Model FROM Win32_ComputerSystem");
        Assert.True(cs.Success);
        Assert.Equal("Dell", cs.Rows![0].Values["Manufacturer"].GetString());

        var drv = await adapter.QueryAsync(@"root\cimv2", "SELECT DeviceName FROM Win32_PnPSignedDriver");
        Assert.True(drv.Success);
        Assert.Equal("Audio", drv.Rows![0].Values["DeviceName"].GetString());

        var proc = await adapter.QueryAsync(@"root\cimv2", "SELECT ProcessId, Name FROM Win32_Process");
        Assert.True(proc.Success);
        Assert.Equal(42, proc.Rows![0].Values["ProcessId"].GetInt32());

        var net = await adapter.QueryAsync(@"root\cimv2", "SELECT IPAddress FROM Win32_NetworkAdapterConfiguration");
        Assert.True(net.Success);
        Assert.Equal("10.0.0.2", net.Rows![0].Values["IPAddress"][0].GetString());

        var bat = await adapter.QueryAsync(@"root\cimv2", "SELECT EstimatedChargeRemaining FROM Win32_Battery");
        Assert.True(bat.Success);
        Assert.Equal(90, bat.Rows![0].Values["EstimatedChargeRemaining"].GetInt32());

        var av = await adapter.QueryAsync(@"root\SecurityCenter2", "SELECT displayName FROM AntiVirusProduct");
        Assert.True(av.Success);
        Assert.Equal("Defender", av.Rows![0].Values["displayName"].GetString());

        var rp = await adapter.QueryAsync(@"root\default", "SELECT SequenceNumber FROM SystemRestore");
        Assert.True(rp.Success);
        Assert.Equal(5, rp.Rows![0].Values["SequenceNumber"].GetInt32());
    }

    [Fact]
    public async Task StartupQueries_AreAnswered_AndAnOlderAgentSaysItCantListTasks()
    {
        var auto = new SystemServiceFact("A", "A", "Running", "Auto", @"C:\a.exe", 0, 4);
        var source = new FakeDomainReadSource(services: [auto, auto with { Name = "B", StartMode = "Manual" }],
            startupTasks: [new(@"\T", "HP", "x.exe", true, true, false)]);
        var adapter = new DomainSnapshotWmiAdapter(source);
        var services = await adapter.QueryAsync(@"root\cimv2", Core.Startup.StartupReader.ServicesSql);
        Assert.Equal("A", Assert.Single(services.Rows!).Str("Name"));
        var tasks = await adapter.QueryAsync(Core.Platform.StartupTaskList.Namespace, Core.Platform.StartupTaskList.Query);
        Assert.Equal(new StartupTaskFact(@"\T", "HP", "x.exe", true, true, false), Core.Platform.StartupTaskList.FromRow(Assert.Single(tasks.Rows!)));
        Assert.True((await adapter.QueryAsync(@"root\cimv2", Core.Areas.WmiResourceHogsSource.ProcessesSql)).Success);

        var old = await new DomainSnapshotWmiAdapter(new FakeDomainReadSource()).QueryAsync(Core.Platform.StartupTaskList.Namespace, Core.Platform.StartupTaskList.Query);
        Assert.False(old.Success);
        Assert.Contains("can't list scheduled tasks", old.Error);
    }

    [Fact]
    public async Task PropagatesFieldLevelProblem_AndFailsOnUnmappedClass()
    {
        var adapter = new DomainSnapshotWmiAdapter(new FakeDomainReadSource(servicesError: "Access denied (0x5)"));

        var svc = await adapter.QueryAsync(@"root\cimv2", "SELECT Name FROM Win32_Service");
        Assert.False(svc.Success);
        Assert.Equal("Access denied (0x5)", svc.Error);

        var bios = await adapter.QueryAsync(@"root\cimv2", "SELECT Manufacturer FROM Win32_BIOS");
        Assert.True(bios.Success);
        Assert.Equal("Dell", bios.Rows![0].Values["Manufacturer"].GetString());

        var unknown = await adapter.QueryAsync(@"root\cimv2", "SELECT * FROM Win32_UnknownThing");
        Assert.False(unknown.Success);
        Assert.Contains("Win32_UnknownThing", unknown.Error);
    }

    [Fact]
    public async Task SingleFlightCoalescesConcurrentReads_IsolatesCancellation_AndInvalidateClearsCache()
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = 0;
        var source = new FakeDomainReadSource(onDriversRead: async ct =>
        {
            Interlocked.Increment(ref calls);
            started.TrySetResult();
            await gate.Task.WaitAsync(ct);
        });
        var adapter = new DomainSnapshotWmiAdapter(source);

        using var cts1 = new CancellationTokenSource();
        var t1 = adapter.QueryAsync(@"root\cimv2", "SELECT DeviceName FROM Win32_PnPSignedDriver", cts1.Token);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var t2 = adapter.QueryAsync(@"root\cimv2", "SELECT DeviceName FROM Win32_PnPSignedDriver");

        // Cancelling caller 1 must not abort the shared in-flight read for caller 2.
        cts1.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => t1);

        gate.SetResult();
        var r2 = await t2;
        Assert.True(r2.Success);
        Assert.Equal("Audio", r2.Rows![0].Values["DeviceName"].GetString());
        Assert.Equal(1, calls);

        // Subsequent query within TTL reuses cached snapshot.
        var r3 = await adapter.QueryAsync(@"root\cimv2", "SELECT DeviceName FROM Win32_PnPSignedDriver");
        Assert.True(r3.Success);
        Assert.Equal(1, calls);

        // Invalidate forces a fresh read on the next query.
        adapter.Invalidate();
        var r4 = await adapter.QueryAsync(@"root\cimv2", "SELECT DeviceName FROM Win32_PnPSignedDriver");
        Assert.True(r4.Success);
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task SecurityEssentialsQueries_DontReadTheSlowHardwareInventory()
    {
        const string cimv2 = Core.Security.WmiSecurityEssentialsSource.Cimv2;
        var source = new FakeDomainReadSource(securityDisks: [new("C:", "Windows", "NTFS", 500, 100, 3)]);
        var adapter = new DomainSnapshotWmiAdapter(source);

        var os = await adapter.QueryAsync(cimv2, Core.Security.WmiSecurityEssentialsSource.OsSql);
        Assert.Equal("C:", Assert.Single(os.Rows!).Str("SystemDrive"));
        var drives = await adapter.QueryAsync(cimv2, Core.Security.WmiSecurityEssentialsSource.DrivesSql);
        Assert.Equal(3, Assert.Single(drives.Rows!).Long("DriveType"));
        Assert.Equal(0, source.HardwareReads);
        Assert.Equal(1, source.SecurityReads);
    }

    [Fact]
    public async Task DriveQuery_UsesTheInventory_WhenItIsAlreadyRead_OrTheSecuritySnapshotListsNone()
    {
        const string sql = Core.Areas.WmiHardwareInventorySource.LogicalDrivesSql;
        var inventoryRead = new FakeDomainReadSource(securityDisks: [new("C:", "", "NTFS", 500, 100, 3)], hardwareDisks: [new("D:", "", "NTFS", 500, 100, 3)]);
        var adapter = new DomainSnapshotWmiAdapter(inventoryRead);
        Assert.True((await adapter.QueryAsync(@"root\cimv2", "SELECT Manufacturer FROM Win32_BIOS")).Success);
        Assert.Equal("D:", Assert.Single((await adapter.QueryAsync(@"root\cimv2", sql)).Rows!).Str("DeviceID"));
        Assert.Equal((1, 0), (inventoryRead.HardwareReads, inventoryRead.SecurityReads));

        var noSecurityDisks = new FakeDomainReadSource(hardwareDisks: [new("D:", "", "NTFS", 500, 100, 3)]);
        Assert.Equal("D:", Assert.Single((await new DomainSnapshotWmiAdapter(noSecurityDisks).QueryAsync(@"root\cimv2", sql)).Rows!).Str("DeviceID"));
        Assert.Equal((1, 1), (noSecurityDisks.HardwareReads, noSecurityDisks.SecurityReads));
    }

    private sealed class FakeDomainReadSource(string? servicesError = null, Func<CancellationToken, Task>? onDriversRead = null,
        IReadOnlyList<SystemServiceFact>? services = null, IReadOnlyList<StartupTaskFact>? startupTasks = null,
        IReadOnlyList<LogicalDiskFact>? securityDisks = null, IReadOnlyList<LogicalDiskFact>? hardwareDisks = null) : IAgentDomainReadSource
    {
        public int HardwareReads { get; private set; }
        public int SecurityReads { get; private set; }

        public Task<DomainReadSnapshot<HardwareInventoryData>> ReadHardwareInventoryAsync(CancellationToken ct = default)
        {
            HardwareReads++;
            var data = new HardwareInventoryData(
                Computer: new ComputerSystemFact("Dell", "XPS 15", 16_000_000_000, "WORKGROUP", "XPS"),
                Product: null,
                Baseboard: null,
                Bios: new BiosFact("Dell", "1.0", "2026", "SN1", "1.0"),
                ChassisTypes: [10],
                Cpus: [],
                MemoryModules: [],
                DiskDrives: [],
                LogicalDisks: hardwareDisks ?? [],
                Gpus: [],
                NetworkAdapters: [],
                Os: null,
                InstalledUpdates: [],
                Services: services ?? []);
            var problems = servicesError is null ? [] : new[] { new DomainReadProblem("services", servicesError) };
            return Task.FromResult(new DomainReadSnapshot<HardwareInventoryData>(problems.Length == 0, data, problems, servicesError));
        }

        public Task<DomainReadSnapshot<StartupTasksData>> ReadStartupTasksAsync(CancellationToken ct = default) => Task.FromResult(startupTasks is null
            ? new DomainReadSnapshot<StartupTasksData>(false, null, [], IAgentDomainReadSource.NoStartupTasks) : new DomainReadSnapshot<StartupTasksData>(true, new(startupTasks), []));

        public async Task<DomainReadSnapshot<DeviceDriversData>> ReadDeviceDriversAsync(CancellationToken ct = default)
        {
            if (onDriversRead is not null) await onDriversRead(ct);
            return new DomainReadSnapshot<DeviceDriversData>(true,
                new DeviceDriversData([], [new DeviceDriverFact("Audio", "id", "MEDIA", "Realtek", "Realtek", "1.0", "2026", true, "OK", 0, [])], [], []), []);
        }

        public Task<DomainReadSnapshot<ResourceUsageData>> ReadResourceUsageAsync(CancellationToken ct = default) =>
            Task.FromResult(new DomainReadSnapshot<ResourceUsageData>(true,
                new ResourceUsageData(null, null, null, null, 8, [], [new ProcessUsageFact(42, "rpcd", 1024, 512, 1, 2, 10, 2)]), []));

        public Task<DomainReadSnapshot<NetworkAdaptersData>> ReadNetworkAdaptersAsync(CancellationToken ct = default) =>
            Task.FromResult(new DomainReadSnapshot<NetworkAdaptersData>(true,
                new NetworkAdaptersData([new NetworkAdapterFact("eth0", "Ethernet", "NIC", "AA:BB", "Up", true, 1_000_000_000, "", ["10.0.0.2"], [], [], true, "pnp", null, null, null, null)], [], []), []));

        public Task<DomainReadSnapshot<CrashInfoData>> ReadCrashInfoAsync(CancellationToken ct = default) =>
            Task.FromResult(new DomainReadSnapshot<CrashInfoData>(true, new CrashInfoData([], null, [], []), []));

        public Task<DomainReadSnapshot<BatteryInfoData>> ReadBatteryInfoAsync(CancellationToken ct = default) =>
            Task.FromResult(new DomainReadSnapshot<BatteryInfoData>(true,
                new BatteryInfoData([new BatteryUnitFact("b0", "BAT0", "OEM", "SN", "Li-Ion", 90, null, null, null, null, null, null, null, null, null, null, null, null)], true, null, null, null, null, [], [], []), []));

        public Task<DomainReadSnapshot<SecurityPostureData>> ReadSecurityPostureAsync(CancellationToken ct = default)
        {
            SecurityReads++;
            return Task.FromResult(new DomainReadSnapshot<SecurityPostureData>(true,
                new SecurityPostureData("C:", null, null, [new AntivirusProductFact("Defender", 397568)], [], [], securityDisks ?? []), []));
        }

        public Task<DomainReadSnapshot<BiosSettingsData>> ReadBiosSettingsAsync(CancellationToken ct = default) =>
            Task.FromResult(new DomainReadSnapshot<BiosSettingsData>(true, new BiosSettingsData("Dell", []), []));

        public Task<DomainReadSnapshot<RestorePointsData>> ListRestorePointsAsync(CancellationToken ct = default) =>
            Task.FromResult(new DomainReadSnapshot<RestorePointsData>(true,
                new RestorePointsData([new RestorePointFact(5, "Update", DateTimeOffset.UtcNow, "MODIFY_SETTINGS")]), []));
    }
}
