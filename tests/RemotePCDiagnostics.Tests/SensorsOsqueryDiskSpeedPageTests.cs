using System.Globalization;
using Bunit;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Stress;
using RemotePCDiagnostics.Modules.DiskSpeed;
using RemotePCDiagnostics.Modules.Osquery;
using RemotePCDiagnostics.Modules.Sensors;

namespace RemotePCDiagnostics.Tests;

/// <summary>bUnit and plugin registration tests for the Sensors module (<see cref="LibreHardwareMonitorPage"/> and <see cref="SensorsPlugin"/>).</summary>
public sealed class SensorsPageAndPluginTests : BunitContext
{
    private (ResultStore Store, DiagnosticsService Diagnostics) SetupServices(params IDiagnosticModule[] modules)
    {
        var store = new ResultStore();
        var diagnostics = new DiagnosticsService(store, modules);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);
        return (store, diagnostics);
    }

    [Fact]
    public async Task Loading_state_shows_checking_message_when_not_run_and_hides_it_while_running()
    {
        var (store, _) = SetupServices();

        var cut = Render<LibreHardwareMonitorPage>();
        try
        {
            Assert.Contains("Checking temperatures and fan speeds", cut.Markup);
            Assert.Empty(cut.FindAll("[data-testid='lhm-readings']"));
            Assert.Empty(cut.FindAll("[data-testid='lhm-cooling']"));

            // Transition to Running with no prior finished report: status line stays busy with RunningText.
            store.Set(new DiagnosticResult(LibreHardwareMonitorModule.ModuleName, DiagnosticStatus.Running, "Reading…", DateTimeOffset.Now));
            Assert.Contains("Checking temperatures and fan speeds", cut.Markup);
        }
        finally
        {
            await cut.Instance.DisposeAsync();
        }
    }

    [Fact]
    public async Task Populated_report_renders_all_groups_badges_thresholds_and_toggles_details()
    {
        var (store, _) = SetupServices();

        var cpuReal = new SensorReading("AMD Ryzen 9", HardwareKind.Cpu, "CPU Package", SensorKind.Temperature, 62, 40, 78, "°C");
        var cpuApprox = new SensorReading(ThermalZoneFallback.HardwareName, HardwareKind.Cpu, ThermalZoneFallback.SensorName, SensorKind.Temperature, 55, null, null, "°C");
        var cpuPlain = new SensorReading("AMD Ryzen 9", HardwareKind.Cpu, "Custom Die", SensorKind.Temperature, 95, 50, 98, "°C");
        var cpuNull = new SensorReading("AMD Ryzen 9", HardwareKind.Cpu, "Null Sensor", SensorKind.Temperature, null, null, null, "°C");

        var gpuWin = new SensorReading("NVIDIA RTX", HardwareKind.Gpu, GpuTemperatureFallback.SensorName, SensorKind.Temperature, 71, 45, 76, "°C");

        var storageLive = new SensorReading("Samsung 990 Pro", HardwareKind.Storage, "Composite Temperature", SensorKind.Temperature, 44, 38, 49, "°C");
        var storageLimit = new SensorReading("Samsung 990 Pro", HardwareKind.Storage, "Warning Temperature", SensorKind.Temperature, 80, null, null, "°C");

        var fanSpin1 = new SensorReading("Board", HardwareKind.Motherboard, "Fan #1", SensorKind.Fan, 1850, 900, 2400, "RPM");
        var fanStopped = new SensorReading("Board", HardwareKind.Motherboard, "Fan #2", SensorKind.Fan, 0, 0, 1200, "RPM");

        var snapshot = new SensorSnapshot(
            [cpuReal, cpuApprox, cpuPlain, cpuNull, gpuWin, storageLive, storageLimit, fanSpin1, fanStopped],
            IsElevated: true,
            Note: "Driver read warning",
            CpuNote: CpuTemperatureFallback.ApproximateNote);

        var cpuGroup = new SensorGroup("cpu", "CPU temps",
        [
            new EvaluatedReading(cpuReal, SensorLevel.Ok, new SensorThreshold(80, 95, "AMD spec")),
            new EvaluatedReading(cpuApprox, SensorLevel.Neutral, null),
            new EvaluatedReading(cpuPlain, SensorLevel.Critical, new SensorThreshold(80, 90, "AMD spec")),
            new EvaluatedReading(cpuNull, SensorLevel.Warning, null),
        ], "CPU temperatures");
        var gpuGroup = new SensorGroup("gpu", "GPU temps",
        [
            new EvaluatedReading(gpuWin, SensorLevel.Warning, new SensorThreshold(70, 85, "GPU spec")),
        ], "GPU temperatures");
        var storageGroup = new SensorGroup("storage", "Storage temps",
        [
            new EvaluatedReading(storageLive, SensorLevel.Ok, new SensorThreshold(70, 80, "NVMe spec")),
            new EvaluatedReading(storageLimit, SensorLevel.Neutral, null),
        ], "storage temperatures");
        var boardEmpty = new SensorGroup("board", "Board & memory temps", [], "board and memory temperatures");
        var fansGroup = new SensorGroup("fans", "Fans",
        [
            new EvaluatedReading(fanSpin1, SensorLevel.Ok, null),
            new EvaluatedReading(fanStopped, SensorLevel.Neutral, null),
        ], "fans");

        var report = new SensorReport(snapshot, [cpuGroup, gpuGroup, storageGroup, boardEmpty, fansGroup]);
        store.Set(new DiagnosticResult<SensorReport>(LibreHardwareMonitorModule.ModuleName, DiagnosticStatus.Error, "Hot CPU", DateTimeOffset.Now, report));

        var cut = Render<LibreHardwareMonitorPage>();
        try
        {
            Assert.Contains("Driver read warning", cut.Find(".notice-error").TextContent);
            Assert.NotNull(cut.Find("[data-testid='lhm-readings']"));
            Assert.NotNull(cut.Find("[data-testid='lhm-approx']"));
            Assert.NotNull(cut.Find("[data-testid='lhm-from-windows']"));
            Assert.Contains("board and memory temperatures", cut.Find("[data-testid='lhm-missing']").TextContent);
            Assert.Contains(CpuTemperatureFallback.ApproximateNote, cut.Find("[data-testid='lhm-cpu-note']").TextContent);

            // Fans summary card shows spinning count out of total.
            Assert.Contains("1 of 2 spinning", cut.Find("[data-testid='lhm-card-fans']").TextContent);
            // GPU card has 1 sensor (singular).
            Assert.Contains("1 sensor", cut.Find("[data-testid='lhm-card-gpu']").TextContent);
            // CPU card has 4 sensors (plural).
            Assert.Contains("4 sensors", cut.Find("[data-testid='lhm-card-cpu']").TextContent);

            // Expand CPU, Storage, and Fans cards to verify detail rows and formatting branches.
            cut.Find("[data-testid='lhm-card-cpu'] .card-summary-toggle").Click();
            var cpuDrawer = cut.Find("[data-testid='lhm-drawer-cpu']");
            Assert.Contains("CPU Package", cpuDrawer.TextContent); // FriendlyName != SensorName shows raw SensorName
            Assert.Contains("80 / 95 °C", cpuDrawer.TextContent);
            Assert.Contains("No limit set", cpuDrawer.TextContent);
            Assert.Contains("—", cpuDrawer.TextContent); // null reading
            Assert.Contains("dot dot-ok", cpuDrawer.InnerHtml);
            Assert.Contains("dot dot-warning", cpuDrawer.InnerHtml);
            Assert.Contains("dot dot-error", cpuDrawer.InnerHtml);
            Assert.Contains("dot dot-neutral", cpuDrawer.InnerHtml);

            // Collapse CPU card again.
            cut.Find("[data-testid='lhm-card-cpu'] .card-summary-toggle").Click();
            Assert.Empty(cut.FindAll("[data-testid='lhm-drawer-cpu']"));

            // Expand Storage card: verifies IsLimit -> "Reported by the drive".
            cut.Find("[data-testid='lhm-card-storage'] .card-summary-toggle").Click();
            Assert.Contains("Reported by the drive", cut.Find("[data-testid='lhm-drawer-storage']").TextContent);

            // Expand Fans card: verifies RPM formatting.
            cut.Find("[data-testid='lhm-card-fans'] .card-summary-toggle").Click();
            Assert.Contains("1,850 RPM", cut.Find("[data-testid='lhm-drawer-fans']").TextContent);

            // While a refresh is Running, Shown() keeps showing the last finished report without flashing.
            store.Set(new DiagnosticResult(LibreHardwareMonitorModule.ModuleName, DiagnosticStatus.Running, "Refreshing…", DateTimeOffset.Now));
            Assert.NotNull(cut.Find("[data-testid='lhm-readings']"));

            // Unrelated store update is ignored by ShouldReactTo.
            store.Set(new DiagnosticResult("unrelated-module", DiagnosticStatus.Ok, "ok", DateTimeOffset.Now));
            Assert.NotNull(cut.Find("[data-testid='lhm-readings']"));
        }
        finally
        {
            await cut.Instance.DisposeAsync();
        }
    }

    [Fact]
    public async Task Empty_visible_groups_renders_lhm_none_and_hottest_dash_when_no_live_values()
    {
        var (store, _) = SetupServices();

        var emptyReport = new SensorReport(new SensorSnapshot([], IsElevated: true), [new SensorGroup("cpu", "CPU temps", [], "CPU temperatures")]);
        store.Set(new DiagnosticResult<SensorReport>(LibreHardwareMonitorModule.ModuleName, DiagnosticStatus.Warning, "No temperature or fan sensors found", DateTimeOffset.Now, emptyReport));

        var cut = Render<LibreHardwareMonitorPage>();
        try
        {
            Assert.Equal("No temperature or fan sensors found", cut.Find("[data-testid='lhm-none']").TextContent.Trim());

            // Group containing only a null-value temperature reading renders "Hottest -".
            var nullReading = new SensorReading("CPU", HardwareKind.Cpu, "Core", SensorKind.Temperature, null, null, null, "°C");
            var reportWithNullHottest = new SensorReport(
                new SensorSnapshot([nullReading], IsElevated: true),
                [new SensorGroup("cpu", "CPU temps", [new EvaluatedReading(nullReading, SensorLevel.Neutral, null)], "CPU temperatures")]);
            store.Set(new DiagnosticResult<SensorReport>(LibreHardwareMonitorModule.ModuleName, DiagnosticStatus.Ok, "Read", DateTimeOffset.Now, reportWithNullHottest));

            cut.WaitForAssertion(() => Assert.Contains("Hottest -", cut.Find("[data-testid='lhm-card-cpu']").TextContent));
        }
        finally
        {
            await cut.Instance.DisposeAsync();
        }
    }

    [Fact]
    public async Task Cooling_banner_reflects_status_and_clicking_run_selects_and_starts_cooling()
    {
        var coolingStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var coolingGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var coolingRuns = 0;

        var cooling = new FakeModule(ModuleSlugs.Cooling, async (_, ct) =>
        {
            Interlocked.Increment(ref coolingRuns);
            coolingStarted.TrySetResult();
            await coolingGate.Task.WaitAsync(ct);
            return new DiagnosticResult(ModuleSlugs.Cooling, DiagnosticStatus.Ok, "Cooling passed", DateTimeOffset.Now);
        });

        var (store, diagnostics) = SetupServices(cooling);
        var screen = new ChecksScreenState(diagnostics, store);
        Services.AddSingleton(screen);

        var cut = Render<LibreHardwareMonitorPage>();
        try
        {
            var banner = cut.Find("[data-testid='lhm-cooling']");
            Assert.Equal("notrun", banner.GetAttribute("data-status"));
            Assert.Contains("Test the cooling", cut.Find("[data-testid='lhm-cooling-run']").TextContent);
            Assert.Equal("false", cut.Find("[data-testid='lhm-cooling-run']").GetAttribute("aria-disabled"));

            // Click RunCooling: selects cooling in ChecksScreenState and starts the module.
            cut.Find("[data-testid='lhm-cooling-run']").Click();
            await coolingStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(cooling.Name, screen.SelectedModule);

            // Force re-render while cooling is Running to verify busy banner branch.
            store.Set(new DiagnosticResult(LibreHardwareMonitorModule.ModuleName, DiagnosticStatus.NotRun, "Idle", DateTimeOffset.Now));
            cut.WaitForAssertion(() =>
            {
                Assert.Equal("running", cut.Find("[data-testid='lhm-cooling']").GetAttribute("data-status"));
                Assert.Equal("true", cut.Find("[data-testid='lhm-cooling-run']").GetAttribute("aria-disabled"));
                Assert.Contains("Running…", cut.Find("[data-testid='lhm-cooling-run']").TextContent);
            });

            // Clicking again while Running does not start a second run.
            cut.Find("[data-testid='lhm-cooling-run']").Click();
            Assert.Equal(1, Volatile.Read(ref coolingRuns));

            // Finish cooling and verify completed verdict + "Test again" label.
            coolingGate.SetResult();
            var deadline = DateTime.UtcNow.AddSeconds(5);
            while (store.Get(cooling.Name).Status != DiagnosticStatus.Ok && DateTime.UtcNow < deadline)
                await Task.Delay(10);
            Assert.Equal(DiagnosticStatus.Ok, store.Get(cooling.Name).Status);
            store.Set(new DiagnosticResult(LibreHardwareMonitorModule.ModuleName, DiagnosticStatus.NotRun, "Done", DateTimeOffset.Now));
            cut.WaitForAssertion(() =>
            {
                Assert.Equal("ok", cut.Find("[data-testid='lhm-cooling']").GetAttribute("data-status"));
                Assert.Contains("Cooling passed", cut.Find("[data-testid='lhm-cooling-verdict']").TextContent);
                Assert.Contains("Test again", cut.Find("[data-testid='lhm-cooling-run']").TextContent);
            });
        }
        finally
        {
            coolingGate.TrySetResult();
            await cut.Instance.DisposeAsync();
        }
    }

    [Fact]
    public async Task SensorsPlugin_registers_with_sensor_provider_and_with_host_queries()
    {
        // Branch 1: no IHostQueries -> resolves ISensorProvider.
        var services1 = new ServiceCollection();
        services1.AddSingleton<ISensorProvider>(new UnavailableSensorProvider("local unavailable"));
        var reg1 = new PluginRegistrar(new SessionContext(SessionMode.Local), new Version(1, 2, 0), new LineLogger(_ => { }));
        Assert.True(reg1.Register(services1, new SensorsPlugin(), "sensors", expectedModuleId: ModuleIds.Sensors));
        using (var sp1 = services1.BuildServiceProvider())
        {
            var mod1 = Assert.Single(sp1.GetServices<IDiagnosticModule>());
            Assert.IsType<LibreHardwareMonitorModule>(mod1);
            var avail1 = await mod1.CheckAvailabilityAsync();
            Assert.False(avail1.IsAvailable);
            Assert.Contains("local unavailable", avail1.Reason);

            var catalog1 = new ModuleCatalog();
            reg1.ApplyTo(catalog1);
            Assert.Equal(typeof(LibreHardwareMonitorPage), catalog1.Get(ModuleIds.Sensors)?.DetailsComponent);
        }

        // Branch 2: IHostQueries present -> wraps with HostSensorProvider.
        var host = new StubHostQueries();
        var services2 = new ServiceCollection();
        services2.AddSingleton<IHostQueries>(host);
        var reg2 = new PluginRegistrar(new SessionContext(SessionMode.Local), new Version(1, 2, 0), new LineLogger(_ => { }));
        Assert.True(reg2.Register(services2, new SensorsPlugin(), "sensors", expectedModuleId: ModuleIds.Sensors));
        using (var sp2 = services2.BuildServiceProvider())
        {
            var mod2 = Assert.Single(sp2.GetServices<IDiagnosticModule>());
            Assert.IsType<LibreHardwareMonitorModule>(mod2);
            var avail2 = await mod2.CheckAvailabilityAsync();
            Assert.True(avail2.IsAvailable);
            Assert.True(host.AvailabilityCalled);
        }
    }

    private sealed class StubHostQueries : IHostQueries
    {
        public bool AvailabilityCalled { get; private set; }
        public Task<ModuleAvailability> SensorsAvailabilityAsync(CancellationToken ct = default)
        {
            AvailabilityCalled = true;
            return Task.FromResult(ModuleAvailability.Available);
        }
        public Task<SensorSnapshot> ReadSensorsAsync(CancellationToken ct = default) =>
            Task.FromResult(new SensorSnapshot([], IsElevated: true));
        public Task<DriveList?> ReadDrivesAsync(CancellationToken ct = default) => Task.FromResult<DriveList?>(null);
        public Task<IReadOnlyDictionary<char, RetrimRecord>> ReadRetrimsAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<char, RetrimRecord>>(new Dictionary<char, RetrimRecord>());
        public Task<IReadOnlyList<WinEvent>?> QueryEventsAsync(string log, string xpath, int max, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<WinEvent>?>(null);
        public Task<IReadOnlyCollection<string>> ReadEventReviewsAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyCollection<string>>([]);
    }
}

/// <summary>Unit and bUnit tests for the Osquery module (<see cref="OsqueryModule"/>, <see cref="OsqueryPlugin"/>, and <see cref="OsqueryPage"/>).</summary>
public sealed class OsqueryPageAndModuleTests : BunitContext
{
    private sealed class FakeInventorySource(HardwareInventory inv, ModuleAvailability? availability = null) : IHardwareInventorySource
    {
        public Task<HardwareInventory> ReadAsync(IProgress<string>? progress, CancellationToken ct) => Task.FromResult(inv);
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct) =>
            Task.FromResult(availability ?? ModuleAvailability.Available);
    }

    private static InventorySection<T> OkSection<T>(string sql, params T[] items) => new(sql, items, null);
    private static InventorySection<T> FailSection<T>(string sql, string err = "failed") => new(sql, [], err);

    private static HardwareInventory FullInventory(bool singleDriveAndAdapter = false, bool emptyComputerName = false) => new(
        OkSection(HardwareInventory.SystemSql, new SystemInfo(
            "HOST-01", emptyComputerName ? "" : "WORKSTATION-1", "uuid-1",
            "Contoso", "ProBook 900", "1.0", "SN123",
            "ContosoBoard", "MB-1", "RevA", "BSN1",
            "Intel Core Ultra 7", "x64", 8, 16, 1, 32L * 1024 * 1024 * 1024)),
        OkSection(HardwareInventory.CpuSql, new CpuInfo(
            "CPU0", "Intel Core Ultra 7 165H", "Intel", "Central Processor", "BGA",
            16, 22, 3400, 5000, 12, "64")),
        OkSection(HardwareInventory.MemorySql,
            new MemoryDevice("DIMM A1", "BANK 0", "SODIMM", "DDR5", 16384, 5600, 5600, "Samsung", "M425", "MSN1"),
            new MemoryDevice("DIMM B1", "BANK 1", "SODIMM", "", null, null, null, "", "", "")),
        singleDriveAndAdapter
            ? OkSection(HardwareInventory.DiskSql, new DiskInfo(0, "D0", "Disk0", "NVMe", "Samsung", "Samsung 990 Pro", "DSN1", "SSD", 0, 3))
            : OkSection(HardwareInventory.DiskSql,
                new DiskInfo(0, "D0", "Disk0", "NVMe", "Samsung", "Samsung 990 Pro", "DSN1", "SSD", 1024L * 1024 * 1024 * 1000, 3),
                new DiskInfo(1, "D1", "Disk1", "SATA", "WD", "WD Blue", "DSN2", "HDD", 1024L * 1024 * 1024 * 2000, 1)))
    {
        Gpus = OkSection(HardwareInventory.GpuSql,
            new GpuInfo("NVIDIA RTX 4070", "NVIDIA", "RTX", "560.70", "2024-07-01", "2560 x 1440, 32-bit color"),
            new GpuInfo("Intel Arc Graphics", "Intel", "Arc", "31.0.101", "2024-06-15", "1920 x 1080, 32-bit color")),
        NetworkAdapters = singleDriveAndAdapter
            ? OkSection(HardwareInventory.NetworkSql,
                new NetworkAdapterInfo("Wi-Fi", "Intel Wi-Fi 6E", "Intel", "Wi-Fi", true, true, "Connected", 1_200_000_000))
            : OkSection(HardwareInventory.NetworkSql,
                new NetworkAdapterInfo("Ethernet", "Intel I225-V", "Intel", "Ethernet", true, true, "Connected", 2_500_000_000),
                new NetworkAdapterInfo("Wi-Fi", "Intel Wi-Fi 6E", "Intel", "Wi-Fi", true, true, "Disconnected", 866_000_000),
                new NetworkAdapterInfo("vEthernet", "Hyper-V Virtual Adapter", "Microsoft", "Virtual", false, true, "Connected", 10_000_000_000)),
        Bios = OkSection(HardwareInventory.BiosSql, new BiosInfo("AMI", "F.24", "2024-05-10", "5.27")),
    };

    private static HardwareInventory AllFailedInventory(bool toolMissing) => new(
        FailSection<SystemInfo>(HardwareInventory.SystemSql),
        FailSection<CpuInfo>(HardwareInventory.CpuSql),
        FailSection<MemoryDevice>(HardwareInventory.MemorySql),
        FailSection<DiskInfo>(HardwareInventory.DiskSql))
    {
        Gpus = FailSection<GpuInfo>(HardwareInventory.GpuSql),
        NetworkAdapters = FailSection<NetworkAdapterInfo>(HardwareInventory.NetworkSql),
        Bios = FailSection<BiosInfo>(HardwareInventory.BiosSql),
        ToolMissing = toolMissing,
    };

    [Fact]
    public async Task OsqueryModule_RefreshAsync_covers_all_status_branches_and_metadata()
    {
        // AllSectionsFailed + ToolMissing -> Error with ToolMissingMessage.
        var missingMod = new OsqueryModule(new FakeInventorySource(AllFailedInventory(toolMissing: true), ModuleAvailability.Unavailable("no tool")));
        Assert.Equal(ModuleSlugs.Osquery, missingMod.Name);
        Assert.Equal(ModuleIds.Osquery, missingMod.Id);
        Assert.Equal("Hardware inventory", missingMod.DisplayName);
        Assert.False((await missingMod.CheckAvailabilityAsync()).IsAvailable);
        var rMissing = await missingMod.RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Error, rMissing.Status);
        Assert.Equal(OsqueryModule.ToolMissingMessage, rMissing.Message);

        // AllSectionsFailed without ToolMissing -> Error with AllFailedMessage.
        var allFailedMod = new OsqueryModule(new FakeInventorySource(AllFailedInventory(toolMissing: false)));
        var rAllFailed = await allFailedMod.RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Error, rAllFailed.Status);
        Assert.Equal(OsqueryModule.AllFailedMessage, rAllFailed.Message);

        // Partial failures -> Warning with FriendlySummary.
        var partialInv = FullInventory() with { Bios = FailSection<BiosInfo>(HardwareInventory.BiosSql) };
        var partialMod = new OsqueryModule(new FakeInventorySource(partialInv));
        var rPartial = await partialMod.RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Warning, rPartial.Status);
        Assert.Equal(partialInv.FriendlySummary(), rPartial.Message);

        // All ok -> Ok with FriendlySummary, and RaiseUpdated fires Updated event.
        var okInv = FullInventory();
        var okMod = new OsqueryModule(new FakeInventorySource(okInv));
        DiagnosticResult? raised = null;
        okMod.Updated += (_, e) => raised = e;
        var rOk = await okMod.RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Ok, rOk.Status);
        Assert.Equal(okInv.FriendlySummary(), rOk.Message);
        okMod.RaiseUpdated(rOk);
        Assert.Same(rOk, raised);
    }

    [Fact]
    public void OsqueryPlugin_registers_module_and_page()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IHardwareInventorySource>(new FakeInventorySource(FullInventory()));
        var reg = new PluginRegistrar(new SessionContext(SessionMode.Local), new Version(1, 2, 0), new LineLogger(_ => { }));
        Assert.True(reg.Register(services, new OsqueryPlugin(), "osquery", expectedModuleId: ModuleIds.Osquery));
        using var sp = services.BuildServiceProvider();
        Assert.IsType<OsqueryModule>(Assert.Single(sp.GetServices<IDiagnosticModule>()));
        var catalog = new ModuleCatalog();
        reg.ApplyTo(catalog);
        Assert.Equal(typeof(OsqueryPage), catalog.Get(ModuleIds.Osquery)?.DetailsComponent);
    }

    [Fact]
    public void OsqueryPage_renders_all_seven_cards_populated_expands_and_collapses_them()
    {
        var store = new ResultStore();
        var inv = FullInventory();
        var mod = new OsqueryModule(new FakeInventorySource(inv));
        var diagnostics = new DiagnosticsService(store, [mod]);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);

        store.Set(new DiagnosticResult<HardwareInventory>(ModuleSlugs.Osquery, DiagnosticStatus.Ok, inv.FriendlySummary(), DateTimeOffset.Now, inv));

        var cut = Render<OsqueryPage>();

        Assert.NotNull(cut.Find("[data-testid='osquery-completed']"));
        Assert.NotNull(cut.Find("[data-testid='osquery-requery']"));
        Assert.Contains("Contoso ProBook 900", cut.Find("[data-testid='osquery-card-system']").TextContent);
        Assert.Contains("WORKSTATION-1", cut.Find("[data-testid='osquery-card-system']").TextContent);
        Assert.Contains("Intel Core Ultra 7 165H", cut.Find("[data-testid='osquery-card-cpu']").TextContent);
        Assert.Contains("1 of 2 slots in use", cut.Find("[data-testid='osquery-card-memory']").TextContent);
        Assert.Contains("2 drives", cut.Find("[data-testid='osquery-card-disks']").TextContent);
        Assert.Contains("NVIDIA RTX 4070", cut.Find("[data-testid='osquery-card-gpu']").TextContent);
        Assert.Contains("2 adapters", cut.Find("[data-testid='osquery-card-network']").TextContent);
        Assert.Contains("AMI F.24", cut.Find("[data-testid='osquery-card-bios']").TextContent);

        // Expand every card to exercise all 7 DetailTables and column projection lambdas.
        string[] cardIds = ["system", "cpu", "memory", "disks", "gpu", "network", "bios"];
        foreach (var id in cardIds)
        {
            cut.Find($"[data-testid='osquery-card-{id}'] .card-summary-toggle").Click();
            Assert.NotNull(cut.Find($"[data-testid='osquery-drawer-{id}']"));
        }

        Assert.Contains("Empty", cut.Find("[data-testid='osquery-drawer-memory']").TextContent);
        Assert.Contains("5600 MT/s", cut.Find("[data-testid='osquery-drawer-memory']").TextContent);

        // Collapse one card to cover _expandedCards.Remove(id).
        cut.Find("[data-testid='osquery-card-bios'] .card-summary-toggle").Click();
        Assert.Empty(cut.FindAll("[data-testid='osquery-drawer-bios']"));

        // Running keeps showing _lastInventory while busy.
        store.Set(new DiagnosticResult(ModuleSlugs.Osquery, DiagnosticStatus.Running, "Querying…", DateTimeOffset.Now));
        cut.WaitForAssertion(() =>
        {
            Assert.Empty(cut.FindAll("[data-testid='osquery-completed']"));
            Assert.NotNull(cut.Find("[data-testid='osquery-card-system']"));
        });

        // Single drive (with 0 bytes) & single adapter & hostname fallback when ComputerName is empty.
        var single = FullInventory(singleDriveAndAdapter: true, emptyComputerName: true);
        store.Set(new DiagnosticResult<HardwareInventory>(ModuleSlugs.Osquery, DiagnosticStatus.Ok, single.FriendlySummary(), DateTimeOffset.Now, single));
        cut.WaitForAssertion(() =>
        {
            Assert.Contains("HOST-01", cut.Find("[data-testid='osquery-card-system']").TextContent);
            Assert.Contains("1 drive", cut.Find("[data-testid='osquery-card-disks']").TextContent);
            Assert.Contains("1 adapter", cut.Find("[data-testid='osquery-card-network']").TextContent);
        });
    }

    [Fact]
    public void OsqueryPage_covers_cpu_and_memory_fallbacks_plus_empty_and_error_states()
    {
        var store = new ResultStore();
        var diagnostics = new DiagnosticsService(store, []);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);

        // 1. CPU fallback to sys.CpuBrand and Memory fallback when Memory.Items is empty and TotalMemoryBytes > 0.
        var fallbackInv = new HardwareInventory(
            OkSection(HardwareInventory.SystemSql, new SystemInfo(
                "FALLBACK-PC", "", "", "Acme", "Box", "", "", "", "", "", "",
                "AMD Ryzen 5 7600", "x64", 6, 12, 1, 16L * 1024 * 1024 * 1024)),
            FailSection<CpuInfo>(HardwareInventory.CpuSql),
            OkSection<MemoryDevice>(HardwareInventory.MemorySql),
            OkSection<DiskInfo>(HardwareInventory.DiskSql))
        {
            Gpus = OkSection<GpuInfo>(HardwareInventory.GpuSql),
            NetworkAdapters = OkSection<NetworkAdapterInfo>(HardwareInventory.NetworkSql),
            Bios = OkSection<BiosInfo>(HardwareInventory.BiosSql),
        };
        store.Set(new DiagnosticResult<HardwareInventory>(ModuleSlugs.Osquery, DiagnosticStatus.Warning, fallbackInv.FriendlySummary(), DateTimeOffset.Now, fallbackInv));

        var cut = Render<OsqueryPage>();
        Assert.Contains("AMD Ryzen 5 7600", cut.Find("[data-testid='osquery-card-cpu']").TextContent);
        Assert.Contains("Installed memory", cut.Find("[data-testid='osquery-card-memory']").TextContent);

        // Expand CPU & Memory cards to hit both fallback detail branches.
        cut.Find("[data-testid='osquery-card-cpu'] .card-summary-toggle").Click();
        Assert.Contains("AMD Ryzen 5 7600", cut.Find("[data-testid='osquery-drawer-cpu']").TextContent);
        cut.Find("[data-testid='osquery-card-memory'] .card-summary-toggle").Click();
        Assert.Contains("Installed memory", cut.Find("[data-testid='osquery-drawer-memory']").TextContent);
        Assert.Contains("16 GB", cut.Find("[data-testid='osquery-drawer-memory']").TextContent);

        // Empty states for disks, gpu, network, bios.
        Assert.NotNull(cut.Find("[data-testid='osquery-card-disks-empty']"));
        Assert.NotNull(cut.Find("[data-testid='osquery-card-gpu-empty']"));
        Assert.NotNull(cut.Find("[data-testid='osquery-card-network-empty']"));
        Assert.NotNull(cut.Find("[data-testid='osquery-card-bios-empty']"));

        // 2. All empty (Success = true, no items, TotalMemoryBytes = null).
        var allEmpty = new HardwareInventory(
            OkSection<SystemInfo>(HardwareInventory.SystemSql),
            OkSection<CpuInfo>(HardwareInventory.CpuSql),
            OkSection<MemoryDevice>(HardwareInventory.MemorySql),
            OkSection<DiskInfo>(HardwareInventory.DiskSql))
        {
            Gpus = OkSection<GpuInfo>(HardwareInventory.GpuSql),
            NetworkAdapters = OkSection<NetworkAdapterInfo>(HardwareInventory.NetworkSql),
            Bios = OkSection<BiosInfo>(HardwareInventory.BiosSql),
        };
        store.Set(new DiagnosticResult<HardwareInventory>(ModuleSlugs.Osquery, DiagnosticStatus.Ok, "Empty", DateTimeOffset.Now, allEmpty));
        cut.WaitForAssertion(() =>
        {
            Assert.NotNull(cut.Find("[data-testid='osquery-card-system-empty']"));
            Assert.NotNull(cut.Find("[data-testid='osquery-card-cpu-empty']"));
            Assert.NotNull(cut.Find("[data-testid='osquery-card-memory-empty']"));
        });

        // 3. All failed + ToolMissing -> all 7 cards show ErrorText and requery button is hidden.
        var allFailed = AllFailedInventory(toolMissing: true);
        store.Set(new DiagnosticResult<HardwareInventory>(ModuleSlugs.Osquery, DiagnosticStatus.Error, OsqueryModule.ToolMissingMessage, DateTimeOffset.Now, allFailed));
        cut.WaitForAssertion(() =>
        {
            Assert.Empty(cut.FindAll("[data-testid='osquery-requery']"));
            foreach (var id in new[] { "system", "cpu", "memory", "disks", "gpu", "network", "bios" })
                Assert.NotNull(cut.Find($"[data-testid='osquery-card-{id}-error']"));
        });
    }
}

/// <summary>Unit and bUnit tests for the DiskSpeed module (<see cref="DiskSpeedModule"/>, <see cref="DiskSpeedPlugin"/>, and <see cref="DiskSpeedPage"/>).</summary>
public sealed class DiskSpeedPageAndModuleTests : BunitContext
{
    private sealed class InstantClock : IStressClock
    {
        private long _ticks;
        public TimeSpan Elapsed => TimeSpan.FromMilliseconds(Interlocked.Increment(ref _ticks));
        // A real (1 ms) wait, not Task.Yield: the drive-temperature monitor loops on DelayAsync, and spinning it used up the run's
        // ticks before the I/O verified anything, so the result was sometimes SlowDrive (Warning) instead of Passed.
        public async Task DelayAsync(TimeSpan delay, CancellationToken ct) { ct.ThrowIfCancellationRequested(); Interlocked.Increment(ref _ticks); await Task.Delay(1, ct); }
    }

    private sealed class ConfigurableDiskFs(IReadOnlyList<TestDrive> drives, bool throwOnList = false) : IDiskTestFileSystem
    {
        private readonly Dictionary<string, MemoryStream> _files = new(StringComparer.OrdinalIgnoreCase);
        public IReadOnlyList<TestDrive> GetFixedDrives() => throwOnList ? throw new IOException("drive enumeration failed") : drives;
        public string GetTestFolder(TestDrive drive) => Path.Combine(drive.Root.TrimEnd('\\'), "RemotePCDiagnostics.SpeedTest");
        public long GetFreeBytes(string driveRoot) => drives.FirstOrDefault(d => d.Root == driveRoot)?.FreeBytes ?? 0;
        public void CreateDirectory(string path) { }
        public IEnumerable<string> FindFiles(string directory, string searchPattern) => [];
        public bool FileExists(string path) => _files.ContainsKey(path);
        public void DeleteFile(string path) => _files.Remove(path);
        public void DeleteDirectoryIfEmpty(string path) { }
        public Stream OpenTestFile(string path, long length)
        {
            var ms = new KeepOpenStream();
            ms.SetLength(length);
            _files[path] = ms;
            return ms;
        }
    }

    [Theory]
    [InlineData(DiskSpeedOutcome.Passed, DiagnosticStatus.Ok)]
    [InlineData(DiskSpeedOutcome.SlowDrive, DiagnosticStatus.Warning)]
    [InlineData(DiskSpeedOutcome.StoppedByUser, DiagnosticStatus.Warning)]
    [InlineData(DiskSpeedOutcome.NotEnoughSpace, DiagnosticStatus.Warning)]
    [InlineData(DiskSpeedOutcome.DataErrors, DiagnosticStatus.Error)]
    [InlineData(DiskSpeedOutcome.Overheated, DiagnosticStatus.Error)]
    [InlineData(DiskSpeedOutcome.Failed, DiagnosticStatus.Error)]
    public void ToStatus_maps_every_outcome(DiskSpeedOutcome outcome, DiagnosticStatus expected) =>
        Assert.Equal(expected, DiskSpeedModule.ToStatus(outcome));

    [Fact]
    public async Task DiskSpeedModule_ListDrives_DescribeProgress_and_plugin_registration()
    {
        const long GB = DiskSpeedOptions.GB;
        const long MB = DiskSpeedOptions.MB;

        // ListDrives: normal.
        var normalFs = new ConfigurableDiskFs([new("C:\\", "OS", 50 * GB, 500 * GB, true)]);
        var mod = new DiskSpeedModule(normalFs, new UnavailableSensorProvider(), new LineLogger(_ => { }), () => new InstantClock())
        {
            Options = new DiskSpeedOptions
            {
                Duration = TimeSpan.FromSeconds(10),
                RequestedSizeBytes = 2 * MB,
                MinTestBytes = 1 * MB,
                SequentialBlockBytes = (int)MB,
                MaxRandomPhase = TimeSpan.FromMilliseconds(50),
                SampleInterval = TimeSpan.FromMilliseconds(50),
                SlowSequentialReadMBps = 0,
                SlowSequentialWriteMBps = 0,
                SlowRandomReadIops = 0,
            },
        };
        Assert.Equal(ModuleSlugs.DiskSpeed, mod.Name);
        Assert.Equal(ModuleIds.DiskSpeed, mod.Id);
        Assert.Equal("Disk speed test", mod.DisplayName);
        Assert.Equal("Disk", ((IStressSuiteModule)mod).SuiteName);
        Assert.Single(mod.ListDrives());

        // RefreshAsync exercises RunTestAsync and DescribeProgress (via LiveProgress).
        LiveProgress? seenProgress = null;
        mod.LiveProgressChanged += (_, _) => { if (mod.LiveProgress is { } lp) seenProgress = lp; };
        var result = await mod.RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Ok, result.Status);
        Assert.NotNull(seenProgress);
        Assert.EndsWith("…", seenProgress!.Headline);
        Assert.NotNull(seenProgress.Facts);
        Assert.Contains("so far", seenProgress.Facts![0]);

        // ListDrives: exception returns empty list.
        var logLines = new List<string>();
        var throwingMod = new DiskSpeedModule(new ConfigurableDiskFs([], throwOnList: true), new UnavailableSensorProvider(), new LineLogger(logLines.Add));
        Assert.Empty(throwingMod.ListDrives());
        Assert.Contains(logLines, l => l.Contains("listing drives failed", StringComparison.OrdinalIgnoreCase));

        // Plugin registration.
        var services = new ServiceCollection();
        services.AddSingleton<ISensorProvider>(new UnavailableSensorProvider());
        var reg = new PluginRegistrar(new SessionContext(SessionMode.Local), new Version(1, 2, 0), new LineLogger(_ => { }));
        Assert.True(reg.Register(services, new DiskSpeedPlugin(), "diskspeed", expectedModuleId: ModuleIds.DiskSpeed));
        using var sp = services.BuildServiceProvider();
        Assert.IsType<DiskSpeedModule>(Assert.Single(sp.GetServices<IDiagnosticModule>()));
        var catalog = new ModuleCatalog();
        reg.ApplyTo(catalog);
        Assert.Equal(typeof(DiskSpeedPage), catalog.Get(ModuleIds.DiskSpeed)?.DetailsComponent);
    }

    [Fact]
    public void DiskSpeedPage_with_no_drives_disables_start_and_shows_error_notice()
    {
        var store = new ResultStore();
        var mod = new DiskSpeedModule(new ConfigurableDiskFs([]), new UnavailableSensorProvider());
        var diagnostics = new DiagnosticsService(store, [mod]);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);

        var cut = Render<DiskSpeedPage>(p => p.Add(x => x.DiagnosticModule, mod));

        Assert.True(cut.Find("[data-testid='diskspeed-start']").HasAttribute("disabled"));
        Assert.Contains("No drives that can be tested were found.", cut.Find(".notice-error").TextContent);
        Assert.Empty(cut.FindAll("[data-testid='diskspeed-health']"));
    }

    [Fact]
    public void DiskSpeedPage_selects_system_drive_handles_drive_and_size_changes_and_drive_health_notices()
    {
        const long GB = DiskSpeedOptions.GB;
        var drives = new TestDrive[]
        {
            new("D:\\", "Data", 200 * GB, 1000 * GB, false),
            new("C:\\", "Windows", 100 * GB, 500 * GB, true),
        };
        var fs = new ConfigurableDiskFs(drives);
        var mod = new DiskSpeedModule(fs, new UnavailableSensorProvider(), clockFactory: () => new InstantClock())
        {
            // Force NotEnoughSpace quickly when Start is clicked so ApplyToModule runs cleanly.
            Options = new DiskSpeedOptions { MinFreeLeftBytes = 10_000 * GB },
        };

        var store = new ResultStore();
        var diagnostics = new DiagnosticsService(store, [mod]);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);

        var cut = Render<DiskSpeedPage>(p => p.Add(x => x.DiagnosticModule, mod));

        var startBtn = cut.Find("[data-testid='diskspeed-start']");
        Assert.False(startBtn.HasAttribute("disabled"));

        // System drive C:\ is selected by default.
        var driveOptions = cut.FindAll("[data-testid='diskspeed-drive'] option");
        Assert.Equal(2, driveOptions.Count);
        Assert.True(driveOptions.Single(o => o.GetAttribute("value") == "C:\\").HasAttribute("selected"));

        // Change drive to D:\ and test size to valid choice, then an invalid value (ignored).
        cut.Find("[data-testid='diskspeed-drive']").Change("D:\\");
        var chosenSize = DiskSpeedOptions.SizeChoices[0];
        cut.Find("[data-testid='diskspeed-size']").Change(chosenSize.ToString(CultureInfo.InvariantCulture));
        cut.Find("[data-testid='diskspeed-size']").Change("not-a-number");

        // Clicking Start calls ApplyToModule(m), applying D:\ and chosenSize.
        cut.Find("[data-testid='diskspeed-start']").Click();
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("D:\\", mod.DriveRoot);
            Assert.Equal(chosenSize, mod.SizeBytes);
        });

        // DriveHealth notice renders for Ok, Warning, and Error, and hides for NotRun.
        foreach (var (status, msg) in new[]
        {
            (DiagnosticStatus.Ok, "All drives healthy"),
            (DiagnosticStatus.Warning, "Drive wear warning"),
            (DiagnosticStatus.Error, "Drive failing"),
        })
        {
            store.Set(new DiagnosticResult(DriveHealthModule.ModuleName, status, msg, DateTimeOffset.Now));
            cut.WaitForAssertion(() =>
                Assert.Contains($"Drive health check: {msg}", cut.Find("[data-testid='diskspeed-health']").TextContent));
        }

        store.Set(DiagnosticResult.NotRun(DriveHealthModule.ModuleName));
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='diskspeed-health']")));
    }

    [Fact]
    public void DiskSpeedPage_renders_report_cards_for_errors_verified_unchecked_and_zero_bytes()
    {
        const long GB = DiskSpeedOptions.GB;
        var fs = new ConfigurableDiskFs([new("C:\\", "Windows", 100 * GB, 500 * GB, true)]);
        var mod = new DiskSpeedModule(fs, new UnavailableSensorProvider()) { DriveRoot = "C:\\" };

        var store = new ResultStore();
        var diagnostics = new DiagnosticsService(store, [mod]);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);

        // 1. TestBytes > 0, DataErrors > 0, MaxDriveTemperatureC present.
        var withErrors = new DiskSpeedReport(
            DiskSpeedOutcome.DataErrors, "Windows (C:)", 1 * GB, TimeSpan.FromSeconds(12),
            1200, 1500, 45000, 60000, BlocksVerified: 100, DataErrors: 3, MaxDriveTemperatureC: 48.0, CleanedUp: true);
        store.Set(new DiagnosticResult<DiskSpeedReport>(DiskSpeedModule.ModuleName, DiagnosticStatus.Error, withErrors.Headline, DateTimeOffset.Now, withErrors));

        var cut = Render<DiskSpeedPage>(p => p.Add(x => x.DiagnosticModule, mod));
        var speeds1 = cut.Find("[data-testid='diskspeed-speeds']");
        Assert.Contains("1,500 MB/s", speeds1.TextContent);
        Assert.Contains("1,200 MB/s", speeds1.TextContent);
        Assert.Contains("3 mismatch(es) found", speeds1.TextContent);
        var result1 = cut.Find("[data-testid='diskspeed-result']");
        Assert.Contains("Tested with 1 GB", result1.TextContent);
        Assert.Contains("Hottest 48°C", result1.TextContent);

        // 2. TestBytes > 0, DataErrors == 0, BlocksVerified > 0, MaxDriveTemperatureC null.
        var verified = withErrors with { Outcome = DiskSpeedOutcome.Passed, DataErrors = 0, BlocksVerified = 250, MaxDriveTemperatureC = null };
        store.Set(new DiagnosticResult<DiskSpeedReport>(DiskSpeedModule.ModuleName, DiagnosticStatus.Ok, verified.Headline, DateTimeOffset.Now, verified));
        cut.WaitForAssertion(() =>
        {
            Assert.Contains("All data matched", cut.Find("[data-testid='diskspeed-speeds']").TextContent);
            Assert.DoesNotContain("Hottest", cut.Find("[data-testid='diskspeed-result']").TextContent);
        });

        // 3. TestBytes > 0, DataErrors == 0, BlocksVerified == 0 -> "—".
        var uncheckedData = verified with { BlocksVerified = 0 };
        store.Set(new DiagnosticResult<DiskSpeedReport>(DiskSpeedModule.ModuleName, DiagnosticStatus.Ok, uncheckedData.Headline, DateTimeOffset.Now, uncheckedData));
        cut.WaitForAssertion(() => Assert.Contains("—", cut.Find("[data-testid='diskspeed-speeds']").TextContent));

        // 4. TestBytes == 0 -> no speeds card and no "Tested with" fact.
        var noBytes = new DiskSpeedReport(
            DiskSpeedOutcome.NotEnoughSpace, "Windows (C:)", 0, TimeSpan.Zero,
            null, null, null, null, 0, 0, null, CleanedUp: true);
        store.Set(new DiagnosticResult<DiskSpeedReport>(DiskSpeedModule.ModuleName, DiagnosticStatus.Warning, noBytes.Headline, DateTimeOffset.Now, noBytes));
        cut.WaitForAssertion(() =>
        {
            Assert.Empty(cut.FindAll("[data-testid='diskspeed-speeds']"));
            Assert.DoesNotContain("Tested with", cut.Find("[data-testid='diskspeed-result']").TextContent);
        });
    }
}
