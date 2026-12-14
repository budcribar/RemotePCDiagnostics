using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Cooling;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.GpuMemory;
using RemotePCDiagnostics.Core.History;
using RemotePCDiagnostics.Core.Npu;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Recording;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Storage;
using RemotePCDiagnostics.Core.Stress;
using RemotePCDiagnostics.Core.VideoPlayback;
using RemotePCDiagnostics.Modules.Cooling;
using RemotePCDiagnostics.Modules.CpuStress;
using RemotePCDiagnostics.Modules.DiskSpeed;
using RemotePCDiagnostics.Modules.GpuStress;
using RemotePCDiagnostics.Modules.MemoryTest;
using RemotePCDiagnostics.Modules.NetworkTest;
using RemotePCDiagnostics.Modules.WindowsMemoryTest;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;
using RemotePCDiagnostics.UI.Shared;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// Architectural and UI consistency guardrails for every test on the <c>/stress</c> page.
/// Ensures future stress tests inherit consistent toolbar placement, Zone A options visibility, post-run expansion,
/// multi-hardware instance selection, internal-only batch storage filtering, and result persistence by construction.
/// </summary>
public sealed class StressUiConsistencyTests : BunitContext
{
    private static string FindRepoRoot()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "RemotePCDiagnostics.sln")))
                return d.FullName;
        throw new DirectoryNotFoundException("Could not find RemotePCDiagnostics.sln above " + AppContext.BaseDirectory);
    }

    [Fact]
    public void ChecksPage_has_zero_hardcoded_stress_module_type_branches()
    {
        var path = Path.Combine(FindRepoRoot(), "src", "RemotePCDiagnostics.UI", "Pages", "ChecksPage.razor");
        var source = File.ReadAllText(path);

        string[] forbidden =
        [
            "DriveSelfTestModule",
            "DriveSelfTestOptions",
            "GpuMemoryModule",
            "GpuMemoryChoices",
            "VideoPlaybackModule",
            "VideoPlaybackChoices",
            "DiskSurfaceScanModule",
            "CoolingTestModule",
            "CpuStressModule",
            "GpuStressModule",
            "MemoryTestModule",
            "NetworkTestModule",
            "NpuTestModule",
            "WindowsMemoryTestModule",
            "DiskSpeedModule",
        ];

        foreach (var token in forbidden)
            Assert.DoesNotContain(token, source, StringComparison.Ordinal);
    }

    [Fact]
    public void Every_bundled_stress_page_module_has_dedicated_icon_visual_and_details_component()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "rpcd-stress-consistency-" + Guid.NewGuid().ToString("N"));
        var bundledDir = Path.Combine(tempRoot, ModuleLoaderOptions.BundledFolderName);
        Directory.CreateDirectory(bundledDir);
        try
        {
            foreach (var dll in Directory.EnumerateFiles(AppContext.BaseDirectory, "RemotePCDiagnostics.Modules.*.dll"))
                File.Copy(dll, Path.Combine(bundledDir, Path.GetFileName(dll)));

            var registrar = new PluginRegistrar(new SessionContext(SessionMode.Local), new Version(1, 2, 0));
            var loader = new ModuleLoader(new ModuleLoaderOptions
            {
                ModulesFolder = Path.Combine(tempRoot, "modules"),
                CatalogFolder = Path.Combine(tempRoot, "catalog"),
                BundledFolder = bundledDir,
                HostVersion = new Version(1, 2, 0),
            }, registrar);

            var services = new ServiceCollection();
            services.AddSingleton(new OsqueryRunner(baseDirectory: tempRoot));
            services.AddSingleton(new SystemCommandRunner());
            services.AddSingleton<IWmiSource>(new SystemWmiSource());
            services.AddSingleton<IRegistrySource>(new SystemRegistrySource());
            services.AddReaders();
            services.AddSingleton(Stub<ISensorProvider>());
            services.AddSingleton(Stub<IEcFanSource>());
            services.AddSingleton(Stub<IGpuDeviceFactory>());
            services.AddSingleton(Stub<RemotePCDiagnostics.Core.Audio.IAudioIo>());
            services.AddSingleton<RemotePCDiagnostics.Core.Usb.IUsbTreeSource>(new RemotePCDiagnostics.Core.Usb.NullUsbTreeSource());
            services.AddSingleton<RemotePCDiagnostics.Core.Display.IDisplaySource>(new RemotePCDiagnostics.Core.Display.NullDisplaySource());
            services.AddSingleton<RemotePCDiagnostics.Core.DeviceSensors.IDeviceSensorSource>(new RemotePCDiagnostics.Core.DeviceSensors.NullDeviceSensorSource());
            services.AddSingleton(Stub<RemotePCDiagnostics.Core.Webcam.IWebcamIo>());
            services.AddSingleton(Stub<INpuIo>());
            services.AddSingleton(Stub<IWifiConnector>());
            services.AddSingleton(Stub<IEthernetPortIo>());

            loader.LoadBundled(services);
            using var sp = services.BuildServiceProvider();
            var catalog = new ModuleCatalog();
            var modules = sp.GetServices<IDiagnosticModule>().ToList();
            foreach (var m in modules) catalog.Add(m);
            registrar.ApplyTo(catalog);
            BuiltInModuleUi.Register(catalog);
            // Mark detectable stress modules (such as NpuTest, GpuStress, DiskSurfaceScan) applicable so all stress descriptors are checked.
            foreach (var m in modules.OfType<IDetectableModule>()) catalog.SetApplies(m.Id, true);

            var store = new ResultStore();
            var diag = new DiagnosticsService(store, modules, catalog: catalog);
            var screen = new ChecksScreenState(diag, store);
            var stressModules = screen.StressModules;

            Assert.NotEmpty(stressModules);

            foreach (var m in stressModules)
            {
                var desc = catalog.Get(m.Id);
                Assert.NotNull(desc);
                Assert.True(desc!.DetailsComponent is not null, $"{m.Name} on /stress must register a DetailsComponent (via its plugin or BuiltInModuleUi).");
                Assert.NotEqual("health", Icon.ForModule(m.Name));
                Assert.True(TestRunningVisual.OwnAssetSlugFor(m.Name) is not null, $"{m.Name} on /stress must have a dedicated TestRunningVisual asset mapping.");
            }
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task Stress_page_keeps_global_mode_switch_when_list_is_open_expands_passed_details_and_hides_duplicate_start_buttons()
    {
        JSInterop.Mode = JSRuntimeMode.Loose;

        var diskFs = new FakeDiskFs([new TestDrive("C:\\", "OS", 80L << 30, 500L << 30, IsSystem: true)]);
        var cpu = new CpuStressModule(new UnavailableSensorProvider());
        var mem = new MemoryTestModule(new FixedMemInfo(), Stub<IMemTestHelperLauncher>(), new UnavailableSensorProvider());
        var diskSpeed = new DiskSpeedModule(diskFs, new UnavailableSensorProvider());
        var singleGpu = new SingleGpuFactory(TwoGpuFactory.Dgpu);
        var gpuStress = new GpuStressModule(singleGpu, new UnavailableSensorProvider());
        var gpuMem = new GpuMemoryModule(new SimulatedGpuMemory(GpuMemoryTests.Discrete()));
        var net = new NetworkTestModule(Stub<IPinger>(), Stub<IGatewayResolver>(), Stub<ISpeedTester>(), Stub<IAdapterCounters>(), new UnavailableSensorProvider());
        var cooling = new CoolingTestModule(new QuietCooling(), new NoLoad());
        var surface = new DiskSurfaceScanModule(DiskSurfaceScanTests.Disks(("0", "NVMe SSD", "S1", 4, 17, 64L << 30)), new FakeDiskScanSource());
        var selfTest = new DriveSelfTestModule(new RecordingReplay([RecordedCall.FromSelfTest(["list"], new SelfTestReply(new SelfTestAnswer { Drives = [DriveSelfTestTests.Nvme(0, DriveSelfTestTests.NvmeLog())] }, null))]).SelfTest);
        var video = new VideoPlaybackModule(new NoVideoPlaybackSource());
        var winMem = new WindowsMemoryTestModule(windowsDiagnostic: new FakeLauncher());

        IDiagnosticModule[] modules = [cpu, mem, diskSpeed, gpuStress, gpuMem, net, cooling, surface, selfTest, video, winMem];
        var catalog = ModuleCatalog.For(modules);
        BuiltInModuleUi.Register(catalog);
        catalog.SetDetailsComponent(cpu.Id, typeof(CpuStressPage));
        catalog.SetDetailsComponent(mem.Id, typeof(MemoryTestPage));
        catalog.SetDetailsComponent(diskSpeed.Id, typeof(DiskSpeedPage));
        catalog.SetDetailsComponent(gpuStress.Id, typeof(GpuStressPage));
        catalog.SetDetailsComponent(net.Id, typeof(NetworkTestPage));
        catalog.SetDetailsComponent(cooling.Id, typeof(CoolingDetails));
        catalog.SetHosting(cooling.Id, new ModuleHosting { HasUi = true, DetailsReplaceReport = false });
        catalog.SetDetailsComponent(surface.Id, typeof(RemotePCDiagnostics.Modules.DiskSurfaceScan.DiskSurfaceScanDetails));
        catalog.SetHosting(surface.Id, new ModuleHosting { HasUi = true, DetailsReplaceReport = false });
        catalog.SetDetailsComponent(winMem.Id, typeof(WindowsMemoryTestPage));

        var store = new ResultStore();
        var diag = new DiagnosticsService(store, modules, catalog: catalog);
        await diag.RedetectAsync();

        var screen = new ChecksScreenState(diag, store);
        Services.AddSingleton(store);
        Services.AddSingleton(diag);
        Services.AddSingleton(screen);
        Services.AddSingleton<IHistoryStore>(new NullHistoryStore());
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Local));
        Services.AddSingleton(new AppServices());

        var nav = Services.GetRequiredService<NavigationManager>();
        nav.NavigateTo("http://localhost/stress");
        var cut = Render<ChecksPage>();

        // 1. Even if an own-length module (DriveSelfTest / DiskSurfaceScan / VideoPlayback) is selected while the list is OPEN,
        // the top toolbar MUST keep showing the global Short/Extended suite switch (checks-mode) next to Run selected.
        screen.SelectedModule = selfTest.Name;
        cut.Render();
        Assert.Equal("open", cut.Find("[data-testid='checks-workspace']").GetAttribute("data-list-state"));
        Assert.NotNull(cut.Find("[data-testid='checks-mode']"));
        Assert.Empty(cut.FindAll("[data-testid='own-length']"));

        // 2. Clicking every module row focuses it (tucks the list) and renders non-empty Zone A with zero duplicate Start/Stop buttons inside checks-detail-body,
        // and zero hardware instance pills when only 1 device exists.
        foreach (var m in screen.StressModules)
        {
            if (cut.Find("[data-testid='checks-workspace']").GetAttribute("data-list-state") == "tucked")
                await cut.InvokeAsync(() => cut.Find("[data-testid='checks-list-toggle']").Click());

            await cut.InvokeAsync(() => cut.Find($"[data-testid='checks-row-{m.Name.ToLowerInvariant()}']").Click());

            var body = cut.Find("[data-testid='checks-detail-body']");
            Assert.False(body.HasAttribute("hidden"), $"{m.Name}: NotRun detail body should be visible on /stress");
            Assert.True(body.TextContent.Trim().Length > 0, $"{m.Name}: NotRun detail body on /stress must not be blank");
            Assert.Empty(body.QuerySelectorAll("[data-action='run-check'], [data-action='cancel-check']"));
            Assert.Empty(body.QuerySelectorAll("[data-testid='stress-instance-pill']"));
        }

        // 3. Re-opening the list while DriveSelfTest is selected restores the global Short/Extended switch immediately.
        await cut.InvokeAsync(() => cut.Find($"[data-testid='checks-row-{selfTest.Name.ToLowerInvariant()}']").Click());
        Assert.NotNull(cut.Find("[data-testid='own-length']"));
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-list-toggle']").Click());
        Assert.Equal("open", cut.Find("[data-testid='checks-workspace']").GetAttribute("data-list-state"));
        Assert.NotNull(cut.Find("[data-testid='checks-mode']"));

        // 4. Passed results on /stress default to EXPANDED (hidden == false) and omit duplicate StressCard header titles.
        var cpuRep = new CpuStressReport(CpuStressOutcome.Passed, TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(60), 8, 120_000, 0, 74.0, 2100.0, 2050.0, true);
        store.Set(new DiagnosticResult<CpuStressReport>(cpu.Name, DiagnosticStatus.Ok, cpuRep.Headline, DateTimeOffset.Now, cpuRep));
        await cut.InvokeAsync(() => cut.Find($"[data-testid='checks-row-{cpu.Name.ToLowerInvariant()}']").Click());
        cut.WaitForAssertion(() =>
        {
            var body = cut.Find("[data-testid='checks-detail-body']");
            Assert.False(body.HasAttribute("hidden"));
            Assert.NotNull(cut.Find("[data-testid='cpustress-result']"));
            // Embedded summary is compact prose, not a duplicate .card with a repeated card-head verdict headline.
            Assert.False(cut.Find("[data-testid='cpustress-result']").ClassList.Contains("card"));
        });
    }

    [Fact]
    public async Task Multi_hardware_instances_render_picker_run_selected_instance_individually_and_filter_external_drives_from_batch_runs()
    {
        JSInterop.Mode = JSRuntimeMode.Loose;

        var twoGpuFactory = new TwoGpuFactory();
        var gpuStress = new GpuStressModule(twoGpuFactory, new UnavailableSensorProvider(), clockFactory: () => new FastGpuClock());

        var diskFs = new FakeDiskFs(
        [
            new TestDrive("C:\\", "Windows", 100L << 30, 500L << 30, IsSystem: true, IsExternal: false),
            new TestDrive("E:\\", "SanDisk USB", 50L << 30, 64L << 30, IsSystem: false, IsExternal: true),
        ]);
        var diskSpeed = new DiskSpeedModule(diskFs, new UnavailableSensorProvider(), clockFactory: () => new FastDiskClock())
        {
            Options = new DiskSpeedOptions
            {
                Duration = TimeSpan.FromSeconds(5),
                RequestedSizeBytes = 2 * DiskSpeedOptions.MB,
                MinTestBytes = DiskSpeedOptions.MB,
                SequentialBlockBytes = (int)DiskSpeedOptions.MB,
                MaxRandomPhase = TimeSpan.FromMilliseconds(20),
                SampleInterval = TimeSpan.FromMilliseconds(20),
                SlowSequentialReadMBps = 0,
                SlowSequentialWriteMBps = 0,
                SlowRandomReadIops = 0,
            },
        };

        var scannedDisks = new List<int>();
        var surface = new DiskSurfaceScanModule(DiskSurfaceScanTests.Disks(("0", "NVMe SSD", "S1", 4, 17, 64L << 30), ("1", "USB stick", "U9", 0, 7, 8L << 30)), new FakeDiskScanSource(scannedDisks));

        IDiagnosticModule[] modules = [diskSpeed, gpuStress, surface];
        var catalog = ModuleCatalog.For(modules);
        catalog.SetDetailsComponent(diskSpeed.Id, typeof(DiskSpeedPage));
        catalog.SetDetailsComponent(gpuStress.Id, typeof(GpuStressPage));
        catalog.SetDetailsComponent(surface.Id, typeof(RemotePCDiagnostics.Modules.DiskSurfaceScan.DiskSurfaceScanDetails));
        catalog.SetHosting(surface.Id, new ModuleHosting { HasUi = true, DetailsReplaceReport = false });

        var store = new ResultStore();
        var diag = new DiagnosticsService(store, modules, catalog: catalog);
        await diag.RedetectAsync();

        var screen = new ChecksScreenState(diag, store);
        Services.AddSingleton(store);
        Services.AddSingleton(diag);
        Services.AddSingleton(screen);
        Services.AddSingleton<IHistoryStore>(new NullHistoryStore());
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Local));
        Services.AddSingleton(new AppServices());

        Services.GetRequiredService<NavigationManager>().NavigateTo("http://localhost/stress");
        var cut = Render<ChecksPage>();

        // 1. Left batch row for 2-GPU GpuStress shows ~2 min (Short) / ~10 min (Extended), while top switch stays Short (~1 min).
        Assert.Contains("~2 min", cut.Find("[data-testid='checks-row-gpustress']").TextContent);

        // 2. Focus GpuStress -> 2 instance pills render; select GPU #2 (NVIDIA RTX 3050) and click "Run this test" -> ONLY GPU #2 runs!
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-gpustress']").Click());
        var gpuPills = cut.FindAll("[data-testid='stress-instance-pill']");
        Assert.Equal(2, gpuPills.Count);
        Assert.Contains("Iris Xe", gpuPills[0].TextContent);
        Assert.Contains("RTX 3050", gpuPills[1].TextContent);

        await cut.InvokeAsync(() => cut.FindAll("[data-testid='stress-instance-pill']")[1].Click());

        await screen.RunSingleAsync(gpuStress);
        Assert.Equal([TwoGpuFactory.Dgpu.Id], twoGpuFactory.Opened);

        // Pill #2 shows Pass, while switching to Pill #1 shows Not run (since only GPU #2 ran).
        cut.WaitForAssertion(() => Assert.Equal("Pass", cut.Find("[data-testid='checks-detail-status']").TextContent.Trim()));
        await cut.InvokeAsync(() => cut.FindAll("[data-testid='stress-instance-pill']")[0].Click());
        cut.WaitForAssertion(() => Assert.Equal("Not run", cut.Find("[data-testid='checks-detail-status']").TextContent.Trim()));

        // 3. Focus DiskSpeed -> 2 drive pills render (C: internal, E: External badge). Select E: external drive and run individually -> E: runs!
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-list-toggle']").Click());
        await cut.InvokeAsync(() => cut.Find("[data-testid='checks-row-diskspeed']").Click());
        var drivePills = cut.FindAll("[data-testid='stress-instance-pill']");
        Assert.Equal(2, drivePills.Count);
        Assert.Contains("External", drivePills[1].TextContent);

        await cut.InvokeAsync(() => cut.FindAll("[data-testid='stress-instance-pill']")[1].Click());
        Assert.Equal("E:\\", diskSpeed.DriveRoot);
        await screen.RunSingleAsync(diskSpeed);
        Assert.StartsWith("E:", diskFs.OpenedPaths.Single(), StringComparison.OrdinalIgnoreCase);

        // 4. Batch suite run resets DiskSpeed away from external E:\ back to internal C:\ and runs BOTH GPUs!
        diskFs.OpenedPaths.Clear();
        twoGpuFactory.Opened.Clear();
        await diag.RunStressSuiteAsync(StressSuiteMode.Short, null, CancellationToken.None, [diskSpeed.Name, gpuStress.Name], runQuickChecks: false);
        Assert.All(diskFs.OpenedPaths, p => Assert.StartsWith("C:", p, StringComparison.OrdinalIgnoreCase));
        Assert.Equal([TwoGpuFactory.Igpu.Id, TwoGpuFactory.Dgpu.Id], twoGpuFactory.Opened);
        // External drive selection was restored after the suite finished.
        Assert.Equal("E:\\", diskSpeed.DriveRoot);

        // 5. DiskSurfaceScan: batch RunAsync runs ONLY internal disk 0 (skipping external USB disk 1), while individual selection runs USB disk 1.
        await diag.RunAsync(surface.Name);
        Assert.Equal([0], scannedDisks);

        scannedDisks.Clear();
        var surfaceInstances = diag.InstancesOf(surface);
        Assert.Equal(2, surfaceInstances.Count);
        var usbInst = Assert.Single(surfaceInstances, i => !i.IncludeInBatch);
        screen.SetSelectedInstance(surface.Name, usbInst.Key);
        await screen.RunSingleAsync(surface);
        Assert.Equal([1], scannedDisks);
    }

    private static T Stub<T>() where T : class => System.Reflection.DispatchProxy.Create<T, BundledModulesTests.NullProxy>();

    private sealed class SingleGpuFactory(GpuAdapterInfo adapter) : IGpuDeviceFactory
    {
        public IReadOnlyList<GpuAdapterInfo> ListAdapters() => [adapter];
        public GpuOpenResult Open() => GpuOpenResult.Ok(new FakeGpuDevice(adapter));
        public GpuOpenResult Open(string adapterId) => GpuOpenResult.Ok(new FakeGpuDevice(adapter));
    }

    private sealed class FixedMemInfo : IMemoryInfo
    {
        public (long Available, long Total) Read() => (8L << 30, 16L << 30);
    }

    private sealed class FakeLauncher : IWindowsMemoryDiagnosticLauncher
    {
        public bool Launch() => true;
    }

    private sealed class QuietCooling : ICoolingSource
    {
        public Task<CoolingReading> SampleAsync(CancellationToken ct) => Task.FromResult(new CoolingReading(45, 5, 1200, null));
        public Task<CoolingModesReply> ModesAsync(IReadOnlyList<string> args, CancellationToken ct) => Task.FromResult(CoolingModesReply.Failed("none"));
    }

    private sealed class NoLoad : ICoolingLoad
    {
        public IAsyncDisposable Start() => new DummyDisposable();
        private sealed class DummyDisposable : IAsyncDisposable { public ValueTask DisposeAsync() => ValueTask.CompletedTask; }
    }

    private sealed class FastGpuClock : IStressClock
    {
        private int _step;
        public TimeSpan Elapsed => TimeSpan.FromSeconds(Interlocked.Add(ref _step, 35));
        public Task DelayAsync(TimeSpan delay, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class FastDiskClock : IStressClock
    {
        private long _ms;
        public TimeSpan Elapsed => TimeSpan.FromMilliseconds(Interlocked.Add(ref _ms, 250));
        public async Task DelayAsync(TimeSpan delay, CancellationToken ct) { ct.ThrowIfCancellationRequested(); await Task.Delay(1, ct); }
    }

    private sealed class FakeDiskFs(IReadOnlyList<TestDrive> drives) : IDiskTestFileSystem
    {
        public List<string> OpenedPaths { get; } = [];
        public IReadOnlyList<TestDrive> GetFixedDrives() => drives.Where(d => !d.IsExternal).ToList();
        public IReadOnlyList<TestDrive> GetTestableDrives(bool includeExternal = false) => includeExternal ? drives : GetFixedDrives();
        public string GetTestFolder(TestDrive drive) => Path.Combine(drive.Root.TrimEnd('\\'), "RpcdSpeed");
        public long GetFreeBytes(string driveRoot) => drives.FirstOrDefault(d => string.Equals(d.Root, driveRoot, StringComparison.OrdinalIgnoreCase))?.FreeBytes ?? 0;
        public void CreateDirectory(string path) { }
        public IEnumerable<string> FindFiles(string directory, string searchPattern) => [];
        public bool FileExists(string path) => false;
        public void DeleteFile(string path) { }
        public void DeleteDirectoryIfEmpty(string path) { }
        public Stream OpenTestFile(string path, long length)
        {
            OpenedPaths.Add(path);
            var ms = new MemoryStream();
            ms.SetLength(length);
            return ms;
        }
    }

    /// <summary>Records which disks a scan was started on; answers with a plain error so the run ends at once.</summary>
    private sealed class FakeDiskScanSource(List<int>? scanned = null) : IDiskScanSource
    {
        public Task<DiskScanAnswer> SendAsync(DiskScanRequest request, CancellationToken ct)
        {
            if (request.Verb == DiskReadScanAction.Start) lock (this) scanned?.Add(request.Disk);
            return Task.FromResult(new DiskScanAnswer(null, "no agent in tests"));
        }
    }
}
