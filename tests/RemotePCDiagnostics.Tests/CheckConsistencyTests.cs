using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Display;
using RemotePCDiagnostics.Core.Logging;
using RemotePCDiagnostics.Core.Stress;
using RemotePCDiagnostics.Modules.BiosFirmware;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Shared;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// Guardrails for the <c>/checks</c> page, in the same spirit as <see cref="StressUiConsistencyTests"/>.
/// A new check must not grow a concrete type branch in the shared pages, and must bring an icon, a running visual,
/// a strict module.json, and the area-module contract (or sit on the small allowlist).
/// </summary>
public sealed class CheckConsistencyTests
{
    private static string FindRepoRoot()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "RemotePCDiagnostics.sln")))
                return d.FullName;
        throw new DirectoryNotFoundException("Could not find RemotePCDiagnostics.sln above " + AppContext.BaseDirectory);
    }

    [Fact]
    public void ChecksPage_and_ModuleDetailsView_have_no_concrete_check_module_branches()
    {
        var root = FindRepoRoot();
        var files = new[]
        {
            Path.Combine(root, "src", "RemotePCDiagnostics.UI", "Pages", "ChecksPage.razor"),
            Path.Combine(root, "src", "RemotePCDiagnostics.UI", "Shared", "ModuleDetailsView.razor"),
        };
        var typeBranch = new Regex(@"\bis\s+([A-Za-z_][A-Za-z0-9_]*)", RegexOptions.CultureInvariant);
        var idBranch = new Regex(@"\bModule(?:Ids|Slugs)\.([A-Za-z_][A-Za-z0-9_]*)", RegexOptions.CultureInvariant);
        var offenders = new List<string>();
        foreach (var file in files)
        {
            var lines = File.ReadAllLines(file);
            for (var i = 0; i < lines.Length; i++)
            {
                var line = lines[i];
                // The Cooling report stays hidden while that stress test runs. The owner asked to leave that one line.
                if (line.Contains("ModuleIds.Cooling", StringComparison.Ordinal)) continue;
                foreach (Match match in typeBranch.Matches(line))
                {
                    var name = match.Groups[1].Value;
                    if (name.EndsWith("Module", StringComparison.Ordinal) && !name.StartsWith('I'))
                        offenders.Add($"{Path.GetFileName(file)}:{i + 1} concrete type '{name}'");
                }
                foreach (Match match in idBranch.Matches(line))
                    offenders.Add($"{Path.GetFileName(file)}:{i + 1} {match.Value}");
            }
        }
        Assert.True(offenders.Count == 0, "Shared check UI names a concrete check module:\n" + string.Join("\n", offenders));
    }

    [Fact]
    public void Bundled_module_json_rejects_trailing_commas()
    {
        var dir = Path.Combine(FindRepoRoot(), "src", "Modules");
        var options = new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = false };
        var failures = new List<string>();
        foreach (var path in Directory.EnumerateFiles(dir, "module.json", SearchOption.AllDirectories))
        {
            try { using var _ = JsonDocument.Parse(File.ReadAllText(path), options); }
            catch (JsonException ex) { failures.Add($"{Path.GetRelativePath(dir, path)}: {ex.Message}"); }
        }
        Assert.True(failures.Count == 0, "module.json is not strict JSON (comments are allowed; trailing commas are not):\n" + string.Join("\n", failures));
    }

    [Fact]
    public void Every_checks_module_has_an_icon_a_visual_and_the_area_contract()
    {
        var (modules, catalog) = LoadBundled();
        var checks = modules.Where(m => OnChecksPage(m, catalog)).ToList();
        Assert.NotEmpty(checks);

        foreach (var m in checks)
        {
            var desc = catalog.Get(m.Id);
            Assert.NotNull(desc);
            Assert.False(string.IsNullOrEmpty(desc!.IconKey), $"{m.Name} on /checks needs an IconKey on its module descriptor.");
            Assert.Equal(desc.IconKey, Icon.ForModule(m.Name));
            Assert.False(string.IsNullOrEmpty(desc.VisualSlug), $"{m.Name} on /checks needs a VisualSlug on its module descriptor.");
            Assert.Equal(desc.VisualSlug, TestRunningVisual.OwnAssetSlugFor(m.Name));

            // Plugin modules load in their own context, so compare names rather than the test assembly's types.
            var typeName = m.GetType().Name;
            var allowedOutlier = typeName is "OsqueryModule" or "LibreHardwareMonitorModule" or "WindowsIntegrityDiagnosticModule" or "SecurityAuditModule";
            Assert.True(m is AreaModuleBase || allowedOutlier,
                $"{m.Name} ({typeName}) must inherit AreaModuleBase, or be Osquery / LibreHardwareMonitor / WindowsIntegrity / SecurityAudit.");

            if (m is IPerDeviceModule per)
            {
                Assert.IsAssignableFrom<IInstanceSummary>(per);
                AssertPerDeviceKeyMetrics(per);
            }
        }
    }

    [Fact]
    public void DriveHealth_keeps_key_metrics_and_stable_instance_keys_for_every_drive()
    {
        var drives = new[]
        {
            new DriveHealth("OS", "SERIAL-OS", "SSD", "NVMe", "Healthy", "OK", 500L << 30, 40, 12, 0, 0, 100, "C"),
            new DriveHealth("Data", "SERIAL-DATA", "SSD", "SATA", "Healthy", "OK", 1000L << 30, 36, 4, 1, 0, 80, "D"),
        };
        var keys = DriveHealthModule.Instances(drives).Select(x => x.Instance.Key).ToList();
        Assert.Equal(2, keys.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.All(keys, k => Assert.False(string.IsNullOrWhiteSpace(k)));
        Assert.Equal(keys, DriveHealthModule.Instances(drives).Select(x => x.Instance.Key));

        var one = DriveHealthModule.Build([drives[0]]);
        Assert.Contains(one.KeyMetrics!, m => m.Id == "drive.wear");

        var both = DriveHealthModule.Build(drives);
        Assert.NotNull(both.KeyMetrics);
        Assert.Equal(both.KeyMetrics!.Count, both.KeyMetrics.Select(m => m.Id).Distinct(StringComparer.Ordinal).Count());
        Assert.Contains(both.KeyMetrics, m => m.Id.StartsWith(keys[0] + ".", StringComparison.Ordinal));
        Assert.Contains(both.KeyMetrics, m => m.Id.StartsWith(keys[1] + ".", StringComparison.Ordinal));
        Assert.Equal(2, both.KeyMetrics.Count(m => m.Id.EndsWith("drive.wear", StringComparison.Ordinal)));
    }

    private static void AssertPerDeviceKeyMetrics(IPerDeviceModule module)
    {
        if (module is DriveHealthModule) return; // covered by DriveHealth_keeps_key_metrics_and_stable_instance_keys_for_every_drive
        Assert.Fail($"{module.Name} is a new per-device check. Give it stable non-empty instance keys and KeyMetrics when it has 2+ devices.");
    }

    private static bool OnChecksPage(IDiagnosticModule m, ModuleCatalog catalog)
    {
        // The boot memory test is a stress-page module. Its IncludeInRunAll still defaults to true, so the checks
        // predicate would count it, but it is not an area check.
        if (m.Id == ModuleIds.WindowsMemoryTest) return false;
        var d = catalog.Get(m.Id);
        return string.Equals(d?.Page, "checks", StringComparison.OrdinalIgnoreCase)
            || (m.IncludeInRunAll && d?.Page is null);
    }

    internal static (List<IDiagnosticModule> Modules, ModuleCatalog Catalog) LoadBundled()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "rpcd-check-consistency-" + Guid.NewGuid().ToString("N"));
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
            services.AddSingleton(Stub<RemotePCDiagnostics.Core.Npu.INpuIo>());
            services.AddSingleton(Stub<IWifiConnector>());
            services.AddSingleton(Stub<IEthernetPortIo>());

            loader.LoadBundled(services);
            using var sp = services.BuildServiceProvider();
            var catalog = new ModuleCatalog();
            var modules = sp.GetServices<IDiagnosticModule>().ToList();
            var physicalQa = new RemotePCDiagnostics.Core.Workflow.PhysicalBenchQaService();
            var pointer = new RemotePCDiagnostics.Core.Input.PointerTestService();
            modules.Add(new KeyboardTestModule(physicalQa, true));
            modules.Add(new DisplayTestModule(physicalQa, true));
            modules.Add(new PointerTestModule(pointer, physicalQa, true));
            modules.Add(new BenchmarkDiagnosticModule(new ResultStore()));
            modules.Add(new RemotePCDiagnostics.Core.Optimizations.MemoryScanModule(() => null));
            modules.Add(new RemotePCDiagnostics.Core.Optimizations.StorageScanModule(() => null));
            modules.Add(new WindowsIntegrityDiagnosticModule(
                new DismScanHealthModule(sp.GetRequiredService<SystemCommandRunner>()),
                new SfcVerifyOnlyModule(sp.GetRequiredService<SystemCommandRunner>())));
            foreach (var m in modules) catalog.Add(m);
            registrar.ApplyTo(catalog);
            BuiltInModuleUi.Register(catalog);
            return (modules, catalog);
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task Missing_expected_hardware_warns_and_optional_or_unreadable_does_not_look_like_a_pass()
    {
        var drives = DriveHealthModule.Build([]);
        Assert.Equal(DiagnosticStatus.Warning, drives.Status);
        Assert.False(drives.NotOnThisPc);
        Assert.Null(drives.CouldNotRunReason);

        var nics = NetworkModule.Build([]);
        Assert.Equal(DiagnosticStatus.Warning, nics.Status);
        Assert.False(nics.NotOnThisPc);

        var bios = await new BiosFirmwareModule().RefreshAsync(null);
        var biosReport = Assert.IsType<AreaReport>(bios.Report());
        Assert.NotNull(biosReport.CouldNotRunReason);
        Assert.Equal(CouldNotRun.OutcomeText, ResultEventLogger.Outcome(bios));

        var sensors = LibreHardwareMonitorModule.BuildReport(new SensorSnapshot([], IsElevated: false));
        Assert.Contains(ElevationService.AdminRepairHint, LibreHardwareMonitorModule.Summarize(sensors));
        var unavailable = sensors with { Unavailable = true };
        Assert.Equal(CouldNotRun.OutcomeText, ResultEventLogger.Outcome(
            new DiagnosticResult<SensorReport>(ModuleSlugs.Sensors, DiagnosticStatus.Warning, "x", DateTimeOffset.Now, unavailable)));

        var none = AreaReport.NoSuchHardware("No motion sensors on this PC");
        Assert.True(none.NotOnThisPc);
        Assert.Equal("Skipped", ResultEventLogger.Outcome(new DiagnosticResult<AreaReport>("DeviceSensors", DiagnosticStatus.Ok, none.Summary, DateTimeOffset.Now, none)));
    }

    [Fact]
    public void Checks_modules_do_not_hardcode_progress_step_strings()
    {
        var root = FindRepoRoot();
        // Linux stress-page modules live alongside Linux check files; exclude those 4 stress files only.
        var linuxStressFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "LinuxDiskSurfaceScanCheck.cs",
            "LinuxDriveSelfTestCheck.cs",
            "LinuxGpuChecks.cs",
            "LinuxVideoPlaybackCheck.cs",
        };
        var files = Directory.EnumerateFiles(Path.Combine(root, "src", "Modules"), "*Module.cs", SearchOption.AllDirectories)
            .Concat(Directory.EnumerateFiles(Path.Combine(root, "src", "RemotePCDiagnostics.Core", "Areas"), "*Module.cs", SearchOption.TopDirectoryOnly))
            .Concat([Path.Combine(root, "src", "RemotePCDiagnostics.Core", "Security", "SecurityEssentialsSource.cs")])
            .Concat(Directory.EnumerateFiles(Path.Combine(root, "src", "RemotePCDiagnostics.Composition", "Linux", "Checks"), "*.cs", SearchOption.TopDirectoryOnly)
                .Where(p => !linuxStressFiles.Contains(Path.GetFileName(p))))
            .ToList();
        Assert.NotEmpty(files);
        // A quoted argument that is not passed through CoreText.L is still hardcoded English.
        var literal = new Regex(@"ReportStep\s*\(\s*(?!.*CoreText\.L\s*\()[^;\n]*""", RegexOptions.CultureInvariant);
        var offenders = new List<string>();
        foreach (var full in files)
        {
            var rel = Path.GetRelativePath(root, full).Replace('\\', '/');
            var lines = File.ReadAllLines(full);
            for (var i = 0; i < lines.Length; i++)
                if (literal.IsMatch(lines[i]))
                    offenders.Add($"{rel}:{i + 1}");
        }
        Assert.True(offenders.Count == 0, "Hardcoded progress.ReportStep string:\n" + string.Join("\n", offenders));
    }

    [Fact]
    public void History_metrics_use_stable_ids_for_the_added_checks()
    {
        var nic = NetworkModule.Build([
            new NetworkAdapter("Ethernet", "eth", "Intel", "AA-BB-CC-DD-EE-FF", "2", true, true, 1_000_000_000, 1, 1, 3, 0, 0, 0),
            new NetworkAdapter("Wi-Fi", "wlan", "Intel", "11-22-33-44-55-66", "0", true, true, 0, 1, 1, 0, 1, 0, 0),
        ]);
        var nicMetrics = nic.KeyMetrics ?? throw new InvalidOperationException("Network metrics were not produced.");
        Assert.Contains(nicMetrics, m => m.Id == "net.connected");
        Assert.Equal(2, nicMetrics.Count(m => m.Id.EndsWith(".errors") && m.Id.StartsWith("net.")));
        Assert.Equal(nicMetrics.Count, nicMetrics.Select(m => m.Id).Distinct().Count());

        var space = DiskSpaceModule.BuildReport(@"C:\", 1, [], [],
        [
            new DriveCapacityInfo(@"C:\", "", "NTFS", 1000, 400),
            new DriveCapacityInfo(@"D:\", "", "NTFS", 2000, 500),
        ]);
        var spaceMetrics = space.KeyMetrics ?? throw new InvalidOperationException("Disk metrics were not produced.");
        Assert.Equal(2, spaceMetrics.Count(m => m.Id.EndsWith(".disk.free") && m.Unit == "%"));
        Assert.DoesNotContain(spaceMetrics, m => m.Id == "disk.free");
        Assert.Equal(spaceMetrics.Count, spaceMetrics.Select(m => m.Id).Distinct().Count());

        var displays = DisplayAnalysis.Build(new DisplaySnapshot(
        [
            new DisplayOutput("PCI\\VEN", 1, 0, Available: true, Active: true),
            new DisplayOutput("PCI\\VEN", 2, 0, Available: true, Active: false),
        ]), [], null);
        var displayMetrics = displays.KeyMetrics ?? throw new InvalidOperationException("Display metrics were not produced.");
        Assert.Contains(displayMetrics, m => m.Id == "displays.count" && m.Value == 2);
        Assert.Contains(displayMetrics, m => m.Id == "displays.resets" && m.Value == 0);
        Assert.Equal(2, displayMetrics.Count(m => m.Id.StartsWith("display.") && m.Id.EndsWith(".active")));

        var crashes = CrashesModule.Build([]);
        Assert.Contains(crashes.KeyMetrics!, m => m.Id == "crashes.count" && m.Value == 0);
        var bsod = BsodHistoryModule.Build([]);
        Assert.Contains(bsod.KeyMetrics!, m => m.Id == "bsod.count");
        var drivers = DeviceDriversModule.Build([], []);
        Assert.Contains(drivers.KeyMetrics!, m => m.Id == "drivers.problems" && m.Value == 0);
    }

    private static T Stub<T>() where T : class =>
        System.Reflection.DispatchProxy.Create<T, BundledModulesTests.NullProxy>();
}
