using System.Reflection;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Composition;
using RemotePCDiagnostics.Composition.Unix;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Platform;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Simulation;
using RemotePCDiagnostics.Tests.Replay;

namespace RemotePCDiagnostics.Tests.Composition;

/// <summary>
/// The Linux and macOS host's container (<see cref="UnixPlatform"/>) with the real bundled modules and <c>--simulate</c>: every module, every
/// app service and everything a page or module page injects resolves. The contract test (<see cref="RpcdCompositionTests"/>) loads no
/// modules, so a module needing a service the Unix platform lacks only showed up as a page error in the window.
/// </summary>
[Collection(nameof(Simulation.HardwareCallScannerTests))] // SimulationMode is process-wide
public class UnixPlatformTests
{
    private static string BundledModules()
    {
        var folder = Directory.CreateTempSubdirectory("rpcd-unix-modules-").FullName;
        foreach (var dll in Directory.EnumerateFiles(AppContext.BaseDirectory, "RemotePCDiagnostics.Modules.*.dll"))
            File.Copy(dll, Path.Combine(folder, Path.GetFileName(dll)));
        return folder;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Every_bundled_module_and_page_service_resolves_on_a_simulated_unix_pc(bool recordedFileScan)
    {
        var root = Directory.CreateTempSubdirectory("rpcd-unix-").FullName;
        var bundled = BundledModules();
        var config = Environment.GetEnvironmentVariable(RemotePCDiagnostics.Agent.Core.AgentLayout.ConfigPathEnvVar);
        try
        {
            var folders = new UnixFolders(Path.Combine(root, "config"), Path.Combine(root, "data"), Path.Combine(root, "state"),
                Path.Combine(root, "logs"), Path.Combine(root, "run"));
            var recording = RecordingLibrary.All()["sample/sample-laptop"];
            if (recordedFileScan)
                recording = WithFileScan(recording, Path.Combine(root, "recording"));
            var services = new ServiceCollection().AddRpcdApp(new RpcdAppOptions
            {
                Session = new SessionContext(SessionMode.Local),
                Log = _ => { },
                LogEvent = (_, _, _) => { },
                ModulesFolder = Path.Combine(folders.Data, "modules"),
                BundledModulesFolder = bundled,
                CommandLine = [SimulationOptions.Switch, SimulationOptions.RecordingSwitch, recording, SimulationOptions.NameSwitch, "LAB-9 (simulated)",
                    SimulationOptions.StateSwitch, folders.SimulatedState("LAB-9 (simulated)")],
            }, new UnixPlatform(folders));

            using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
            var failures = new List<string>();
            void Resolve(Type type, string what)
            {
                try
                {
                    if (provider.GetService(type) is null) failures.Add($"{what}: {type.FullName} is not registered");
                }
                catch (Exception ex) { failures.Add($"{what}: {type.FullName}: {ex.GetType().Name}: {ex.Message}"); }
            }

            var modules = provider.GetServices<IDiagnosticModule>().ToList();
            Assert.True(modules.Count >= 40, $"only {modules.Count} modules loaded from {bundled}");
            // The file scans never read this computer's disk on a simulated PC (on Linux they failed on C:\). Large files & folders replays
            // a recorded scan when the recording has one.
            if (recordedFileScan)
            {
                var largeFiles = Assert.IsType<RemotePCDiagnostics.Core.Areas.DiskSpaceModule>(Assert.Single(modules, m => m.Id == ModuleIds.DiskSpace));
                Assert.IsType<SimulatedLargeFiles>(provider.GetRequiredService<RemotePCDiagnostics.Core.Areas.ILargeFileStore>());
                var report = await largeFiles.RefreshAsync(null);
                Assert.Contains(((RemotePCDiagnostics.Core.Areas.AreaReport)report.Payload!).Cards.SelectMany(c => c.Rows), r => r.Values[0] == "movie.mp4");
            }
            foreach (var id in recordedFileScan ? new[] { ModuleIds.DuplicateFiles } : [ModuleIds.DiskSpace, ModuleIds.DuplicateFiles])
            {
                var scan = Assert.Single(modules, m => m.Id == id);
                Assert.IsType<NotSimulatedModule>(scan);
                var availability = await scan.CheckAvailabilityAsync();
                Assert.False(availability.IsAvailable);
                Assert.Contains("Not simulated", availability.Reason);
            }

            foreach (var type in services.Select(d => d.ServiceType)
                         .Where(t => !t.IsGenericTypeDefinition && t.Namespace?.StartsWith("RemotePCDiagnostics", StringComparison.Ordinal) == true)
                         .Distinct())
                Resolve(type, "service");

            // What the pages inject: the shared UI and every loaded module's own pages.
            var pageAssemblies = modules.Select(m => m.GetType().Assembly).Append(typeof(RemotePCDiagnostics.UI.AppServices).Assembly).Distinct();
            foreach (var page in pageAssemblies.SelectMany(LoadableTypes).Where(t => typeof(ComponentBase).IsAssignableFrom(t) && !t.IsAbstract))
                foreach (var property in page.GetProperties(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
                    if (property.GetCustomAttribute<InjectAttribute>() is not null && property.PropertyType.Namespace?.StartsWith("RemotePCDiagnostics", StringComparison.Ordinal) == true)
                        Resolve(property.PropertyType, page.Name);

            Assert.True(failures.Count == 0, "Not resolvable on Linux:\n" + string.Join("\n", failures.Distinct()));
            Assert.Equal(PlatformKind.Linux, provider.GetRequiredService<IRpcdPlatform>().Kind);
            // A simulated PC reads its recording through the WMI readers, never the Linux ones, and runs every check.
            Assert.IsType<RemotePCDiagnostics.Core.Areas.WmiHardwareInventorySource>(provider.GetRequiredService<RemotePCDiagnostics.Core.Areas.IHardwareInventorySource>());
            Assert.IsType<RemotePCDiagnostics.Core.Areas.WmiBatteryPowerSource>(provider.GetRequiredService<RemotePCDiagnostics.Core.Areas.IBatteryPowerSource>());
            Assert.DoesNotContain(provider.GetRequiredService<DiagnosticsService>().Modules, m => m is NotOnThisPlatformModule);
            Assert.Single(modules, m => m.Id == ModuleIds.WindowsIntegrity);
        }
        finally
        {
            SimulationMode.ResetForTests();
            Environment.SetEnvironmentVariable(RemotePCDiagnostics.Agent.Core.AgentLayout.ConfigPathEnvVar, config);
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>
    /// A real Linux PC (no --simulate): the checks read this computer through the Linux readers, and the checks that have no Linux readers
    /// yet say so instead of calling Windows tools. On Linux the Linux checks then run against this computer and give a result.
    /// </summary>
    [Fact]
    public async Task A_real_linux_pc_reads_through_the_linux_readers_and_marks_the_windows_only_checks()
    {
        var root = Directory.CreateTempSubdirectory("rpcd-unix-real-").FullName;
        var bundled = BundledModules();
        try
        {
            var folders = TempFolders(root);
            var services = new ServiceCollection().AddRpcdApp(new RpcdAppOptions
            {
                Session = new SessionContext(SessionMode.Local),
                Log = _ => { },
                LogEvent = (_, _, _) => { },
                ModulesFolder = Path.Combine(folders.Data, "modules"),
                BundledModulesFolder = bundled,
                CommandLine = [],
            }, new UnixPlatform(folders));
            using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });

            Assert.IsType<RemotePCDiagnostics.Composition.Linux.LinuxHardwareInventorySource>(provider.GetRequiredService<RemotePCDiagnostics.Core.Areas.IHardwareInventorySource>());
            Assert.IsType<RemotePCDiagnostics.Composition.Linux.LinuxBatteryPowerSource>(provider.GetRequiredService<RemotePCDiagnostics.Core.Areas.IBatteryPowerSource>());
            Assert.IsType<RemotePCDiagnostics.Composition.Linux.LinuxDriveSource>(provider.GetRequiredService<RemotePCDiagnostics.Core.Areas.IDriveSource>());
            Assert.IsType<RemotePCDiagnostics.Composition.Linux.LinuxResourceHogsSource>(provider.GetRequiredService<RemotePCDiagnostics.Core.Areas.IResourceHogsSource>());
            Assert.IsType<RemotePCDiagnostics.Composition.Linux.LinuxNetworkSource>(provider.GetRequiredService<RemotePCDiagnostics.Core.Areas.INetworkSource>());
            Assert.IsType<RemotePCDiagnostics.Composition.Linux.LinuxHwmonSensorProvider>(provider.GetRequiredService<RemotePCDiagnostics.Core.Sensors.ISensorProvider>());
            // The recorder wraps the Linux source (the same wrap Windows' Direct3D source gets). It must not be the empty stand-in.
            Assert.IsNotType<RemotePCDiagnostics.Core.GpuMemory.NoGpuMemorySource>(provider.GetRequiredService<RemotePCDiagnostics.Core.GpuMemory.IGpuMemorySource>());

            var diagnostics = provider.GetRequiredService<DiagnosticsService>();
            var all = provider.GetServices<IDiagnosticModule>().ToList(); // Modules leaves out drives until they are detected
            Assert.IsType<RemotePCDiagnostics.Core.GpuMemory.GpuMemoryModule>(Assert.Single(all, m => m.Name == ModuleSlugs.GpuMemory));
            var diskScan = Assert.IsType<RemotePCDiagnostics.Core.Storage.DiskSurfaceScanModule>(Assert.Single(all, m => m.Name == ModuleSlugs.DiskSurfaceScan));
            if (OperatingSystem.IsLinux())
                Assert.NotNull(await diskScan.ReadDisksAsync(TestContext.Current.CancellationToken));
            Assert.IsType<RemotePCDiagnostics.Core.Storage.DriveSelfTestModule>(Assert.Single(all, m => m.Name == ModuleSlugs.DriveSelfTest));
            Assert.IsType<RemotePCDiagnostics.Core.VideoPlayback.VideoPlaybackModule>(Assert.Single(all, m => m.Name == ModuleSlugs.VideoPlayback));
            // Windows-only tests (DISM and SFC, the Windows memory test) aren't there at all, the compiled-in one included.
            Assert.Contains(ModuleIds.WindowsIntegrity, RemotePCDiagnostics.Composition.Linux.Checks.LinuxChecks.WindowsOnlyModuleIds);
            Assert.DoesNotContain(all, m => RemotePCDiagnostics.Composition.Linux.Checks.LinuxChecks.WindowsOnlyModuleIds.Contains(m.Id));
            Assert.False(diagnostics.CanRun(ModuleSlugs.WindowsIntegrity));
            // The other compiled-in tests stay.
            foreach (var id in BuiltInModulesPlugin.CompiledIn.Where(id => id != ModuleIds.WindowsIntegrity))
                Assert.Single(all, m => m.Id == id);
            var notYet = Assert.IsType<NotOnThisPlatformModule>(Assert.Single(all, m => m.Name == ModuleSlugs.BatteryDrain));
            // Not shown anywhere (page, list_checks, profiles); an MCP call that names it is told why.
            Assert.DoesNotContain(diagnostics.Modules, m => m.Name == ModuleSlugs.BatteryDrain);
            var checks = provider.GetRequiredService<RemotePCDiagnostics.Commands.IChecksCommands>();
            var asked = await checks.ResultAsync(new RemotePCDiagnostics.Commands.CheckResultRequest(ModuleSlugs.BatteryDrain), TestContext.Current.CancellationToken);
            Assert.Equal(RemotePCDiagnostics.Commands.ChecksOutcomes.UnknownCheck, asked.Outcome);
            Assert.Equal(UnixPlatform.NotOnLinuxYet(notYet.DisplayName), asked.Message);
            var run = await checks.RunOneAsync(new RemotePCDiagnostics.Commands.RunCheckRequest(ModuleSlugs.BatteryDrain, 1000), TestContext.Current.CancellationToken);
            Assert.Equal(UnixPlatform.NotOnLinuxYet(notYet.DisplayName), run.Message);
            Assert.Equal("No check has that id on this PC.", (await checks.ResultAsync(new("NoSuchCheck"), TestContext.Current.CancellationToken)).Message);
            foreach (var slug in RemotePCDiagnostics.Composition.Linux.Checks.LinuxChecks.OverLinuxReaders.Concat(RemotePCDiagnostics.Composition.Linux.Checks.LinuxChecks.OwnVersions.Keys.Select(id => BuiltInModules.Descriptors.Single(d => d.Id == id).Slug)))
                Assert.IsNotType<NotOnThisPlatformModule>(Assert.Single(all, m => m.Name == slug));

            if (!OperatingSystem.IsLinux()) return;
            var slowOrInteractive = new HashSet<string>(StringComparer.Ordinal)
            {
                ModuleSlugs.DiskSpace, ModuleSlugs.DuplicateFiles, ModuleSlugs.DiskSurfaceScan, ModuleSlugs.DriveSelfTest, ModuleSlugs.VideoPlayback,
                ModuleSlugs.CpuStress, ModuleSlugs.MemoryTest, ModuleSlugs.DiskSpeed, ModuleSlugs.NetworkTest, ModuleSlugs.NpuTest,
                ModuleSlugs.Cooling, ModuleSlugs.GpuStress, ModuleSlugs.GpuMemory,
                ModuleSlugs.UsbPortCheck, ModuleSlugs.DisplayOutputCheck,
                ModuleSlugs.SoundCheck, ModuleSlugs.SpeakerToMic, ModuleSlugs.Webcam, ModuleSlugs.WifiConnect,
                ModuleSlugs.MicToSpeaker, ModuleSlugs.AudioDevices, ModuleSlugs.ChargerReplug, ModuleSlugs.EthernetPort,
            };
            var results = new List<string>();
            foreach (var slug in RemotePCDiagnostics.Composition.Linux.Checks.LinuxChecks.OverLinuxReaders.Concat(RemotePCDiagnostics.Composition.Linux.Checks.LinuxChecks.OwnVersions.Keys.Select(id => BuiltInModules.Descriptors.Single(d => d.Id == id).Slug)))
            {
                if (slowOrInteractive.Contains(slug)) continue;
                var module = Assert.Single(all, m => m.Name == slug);
                if (diagnostics.Modules.All(m => m.Name != slug)) { results.Add($"{slug}: not present"); continue; }
                if (!(await module.CheckAvailabilityAsync()).IsAvailable) { results.Add($"{slug}: unavailable"); continue; }
                var result = await diagnostics.RunAsync(slug, ct: TestContext.Current.CancellationToken);
                results.Add($"{slug}: {result.Status} {result.Message}");
                if (result.Payload is RemotePCDiagnostics.Core.Areas.AreaReport report)
                    foreach (var row in report.Cards.SelectMany(c => c.Rows).Where(r => r.Level >= RemotePCDiagnostics.Core.Areas.AreaLevel.Warning))
                        results.Add("    " + string.Join(" | ", row.Values));
                Assert.NotEqual(DiagnosticStatus.NotRun, result.Status);
            }
            TestContext.Current.SendDiagnosticMessage(string.Join("\n", results));
            // Every Linux has /proc: these two read this computer.
            Assert.Contains(results, r => r.StartsWith(ModuleSlugs.Osquery + ": Ok", StringComparison.Ordinal) || r.StartsWith(ModuleSlugs.Osquery + ": Warning", StringComparison.Ordinal));
            Assert.DoesNotContain(results, r => r.StartsWith(ModuleSlugs.ResourceHogs + ": Error", StringComparison.Ordinal));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>A copy of the recording with a Large files &amp; folders scan added, as the recorder saves it.</summary>
    private static string WithFileScan(string source, string target)
    {
        foreach (var file in Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories))
        {
            var copy = Path.Combine(target, Path.GetRelativePath(source, file));
            Directory.CreateDirectory(Path.GetDirectoryName(copy)!);
            File.Copy(file, copy);
        }
        var recording = RemotePCDiagnostics.Core.Recording.MachineRecording.Load(target);
        recording.Calls.Add(RemotePCDiagnostics.Core.Recording.RecordedCall.FromLargeFileScan(new(@"C:\",
            [new("movie.mp4", @"C:\Users\<user:1a2b3c>\Videos\movie.mp4", 4L << 30, DateTime.UtcNow, "Video")],
            [new("Users", @"C:\Users", 50L << 30, 1000)],
            [new(@"C:\", "Windows", "NTFS", 500L << 30, 20L << 30)])));
        recording.Save(target);
        return target;
    }

    private static IEnumerable<Type> LoadableTypes(Assembly assembly)
    {
        try { return assembly.GetTypes(); }
        catch (ReflectionTypeLoadException ex) { return ex.Types.OfType<Type>(); }
    }

    [Fact]
    public void Linux_folders_follow_xdg_and_ignore_relative_values()
    {
        var env = new Dictionary<string, string?>
        {
            ["HOME"] = "/home/ann", ["USER"] = "ann", ["XDG_CONFIG_HOME"] = "/cfg", ["XDG_DATA_HOME"] = "relative/data",
            ["XDG_STATE_HOME"] = "/st", ["XDG_RUNTIME_DIR"] = "/run/user/1000",
        };
        var f = UnixFolders.For(PlatformKind.Linux, k => env.GetValueOrDefault(k));
        Assert.Equal("/cfg/RemotePCDiagnostics", f.Config);
        Assert.Equal("/home/ann/.local/share/RemotePCDiagnostics", f.Data); // a relative XDG value is invalid
        Assert.Equal("/st/RemotePCDiagnostics", f.State);
        Assert.Equal("/st/RemotePCDiagnostics/logs", f.Logs);
        Assert.Equal("/run/user/1000/RemotePCDiagnostics", f.Runtime);
        Assert.Equal("/st/RemotePCDiagnostics/simulated/LAB-3__simulated_", f.SimulatedState("LAB-3 (simulated)"));
    }

    [Fact]
    public void Without_xdg_variables_linux_uses_home_and_a_per_user_tmp_folder()
    {
        var f = UnixFolders.For(PlatformKind.Linux, k => k switch { "HOME" => "/home/ann", "USER" => "ann", _ => null });
        Assert.Equal("/home/ann/.config/RemotePCDiagnostics", f.Config);
        Assert.Equal("/home/ann/.local/state/RemotePCDiagnostics", f.State);
        Assert.Equal("/tmp/RemotePCDiagnostics-ann", f.Runtime);
    }

    [Fact]
    public void Mac_folders_are_under_library()
    {
        var f = UnixFolders.For(PlatformKind.MacOS, k => k switch { "HOME" => "/Users/ann", "USER" => "ann", "TMPDIR" => "/var/folders/x/T", _ => null });
        Assert.Equal("/Users/ann/Library/Preferences/RemotePCDiagnostics", f.Config);
        Assert.Equal("/Users/ann/Library/Application Support/RemotePCDiagnostics", f.Data);
        Assert.Equal("/Users/ann/Library/Logs/RemotePCDiagnostics", f.Logs);
        Assert.Equal("/var/folders/x/T/RemotePCDiagnostics-ann", f.Runtime);
    }

    [Theory]
    [InlineData("LAB-3 (simulated)", "LAB-3__simulated_")]
    [InlineData("../etc", "_etc")]
    [InlineData("...", "_")]
    [InlineData("  ", "_")]
    public void Safe_names_never_leave_their_folder(string name, string expected) => Assert.Equal(expected, UnixFolders.SafeName(name));

    [Fact]
    public void A_second_copy_with_the_same_name_is_refused_until_the_first_lets_go()
    {
        var folder = Directory.CreateTempSubdirectory("rpcd-lock-").FullName;
        try
        {
            var first = SingleInstanceLock.TryAcquire(folder, "LAB-1");
            Assert.NotNull(first);
            Assert.Null(SingleInstanceLock.TryAcquire(folder, "LAB-1"));
            using (var other = SingleInstanceLock.TryAcquire(folder, "LAB-2")) Assert.NotNull(other); // another simulated PC runs beside it
            first!.Dispose();
            using var again = SingleInstanceLock.TryAcquire(folder, "LAB-1");
            Assert.NotNull(again);
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static UnixFolders TempFolders(string root) =>
        new(Path.Combine(root, "config"), Path.Combine(root, "data"), Path.Combine(root, "state"), Path.Combine(root, "logs"), Path.Combine(root, "run"));

    [Theory]
    [InlineData(0, "now")]
    [InlineData(29, "now")]
    [InlineData(30, "+1")]
    [InlineData(61, "+2")]
    public void Restart_delays_round_to_shutdowns_whole_minutes(int seconds, string when) =>
        Assert.Equal(when, UnixWorkflowSystem.When(TimeSpan.FromSeconds(seconds)));

    [Fact]
    public async Task A_restart_is_real_and_the_agent_brings_the_session_back_after_it()
    {
        var root = Directory.CreateTempSubdirectory("rpcd-unix-restart-").FullName;
        try
        {
            var agentFolder = Path.Combine(root, "sim", "agent");
            var env = new Dictionary<string, string?> { [RemotePCDiagnostics.Agent.Core.AgentLayout.ConfigPathEnvVar] = Path.Combine(agentFolder, "agent.json") };
            var ran = new List<string>();
            var session = new SessionContext(SessionMode.Remote, new Uri("https://relay.example/")) { SessionId = Guid.Parse("5e55e55e-1111-4222-8333-944444444444") };
            var workflow = new UnixWorkflowSystem(TempFolders(root), session, run: (file, args, _) => { ran.Add(file + " " + string.Join(' ', args)); return Task.FromResult(0); },
                env: k => env.GetValueOrDefault(k));

            Assert.True(workflow.GetRestartSignIn().SignsInBySelf); // the Agent's unit starts at boot and starts the app
            Assert.True(await workflow.RegisterResumeAsync(default));
            var saved = RemotePCDiagnostics.Agent.Core.AppRelaunchFile.Read(RemotePCDiagnostics.Agent.Core.AppRelaunchFile.PathIn(agentFolder))!;
            Assert.Contains("-u=https://relay.example", saved.Arguments);
            Assert.Contains("-i=5e55e55e-1111-4222-8333-944444444444", saved.Arguments);
            Assert.Equal(SessionLaunchOptions.WorkflowArg, saved.Arguments[^1]);
            Assert.True(SessionLaunchOptions.IsRestartCommandLine(saved.Arguments.SkipLast(1).ToList())); // what the Agent checks

            Assert.True(await workflow.RestartAsync(TimeSpan.FromSeconds(10), "Service workflow", default));
            await workflow.AbortRestartAsync(default);
            Assert.Equal(["shutdown -r now Service workflow", "shutdown -c"], ran);

            Assert.True(await workflow.RemoveResumeAsync(default));
            Assert.False(File.Exists(RemotePCDiagnostics.Agent.Core.AppRelaunchFile.PathIn(agentFolder)));
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    [Fact]
    public async Task Without_an_agent_or_a_relay_session_nothing_can_bring_the_app_back()
    {
        var root = Directory.CreateTempSubdirectory("rpcd-unix-noresume-").FullName;
        try
        {
            var remote = new SessionContext(SessionMode.Remote, new Uri("https://relay.example/")) { SessionId = Guid.NewGuid() };
            var noAgent = new UnixWorkflowSystem(TempFolders(root), remote, env: _ => null);
            Assert.False(await noAgent.RegisterResumeAsync(default));
            Assert.False(noAgent.GetRestartSignIn().SignsInBySelf);

            var local = new UnixWorkflowSystem(TempFolders(root), new SessionContext(SessionMode.Local),
                env: k => k == RemotePCDiagnostics.Agent.Core.AgentLayout.ConfigPathEnvVar ? Path.Combine(root, "agent", "agent.json") : null);
            Assert.False(await local.RegisterResumeAsync(default));
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    [Fact]
    public async Task Local_linux_session_with_xdg_config_writes_and_removes_autostart_entry()
    {
        if (!OperatingSystem.IsLinux()) return;
        var root = Directory.CreateTempSubdirectory("rpcd-unix-xdg-").FullName;
        try
        {
            var xdgConfig = Path.Combine(root, "xdg-config");
            var local = new UnixWorkflowSystem(TempFolders(root), new SessionContext(SessionMode.Local),
                env: k => k == "XDG_CONFIG_HOME" ? xdgConfig : null);

            Assert.True(await local.RegisterResumeAsync(default));
            var desktop = Path.Combine(xdgConfig, "autostart", "remotepcdiagnostics-workflow.desktop");
            Assert.True(File.Exists(desktop));
            var content = File.ReadAllText(desktop);
            Assert.Contains(SessionLaunchOptions.WorkflowArg, content);

            Assert.True(await local.RemoveResumeAsync(default));
            Assert.False(File.Exists(desktop));
        }
        finally { Directory.Delete(root, recursive: true); }
    }
}
