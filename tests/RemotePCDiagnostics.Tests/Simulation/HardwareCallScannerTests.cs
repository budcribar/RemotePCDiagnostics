using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Tests.Replay;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Simulation;

namespace RemotePCDiagnostics.Tests.Simulation;

/// <summary>
/// The simulation build test (docs/simulation.md): every direct Windows or hardware call in RPCD is either guarded
/// (<see cref="HardwareAccessAttribute"/>), allowed to stay real (<see cref="SimulationAllowedAttribute"/>), or listed in
/// Simulation/unguarded-hardware-calls.txt, the work still to do. A new direct call fails the build until it is classified,
/// and a line whose call was guarded or removed must be deleted from the list, so the list only shrinks.
/// </summary>
// Turning simulation on is process-wide, so these run alone, after the parallel tests.
[CollectionDefinition(nameof(HardwareCallScannerTests), DisableParallelization = true)]
public class SimulationSwitchCollection;

[Collection(nameof(HardwareCallScannerTests))]
public class HardwareCallScannerTests
{
    private const string BaselineFile = "unguarded-hardware-calls.txt";

    private static SortedSet<string> Baseline()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Simulation", BaselineFile);
        return new SortedSet<string>(
            File.ReadAllLines(path).Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')),
            StringComparer.Ordinal);
    }

    private static SortedSet<string> Found() =>
        HardwareCallScanner.Scan(HardwareCallScanner.RpcdAssemblies(AppContext.BaseDirectory));

    [Fact]
    public void Every_direct_hardware_call_is_guarded_allowed_or_listed()
    {
        var unlisted = Found().Except(Baseline(), StringComparer.Ordinal).ToList();
        Assert.True(unlisted.Count == 0,
            "These direct Windows/hardware calls are not covered by the simulation. Put the code in a [HardwareAccess] class behind an " +
            "interface, registered in DI, that SimulationSetup.Apply registers a simulated class for, or (only if it can't change the PC) " +
            "[SimulationAllowed(\"reason\")]:\n" + string.Join('\n', unlisted));
    }

    [Fact]
    public void The_unguarded_list_has_no_lines_for_calls_that_are_gone()
    {
        var stale = Baseline().Except(Found(), StringComparer.Ordinal).ToList();
        Assert.True(stale.Count == 0,
            $"These lines in Simulation/{BaselineFile} no longer match a direct call (guarded, allowed or removed). Delete them:\n" +
            string.Join('\n', stale));
    }

    [Fact]
    public void Hardware_classes_never_look_at_the_simulation_switch()
    {
        var checks = HardwareCallScanner.SimulationChecksInHardwareClasses(HardwareCallScanner.RpcdAssemblies(AppContext.BaseDirectory));
        Assert.True(checks.Count == 0, "Register a simulated class in SimulationSetup.Apply instead of checking the switch inside a [HardwareAccess] class:\n" +
            string.Join('\n', checks));
    }

    [Fact]
    public void The_central_seams_are_marked_hardware_access()
    {
        var accepted = new[] { typeof(SystemProcessLauncher), typeof(Core.DataSources.SystemWmiSource), typeof(Core.DataSources.SystemRegistrySource) };
        foreach (var type in accepted)
            Assert.True(type.IsDefined(typeof(HardwareAccessAttribute), inherit: false), $"{type.Name} must be [HardwareAccess]");
    }

    /// <summary>
    /// The real classes have no simulation checks of their own: the simulated PC registers its own classes in their place. Starting from
    /// the app's real registrations, nothing the app resolves after <see cref="SimulationSetup.Apply"/> is a [HardwareAccess] class.
    /// </summary>
    [Fact]
    public async Task Simulation_swaps_the_real_classes_out_at_registration()
    {
        var folder = Directory.CreateTempSubdirectory("rpcd-sim-di-").FullName;
        try
        {
            var services = new Microsoft.Extensions.DependencyInjection.ServiceCollection();
            services.AddSingleton(new SystemCommandRunner());
            services.AddSingleton<Core.DataSources.IWmiSource>(_ => new Core.DataSources.SystemWmiSource());
            services.AddSingleton<Core.DataSources.IRegistrySource>(_ => new Core.DataSources.SystemRegistrySource());
            services.AddSingleton<Core.Areas.IUserEnvironmentStore>(_ => new Core.Areas.WindowsUserEnvironmentStore());
            services.AddSingleton<Core.Audio.ICapturePrivacyStore>(_ => OperatingSystem.IsWindows() ? new Core.Audio.WindowsCapturePrivacyStore() : throw new PlatformNotSupportedException());
            services.AddSingleton<Core.Stress.IMemTestHelperLauncher>(_ => new Core.Stress.ProcessMemTestHelperLauncher());
            services.AddSingleton<Core.Stress.IWindowsMemoryDiagnosticLauncher>(_ => new Core.Stress.MdschedLauncher());
            services.AddSingleton<IProcessLauncher>(_ => new SystemProcessLauncher());
            services.AddSingleton<Core.Benchmarks.ISpeedometerRunner>(_ => new Core.Benchmarks.SystemSpeedometerRunner());
            services.AddSingleton<Core.Benchmarks.IAiTokensBenchmarkRunner>(_ => throw new InvalidOperationException("The real AI benchmark runner was resolved."));
            services.AddSingleton<Core.Areas.IFingerprintSensorSource>(_ => new Core.Areas.WindowsFingerprintSensorSource());
            services.AddSingleton<Core.Display.IScreenControl>(_ => throw new InvalidOperationException("The real screen control was resolved."));
            var sample = RecordingLibrary.All()["sample/sample-laptop"];
            SimulationSetup.Apply(services, new SimulationOptions("TEST-PC (simulated)", sample, folder, []));
            using var sp = services.BuildServiceProvider();

            object[] resolved =
            [
                sp.GetRequiredService<Core.DataSources.IWmiSource>(), sp.GetRequiredService<Core.DataSources.IRegistrySource>(),
                sp.GetRequiredService<Core.Areas.IUserEnvironmentStore>(), sp.GetRequiredService<Core.Audio.ICapturePrivacyStore>(),
                sp.GetRequiredService<Core.Stress.IMemTestHelperLauncher>(), sp.GetRequiredService<Core.Stress.IWindowsMemoryDiagnosticLauncher>(),
                sp.GetRequiredService<SystemCommandRunner>().Launcher, sp.GetRequiredService<IProcessLauncher>(),
                sp.GetRequiredService<Core.Benchmarks.ISpeedometerRunner>(), sp.GetRequiredService<Core.Benchmarks.IAiTokensBenchmarkRunner>(),
                sp.GetRequiredService<Core.Areas.IFingerprintSensorSource>(), sp.GetRequiredService<Core.Display.IScreenControl>(),
            ];
            foreach (var service in resolved)
                Assert.False(service.GetType().IsDefined(typeof(HardwareAccessAttribute), inherit: false), $"{service.GetType().Name} reaches the real PC");

            // The simulated stores keep what the fixes change in the state folder.
            var env = sp.GetRequiredService<Core.Areas.IUserEnvironmentStore>();
            env.Write("NPM_CONFIG_CACHE", @"D:\packages\npm");
            Assert.Equal(@"D:\packages\npm", new SimulatedUserEnvironmentStore(folder).Read("NPM_CONFIG_CACHE"));
            env.Delete("NPM_CONFIG_CACHE");
            Assert.Null(env.Read("NPM_CONFIG_CACHE"));
            var privacy = sp.GetRequiredService<Core.Audio.ICapturePrivacyStore>();
            privacy.Write(Core.DataSources.RegistryRoot.CurrentUser, "microphone", false, "Deny");
            Assert.Equal("Deny", new SimulatedCapturePrivacyStore(folder).Read(Core.DataSources.RegistryRoot.CurrentUser, "microphone", false));
            Assert.Null(privacy.Read(Core.DataSources.RegistryRoot.LocalMachine, "microphone", false));

            // The browser benchmark is real CPU work: on a simulated PC it never runs.
            var speedometer = await sp.GetRequiredService<Core.Benchmarks.ISpeedometerRunner>()
                .RunAsync(new Core.Benchmarks.SpeedometerBrowser("chromium", "Edge", @"C:\missing\msedge.exe"), folder, TimeSpan.FromSeconds(1), null, default);
            Assert.Null(speedometer.Score);
            Assert.StartsWith("Not simulated", speedometer.Note);

            // The AI benchmarks would use this computer's own GPU and NPU: a simulated PC doesn't offer or run them.
            var ai = sp.GetRequiredService<Core.Benchmarks.IAiTokensBenchmarkRunner>();
            Assert.IsType<SimulatedAiTokensRunner>(ai);
            Assert.Empty(await ai.DetectAsync(default));
            var aiRun = await ai.RunAsync(Core.Benchmarks.AiAcceleratorKind.Gpu, TimeSpan.FromSeconds(1), default);
            Assert.False(aiRun!.Succeeded);
            Assert.StartsWith("Not simulated", aiRun.Note);

            // This computer's own fingerprint reader is never opened: a simulated PC has none.
            var fingerprint = sp.GetRequiredService<Core.Areas.IFingerprintSensorSource>();
            Assert.Empty(fingerprint.ListSensors());
            Assert.Null(await fingerprint.OpenWindowAsync());
        }
        finally
        {
            SimulationMode.ResetForTests();
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void Simulation_turns_on_once_and_keeps_its_name()
    {
        try
        {
            Assert.False(SimulationMode.IsOn);
            SimulationMode.TurnOn("A (simulated)");
            SimulationMode.TurnOn("A (simulated)");
            Assert.Equal("A (simulated)", SimulationMode.ComputerName);
            Assert.Throws<InvalidOperationException>(() => SimulationMode.TurnOn("B (simulated)"));
        }
        finally
        {
            SimulationMode.ResetForTests();
        }
    }
}
