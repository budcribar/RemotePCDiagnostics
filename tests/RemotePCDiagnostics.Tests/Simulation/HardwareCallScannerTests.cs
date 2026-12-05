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
            "These direct Windows/hardware calls are not covered by the simulation. Put the code behind a seam the simulation replaces, " +
            "or mark its class [HardwareAccess] and call SimulationMode.ThrowIfSimulating first, or (only if it can't change the PC) " +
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
    public void The_central_seams_are_guarded()
    {
        var accepted = new[] { typeof(SystemProcessLauncher), typeof(Core.DataSources.SystemWmiSource), typeof(Core.DataSources.SystemRegistrySource) };
        foreach (var type in accepted)
            Assert.True(type.IsDefined(typeof(HardwareAccessAttribute), inherit: false), $"{type.Name} must be [HardwareAccess]");
    }

    [Fact]
    public async Task The_real_process_launcher_refuses_while_simulating()
    {
        try
        {
            SimulationMode.TurnOn("TEST-PC (simulated)");
            var ex = await Assert.ThrowsAsync<SimulatedPcException>(() =>
                new SystemProcessLauncher().RunAsync("powercfg.exe", ["/list"], TimeSpan.FromSeconds(5), CancellationToken.None));
            Assert.Contains("powercfg.exe", ex.Message);
            Assert.Contains("Nothing on the PC was read or changed", ex.Message);
        }
        finally
        {
            SimulationMode.ResetForTests();
        }
    }

    [Fact]
    public async Task Wmi_and_registry_refuse_while_simulating()
    {
        try
        {
            SimulationMode.TurnOn("TEST-PC (simulated)");
            await Assert.ThrowsAsync<SimulatedPcException>(() =>
                new Core.DataSources.SystemWmiSource().QueryAsync(@"root\cimv2", "SELECT Name FROM Win32_Processor"));
            await Assert.ThrowsAsync<SimulatedPcException>(() =>
                new Core.DataSources.SystemRegistrySource().ReadAsync(
                    new Core.DataSources.RegistryRead(Core.DataSources.RegistryRoot.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", ["ProductName"])));
        }
        finally
        {
            SimulationMode.ResetForTests();
        }
    }

    [Fact]
    public void Registry_service_and_helper_writers_refuse_while_simulating()
    {
        try
        {
            SimulationMode.TurnOn("TEST-PC (simulated)");
            Assert.Throws<SimulatedPcException>(() => new Core.Security.WindowsSecuritySettingsStore().WriteDword(@"SOFTWARE\Policies\Test", "Value", 0));
            Assert.Throws<SimulatedPcException>(() => new Core.Security.WindowsSecuritySettingsStore().SetDefender("PUAProtection", 1));
            Assert.Throws<SimulatedPcException>(() => new Core.Session.WindowsMachineTweaks().DeleteKeyIfEmpty(@"SOFTWARE\Policies\Test"));
            Assert.Throws<SimulatedPcException>(() => new Core.Areas.WindowsUserEnvironmentStore().Write("RPCD_TEST", "1"));
            Assert.Throws<SimulatedPcException>(() => new Core.Audio.AudioServices.WindowsHost().StartService("Audiosrv"));
            Assert.Throws<SimulatedPcException>(() => new Core.Stress.MdschedLauncher().Launch());
            Assert.Throws<SimulatedPcException>(() => new Core.Stress.ProcessMemTestHelperLauncher().Start(1 << 20, TimeSpan.FromSeconds(1)));
        }
        finally
        {
            SimulationMode.ResetForTests();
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
