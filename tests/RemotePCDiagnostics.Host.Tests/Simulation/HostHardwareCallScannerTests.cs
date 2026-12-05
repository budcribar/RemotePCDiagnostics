using System.IO;
namespace RemotePCDiagnostics.Tests.Simulation;

/// <summary>
/// The simulation build test for the Host assembly (docs/simulation.md); RemotePCDiagnostics.Tests covers the other assemblies.
/// Every direct Windows/hardware call in the Host is guarded, allowed to stay real, or listed in Simulation/unguarded-hardware-calls.txt,
/// and the list only shrinks.
/// </summary>
public class HostHardwareCallScannerTests
{
    private static SortedSet<string> Baseline() => new(
        File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Simulation", "unguarded-hardware-calls.txt"))
            .Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')),
        StringComparer.Ordinal);

    private static SortedSet<string> Found() =>
        HardwareCallScanner.Scan([Path.Combine(AppContext.BaseDirectory, "RemotePCDiagnostics.Host.dll")]);

    [Fact]
    public void Every_direct_hardware_call_in_the_Host_is_guarded_allowed_or_listed()
    {
        var unlisted = Found().Except(Baseline(), StringComparer.Ordinal).ToList();
        Assert.True(unlisted.Count == 0,
            "These direct Windows/hardware calls in the Host are not covered by the simulation. Put the code behind a seam the simulation " +
            "replaces, or mark its class [HardwareAccess] and call SimulationMode.ThrowIfSimulating first, or (only if it can't change the PC) " +
            "[SimulationAllowed(\"reason\")]:\n" + string.Join('\n', unlisted));
    }

    [Fact]
    public void The_Host_unguarded_list_has_no_lines_for_calls_that_are_gone()
    {
        var stale = Baseline().Except(Found(), StringComparer.Ordinal).ToList();
        Assert.True(stale.Count == 0,
            "These lines in the Host's Simulation/unguarded-hardware-calls.txt no longer match a direct call. Delete them:\n" + string.Join('\n', stale));
    }
}
