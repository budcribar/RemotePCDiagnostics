namespace RemotePCDiagnostics.Core.Simulation;

/// <summary>
/// The app's simulation switch (docs/simulation.md): when it is on, every hardware read and every change answers from the simulated state.
/// The simulated classes are swapped in at DI registration (<see cref="SimulationSetup.Apply"/>); the real classes don't check the switch.
/// Restarting the PC and installing, updating or uninstalling RPCD's own simulated copy stay real; those paths are marked
/// <see cref="SimulationAllowedAttribute"/>.
/// <para>The switch is turned on once, at startup, before any service runs, and can't be turned off in the same process.</para>
/// </summary>
public static class SimulationMode
{
    private static volatile bool _isOn;
    private static string? _computerName;

    /// <summary>True when this process simulates a PC.</summary>
    public static bool IsOn => _isOn;

    /// <summary>The simulated computer's name as Admin shows it (for example "BUDSLAPTOP (simulated)"), or null when the switch is off.</summary>
    public static string? ComputerName => _computerName;

    /// <summary>Turns simulation on for the rest of this process. Calling it again with the same name does nothing; another name throws.</summary>
    public static void TurnOn(string computerName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(computerName);
        lock (typeof(SimulationMode))
        {
            if (_isOn)
            {
                if (string.Equals(_computerName, computerName, StringComparison.Ordinal)) return;
                throw new InvalidOperationException($"Simulation is already on as \"{_computerName}\".");
            }
            _computerName = computerName;
            _isOn = true;
        }
    }

    /// <summary>Tests only: turns simulation off again.</summary>
    internal static void ResetForTests()
    {
        lock (typeof(SimulationMode))
        {
            _isOn = false;
            _computerName = null;
            Environment.SetEnvironmentVariable(Agent.Core.AgentLayout.ConfigPathEnvVar, null); // SimulationSetup.Apply sets it
            Environment.SetEnvironmentVariable(Areas.BenignEventCatalog.CustomFileEnvVar, null);
        }
    }
}

/// <summary>
/// Marks a class that reads or changes Windows or the hardware directly (native calls, processes, WMI, the registry, services). A simulated
/// PC registers its own class in its place (<see cref="SimulationSetup.Apply"/>), and a test checks none is resolved while simulating.
/// The simulation build test accepts direct calls inside such a class.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Struct, Inherited = false)]
public sealed class HardwareAccessAttribute : Attribute;

/// <summary>
/// Marks a class whose direct Windows calls may stay real while simulating, because they can't change the PC's hardware or settings:
/// the app's own window, restarting the PC, and RPCD's own per-user install folder. The reason is shown in the simulation build test.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Struct, Inherited = false)]
public sealed class SimulationAllowedAttribute(string reason) : Attribute
{
    public string Reason { get; } = reason;
}
