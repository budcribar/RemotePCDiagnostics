namespace RemotePCDiagnostics.Core.Simulation;

/// <summary>
/// The app's simulation switch (docs/simulation.md): when it is on, every hardware read and every change answers from the simulated state,
/// and code that would reach Windows or the hardware directly throws <see cref="SimulatedPcException"/> instead of running.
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

    /// <summary>
    /// Throws <see cref="SimulatedPcException"/> when simulation is on. Every class marked <see cref="HardwareAccessAttribute"/> calls it
    /// before it reads or changes Windows or the hardware, so a code path the simulated state doesn't cover fails instead of touching the PC.
    /// </summary>
    /// <param name="what">What was about to happen, in plain words (for example "start the process powercfg").</param>
    public static void ThrowIfSimulating(string what)
    {
        if (_isOn) throw new SimulatedPcException(what);
    }

    /// <summary>Tests only: turns simulation off again.</summary>
    internal static void ResetForTests()
    {
        lock (typeof(SimulationMode))
        {
            _isOn = false;
            _computerName = null;
            Environment.SetEnvironmentVariable(Agent.Core.AgentLayout.ConfigPathEnvVar, null); // SimulationSetup.Apply sets it
        }
    }
}

/// <summary>A code path tried to reach Windows or the hardware while the app simulates a PC. Nothing on the PC was read or changed.</summary>
public sealed class SimulatedPcException(string what)
    : InvalidOperationException($"Not simulated on this PC: tried to {what}. Nothing on the PC was read or changed.")
{
    /// <summary>What was about to happen.</summary>
    public string What { get; } = what;
}

/// <summary>
/// Marks a class that reads or changes Windows or the hardware directly (native calls, processes, WMI, the registry, services). Its entry
/// points call <see cref="SimulationMode.ThrowIfSimulating"/> first. The simulation build test accepts direct calls inside such a class.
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
