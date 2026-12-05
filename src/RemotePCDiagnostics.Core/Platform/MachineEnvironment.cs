namespace RemotePCDiagnostics.Core.Platform;

/// <summary>
/// The computer the app is looking at, as reports, certificates and the top bar show it. The host registers one at startup:
/// <see cref="LocalMachineEnvironment"/> for this PC, or the simulated PC's (<see cref="Simulation.SimulatedMachineEnvironment"/>).
/// Reports and pages read it instead of a global switch, so a Linux or Mac host only registers its own.
/// </summary>
public interface IMachineEnvironment
{
    /// <summary>The computer's name as Admin shows it.</summary>
    string ComputerName { get; }

    /// <summary>True for a simulated PC: reports, the QA certificate and its QR code say so, and the top bar shows a badge.</summary>
    bool Simulated { get; }

    /// <summary>The operating system as the Dashboard and About page show it (the recorded PC's on a simulated PC, never the host's).</summary>
    string OperatingSystem => System.Runtime.InteropServices.RuntimeInformation.OSDescription;
}

/// <summary>This PC.</summary>
public sealed class LocalMachineEnvironment : IMachineEnvironment
{
    public string ComputerName => Environment.MachineName;
    public bool Simulated => false;
}
