namespace RemotePCDiagnostics.Core.Platform;

/// <summary>
/// The operating system a host runs on. Every place that needs to know (the composition root today; Admin, the relay and module
/// metadata later) uses this one value, with all three kinds named from the start, so a Mac port adds a host rather than a second switch.
/// </summary>
public enum PlatformKind
{
    Windows,
    Linux,
    MacOS,
}
