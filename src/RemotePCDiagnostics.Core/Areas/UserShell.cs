using System.Diagnostics;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>Opens a link or a file the app made (a report) with the user's default app, the way double-clicking it would.</summary>
[Simulation.SimulationAllowed("opens a web link or a report in the user's browser; nothing on the PC changes")]
public static class UserShell
{
    /// <summary>Throws <see cref="System.ComponentModel.Win32Exception"/> when Windows has no app for it.</summary>
    public static void Open(string target)
    {
        using var _ = Process.Start(new ProcessStartInfo(target) { UseShellExecute = true });
    }
}
