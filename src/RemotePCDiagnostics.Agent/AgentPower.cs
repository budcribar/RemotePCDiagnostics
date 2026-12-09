using System.Runtime.InteropServices;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent;

/// <summary>Reads whether the PC is on AC or battery (GetSystemPowerStatus) and battery percentage. A PC with no battery is on AC.</summary>
internal static class AgentPower
{
    public static PowerReading Read()
    {
        try
        {
            if (!OperatingSystem.IsWindows() || !GetSystemPowerStatus(out var s))
                return PowerReading.Unknown;
            if (s.BatteryFlag == 128)
                return PowerReading.Ac;
            return s.ACLineStatus switch
            {
                1 => PowerReading.Ac,
                0 => PowerReading.Battery,
                _ => PowerReading.Unknown,
            };
        }
        catch
        {
            return PowerReading.Unknown;
        }
    }

    /// <summary>Reads AC/battery state plus <c>BatteryLifePercent</c> (0–100, or null when desktop/unknown).</summary>
    public static PowerSupplyStatus ReadStatus() => WindowsPowerSupplyReader.Read();

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_POWER_STATUS { public byte ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag; public int BatteryLifeTime, BatteryFullLifeTime; }

    [DllImport("kernel32.dll")] private static extern bool GetSystemPowerStatus(out SYSTEM_POWER_STATUS s);
}
