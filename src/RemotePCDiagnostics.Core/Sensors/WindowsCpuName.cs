using System.Management;

namespace RemotePCDiagnostics.Core.Sensors;

/// <summary>The processor's name from Windows (Win32_Processor.Name, no administrator rights), e.g. "AMD Ryzen 7 5700U with Radeon Graphics".</summary>
public static class WindowsCpuName
{
    public static string? Read()
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            using var s = new ManagementObjectSearcher("SELECT Name FROM Win32_Processor");
            foreach (var o in s.Get())
            {
                using (o)
                {
                    var name = o["Name"]?.ToString()?.Trim();
                    if (!string.IsNullOrEmpty(name)) return name;
                }
            }
        }
        catch { }
        return null;
    }
}
