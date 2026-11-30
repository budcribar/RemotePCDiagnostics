using System.Management;
using System.Runtime.Versioning;

namespace RemotePCDiagnostics.Core.Sensors;

/// <summary>
/// The "Thermal Zone Information" performance counter through WMI (Win32_PerfFormattedData_Counters_ThermalZoneInformation). Same ACPI
/// zones as MSAcpi_ThermalZoneTemperature, but readable without administrator rights. HighPrecisionTemperature is tenths of Kelvin;
/// older systems that leave it 0 still have Temperature in whole Kelvin. Zones the firmware lists but doesn't fill read 0 and are dropped
/// later by <see cref="ThermalZoneFallback.ToCelsius"/>.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class PerfCounterThermalZoneReader : IThermalZoneReader
{
    public IReadOnlyList<double> ReadTenthsKelvin()
    {
        if (!OperatingSystem.IsWindows()) return [];
        var list = new List<double>();
        using var s = new ManagementObjectSearcher(@"root\cimv2", "SELECT Temperature, HighPrecisionTemperature FROM Win32_PerfFormattedData_Counters_ThermalZoneInformation");
        foreach (var o in s.Get())
        {
            using (o) list.Add(ToTenthsKelvin(o["HighPrecisionTemperature"], o["Temperature"]));
        }
        return list;
    }

    /// <summary>Tenths of Kelvin from the counter's two properties: the high-precision one when set, else whole Kelvin × 10.</summary>
    public static double ToTenthsKelvin(object? highPrecision, object? kelvin)
    {
        var hp = highPrecision is null ? 0 : Convert.ToDouble(highPrecision);
        if (hp > 0) return hp;
        return kelvin is null ? 0 : Convert.ToDouble(kelvin) * 10;
    }
}

/// <summary>Uses the first reader that gives at least one plausible zone; a reader that throws or reads nothing passes to the next.</summary>
public sealed class FirstThermalZoneReader(params IThermalZoneReader[] readers) : IThermalZoneReader
{
    public IReadOnlyList<double> ReadTenthsKelvin()
    {
        Exception? last = null;
        foreach (var reader in readers)
        {
            try
            {
                var raw = reader.ReadTenthsKelvin();
                if (raw.Any(v => ThermalZoneFallback.ToCelsius(v).HasValue)) return raw;
            }
            catch (Exception ex) { last = ex; }
        }
        if (last is not null) throw last;
        return [];
    }
}
