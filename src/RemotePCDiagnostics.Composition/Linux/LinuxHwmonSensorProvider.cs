using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Sensors;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Temperatures and fans on Linux (the Windows app's is <see cref="LhmSensorProvider"/>): the kernel's hardware monitoring class
/// (<c>/sys/class/hwmon</c>), which every user can read. Each driver is one piece of hardware: coretemp/k10temp the processor, amdgpu/
/// nouveau the graphics, nvme/drivetemp a drive, acpitz and the laptop makers' drivers (thinkpad, dell_smm, hp…) the motherboard and fans.
/// Sensor names follow LibreHardwareMonitor's where they mean the same ("CPU Package"), so the thresholds and labels apply as on Windows.
/// </summary>
public sealed class LinuxHwmonSensorProvider(LinuxSystemFiles files) : ISensorProvider
{
    public const string Hwmon = "/sys/class/hwmon/";
    public const string NoSensors = "This computer's kernel reports no temperature sensors (/sys/class/hwmon is empty).";

    public ModuleAvailability CheckAvailability() =>
        files.Names(Hwmon).Count > 0 ? ModuleAvailability.Available : ModuleAvailability.Unavailable(NoSensors);

    public SensorSnapshot Read()
    {
        var readings = new List<SensorReading>();
        var cpuName = LinuxHardwareInventorySource.CpuBlocks(files.Lines("/proc/cpuinfo")).FirstOrDefault() is { } cpu
            ? cpu.GetValueOrDefault("model name") ?? "CPU" : "CPU";
        foreach (var hwmon in files.Names(Hwmon))
        {
            var dir = Hwmon + hwmon + "/";
            var driver = files.Text(dir + "name") ?? hwmon;
            var (kind, hardware) = Classify(driver, dir, cpuName);
            foreach (var file in files.Names(dir))
            {
                if (!file.EndsWith("_input", StringComparison.Ordinal)) continue;
                var channel = file[..^"_input".Length]; // temp1, fan2
                var isTemp = channel.StartsWith("temp", StringComparison.Ordinal);
                if (!isTemp && !channel.StartsWith("fan", StringComparison.Ordinal)) continue;
                if (files.Long(dir + file) is not { } raw) continue;
                var label = files.Text(dir + channel + "_label") ?? "";
                var value = isTemp ? raw / 1000.0 : raw;
                var max = isTemp ? (files.Long(dir + channel + "_crit") ?? files.Long(dir + channel + "_max")) is > 0 and var m ? m / 1000.0 : (double?)null : null;
                var type = isTemp ? SensorKind.Temperature : SensorKind.Fan;
                readings.Add(new SensorReading(hardware, kind, SensorName(driver, channel, label, isTemp), type, value, null, max, SensorReading.UnitFor(type)));
            }
        }
        return new SensorSnapshot(readings, IsElevated: false, Note: readings.Count == 0 ? NoSensors : null);
    }

    /// <summary>What piece of hardware a hwmon driver watches, and the name to show for it.</summary>
    internal (HardwareKind Kind, string Name) Classify(string driver, string dir, string cpuName) => driver switch
    {
        "coretemp" or "k10temp" or "zenpower" or "cpu_thermal" or "soc_thermal" or "cpu-thermal" => (HardwareKind.Cpu, cpuName),
        "amdgpu" or "radeon" => (HardwareKind.Gpu, "AMD Radeon graphics"),
        "nouveau" => (HardwareKind.Gpu, "NVIDIA graphics"),
        "i915" or "xe" => (HardwareKind.Gpu, "Intel graphics"),
        "nvme" => (HardwareKind.Storage, files.Text(dir + "device/model") ?? "NVMe drive"),
        "drivetemp" => (HardwareKind.Storage, files.Text(dir + "device/model") ?? "Drive"),
        "iwlwifi" or "iwlwifi_1" or "mt7921_phy0" or "ath11k_hwmon" => (HardwareKind.Other, "Wi-Fi card"),
        "BAT0" or "BAT1" => (HardwareKind.Other, "Battery"),
        _ when driver.StartsWith("acpitz", StringComparison.Ordinal) || driver.StartsWith("pch_", StringComparison.Ordinal) => (HardwareKind.Motherboard, "Motherboard"),
        _ => (HardwareKind.Motherboard, driver),
    };

    /// <summary>The sensor's name: LibreHardwareMonitor's for the processor's ("CPU Package", "CPU Core #1"), else the driver's label.</summary>
    public static string SensorName(string driver, string channel, string label, bool isTemp)
    {
        var number = channel.TrimStart('t', 'e', 'm', 'p', 'f', 'a', 'n');
        if (driver == "coretemp" && label.StartsWith("Package", StringComparison.Ordinal)) return "CPU Package";
        if (driver == "coretemp" && label.StartsWith("Core ", StringComparison.Ordinal) && int.TryParse(label[5..], out var core)) return $"CPU Core #{core + 1}";
        if (driver is "k10temp" or "zenpower" && label is "Tctl" or "Tdie") return "Core (Tctl/Tdie)";
        if (label.Length > 0) return label;
        if (driver == "nvme" && channel == "temp1") return "Composite Temperature";
        return isTemp ? $"Temperature #{number}" : $"Fan #{number}";
    }
}
