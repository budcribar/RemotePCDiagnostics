using System.Globalization;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Battery & power on Linux (the Windows app's is <see cref="WmiBatteryPowerSource"/>): the kernel's power supply class
/// (<c>/sys/class/power_supply</c>), which every user can read. Capacities come in µWh (<c>energy_*</c>) or, on some laptops, in µAh
/// (<c>charge_*</c>), which are turned into mWh with the design voltage. The power profile comes from power-profiles-daemon, or the
/// firmware's platform profile.
/// </summary>
public sealed class LinuxBatteryPowerSource(LinuxSystemFiles files, SystemCommandRunner? commands = null) : IBatteryPowerSource
{
    public const string PowerSupply = "/sys/class/power_supply/";

    public Task<IReadOnlyList<BatteryStatus>?> ReadBatteriesAsync(CancellationToken ct)
    {
        var names = files.Names(PowerSupply);
        if (names.Count == 0 && !files.Exists(PowerSupply)) return Task.FromResult<IReadOnlyList<BatteryStatus>?>(null);
        var onAc = names.Any(n => files.Text(PowerSupply + n + "/type") is "Mains" or "USB" or "USB_C" && files.Long(PowerSupply + n + "/online") == 1);
        // Batteries in a mouse or a headset say scope=Device; the laptop's own have no scope or System.
        var batteries = names.Where(n => files.Text(PowerSupply + n + "/type") == "Battery" && files.Text(PowerSupply + n + "/scope") is null or "System")
            .Select(n => Battery(n, onAc)).ToList();
        return Task.FromResult<IReadOnlyList<BatteryStatus>?>(batteries);
    }

    internal BatteryStatus Battery(string name, bool onAc)
    {
        var dir = PowerSupply + name + "/";
        long? L(string file) => files.Long(dir + file);
        var designUv = L("voltage_min_design") ?? L("voltage_max_design");
        // µWh, or µAh times the design voltage (µV): mWh = µAh × µV / 10^9.
        long? Mwh(string energy, string charge) =>
            L(energy) is >= 0 and var uwh ? uwh / 1000 : L(charge) is >= 0 and var uah && designUv is > 0 ? uah * designUv / 1_000_000_000 : null;
        var design = Mwh("energy_full_design", "charge_full_design");
        var full = Mwh("energy_full", "charge_full");
        var now = Mwh("energy_now", "charge_now");
        var voltageUv = L("voltage_now");
        var powerMw = L("power_now") is { } uw ? Math.Abs(uw) / 1000 : L("current_now") is { } ua && voltageUv is > 0 ? Math.Abs(ua) * voltageUv.Value / 1_000_000_000 : (long?)null;
        var status = files.Text(dir + "status") ?? "Unknown";
        var charging = status == "Charging";
        var discharging = status == "Discharging";
        var percent = L("capacity") is >= 0 and <= 100 and var c ? (int?)c : now is { } n && full is > 0 ? (int)Math.Round(Math.Min(100, n * 100.0 / full.Value)) : null;
        var temp = L("temp") is { } tenths ? tenths / 10.0 : (double?)null;
        return new BatteryStatus(
            Model: files.Text(dir + "model_name") ?? name, Manufacturer: files.Text(dir + "manufacturer") ?? "", Chemistry: files.Text(dir + "technology") ?? "",
            State: onAc ? "AC Power" : "Battery Power", PercentRemaining: percent,
            DesignCapacity: Int(design), MaxCapacity: full is > 0 ? Int(full) : null,
            CycleCount: L("cycle_count") is > 0 and <= 100_000 and var cycles ? (int)cycles : null,
            PowerOnline: onAc, IsCharging: charging, IsDischarging: discharging,
            DischargeRateMw: discharging && powerMw is > 0 ? Int(powerMw) : null, ChargeRateMw: charging && powerMw is > 0 ? Int(powerMw) : null)
        {
            InstanceName = name,
            RemainingMwh = Int(now),
            ReportedFullChargeMwh = full,
            VoltageMv = voltageUv is > 0 ? Int(voltageUv / 1000) : null,
            DesignVoltageMv = designUv is > 0 ? Int(designUv / 1000) : null,
            Critical = files.Text(dir + "capacity_level") is { } level ? level == "Critical" : null,
            DeviceStatus = files.Text(dir + "health") switch { null => "", "Good" => "OK", var h => h },
            TemperatureC = temp is > -40 and < 150 ? temp : null,
            SerialNumber = files.Text(dir + "serial_number") ?? "",
            ManufactureDate = L("manufacture_year") is > 1990 and var y && L("manufacture_month") is >= 1 and <= 12 and var m && L("manufacture_day") is >= 1 and <= 31 and var d
                ? new DateOnly((int)y, (int)m, (int)d).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : "",
        };
    }

    private static int? Int(long? v) => v is >= 0 and <= int.MaxValue ? (int)v.Value : null;

    /// <summary>power-profiles-daemon's profile (what the desktop's power menu shows), else the firmware's platform profile.</summary>
    public async Task<string?> ReadActivePlanAsync(CancellationToken ct)
    {
        if (commands is not null && await commands.RunAsync("powerprofilesctl", ["get"], TimeSpan.FromSeconds(5), ct).ConfigureAwait(false) is { ExitCode: 0 } res
            && res.StdOut.Trim() is { Length: > 0 } profile)
            return ProfileName(profile);
        return files.Text("/sys/firmware/acpi/platform_profile") is { } platform ? ProfileName(platform) : null;
    }

    /// <summary>"power-saver" to "Power saver".</summary>
    public static string ProfileName(string profile)
    {
        var words = profile.Trim().Replace('-', ' ').Replace('_', ' ');
        return words.Length == 0 ? words : char.ToUpperInvariant(words[0]) + words[1..];
    }
}
