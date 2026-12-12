using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// The charger replug test's power line on Linux (the Windows app's is <see cref="WindowsPowerLineSource"/>): the kernel's power supply
/// class, read fresh on every poll. A Mains, USB or USB-C supply that is online means wall power; the laptop's own battery (no scope, or
/// scope System, so not a mouse's) gives the charging state and the charge.
/// </summary>
public sealed class LinuxPowerLineSource(LinuxSystemFiles files) : IPowerLineSource
{
    private const string PowerSupply = LinuxBatteryPowerSource.PowerSupply;

    public PowerLineState? Read()
    {
        var names = files.Names(PowerSupply);
        if (names.Count == 0) return files.Exists(PowerSupply) ? new PowerLineState(null, null, null, HasBattery: false) : null;
        string? Type(string n) => files.Text(PowerSupply + n + "/type");
        var lines = names.Where(n => LinuxBatteryPowerSource.IsExternalPowerType(Type(n)) && files.Text(PowerSupply + n + "/scope") is null or "System").ToList();
        var batteries = names.Where(n => Type(n) == "Battery" && files.Text(PowerSupply + n + "/scope") is null or "System").ToList();
        if (batteries.Count == 0) return new PowerLineState(lines.Count == 0 ? null : AnyOnline(lines), null, null, HasBattery: false);

        var statuses = batteries.Select(b => files.Text(PowerSupply + b + "/status")).ToList();
        bool? charging = statuses.Any(s => s == "Charging") ? true : statuses.All(s => s is null or "Unknown") ? null : false;
        var percents = batteries.Select(b => files.Long(PowerSupply + b + "/capacity")).Where(p => p is >= 0 and <= 100).Select(p => (int)p!.Value).ToList();
        int? percent = percents.Count == 0 ? null : (int)Math.Round(percents.Average());
        // Without a Mains supply, a battery that charges or says "Not charging" (a charge limit holds it) is on wall power, and one that
        // discharges is not.
        bool? onAc = lines.Count > 0 ? AnyOnline(lines)
            : statuses.Any(s => s is "Charging" or "Not charging" or "Full") ? true
            : statuses.Any(s => s == "Discharging") ? false : null;
        return new PowerLineState(onAc, charging, percent);
    }

    private bool AnyOnline(IEnumerable<string> supplies) => supplies.Any(n => files.Long(PowerSupply + n + "/online") == 1);
}
