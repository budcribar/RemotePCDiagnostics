using System.Globalization;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Battery &amp; power on Linux (the Windows app's is <see cref="WmiBatteryPowerSource"/>): the kernel's power supply class
/// (<c>/sys/class/power_supply</c>), which every user can read, with a bounded <c>upower -d</c> fallback/enrichment when sysfs is
/// incomplete or unreadable. Capacities come in µWh (<c>energy_*</c>) or, on some laptops, in µAh (<c>charge_*</c>), turned into mWh
/// with the design voltage. The power profile comes from power-profiles-daemon, or the firmware's platform profile.
/// </summary>
public sealed class LinuxBatteryPowerSource(LinuxSystemFiles files, SystemCommandRunner? commands = null) : IBatteryPowerSource
{
    public const string PowerSupply = "/sys/class/power_supply/";

    /// <summary>Upper bound on reading <c>/sys/class/power_supply</c> or <c>/sys/firmware/acpi/platform_profile</c> so a wedged ACPI EC cannot hang the check.</summary>
    public TimeSpan SysfsReadTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>Upper bound on helper commands (<c>upower</c>, <c>powerprofilesctl</c>).</summary>
    public TimeSpan CommandTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Linux kernel <c>power_supply/type</c> values that represent external wall/USB/dock power (not a battery).</summary>
    public static bool IsExternalPowerType(string? type) => type is
        "Mains" or "USB" or "USB_C" or "USB_DCP" or "USB_CDP" or "USB_ACA" or "USB_PD" or "USB_PD_DRP" or "BrickID" or "Wireless";

    public async Task<IReadOnlyList<BatteryStatus>?> ReadBatteriesAsync(CancellationToken ct)
    {
        var (sysfs, hasExternalSupply, timedOut) = await ReadBoundedAsync(ReadSysfsBatteries, ct).ConfigureAwait(false);
        var needsUpower = commands is not null && (timedOut || sysfs is null || sysfs.Count == 0 || sysfs.Any(NeedsUpowerEnrichment));
        if (!needsUpower)
            return sysfs;

        var upower = await ReadUpowerAsync(ct).ConfigureAwait(false);
        if (upower is null)
            return sysfs;

        if (sysfs is null || sysfs.Count == 0)
        {
            if (upower.Batteries.Count > 0)
                return upower.Batteries;
            // upower confirmed external power with no battery (desktop), even if sysfs timed out.
            if (upower.OnAc is not null)
                return [];
            return sysfs;
        }

        if (upower.Batteries.Count == 0)
            return sysfs;

        var merged = new List<BatteryStatus>(sysfs.Count);
        for (var i = 0; i < sysfs.Count; i++)
        {
            var s = sysfs[i];
            var u = MatchUpower(upower.Batteries, s, i, sysfs.Count);
            merged.Add(u is null ? s : Merge(s, u, hasExternalSupply ? null : upower.OnAc));
        }
        return merged;
    }

    private (List<BatteryStatus>? Batteries, bool HasExternalSupply) ReadSysfsBatteries()
    {
        var names = files.Names(PowerSupply);
        if (names.Count == 0 && !files.Exists(PowerSupply))
            return (null, false);
        var externalSupplies = names
            .Where(n => IsExternalPowerType(files.Text(PowerSupply + n + "/type")) && files.Text(PowerSupply + n + "/scope") is null or "System")
            .ToList();
        var hasExternalSupply = externalSupplies.Count > 0;
        bool? lineOnAc = hasExternalSupply ? externalSupplies.Any(n => files.Long(PowerSupply + n + "/online") == 1) : null;
        // Batteries in a mouse or a headset say scope=Device; the laptop's own have no scope or System.
        var batteries = names
            .Where(n => files.Text(PowerSupply + n + "/type") == "Battery" && files.Text(PowerSupply + n + "/scope") is null or "System")
            .Select(n => Battery(n, lineOnAc))
            .ToList();
        return (batteries, hasExternalSupply);
    }

    internal BatteryStatus Battery(string name, bool? lineOnAc)
    {
        var dir = PowerSupply + name + "/";
        long? L(string file) => files.Long(dir + file);
        var designUv = L("voltage_min_design") ?? L("voltage_max_design");
        var voltageUv = L("voltage_now");
        var conversionUv = designUv is > 0 ? designUv : voltageUv;
        // µWh, or µAh times the design voltage (µV): mWh = µAh × µV / 10^9.
        long? Mwh(string energy, string charge) =>
            L(energy) is >= 0 and var uwh ? uwh / 1000
            : L(charge) is >= 0 and var uah && conversionUv is > 0 ? uah * conversionUv / 1_000_000_000
            : null;
        var design = Mwh("energy_full_design", "charge_full_design");
        var full = Mwh("energy_full", "charge_full");
        var now = Mwh("energy_now", "charge_now");
        var powerMw = L("power_now") is { } uw ? Math.Abs(uw) / 1000
            : L("current_now") is { } ua && voltageUv is > 0 ? Math.Abs(ua) * voltageUv.Value / 1_000_000_000
            : (long?)null;
        var status = files.Text(dir + "status") ?? "Unknown";
        var charging = status == "Charging";
        var discharging = status == "Discharging";
        // When no AC/USB supply entry exists in sysfs, infer wall power from the battery's own status.
        var onAc = lineOnAc ?? status is "Charging" or "Full" or "Not charging";
        var percent = L("capacity") is >= 0 and <= 100 and var c ? (int?)c
            : now is { } n && full is > 0 ? (int)Math.Round(Math.Min(100, n * 100.0 / full.Value))
            : status == "Full" ? 100
            : null;
        var temp = L("temp") is { } tenths ? tenths / 10.0 : (double?)null;
        var limit = L("charge_control_end_threshold") ?? L("charge_stop_threshold");
        return new BatteryStatus(
            Model: files.Text(dir + "model_name") ?? name,
            Manufacturer: files.Text(dir + "manufacturer") ?? "",
            Chemistry: files.Text(dir + "technology") ?? "",
            State: onAc ? "AC Power" : "Battery Power",
            PercentRemaining: percent,
            DesignCapacity: Int(design),
            MaxCapacity: full is > 0 ? Int(full) : null,
            CycleCount: L("cycle_count") is > 0 and <= 100_000 and var cycles ? (int)cycles : null,
            PowerOnline: onAc,
            IsCharging: charging,
            IsDischarging: discharging,
            DischargeRateMw: discharging && powerMw is > 0 ? Int(powerMw) : null,
            ChargeRateMw: charging && powerMw is > 0 ? Int(powerMw) : null)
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
            ChargeLimitPercent = limit is > 0 and < 100 ? (int)limit.Value : null,
        };
    }

    private static bool NeedsUpowerEnrichment(BatteryStatus b) =>
        b.DesignCapacity is null || b.MaxCapacity is null || b.PercentRemaining is null || b.CycleCount is null;

    private async Task<UpowerDump?> ReadUpowerAsync(CancellationToken ct)
    {
        if (commands is null) return null;
        var res = await commands.RunAsync("upower", ["-d"], CommandTimeout, ct).ConfigureAwait(false);
        if (res is not { ExitCode: 0 } || string.IsNullOrWhiteSpace(res.StdOut))
            return null;
        return ParseUpowerDump(res.StdOut);
    }

    public sealed record UpowerDump(bool? OnAc, IReadOnlyList<BatteryStatus> Batteries);

    /// <summary>Parses <c>upower -d</c> output into line-power online state and system laptop batteries.</summary>
    public static UpowerDump ParseUpowerDump(string output)
    {
        var blocks = new List<(string DevicePath, Dictionary<string, string> Props)>();
        string? currentPath = null;
        Dictionary<string, string>? currentProps = null;

        foreach (var raw in output.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (line.StartsWith("Device:", StringComparison.OrdinalIgnoreCase))
            {
                currentPath = line["Device:".Length..].Trim();
                currentProps = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                blocks.Add((currentPath, currentProps));
                continue;
            }
            if (currentProps is null) continue;
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.EndsWith(':')) continue;
            var colon = trimmed.IndexOf(':');
            if (colon <= 0) continue;
            var key = trimmed[..colon].Trim();
            var value = trimmed[(colon + 1)..].Trim();
            if (key.Length > 0 && value.Length > 0)
                currentProps.TryAdd(key, value);
        }

        bool? lineOnAc = null;
        foreach (var (path, props) in blocks)
        {
            var leaf = PathLeaf(path);
            if (!leaf.StartsWith("line_power_", StringComparison.OrdinalIgnoreCase)) continue;
            if (props.TryGetValue("online", out var online))
            {
                var isOnline = string.Equals(online, "yes", StringComparison.OrdinalIgnoreCase);
                lineOnAc = lineOnAc == true || isOnline;
            }
        }

        var batteries = new List<BatteryStatus>();
        foreach (var (path, props) in blocks)
        {
            var leaf = PathLeaf(path);
            if (string.Equals(leaf, "DisplayDevice", StringComparison.OrdinalIgnoreCase)) continue;
            if (!leaf.StartsWith("battery_", StringComparison.OrdinalIgnoreCase)) continue;
            // Skip non-system peripheral batteries (wireless mice, keyboards, headsets, phones, UPS).
            if (props.TryGetValue("native-path", out var nativePath) && IsPeripheralNativePath(nativePath)) continue;
            if (props.TryGetValue("power supply", out var isPowerSupply) && string.Equals(isPowerSupply, "no", StringComparison.OrdinalIgnoreCase))
                continue;

            var state = props.GetValueOrDefault("state", "");
            var charging = string.Equals(state, "charging", StringComparison.OrdinalIgnoreCase);
            var discharging = string.Equals(state, "discharging", StringComparison.OrdinalIgnoreCase);
            var onAc = lineOnAc ?? (charging || string.Equals(state, "fully-charged", StringComparison.OrdinalIgnoreCase)
                || string.Equals(state, "pending-charge", StringComparison.OrdinalIgnoreCase));

            var designMwh = ParseScaled(props.GetValueOrDefault("energy-full-design"), 1000);
            var fullMwh = ParseScaled(props.GetValueOrDefault("energy-full"), 1000);
            var nowMwh = ParseScaled(props.GetValueOrDefault("energy"), 1000);
            var healthCap = ParseDoublePrefix(props.GetValueOrDefault("capacity"));
            if (fullMwh is null && designMwh is > 0 && healthCap is > 0 and <= 120)
                fullMwh = (int)Math.Round(designMwh.Value * healthCap.Value / 100.0);

            var rateMw = ParseScaled(props.GetValueOrDefault("energy-rate"), 1000);
            var voltageMv = ParseScaled(props.GetValueOrDefault("voltage"), 1000);
            var percent = ParseDoublePrefix(props.GetValueOrDefault("percentage")) is { } pct && pct is >= 0 and <= 100
                ? (int)Math.Round(pct)
                : nowMwh is { } n && fullMwh is > 0 ? (int)Math.Round(Math.Min(100, n * 100.0 / fullMwh.Value))
                : string.Equals(state, "fully-charged", StringComparison.OrdinalIgnoreCase) ? 100
                : (int?)null;
            var cycles = int.TryParse(props.GetValueOrDefault("charge-cycles"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var cyc)
                && cyc is > 0 and <= 100_000 ? (int?)cyc : null;
            var temp = ParseDoublePrefix(props.GetValueOrDefault("temperature")) is { } t && t is > -40 and < 150 ? Math.Round(t, 1) : (double?)null;

            var instance = !string.IsNullOrWhiteSpace(nativePath) ? nativePath : leaf;
            var model = props.GetValueOrDefault("model", "");
            if (string.IsNullOrWhiteSpace(model)) model = instance;
            batteries.Add(new BatteryStatus(
                Model: model,
                Manufacturer: props.GetValueOrDefault("vendor", ""),
                Chemistry: FormatUpowerChemistry(props.GetValueOrDefault("technology", "")),
                State: onAc ? "AC Power" : "Battery Power",
                PercentRemaining: percent,
                DesignCapacity: designMwh,
                MaxCapacity: fullMwh is > 0 ? fullMwh : null,
                CycleCount: cycles,
                PowerOnline: onAc,
                IsCharging: charging,
                IsDischarging: discharging,
                DischargeRateMw: discharging && rateMw is > 0 ? rateMw : null,
                ChargeRateMw: charging && rateMw is > 0 ? rateMw : null)
            {
                InstanceName = instance,
                RemainingMwh = nowMwh,
                ReportedFullChargeMwh = fullMwh,
                VoltageMv = voltageMv is > 0 ? voltageMv : null,
                TemperatureC = temp,
                SerialNumber = props.GetValueOrDefault("serial", ""),
            });
        }

        return new UpowerDump(lineOnAc, batteries);
    }

    private static BatteryStatus? MatchUpower(IReadOnlyList<BatteryStatus> upower, BatteryStatus sysfs, int index, int sysfsCount) =>
        upower.FirstOrDefault(u => u.InstanceName.Length > 0 && string.Equals(u.InstanceName, sysfs.InstanceName, StringComparison.OrdinalIgnoreCase))
        ?? (upower.Count == sysfsCount ? upower[index] : upower.Count == 1 ? upower[0] : null);

    private static BatteryStatus Merge(BatteryStatus s, BatteryStatus u, bool? upowerOnAc)
    {
        var onAc = upowerOnAc ?? s.PowerOnline;
        return s with
        {
            Model = string.IsNullOrWhiteSpace(s.Model) || string.Equals(s.Model, s.InstanceName, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(u.Model) ? u.Model : s.Model,
            Manufacturer = string.IsNullOrWhiteSpace(s.Manufacturer) ? u.Manufacturer : s.Manufacturer,
            Chemistry = string.IsNullOrWhiteSpace(s.Chemistry) ? u.Chemistry : s.Chemistry,
            State = onAc == true ? "AC Power" : onAc == false ? "Battery Power" : s.State,
            PercentRemaining = s.PercentRemaining ?? u.PercentRemaining,
            DesignCapacity = s.DesignCapacity ?? u.DesignCapacity,
            MaxCapacity = s.MaxCapacity ?? u.MaxCapacity,
            CycleCount = s.CycleCount ?? u.CycleCount,
            PowerOnline = onAc,
            IsCharging = s.IsCharging == true ? true : s.IsDischarging == true ? false : u.IsCharging ?? s.IsCharging,
            IsDischarging = s.IsDischarging == true ? true : s.IsCharging == true ? false : u.IsDischarging ?? s.IsDischarging,
            DischargeRateMw = s.DischargeRateMw ?? u.DischargeRateMw,
            ChargeRateMw = s.ChargeRateMw ?? u.ChargeRateMw,
            RemainingMwh = s.RemainingMwh ?? u.RemainingMwh,
            ReportedFullChargeMwh = s.ReportedFullChargeMwh ?? u.ReportedFullChargeMwh,
            VoltageMv = s.VoltageMv ?? u.VoltageMv,
            TemperatureC = s.TemperatureC ?? u.TemperatureC,
            SerialNumber = string.IsNullOrWhiteSpace(s.SerialNumber) ? u.SerialNumber : s.SerialNumber,
        };
    }

    private static string PathLeaf(string path)
    {
        var idx = path.LastIndexOf('/');
        return idx >= 0 ? path[(idx + 1)..] : path;
    }

    private static bool IsPeripheralNativePath(string nativePath) =>
        nativePath.StartsWith("hid", StringComparison.OrdinalIgnoreCase)
        || nativePath.StartsWith("bluez", StringComparison.OrdinalIgnoreCase)
        || nativePath.Contains("mouse", StringComparison.OrdinalIgnoreCase)
        || nativePath.Contains("keyboard", StringComparison.OrdinalIgnoreCase)
        || nativePath.Contains("headset", StringComparison.OrdinalIgnoreCase);

    private static string FormatUpowerChemistry(string raw) => raw.Trim().ToLowerInvariant() switch
    {
        "lithium-ion" => "Li-ion",
        "lithium-polymer" => "Li-poly",
        "lithium-iron-phosphate" => "LiFePO4",
        "nickel-metal-hydride" => "NiMH",
        "nickel-cadmium" => "NiCd",
        "lead-acid" => "PbAc",
        "unknown" or "" => "",
        _ => raw.Trim(),
    };

    private static double? ParseDoublePrefix(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var span = text.Trim();
        var len = 0;
        while (len < span.Length && (char.IsAsciiDigit(span[len]) || span[len] is '.' or ',' or '-' or '+'))
            len++;
        if (len == 0) return null;
        var token = span[..len].Replace(',', '.');
        return double.TryParse(token, NumberStyles.Float, CultureInfo.InvariantCulture, out var value) ? value : null;
    }

    private static int? ParseScaled(string? text, double factor)
    {
        if (ParseDoublePrefix(text) is not { } v || v < 0) return null;
        var scaled = Math.Round(v * factor);
        return scaled is >= 0 and <= int.MaxValue ? (int)scaled : null;
    }

    private static int? Int(long? v) => v is >= 0 and <= int.MaxValue ? (int)v.Value : null;

    /// <summary>power-profiles-daemon's profile (what the desktop's power menu shows), else the firmware's platform profile.</summary>
    public bool ReadsPowerProfile => true;

    public async Task<string?> ReadActivePlanAsync(CancellationToken ct)
    {
        if (commands is not null && await commands.RunAsync("powerprofilesctl", ["get"], CommandTimeout, ct).ConfigureAwait(false) is { ExitCode: 0 } res
            && res.StdOut.Trim() is { Length: > 0 } profile)
            return ProfileName(profile);
        var (platform, _) = await ReadBoundedAsync(() => files.Text("/sys/firmware/acpi/platform_profile"), ct).ConfigureAwait(false);
        return platform is not null ? ProfileName(platform) : null;
    }

    /// <summary>Reads AC and USB-C power supplies from <c>/sys/class/power_supply</c> (including USB-C PD max wattage when exposed).</summary>
    public async Task<ChargerReading?> ReadChargerAsync(CancellationToken ct)
    {
        var (reading, _) = await ReadBoundedAsync(ReadSysfsCharger, ct).ConfigureAwait(false);
        return reading;
    }

    private ChargerReading? ReadSysfsCharger()
    {
        var names = files.Names(PowerSupply);
        if (names.Count == 0 && !files.Exists(PowerSupply))
            return null;

        var adapters = new List<ChargingDevice>();
        var usbC = new List<ChargingDevice>();
        double? bestWatts = null;
        double? bestOnlineWatts = null;

        foreach (var name in names)
        {
            var dir = PowerSupply + name + "/";
            var type = files.Text(dir + "type");
            if (!IsExternalPowerType(type)) continue;
            if (files.Text(dir + "scope") is not (null or "System")) continue;

            var online = files.Long(dir + "online") == 1;
            var status = online ? "OK" : "Offline";
            var isUsb = type!.StartsWith("USB", StringComparison.OrdinalIgnoreCase);
            var label = files.Text(dir + "model_name") is { Length: > 0 } m ? $"{name} ({m})" : name;
            if (isUsb)
                usbC.Add(new ChargingDevice(label, status, 0));
            else
                adapters.Add(new ChargingDevice(label, status, 0));

            var watts = ReadRatedWatts(dir);
            if (watts is > 0)
            {
                if (online) bestOnlineWatts = Math.Max(bestOnlineWatts ?? 0, watts.Value);
                bestWatts = Math.Max(bestWatts ?? 0, watts.Value);
            }
        }

        if (adapters.Count == 0 && usbC.Count == 0)
            return null;

        var rated = (bestOnlineWatts ?? bestWatts) is { } w
            ? $"{w.ToString("0.#", CultureInfo.InvariantCulture)} W"
            : "Not reported by OS";

        return new ChargerReading(
            Adapters: adapters,
            UsbC: usbC.Count > 0 ? usbC : null,
            SourceChanges: null,
            FirmwareLimits: null,
            SlowCharger: null,
            NeedsAgent: false,
            RatedWattage: rated);
    }

    private double? ReadRatedWatts(string dir)
    {
        if (files.Long(dir + "input_power_limit") is > 0 and var uw)
        {
            var w = uw / 1_000_000.0;
            if (w is >= 1 and <= 500) return Math.Round(w, 1);
        }
        var vMax = files.Long(dir + "voltage_max");
        var iMax = files.Long(dir + "current_max");
        if (vMax is > 0 && iMax is > 0)
        {
            var w = (vMax.Value / 1_000_000.0) * (iMax.Value / 1_000_000.0);
            if (w is >= 1 and <= 500) return Math.Round(w, 1);
        }
        return null;
    }

    private async Task<(T? Value, bool TimedOut)> ReadBoundedAsync<T>(Func<T> read, CancellationToken ct)
    {
        var task = Task.Run(read, ct);
        if (SysfsReadTimeout <= TimeSpan.Zero || SysfsReadTimeout == Timeout.InfiniteTimeSpan)
            return (await task.ConfigureAwait(false), false);
        try
        {
            return (await task.WaitAsync(SysfsReadTimeout, ct).ConfigureAwait(false), false);
        }
        catch (TimeoutException)
        {
            _ = task.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
            return (default, true);
        }
    }

    private async Task<(List<BatteryStatus>? Batteries, bool HasExternalSupply, bool TimedOut)> ReadBoundedAsync(
        Func<(List<BatteryStatus>? Batteries, bool HasExternalSupply)> read, CancellationToken ct)
    {
        var task = Task.Run(read, ct);
        if (SysfsReadTimeout <= TimeSpan.Zero || SysfsReadTimeout == Timeout.InfiniteTimeSpan)
        {
            var res = await task.ConfigureAwait(false);
            return (res.Batteries, res.HasExternalSupply, false);
        }
        try
        {
            var res = await task.WaitAsync(SysfsReadTimeout, ct).ConfigureAwait(false);
            return (res.Batteries, res.HasExternalSupply, false);
        }
        catch (TimeoutException)
        {
            _ = task.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
            return (null, false, true);
        }
    }

    /// <summary>"power-saver" to "Power saver".</summary>
    public static string ProfileName(string profile)
    {
        var words = profile.Trim().Replace('-', ' ').Replace('_', ' ');
        return words.Length == 0 ? words : char.ToUpperInvariant(words[0]) + words[1..];
    }
}
