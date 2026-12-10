using System.Globalization;
using System.Text.Json;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// The benchmark's measurements on Linux (the Windows app's is WindowsBenchmarkProbes), read from <c>/proc</c>, <c>/sys</c>, the systemd
/// journal and systemd itself, without administrator rights:
/// <list type="bullet">
/// <item>Idle CPU from <c>/proc/stat</c>, and paging as the rate of page faults that had to read the disk plus pages swapped out (Windows'
/// Pages/sec counts the same disk traffic).</item>
/// <item>Memory in use as total minus available (what the desktop's system monitor shows), and every process but kernel threads, this app
/// and what it started.</item>
/// <item>Free space on <c>/</c>, the desktop's enabled autostart entries, and active systemd timers (Linux's scheduled tasks).</item>
/// <item>Disk response time from the disk speed test's random reads, which bypass the page cache.</item>
/// <item>Start-up times from systemd's "Startup finished" journal entries (members of the adm group can read them).</item>
/// <item>The CPU's speed cap: the lowest highest-speed any core is held to, against the most it can run at.</item>
/// </list>
/// Program start times, Speedometer and the C# build aren't measured on Linux yet: they time Windows programs and tools.
/// </summary>
public sealed class LinuxBenchmarkProbes(LinuxSystemFiles files, SystemCommandRunner? commands = null, ILogger? log = null,
    Func<TimeSpan, CancellationToken, Task>? delay = null, int? ownPid = null) : IBenchmarkProbes
{
    /// <summary>systemd's "Startup finished" message, logged once per boot by the system manager.</summary>
    public const string StartupFinishedId = "b07a249cd024414a82dd00cd181378ff";

    private readonly Func<TimeSpan, CancellationToken, Task> _delay = delay ?? Task.Delay;
    private readonly int _ownPid = ownPid ?? Environment.ProcessId;

    public BenchmarkConditions ReadConditions()
    {
        var power = new LinuxPowerLineSource(files).Read();
        string? plan = null;
        try
        {
            // ReadConditions is synchronous; read the profile off the caller's context so a UI thread can't deadlock on it.
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            plan = Task.Run(() => new LinuxBatteryPowerSource(files, commands).ReadActivePlanAsync(cts.Token)).GetAwaiter().GetResult();
        }
        catch (Exception ex) { log.Info($"[benchmark] power profile: {ex.Message}"); }
        return new BenchmarkConditions(power?.OnAc is { } ac ? !ac : (bool?)null, CpuTemperature(), PowerPlan: plan,
            PerformanceLimitPercent: SpeedCapPercent(), PerformanceLimitPowerSource: PowerSource(power),
            DischargingOnAc: power is { OnAc: true, HasBattery: true } ? BatteryDischarging() : null);
    }

    /// <summary>The CPU package temperature: coretemp, k10temp or zenpower's first sensor, else the thermal zone the firmware calls the CPU's.</summary>
    internal double? CpuTemperature()
    {
        foreach (var hw in files.Names("/sys/class/hwmon"))
        {
            var dir = "/sys/class/hwmon/" + hw + "/";
            if (files.Text(dir + "name") is "coretemp" or "k10temp" or "zenpower" or "cpu_thermal" && files.Long(dir + "temp1_input") is { } milli && milli is > 0 and < 150_000)
                return milli / 1000.0;
        }
        foreach (var zone in files.Names("/sys/class/thermal").Where(z => z.StartsWith("thermal_zone", StringComparison.Ordinal)))
        {
            var dir = "/sys/class/thermal/" + zone + "/";
            if (files.Text(dir + "type") is "x86_pkg_temp" or "cpu-thermal" or "cpu_thermal" && files.Long(dir + "temp") is { } milli && milli is > 0 and < 150_000)
                return milli / 1000.0;
        }
        return null;
    }

    private bool? BatteryDischarging()
    {
        var supply = LinuxBatteryPowerSource.PowerSupply;
        var batteries = files.Names(supply).Where(n => files.Text(supply + n + "/type") == "Battery" && files.Text(supply + n + "/scope") is null or "System").ToList();
        return batteries.Count == 0 ? null : batteries.Any(b => files.Text(supply + b + "/status") == "Discharging");
    }

    private static string PowerSource(PowerLineState? power) => power?.OnAc switch { true => "ac", false => "battery", _ => "unknown" };

    /// <summary>The lowest top speed any core is held to (cpufreq's scaling_max_freq), as a percentage of the most it can run at
    /// (cpuinfo_max_freq); 100 when nothing holds it back, null when the kernel doesn't say.</summary>
    internal int? SpeedCapPercent()
    {
        const string cpus = "/sys/devices/system/cpu/";
        int? lowest = null;
        foreach (var cpu in files.Names(cpus).Where(c => c.StartsWith("cpu", StringComparison.Ordinal) && c.Length > 3 && char.IsDigit(c[3])))
        {
            if (files.Long(cpus + cpu + "/cpufreq/cpuinfo_max_freq") is not { } max || max <= 0) continue;
            if (files.Long(cpus + cpu + "/cpufreq/scaling_max_freq") is not { } cap || cap <= 0) continue;
            var percent = (int)Math.Clamp(Math.Round(cap * 100.0 / max), 1, 100);
            lowest = lowest is null ? percent : Math.Min(lowest.Value, percent);
        }
        return lowest;
    }

    public Task<PerformanceLimitSample?> ReadPerformanceLimitAsync(CancellationToken ct) =>
        Task.FromResult<PerformanceLimitSample?>(SpeedCapPercent() is { } cap ? new PerformanceLimitSample(cap, PowerSource(new LinuxPowerLineSource(files).Read())) : null);

    public async Task<IdleSample?> SampleIdleAsync(TimeSpan duration, CancellationToken ct)
    {
        if (CpuTimes() is not { } cpu0 || PagingCount() is not { } paging0) return null;
        var started = DateTimeOffset.UtcNow;
        await _delay(duration, ct).ConfigureAwait(false);
        if (CpuTimes() is not { } cpu1 || PagingCount() is not { } paging1) return null;
        var elapsed = (DateTimeOffset.UtcNow - started).TotalSeconds;
        var seconds = Math.Max(0.001, elapsed > 0 ? elapsed : duration.TotalSeconds);
        return Idle(cpu0, cpu1, paging1 - paging0, seconds);
    }

    /// <summary>CPU busy share between two <c>/proc/stat</c> readings, and disk paging per second.</summary>
    public static IdleSample? Idle((long Total, long Idle) before, (long Total, long Idle) after, long pagingEvents, double seconds)
    {
        var total = after.Total - before.Total;
        if (total <= 0) return null;
        var busy = Math.Clamp(100.0 * (total - (after.Idle - before.Idle)) / total, 0, 100);
        return new IdleSample(Math.Round(busy, 2), Math.Round(Math.Max(0, pagingEvents) / Math.Max(0.001, seconds), 2));
    }

    /// <summary>The "cpu" line of <c>/proc/stat</c>: all jiffies, and idle plus I/O wait (both mean the CPU had nothing to run).</summary>
    internal (long Total, long Idle)? CpuTimes()
    {
        var line = files.Lines("/proc/stat").FirstOrDefault(l => l.StartsWith("cpu ", StringComparison.Ordinal));
        if (line is null) return null;
        var values = line.Split(' ', StringSplitOptions.RemoveEmptyEntries).Skip(1)
            .Select(v => long.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : 0).ToList();
        if (values.Count < 5) return null;
        // user nice system idle iowait irq softirq steal (guest time is already counted in user).
        return (values.Take(8).Sum(), values[3] + values[4]);
    }

    /// <summary>Major page faults (each read the disk) plus pages swapped out, since the PC started (<c>/proc/vmstat</c>).</summary>
    internal long? PagingCount()
    {
        long? faults = null, swapped = 0;
        foreach (var line in files.Lines("/proc/vmstat"))
        {
            var parts = line.Split(' ');
            if (parts.Length != 2 || !long.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var n)) continue;
            if (parts[0] == "pgmajfault") faults = n;
            else if (parts[0] == "pswpout") swapped = n;
        }
        return faults + swapped;
    }

    public Task<IdleResourceSample?> ReadIdleResourcesAsync(CancellationToken ct)
    {
        var mem = LinuxSystemFiles.ColonValues(files.Lines("/proc/meminfo"));
        double? usedMb = Kb(mem, "MemTotal") is { } total && Kb(mem, "MemAvailable") is { } available && total >= available ? Math.Round((total - available) / 1024.0, 1) : null;
        var rows = ProcessRows();
        return Task.FromResult<IdleResourceSample?>(usedMb is null && rows.Count == 0 ? null
            : new IdleResourceSample(usedMb, rows.Count == 0 ? (int?)null : BackgroundProcessCount.Count(rows, _ownPid)));
    }

    private static long? Kb(IReadOnlyDictionary<string, string> meminfo, string key) =>
        meminfo.TryGetValue(key, out var v) && long.TryParse(v.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var kb) ? kb : null;

    /// <summary>Every process with its parent, from <c>/proc/&lt;pid&gt;/stat</c>, leaving out kernel threads (kthreadd, PID 2, and its children).</summary>
    internal List<ProcessRow> ProcessRows()
    {
        var rows = new List<ProcessRow>();
        foreach (var name in files.Names("/proc"))
        {
            if (!int.TryParse(name, NumberStyles.None, CultureInfo.InvariantCulture, out var pid)) continue;
            if (ParseStat(files.Text("/proc/" + name + "/stat")) is not { } stat || stat.Pid != pid) continue;
            if (pid == 2 || stat.ParentPid == 2) continue;
            rows.Add(new ProcessRow(pid, stat.ParentPid, stat.Name));
        }
        return rows;
    }

    /// <summary>"1234 (my prog) S 1 …": the PID, the name between the outer brackets (it may hold spaces and brackets), and the parent PID.</summary>
    public static (int Pid, string Name, int ParentPid)? ParseStat(string? stat)
    {
        if (stat is null) return null;
        var open = stat.IndexOf('(');
        var close = stat.LastIndexOf(')');
        if (open <= 0 || close < open) return null;
        var rest = stat[(close + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return int.TryParse(stat[..open].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var pid) && rest.Length >= 2
               && int.TryParse(rest[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var ppid)
            ? (pid, stat[(open + 1)..close], ppid) : null;
    }

    public async Task<SystemResourceSnapshot?> ReadResourceSnapshotAsync(CancellationToken ct)
    {
        double? freeGb = null;
        try { freeGb = Math.Round(new DriveInfo(files.Path("/")).AvailableFreeSpace / 1_000_000_000.0, 1); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { log.Info($"[benchmark] free space: {ex.Message}"); }
        var home = Environment.GetEnvironmentVariable("HOME");
        var config = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } x ? x : home is { Length: > 0 } ? home + "/.config" : null;
        return new SystemResourceSnapshot(freeGb, AutostartCount(config), ActiveScheduledTasks: await ActiveTimersAsync(ct).ConfigureAwait(false));
    }

    /// <summary>The desktop's enabled autostart entries (XDG autostart): the user's own, and the system's that the user hasn't overridden
    /// with one of the same name; an entry marked Hidden, or turned off in the desktop's startup apps settings, doesn't count.</summary>
    public int? AutostartCount(string? userConfig)
    {
        var entries = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var dir in new[] { "/etc/xdg/autostart/", userConfig is null ? null : userConfig.TrimEnd('/') + "/autostart/" }.OfType<string>())
            foreach (var file in files.Names(dir).Where(n => n.EndsWith(".desktop", StringComparison.Ordinal)))
                entries[file] = dir + file; // the user's entry replaces the system's of the same name
        if (entries.Count == 0 && !files.Exists("/etc/xdg/autostart")) return null;
        return entries.Values.Count(path =>
        {
            var entry = files.KeyValues(path);
            return !string.Equals(entry.GetValueOrDefault("Hidden"), "true", StringComparison.OrdinalIgnoreCase)
                   && !string.Equals(entry.GetValueOrDefault("X-GNOME-Autostart-enabled"), "false", StringComparison.OrdinalIgnoreCase);
        });
    }

    /// <summary>systemd timers that are waiting to fire (the system's own and other packages'), from <c>systemctl list-timers</c>.</summary>
    private async Task<int?> ActiveTimersAsync(CancellationToken ct)
    {
        if (commands is null) return null;
        var res = await commands.RunAsync("systemctl", ["list-timers", "--no-legend", "--plain", "--no-pager"], TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
        return res is { ExitCode: 0 } ? res.StdOut.Split('\n').Count(l => l.Contains(".timer", StringComparison.Ordinal)) : null;
    }

    public async Task<double?> DiskRandomReadIopsAsync(TimeSpan duration, CancellationToken ct)
    {
        var test = new DiskSpeedTest(new PhysicalDiskTestFileSystem(log), new NoSensors(), log: log);
        var r = await test.RunAsync(new DiskSpeedOptions
        {
            Duration = duration, RequestedSizeBytes = 256 * DiskSpeedOptions.MB, MaxRandomPhase = TimeSpan.FromSeconds(Math.Max(2, duration.TotalSeconds / 3)),
        }, null, ct).ConfigureAwait(false);
        log.Info($"[benchmark] disk: outcome={r.Outcome} randomRead={r.RandomReadIops:0} IOPS");
        return r.RandomReadIops;
    }

    private sealed class NoSensors : ISensorProvider
    {
        public RemotePCDiagnostics.Core.ModuleAvailability CheckAvailability() => RemotePCDiagnostics.Core.ModuleAvailability.Unavailable("no sensors");
        public SensorSnapshot Read() => new([], false);
    }

    public async Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct)
    {
        if (commands is null) return [];
        var res = await commands.RunAsync("journalctl", ["MESSAGE_ID=" + StartupFinishedId, "_PID=1", "--output", "json", "--reverse", "--lines", "20", "--no-pager"],
            TimeSpan.FromSeconds(20), ct).ConfigureAwait(false);
        if (res is not { ExitCode: 0 }) return [];
        var boots = ParseStartups(res.StdOut);
        // Without the adm group journalctl shows only this user's entries, which never include the system's start-up.
        if (boots.Count == 0 && (res.StdErr + res.StdOut).Contains(Checks.LinuxJournal.PartialHint, StringComparison.Ordinal))
            throw new RemotePCDiagnostics.Core.Session.AdminRequiredException(Checks.LinuxJournal.PartialNotice);
        return boots;
    }

    /// <summary>
    /// systemd's "Startup finished in 4.1s (firmware) + 2.0s (loader) + 1.6s (kernel) + 6.3s (userspace) = 14.0s" entries, as the boot
    /// records Windows logs (Diagnostics-Performance event 100, BootTime in milliseconds), newest first. The time is the sum of the parts
    /// systemd logs with the entry; the message's own total is used when they're missing.
    /// </summary>
    public static IReadOnlyList<WinEvent> ParseStartups(string output)
    {
        var list = new List<WinEvent>();
        foreach (var line in output.Split('\n'))
        {
            if (line.Length < 2 || line[0] != '{') continue;
            try
            {
                using var doc = JsonDocument.Parse(line);
                var e = doc.RootElement;
                if (!long.TryParse(Str(e, "__REALTIME_TIMESTAMP"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var us)) continue;
                long Usec(string field) => long.TryParse(Str(e, field), NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) && v > 0 ? v : 0;
                var parts = Usec("FIRMWARE_USEC") + Usec("LOADER_USEC") + Usec("KERNEL_USEC") + Usec("INITRD_USEC") + Usec("USERSPACE_USEC");
                var ms = parts > 0 ? parts / 1000.0 : TotalFromMessage(Str(e, "MESSAGE") ?? "");
                if (ms is not > 0) continue;
                list.Add(new WinEvent(DateTimeOffset.FromUnixTimeMilliseconds(us / 1000), "journal", "systemd", 100, 4, Str(e, "MESSAGE") ?? "", [],
                    new Dictionary<string, string> { ["BootTime"] = ms.Value.ToString("0", CultureInfo.InvariantCulture) }));
            }
            catch (JsonException) { }
        }
        return list.OrderByDescending(b => b.Time).ToList();
    }

    /// <summary>The total after "=" in "Startup finished in … = 1min 2.345s", in milliseconds.</summary>
    public static double? TotalFromMessage(string message)
    {
        var eq = message.LastIndexOf('=');
        if (eq < 0) return null;
        double ms = 0;
        var any = false;
        foreach (var token in message[(eq + 1)..].Trim().TrimEnd('.').Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            var unit = token.TrimStart("0123456789.".ToCharArray());
            if (!double.TryParse(token[..^unit.Length], NumberStyles.Float, CultureInfo.InvariantCulture, out var n)) return null;
            ms += unit switch { "min" => n * 60_000, "s" => n * 1000, "ms" => n, "us" or "µs" => n / 1000, "h" => n * 3_600_000, _ => double.NaN };
            any = true;
        }
        return any && !double.IsNaN(ms) ? ms : null;
    }

    private static string? Str(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    public Task<double?> StartProgramAsync(BuiltInProgram program, CancellationToken ct) => Task.FromResult<double?>(null);
}
