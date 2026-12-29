using RemotePCDiagnostics.Core.Osquery;
using System.Globalization;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>
/// Top resource hogs (memory, CPU, disk I/O), system uptime, memory in use and Windows Fast Startup, read from <paramref name="source"/>: WMI
/// through the Agent (Fast Startup from the registry in the app), osquery and PowerShell in the Store edition without an Agent.
/// Also says when a cloud sync app looks stuck (<see cref="CloudSyncWatch"/>) and when Microsoft Defender is scanning (<see cref="DefenderScans"/>).
/// </summary>
/// <param name="sampleWindow">How long to wait between the two process snapshots used for CPU % and disk rate. Zero takes one snapshot and
/// reports cumulative CPU time and disk I/O only.</param>
/// <param name="timer">Times that wait (<see cref="SampleTimer.Instant"/> in replays).</param>
/// <param name="restartPending">Whether a clean restart this app scheduled is pending (default: its state file exists).</param>
public sealed class ResourceHogsModule(IResourceHogsSource source, TimeSpan? sampleWindow = null, SampleTimer? timer = null,
    Func<bool>? restartPending = null, ILogger? log = null) : AreaModuleBase(log), IHasAreaPanels
{
    public static readonly TimeSpan DefaultSampleWindow = TimeSpan.FromSeconds(2);
    private readonly TimeSpan _sampleWindow = sampleWindow ?? DefaultSampleWindow;
    private readonly SampleTimer _timer = timer ?? SampleTimer.Real;
    /// <summary>Remembers earlier runs, so a sync app that got stuck long after it started is noticed.</summary>
    private readonly CloudSyncWatch _syncWatch = new();
    private readonly Func<bool> _restartPending = restartPending ?? (() => RebootResumeCoordinator.TryReadPendingStateFile() is not null);

    public AreaPanels Panels => AreaPanels.MemorySuggestions;
    public const string ModuleName = ModuleSlugs.ResourceHogs;

    /// <summary>RAM in use at or above this percentage makes the check a warning (matches the "Memory is almost full" suggestion).</summary>
    public const int HighMemoryPercent = 85;

    public const int LongUptimeDays = 14;
    public const int RecommendedRestartDays = 3;
    public const long FastStartupRestartSeconds = 4 * 3600;
    public const long HighSingleAppMemoryBytes = 4L * 1024 * 1024 * 1024;
    public const long HighTotalProcessMemoryBytes = 6L * 1024 * 1024 * 1024;
    public const int HighProcessCount = 150;
    public const int TopCount = 15;
    /// <summary>An app using at least this share of the whole PC's CPU during the sample makes the apps card a warning.</summary>
    public const double HighAppCpuPercent = 50;
    /// <summary>Commit charge at or above this share of the commit limit makes the commit card a warning (Windows is close to "out of memory").</summary>
    public const int HighCommitPercent = 90;

    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.ResourceHogs;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Resource hogs & uptime");
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Failure.ResourceHogs");

    public override Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default) => source.CheckAvailabilityAsync(cancellationToken);

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        const int totalSteps = 3;
        progress.ReportStep(1, totalSteps, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Hogs.Uptime"));
        var uptime = await source.ReadUptimeAsync(ct).ConfigureAwait(false);
        progress.ReportStep(2, totalSteps, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Hogs.Processes"));
        var procs = await source.ReadProcessesAsync(ct).ConfigureAwait(false);
        if (uptime is null && procs is null) return AreaReport.Failed(FailedMessage);

        // Second snapshot after a short wait: the difference gives CPU % and disk rate right now, not totals since each app started.
        Dictionary<int, ProcessRate>? rates = null;
        IReadOnlyList<ProcessResourceRow>? before = null;
        var elapsed = TimeSpan.Zero;
        if (procs is not null && _sampleWindow > TimeSpan.Zero)
        {
            progress.ReportStep(2, totalSteps, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Hogs.Activity"));
            var started = _timer.Now;
            await _timer.DelayAsync(_sampleWindow, ct).ConfigureAwait(false);
            var again = await source.ReadProcessesAsync(ct).ConfigureAwait(false);
            elapsed = _timer.Now - started;
            if (again is not null)
            {
                var cores = await source.ReadLogicalProcessorsAsync(ct).ConfigureAwait(false);
                rates = ProcessTree.Rates(procs, again, elapsed, cores);
                (before, procs) = (procs, again);
            }
        }

        progress.ReportStep(3, totalSteps, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Hogs.Memory"));
        var (memory, fastStartup) = await source.ReadMemoryAsync(ct).ConfigureAwait(false);
        if (uptime is not null) uptime = uptime with { FastStartupEnabled = fastStartup };
        var now = ReportClock.Now;
        var sync = procs is null ? null : _syncWatch.Read(before, procs, elapsed, now);
        var scan = await source.ReadDefenderScanAsync(uptime is null ? null : now - TimeSpan.FromSeconds(uptime.TotalSeconds), ct).ConfigureAwait(false);
        return Build(uptime, procs, memory, _restartPending(), rates, sync, DefenderScanCard(scan, procs, rates, now));
    }

    public static List<ProcessGroupUsage> GroupProcesses(IEnumerable<ProcessResourceRow> rows) => ResourceUsage.GroupProcesses(rows);

    /// <summary>True when a clean restart makes sense to reduce memory/process usage (extended uptime, Fast Startup kernel hibernation, or heavy process footprint).</summary>
    public static bool ShouldRecommendRestart(SystemUptimeInfo uptime, IReadOnlyList<ProcessResourceRow>? processes)
    {
        if (uptime.Days >= RecommendedRestartDays) return true;
        if (uptime.FastStartupEnabled == true && uptime.TotalSeconds >= FastStartupRestartSeconds) return true;
        if (processes is not null)
        {
            var totalMem = processes.Sum(p => Math.Max(0, p.ResidentBytes));
            if (totalMem >= HighTotalProcessMemoryBytes || processes.Count >= HighProcessCount)
                return true;
        }
        return false;
    }

    public static string FormatCpuTime(long ms)
    {
        if (ms <= 0) return "0 s";
        var ts = TimeSpan.FromMilliseconds(ms);
        if (ts.TotalHours >= 1) return $"{(int)ts.TotalHours}h {ts.Minutes}m";
        if (ts.TotalMinutes >= 1) return $"{ts.Minutes}m {ts.Seconds}s";
        return $"{ts.TotalSeconds:0.#} s";
    }

    private static string NumKey(long v) => v.ToString(CultureInfo.InvariantCulture);

    public static string FormatPercent(double pct) => pct >= 10 ? $"{pct:0}%" : pct >= 0.05 ? $"{pct:0.0}%" : "0%";

    /// <summary>Card with commit charge vs installed RAM and page file use, or null when Windows didn't report the commit charge.</summary>
    public static AreaCard? CommitCard(MemoryUse mu)
    {
        if (!mu.HasCommit) return null;
        var used = mu.CommitUsedBytes!.Value;
        var limit = mu.CommitLimitBytes!.Value;
        var ram = mu.InstalledBytes ?? mu.TotalBytes;
        var high = mu.CommitPercent >= HighCommitPercent;
        var overRam = used > ram;
        var rows = new List<AreaRow>
        {
            new(high ? AreaLevel.Warning : AreaLevel.Neutral, ["Committed", $"{HardwareInventory.FormatBytes(used)} ({mu.CommitPercent}% of the limit)"]),
            new(AreaLevel.Neutral, ["Commit limit (RAM + page file)", HardwareInventory.FormatBytes(limit)]),
            new(AreaLevel.Neutral, [mu.InstalledBytes is null ? "Usable RAM" : "Installed RAM", HardwareInventory.FormatBytes(ram)]),
        };
        if (mu.PagefileSizeBytes is > 0 && mu.PagefileUsedBytes is { } pfUsed)
            rows.Add(new(AreaLevel.Neutral, ["Page file in use", $"{HardwareInventory.FormatBytes(pfUsed)} of {HardwareInventory.FormatBytes(mu.PagefileSizeBytes.Value)}"]));
        else if (mu.PagefileSizeBytes == 0)
            rows.Add(new(AreaLevel.Neutral, ["Page file", "None"]));
        rows.Add(new(high ? AreaLevel.Warning : AreaLevel.Neutral, ["What this means", high
            ? "Windows is close to its memory limit. Apps may fail to open or crash with \"out of memory\". Close apps you don't need, or restart."
            : overRam
                ? "Apps have reserved more memory than the PC has RAM, so Windows keeps some of it in the page file on disk. That's slower; more RAM or fewer open apps helps."
                : "Apps' reserved memory fits in RAM."]));
        return new("commit", "Memory commitments", high ? AreaLevel.Warning : AreaLevel.Ok,
            $"{HardwareInventory.FormatBytes(used)} committed",
            $"{mu.CommitPercent}% of the {HardwareInventory.FormatBytes(limit)} limit · {HardwareInventory.FormatBytes(ram)} RAM",
            ["Detail", "Value"], rows,
            Note: "Committed memory is what apps and Windows have reserved. It's backed by RAM and, when RAM runs short, by the page file.");
    }

    /// <summary>Card listing top-level apps with their helper processes rolled in (process-tree rollup).</summary>
    public static AreaCard AppsCard(IReadOnlyList<ProcessResourceRow> processes, IReadOnlyDictionary<int, ProcessRate>? rates)
    {
        var apps = ProcessTree.RollUp(processes, rates);
        var sampled = rates is not null;
        var top = apps.OrderByDescending(a => a.WorkingSetBytes).Take(TopCount).ToList();
        if (sampled)
        {
            // Make sure the busiest apps right now are listed even if they use little memory.
            foreach (var busy in apps.Where(a => a.CpuPercent >= 1).OrderByDescending(a => a.CpuPercent).Take(5))
                if (!top.Contains(busy)) top.Add(busy);
        }
        var topMem = top.FirstOrDefault();
        var topCpu = sampled ? apps.OrderByDescending(a => a.CpuPercent).FirstOrDefault(a => a.CpuPercent > 0) : null;
        var topExternalCpu = sampled ? apps.Where(a => !IsSelfDiagnosticApp(a.Name)).OrderByDescending(a => a.CpuPercent).FirstOrDefault(a => a.CpuPercent > 0) : null;
        var warn = topMem is not null && topMem.WorkingSetBytes >= HighSingleAppMemoryBytes || topExternalCpu?.CpuPercent >= HighAppCpuPercent;

        string[] cols = sampled
            ? ["App", "Processes", "CPU now", "Memory", "Private memory", "Disk now"]
            : ["App", "Processes", "Memory", "Private memory", "CPU time", "Disk I/O"];
        var rows = top.Select(a =>
        {
            var level = a.WorkingSetBytes >= HighSingleAppMemoryBytes || (!IsSelfDiagnosticApp(a.Name) && a.CpuPercent >= HighAppCpuPercent) ? AreaLevel.Warning : AreaLevel.Neutral;
            var count = a.ProcessCount.ToString(CultureInfo.InvariantCulture);
            var mem = HardwareInventory.FormatBytes(a.WorkingSetBytes);
            var priv = HardwareInventory.FormatBytes(a.PrivateBytes);
            IReadOnlyList<string> values = sampled
                ? [a.Name, count, FormatPercent(a.CpuPercent ?? 0), mem, priv, (a.DiskBytesPerSecond is > 0 and var rate ? HardwareInventory.FormatBytes(rate) + "/s" : "0 B/s")]
                : [a.Name, count, mem, priv, FormatCpuTime(a.CpuTimeMs), HardwareInventory.FormatBytes(a.DiskBytes)];
            IReadOnlyList<string?> keys = sampled
                ? [null, NumKey(a.ProcessCount), ((long)Math.Round((a.CpuPercent ?? 0) * 100)).ToString(CultureInfo.InvariantCulture), NumKey(a.WorkingSetBytes), NumKey(a.PrivateBytes), NumKey(a.DiskBytesPerSecond ?? 0)]
                : [null, NumKey(a.ProcessCount), NumKey(a.WorkingSetBytes), NumKey(a.PrivateBytes), NumKey(a.CpuTimeMs), NumKey(a.DiskBytes)];
            return new AreaRow(level, values, keys, Key: "app:" + a.Name, Detail: a.HelpersText,
                Actions: ProcessProtection.IsProtected(a.Name) ? null : [new(RemediationKind.EndProcessGroup, "End task", a.Name, a.DisplayName)]);
        }).ToList();

        var headline = topMem is null ? "No apps" : $"{topMem.Name} ({HardwareInventory.FormatBytes(topMem.WorkingSetBytes)})";
        var meta = topMem is null ? "" : topCpu is not null
            ? $"Busiest now: {topCpu.Name} ({FormatPercent(topCpu.CpuPercent ?? 0)} CPU) · {Plural(apps.Count, "app")}"
            : $"{Plural(apps.Count, "app")} · {Plural(processes.Count, "process", "processes")} total";
        return new("apps", "Top apps (with their helper processes)", warn ? AreaLevel.Warning : AreaLevel.Ok, headline, meta, cols, rows,
            EmptyText: "No apps running.",
            Note: (sampled ? $"CPU and disk are measured over {DefaultSampleWindow.TotalSeconds:0} seconds; CPU % is of the whole PC. " : "")
                + "Each app includes the helper processes it started (for example browser tabs, or the web views inside an app). "
                + "Memory is the working set; private memory is what the app has reserved for itself.");
    }

    /// <summary>The cloud sync apps that are running, a warning when one looks stuck; null when none runs.</summary>
    public static AreaCard? CloudSyncCard(IReadOnlyList<CloudSyncApp>? apps)
    {
        if (apps is not { Count: > 0 }) return null;
        var stuck = apps.Where(a => a.LooksStuck).ToList();
        var busy = apps.Where(a => a.BusyNow).ToList();
        static string Work(double? cores, long? writes) => cores is null || writes is null ? "Not measured"
            : $"{(cores < 0.01 ? "0" : cores.Value.ToString("0.00", CultureInfo.InvariantCulture))} cores, {(writes > 0 ? HardwareInventory.FormatBytes(writes.Value) : "0 B")}/s written";
        static string Over(TimeSpan t) => t.TotalDays >= 2 ? $"{(int)t.TotalDays} days" : Plural((int)t.TotalHours, "hour");
        var rows = apps.Select(a => new AreaRow(a.LooksStuck ? AreaLevel.Warning : AreaLevel.Neutral,
            [
                a.Name,
                a.LooksStuck ? "May be stuck" : a.BusyNow ? "Syncing" : a.CpuNow is null ? "Running" : "Quiet",
                Work(a.CpuNow, a.WritesNow),
                a.Over is { } over ? $"{Work(a.CpuAverage, a.WritesAverage)} (last {Over(over)})" : "Not known yet",
            ],
            Key: "sync:" + a.Name,
            Actions: a.LooksStuck ? [new(RemediationKind.EndProcessGroup, "End task", a.BusiestProcess, a.Name)] : null)).ToList();
        var names = string.Join(", ", (stuck.Count > 0 ? stuck : busy).Select(a => a.Name));
        return new("cloud-sync", "Cloud sync", stuck.Count > 0 ? AreaLevel.Warning : AreaLevel.Ok,
            stuck.Count > 0 ? $"{names} may be stuck" : busy.Count > 0 ? $"{names} syncing now" : "Not busy",
            stuck.Count > 0 ? "Busy now, and on average for an hour or more" : busy.Count > 0 ? "Normal for a while after files change" : Plural(apps.Count, "sync app") + " running",
            ["App", "State", "Now", "On average"], rows,
            Note: stuck.Count > 0
                ? "Open the sync app and look for an error or a file it can't sync. A very large first sync can also look like this: if the number of files left is going down, let it finish. Otherwise pause syncing and resume it, or end the app and start it again."
                : "Syncing for a while is normal. An app is reported as stuck only when it is busy now and has been on average for an hour or more. Run this check again later if an app stays busy.");
    }

    /// <summary>Whether Microsoft Defender is scanning now; null where that isn't asked (Linux). A scan is normal, so it is never a warning.</summary>
    public static AreaCard? DefenderScanCard(DefenderScanRead? read, IReadOnlyList<ProcessResourceRow>? processes, IReadOnlyDictionary<int, ProcessRate>? rates, DateTimeOffset now)
    {
        if (read is null) return null;
        const string title = "Microsoft Defender scan";
        if (!read.Read)
            return new("defender-scan", title, AreaLevel.Neutral, "Not known", "Couldn't read Defender's event log", ["Detail", "Value"], []);
        var engine = processes?.Where(p => string.Equals(p.Name, DefenderScans.EngineProcess, StringComparison.OrdinalIgnoreCase)).ToList();
        // A scan with no end event isn't running when Defender itself isn't.
        if (read.Running is not { } scan || engine is { Count: 0 })
            return new("defender-scan", title, AreaLevel.Ok, "No scan running", "", ["Detail", "Value"], []);

        var minutes = (int)Math.Max(0, (now - scan.Started).TotalMinutes);
        var ago = minutes < 1 ? "less than a minute" : minutes < 120 ? Plural(minutes, "minute") : Plural(minutes / 60, "hour");
        var rows = new List<AreaRow>
        {
            new(AreaLevel.Neutral, ["Scan", scan.Kind]),
            new(AreaLevel.Neutral, ["Started", $"{WindowsEventLog.FormatTime(scan.Started, now)} ({ago} ago)"]),
        };
        if (engine is not null && rates is not null)
        {
            var use = engine.Where(p => rates.ContainsKey(p.Pid)).Select(p => rates[p.Pid]).ToList();
            var disk = use.Sum(r => r.DiskBytesPerSecond);
            if (use.Count > 0)
                rows.Add(new(AreaLevel.Neutral, ["Defender's use now", $"{FormatPercent(use.Sum(r => r.CpuPercent))} CPU, {(disk > 0 ? HardwareInventory.FormatBytes(disk) : "0 B")}/s disk"]));
        }
        return new("defender-scan", title, AreaLevel.Neutral, $"{scan.Kind} running", $"Started {ago} ago", ["Detail", "Value"], rows,
            Note: "The PC can be slower until the scan is done, so run speed tests afterwards. Windows doesn't say how far the scan is.");
    }

    /// <summary>RPCD's own processes (including Linux's 15-char /proc/&lt;pid&gt;/stat truncation) shouldn't flag themselves as a CPU hog while running checks.</summary>
    internal static bool IsSelfDiagnosticApp(string? name) =>
        !string.IsNullOrWhiteSpace(name)
        && (name.StartsWith("RemotePCDiagnostics", StringComparison.OrdinalIgnoreCase)
            || name.Equals("RemotePCDiagnos", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("rpcd-", StringComparison.OrdinalIgnoreCase));

    public static AreaReport Build(SystemUptimeInfo? uptime, IReadOnlyList<ProcessResourceRow>? processes, MemoryUse? memory = null, bool restartPending = false,
        IReadOnlyDictionary<int, ProcessRate>? rates = null, IReadOnlyList<CloudSyncApp>? sync = null, AreaCard? defenderScan = null)
    {
        if (uptime is null && processes is null) return AreaReport.Failed("Couldn't read running processes and uptime on this PC.");
        var cards = new List<AreaCard>();
        var parts = new List<string>();

        if (memory is { } mu)
        {
            var high = mu.UsedPercent >= HighMemoryPercent;
            cards.Add(new("ram", "Memory in use", high ? AreaLevel.Warning : AreaLevel.Ok,
                $"{mu.UsedPercent}% in use",
                $"{HardwareInventory.FormatBytes(mu.AvailableBytes)} free of {HardwareInventory.FormatBytes(mu.TotalBytes)} usable",
                ["Detail", "Value"],
                [
                    new(AreaLevel.Neutral, ["In use", $"{HardwareInventory.FormatBytes(mu.UsedBytes)} ({mu.UsedPercent}%)"]),
                    new(AreaLevel.Neutral, ["Free", HardwareInventory.FormatBytes(mu.AvailableBytes)]),
                    new(AreaLevel.Neutral, ["Usable by Windows", HardwareInventory.FormatBytes(mu.TotalBytes)]),
                    new(high ? AreaLevel.Warning : AreaLevel.Neutral, ["What this means", high
                        ? "Memory is almost full, so Windows is using the much slower page file. Closing apps you don't need helps (see the suggestions below)."
                        : "There's enough free memory."]),
                ],
                Note: "\"Usable\" can be less than the installed memory: Windows sets some aside, for example for built-in graphics."));
            parts.Add(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.RamInUse", mu.UsedPercent));
            if (CommitCard(mu) is { } commit) cards.Add(commit);
        }

        if (uptime is null)
            cards.Add(AreaCard.Failed("uptime", "System uptime", "Couldn't read system uptime."));
        else
        {
            var longUp = uptime.Days >= LongUptimeDays;
            var recommendRestart = ShouldRecommendRestart(uptime, processes);
            var level = longUp ? AreaLevel.Warning : AreaLevel.Ok;
            var meta = uptime.FastStartupEnabled == true
                ? (longUp ? "Fast Startup is on — Shut Down hibernates the kernel; use Restart for a clean reboot" : "Fast Startup is enabled")
                : uptime.FastStartupEnabled == false ? "Fast Startup is off (clean shutdowns)" : "Time since last full restart";
            var rows = new List<AreaRow>
            {
                new(level, ["Time since last restart", $"{uptime.Days} days, {uptime.Hours} hours, {uptime.Minutes} minutes"]),
                new(AreaLevel.Neutral, ["Fast Startup", uptime.FastStartupEnabled switch { true => "Enabled (Shut Down does not fully reset the kernel)", false => "Disabled", _ => "Not reported" }]),
            };
            if (longUp)
            {
                rows.Add(new(AreaLevel.Warning, ["Recommendation", $"This PC hasn't been restarted in {uptime.Days} days. Restarting clears stuck background processes and applies pending updates."]));
            }
            else if (recommendRestart)
            {
                var baseline = ResourceBaselineSnapshot.From(uptime, processes);
                var usageDetail = baseline.UsedMemoryBytes > 0
                    ? $" ({HardwareInventory.FormatBytes(baseline.UsedMemoryBytes)} across {baseline.ProcessCount} processes)"
                    : "";
                rows.Add(new(AreaLevel.Neutral, ["Recommendation", $"A clean restart will clear accumulated background processes{usageDetail} and automatically resume this session after sign-in."]));
            }

            var uptimeActions = new List<AreaAction>();
            if (longUp && uptime.FastStartupEnabled == true)
                uptimeActions.Add(new(RemediationKind.DisableFastStartup, "Turn off Fast Startup"));
            if (restartPending) uptimeActions.Add(new(RemediationKind.CancelScheduledRestart, "Cancel restart"));
            else if (recommendRestart) uptimeActions.Add(new(RemediationKind.ScheduleCleanRestart, "Restart PC in 60s", ResourceBaselineSnapshot.From(uptime, processes).Encode(), "Clean PC restart"));
            cards.Add(new("uptime", "System uptime", level, $"Up {uptime.FriendlyDuration}", meta, ["Detail", "Value"], rows,
                Actions: uptimeActions.Count > 0 ? uptimeActions : null));
            parts.Add(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.UptimeUp", uptime.FriendlyDuration) + (longUp ? " (needs restart)" : ""));
        }

        if (processes is null)
        {
            cards.Add(AreaCard.Failed("memory", "Top memory consumers", "Couldn't read running processes."));
        }
        else
        {
            cards.Add(AppsCard(processes, rates));
            if (CloudSyncCard(sync) is { } syncCard)
            {
                cards.Add(syncCard);
                if (syncCard.Level == AreaLevel.Warning) parts.Add(syncCard.Headline);
            }
            var groups = GroupProcesses(processes);
            var byMem = groups.OrderByDescending(g => g.MemoryBytes).Take(TopCount).ToList();
            var byCpu = groups.OrderByDescending(g => g.CpuTimeMs).Take(TopCount).ToList();
            var topMem = byMem.FirstOrDefault();
            var memWarn = topMem is not null && topMem.MemoryBytes >= HighSingleAppMemoryBytes;

            string[] cols = ["App", "Instances", "Memory", "CPU time", "Disk I/O"];
            AreaRow Row(ProcessGroupUsage g, bool warnHighMem = false) => new(
                warnHighMem && g.MemoryBytes >= HighSingleAppMemoryBytes ? AreaLevel.Warning : AreaLevel.Neutral,
                [g.Name, g.Instances.ToString(CultureInfo.InvariantCulture), HardwareInventory.FormatBytes(g.MemoryBytes), FormatCpuTime(g.CpuTimeMs), HardwareInventory.FormatBytes(g.DiskBytes)],
                [null, NumKey(g.Instances), NumKey(g.MemoryBytes), NumKey(g.CpuTimeMs), NumKey(g.DiskBytes)],
                Key: g.Name,
                Actions: ProcessProtection.IsProtected(g.Name) ? null : [new(RemediationKind.EndProcessGroup, "End task", g.Name, g.DisplayName)]);

            cards.Add(new("memory", "Top memory consumers", memWarn ? AreaLevel.Warning : AreaLevel.Ok,
                topMem is null ? "No apps" : $"{topMem.Name} ({HardwareInventory.FormatBytes(topMem.MemoryBytes)})",
                topMem is null ? "" : $"{Plural(groups.Count, "active app")} · {Plural(processes.Count, "process", "processes")} total",
                cols, byMem.Select(g => Row(g, true)).ToList(),
                Note: "Apps with multiple background processes (like browsers) are grouped together."));

            var topCpu = byCpu.FirstOrDefault();
            cards.Add(new("cpu", "Most CPU & disk activity", AreaLevel.Neutral,
                topCpu is null ? "No apps" : topCpu.Name,
                topCpu is null ? "" : $"{FormatCpuTime(topCpu.CpuTimeMs)} CPU time · {HardwareInventory.FormatBytes(topCpu.DiskBytes)} disk I/O",
                cols, byCpu.Select(g => Row(g)).ToList(),
                Note: "Cumulative CPU time and disk read/write since each app started."));

            if (topMem is not null)
                parts.Add(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.TopMemory", topMem.Name, HardwareInventory.FormatBytes(topMem.MemoryBytes)));
        }

        if (defenderScan is not null)
        {
            cards.Add(defenderScan);
            if (defenderScan.Rows.Count > 0) parts.Add($"Microsoft Defender: {defenderScan.Headline}");
        }

        var status = AreaReport.Worst(cards.Select(c => c.ErrorText is not null ? AreaLevel.Warning : c.Level));
        // Tracked over time: memory in use rising as junk piles up, and how long the PC goes between restarts.
        var metrics = new List<KeyMetric>();
        if (memory is { } m2) metrics.Add(CheckKeyMetrics.MemoryUsed(m2.UsedPercent));
        if (uptime is not null) metrics.Add(CheckKeyMetrics.Uptime(TimeSpan.FromDays(uptime.Days) + TimeSpan.FromHours(uptime.Hours)));
        return new(cards, parts.Count > 0 ? string.Join(" · ", parts) : "No process details available.", status) { KeyMetrics = metrics.Count > 0 ? metrics : null };
    }
}
