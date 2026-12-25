namespace RemotePCDiagnostics.Core.Areas;

/// <summary>What one cloud sync app (all its processes together) is doing now, and how hard it has worked over the last hour or more.</summary>
/// <param name="CpuNow">Processor cores in use during the sample (1 = one core fully busy), or null when nothing was sampled.</param>
/// <param name="WritesNow">Bytes written per second during the sample, or null when nothing was sampled.</param>
/// <param name="CpuAverage">Average cores in use over <paramref name="Over"/>, or null when the app hasn't been seen for long enough.</param>
/// <param name="WritesAverage">Average bytes written per second over <paramref name="Over"/>.</param>
/// <param name="Over">How long the averages cover: at least <see cref="CloudSyncWatch.SustainedAfter"/>.</param>
/// <param name="BusiestProcess">The process that did the most work, which "End task" ends.</param>
public sealed record CloudSyncApp(string Name, int ProcessCount, double? CpuNow, long? WritesNow, double? CpuAverage, long? WritesAverage, TimeSpan? Over, string BusiestProcess)
{
    public bool BusyNow => CpuNow >= CloudSyncWatch.BusyCores || WritesNow >= CloudSyncWatch.BusyWritesPerSecond;

    /// <summary>Working hard now and on average for an hour or more: a normal sync of a few files is over long before.</summary>
    public bool LooksStuck => CpuNow >= CloudSyncWatch.BusyCores && CpuAverage >= CloudSyncWatch.SustainedCores
        || WritesNow >= CloudSyncWatch.BusyWritesPerSecond && WritesAverage >= CloudSyncWatch.SustainedWritesPerSecond;
}

/// <summary>
/// Finds cloud sync apps that have been busy for so long that they look stuck. A short sample can't tell a stuck app from a normal sync, so
/// the app must be busy now and also on average, over the time since an earlier run of the check at least an hour ago, or else since its
/// processes started. Only writes count as disk use: healthy OneDrive processes have been recorded with terabytes "read" in two days
/// (Windows counts more than the disk there), while they wrote well under 1 MB/s.
/// </summary>
public sealed class CloudSyncWatch
{
    /// <summary>The averages must cover at least this long.</summary>
    public static readonly TimeSpan SustainedAfter = TimeSpan.FromHours(1);
    /// <summary>Half a processor core: a sync app stuck in a loop keeps about one core busy, however many the PC has.</summary>
    public const double BusyCores = 0.5;
    /// <summary>24 minutes of processor time every hour. Healthy PCs were recorded at 0.13 and below over two days.</summary>
    public const double SustainedCores = 0.4;
    public const long BusyWritesPerSecond = 5L * 1024 * 1024;
    /// <summary>5 MB/s on average is about 18 GB an hour.</summary>
    public const long SustainedWritesPerSecond = 5L * 1024 * 1024;

    private static readonly TimeSpan KeepEvery = TimeSpan.FromMinutes(5);

    /// <summary>Process names without ".exe", as Windows and Linux show them.</summary>
    private static readonly Dictionary<string, string> Apps = new(StringComparer.OrdinalIgnoreCase)
    {
        ["OneDrive"] = "OneDrive", ["OneDrive.Sync.Service"] = "OneDrive", ["FileCoAuth"] = "OneDrive",
        ["Dropbox"] = "Dropbox",
        ["GoogleDriveFS"] = "Google Drive",
        ["iCloudDrive"] = "iCloud", ["iCloudServices"] = "iCloud", ["iCloudPhotos"] = "iCloud", ["iCloudCKKS"] = "iCloud", ["iCloudHome"] = "iCloud", ["iCloud"] = "iCloud",
    };

    private sealed record Reading(DateTimeOffset At, IReadOnlyDictionary<int, ProcessResourceRow> Processes);

    private readonly Lock _lock = new();
    // Oldest first: the newest reading that is an hour old or more, and those after it.
    private readonly List<Reading> _readings = [];

    /// <summary>The sync app a process belongs to, or null.</summary>
    public static string? AppOf(string processName) =>
        Apps.GetValueOrDefault(processName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? processName[..^4] : processName);

    /// <summary>The sync apps in <paramref name="after"/>, stuck ones first. Remembers the reading for the next run.</summary>
    /// <param name="before">The snapshot taken <paramref name="elapsed"/> earlier, or null when there was only one.</param>
    public IReadOnlyList<CloudSyncApp> Read(IReadOnlyList<ProcessResourceRow>? before, IReadOnlyList<ProcessResourceRow> after, TimeSpan elapsed, DateTimeOffset now)
    {
        var first = before is null || elapsed <= TimeSpan.Zero ? null : ByPid(before);
        var current = ByPid(after);
        var earlier = Remember(new Reading(now, current));
        return current.Values.GroupBy(p => AppOf(p.Name)!, StringComparer.Ordinal)
            .Select(g => App(g.Key, [.. g], first, elapsed, earlier, now))
            .OrderByDescending(a => a.LooksStuck).ThenByDescending(a => a.BusyNow).ThenBy(a => a.Name, StringComparer.Ordinal)
            .ToList();
    }

    private static Dictionary<int, ProcessResourceRow> ByPid(IEnumerable<ProcessResourceRow> rows)
    {
        var d = new Dictionary<int, ProcessResourceRow>();
        foreach (var p in rows)
            if (AppOf(p.Name) is not null) d.TryAdd(p.Pid, p);
        return d;
    }

    /// <summary>Keeps the reading and returns the newest one at least <see cref="SustainedAfter"/> older, or null.</summary>
    private Reading? Remember(Reading reading)
    {
        lock (_lock)
        {
            // The PC's clock was set back: ages worked out from the readings would be wrong.
            if (_readings.Count > 0 && _readings[^1].At > reading.At) _readings.Clear();
            var old = _readings.FindLastIndex(r => reading.At - r.At >= SustainedAfter);
            if (old > 0) _readings.RemoveRange(0, old);
            var earlier = old >= 0 ? _readings[0] : null;
            if (_readings.Count == 0 || reading.At - _readings[^1].At >= KeepEvery) _readings.Add(reading);
            return earlier;
        }
    }

    private static CloudSyncApp App(string name, List<ProcessResourceRow> processes, Dictionary<int, ProcessResourceRow>? first, TimeSpan elapsed,
        Reading? earlier, DateTimeOffset now)
    {
        double? cpuNow = null, cpuAverage = null;
        long? writesNow = null, writesAverage = null;
        TimeSpan? over = null;
        foreach (var p in processes)
        {
            if (first is not null && first.TryGetValue(p.Pid, out var b) && Same(b, p))
            {
                cpuNow = (cpuNow ?? 0) + Cores(p.CpuTimeMs - b.CpuTimeMs, elapsed);
                writesNow = (writesNow ?? 0) + PerSecond(p.WriteBytes - b.WriteBytes, elapsed);
            }

            // An earlier run says what the app did since then; the totals since it started say less the longer it has run.
            var known = earlier is not null && earlier.Processes.TryGetValue(p.Pid, out var e) && Same(e, p) ? e : null;
            var span = known is not null ? now - earlier!.At
                : p.StartTime > 0 ? now - DateTimeOffset.FromUnixTimeSeconds(p.StartTime) : TimeSpan.Zero;
            if (span < SustainedAfter) continue;
            cpuAverage = (cpuAverage ?? 0) + Cores(p.CpuTimeMs - (known?.CpuTimeMs ?? 0), span);
            writesAverage = (writesAverage ?? 0) + PerSecond(p.WriteBytes - (known?.WriteBytes ?? 0), span);
            if (over is null || span > over) over = span;
        }
        var busiest = processes.OrderByDescending(p => p.CpuTimeMs).ThenBy(p => p.Pid).First();
        return new(name, processes.Count, cpuNow, writesNow, cpuAverage, writesAverage, over, busiest.Name);
    }

    /// <summary>The same process, not a later one that was given its id.</summary>
    private static bool Same(ProcessResourceRow a, ProcessResourceRow b) =>
        a.StartTime == b.StartTime && string.Equals(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);

    private static double Cores(long cpuMs, TimeSpan over) => Math.Max(0, cpuMs) / over.TotalMilliseconds;
    private static long PerSecond(long bytes, TimeSpan over) => (long)(Math.Max(0, bytes) / over.TotalSeconds);
}
