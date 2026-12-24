using System.Globalization;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Resource hogs & uptime on Linux (the Windows app's is <see cref="WmiResourceHogsSource"/>): uptime from <c>/proc/uptime</c>, memory
/// from <c>/proc/meminfo</c> (swap stands in for the page file, Committed_AS/CommitLimit for the commit charge), and each process from
/// <c>/proc/&lt;pid&gt;</c>. A standard user can't read other users' disk counters (<c>/proc/&lt;pid&gt;/io</c>): theirs count as 0.
/// </summary>
/// <param name="clockTicks">The kernel's clock ticks per second (USER_HZ), which /proc/&lt;pid&gt;/stat counts CPU time in: 100 on every
/// Linux the app runs on.</param>
public sealed class LinuxResourceHogsSource(LinuxSystemFiles files, int clockTicks = 100, long? pageSize = null) : IResourceHogsSource
{
    private readonly long _pageSize = pageSize ?? Environment.SystemPageSize;

    public Task<SystemUptimeInfo?> ReadUptimeAsync(CancellationToken ct) =>
        Task.FromResult(UptimeSeconds() is { } s ? WmiResourceHogsSource.FromSeconds(s) : null);

    private long? UptimeSeconds() =>
        double.TryParse(files.Text("/proc/uptime")?.Split(' ')[0], NumberStyles.Float, CultureInfo.InvariantCulture, out var s) && s >= 0 ? (long)s : null;

    public Task<IReadOnlyList<ProcessResourceRow>?> ReadProcessesAsync(CancellationToken ct)
    {
        var pids = files.Names("/proc").Where(n => n.Length > 0 && n.All(char.IsAsciiDigit)).ToList();
        if (pids.Count == 0) return Task.FromResult<IReadOnlyList<ProcessResourceRow>?>(null);
        var boot = BootTime();
        var rows = new List<ProcessResourceRow>(pids.Count);
        foreach (var pid in pids)
            if (Process(pid, boot) is { } row) rows.Add(row);
        return Task.FromResult<IReadOnlyList<ProcessResourceRow>?>(rows);
    }

    /// <summary>When the computer started, in Unix seconds (<c>btime</c> in /proc/stat).</summary>
    private long? BootTime()
    {
        foreach (var line in files.Lines("/proc/stat"))
            if (line.StartsWith("btime ", StringComparison.Ordinal) && long.TryParse(line[6..].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var b))
                return b;
        return null;
    }

    /// <summary>One process, in the units the Windows reader gives: CPU time in ms, memory in bytes, the start in Unix seconds. Kernel
    /// threads (no memory of their own) are left out, as Windows' System process is.</summary>
    internal ProcessResourceRow? Process(string pid, long? boot)
    {
        var stat = files.Text($"/proc/{pid}/stat");
        if (stat is null) return null; // the process ended
        var fields = StatFields(stat);
        if (fields is null) return null;
        var (name, rest) = fields.Value;
        // rest[0] is field 3 (state): ppid is field 4, utime 14, stime 15, starttime 22, rss 24.
        long F(int field) => field - 3 < rest.Length && long.TryParse(rest[field - 3], NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : 0;
        var rssPages = F(24);
        if (rssPages <= 0) return null;
        var cpuMs = (F(14) + F(15)) * 1000 / clockTicks;
        var start = boot is { } b ? b + F(22) / clockTicks : 0;
        var io = LinuxSystemFiles.ColonValues(files.Lines($"/proc/{pid}/io"));
        long Io(string key) => long.TryParse(io.GetValueOrDefault(key), NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) && v > 0 ? v : 0;
        var status = LinuxSystemFiles.ColonValues(files.Lines($"/proc/{pid}/status"));
        // Private memory: RssAnon (anonymous, not shared), as Windows' private bytes.
        var privateBytes = LinuxHardwareInventorySource.Kb(status.GetValueOrDefault("RssAnon")) ?? 0;
        return new ProcessResourceRow(name, int.TryParse(pid, out var p) ? p : 0, rssPages * _pageSize, cpuMs, Io("read_bytes") + Io("write_bytes"),
            ParentPid: (int)Math.Clamp(F(4), 0, int.MaxValue), StartTime: Math.Max(0, start), PrivateBytes: privateBytes, WriteBytes: Io("write_bytes"));
    }

    /// <summary>/proc/&lt;pid&gt;/stat: "pid (name) state ppid …". The name can hold spaces and parentheses, so it runs to the last ')'.</summary>
    public static (string Name, string[] Fields)? StatFields(string stat)
    {
        var open = stat.IndexOf('(');
        var close = stat.LastIndexOf(')');
        if (open < 0 || close < open) return null;
        return (stat[(open + 1)..close], stat[(close + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries));
    }

    public Task<MemoryRead> ReadMemoryAsync(CancellationToken ct)
    {
        var m = LinuxSystemFiles.ColonValues(files.Lines("/proc/meminfo"));
        long? Kb(string key) => LinuxHardwareInventorySource.Kb(m.GetValueOrDefault(key));
        if (Kb("MemTotal") is not { } total) return Task.FromResult(new MemoryRead(null, null));
        var available = Math.Min(Kb("MemAvailable") ?? Kb("MemFree") ?? 0, total);
        var swapTotal = Kb("SwapTotal") ?? 0;
        var swapFree = m.ContainsKey("SwapFree") ? Kb("SwapFree") ?? 0 : swapTotal;
        return Task.FromResult(new MemoryRead(new MemoryUse(total, available)
        {
            CommitUsedBytes = Kb("Committed_AS"),
            // Linux lets apps reserve more than CommitLimit (overcommit), so the limit shown is RAM plus swap, as Windows' is RAM plus page file.
            CommitLimitBytes = total + swapTotal,
            PagefileUsedBytes = m.ContainsKey("SwapTotal") ? Math.Max(0, swapTotal - swapFree) : null,
            PagefileSizeBytes = m.ContainsKey("SwapTotal") ? swapTotal : null,
        }, FastStartup: null));
    }

    public Task<int> ReadLogicalProcessorsAsync(CancellationToken ct)
    {
        var count = LinuxHardwareInventorySource.CpuBlocks(files.Lines("/proc/cpuinfo")).Count;
        return Task.FromResult(count is > 0 and <= 4096 ? count : Environment.ProcessorCount);
    }
}
