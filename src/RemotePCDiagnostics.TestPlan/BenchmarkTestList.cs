namespace RemotePCDiagnostics.TestPlan;

/// <summary>One test of the performance benchmark.</summary>
/// <param name="Id">The benchmark's own id, the same one the app's Benchmark page and <c>set_benchmark_tests</c> use.</param>
/// <param name="Title">English name, as the portal shows it. The app shows its own translated name.</param>
/// <param name="OnByDefault">Ticked until a shop chooses its own.</param>
public sealed record BenchmarkTestInfo(string Id, string Title, bool OnByDefault = true);

/// <summary>
/// The tests inside the performance benchmark, in the order the app's Benchmark page lists them. A preset ticks them under
/// <see cref="TestCatalog.Benchmark"/>; a PC leaves out the ones it can't run.
/// </summary>
public static class BenchmarkTestList
{
    private const string TickPrefix = TestCatalog.Benchmark + ":";

    public static IReadOnlyList<BenchmarkTestInfo> All { get; } =
    [
        new("BootTime", "Start-up time"),
        new("ProgramStart", "Program start time"),
        new("MemoryUsedMb", "Memory in use at idle"),
        new("BackgroundProcesses", "Background processes"),
        new("DiskFreeGb", "Free disk space"),
        new("IdleCpu", "Background processor use"),
        new("Paging", "Memory swapping to disk"),
        new("CpuSingle", "Processor speed (one core)"),
        new("CpuMulti", "Processor speed (all cores)"),
        new("DiskLatency", "Disk response time"),
        new("DnsLookup", "Website lookup time"),
        new("Speedometer", "Web browsing speed"),
        new("EnabledStartupApps", "Enabled start-up apps"),
        new("AutoVendorServices", "Automatic background services"),
        new("ActiveScheduledTasks", "Active background tasks"),
        new("InstalledBloatwareApps", "Pre-installed bloatware apps"),
        // Slow, or only for some PCs: off until a shop asks for them.
        new("DeveloperCSharp", "Developer clean build (C#)", OnByDefault: false),
        new("AiGpuTokens", "AI tokens/sec (GPU)", OnByDefault: false),
        new("AiNpuTokens", "AI tokens/sec (NPU)", OnByDefault: false),
    ];

    /// <summary>What the benchmark runs until a shop chooses its own tests.</summary>
    public static IReadOnlyList<string> DefaultIds { get; } = All.Where(t => t.OnByDefault).Select(t => t.Id).ToList();

    /// <summary>The id a tick of this benchmark test has in a set of changed ticks, so it can't be taken for a test of <see cref="TestCatalog"/>.</summary>
    public static string TickId(string id) => TickPrefix + id;

    public static IReadOnlyList<string> TickIds { get; } = All.Select(t => TickId(t.Id)).ToList();

    /// <summary>The benchmark test a tick id stands for, or null when it is another test's.</summary>
    public static BenchmarkTestInfo? FromTickId(string? tickId) =>
        tickId is not null && tickId.StartsWith(TickPrefix, StringComparison.OrdinalIgnoreCase) ? Find(tickId[TickPrefix.Length..]) : null;

    public static BenchmarkTestInfo? Find(string? id) => All.FirstOrDefault(t => string.Equals(t.Id, id?.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>Known ids only, without duplicates, in list order.</summary>
    public static List<string> Normalize(IEnumerable<string>? ids)
    {
        var wanted = new HashSet<string>((ids ?? []).Where(id => id is not null).Select(id => id.Trim()), StringComparer.OrdinalIgnoreCase);
        return All.Where(t => wanted.Contains(t.Id)).Select(t => t.Id).ToList();
    }

    /// <summary>A saved choice cleaned up: null (the default tests) when it is empty or the same as the default.</summary>
    public static IReadOnlyList<string>? NormalizeChoice(IEnumerable<string>? ids)
    {
        if (ids is null) return null;
        var clean = Normalize(ids);
        return clean.Count == 0 || clean.SequenceEqual(DefaultIds) ? null : clean;
    }

    /// <summary>A choice saved with <paramref name="knownTests"/>, plus the default tests that are newer than it.</summary>
    internal static IReadOnlyList<string>? WithAdded(IReadOnlyList<string>? choice, IReadOnlyList<string>? knownTests)
    {
        if (choice is null || knownTests is null) return choice;
        var known = new HashSet<string>(knownTests, StringComparer.OrdinalIgnoreCase);
        return [.. choice, .. All.Where(t => t.OnByDefault && !known.Contains(TickId(t.Id))).Select(t => t.Id)];
    }

    /// <summary>
    /// Splits changed ticks into the changes of <see cref="TestCatalog"/> tests and the benchmark's new choice (null: not changed).
    /// Ticking a benchmark test turns the benchmark on; unticking the last one turns it off.
    /// </summary>
    /// <param name="current">The benchmark tests that are ticked now: none while the benchmark is off.</param>
    public static (IReadOnlyDictionary<string, bool> Tests, IReadOnlyList<string>? Benchmark) Split(
        IReadOnlyDictionary<string, bool> changes, IEnumerable<string> current)
    {
        var tests = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        var ticked = new HashSet<string>(current, StringComparer.OrdinalIgnoreCase);
        var changed = false;
        foreach (var (id, on) in changes)
        {
            if (FromTickId(id) is not { } b) { tests[id] = on; continue; }
            changed = true;
            if (on) ticked.Add(b.Id); else ticked.Remove(b.Id);
        }
        if (!changed) return (tests, null);
        var choice = Normalize(ticked);
        tests[TestCatalog.Benchmark] = choice.Count > 0;
        return (tests, choice.Count > 0 ? choice : null);
    }
}
