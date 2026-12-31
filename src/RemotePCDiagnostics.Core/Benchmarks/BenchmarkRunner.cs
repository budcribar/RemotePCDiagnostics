using System.Diagnostics;
using System.Globalization;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Core.Benchmarks;

/// <summary>Idle sample: average processor use and memory paging rate over a quiet period.</summary>
public sealed record IdleSample(double CpuPercent, double PagesPerSec);

/// <summary>One reading of what wanders at idle: memory in use and the background-process count (see <see cref="BackgroundProcessCount"/>).</summary>
public sealed record IdleResourceSample(double? MemoryUsedMb, int? BackgroundProcesses);

/// <summary>Inventory read once per run.</summary>
public sealed record SystemResourceSnapshot(
    double? DiskFreeGb = null,
    int? EnabledStartupApps = null,
    int? AutoVendorServices = null,
    int? ActiveScheduledTasks = null,
    int? InstalledBloatwareApps = null);

/// <summary>One reading of WMI <c>PercentPerformanceLimit</c> (1..100) paired with the power source ("ac", "battery", or "unknown").</summary>
public sealed record PerformanceLimitSample(int? PerformanceLimitPercent, string PowerSource = "unknown");

/// <summary>Windows-specific measurements (Host implementation; fakes in tests). Methods may throw; the runner records a note.</summary>
public interface IBenchmarkProbes
{
    BenchmarkConditions ReadConditions();
    Task<IdleSample?> SampleIdleAsync(TimeSpan duration, CancellationToken ct);
    /// <summary>Milliseconds until the program's window accepts input (or the console program exits); the program is closed afterwards.</summary>
    Task<double?> StartProgramAsync(BuiltInProgram program, CancellationToken ct);
    /// <summary>Random 4 KB reads per second on the system drive (queue depth 1), using the disk speed test's temporary file.</summary>
    Task<double?> DiskRandomReadIopsAsync(TimeSpan duration, CancellationToken ct);
    /// <summary>Windows' own boot-performance events (Diagnostics-Performance, event 100), newest first.</summary>
    Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct);
    /// <summary>Cheap; called <see cref="BenchmarkSettings.ResourceSamples"/> times per run.</summary>
    Task<IdleResourceSample?> ReadIdleResourcesAsync(CancellationToken ct) => Task.FromResult<IdleResourceSample?>(null);
    Task<SystemResourceSnapshot?> ReadResourceSnapshotAsync(CancellationToken ct) => Task.FromResult<SystemResourceSnapshot?>(null);
    /// <summary>Reads <c>PercentPerformanceLimit</c> (1..100) and power source ("ac", "battery", "unknown") during timed CPU tests.</summary>
    Task<PerformanceLimitSample?> ReadPerformanceLimitAsync(CancellationToken ct) => Task.FromResult<PerformanceLimitSample?>(null);
    /// <summary>Runs one full Speedometer 3 pass (10 internal iterations) in a clean Chromium profile.</summary>
    Task<SpeedometerResult?> RunSpeedometerAsync(TimeSpan timeout, string? preferredEngine, CancellationToken ct) => Task.FromResult<SpeedometerResult?>(null);
    /// <summary>Runs the pinned C# clean-build benchmark (cold + warm, restore timed separately).</summary>
    Task<DeveloperBuildResult?> RunDeveloperCSharpAsync(bool includeAntivirusComparison, IProgress<string>? progress, CancellationToken ct, int? targetDotNetSdkMajor = null, string? buildWorkRoot = null, string? customSolutionPath = null) => Task.FromResult<DeveloperBuildResult?>(null);
    /// <summary>Which AI tokens/sec tests this PC can run (none by default). Runs no model and downloads nothing.</summary>
    Task<IReadOnlyList<AiAcceleratorKind>> DetectAiAcceleratorsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<AiAcceleratorKind>>([]);
    /// <summary>Runs the synthetic LLM tokens/sec benchmark on a Windows ML GPU or NPU execution provider.</summary>
    Task<AiTokensBenchmarkResult?> RunAiTokensAsync(AiAcceleratorKind target, TimeSpan phaseBudget, CancellationToken ct) => Task.FromResult<AiTokensBenchmarkResult?>(null);
}

/// <summary>
/// One recorded Windows start (Diagnostics-Performance event 100): total time until the desktop was ready, split into the main path
/// (power-on to the desktop showing) and post-boot (after sign-in until the desktop goes quiet, which startup apps lengthen).
/// <paramref name="AfterInstall"/>: the first start after Windows installed updates, which is much slower and isn't typical.
/// </summary>
public sealed record BootRecord(DateTimeOffset Time, double BootSeconds, double? MainPathSeconds, double? PostBootSeconds, bool AfterInstall = false)
{
    public const string Channel = "Microsoft-Windows-Diagnostics-Performance/Operational";
    public const string Query = "*[System[(EventID=100)]]";

    public static BootRecord? From(WinEvent e)
    {
        if (e.EventId != 100) return null;
        static double? Ms(WinEvent e, string name) => e.NamedData.TryGetValue(name, out var v) && double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out var ms) && ms > 0 ? ms / 1000 : null;
        var afterInstall = e.NamedData.TryGetValue("BootIsRebootAfterInstall", out var ai) && (string.Equals(ai, "true", StringComparison.OrdinalIgnoreCase) || ai == "1");
        return Ms(e, "BootTime") is { } boot ? new(e.Time, boot, Ms(e, "MainPathBootTime"), Ms(e, "BootPostBootTime"), afterInstall) : null;
    }

    /// <summary>"until the desktop 25.1 s + settling after sign-in 22.4 s" (medians), or null when Windows didn't record the split.</summary>
    public static string? Breakdown(IReadOnlyList<BootRecord> boots)
    {
        var main = boots.Select(b => b.MainPathSeconds).OfType<double>().ToList();
        var post = boots.Select(b => b.PostBootSeconds).OfType<double>().ToList();
        if (main.Count == 0 || post.Count == 0) return null;
        static double Med(List<double> v) { var s = v.OrderBy(x => x).ToList(); return s.Count % 2 == 1 ? s[s.Count / 2] : (s[s.Count / 2 - 1] + s[s.Count / 2]) / 2; }
        return Localization.CoreText.L("Bench.BootBreakdown",
            Med(main).ToString("0.0", CultureInfo.InvariantCulture),
            Med(post).ToString("0.0", CultureInfo.InvariantCulture));
    }
}

/// <summary>Runs the enabled benchmarks in a fixed order (quiet measurements first) and returns one run.</summary>
public sealed class BenchmarkRunner(IBenchmarkProbes probes, ILogger? log = null, Func<string, CancellationToken, Task>? resolve = null,
    Func<TimeSpan, CancellationToken, Task>? delay = null)
{
    /// <inheritdoc cref="IBenchmarkProbes.DetectAiAcceleratorsAsync"/>
    public Task<IReadOnlyList<AiAcceleratorKind>> DetectAiAcceleratorsAsync(CancellationToken ct) => probes.DetectAiAcceleratorsAsync(ct);

    private readonly Func<TimeSpan, CancellationToken, Task> wait = delay ?? new Func<TimeSpan, CancellationToken, Task>(Task.Delay);
    public const int BootsBefore = 3;
    public static readonly string[] LookupDomains =
        ["microsoft.com", "google.com", "amazon.com", "wikipedia.org", "apple.com", "cloudflare.com", "github.com", "bing.com", "yahoo.com", "netflix.com"];
    public static readonly TimeSpan LookupTimeout = TimeSpan.FromSeconds(3);

    private void Log(string m) => log.Info("[benchmark] " + m);

    public async Task<BenchmarkRun> RunAsync(BenchmarkPhase phase, BenchmarkSettings settings, DateTimeOffset? beforeTime, IProgress<string>? progress, CancellationToken ct,
        DateTimeOffset? bootsSince = null, string? preferredSpeedometerEngine = null)
    {
        var started = DateTimeOffset.UtcNow;
        var list = new List<BenchmarkMeasurement>();
        var completed = true;
        BenchmarkConditions conditions;
        try { conditions = probes.ReadConditions(); } catch (Exception ex) { Log("conditions: " + ex.Message); conditions = new(null, null); }
        Log($"{phase} start: enabled={string.Join(",", settings.Enabled)} runs={settings.Runs} battery={conditions.OnBattery} cpu={conditions.CpuTemperatureC}");

        async Task Step(string text, Func<Task> body)
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report(text);
            await body().ConfigureAwait(false);
        }

        try
        {
            if (settings.IsEnabled(BenchmarkKind.IdleCpu) || settings.IsEnabled(BenchmarkKind.Paging))
                await Step($"Measuring background activity while idle ({settings.IdleSample.TotalSeconds:0} s)…", async () =>
                {
                    IdleSample? idle = null; string? note = null;
                    try { idle = await probes.SampleIdleAsync(settings.IdleSample, ct).ConfigureAwait(false); }
                    catch (Exception ex) when (ex is not OperationCanceledException) { Log("idle: " + ex); note = "couldn't read Windows' performance counters"; }
                    if (settings.IsEnabled(BenchmarkKind.IdleCpu)) list.Add(new(BenchmarkKind.IdleCpu, idle is null ? [] : [idle.CpuPercent], idle is null ? note ?? "not available" : null));
                    if (settings.IsEnabled(BenchmarkKind.Paging)) list.Add(new(BenchmarkKind.Paging, idle is null ? [] : [idle.PagesPerSec], idle is null ? note ?? "not available" : null));
                });

            // Right after the quiet idle sample and before anything this app starts (inventory queries, programs) adds to memory use.
            if (Benchmarks.IdleResourceKinds.Any(settings.IsEnabled))
                await Step($"Measuring memory in use and background processes ({settings.ResourceSampleSeconds:0} s)…", async () =>
                {
                    var (memory, processes, note) = await SampleIdleResourcesAsync(settings, ct).ConfigureAwait(false);
                    if (settings.IsEnabled(BenchmarkKind.MemoryUsedMb)) list.Add(new(BenchmarkKind.MemoryUsedMb, memory, memory.Count == 0 ? note : null));
                    if (settings.IsEnabled(BenchmarkKind.BackgroundProcesses)) list.Add(new(BenchmarkKind.BackgroundProcesses, processes, processes.Count == 0 ? note : null));
                });

            if (Benchmarks.ResourceSnapshotKinds.Any(settings.IsEnabled))
                await Step("Measuring disk space and background inventory…", async () =>
                {
                    SystemResourceSnapshot? snap = null; string? note = null;
                    try { snap = await probes.ReadResourceSnapshotAsync(ct).ConfigureAwait(false); }
                    catch (Exception ex) when (ex is not OperationCanceledException) { Log("resources: " + ex.Message); note = "couldn't read system inventory"; }
                    void AddSnap(BenchmarkKind k, double? val)
                    {
                        if (settings.IsEnabled(k)) list.Add(new(k, val is { } v ? [v] : [], val is null ? note ?? "not available" : null));
                    }
                    AddSnap(BenchmarkKind.DiskFreeGb, snap?.DiskFreeGb);
                    AddSnap(BenchmarkKind.EnabledStartupApps, snap?.EnabledStartupApps);
                    AddSnap(BenchmarkKind.AutoVendorServices, snap?.AutoVendorServices);
                    AddSnap(BenchmarkKind.ActiveScheduledTasks, snap?.ActiveScheduledTasks);
                    AddSnap(BenchmarkKind.InstalledBloatwareApps, snap?.InstalledBloatwareApps);
                });

            if (settings.IsEnabled(BenchmarkKind.BootTime))
                await Step("Reading Windows' start-up times…", async () => list.Add(await BootAsync(phase, beforeTime, bootsSince, ct).ConfigureAwait(false)));

            if (settings.IsEnabled(BenchmarkKind.DnsLookup))
                await Step("Timing website lookups…", async () => list.Add(await DnsAsync(settings.Runs, ct).ConfigureAwait(false)));

            if (settings.IsEnabled(BenchmarkKind.ProgramStart))
                await Step("Timing how fast Windows programs start…", async () => list.Add(await ProgramsAsync(settings.Runs, ct).ConfigureAwait(false)));

            int? minPerfLimit = null;
            string? minPerfPowerSource = null;

            async Task RunWithPerfLimitSamplerAsync(Func<Task> cpuWork)
            {
                using var sampleCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                var windowClosed = 0;
                var samplerGate = new object();

                async Task SampleLoopAsync()
                {
                    while (!sampleCts.Token.IsCancellationRequested)
                    {
                        PerformanceLimitSample? sample = null;
                        try { sample = await probes.ReadPerformanceLimitAsync(sampleCts.Token).ConfigureAwait(false); }
                        catch (OperationCanceledException) { break; }
                        catch (Exception ex) { Log("perf-limit sample: " + ex.Message); }

                        // Exclude samples that complete after the CPU test window ended.
                        if (Volatile.Read(ref windowClosed) != 0 || sampleCts.Token.IsCancellationRequested)
                            break;

                        if (sample?.PerformanceLimitPercent is >= 1 and <= 100 and var pct)
                        {
                            var normalizedSrc = NormalizePowerSource(sample.PowerSource);
                            lock (samplerGate)
                            {
                                if (minPerfLimit is null || pct < minPerfLimit.Value)
                                {
                                    minPerfLimit = pct;
                                    minPerfPowerSource = normalizedSrc;
                                }
                                else if (pct == minPerfLimit.Value && !string.Equals(minPerfPowerSource, normalizedSrc, StringComparison.Ordinal))
                                {
                                    minPerfPowerSource = "unknown";
                                }
                            }
                        }

                        try { await wait(TimeSpan.FromSeconds(1), sampleCts.Token).ConfigureAwait(false); }
                        catch (OperationCanceledException) { break; }
                    }
                }

                var samplerTask = Task.Run(SampleLoopAsync, CancellationToken.None);
                try
                {
                    await cpuWork().ConfigureAwait(false);
                }
                finally
                {
                    Interlocked.Exchange(ref windowClosed, 1);
                    try { await sampleCts.CancelAsync().ConfigureAwait(false); } catch (ObjectDisposedException) { }
                    try { await samplerTask.ConfigureAwait(false); } catch (OperationCanceledException) { }
                }
            }

            async Task<BenchmarkMeasurement> CpuAsync(BenchmarkKind kind, int threads, TimeSpan duration) =>
                new(kind, await RepeatAsync(settings.Runs, () => Stress.StressTaskScheduler.Run(() => (double?)CpuScore(threads, duration, ct), ct)).ConfigureAwait(false),
                    TestVersion: CpuTestVersion);

            if (settings.IsEnabled(BenchmarkKind.CpuSingle))
                await Step("Measuring processor speed (one core)…", async () =>
                    await RunWithPerfLimitSamplerAsync(async () =>
                        list.Add(await CpuAsync(BenchmarkKind.CpuSingle, 1, settings.CpuSingleRun).ConfigureAwait(false))).ConfigureAwait(false));

            if (settings.IsEnabled(BenchmarkKind.CpuMulti))
                await Step("Measuring processor speed (all cores)…", async () =>
                    await RunWithPerfLimitSamplerAsync(async () =>
                        list.Add(await CpuAsync(BenchmarkKind.CpuMulti, Environment.ProcessorCount, settings.CpuMultiRun).ConfigureAwait(false))).ConfigureAwait(false));

            var single = list.FindIndex(m => m.Kind == BenchmarkKind.CpuSingle);
            var multiScore = list.Find(m => m.Kind == BenchmarkKind.CpuMulti)?.Median;
            if (single >= 0 && IsSingleCoreImplausible(list[single].Median, multiScore, Environment.ProcessorCount))
            {
                Log($"one-core score {list[single].Median:0} can't be right next to {multiScore:0} on all cores; measuring it again");
                await Step("Measuring processor speed (one core)…", async () =>
                    await RunWithPerfLimitSamplerAsync(async () =>
                        list[single] = await CpuAsync(BenchmarkKind.CpuSingle, 1, settings.CpuSingleRun).ConfigureAwait(false)).ConfigureAwait(false));
                if (IsSingleCoreImplausible(list[single].Median, multiScore, Environment.ProcessorCount))
                    list[single] = list[single] with { Unreliable = true };
            }

            if (minPerfLimit is { } sampledLimit)
                conditions = conditions with { PerformanceLimitPercent = sampledLimit, PerformanceLimitPowerSource = minPerfPowerSource };

            if (settings.IsEnabled(BenchmarkKind.DiskLatency))
                await Step("Measuring disk response time…", async () =>
                {
                    string? note = null;
                    var samples = await RepeatAsync(settings.Runs, async () =>
                    {
                        try { return await probes.DiskRandomReadIopsAsync(settings.DiskRun, ct).ConfigureAwait(false) is > 0 and var iops ? 1000.0 / iops : null; }
                        catch (Exception ex) when (ex is not OperationCanceledException) { Log("disk: " + ex.Message); note = "the disk test couldn't run"; return null; }
                    }).ConfigureAwait(false);
                    list.Add(new(BenchmarkKind.DiskLatency, samples, samples.Count == 0 ? note ?? "not available" : null));
                });

            if (settings.IsEnabled(BenchmarkKind.Speedometer))
                await Step("Measuring web browsing speed…", async () =>
                {
                    SpeedometerResult? res = null; string? note = null;
                    try { res = await probes.RunSpeedometerAsync(settings.SpeedometerTimeout, preferredSpeedometerEngine, ct).ConfigureAwait(false); }
                    catch (Exception ex) when (ex is not OperationCanceledException) { Log("speedometer: " + ex.Message); note = "Speedometer 3 couldn't run"; }
                    if (res is { Succeeded: true, Score: { } score })
                        list.Add(new(BenchmarkKind.Speedometer, [score], null, res.FormatDetail(), res.ToIdentity(), Margin: res.ConfidenceInterval));
                    else
                        list.Add(new(BenchmarkKind.Speedometer, [], res?.Note ?? note ?? "not available", RunIdentity: res?.ToIdentity()));
                });

            if (settings.IsEnabled(BenchmarkKind.DeveloperCSharp))
                await Step("Running C# clean build benchmark (cold & warm)…", async () =>
                {
                    DeveloperBuildResult? res = null; string? note = null;
                    try { res = await probes.RunDeveloperCSharpAsync(includeAntivirusComparison: false, progress, ct, settings.TargetDotNetSdkMajor, settings.BuildWorkRoot, settings.CustomSolutionPath).ConfigureAwait(false); }
                    catch (Exception ex) when (ex is not OperationCanceledException) { Log("dev-csharp: " + ex.Message); note = "C# clean build couldn't run. " + ex.Message; }
                    if (res is { Succeeded: true })
                        list.Add(new(BenchmarkKind.DeveloperCSharp, res.WarmSamples, null, res.FormatDetail(), DeveloperBuild: res));
                    else
                        list.Add(new(BenchmarkKind.DeveloperCSharp, [], res?.Note ?? note ?? "not available", DeveloperBuild: res));
                });

            if (settings.IsEnabled(BenchmarkKind.AiGpuTokens))
                await Step("Measuring AI tokens/sec on GPU (Windows ML)…", async () =>
                {
                    AiTokensBenchmarkResult? res = null; string? note = null;
                    try { res = await probes.RunAiTokensAsync(AiAcceleratorKind.Gpu, settings.AiTokensPhaseBudget, ct).ConfigureAwait(false); }
                    catch (Exception ex) when (ex is not OperationCanceledException) { Log("ai-gpu-tokens: " + ex.Message); note = "AI GPU token benchmark couldn't run"; }
                    if (res is { Succeeded: true, DecodeTokensPerSec: { } decode })
                        list.Add(new(BenchmarkKind.AiGpuTokens, [decode], null, res.FormatDetail(), AiIdentity: res.ToIdentity()));
                    else
                        list.Add(new(BenchmarkKind.AiGpuTokens, [], res?.Note ?? note ?? "not available"));
                });

            if (settings.IsEnabled(BenchmarkKind.AiNpuTokens))
                await Step("Measuring AI tokens/sec on NPU (Windows ML)…", async () =>
                {
                    AiTokensBenchmarkResult? res = null; string? note = null;
                    try { res = await probes.RunAiTokensAsync(AiAcceleratorKind.Npu, settings.AiTokensPhaseBudget, ct).ConfigureAwait(false); }
                    catch (Exception ex) when (ex is not OperationCanceledException) { Log("ai-npu-tokens: " + ex.Message); note = "AI NPU token benchmark couldn't run"; }
                    if (res is { Succeeded: true, DecodeTokensPerSec: { } decode })
                        list.Add(new(BenchmarkKind.AiNpuTokens, [decode], null, res.FormatDetail(), AiIdentity: res.ToIdentity()));
                    else
                        list.Add(new(BenchmarkKind.AiNpuTokens, [], res?.Note ?? note ?? "not available"));
                });
        }
        catch (OperationCanceledException) { completed = false; Log($"{phase} stopped by user"); }

        var run = new BenchmarkRun(phase, started, conditions, list, completed, BenchmarkGoals.Normalize(settings.Goal), settings.Enabled.ToList());
        Log($"{phase} done: " + string.Join(" ", list.Select(m => $"{m.Kind}={m.Median?.ToString("0.###", CultureInfo.InvariantCulture) ?? "n/a"}")));
        return run;
    }

    private static string NormalizePowerSource(string? source) => source?.Trim().ToLowerInvariant() switch
    {
        "ac" => "ac",
        "battery" => "battery",
        _ => "unknown",
    };

    /// <summary>
    /// Several readings <see cref="BenchmarkSettings.ResourceSampleInterval"/> apart; every reading is kept so the comparison uses
    /// their median and spread. Stops at once if the first reading has nothing (probe not available) instead of waiting for nothing.
    /// </summary>
    private async Task<(List<double> Memory, List<double> Processes, string Note)> SampleIdleResourcesAsync(BenchmarkSettings settings, CancellationToken ct)
    {
        var memory = new List<double>(); var processes = new List<double>();
        var note = "not available";
        for (var i = 0; i < Math.Max(1, settings.ResourceSamples); i++)
        {
            if (i > 0) await wait(settings.ResourceSampleInterval, ct).ConfigureAwait(false);
            IdleResourceSample? r = null;
            try { r = await probes.ReadIdleResourcesAsync(ct).ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException) { Log("idle resources: " + ex.Message); note = "couldn't read memory use or the process list"; }
            if (r?.MemoryUsedMb is { } mb) memory.Add(mb);
            if (r?.BackgroundProcesses is { } n) processes.Add(n);
            if (i == 0 && memory.Count == 0 && processes.Count == 0) break;
        }
        return (memory, processes, note);
    }

    private static async Task<IReadOnlyList<double>> RepeatAsync(int runs, Func<Task<double?>> once)
    {
        var r = new List<double>();
        for (var i = 0; i < Math.Max(1, runs); i++) if (await once().ConfigureAwait(false) is { } v) r.Add(v);
        return r;
    }

    /// <summary>The boot-time result when the Agent didn't read the start-up log (only an administrator can).</summary>
    public static string BootLogUnreadable => Localization.CoreText.L("Bench.BootLogUnreadable", Session.ElevationService.AdminRepairHint);

    private async Task<BenchmarkMeasurement> BootAsync(BenchmarkPhase phase, DateTimeOffset? beforeTime, DateTimeOffset? bootsSince, CancellationToken ct)
    {
        IReadOnlyList<WinEvent> events;
        try { events = await probes.ReadBootEventsAsync(ct).ConfigureAwait(false); }
        catch (Exception ex) when (ex is not OperationCanceledException) { Log("boot: " + ex.Message); return new(BenchmarkKind.BootTime, [], Session.AdminRequiredException.MessageOr(ex, BootLogUnreadable)); }
        var boots = events.Select(BootRecord.From).OfType<BootRecord>().OrderByDescending(b => b.Time).ToList();
        return SelectBoots(phase, boots, beforeTime, bootsSince);
    }

    /// <summary>
    /// Which recorded starts count. The first start after Windows installed updates is never used (it's far slower than usual).
    /// Before, with <paramref name="bootsSince"/> (the service workflow's restart before the baseline): only the start(s) since then, so before and
    /// after are each a start from a restart the app asked for. Before without it: the last <see cref="BootsBefore"/> starts (typical start-up).
    /// After: starts recorded after the "before" run (i.e. after the restart).
    /// </summary>
    public static BenchmarkMeasurement SelectBoots(BenchmarkPhase phase, IReadOnlyList<BootRecord> newestFirst, DateTimeOffset? beforeTime, DateTimeOffset? bootsSince = null)
    {
        var usable = newestFirst.Where(b => !b.AfterInstall).ToList();
        var skippedInstall = newestFirst.Count - usable.Count;
        List<BootRecord> chosen;
        string? empty;
        if (phase == BenchmarkPhase.Before)
        {
            chosen = bootsSince is { } since ? usable.Where(b => b.Time > since).ToList() : usable.Take(BootsBefore).ToList();
            empty = bootsSince is not null
                ? "Windows hasn't recorded the start-up after the restart yet (it does a few minutes after sign-in)"
                : newestFirst.Count == 0 ? "Windows hasn't recorded any start-up times on this PC" : "only start-ups right after Windows updates are recorded, and those aren't typical";
        }
        else
        {
            chosen = usable.Where(b => beforeTime is null || b.Time > beforeTime).ToList();
            empty = newestFirst.Any(b => b.AfterInstall && (beforeTime is null || b.Time > beforeTime))
                ? "the only start-up since the before benchmark was right after Windows installed updates, which isn't comparable; restart once more"
                : "no restart since the before benchmark, or Windows hasn't recorded it yet (it does a few minutes after sign-in)";
        }
        if (chosen.Count == 0) return new(BenchmarkKind.BootTime, [], empty);
        return new(BenchmarkKind.BootTime, chosen.Select(b => b.BootSeconds).ToList(), null, BootRecord.Breakdown(chosen));
    }

    private async Task<BenchmarkMeasurement> ProgramsAsync(int runs, CancellationToken ct)
    {
        // One sample per round = total time to start every program once, so each sample covers the same work.
        var samples = new List<double>();
        string? note = null;
        for (var i = 0; i < Math.Max(1, runs); i++)
        {
            double total = 0; var ok = true;
            foreach (var p in BuiltInPrograms.All)
            {
                double? ms = null;
                try { ms = await probes.StartProgramAsync(p, ct).ConfigureAwait(false); }
                catch (Exception ex) when (ex is not OperationCanceledException) { Log($"start {p.Name}: {ex.Message}"); }
                if (ms is null) { ok = false; note = $"{p.Name} couldn't be started"; break; }
                total += ms.Value;
            }
            if (ok) samples.Add(total / BuiltInPrograms.All.Count);
        }
        return new(BenchmarkKind.ProgramStart, samples, samples.Count == 0 ? note : null);
    }

    /// <summary>A resolver's real negative answer (no such name, or the name has no address): the lookup did a full round trip.</summary>
    internal static bool IsDnsAnswer(System.Net.Sockets.SocketException ex) =>
        ex.SocketErrorCode is System.Net.Sockets.SocketError.HostNotFound or System.Net.Sockets.SocketError.NoData;

    private async Task<BenchmarkMeasurement> DnsAsync(int runs, CancellationToken ct)
    {
        var r = resolve ?? (async (name, c) => await System.Net.Dns.GetHostAddressesAsync(name, c).ConfigureAwait(false));
        var samples = new List<double>();
        for (var i = 0; i < Math.Max(1, runs); i++)
        {
            var times = new List<double>();
            foreach (var d in LookupDomains)
            {
                // A random name under each domain is never in any cache, so before and after both measure a real lookup.
                var name = $"rpd-{Guid.NewGuid():N}".Substring(0, 16) + "." + d;
                using var to = CancellationTokenSource.CreateLinkedTokenSource(ct);
                to.CancelAfter(LookupTimeout);
                var sw = Stopwatch.StartNew();
                try { await r(name, to.Token).ConfigureAwait(false); times.Add(sw.Elapsed.TotalMilliseconds); }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested) { /* timed out: not counted */ }
                catch (System.Net.Sockets.SocketException ex) when (IsDnsAnswer(ex)) { times.Add(sw.Elapsed.TotalMilliseconds); } // "no such name" is still a full answer
                catch (System.Net.Sockets.SocketException) { /* no answer (network down, resolver unreachable, server failure): not counted */ }
            }
            if (times.Count >= LookupDomains.Length / 2) samples.Add(new BenchmarkMeasurement(BenchmarkKind.DnsLookup, times).Median!.Value);
        }
        return new(BenchmarkKind.DnsLookup, samples, samples.Count == 0 ? "website lookups didn't get answers (offline?)" : null);
    }

    /// <summary>
    /// How the processor tests measure. Raised when a change moves the score, so results from before and after it aren't compared.
    /// Before version 2 the arithmetic's result was thrown away, so optimized code skipped the arithmetic and timed an empty loop: about 9
    /// times too many points, and a sudden drop to the real score whenever a run used .NET's first, unoptimized code.
    /// </summary>
    public const int CpuTestVersion = 2;

    /// <summary>
    /// True when the one-core score can't be right: all cores together do at most (logical processors) times the work of one, so a higher
    /// all-core score means Windows held the one-core test back. The 1.5 leaves room for ordinary variation between runs.
    /// </summary>
    public static bool IsSingleCoreImplausible(double? single, double? multi, int logicalProcessors) =>
        single is > 0 and var s && multi is > 0 and var m && m > s * Math.Max(1, logicalProcessors) * 1.5;

    /// <summary>
    /// Fixed integer workload on <paramref name="threads"/> threads for <paramref name="duration"/>; returns work units per second (points).
    /// Every thread opts out of Windows' efficiency mode itself (a new thread doesn't inherit that), warms up so the processor leaves its
    /// idle clock speed, and starts counting together with the others.
    /// </summary>
    public static double CpuScore(int threads, TimeSpan duration, CancellationToken ct = default)
    {
        threads = Math.Max(1, threads);
        var warmUp = TimeSpan.FromTicks(Math.Min(duration.Ticks / 4, TimeSpan.FromMilliseconds(500).Ticks));
        var rates = new double[threads];
        using var start = new Barrier(threads);
        var workers = Enumerable.Range(0, threads).Select(t => new Thread(() =>
        {
            Stress.StressThreadQos.DisableForCurrentThread();
            var seed = 0x9E3779B97F4A7C15UL ^ (ulong)(t + 1);
            CountUnits(seed, warmUp, ct);
            start.SignalAndWait();
            var sw = Stopwatch.StartNew();
            var units = CountUnits(seed, duration, ct);
            rates[t] = units / Math.Max(sw.Elapsed.TotalSeconds, 1e-3);
        }) { IsBackground = true, Priority = ThreadPriority.Normal }).ToList();
        workers.ForEach(w => w.Start());
        workers.ForEach(w => w.Join());
        ct.ThrowIfCancellationRequested();
        return rates.Sum() / 100; // scaled to readable "points"
    }

    /// <summary>
    /// Compiled fully optimized from the first call. The return value must depend on <paramref name="x"/> in a way the compiler can't
    /// work out (not <c>x &amp; 0</c>): otherwise it drops the arithmetic and this counts an empty loop.
    /// </summary>
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization | System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static long CountUnits(ulong x, TimeSpan duration, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        long units = 0;
        do // at least one unit per thread, so a very short run never scores 0
        {
            for (var i = 0; i < 20_000; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x *= 0x2545F4914F6CDD1DUL; }
            units++;
        }
        while (sw.Elapsed < duration && !ct.IsCancellationRequested);
        return x == 0 ? units + 1 : units; // keep x alive (it never reaches 0)
    }
}
