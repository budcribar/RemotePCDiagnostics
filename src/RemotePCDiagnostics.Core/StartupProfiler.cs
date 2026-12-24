using System.Diagnostics;

namespace RemotePCDiagnostics.Core;

/// <summary>
/// High-resolution startup profiler tracking milestones from process start to first interactive render / relay ready.
/// Milestones are always recorded in memory (negligible overhead) so a single compact <c>startup_profile</c> summary
/// line is logged on every launch; verbose per-milestone lines and auto-exit activate under
/// <c>RPD_BENCHMARK_STARTUP=1</c> or <c>--benchmark-startup</c>.
/// </summary>
public static class StartupProfiler
{
    /// <summary>When the process started, not when this class was first used: the runtime and WPF start before App.OnStartup.</summary>
    private static readonly long StartTimestamp = ProcessStartTimestamp();
    private static readonly List<(string Name, double ElapsedMs, double DeltaMs)> Milestones = [];
    private static readonly Dictionary<string, double> MilestoneElapsed = new(StringComparer.Ordinal);
    private static readonly HashSet<string> EmittedTriggers = new(StringComparer.Ordinal);
    private static readonly object Lock = new();
    private static long _lastTimestamp = StartTimestamp;
    private static bool _completed;
    private static bool _uiStartupOver;

    public static bool IsEnabled { get; set; } =
        string.Equals(Environment.GetEnvironmentVariable("RPD_BENCHMARK_STARTUP"), "1", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(Environment.GetEnvironmentVariable("RPD_BENCHMARK_EXIT"), "1", StringComparison.OrdinalIgnoreCase);

    public static bool ShouldAutoExit =>
        string.Equals(Environment.GetEnvironmentVariable("RPD_BENCHMARK_EXIT"), "1", StringComparison.OrdinalIgnoreCase);

    public static Action<string>? LogAction { get; set; }

    private static long ProcessStartTimestamp()
    {
        var now = Stopwatch.GetTimestamp();
        try
        {
            using var process = Process.GetCurrentProcess();
            var age = DateTime.UtcNow - process.StartTime.ToUniversalTime();
            return age > TimeSpan.Zero ? now - (long)(age.TotalSeconds * Stopwatch.Frequency) : now;
        }
        catch { return now; }
    }

    /// <summary>
    /// The app isn't starting on the Dashboard (a start without a window, or one that resumes on another page), so the Dashboard's first
    /// render, whenever it comes, says nothing about startup.
    /// </summary>
    public static void EndUiStartup()
    {
        lock (Lock) _uiStartupOver = true;
    }

    /// <summary>
    /// The Dashboard rendered for the first time on this visit. Records and logs it once, when it is the page the app started on; later
    /// visits are ignored. Returns the logged line. (With --benchmark-startup it is always recorded, because it ends the run.)
    /// </summary>
    public static string? DashboardRendered(string mode)
    {
        bool startup;
        lock (Lock)
        {
            startup = !_uiStartupOver;
            _uiStartupOver = true;
        }
        if (startup || IsEnabled) Mark("DashboardFirstRender");
        return startup ? EmitCompactSummaryOnce("DashboardFirstRender", mode) : null;
    }

    /// <summary>Tests: starts over, as in a new process.</summary>
    internal static void ResetForTests()
    {
        lock (Lock)
        {
            Milestones.Clear();
            MilestoneElapsed.Clear();
            EmittedTriggers.Clear();
            _uiStartupOver = _completed = false;
        }
    }

    public static void Mark(string milestone)
    {
        var now = Stopwatch.GetTimestamp();
        var verbose = IsEnabled;
        string? verboseMsg = null;
        var shouldPrintVerboseSummary = false;

        lock (Lock)
        {
            var elapsedMs = Stopwatch.GetElapsedTime(StartTimestamp, now).TotalMilliseconds;
            var deltaMs = Stopwatch.GetElapsedTime(_lastTimestamp, now).TotalMilliseconds;
            _lastTimestamp = now;
            Milestones.Add((milestone, elapsedMs, deltaMs));
            MilestoneElapsed.TryAdd(milestone, elapsedMs);

            if (verbose)
            {
                verboseMsg = $"[StartupProfile] +{elapsedMs:F1} ms (+{deltaMs:F1} ms) -> {milestone}";
                if (milestone is "DashboardFirstRender" or "DashboardReady" && !_completed)
                {
                    _completed = true;
                    shouldPrintVerboseSummary = true;
                }
            }
        }

        if (verboseMsg is not null)
        {
            Console.WriteLine(verboseMsg);
            LogAction?.Invoke(verboseMsg);
        }

        if (shouldPrintVerboseSummary)
        {
            PrintSummary();
            if (ShouldAutoExit)
            {
                Task.Run(async () =>
                {
                    await Task.Delay(250).ConfigureAwait(false);
                    Environment.Exit(0);
                });
            }
        }
    }

    /// <summary>
    /// Emits a single compact <c>startup_profile</c> line to <see cref="LogAction"/> once per <paramref name="trigger"/>
    /// (for example <c>ReadyToConnect</c> on headless/remote sessions and <c>DashboardFirstRender</c> on UI sessions).
    /// </summary>
    public static string? EmitCompactSummaryOnce(string trigger, string? mode = null, bool? hidden = null)
    {
        string line;
        lock (Lock)
        {
            if (!EmittedTriggers.Add(trigger)) return null;
            line = FormatCompactSummaryLocked(trigger, mode, hidden);
        }
        LogAction?.Invoke(line);
        return line;
    }

    /// <summary>Formats a compact one-line phase breakdown from recorded milestones.</summary>
    public static string FormatCompactSummary(string trigger, string? mode = null, bool? hidden = null)
    {
        lock (Lock) return FormatCompactSummaryLocked(trigger, mode, hidden);
    }

    private static string FormatCompactSummaryLocked(string trigger, string? mode, bool? hidden)
    {
        double? Elapsed(string name) => MilestoneElapsed.TryGetValue(name, out var v) ? v : null;
        double? Span(string from, string to) =>
            MilestoneElapsed.TryGetValue(from, out var a) && MilestoneElapsed.TryGetValue(to, out var b)
                ? Math.Max(0, b - a)
                : null;
        static string Fmt(double? ms) => ms is { } v ? $"{Math.Round(v):0}" : "-";

        var total = Elapsed(trigger) ?? (Milestones.Count > 0 ? Milestones[^1].ElapsedMs : 0);
        var parts = new List<string>
        {
            $"startup_profile trigger={trigger}",
        };
        if (!string.IsNullOrWhiteSpace(mode)) parts.Add($"mode={mode}");
        if (hidden is { } h) parts.Add($"hidden={h}");
        parts.Add($"total_ms={Fmt(total)}");
        parts.Add($"on_startup_ms={Fmt(Elapsed("App.OnStartup"))}");
        parts.Add($"bundled_scan_ms={Fmt(Span("LoadBundled:Start", "LoadBundled:ScanDone"))}");
        parts.Add($"bundled_inst_ms={Fmt(Span("LoadBundled:ScanDone", "LoadBundled:InstantiateDone"))}");
        parts.Add($"bundled_total_ms={Fmt(Span("LoadBundled:Start", "LoadBundled:Done"))}");
        parts.Add($"di_reg_ms={Fmt(Span("AddRemotePCDiagnosticsHost:Start", "AddRemotePCDiagnosticsHost:Done"))}");
        parts.Add($"di_build_ms={Fmt(Span("AddRemotePCDiagnosticsHost:Done", "BuildServiceProvider:Done"))}");
        parts.Add($"window_init_ms={Fmt(Span("BuildServiceProvider:Done", "InitializeComponent:Done"))}");
        parts.Add($"host_page_ms={Fmt(Span("InitializeComponent:Done", "HostPageAssigned"))}");
        parts.Add($"webview_init_ms={Fmt(Span("BlazorWebViewInitializing", "BlazorWebViewInitialized"))}");
        parts.Add($"relay_ready_ms={Fmt(Span("HostPageAssigned", "ReadyToConnect"))}");
        return string.Join(' ', parts);
    }

    public static void PrintSummary()
    {
        lock (Lock)
        {
            var total = Milestones.Count > 0 ? Milestones[^1].ElapsedMs : 0;
            var lines = new List<string>
            {
                "==================================================",
                $"=== RPCD STARTUP PROFILE SUMMARY: {total:F1} ms ===",
                "=================================================="
            };

            foreach (var (name, elapsedMs, deltaMs) in Milestones)
            {
                lines.Add($"  [+{elapsedMs,7:F1} ms | delta {deltaMs,6:F1} ms] {name}");
            }
            lines.Add("==================================================");

            var summaryText = string.Join(Environment.NewLine, lines);
            Console.WriteLine(summaryText);
            LogAction?.Invoke(summaryText);
        }
    }

    public static IReadOnlyList<(string Name, double ElapsedMs, double DeltaMs)> GetMilestones()
    {
        lock (Lock) return [.. Milestones];
    }
}
