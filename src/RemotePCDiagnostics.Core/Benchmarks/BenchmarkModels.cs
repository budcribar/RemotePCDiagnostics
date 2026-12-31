using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RemotePCDiagnostics.Core.Benchmarks;

/// <summary>What each benchmark measures. Chosen for things a client feels, and that the fixes this app makes actually move.</summary>
public enum BenchmarkKind
{
    BootTime, ProgramStart, IdleCpu, Paging, CpuSingle, CpuMulti, DiskLatency, DnsLookup,
    MemoryUsedMb, BackgroundProcesses, DiskFreeGb, EnabledStartupApps, AutoVendorServices, ActiveScheduledTasks, InstalledBloatwareApps,
    Speedometer,
    DeveloperCSharp,
    AiGpuTokens,
    AiNpuTokens,
}

public enum BenchmarkPhase { Before, After }

/// <summary>How a benchmark is shown and judged.</summary>
/// <param name="LowerIsBetter">Times and loads: lower is better. Processor scores: higher is better.</param>
/// <param name="MinRelativeChange">Smallest change (fraction) that counts as real, on top of the measured run-to-run spread.</param>
/// <param name="MinAbsoluteChange">Smallest change in the unit that counts (stops 0.4% → 0.2% CPU reading as "2× better").</param>
/// <param name="Weight">Share in the overall score.</param>
public sealed record BenchmarkInfo(BenchmarkKind Kind, string Title, string ClientMeaning, string Unit, bool LowerIsBetter,
    double MinRelativeChange, double MinAbsoluteChange, double Weight, string Format = "0.#", string BetterWord = "faster", string WorseWord = "slower")
{
    public string Show(double v) => v.ToString(Format, CultureInfo.InvariantCulture) + (Unit.Length > 0 ? " " + Unit : "");
}

public static class Benchmarks
{
    public static IReadOnlyList<BenchmarkInfo> All =>
    [
        new(BenchmarkKind.BootTime, Localization.CoreText.L("Bench.Kind.BootTime.Title"), Localization.CoreText.L("Bench.Kind.BootTime.Meaning"), "s", true, 0.08, 2, 2.0, "0.0"),
        new(BenchmarkKind.ProgramStart, Localization.CoreText.L("Bench.Kind.ProgramStart.Title"), Localization.CoreText.L("Bench.Kind.ProgramStart.Meaning"), "ms", true, 0.08, 15, 2.0, "0"),
        // Memory and process count are the median of several idle samples (see BenchmarkSettings.ResourceSamples). Memory in use drifts by a
        // few hundred MB between restarts on its own, so it needs 5% and 200 MB to count and carries little weight; the process count is an
        // inventory figure ("N fewer"), like start-up apps, and doesn't move the overall score.
        new(BenchmarkKind.MemoryUsedMb, Localization.CoreText.L("Bench.Kind.MemoryUsedMb.Title"), Localization.CoreText.L("Bench.Kind.MemoryUsedMb.Meaning"), "MB", true, 0.05, 200, 0.5, "0", "less", "more"),
        new(BenchmarkKind.BackgroundProcesses, Localization.CoreText.L("Bench.Kind.BackgroundProcesses.Title"), Localization.CoreText.L("Bench.Kind.BackgroundProcesses.Meaning"), Localization.CoreText.L("Bench.Unit.Processes"), true, 0.03, 5, 0.0, "0", "fewer", "more"),
        new(BenchmarkKind.DiskFreeGb, Localization.CoreText.L("Bench.Kind.DiskFreeGb.Title"), Localization.CoreText.L("Bench.Kind.DiskFreeGb.Meaning"), "GB", false, 0.005, 0.2, 0.0, "0.0", "more", "less"),
        new(BenchmarkKind.IdleCpu, Localization.CoreText.L("Bench.Kind.IdleCpu.Title"), Localization.CoreText.L("Bench.Kind.IdleCpu.Meaning"), "%", true, 0.15, 1.5, 1.0, "0.0", "lower", "higher"),
        new(BenchmarkKind.Paging, Localization.CoreText.L("Bench.Kind.Paging.Title"), Localization.CoreText.L("Bench.Kind.Paging.Meaning"), Localization.CoreText.L("Bench.Unit.PagesPerSec"), true, 0.20, 20, 1.0, "0", "less", "more"),
        new(BenchmarkKind.CpuSingle, Localization.CoreText.L("Bench.Kind.CpuSingle.Title"), Localization.CoreText.L("Bench.Kind.CpuSingle.Meaning"), Localization.CoreText.L("Bench.Unit.Points"), false, 0.05, 0, 1.0, "0"),
        new(BenchmarkKind.CpuMulti, Localization.CoreText.L("Bench.Kind.CpuMulti.Title"), Localization.CoreText.L("Bench.Kind.CpuMulti.Meaning"), Localization.CoreText.L("Bench.Unit.Points"), false, 0.05, 0, 1.5, "0"),
        new(BenchmarkKind.DiskLatency, Localization.CoreText.L("Bench.Kind.DiskLatency.Title"), Localization.CoreText.L("Bench.Kind.DiskLatency.Meaning"), "ms", true, 0.10, 0.02, 1.5, "0.00"),
        new(BenchmarkKind.DnsLookup, Localization.CoreText.L("Bench.Kind.DnsLookup.Title"), Localization.CoreText.L("Bench.Kind.DnsLookup.Meaning"), "ms", true, 0.15, 5, 0.5, "0"),
        new(BenchmarkKind.Speedometer, Localization.CoreText.L("Bench.Kind.Speedometer.Title"), Localization.CoreText.L("Bench.Kind.Speedometer.Meaning"), Localization.CoreText.L("Bench.Unit.Score"), false, 0.05, 0.3, 1.5, "0.0"),
        new(BenchmarkKind.EnabledStartupApps, Localization.CoreText.L("Bench.Kind.EnabledStartupApps.Title"), Localization.CoreText.L("Bench.Kind.EnabledStartupApps.Meaning"), Localization.CoreText.L("Bench.Unit.Apps"), true, 0.01, 1, 0.0, "0", "fewer", "more"),
        new(BenchmarkKind.AutoVendorServices, Localization.CoreText.L("Bench.Kind.AutoVendorServices.Title"), Localization.CoreText.L("Bench.Kind.AutoVendorServices.Meaning"), Localization.CoreText.L("Bench.Unit.Services"), true, 0.01, 1, 0.0, "0", "fewer", "more"),
        new(BenchmarkKind.ActiveScheduledTasks, Localization.CoreText.L("Bench.Kind.ActiveScheduledTasks.Title"), Localization.CoreText.L("Bench.Kind.ActiveScheduledTasks.Meaning"), Localization.CoreText.L("Bench.Unit.Tasks"), true, 0.01, 1, 0.0, "0", "fewer", "more"),
        new(BenchmarkKind.InstalledBloatwareApps, Localization.CoreText.L("Bench.Kind.InstalledBloatwareApps.Title"), Localization.CoreText.L("Bench.Kind.InstalledBloatwareApps.Meaning"), Localization.CoreText.L("Bench.Unit.Apps"), true, 0.01, 1, 0.0, "0", "fewer", "more"),
        // Developer clean-build benchmarks: off by default, zero weight in the overall before/after score, hidden when the toolchain is absent.
        new(BenchmarkKind.DeveloperCSharp, Localization.CoreText.L("Bench.Kind.DeveloperCSharp.Title"), Localization.CoreText.L("Bench.Kind.DeveloperCSharp.Meaning"), "s", true, 0.08, 0.5, 0.0, "0.0"),
        // Synthetic LLM tokens/sec benchmarks (GPU & NPU via Windows ML): opt-in, zero weight in the before/after score and in Admin's overall score (not every PC has an NPU), ranked on their own.
        new(BenchmarkKind.AiGpuTokens, Localization.CoreText.L("Bench.Kind.AiGpuTokens.Title"), Localization.CoreText.L("Bench.Kind.AiGpuTokens.Meaning"), "tok/s", false, 0.05, 1.0, 0.0, "0.0"),
        new(BenchmarkKind.AiNpuTokens, Localization.CoreText.L("Bench.Kind.AiNpuTokens.Title"), Localization.CoreText.L("Bench.Kind.AiNpuTokens.Meaning"), "tok/s", false, 0.05, 1.0, 0.0, "0.0"),
    ];

    /// <summary>Read several times over the idle sampling window (they wander from second to second).</summary>
    public static readonly IReadOnlyList<BenchmarkKind> IdleResourceKinds = [BenchmarkKind.MemoryUsedMb, BenchmarkKind.BackgroundProcesses];

    /// <summary>Read once (they only change when something is installed, removed or switched off).</summary>
    public static readonly IReadOnlyList<BenchmarkKind> ResourceSnapshotKinds =
    [
        BenchmarkKind.DiskFreeGb, BenchmarkKind.EnabledStartupApps, BenchmarkKind.AutoVendorServices, BenchmarkKind.ActiveScheduledTasks, BenchmarkKind.InstalledBloatwareApps,
    ];

    /// <summary>Optional developer clean-build benchmarks (off by default, zero weight in overall before/after score).</summary>
    public static readonly IReadOnlyList<BenchmarkKind> DeveloperKinds = [BenchmarkKind.DeveloperCSharp];

    public static bool IsDeveloperKind(BenchmarkKind k) => DeveloperKinds.Contains(k);

    /// <summary>Optional AI LLM tokens/sec benchmarks (GPU and NPU via Windows ML; off by default, also in a tune-up).</summary>
    public static readonly IReadOnlyList<BenchmarkKind> AiKinds = [BenchmarkKind.AiGpuTokens, BenchmarkKind.AiNpuTokens];

    public static bool IsAiKind(BenchmarkKind k) => AiKinds.Contains(k);

    /// <summary>Kinds enabled by default on a fresh Benchmark screen (excludes optional developer builds and AI token benchmarks).</summary>
    public static readonly IReadOnlyList<BenchmarkKind> DefaultEnabled =
        Enum.GetValues<BenchmarkKind>().Where(k => !IsDeveloperKind(k) && !IsAiKind(k)).ToList();

    public static DeveloperLanguage? LanguageFor(BenchmarkKind k) => k switch
    {
        BenchmarkKind.DeveloperCSharp => DeveloperLanguage.CSharp,
        _ => null,
    };

    public static BenchmarkInfo Info(BenchmarkKind k) => All.First(i => i.Kind == k);
}

/// <summary>Which benchmarks run and how. Saved with the results so before/after use the same settings.</summary>
public sealed record BenchmarkSettings
{
    public IReadOnlyList<BenchmarkKind> Enabled { get; init; } = [.. Benchmarks.DefaultEnabled];
    /// <summary>Runs per benchmark; the middle value is used.</summary>
    public int Runs { get; init; } = 3;
    /// <summary>Restart the PC before the "after" benchmark (needed to measure start-up time).</summary>
    public bool RestartBeforeAfter { get; init; } = true;
    public TimeSpan IdleSample { get; init; } = TimeSpan.FromSeconds(30);
    public TimeSpan CpuSingleRun { get; init; } = TimeSpan.FromSeconds(4);
    public TimeSpan CpuMultiRun { get; init; } = TimeSpan.FromSeconds(8);
    public TimeSpan DiskRun { get; init; } = TimeSpan.FromSeconds(12);
    /// <summary>Per-phase (prefill / decode) measurement budget for the synthetic LLM GPU &amp; NPU tokens/sec benchmarks.</summary>
    public TimeSpan AiTokensPhaseBudget { get; init; } = TimeSpan.FromSeconds(3);
    /// <summary>Per-pass timeout for Speedometer 3 (which runs 10 internal iterations in ~60–90 s).</summary>
    public TimeSpan SpeedometerTimeout { get; init; } = TimeSpan.FromMinutes(3);
    /// <summary>Memory in use and the background-process count are read this many times, <see cref="ResourceSampleInterval"/> apart (median used).</summary>
    public int ResourceSamples { get; init; } = 5;
    public TimeSpan ResourceSampleInterval { get; init; } = TimeSpan.FromSeconds(5);
    /// <summary>After a restart, wait this long before benchmarking so start-up work has settled.</summary>
    public TimeSpan SettleAfterRestart { get; init; } = TimeSpan.FromMinutes(3);

    /// <summary>Time spent between the first and last idle resource sample.</summary>
    public double ResourceSampleSeconds => Math.Max(0, ResourceSamples - 1) * ResourceSampleInterval.TotalSeconds;

    public static readonly int[] RunChoices = [1, 3, 5];
    public bool IsEnabled(BenchmarkKind k) => Enabled.Contains(k);
    public bool HasDeveloperKindEnabled => Enabled.Any(Benchmarks.IsDeveloperKind);

    /// <summary>Rough length of one pass (seconds), shown before starting.</summary>
    public int EstimatedSeconds()
    {
        double s = 0;
        if (IsEnabled(BenchmarkKind.IdleCpu) || IsEnabled(BenchmarkKind.Paging)) s += IdleSample.TotalSeconds;
        if (Benchmarks.IdleResourceKinds.Any(IsEnabled)) s += ResourceSampleSeconds;
        if (IsEnabled(BenchmarkKind.ProgramStart)) s += Runs * BuiltInPrograms.All.Count * 1.5;
        if (IsEnabled(BenchmarkKind.CpuSingle)) s += Runs * CpuSingleRun.TotalSeconds;
        if (IsEnabled(BenchmarkKind.CpuMulti)) s += Runs * CpuMultiRun.TotalSeconds;
        if (IsEnabled(BenchmarkKind.DiskLatency)) s += Runs * DiskRun.TotalSeconds;
        if (IsEnabled(BenchmarkKind.DnsLookup)) s += Runs * 3;
        if (IsEnabled(BenchmarkKind.Speedometer)) s += 65;
        if (IsEnabled(BenchmarkKind.DeveloperCSharp)) s += 240;
        if (IsEnabled(BenchmarkKind.AiGpuTokens)) s += (AiTokensPhaseBudget.TotalSeconds * 2) + 2;
        if (IsEnabled(BenchmarkKind.AiNpuTokens)) s += (AiTokensPhaseBudget.TotalSeconds * 2) + 5;
        return (int)Math.Ceiling(s);
    }

    /// <summary>Active goal preset (<c>"browsing"</c>, <c>"build"</c>, <c>"tuneup"</c>, or null for custom).</summary>
    public string? Goal { get; init; }

    /// <summary>Optional pinned .NET SDK major version (10 or 11) for the After pass of a Build speed experiment.</summary>
    public int? TargetDotNetSdkMajor { get; init; }

    /// <summary>Optional root folder/drive (e.g. an existing Dev Drive <c>D:\</c>) where the C# clean build benchmark runs.</summary>
    public string? BuildWorkRoot { get; init; }

    /// <summary>Optional path to a user-selected <c>.sln</c>, <c>.slnx</c>, or <c>.csproj</c> to benchmark instead of the built-in pinned project.</summary>
    public string? CustomSolutionPath { get; init; }
}

/// <summary>Goal presets over the existing <see cref="BenchmarkSettings.Enabled"/> list (never a separate run path).</summary>
public static class BenchmarkGoals
{
    public const string Browsing = "browsing";
    public const string Build = "build";
    public const string TuneUp = "tuneup";

    public static string? Normalize(string? goal) => goal?.Trim().ToLowerInvariant() switch
    {
        Browsing => Browsing,
        Build => Build,
        TuneUp => TuneUp,
        _ => null,
    };

    public static string DisplayName(string? goal) => Normalize(goal) switch
    {
        Browsing => Localization.CoreText.L("Bench.Goal.Browsing"),
        Build => Localization.CoreText.L("Bench.Goal.Build"),
        TuneUp => Localization.CoreText.L("Bench.Goal.TuneUp"),
        _ => Localization.CoreText.L("Bench.Goal.Custom"),
    };

    /// <summary>True only when a supported developer build environment exists on this PC.</summary>
    public static bool IsGoalAvailable(string goal, IEnumerable<BenchmarkKind> available)
    {
        var set = available.ToHashSet();
        return Normalize(goal) switch
        {
            Build => set.Contains(BenchmarkKind.DeveloperCSharp),
            Browsing => set.Contains(BenchmarkKind.DnsLookup) || set.Contains(BenchmarkKind.Speedometer),
            TuneUp => set.Count > 0,
            _ => false,
        };
    }

    public static IReadOnlyList<BenchmarkKind> KindsFor(string goal, IEnumerable<BenchmarkKind> available)
    {
        var avail = available.ToList();
        return Normalize(goal) switch
        {
            Browsing => avail.Where(k => k is BenchmarkKind.DnsLookup or BenchmarkKind.Speedometer).ToList(),
            Build => avail.Contains(BenchmarkKind.DeveloperCSharp)
                ? avail.Where(k => k is BenchmarkKind.DeveloperCSharp or BenchmarkKind.DiskLatency).ToList()
                : [],
            // The AI tests are opt-in: a tune-up runs them only when someone ticks them.
            TuneUp => avail.Where(k => !Benchmarks.IsAiKind(k)).ToList(),
            _ => avail,
        };
    }
}

/// <summary>A Windows program used for "program start time" (only programs that ship with Windows).</summary>
/// <param name="HasWindow">True: timed until its window is ready for input; false: console program timed until it exits.</param>
public sealed record BuiltInProgram(string Name, string FileName, IReadOnlyList<string> Arguments, bool HasWindow);

public static class BuiltInPrograms
{
    public static readonly IReadOnlyList<BuiltInProgram> All =
    [
        new("Command Prompt", "cmd.exe", ["/c", "exit"], false),
        new("Windows PowerShell", @"WindowsPowerShell\v1.0\powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", "exit"], false),
        new("Character Map", "charmap.exe", [], true),
    ];
}

/// <summary>One benchmark's runs. The median is the result; the spread tells how noisy it was.</summary>
/// <param name="Detail">Extra breakdown shown with the comparison (start-up: time until the desktop + settling after sign-in).</param>
/// <param name="RunIdentity">Structured browser/version/launch-mode identity for Speedometer 3 comparisons.</param>
/// <param name="DeveloperBuild">Structured developer clean-build telemetry (cold/warm medians, restore, AV cost, band).</param>
/// <param name="AiIdentity">Provider, precision and chip of an AI tokens/sec result, so unlike runs aren't compared.</param>
/// <param name="TestVersion">How the test measured (processor tests: <see cref="BenchmarkRunner.CpuTestVersion"/>); results of different versions aren't compared. Null: before versions.</param>
/// <param name="Unreliable">The result can't be right (and measuring again didn't help), so it isn't compared, counted or uploaded.</param>
public sealed record BenchmarkMeasurement(BenchmarkKind Kind, IReadOnlyList<double> Samples, string? Note = null, string? Detail = null,
    SpeedometerRunIdentity? RunIdentity = null, DeveloperBuildResult? DeveloperBuild = null,
    AiTokensRunIdentity? AiIdentity = null, double? Margin = null, int? TestVersion = null, bool Unreliable = false)
{
    public double? Median
    {
        get
        {
            if (Samples.Count == 0) return null;
            var s = Samples.OrderBy(x => x).ToList();
            return s.Count % 2 == 1 ? s[s.Count / 2] : (s[s.Count / 2 - 1] + s[s.Count / 2]) / 2;
        }
    }

    /// <summary>
    /// Relative spread around the median. With 5+ samples, trims the single lowest and single highest outlier
    /// so one transient OS/Defender spike does not falsely mark a repeatable benchmark as noisy.
    /// </summary>
    public double Spread
    {
        get
        {
            if (Samples.Count < 2 || Median is not > 0) return 0;
            if (Samples.Count >= 5)
            {
                var s = Samples.OrderBy(x => x).ToList();
                return (s[^2] - s[1]) / Median!.Value;
            }
            return (Samples.Max() - Samples.Min()) / Median!.Value;
        }
    }
}

/// <summary>Conditions that change results a lot; compared between before and after.</summary>
public sealed record BenchmarkConditions(
    bool? OnBattery,
    double? CpuTemperatureC,
    string? PowerPlan = null,
    string? PowerMode = null,
    int? PerformanceLimitPercent = null,
    string? PerformanceLimitPowerSource = null,
    int? AcMaxProcessorStatePercent = null,
    bool? DischargingOnAc = null)
{
    public const int PerformanceLimitCautionThreshold = 90;

    /// <summary>Human-readable cautions for this run's conditions, using the same labels on RPCD and Admin.</summary>
    public IReadOnlyList<string> FormatCautions()
    {
        var list = new List<string>();
        if (PerformanceLimitPercent is > 0 and < PerformanceLimitCautionThreshold)
        {
            var src = PerformanceLimitPowerSource?.Trim().ToLowerInvariant();
            list.Add(src switch
            {
                "ac" => Localization.CoreText.L("Bench.CautionLimitAc", PerformanceLimitPercent),
                "battery" => Localization.CoreText.L("Bench.CautionLimitBattery", PerformanceLimitPercent),
                _ => Localization.CoreText.L("Bench.CautionLimitGeneric", PerformanceLimitPercent),
            });
        }
        if (DischargingOnAc == true)
            list.Add(Localization.CoreText.L("Bench.CautionDischargingOnAc"));
        if (AcMaxProcessorStatePercent is >= 0 and < 100)
            list.Add(Localization.CoreText.L("Bench.CautionAcMaxCpu", AcMaxProcessorStatePercent));
        return list;
    }
}

/// <summary>Maps Windows 10/11 power mode overlay GUIDs (from <c>PowerGetEffectiveOverlayScheme</c>) to readable labels.</summary>
public static class PowerModeNames
{
    public static readonly Guid BestPowerEfficiencyGuid = new("961cc777-2547-4f9d-8174-7d86181b8a7a");
    public static readonly Guid BalancedPlanGuid = new("381b4222-f694-41f0-9685-ff5bb260df2e");
    public static readonly Guid BestPerformanceGuid = new("ded574b5-45a0-4f42-8737-46345c09c238");

    public static string? FromOverlayGuid(Guid overlayGuid, bool energySaver = false)
    {
        if (energySaver) return "Energy Saver";
        if (overlayGuid == BestPowerEfficiencyGuid) return "Best power efficiency";
        if (overlayGuid == BestPerformanceGuid) return "Best performance";
        if (overlayGuid == Guid.Empty || overlayGuid == BalancedPlanGuid) return "Balanced";
        return null;
    }
}

public sealed record BenchmarkRun(
    BenchmarkPhase Phase,
    DateTimeOffset TimeUtc,
    BenchmarkConditions Conditions,
    IReadOnlyList<BenchmarkMeasurement> Measurements,
    bool Completed = true,
    string? Goal = null,
    IReadOnlyList<BenchmarkKind>? EnabledKinds = null)
{
    public BenchmarkMeasurement? Get(BenchmarkKind k) => Measurements.FirstOrDefault(m => m.Kind == k);
}

/// <summary>A named baseline snapshot saved by the user so it can be reloaded and compared against later.</summary>
public sealed record SavedBenchmarkBaseline(
    string Id,
    string Name,
    DateTimeOffset SavedUtc,
    BenchmarkRun Run);

/// <summary>Everything kept between app restarts (so a "before" survives the restart for the "after").</summary>
/// <param name="RunBeforeOnStartup">"Restart, then run before benchmark" was asked: run the before benchmark once the app is back.</param>
/// <param name="RestoreEnabled">The saved test list while a list chosen for one pass is in use; put back when that pass ends.</param>
/// <param name="RestartRequestedUtc">When that restart was asked for: the before benchmark counts only start-ups after it.</param>
public sealed record BenchmarkState(BenchmarkSettings Settings, BenchmarkRun? Before = null, BenchmarkRun? After = null, bool RunAfterOnStartup = false,
    bool RunBeforeOnStartup = false, DateTimeOffset? RestartRequestedUtc = null,
    IReadOnlyList<SavedBenchmarkBaseline>? SavedBaselines = null, string? ActiveBaselineId = null, IReadOnlyList<BenchmarkKind>? RestoreEnabled = null)
{
    public IReadOnlyList<SavedBenchmarkBaseline> Baselines => SavedBaselines ?? [];

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
    public string ToJson() => JsonSerializer.Serialize(this, Json);
    public static BenchmarkState? FromJson(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            return JsonSerializer.Deserialize<BenchmarkState>(json, Json);
        }
        catch (JsonException) { return null; }
    }
}

public interface IBenchmarkStore
{
    BenchmarkState? Load();
    void Save(BenchmarkState state);
}

/// <summary>JSON file in the protected state folder (%ProgramData%\RemotePCDiagnostics\state; see <see cref="ProtectedState"/>).</summary>
public sealed class FileBenchmarkStore(string path, ILogger? log = null) : IBenchmarkStore
{
    public static string DefaultPath() =>
        ProtectedState.PathFor(ProtectedState.BenchmarksFile);

    public BenchmarkState? Load()
    {
        try { return File.Exists(path) ? BenchmarkState.FromJson(File.ReadAllText(path)) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { log.Warn($"Benchmark state read failed: {ex.Message}"); return null; }
    }

    public void Save(BenchmarkState state)
    {
        try
        {
            AtomicFile.WriteAllText(path, state.ToJson(), createDirectory: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { log.Warn($"Benchmark state write failed: {ex.Message}"); }
    }
}

public enum BenchmarkVerdict { Better, Worse, NoChange, NotMeasured, Uncertain }

public sealed record BenchmarkDelta(BenchmarkInfo Info, double? Before, double? After, BenchmarkVerdict Verdict, double? ImprovementPercent, string? Note)
{
    public double? AbsoluteChange => Before is { } b && After is { } a ? (Info.LowerIsBetter ? b - a : a - b) : null;

    private static string LocalizeWord(string word) => word switch
    {
        "faster" => Localization.CoreText.L("Bench.Word.Faster"),
        "slower" => Localization.CoreText.L("Bench.Word.Slower"),
        "shorter" => Localization.CoreText.L("Bench.Word.Shorter"),
        "longer" => Localization.CoreText.L("Bench.Word.Longer"),
        "less" => Localization.CoreText.L("Bench.Word.Less"),
        "more" => Localization.CoreText.L("Bench.Word.More"),
        "fewer" => Localization.CoreText.L("Bench.Word.Fewer"),
        "lower" => Localization.CoreText.L("Bench.Word.Lower"),
        "higher" => Localization.CoreText.L("Bench.Word.Higher"),
        _ => word,
    };

    public string ChangeSummary => Verdict switch
    {
        BenchmarkVerdict.NotMeasured => Localization.CoreText.L("Bench.DeltaNotCompared"),
        BenchmarkVerdict.NoChange => Localization.CoreText.L("Bench.DeltaNoRealChange"),
        BenchmarkVerdict.Uncertain => Localization.CoreText.L("Bench.DeltaUncertain",
            Math.Abs(ImprovementPercent!.Value).ToString("0", CultureInfo.InvariantCulture),
            LocalizeWord(Info.Kind == BenchmarkKind.BootTime ? (ImprovementPercent > 0 ? "shorter" : "longer") : ImprovementPercent > 0 ? Info.BetterWord : Info.WorseWord)),
        _ when Info.Kind == BenchmarkKind.DiskFreeGb && AbsoluteChange is { } gb =>
            Localization.CoreText.L(Verdict == BenchmarkVerdict.Better ? "Bench.DeltaDiskFreed" : "Bench.DeltaDiskUsed",
                Math.Abs(gb).ToString("0.0", CultureInfo.InvariantCulture)),
        _ when Info.Kind == BenchmarkKind.MemoryUsedMb && AbsoluteChange is { } mb =>
            Localization.CoreText.L(Verdict == BenchmarkVerdict.Better ? "Bench.DeltaMemFreed" : "Bench.DeltaMemMore",
                Math.Abs(mb).ToString("0", CultureInfo.InvariantCulture),
                Math.Abs(ImprovementPercent!.Value).ToString("0", CultureInfo.InvariantCulture),
                LocalizeWord(Verdict == BenchmarkVerdict.Better ? Info.BetterWord : Info.WorseWord)),
        // Inventory counts read "9 fewer". The other tests without a weight (C# build, AI tokens/sec) are speeds, so they read as a percent.
        _ when Info.Weight == 0 && !Benchmarks.IsDeveloperKind(Info.Kind) && !Benchmarks.IsAiKind(Info.Kind) && AbsoluteChange is { } n =>
            Localization.CoreText.L("Bench.DeltaCount",
                Math.Abs(n).ToString("0", CultureInfo.InvariantCulture),
                LocalizeWord(Verdict == BenchmarkVerdict.Better ? Info.BetterWord : Info.WorseWord)),
        _ => Localization.CoreText.L("Bench.DeltaPercent",
            Math.Abs(ImprovementPercent!.Value).ToString("0", CultureInfo.InvariantCulture),
            LocalizeWord(Verdict == BenchmarkVerdict.Better ? Info.BetterWord : Info.WorseWord)),
    };

    /// <summary>Plain-language line for the client, e.g. "Start-up time: 41.2 s → 29.8 s (28% faster)".</summary>
    public string Sentence => Verdict switch
    {
        BenchmarkVerdict.NotMeasured => Note is null
            ? Localization.CoreText.L("Bench.SentenceNotMeasured", Info.Title)
            : Localization.CoreText.L("Bench.SentenceNotMeasuredWithNote", Info.Title, Note),
        BenchmarkVerdict.NoChange => Localization.CoreText.L("Bench.SentenceNoChange", Info.Title, Info.Show(Before!.Value), Info.Show(After!.Value)),
        _ => $"{Info.Title}: {Info.Show(Before!.Value)} → {Info.Show(After!.Value)} ({ChangeSummary})",
    };
}

/// <summary>Before/after comparison with noise-aware verdicts and one overall number.</summary>
public sealed record BenchmarkComparison(IReadOnlyList<BenchmarkDelta> Deltas, double? OverallPercent, IReadOnlyList<string> Warnings)
{
    /// <summary>Each metric's ratio is capped so one dramatic number can't carry the overall score.</summary>
    public const double MaxRatio = 2.0, MinRatio = 0.5;

    /// <summary>From this share of the scored weight on, tests with unreliable results leave too little for an overall number.</summary>
    public const double MaxUnreliableShare = 0.20;
    /// <summary>Runs of one test this far apart (relative to their median) don't count toward the overall number.</summary>
    public const double MaxTrustedSpread = 0.50;
    /// <summary>The same processor under the same conditions doesn't get this many times faster or slower.</summary>
    public const double MaxCpuChange = 3.0;

    /// <summary>True when <see cref="OverallPercent"/> is left out because too many of the tests gave unreliable results.</summary>
    public bool OverallUnreliable { get; init; }

    public string OverallText => OverallUnreliable ? Localization.CoreText.L("Bench.OverallUnreliable") : TextFor(OverallPercent);

    /// <summary>A processor result that can't be a real change: marked by the run itself, or many times off with nothing in the conditions to explain it.</summary>
    private static bool IsImplausible(BenchmarkInfo info, BenchmarkMeasurement b, BenchmarkMeasurement a, BenchmarkRun? before, BenchmarkRun? after)
    {
        if (b.Unreliable || a.Unreliable) return true;
        if (info.Kind is not (BenchmarkKind.CpuSingle or BenchmarkKind.CpuMulti)) return false;
        if (b.Median is not > 0 || a.Median is not > 0) return true;
        var (bc, ac) = (before!.Conditions, after!.Conditions);
        var sameConditions = bc.OnBattery == ac.OnBattery && bc.PowerPlan == ac.PowerPlan && bc.PowerMode == ac.PowerMode
            && bc.PerformanceLimitPercent == ac.PerformanceLimitPercent && bc.AcMaxProcessorStatePercent == ac.AcMaxProcessorStatePercent;
        var ratio = a.Median.Value / b.Median.Value;
        return sameConditions && (ratio > MaxCpuChange || ratio < 1 / MaxCpuChange);
    }

    /// <summary>"Overall about 9% faster" for an overall change in percent (above 0 is faster).</summary>
    public static string TextFor(double? overallPercent) => overallPercent switch
    {
        null => Localization.CoreText.L("Bench.OverallNotEnough"),
        >= 2 and var p => Localization.CoreText.L("Bench.OverallFaster", p.ToString("0", CultureInfo.InvariantCulture)),
        <= -2 and var p => Localization.CoreText.L("Bench.OverallSlower", (-p).ToString("0", CultureInfo.InvariantCulture)),
        _ => Localization.CoreText.L("Bench.OverallSame"),
    };

    /// <summary>Why a change isn't trusted yet; a side with one measurement has no range, so it says so instead of "0%".</summary>
    public static string UncertainNote(BenchmarkMeasurement before, BenchmarkMeasurement after)
    {
        static string Range(bool isBefore, BenchmarkMeasurement m) =>
            m.Samples.Count < 2
                ? Localization.CoreText.L(isBefore ? "Bench.UncertainOneBefore" : "Bench.UncertainOneAfter")
                : Localization.CoreText.L(isBefore ? "Bench.UncertainVariedBefore" : "Bench.UncertainVariedAfter",
                    Math.Round(m.Spread * 100).ToString("0", CultureInfo.InvariantCulture));
        return Localization.CoreText.L("Bench.UncertainNote", Range(true, before), Range(false, after));
    }

    public static BenchmarkComparison Build(BenchmarkRun? before, BenchmarkRun? after)
    {
        var deltas = new List<BenchmarkDelta>();
        var noisyTests = new List<string>();
        var isBuildGoal = string.Equals(before?.Goal, BenchmarkGoals.Build, StringComparison.OrdinalIgnoreCase)
            || string.Equals(after?.Goal, BenchmarkGoals.Build, StringComparison.OrdinalIgnoreCase);
        var implausibleTests = new List<string>();
        double logSum = 0, weightSum = 0, unreliableWeight = 0;
        foreach (var info in Benchmarks.All)
        {
            var b = before?.Get(info.Kind);
            var a = after?.Get(info.Kind);
            if (b?.Median is not { } bv || a?.Median is not { } av)
            {
                if (b is not null || a is not null)
                    deltas.Add(new(info, b?.Median, a?.Median, BenchmarkVerdict.NotMeasured, null, a?.Note ?? b?.Note ?? (b is null ? Localization.CoreText.L("Bench.NoBeforeResult") : Localization.CoreText.L("Bench.NoAfterResult"))));
                continue;
            }
            if (b.RunIdentity is { } bi && a.RunIdentity is { } ai && !bi.IsComparableTo(ai))
            {
                deltas.Add(new(info, bv, av, BenchmarkVerdict.NotMeasured, null, SpeedometerRunIdentity.MismatchReason(bi, ai)));
                continue;
            }
            if (b.AiIdentity is { } bAi && a.AiIdentity is { } aAi && AiTokensRunIdentity.MismatchReason(bAi, aAi) is { } aiMismatch)
            {
                deltas.Add(new(info, bv, av, BenchmarkVerdict.NotMeasured, null, aiMismatch));
                continue;
            }
            if (b.TestVersion != a.TestVersion)
            {
                deltas.Add(new(info, bv, av, BenchmarkVerdict.NotMeasured, null, Localization.CoreText.L("Bench.TestChanged")));
                continue;
            }
            if (IsImplausible(info, b, a, before, after))
            {
                deltas.Add(new(info, bv, av, BenchmarkVerdict.NotMeasured, null, Localization.CoreText.L("Bench.ImplausibleNote")));
                implausibleTests.Add(info.Title);
                unreliableWeight += info.Weight;
                continue;
            }
            var diff = info.LowerIsBetter ? bv - av : av - bv;           // > 0 means better
            var basis = Math.Max(Math.Abs(bv), 1e-9);
            var rel = diff / basis;
            var bNoise = Math.Max(b.Spread, b.Margin is > 0 and var bm ? bm / basis : 0);
            var aNoise = Math.Max(a.Spread, a.Margin is > 0 and var am ? am / Math.Max(Math.Abs(av), 1e-9) : 0);
            var maxSpread = Math.Max(b.Spread, a.Spread);
            var noise = Math.Max(info.MinRelativeChange, Math.Max(bNoise, aNoise));
            var small = Math.Abs(diff) < info.MinAbsoluteChange || Math.Abs(rel) < info.MinRelativeChange;
            var verdict = small ? BenchmarkVerdict.NoChange
                : Math.Abs(rel) < noise ? BenchmarkVerdict.Uncertain
                : diff > 0 ? BenchmarkVerdict.Better : BenchmarkVerdict.Worse;
            // Improvement as "x% faster/less": for lower-is-better, relative to before (time saved).
            double pct = rel * 100;
            var note = verdict == BenchmarkVerdict.Uncertain ? UncertainNote(b, a) : null;
            if (b.Detail is not null || a.Detail is not null)
                note = (note is null ? "" : note + " ") + Localization.CoreText.L("Bench.DetailBeforeAfter",
                    b.Detail ?? Localization.CoreText.L("Bench.NoBreakdown"),
                    a.Detail ?? Localization.CoreText.L("Bench.NoBreakdown"));
            deltas.Add(new(info, bv, av, verdict, pct, note));

            var effectiveWeight = info.Kind == BenchmarkKind.DeveloperCSharp && isBuildGoal ? 2.0 : info.Weight;
            if (effectiveWeight > 0 && maxSpread >= 0.50)
                noisyTests.Add($"{info.Title} ({Math.Round(maxSpread * 100).ToString("0", CultureInfo.InvariantCulture)}%)");

            // Listed in the warning, but runs this far apart don't move the overall number either way.
            if (maxSpread >= MaxTrustedSpread)
            {
                unreliableWeight += effectiveWeight;
                continue;
            }
            var ratio = verdict is BenchmarkVerdict.NoChange or BenchmarkVerdict.Uncertain ? 1.0
                : info.LowerIsBetter ? (av <= 0 ? MaxRatio : bv / av) : (bv <= 0 ? MaxRatio : av / bv);
            ratio = Math.Clamp(ratio, MinRatio, MaxRatio);
            logSum += effectiveWeight * Math.Log(ratio);
            weightSum += effectiveWeight;
        }
        var tooUnreliable = unreliableWeight > 0 && unreliableWeight >= MaxUnreliableShare * (weightSum + unreliableWeight);
        double? overall = weightSum > 0 && !tooUnreliable ? (Math.Exp(logSum / weightSum) - 1) * 100 : null;

        var warnings = new List<string>();
        if (noisyTests.Count > 0)
            warnings.Add(Localization.CoreText.L("Bench.WarnHighVariance", string.Join(", ", noisyTests)));
        if (before?.Conditions is { } bc && after?.Conditions is { } ac)
        {
            if (bc.OnBattery is { } bb && ac.OnBattery is { } ab && bb != ab)
                warnings.Add(Localization.CoreText.L("Bench.WarnPowerSourceChanged",
                    bb ? Localization.CoreText.L("Bench.PowerOnBattery") : Localization.CoreText.L("Bench.PowerPluggedIn"),
                    ab ? Localization.CoreText.L("Bench.PowerOnBattery") : Localization.CoreText.L("Bench.PowerPluggedIn")));
            if (bc.CpuTemperatureC is { } bt && ac.CpuTemperatureC is { } at && Math.Abs(bt - at) >= 10)
                warnings.Add(Localization.CoreText.L("Bench.WarnCpuTemp", bt.ToString("0", CultureInfo.InvariantCulture), at.ToString("0", CultureInfo.InvariantCulture)));
            if (bc.PowerPlan is { Length: > 0 } bp && ac.PowerPlan is { Length: > 0 } ap && bp != ap)
                warnings.Add(Localization.CoreText.L("Bench.WarnPowerPlan", bp, ap));
            if (bc.PowerMode is { Length: > 0 } bm && ac.PowerMode is { Length: > 0 } am && !string.Equals(bm, am, StringComparison.OrdinalIgnoreCase))
                warnings.Add(Localization.CoreText.L("Bench.WarnPowerMode", bm, am));
        }
        if (deltas.Any(d => d.Info.Kind == BenchmarkKind.ProgramStart && d.Verdict == BenchmarkVerdict.Better))
            warnings.Add(Localization.CoreText.L("Bench.WarnAppsClosed"));
        if (implausibleTests.Count > 0)
            warnings.Add(Localization.CoreText.L("Bench.WarnImplausible", string.Join(", ", implausibleTests)));
        return new(deltas, overall, warnings) { OverallUnreliable = tooUnreliable };
    }
}
