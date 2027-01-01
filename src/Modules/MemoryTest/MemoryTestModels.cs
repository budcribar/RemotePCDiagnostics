using System.Collections.Immutable;
using System.Text.Json.Serialization;

namespace RemotePCDiagnostics.Core.Stress;

[JsonConverter(typeof(JsonStringEnumConverter<MemoryTestOutcome>))]
/// <summary>CouldNotRun = the test never tested memory (too little free memory, helper couldn't start): not a hardware problem.
/// Failed = the helper started but couldn't finish (crashed, overran). Only MemoryErrors means faulty memory.</summary>
public enum MemoryTestOutcome { Passed, MemoryErrors, StoppedByUser, Overheated, Failed, CouldNotRun }

public sealed record MemoryTestOptions
{
    public static readonly ImmutableArray<TimeSpan> DurationChoices = [.. new[] { 1, 2, 5, 10, 20, 30 }.Select(m => TimeSpan.FromMinutes(m))];
    public static TimeSpan MaxDuration => DurationChoices[^1];
    public static TimeSpan DefaultDuration(MemoryTestMode m) => m == MemoryTestMode.Quick ? TimeSpan.FromMinutes(2) : TimeSpan.FromMinutes(10);

    public MemoryTestMode Mode { get; init; } = MemoryTestMode.Quick;
    public TimeSpan Duration { get; init; } = TimeSpan.FromMinutes(2);
    public TimeSpan SampleInterval { get; init; } = TimeSpan.FromSeconds(1);
    /// <summary>Extra time the helper gets past the limit (allocation, finishing a block) before it is killed.</summary>
    public TimeSpan Grace { get; init; } = TimeSpan.FromSeconds(60);
}

public sealed record MemoryTestProgress(
    TimeSpan Elapsed, TimeSpan Duration, long TestBytes, int Pass, double PassFraction, long Errors,
    double? CpuTemperatureC, double? FanRpm, bool SensorsAvailable) : StressProgressBase(Elapsed, Duration);

public sealed record MemoryTestReport(
    MemoryTestOutcome Outcome, MemoryTestMode Mode, long TestBytes, int Passes, long Errors, TimeSpan Ran, double? MaxCpuTemperatureC,
    long AvailableBytes = 0, long TotalBytes = 0, long PlannedBytes = 0, int? HelperExitCode = null, bool LowMemory = false, string? Notice = null) : IStressReport, IThermalSeriesReport
{
    public StressThermalSeries? ThermalSeries { get; init; }
    [JsonIgnore] public RunEnd RunEnd => Outcome == MemoryTestOutcome.StoppedByUser ? RunEnd.Cancelled : RunEnd.Finished;
    [JsonIgnore] public DiagnosticStatus Status => MemoryTestModule.ToStatus(Outcome);
    [JsonIgnore] public bool IsOverheated => Outcome == MemoryTestOutcome.Overheated;
    [JsonIgnore] bool IStressReport.IsCouldNotRun => CouldNotRun;

    /// <summary>True when memory was never (fully) tested for a non-hardware reason: not a memory fault.</summary>
    public bool CouldNotRun => Outcome is MemoryTestOutcome.CouldNotRun or MemoryTestOutcome.Failed;

    /// <summary>"Passed: 6.2 of 15.6 GB tested, 3 passes, no errors": a pass covers only the memory that was free, so it says how much.</summary>
    [JsonIgnore] public string PassedText =>
        TestBytes > 0
            ? (Passes == 1
                ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.MemoryTestPassedOne", TotalBytes > 0 ? StressText.Gb(TestBytes).Replace(" GB", "") + " of " + StressText.Gb(TotalBytes) : StressText.Gb(TestBytes))
                : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.MemoryTestPassedMany", TotalBytes > 0 ? StressText.Gb(TestBytes).Replace(" GB", "") + " of " + StressText.Gb(TotalBytes) : StressText.Gb(TestBytes), Passes))
            : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.StressPassed");

    public string Headline => Outcome switch
    {
        MemoryTestOutcome.Passed => PassedText,
        MemoryTestOutcome.MemoryErrors => "Memory errors found",
        MemoryTestOutcome.StoppedByUser => "Stopped by you",
        MemoryTestOutcome.Overheated => "Stopped: too hot",
        MemoryTestOutcome.CouldNotRun => LowMemory ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.MemoryTest.LowMemHeadline") : "Couldn't run the test",
        _ => "Couldn't finish the test",
    };

    public string Explanation => Outcome switch
    {
        MemoryTestOutcome.Passed => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.MemoryTest.ExplainPassed"),
        MemoryTestOutcome.MemoryErrors => $"{(Errors == 1 ? "One spot" : $"{Errors:N0} spots")} in memory didn't keep the data written to it. Faulty memory can cause crashes and lost work; consider having the memory checked or replaced.",
        MemoryTestOutcome.StoppedByUser => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Stress.StoppedBeforeFinished"),
        MemoryTestOutcome.Overheated => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.MemoryTest.ExplainOverheated"),
        MemoryTestOutcome.CouldNotRun => LowMemory
            ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.MemoryTest.ExplainLowMemory")
            : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.MemoryTest.ExplainCouldNotRun") + (Notice is null ? "" : $" ({Notice})"),
        _ => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.MemoryTest.ExplainFailed"),
    };
}
