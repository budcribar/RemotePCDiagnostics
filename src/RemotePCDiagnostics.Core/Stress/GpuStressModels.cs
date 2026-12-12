using System.Collections.Immutable;
using System.Text.Json.Serialization;

namespace RemotePCDiagnostics.Core.Stress;

[JsonConverter(typeof(JsonStringEnumConverter<GpuStressOutcome>))]
public enum GpuStressOutcome { Passed, ErrorsFound, DriverReset, NoGpu, SoftwareOnly, StoppedByUser, Overheated, Failed }

public sealed record GpuStressOptions
{
    public static readonly ImmutableArray<TimeSpan> DurationChoices = [.. new[] { 1, 2, 5, 10, 15 }.Select(m => TimeSpan.FromMinutes(m))];
    public static TimeSpan MaxDuration => DurationChoices[^1];

    public TimeSpan Duration { get; init; } = TimeSpan.FromMinutes(1);
    /// <summary>The adapter to stress (<see cref="GpuAdapterInfo.Id"/>); null = the first hardware adapter.</summary>
    public string? AdapterId { get; init; }
    /// <summary>Aim for dispatches this long: keeps GPU utilization near 95%+ while staying far below Windows' 2-second TDR timeout.</summary>
    public TimeSpan TargetDispatch { get; init; } = TimeSpan.FromMilliseconds(400);
    /// <summary>A dispatch slower than this is cut back hard (half) right away.</summary>
    public TimeSpan SlowDispatch { get; init; } = TimeSpan.FromMilliseconds(850);
    public uint StartIterations { get; init; } = 64;
    public uint MaxIterations { get; init; } = 1 << 16;
    /// <summary>Values verified against the CPU reference per dispatch (rotating through the buffer).</summary>
    public int ChecksPerBatch { get; init; } = 64;
    /// <summary>Optional pause between dispatches (0 = back-to-back with a cooperative yield to keep GPU near 95%+ without 15.6 ms Windows timer stalls).</summary>
    public TimeSpan Gap { get; init; } = TimeSpan.Zero;
    public TimeSpan SensorInterval { get; init; } = TimeSpan.FromSeconds(1);
}

public sealed record GpuStressProgress(
    TimeSpan Elapsed, TimeSpan Duration, string? AdapterName, long Batches, long ValuesChecked, long Mismatches,
    double? GpuTemperatureC, double? FanRpm, bool SensorsAvailable, double? BillionOpsPerSecond,
    double? CpuTemperatureC = null, double? GpuLoadPercent = null) : StressProgressBase(Elapsed, Duration);

public sealed record GpuStressReport(
    GpuStressOutcome Outcome, TimeSpan Ran, string? AdapterName, long Batches, long ValuesChecked, long Mismatches,
    double? MaxGpuTemperatureC, double? BillionOpsPerSecond, string? FailureDetail = null, double? MaxCpuTemperatureC = null) : IStressReport, IThermalSeriesReport
{
    public StressThermalSeries? ThermalSeries { get; init; }
    [JsonIgnore] public RunEnd RunEnd => Outcome == GpuStressOutcome.StoppedByUser ? RunEnd.Cancelled : Outcome == GpuStressOutcome.NoGpu ? RunEnd.CouldNotRun : RunEnd.Finished;
    [JsonIgnore] public DiagnosticStatus Status => Outcome switch
    {
        GpuStressOutcome.Passed => DiagnosticStatus.Ok,
        GpuStressOutcome.StoppedByUser or GpuStressOutcome.NoGpu or GpuStressOutcome.SoftwareOnly => DiagnosticStatus.Warning,
        _ => DiagnosticStatus.Error,
    };
    [JsonIgnore] public bool IsUnavailable => Outcome == GpuStressOutcome.NoGpu;
    [JsonIgnore] public bool IsCouldNotRun => Outcome == GpuStressOutcome.Failed;
    [JsonIgnore] public bool IsOverheated => Outcome == GpuStressOutcome.Overheated;

    /// <summary>"Passed: 412 billion operations a second for 5 min, no errors".</summary>
    [JsonIgnore] public string PassedText =>
        "Passed: " + (BillionOpsPerSecond is { } b and >= 0.05 ? $"{StressText.Ops(b)} billion operations a second for " : "")
        + $"{StressText.Minutes(Ran)}, no errors";

    public string Headline => Outcome switch
    {
        GpuStressOutcome.Passed => PassedText,
        GpuStressOutcome.ErrorsFound => "Graphics errors found",
        GpuStressOutcome.DriverReset => "Graphics driver stopped responding",
        GpuStressOutcome.NoGpu => "No graphics chip could be tested",
        GpuStressOutcome.SoftwareOnly => "No graphics chip could be tested",
        GpuStressOutcome.StoppedByUser => "Stopped by you",
        GpuStressOutcome.Overheated => "Stopped: PC got too hot",
        _ => "Couldn't finish the test",
    };

    public string Explanation => Outcome switch
    {
        GpuStressOutcome.Passed => "Your graphics chip worked hard for the whole test and every answer it gave was correct.",
        GpuStressOutcome.ErrorsFound => "Your graphics chip gave wrong answers under load. This can cause crashes, glitches or freezes. Try updating the graphics driver; if it keeps happening the hardware may be faulty.",
        GpuStressOutcome.DriverReset => $"The screen may have flickered while {Localization.OsTerminology.CurrentOsName} restarted the graphics driver. This can be caused by an outdated driver, overheating or a hardware problem. Try updating the graphics driver and run the test again.",
        GpuStressOutcome.NoGpu => $"{Localization.OsTerminology.CurrentOsName} didn't make a graphics chip available to this app. If you're connected through Remote Desktop, run the test on the PC itself. Otherwise, try updating the graphics driver.",
        GpuStressOutcome.SoftwareOnly => $"{Localization.OsTerminology.CurrentOsName} is using its basic display driver instead of a real graphics driver, so there is no graphics chip to test. Install or update the graphics driver and try again.",
        GpuStressOutcome.StoppedByUser => "The test was stopped before it finished.",
        GpuStressOutcome.Overheated => "The test stopped early to protect your PC. Make sure the PC has good airflow.",
        _ => "Something went wrong while testing the graphics chip. Please try again.",
    };
}
