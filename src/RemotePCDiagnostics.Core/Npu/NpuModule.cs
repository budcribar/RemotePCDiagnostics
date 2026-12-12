using System.Diagnostics;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Core.Npu;

public enum NpuVerdict { NoNpu, DriverProblem, NoAdapter, WorkloadFailed, TimedOut, Mismatch, Slow, SmokeOnly, Pass }

/// <summary>Per-device outcome. <paramref name="MaxAbsError"/> is vs the CPU reference (null = no numeric check).</summary>
public sealed record NpuDeviceReport(NpuDevice Device, NpuVerdict Verdict, string Message, NpuWorkloadKind Kind, double? FirstRunMs, double? AverageMs,
    int Iterations, double? Gflops, double? CpuAverageMs, double? SlowdownVsCpu, double? MaxAbsError, string? Adapter, string? Note,
    double? MaxTemperatureC = null)
{
    public StressThermalSeries? ThermalSeries { get; init; }
}

public sealed record NpuTestReport(IReadOnlyList<NpuDeviceReport> Devices, int MatrixSize, TimeSpan Budget, NpuVerdict Overall, string? Notice) : IThermalSeriesReport
{
    public StressThermalSeries? ThermalSeries { get; init; }
}

/// <summary>The NPU test's limits that the app's NPU adapter (WindowsNpuIo) also applies.</summary>
public static class NpuTestLimits
{
    /// <summary>The Stress tests page's Short length; the page sets Short (1 min) or Extended (5 min) before each run.</summary>
    public static readonly TimeSpan DefaultDuration = TimeSpan.FromMinutes(1);
    /// <summary>Extra time on top of the budget for device creation, first run and readback before the watchdog gives up.</summary>
    public static readonly TimeSpan WatchdogGrace = TimeSpan.FromSeconds(15);
    public const int MaxMatrixSize = 512;
}

/// <summary>Settings chosen on the page.</summary>
public sealed class NpuTestSettings
{
    public TimeSpan Duration { get; set; } = NpuTestLimits.DefaultDuration;
}

/// <summary>NPU test: on-demand, not in Run All and not part of the stress suite (it runs after it), but it follows the Stress tests
/// page's Short/Extended length.</summary>
public interface INpuTestModule : IPerDeviceModule, IStressLengthFollower
{
    NpuTestSettings Settings { get; }
    IReadOnlyList<NpuDevice> Devices();
    void Cancel();
}
