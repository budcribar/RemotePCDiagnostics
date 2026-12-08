using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.History;
using RemotePCDiagnostics.Core.Metrics;
using RemotePCDiagnostics.Core.Sensors;
using Xunit;

namespace RemotePCDiagnostics.Tests;

public class TemperatureTrackingTests
{
    private static SensorSnapshot Snap(double cpuC, double gpuC) => new(
        [
            new SensorReading("Intel Core i5", HardwareKind.Cpu, "CPU Package", SensorKind.Temperature, cpuC, cpuC, cpuC, "°C"),
            new SensorReading("Intel Iris Xe", HardwareKind.Gpu, "GPU Core", SensorKind.Temperature, gpuC, gpuC, gpuC, "°C"),
        ],
        true);

    [Fact]
    public void SensorPeakTracker_TracksRunningMax_Persists_AndResets()
    {
        var dir = Path.Combine(Path.GetTempPath(), "rpcd-peak-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "metrics-temp-peaks.json");
            var tracker = new SensorPeakTracker(path);
            tracker.Record(Snap(42, 38));
            tracker.Record(Snap(76.4, 51.2));
            tracker.Record(Snap(34, 68.7));

            // Reloading from disk keeps the accumulated peaks and sample count.
            var reloaded = new SensorPeakTracker(path);
            Assert.Equal(76.4, reloaded.Current.MaxCpuC);
            Assert.Equal(68.7, reloaded.Current.MaxGpuC);
            Assert.Equal(3, reloaded.Current.Samples);

            var taken = reloaded.TakeAndReset();
            Assert.Equal(76.4, taken.MaxCpuC);
            Assert.Equal(68.7, taken.MaxGpuC);
            Assert.Equal(3, taken.Samples);

            Assert.Null(reloaded.Current.MaxCpuC);
            Assert.Null(reloaded.Current.MaxGpuC);
            Assert.Equal(0, reloaded.Current.Samples);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task CoreMetricsProbes_SensorsAsync_ReportsIntervalPeakOverIdleSnapshot()
    {
        var tracker = new SensorPeakTracker();
        tracker.Record(Snap(74, 66));
        tracker.Record(Snap(51, 44));

        // Scheduled pass runs when the PC is idle (32°C / 33°C), but must emit the interval's true peaks (74°C / 66°C).
        var probes = new CoreMetricsProbes(null, _ => Task.FromResult<SensorSnapshot?>(Snap(32, 33)), peakTracker: tracker);
        var results = await probes.MeasureAsync(ModuleSlugs.Sensors, CancellationToken.None);

        var result = Assert.Single(results);
        var metrics = Assert.IsAssignableFrom<IKeyMetrics>(result.Payload).KeyMetrics!;
        Assert.Equal(74, metrics.Single(m => m.Id == "sensors.cpu").Value);
        Assert.Equal(66, metrics.Single(m => m.Id == "sensors.gpu").Value);
        Assert.Contains("2 samples", result.Message);
        Assert.Equal(0, tracker.Current.Samples);
    }

    [Fact]
    public void StressTemperatureMetrics_ExtractsCpuGpuAndCoolingPeaks_AndSkipsCancelledOrOther()
    {
        var at = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);

        var cpuEntry = new HistoryEntry(
            at, ModuleSlugs.CpuStress, "CPU stress test", "OK", "CPU passed", 60, null,
            [new HistoryMeasurement("MaxCpuTemperatureC", "87.6")], "PC", "1.4.0");
        var cpuRun = StressTemperatureMetrics.TryExtract(cpuEntry);
        Assert.NotNull(cpuRun);
        Assert.Equal($"stress-cpustress-{at.UtcTicks}", cpuRun!.RunId);
        var cpuMetric = Assert.Single(cpuRun.Metrics);
        Assert.Equal((StressTemperatureMetrics.CpuMetricId, 88.0, "°C"), (cpuMetric.Id, cpuMetric.Value, cpuMetric.Unit));

        var gpuEntry = new HistoryEntry(
            at, ModuleSlugs.GpuStress, "GPU stress test", "Warning", "GPU warm", 60, null,
            [new HistoryMeasurement("MaxGpuTemperatureC", "79.2")], "PC", "1.4.0");
        var gpuRun = StressTemperatureMetrics.TryExtract(gpuEntry);
        Assert.NotNull(gpuRun);
        var gpuMetric = Assert.Single(gpuRun!.Metrics);
        Assert.Equal((StressTemperatureMetrics.GpuMetricId, 79.0, "°C"), (gpuMetric.Id, gpuMetric.Value, gpuMetric.Unit));

        var coolingEntry = new HistoryEntry(
            at, ModuleSlugs.Cooling, "Cooling test", "OK", "Cooling OK", 90, null,
            [], "PC", "1.4.0")
        {
            KeyMetrics = [new KeyMetric("cooling.load-cpu", "Hottest CPU temperature under load", 82, "°C", MetricTrend.LowerIsBetter)],
        };
        var coolingRun = StressTemperatureMetrics.TryExtract(coolingEntry);
        Assert.NotNull(coolingRun);
        var coolingMetric = Assert.Single(coolingRun!.Metrics);
        Assert.Equal((StressTemperatureMetrics.CpuMetricId, 82.0, "°C"), (coolingMetric.Id, coolingMetric.Value, coolingMetric.Unit));

        var cancelled = cpuEntry with { Outcome = "Cancelled" };
        Assert.Null(StressTemperatureMetrics.TryExtract(cancelled));

        var other = new HistoryEntry(
            at, ModuleSlugs.Network, "Network", "OK", "Connected", 2, null,
            [new HistoryMeasurement("MaxCpuTemperatureC", "50")], "PC", "1.4.0");
        Assert.Null(StressTemperatureMetrics.TryExtract(other));
    }
}
