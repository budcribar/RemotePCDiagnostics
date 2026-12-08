using System.Globalization;
using System.Text.Json;
using RemotePCDiagnostics.Core.History;
using RemotePCDiagnostics.Core.Logging;
using RemotePCDiagnostics.Core.Sensors;

namespace RemotePCDiagnostics.Core.Metrics;

/// <summary>The highest CPU and GPU temperatures seen between scheduled passes, and how many samples were taken.</summary>
public readonly record struct SensorPeakSample(double? MaxCpuC, double? MaxGpuC, int Samples)
{
    public bool HasAny => MaxCpuC is not null || MaxGpuC is not null;
}

/// <summary>
/// Tracks the highest CPU and GPU temperatures observed during normal everyday use between scheduled metric passes.
/// Persists its running high-water mark so an Agent restart or reboot does not lose the day's peak. Thread-safe.
/// </summary>
public sealed class SensorPeakTracker
{
    private readonly string? _path;
    private readonly ILogger? _log;
    private readonly object _gate = new();
    private State _state = new(null, null, 0);

    private sealed record State(double? MaxCpuC, double? MaxGpuC, int Samples);

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = false };

    /// <param name="path">Persistence file path (null keeps state in memory only, for tests).</param>
    public SensorPeakTracker(string? path = null, ILogger? log = null)
    {
        _path = path;
        _log = log;
        Load();
    }

    public SensorPeakSample Current { get { lock (_gate) return new(_state.MaxCpuC, _state.MaxGpuC, _state.Samples); } }

    /// <summary>Records one passive snapshot taken while no RPCD session or stress test is running.</summary>
    public void Record(SensorSnapshot? snapshot)
    {
        if (snapshot is null) return;
        var report = LibreHardwareMonitorModule.BuildReport(snapshot);
        var cpu = ValidTemp(report.Groups.FirstOrDefault(g => g.Id == "cpu")?.Hottest);
        var gpu = ValidTemp(report.Groups.FirstOrDefault(g => g.Id == "gpu")?.Hottest);
        if (cpu is null && gpu is null) return;
        lock (_gate)
        {
            var nextCpu = Max(cpu, _state.MaxCpuC);
            var nextGpu = Max(gpu, _state.MaxGpuC);
            _state = new(nextCpu, nextGpu, _state.Samples + 1);
            SaveNoLock();
        }
    }

    /// <summary>Returns the accumulated peak since the last pass and resets the tracker for the next interval.</summary>
    public SensorPeakSample TakeAndReset()
    {
        lock (_gate)
        {
            var snap = new SensorPeakSample(_state.MaxCpuC, _state.MaxGpuC, _state.Samples);
            if (_state.Samples > 0 || _state.MaxCpuC is not null || _state.MaxGpuC is not null)
            {
                _state = new(null, null, 0);
                SaveNoLock();
            }
            return snap;
        }
    }

    /// <summary>
    /// Combines the current scheduled <paramref name="report"/> with the passive high-water mark so <c>sensors.cpu</c> and
    /// <c>sensors.gpu</c> reflect the true peak since the last pass rather than a single idle reading.
    /// </summary>
    public static IReadOnlyList<KeyMetric> MergeKeyMetrics(SensorReport report, SensorPeakSample peaks)
    {
        var currentCpu = ValidTemp(report.Groups.FirstOrDefault(g => g.Id == "cpu")?.Hottest);
        var currentGpu = ValidTemp(report.Groups.FirstOrDefault(g => g.Id == "gpu")?.Hottest);
        var peakCpu = Max(currentCpu, peaks.MaxCpuC);
        var peakGpu = Max(currentGpu, peaks.MaxGpuC);
        var list = new List<KeyMetric>(2);
        if (peakCpu is { } cpu) list.Add(new("sensors.cpu", "Peak CPU temperature", Math.Round(cpu), "°C", MetricTrend.LowerIsBetter));
        if (peakGpu is { } gpu) list.Add(new("sensors.gpu", "Peak GPU temperature", Math.Round(gpu), "°C", MetricTrend.LowerIsBetter));
        return list;
    }

    private static double? ValidTemp(double? value) =>
        value is { } v && double.IsFinite(v) && v > 0 && v <= 150 ? v : null;

    private static double? Max(double? a, double? b) =>
        a is null ? b : b is null ? a : Math.Max(a.Value, b.Value);

    private void Load()
    {
        if (_path is null || !File.Exists(_path)) return;
        try
        {
            var saved = JsonSerializer.Deserialize<State>(File.ReadAllText(_path), Json);
            if (saved is not null)
                _state = new(ValidTemp(saved.MaxCpuC), ValidTemp(saved.MaxGpuC), Math.Max(0, saved.Samples));
        }
        catch (Exception ex)
        {
            _log.Warn($"[metrics] temp peak tracker unreadable, resetting: {ex.Message}");
        }
    }

    private void SaveNoLock()
    {
        if (_path is null) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var tmp = _path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(_state, Json));
            File.Move(tmp, _path, overwrite: true);
        }
        catch (Exception ex) { _log.Warn($"[metrics] temp peak tracker not saved: {ex.Message}"); }
    }
}

/// <summary>One stress or cooling test's peak temperature reading, ready for the metrics outbox.</summary>
public sealed record StressTemperatureRun(
    string RunId, DateTimeOffset FinishedUtc, string Outcome, string Summary,
    IReadOnlyList<MetricsValue> Metrics, string AppVersion);

/// <summary>
/// Extracts load-tested peak CPU and GPU temperatures from completed stress and cooling test History entries so Admin can chart
/// them separately from everyday daily temperatures.
/// </summary>
public static class StressTemperatureMetrics
{
    /// <summary>Dedicated check id on Admin Trends so stress-test spikes never mix with daily normal-use temperatures.</summary>
    public const string CheckId = "StressTemperatures";
    public const string CpuMetricId = "stress.cpu";
    public const string GpuMetricId = "stress.gpu";

    /// <summary>Extracts a stress-temperature metric run from a completed CpuStress, GpuStress, or Cooling history entry, or null.</summary>
    public static StressTemperatureRun? TryExtract(HistoryEntry entry)
    {
        if (entry is null) return null;
        if (entry.Outcome is not ("OK" or "Warning" or "Critical")) return null;

        var metrics = new List<MetricsValue>(2);
        if (string.Equals(entry.Module, ModuleSlugs.CpuStress, StringComparison.OrdinalIgnoreCase))
        {
            if (Measurement(entry, "MaxCpuTemperatureC") is { } cpu)
                metrics.Add(new(CpuMetricId, "CPU peak (stress test)", Math.Round(cpu), "°C", MetricTrend.LowerIsBetter));
        }
        else if (string.Equals(entry.Module, ModuleSlugs.GpuStress, StringComparison.OrdinalIgnoreCase))
        {
            if (Measurement(entry, "MaxGpuTemperatureC") is { } gpu)
                metrics.Add(new(GpuMetricId, "GPU peak (stress test)", Math.Round(gpu), "°C", MetricTrend.LowerIsBetter));
        }
        else if (string.Equals(entry.Module, ModuleSlugs.Cooling, StringComparison.OrdinalIgnoreCase))
        {
            var loadCpu = entry.KeyMetrics?.FirstOrDefault(k => string.Equals(k.Id, "cooling.load-cpu", StringComparison.OrdinalIgnoreCase))?.Value;
            if (loadCpu is { } cpu && double.IsFinite(cpu) && cpu > 0 && cpu <= 150)
                metrics.Add(new(CpuMetricId, "CPU peak (stress test)", Math.Round(cpu), "°C", MetricTrend.LowerIsBetter));
        }
        else
        {
            return null;
        }

        if (metrics.Count == 0) return null;
        var runId = $"stress-{entry.Module.ToLowerInvariant()}-{entry.TimeUtc.UtcTicks}";
        var summary = string.IsNullOrWhiteSpace(entry.Summary) ? $"{entry.Test}: {metrics[0].Value:0}°C" : entry.Summary;
        return new StressTemperatureRun(runId, entry.TimeUtc.ToUniversalTime(), entry.Outcome, summary, metrics, entry.AppVersion ?? "");
    }

    private static double? Measurement(HistoryEntry entry, string name)
    {
        var raw = entry.Measurements.FirstOrDefault(m => string.Equals(m.Name, name, StringComparison.OrdinalIgnoreCase))?.Value;
        return raw is not null && double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var v)
            && double.IsFinite(v) && v > 0 && v <= 150 ? v : null;
    }
}
