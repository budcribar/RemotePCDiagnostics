using RemotePCDiagnostics.Core.Sensors;

namespace RemotePCDiagnostics.Core.Stress;

/// <summary>On-demand CPU stress test module. Never auto-runs and is excluded from Run All; runs only when the user presses Start.</summary>
public sealed class CpuStressModule(ISensorProvider sensors, ILogger? log = null, Func<IStressClock>? clockFactory = null, ICpuWorkload? workload = null, IEcFanSource? ecFan = null, ICpuPinning? pinning = null, Cooling.ICpuLoadSource? cpuLoad = null) : StressModuleBase<CpuStressProgress, CpuStressReport>(log), IStressSuiteModule
{
    public const string ModuleName = ModuleSlugs.CpuStress;
    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.CpuStress;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "CPU stress test");
    string IStressSuiteModule.SuiteName => "CPU";

    /// <summary>Optional overrides (tests).</summary>
    public CpuStressOptions? Options { get; set; }
    private double? _knownCriticalC;

    protected override StressThermalSample? ExtractThermalSample(CpuStressProgress p)
    {
        if (p.CpuCriticalC is { } c) _knownCriticalC = c;
        return new(p.Elapsed.TotalSeconds, p.CpuTemperatureC, FanRpm: p.FanRpm, UtilizationPercent: p.CpuLoadPercent);
    }

    protected override StressThermalSeries? DescribeThermalSeries(CpuStressProgress? p)
    {
        var crit = p?.CpuCriticalC ?? _knownCriticalC;
        var limit = crit ?? 100;
        var label = crit is { } c ? $"Limit ({c:0} °C)" : "Tj max (100 °C)";
        return new("CPU °C", limit, label, PlannedDurationSeconds: Math.Max(1, (p?.Duration ?? Duration).TotalSeconds), UtilizationLabel: "CPU load %");
    }

    protected override CpuStressReport AttachThermalSeries(CpuStressReport report, StressThermalSeries series) =>
        report with { ThermalSeries = series };

    protected override async Task<CpuStressReport> RunTestAsync(StressCleanup cleanup, IProgress<CpuStressProgress> progress, CancellationToken cancellationToken)
    {
        _knownCriticalC = null;
        try { ecFan?.SetStressLogging(true); } catch { /* log-only diagnostic */ }
        try
        {
            var opts = (Options ?? new CpuStressOptions()) with { Duration = Duration };
            var test = new CpuStressTest(sensors, clockFactory?.Invoke(), workload, Logger, cleanup, pinning, cpuLoad);
            return await test.RunAsync(opts, progress, cancellationToken).ConfigureAwait(false);
        }
        finally { try { ecFan?.SetStressLogging(false); } catch { /* log-only diagnostic */ } }
    }

    public static DiagnosticStatus ToStatus(CpuStressOutcome o) => o switch
    {
        CpuStressOutcome.Passed => DiagnosticStatus.Ok,
        CpuStressOutcome.StoppedByUser or CpuStressOutcome.Throttled => DiagnosticStatus.Warning,
        _ => DiagnosticStatus.Error,
    };
}
