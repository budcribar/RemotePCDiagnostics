using RemotePCDiagnostics.Core.Sensors;

namespace RemotePCDiagnostics.Core.Stress;

/// <summary>On-demand disk speed test. Never auto-runs and is excluded from Run All; runs only when the user presses Start.</summary>
public sealed class DiskSpeedModule(IDiskTestFileSystem fs, ISensorProvider sensors, ILogger? log = null, Func<IStressClock>? clockFactory = null) : StressModuleBase<DiskSpeedProgress, DiskSpeedReport>(log), IStressSuiteModule
{
    public const string ModuleName = ModuleSlugs.DiskSpeed;
    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.DiskSpeed;
    public override string DisplayName => "Disk speed test";
    protected override LiveProgress? DescribeProgress(DiskSpeedProgress p) => new(p.PhaseText + "…", p.Fraction,
        [$"{LiveProgress.Clock(p.Elapsed)} so far · at most {LiveProgress.Clock(p.Duration)}"]);
    string IStressSuiteModule.SuiteName => "Disk";

    public long SizeBytes { get; set; } = DiskSpeedOptions.GB;
    /// <summary>Null = system drive.</summary>
    public string? DriveRoot { get; set; }
    public DiskSpeedOptions? Options { get; set; }

    public IReadOnlyList<TestDrive> ListDrives()
    {
        try { return fs.GetFixedDrives(); }
        catch (Exception ex) { Logger.Warn($"Disk speed: listing drives failed: {ex.Message}"); return []; }
    }

    protected override StressThermalSample? ExtractThermalSample(DiskSpeedProgress p) =>
        new(p.Elapsed.TotalSeconds, p.DriveTemperatureC, FanRpm: p.FanRpm);

    protected override StressThermalSeries? DescribeThermalSeries(DiskSpeedProgress? p) =>
        new("Drive °C", 70, "Drive limit (70 °C)", PlannedDurationSeconds: Math.Max(1, (p?.Duration ?? Duration).TotalSeconds));

    protected override DiskSpeedReport AttachThermalSeries(DiskSpeedReport report, StressThermalSeries series) =>
        report with { ThermalSeries = series };

    protected override Task<DiskSpeedReport> RunTestAsync(StressCleanup cleanup, IProgress<DiskSpeedProgress> progress, CancellationToken cancellationToken)
    {
        var opts = (Options ?? new DiskSpeedOptions()) with { Duration = Duration, RequestedSizeBytes = SizeBytes, DriveRoot = DriveRoot };
        var test = new DiskSpeedTest(fs, sensors, clockFactory?.Invoke(), Logger, cleanup);
        return test.RunAsync(opts, progress, cancellationToken);
    }

    public static DiagnosticStatus ToStatus(DiskSpeedOutcome o) => o switch
    {
        DiskSpeedOutcome.Passed => DiagnosticStatus.Ok,
        DiskSpeedOutcome.SlowDrive or DiskSpeedOutcome.StoppedByUser or DiskSpeedOutcome.NotEnoughSpace => DiagnosticStatus.Warning,
        _ => DiagnosticStatus.Error,
    };
}
