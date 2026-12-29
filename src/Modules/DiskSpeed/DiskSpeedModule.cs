using System.Collections.Concurrent;
using RemotePCDiagnostics.Core.Sensors;

namespace RemotePCDiagnostics.Core.Stress;

/// <summary>On-demand disk speed test. Never auto-runs and is excluded from Run All; runs only when the user presses Start.</summary>
public sealed class DiskSpeedModule(IDiskTestFileSystem fs, ISensorProvider sensors, ILogger? log = null, Func<IStressClock>? clockFactory = null) : StressModuleBase<DiskSpeedProgress, DiskSpeedReport>(log), IStressSuiteModule, ISelectableInstanceModule
{
    private readonly ConcurrentDictionary<string, DiagnosticResult<DiskSpeedReport>> _resultsByDrive = new(StringComparer.OrdinalIgnoreCase);

    public const string ModuleName = ModuleSlugs.DiskSpeed;
    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.DiskSpeed;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Disk speed test");
    protected override LiveProgress? DescribeProgress(DiskSpeedProgress p) => new(p.PhaseText + "…", p.Fraction,
        [$"{LiveProgress.Clock(p.Elapsed)} so far · at most {LiveProgress.Clock(p.Duration)}"]);
    string IStressSuiteModule.SuiteName => "Disk";

    public long SizeBytes { get; set; } = DiskSpeedOptions.GB;
    /// <summary>Null = system drive.</summary>
    public string? DriveRoot { get; set; }
    public DiskSpeedOptions? Options { get; set; }

    object IStressSuiteModule.SaveSuiteSettings() => (Duration, DriveRoot);
    void IStressSuiteModule.RestoreSuiteSettings(object saved)
    {
        if (saved is ValueTuple<TimeSpan, string?> s) { Duration = s.Item1; DriveRoot = s.Item2; }
        else if (saved is TimeSpan ts) Duration = ts;
    }
    void IStressSuiteModule.PrepareBatchSuiteRun()
    {
        if (DriveRoot is null) return;
        var internalDrives = ListDrives(includeExternal: false);
        if (!internalDrives.Any(d => string.Equals(d.Root, DriveRoot, StringComparison.OrdinalIgnoreCase)))
            DriveRoot = null;
    }

    public IReadOnlyList<TestDrive> ListDrives(bool includeExternal = false)
    {
        try { return includeExternal ? fs.GetTestableDrives(includeExternal: true) : fs.GetFixedDrives(); }
        catch (Exception ex) { Logger.Warn($"Disk speed: listing drives failed: {ex.Message}"); return []; }
    }

    int ISelectableInstanceModule.SelectableInstanceCount => ListDrives(includeExternal: true).Count;

    DiagnosticResult ISelectableInstanceModule.ResultForSelectedInstance(string? selectedKey, DiagnosticResult storeResult)
    {
        var drives = ListDrives(includeExternal: true);
        if (drives.Count <= 1) return storeResult;
        var targetRoot = selectedKey ?? DriveRoot ?? drives.FirstOrDefault(d => d.IsSystem)?.Root ?? drives[0].Root;
        var drive = drives.FirstOrDefault(d => string.Equals(d.Root, targetRoot, StringComparison.OrdinalIgnoreCase));
        return drive is not null ? ResultForDrive(drive, storeResult) : storeResult;
    }

    /// <summary>Returns the latest finished result for <paramref name="drive"/> when multiple drives exist, or <c>NotRun</c> if untested.</summary>
    public DiagnosticResult ResultForDrive(TestDrive drive, DiagnosticResult latestStoreResult)
    {
        if (_resultsByDrive.TryGetValue(drive.Root, out var cached))
            return cached;
        if (latestStoreResult.Report() is DiskSpeedReport rep && MatchesDrive(rep.Drive, drive))
            return latestStoreResult;
        return DiagnosticResult.NotRun(ModuleName);
    }

    private static bool MatchesDrive(string? reportedDrive, TestDrive drive)
    {
        if (string.IsNullOrWhiteSpace(reportedDrive)) return false;
        if (string.Equals(reportedDrive, drive.DisplayName, StringComparison.OrdinalIgnoreCase)) return true;
        var trimmedRoot = drive.Root.TrimEnd('\\');
        return trimmedRoot.Length > 0 && reportedDrive.Contains($"({trimmedRoot})", StringComparison.OrdinalIgnoreCase);
    }

    protected override StressThermalSample? ExtractThermalSample(DiskSpeedProgress p) =>
        new(p.Elapsed.TotalSeconds, p.DriveTemperatureC, FanRpm: p.FanRpm);

    protected override StressThermalSeries? DescribeThermalSeries(DiskSpeedProgress? p) =>
        new("Drive °C", 70, "Drive limit (70 °C)", PlannedDurationSeconds: Math.Max(1, (p?.Duration ?? Duration).TotalSeconds));

    protected override DiskSpeedReport AttachThermalSeries(DiskSpeedReport report, StressThermalSeries series)
    {
        var attached = report with { ThermalSeries = series };
        var drives = ListDrives(includeExternal: true);
        var matched = (DriveRoot is { } root ? drives.FirstOrDefault(d => string.Equals(d.Root, root, StringComparison.OrdinalIgnoreCase)) : null)
            ?? drives.FirstOrDefault(d => MatchesDrive(attached.Drive, d))
            ?? drives.FirstOrDefault(d => d.IsSystem);
        if (matched is not null && attached.Outcome != DiskSpeedOutcome.StoppedByUser)
        {
            _resultsByDrive[matched.Root] = new DiagnosticResult<DiskSpeedReport>(
                ModuleName, ToStatus(attached.Outcome), attached.Headline, DateTimeOffset.Now, attached);
        }
        return attached;
    }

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
