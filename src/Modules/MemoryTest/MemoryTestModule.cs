using RemotePCDiagnostics.Core.Sensors;

namespace RemotePCDiagnostics.Core.Stress;

/// <summary>
/// On-demand memory test. Never auto-runs and is excluded from Run All; runs only when the user presses Start. <see cref="Offline"/> is
/// the Windows boot memory test (scheduled through the Agent, result read from the System log), reported on the same page.
/// </summary>
public sealed class MemoryTestModule(IMemoryInfo memory, IMemTestHelperLauncher launcher, ISensorProvider sensors,
    IWindowsMemoryDiagnosticLauncher? windowsDiagnostic = null, ILogger? log = null, Func<IStressClock>? clockFactory = null,
    OfflineMemoryDiagnostic? offline = null) : StressModuleBase<MemoryTestProgress, MemoryTestReport>(log), IStressSuiteModule, IOfflineMemoryHost
{
    public const string ModuleName = ModuleSlugs.MemoryTest;
    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.MemoryTest;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Memory test");
    protected override LiveProgress? DescribeProgress(MemoryTestProgress p) => new(LiveProgress.OfTotal(p), p.Fraction,
        [$"Testing {Osquery.HardwareInventory.FormatBytes(p.TestBytes)}", p.Pass == 1 ? "1 full round done" : $"{p.Pass} full rounds done"],
        p.Errors > 0 ? $"Problems found so far: {p.Errors:N0}" : null);
    string IStressSuiteModule.SuiteName => "Memory";
    object IStressSuiteModule.SaveSuiteSettings() => (Mode, Duration);
    void IStressSuiteModule.RestoreSuiteSettings(object saved) { var (m, d) = ((MemoryTestMode, TimeSpan))saved; Mode = m; Duration = d; }
    /// <summary>Short: quick mode for 1 minute. Extended: full mode for 5 minutes.</summary>
    void IStressSuiteModule.ApplySuiteMode(StressSuiteMode mode)
    {
        Mode = mode == StressSuiteMode.Extended ? MemoryTestMode.Full : MemoryTestMode.Quick;
        Duration = StressSuite.PerTestDuration(mode);
    }

    public MemoryTestMode Mode { get; set; } = MemoryTestMode.Quick;
    protected override TimeSpan DefaultDuration => MemoryTestOptions.DefaultDuration(MemoryTestMode.Quick);
    public MemoryTestOptions? Options { get; set; }
    public bool CanLaunchWindowsDiagnostic => windowsDiagnostic is not null;
    /// <summary>The Windows boot memory test; null where the app has none (tests that build the module alone).</summary>
    public OfflineMemoryDiagnostic? Offline => offline;

    /// <summary>Planned test size for a mode right now (null = not enough free memory).</summary>
    public long? PlannedBytes(MemoryTestMode mode)
    {
        try { return MemorySizing.Plan(memory.Read().Available, mode); }
        catch (Exception ex) { Logger.Warn($"Memory test: memory status failed: {ex.Message}"); return null; }
    }

    /// <summary>Opens Windows Memory Diagnostic. Call only after the user confirmed (it offers to restart the PC).</summary>
    public bool LaunchWindowsMemoryDiagnostic() => windowsDiagnostic?.Launch() ?? false;

    protected override StressThermalSample? ExtractThermalSample(MemoryTestProgress p) =>
        new(p.Elapsed.TotalSeconds, p.CpuTemperatureC, FanRpm: p.FanRpm);

    protected override StressThermalSeries? DescribeThermalSeries(MemoryTestProgress? p) =>
        new("CPU °C", 98, "Limit (98 °C)", PlannedDurationSeconds: Math.Max(1, (p?.Duration ?? Duration).TotalSeconds));

    protected override MemoryTestReport AttachThermalSeries(MemoryTestReport report, StressThermalSeries series) =>
        report with { ThermalSeries = series };

    protected override Task<MemoryTestReport> RunTestAsync(StressCleanup cleanup, IProgress<MemoryTestProgress> progress, CancellationToken cancellationToken)
    {
        var opts = (Options ?? new MemoryTestOptions()) with { Mode = Mode, Duration = Duration };
        var test = new MemoryTest(memory, launcher, sensors, clockFactory?.Invoke(), Logger, cleanup);
        return test.RunAsync(opts, progress, cancellationToken);
    }

    public static DiagnosticStatus ToStatus(MemoryTestOutcome o) => o switch
    {
        MemoryTestOutcome.Passed => DiagnosticStatus.Ok,
        MemoryTestOutcome.StoppedByUser or MemoryTestOutcome.CouldNotRun or MemoryTestOutcome.Failed => DiagnosticStatus.Warning,
        _ => DiagnosticStatus.Error,
    };
}
