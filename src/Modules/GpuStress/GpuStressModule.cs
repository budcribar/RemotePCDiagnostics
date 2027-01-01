using RemotePCDiagnostics.Core.Sensors;

namespace RemotePCDiagnostics.Core.Stress;

/// <summary>
/// On-demand GPU stress test. Never auto-runs and is excluded from Run All; runs only when the user presses Start. One instance per hardware
/// GPU (an integrated and a discrete GPU are stressed one after the other); when the factory can't list adapters, one run on the first GPU.
/// </summary>
public sealed class GpuStressModule(IGpuDeviceFactory factory, ISensorProvider sensors, ILogger? log = null, Func<IStressClock>? clockFactory = null)
    : StressModuleBase<GpuStressProgress, GpuStressReport>(log), IStressSuiteModule, IPerDeviceModule, IInstanceSummary
{
    /// <summary>The single instance used when adapters can't be listed.</summary>
    public const string FirstGpuKey = "first-gpu";
    private string? _adapterId;
    public const string ModuleName = ModuleSlugs.GpuStress;
    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.GpuStress;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Graphics (GPU) stress test");
    protected override LiveProgress? DescribeProgress(GpuStressProgress p) => new(LiveProgress.OfTotal(p), p.Fraction,
        p.AdapterName is { Length: > 0 } a ? [a] : null, p.Mismatches > 0 ? $"Wrong answers so far: {p.Mismatches:N0}" : null);
    string IStressSuiteModule.SuiteName => "GPU";

    public static ModuleInstance InstanceOf(GpuAdapterInfo a) => new(InstanceKeys.From(a.Id ?? a.Name), a.Name, a.Id);

    /// <summary>Lists the hardware GPUs without opening them. Never hides the test: with no list, one run reports what it finds.</summary>
    public Task<ModuleDetection> DetectAsync(CancellationToken ct = default)
    {
        IReadOnlyList<GpuAdapterInfo> list;
        try { list = factory.ListAdapters().Where(a => !a.IsSoftware && a.Id is not null).ToList(); }
        catch (Exception ex) { try { Logger.Warn($"{Name}: adapter list failed: {ex.Message}"); } catch { } list = []; }
        return Task.FromResult(list.Count == 0 ? ModuleDetection.For([new ModuleInstance(FirstGpuKey, "Graphics")]) : ModuleDetection.For(list.Select(InstanceOf)));
    }

    /// <summary>Stresses the GPU <paramref name="instance"/> names (its <see cref="ModuleInstance.Details"/> is the adapter id).</summary>
    public async Task<DiagnosticResult> RefreshAsync(ModuleInstance instance, IProgress<string>? progress, CancellationToken ct = default)
    {
        _adapterId = instance.Key == FirstGpuKey ? null : instance.Details;
        try { return await RefreshAsync(progress, ct).ConfigureAwait(false); }
        finally
        {
            _adapterId = null;
            // Let go of this GPU before the next one starts (the next run replaces the cleanup list).
            try { await CleanupAsync().ConfigureAwait(false); } catch (Exception ex) { try { Logger.Warn($"{Name}: cleanup failed: {ex.Message}"); } catch { } }
        }
    }

    /// <summary>The report the page shows: a GPU the user stopped on, else the worst GPU's report.</summary>
    public object? Combine(IReadOnlyList<DiagnosticResult> instanceResults)
    {
        var reports = instanceResults.Where(r => r.Payload is GpuStressReport).ToList();
        if (reports.Count == 0) return null;
        return (reports.FirstOrDefault(r => r.Payload is GpuStressReport { Outcome: GpuStressOutcome.StoppedByUser })
            ?? reports.OrderByDescending(r => r.Status switch { DiagnosticStatus.Error => 2, DiagnosticStatus.Warning => 1, _ => 0 }).First()).Payload;
    }

    public GpuStressOptions? Options { get; set; }

    protected override StressThermalSample? ExtractThermalSample(GpuStressProgress p) =>
        p.GpuTemperatureC is not null
            ? new(p.Elapsed.TotalSeconds, p.GpuTemperatureC, p.CpuTemperatureC, p.FanRpm, p.GpuLoadPercent)
            : new(p.Elapsed.TotalSeconds, p.CpuTemperatureC, null, p.FanRpm, p.GpuLoadPercent);

    /// <summary>The chart's load line; it is drawn only when the PC reported GPU utilization.</summary>
    public const string LoadLabel = "GPU load %";

    protected override StressThermalSeries? DescribeThermalSeries(GpuStressProgress? p) =>
        p is { GpuTemperatureC: null, CpuTemperatureC: not null }
            ? new("CPU / package °C", 100, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.GpuStress.CpuLimitLabel"),
                PlannedDurationSeconds: Math.Max(1, (p.Duration).TotalSeconds), UtilizationLabel: LoadLabel)
            : new("GPU °C", 95, "GPU limit (95 °C)", SecondaryLabel: "CPU °C",
                PlannedDurationSeconds: Math.Max(1, (p?.Duration ?? Duration).TotalSeconds), UtilizationLabel: LoadLabel);

    protected override GpuStressReport AttachThermalSeries(GpuStressReport report, StressThermalSeries series) =>
        report with { ThermalSeries = series };

    protected override Task<GpuStressReport> RunTestAsync(StressCleanup cleanup, IProgress<GpuStressProgress> progress, CancellationToken cancellationToken)
    {
        var opts = (Options ?? new GpuStressOptions()) with { Duration = Duration };
        if (_adapterId is { } id) opts = opts with { AdapterId = id };
        var test = new GpuStressTest(factory, sensors, clockFactory?.Invoke(), Logger, cleanup);
        return test.RunAsync(opts, progress, cancellationToken);
    }

    public static DiagnosticStatus ToStatus(GpuStressOutcome o) => o switch
    {
        GpuStressOutcome.Passed => DiagnosticStatus.Ok,
        GpuStressOutcome.StoppedByUser or GpuStressOutcome.NoGpu or GpuStressOutcome.SoftwareOnly => DiagnosticStatus.Warning,
        _ => DiagnosticStatus.Error,
    };
}
