using System.Globalization;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Localization;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Core.GpuMemory;

/// <summary>
/// Graphics memory (VRAM) test: writes and checks patterns in each graphics chip's memory with a compute shader, Quick (walking ones and
/// zeros, address in address, random, about 1.5 minutes per chip) or Extended (those plus moving inversions, repeated for about 10 minutes
/// per chip). One card per graphics chip, tested one after the other. Never part of Run all; cancelled with Cancel. It is a stress test
/// too: the stress suite runs it after the GPU stress test, Quick in the short run and Extended in the long run, with the suite's time per
/// test shared by the chips. It runs in the app (no administrator rights) and offscreen, so it works from a remote session.
/// </summary>
public sealed class GpuMemoryModule(
    IGpuMemorySource source,
    ISensorProvider? sensors = null,
    ILogger? log = null,
    Func<IStressClock>? clockFactory = null,
    GpuMemoryOptions? options = null) : CancellableAreaModuleBase(log), IDiagnosticModule, IStressSuiteModule, IStressThermalSource, ISelectableInstanceModule // IDiagnosticModule relisted so IncludeInRunAll below reimplements it
{
    public const string ModuleName = ModuleSlugs.GpuMemory;
    private const int MaxThermalSamples = 600;

    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.GpuMemory;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Graphics memory (VRAM) test");
    public bool IncludeInRunAll => false;
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Failure.GpuMemory");

    /// <summary>Quick or Extended. Set before the run starts.</summary>
    public GpuMemoryMode Mode { get; set; } = GpuMemoryMode.Quick;

    /// <summary>When set (individual test run on a multi-GPU PC), only this adapter id is tested and merged with prior adapter results.</summary>
    public string? SelectedAdapterId { get; set; }

    private TimeSpan? _suiteTime;
    private readonly object _thermalGate = new();
    private readonly Dictionary<string, GpuMemoryAdapterResult> _resultsByAdapter = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, StressThermalSeries> _seriesByAdapter = new(StringComparer.OrdinalIgnoreCase);
    private string? _activeAdapterId;
    private StressThermalSeries? _liveSeries;

    /// <summary>How long the whole run takes. Under Option A, each targeted graphics chip gets the full per-test time
    /// (Short 1 min / Extended 5 min in the suite; Quick 1.5 min / Extended 10 min standalone).</summary>
    public TimeSpan Duration
    {
        get => PerChip() * Math.Max(1, PlannedAdapterCount());
        set => _suiteTime = value;
    }

    /// <summary>The shortest time a chip gets: enough for at least one pass of every quick pattern.</summary>
    public static readonly TimeSpan MinPerChip = TimeSpan.FromSeconds(30);

    private TimeSpan PerChip() =>
        _suiteTime is { } perDevice ? TimeSpan.FromTicks(Math.Max(MinPerChip.Ticks, perDevice.Ticks))
        : options?.Duration ?? GpuMemoryOptions.DefaultDuration(Mode);

    private int PlannedAdapterCount()
    {
        if (LastAdapters is not { Count: > 0 } list) return 1;
        if (!string.IsNullOrWhiteSpace(SelectedAdapterId) && list.Any(a => string.Equals(a.Id, SelectedAdapterId, StringComparison.OrdinalIgnoreCase)))
            return 1;
        return list.Count;
    }

    // ---- The stress suite ----------------------------------------------------------------------------------------------

    public string SuiteName => "Graphics memory";
    public void Stop() => Cancel();
    public object SaveSuiteSettings() => (Mode, _suiteTime, SelectedAdapterId);
    public void RestoreSuiteSettings(object saved)
    {
        if (saved is ValueTuple<GpuMemoryMode, TimeSpan?, string?> s3)
        {
            Mode = s3.Item1;
            _suiteTime = s3.Item2;
            SelectedAdapterId = s3.Item3;
        }
        else if (saved is ValueTuple<GpuMemoryMode, TimeSpan?> s2)
        {
            Mode = s2.Item1;
            _suiteTime = s2.Item2;
        }
    }

    /// <summary>Quick in the short run, Extended in the long run, giving each chip the suite's full per-test duration.</summary>
    public void ApplySuiteMode(StressSuiteMode mode)
    {
        Mode = mode == StressSuiteMode.Extended ? GpuMemoryMode.Extended : GpuMemoryMode.Quick;
        _suiteTime = StressSuiteDurations.PerTest(mode);
    }

    /// <summary>Batch suite runs always test every graphics chip on the PC.</summary>
    public void PrepareBatchSuiteRun() => SelectedAdapterId = null;

    public bool IsUnavailableResult(DiagnosticResult result) => result.Report() is AreaReport { NotOnThisPc: true };
    public bool IsOverheatedResult(DiagnosticResult result) =>
        result.Report() is AreaReport && LastResults is { } rs && rs.Any(r => r.Outcome == GpuMemoryOutcome.Overheated);
    public bool IsCouldNotRunResult(DiagnosticResult result) => result.Report() is AreaReport { CouldNotRunReason: not null } or Exception;
    public bool IsStoppedByUserResult(DiagnosticResult result) => result.Cancelled || result.Report() is AreaReport { Cancelled: true };

    /// <summary>The graphics chips as last listed (the page's preview, and each run). Null before the first read.</summary>
    public IReadOnlyList<GpuMemoryAdapter>? LastAdapters { get; private set; }

    /// <summary>The last run's results per chip (the page's details and the gpumemory-data export).</summary>
    public IReadOnlyList<GpuMemoryAdapterResult>? LastResults { get; private set; }

    /// <summary>Live progress while a run is going.</summary>
    public GpuMemoryProgress? LastProgress { get; private set; }

    /// <summary>The currently running chip's adapter id, or null when idle.</summary>
    public string? ActiveAdapterId { get { lock (_thermalGate) return _activeAdapterId; } }

    public StressThermalSeries? ThermalSeries => ThermalSeriesFor(SelectedAdapterId);

    /// <summary>Thermal series for a specific adapter (or the currently active / first adapter when null).</summary>
    public StressThermalSeries? ThermalSeriesFor(string? adapterId)
    {
        lock (_thermalGate)
        {
            if (_liveSeries is not null && (adapterId is null || string.Equals(_activeAdapterId, adapterId, StringComparison.OrdinalIgnoreCase)))
                return _liveSeries;
            if (adapterId is not null && _seriesByAdapter.TryGetValue(adapterId, out var byId))
                return byId;
            return _seriesByAdapter.Values.FirstOrDefault();
        }
    }

    /// <summary>Lists the graphics chips without testing them.</summary>
    public IReadOnlyList<GpuMemoryAdapter> Preview()
    {
        try { return LastAdapters = source.ListAdapters(); }
        catch (Exception ex) { LogWarn($"GPU memory: adapter list failed: {ex.Message}"); return LastAdapters ?? []; }
    }

    int ISelectableInstanceModule.SelectableInstanceCount => (LastAdapters ?? Preview()).Count;
    int ISelectableInstanceModule.BatchDeviceCount => Math.Max(1, (LastAdapters ?? Preview()).Count);

    DiagnosticResult ISelectableInstanceModule.ResultForSelectedInstance(string? selectedKey, DiagnosticResult storeResult)
    {
        var adapters = LastAdapters ?? Preview();
        if (adapters.Count <= 1) return storeResult;
        var targetId = selectedKey ?? SelectedAdapterId ?? adapters[0].Id;
        var r = LastResults?.FirstOrDefault(x => string.Equals(x.Adapter.Id, targetId, StringComparison.OrdinalIgnoreCase));
        if (r is null) return DiagnosticResult.NotRun(ModuleName);
        var single = Report([r], r.Mode);
        return new DiagnosticResult<AreaReport>(ModuleName, single.Status, single.Summary, storeResult.Timestamp, single) { RunId = storeResult.RunId };
    }

    protected override async Task<AreaReport> CollectCancellableAsync(IProgress<string>? progress, CancellationToken scanCt, CancellationToken callerCt)
    {
        var mode = Mode;
        var selectedId = SelectedAdapterId;
        var opts = (options ?? new GpuMemoryOptions()) with { Mode = mode };
        var results = new List<GpuMemoryAdapterResult>();
        try
        {
            progress.ReportStep(0, 100, "Finding the graphics chips…");
            IReadOnlyList<GpuMemoryAdapter> allAdapters;
            try { allAdapters = LastAdapters = await StressTaskScheduler.Run(source.ListAdapters, scanCt).ConfigureAwait(false); }
            catch (OperationCanceledException) when (scanCt.IsCancellationRequested)
            {
                if (callerCt.IsCancellationRequested) throw new OperationCanceledException(callerCt);
                return AreaReport.ScanCancelled() with { Summary = $"{Kind(mode, true)} graphics memory test cancelled: the graphics memory was freed" };
            }
            catch (Exception ex)
            {
                var why = "The graphics chips couldn't be listed: " + ex.Message;
                LogWarn("GPU memory: " + why);
                return new AreaReport([], why, DiagnosticStatus.Error) { CouldNotRunReason = why };
            }
            if (callerCt.IsCancellationRequested) throw new OperationCanceledException(callerCt);
            if (scanCt.IsCancellationRequested)
                return AreaReport.ScanCancelled() with { Summary = $"{Kind(mode, true)} graphics memory test cancelled: the graphics memory was freed" };
            if (allAdapters.Count == 0)
            {
                // Windows names the Basic Render Driver; Linux has no such adapter, so the reason is the missing driver instead.
                var why = Localization.OsTerminology.IsNonWindows
                    ? "Not supported: no graphics chip with a usable driver was found. Install or update the graphics driver and try again."
                    : "Not supported: Windows made no graphics chip available to this app (Basic Render Driver or Remote Desktop only)";
                return new AreaReport([], why, DiagnosticStatus.Warning) { NotOnThisPc = true };
            }

            var adapters = !string.IsNullOrWhiteSpace(selectedId)
                ? allAdapters.Where(a => string.Equals(a.Id, selectedId, StringComparison.OrdinalIgnoreCase)).ToList()
                : [.. allAdapters];
            if (adapters.Count == 0) adapters = [.. allAdapters];
            if (adapters.Count == allAdapters.Count) LastResults = null;
            if (_suiteTime is not null) opts = opts with { Duration = PerChip() };

            var started = DateTimeOffset.Now;
            var lastUiReportTicks = 0L;
            var minUiIntervalTicks = TimeSpan.FromMilliseconds(500).Ticks;
            for (var i = 0; i < adapters.Count; i++)
            {
                if (scanCt.IsCancellationRequested) break;
                var a = adapters[i];
                var samples = new List<StressThermalSample>();
                lock (_thermalGate)
                {
                    _activeAdapterId = a.Id;
                    _liveSeries = null;
                }
                var test = new GpuMemoryTest(source, sensors, clockFactory?.Invoke(), Logger);
                var index = i;
                var p = new InlineProgress(x =>
                {
                    LastProgress = x;
                    if (x.TemperatureC is { } tempC)
                    {
                        var sec = x.Elapsed.TotalSeconds;
                        lock (_thermalGate)
                        {
                            if (samples.Count == 0 || sec - samples[^1].ElapsedSeconds >= 0.45)
                            {
                                if (samples.Count >= MaxThermalSamples) samples.RemoveAt(0);
                                samples.Add(new StressThermalSample(sec, tempC));
                                var isIntegrated = a.Integrated;
                                _liveSeries = new StressThermalSeries(
                                    isIntegrated ? "CPU / package °C" : "GPU °C",
                                    isIntegrated ? 100 : 95,
                                    isIntegrated ? "CPU / package limit (100 °C)" : "GPU limit (95 °C)",
                                    PlannedDurationSeconds: Math.Max(1, x.Duration.TotalSeconds),
                                    Samples: [.. samples]);
                            }
                        }
                    }
                    if (scanCt.IsCancellationRequested) return;
                    var nowTicks = Environment.TickCount64 * TimeSpan.TicksPerMillisecond;
                    if (lastUiReportTicks != 0 && nowTicks - lastUiReportTicks < minUiIntervalTicks) return;
                    lastUiReportTicks = nowTicks;
                    var overall = (index + x.Fraction) / adapters.Count * 100;
                    var text = $"{Kind(mode, true)} graphics memory test{(adapters.Count > 1 ? $" {index + 1} of {adapters.Count}" : "")}: {x.Adapter}, pass {x.Pass}, "
                        + $"{x.TestedBytes / GpuMemoryPlan.MB:N0} MB, {(x.Errors == 0 ? "no errors" : Plural((int)Math.Min(x.Errors, int.MaxValue), "error"))}";
                    progress.ReportStep((int)Math.Round(overall), 100, text);
                    RaiseUpdated(new DiagnosticResult<double>(Name, DiagnosticStatus.Running, text, started, overall));
                });
                var r = await test.RunAsync(a, opts, i, adapters.Count, p, scanCt).ConfigureAwait(false);
                results.Add(r);
                lock (_thermalGate)
                {
                    if (r.Outcome != GpuMemoryOutcome.Cancelled)
                        _resultsByAdapter[a.Id] = r;
                    if (_liveSeries is { Samples.Count: > 0 } doneSeries)
                        _seriesByAdapter[a.Id] = doneSeries;
                    _liveSeries = null;
                    _activeAdapterId = null;
                }
                if (r.Outcome == GpuMemoryOutcome.Cancelled) break;
            }

            if (!scanCt.IsCancellationRequested && results.All(r => r.Outcome != GpuMemoryOutcome.Cancelled))
            {
                // Combine this run's results with any other adapter's latest result in hardware order.
                lock (_thermalGate)
                {
                    var merged = new List<GpuMemoryAdapterResult>(allAdapters.Count);
                    foreach (var a in allAdapters)
                    {
                        var current = results.FirstOrDefault(r => string.Equals(r.Adapter.Id, a.Id, StringComparison.OrdinalIgnoreCase));
                        if (current is not null) merged.Add(current);
                        else if (_resultsByAdapter.TryGetValue(a.Id, out var prior)) merged.Add(prior);
                    }
                    if (merged.Count > 0) results = merged;
                }
            }
        }
        finally
        {
            LastProgress = null;
            lock (_thermalGate) { _liveSeries = null; _activeAdapterId = null; }
        }
        LastResults = results;
        if (callerCt.IsCancellationRequested) throw new OperationCanceledException(callerCt);
        if (scanCt.IsCancellationRequested || results.Any(r => r.Outcome == GpuMemoryOutcome.Cancelled))
            return AreaReport.ScanCancelled() with { Summary = $"{Kind(mode, true)} graphics memory test cancelled: the graphics memory was freed" };
        return Report(results, mode);
    }

    public static AreaReport Report(IReadOnlyList<GpuMemoryAdapterResult> results, GpuMemoryMode mode)
    {
        var cards = results.Select((r, i) => Card(r, i)).ToList();
        var summary = string.Join(" · ", cards.Select(c => results.Count > 1 ? $"{c.Title}: {c.Headline}" : c.Headline));
        var status = AreaReport.Worst(cards.Select(c => c.Level));
        var report = new AreaReport(cards, summary, status)
        {
            KeyMetrics =
            [
                new KeyMetric("TestedMb", "Graphics memory tested", results.Sum(r => r.TestedMb), "MB", MetricTrend.HigherIsBetter),
                new KeyMetric("Errors", "Graphics memory errors", results.Sum(r => r.Errors), "", MetricTrend.LowerIsBetter),
            ],
        };
        if (results.All(r => r.Outcome == GpuMemoryOutcome.CouldNotRun))
            return report with { Status = DiagnosticStatus.Error, CouldNotRunReason = "No graphics chip could be tested: " + string.Join(" · ", results.Select(r => $"{r.Adapter.Name}: {r.Reason}")) };
        return report;
    }

    public static AreaLevel Level(GpuMemoryAdapterResult r) => r.Outcome switch
    {
        GpuMemoryOutcome.ErrorsFound or GpuMemoryOutcome.DriverReset or GpuMemoryOutcome.Hung => AreaLevel.Error,
        GpuMemoryOutcome.Passed => r.TestedFraction < GpuMemoryPlan.WarnBelowFraction ? AreaLevel.Warning : AreaLevel.Ok,
        GpuMemoryOutcome.NotSupported => AreaLevel.Neutral,
        _ => AreaLevel.Warning,
    };

    public static string Headline(GpuMemoryAdapterResult r)
    {
        var tested = Mb(r.TestedBytes);
        var share = $"{r.TestedFraction * 100:0}%";
        return r.Outcome switch
        {
            GpuMemoryOutcome.Passed when r.TestedFraction < GpuMemoryPlan.WarnBelowFraction =>
                $"No errors, but only {tested} ({share} of {Mb(r.MemoryBytes)}) could be tested; close other apps and games and run it again",
            GpuMemoryOutcome.Passed => $"Passed: {tested} ({share}) tested, {Plural(r.Passes, "pass", "passes")}, no errors",
            GpuMemoryOutcome.ErrorsFound => $"Failed: {Plural((int)Math.Min(r.Errors, int.MaxValue), "wrong value")} in {tested} of graphics memory",
            GpuMemoryOutcome.DriverReset => "Failed: the graphics driver stopped responding during the test (device removed)",
            GpuMemoryOutcome.Hung => "Failed: the graphics chip stopped responding during the test",
            GpuMemoryOutcome.Overheated => $"Stopped early: the PC got too hot ({Plural(r.Passes, "pass", "passes")} finished, no errors so far)",
            GpuMemoryOutcome.Cancelled => "Cancelled",
            GpuMemoryOutcome.NotSupported => "Not supported: " + r.Reason,
            _ => "Couldn't test: " + r.Reason,
        };
    }

    private static AreaCard Card(GpuMemoryAdapterResult r, int index)
    {
        var id = "gpu-" + index.ToString(CultureInfo.InvariantCulture);
        var level = Level(r);
        var meta = Meta(r);
        string[] columns = ["Offset", "Expected", "Read back", "Wrong bits", "Pattern", "Pass"];
        var rows = r.FirstErrors.Select(e => new AreaRow(AreaLevel.Error,
        [
            "0x" + e.ByteOffset.ToString("X", CultureInfo.InvariantCulture), "0x" + e.Expected.ToString("X8", CultureInfo.InvariantCulture),
            "0x" + e.Actual.ToString("X8", CultureInfo.InvariantCulture), Bits(e.FlippedBits), GpuMemoryStep.PatternName(e.Pattern),
            e.Pass.ToString(CultureInfo.InvariantCulture),
        ], SortKeys: [e.ByteOffset.ToString("D16", CultureInfo.InvariantCulture), null, null, null, null, null])).ToList();
        var note = r.Outcome switch
        {
            GpuMemoryOutcome.ErrorsFound => "The graphics memory didn't hold what was written. That causes artifacts, crashes and freezes in games and video. "
                + "Run the test again to confirm; if it fails again the graphics card (or, for built-in graphics, the PC's memory) needs repair or replacement."
                + (r.Errors > r.FirstErrors.Count ? $" The first {r.FirstErrors.Count} wrong values are listed." : ""),
            GpuMemoryOutcome.DriverReset => $"Windows reset the graphics driver while its memory was being tested ({r.Reason}). Update the graphics driver and run it again; "
                + "if it keeps happening, the graphics hardware may be faulty. Crashes & unexpected restarts shows the driver resets Windows logged.",
            GpuMemoryOutcome.Hung => "A test step never finished. Restart the PC, update the graphics driver and run it again.",
            GpuMemoryOutcome.Overheated => "The test stopped to protect the PC. Check that the fans spin and the vents aren't blocked, then run it again.",
            _ => null,
        };
        var card = new AreaCard(id, r.Adapter.Name, level, Headline(r), meta, columns, rows,
            EmptyText: r.Outcome == GpuMemoryOutcome.Passed ? "Every value read back matched what was written." : "No wrong values were found.", Note: note, PreserveRowOrder: true);
        return r.Outcome is GpuMemoryOutcome.DriverReset or GpuMemoryOutcome.Hung
            ? card with { RunCheck = new AreaCheckLink(ModuleSlugs.Crashes, "Check graphics driver crashes") }
            : card;
    }

    private static string Meta(GpuMemoryAdapterResult r)
    {
        var parts = new List<string>
        {
            r.Adapter.Integrated ? $"Built-in graphics (shares the PC's memory, up to {Mb(r.MemoryBytes)} tested)" : $"{Mb(r.MemoryBytes)} dedicated memory",
            $"{Kind(r.Mode)} test",
        };
        if (r.TestedBytes > 0) parts.Add($"{Mb(r.TestedBytes)} tested in {Plural(r.Blocks, "block")}");
        if (r.Passes > 0) parts.Add(Plural(r.Passes, "pass", "passes"));
        if (r.MaxTemperatureC is { } t) parts.Add($"{(r.TemperatureFromGpu ? "GPU" : "CPU")} up to {t:0}°C" + (r.StartTemperatureC is { } s ? $" (started at {s:0}°C)" : ""));
        else parts.Add("GPU temperature not reported");
        parts.Add($"ran {Clock(r.Ran)}");
        return string.Join(" · ", parts);
    }

    /// <summary>The bit numbers set in <paramref name="mask"/> ("3, 17").</summary>
    public static string Bits(uint mask)
    {
        var bits = Enumerable.Range(0, 32).Where(b => (mask & (1u << b)) != 0).ToList();
        return bits.Count == 0 ? "" : bits.Count > 8 ? $"{bits.Count} bits" : "bit " + string.Join(", ", bits);
    }

    public static string Mb(long bytes) => bytes >= 1024 * GpuMemoryPlan.MB
        ? (bytes / (1024.0 * GpuMemoryPlan.MB)).ToString("0.#", CultureInfo.InvariantCulture) + " GB"
        : (bytes / GpuMemoryPlan.MB).ToString("N0", CultureInfo.InvariantCulture) + " MB";

    private static string Clock(TimeSpan t) => t.TotalMinutes >= 1 ? $"{(int)t.TotalMinutes} min {t.Seconds} s" : $"{t.Seconds} s";

    public static string Kind(GpuMemoryMode mode, bool capital = false) => (mode, capital) switch
    {
        (GpuMemoryMode.Extended, false) => "extended",
        (GpuMemoryMode.Extended, true) => "Extended",
        (_, false) => "quick",
        _ => "Quick",
    };

    public static string ModeArg(GpuMemoryMode mode) => mode == GpuMemoryMode.Extended ? "extended" : "quick";

    private sealed class InlineProgress(Action<GpuMemoryProgress> a) : IProgress<GpuMemoryProgress> { public void Report(GpuMemoryProgress value) => a(value); }
}
