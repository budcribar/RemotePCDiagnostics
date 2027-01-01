using System.Diagnostics;
using System.Globalization;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Core.Npu;

/// <summary>
/// Detects NPUs, checks driver health, and runs a sustained matrix-multiply (or queue round-trip) stress loop on each one with a watchdog
/// for the Stress tests page's Short (1 min) or Extended (5 min) length. Re-runs the workload until that time has elapsed while sampling
/// temperature, fan RPM, NPU load % and throughput for live and QA report charting. Fully automatic.
/// One instance per NPU (keyed on its PnP hardware id); a PC without an NPU doesn't show the test. Each NPU gets the whole time budget.
/// </summary>
public sealed class NpuTestModule(INpuIo io, ILogger? log = null, ISensorProvider? sensors = null, Func<IStressClock>? clockFactory = null)
    : OnDemandModuleBase(log), INpuTestModule, IInstanceSummary, ILiveProgressSource, IStressThermalSource
{
    public const string ModuleName = ModuleSlugs.NpuTest;
    public static readonly TimeSpan DefaultDuration = NpuTestLimits.DefaultDuration;
    public static readonly TimeSpan MaxDuration = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan WatchdogGrace = NpuTestLimits.WatchdogGrace;
    /// <summary>Square matrix size (256×256 floats = 256 KB per matrix).</summary>
    public const int MatrixSize = 256;
    public const int MaxMatrixSize = NpuTestLimits.MaxMatrixSize;
    /// <summary>No practical cap: the time budget ends the run (a fixed count ended a 5-minute run early on a fast NPU).</summary>
    public const int MaxIterations = int.MaxValue;
    private const int MaxThermalSamples = 600;
    /// <summary>Largest allowed |device − CPU| per element (K=256, inputs in [-1,1]; allows native FP16/BF16 NPU accumulation while still catching corrupted/zero/NaN outputs).</summary>
    public const double MaxAbsError = 0.25;
    /// <summary>Device slower than the single-thread CPU reference by more than this = Warning.</summary>
    public const double SlowFactor = 20;

    private readonly object _seriesGate = new();
    private LiveProgress? _liveProgress;
    private StressThermalSeries? _liveSeries;
    private NpuTestReport? _lastReport;

    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.NpuTest;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "NPU (AI accelerator) test");
    protected override string CancelledMessage => "The NPU test was cancelled.";
    public NpuTestSettings Settings { get; } = new();

    /// <summary>Short = 1 minute, Extended = 5 minutes, like every stress test.</summary>
    public void ApplyStressMode(StressSuiteMode mode) => Settings.Duration = StressSuiteDurations.PerTest(mode);

    public event EventHandler? LiveProgressChanged;
    public LiveProgress? LiveProgress { get { lock (_seriesGate) return _liveProgress; } }
    public StressThermalSeries? ThermalSeries
    {
        get
        {
            lock (_seriesGate)
                return _liveSeries ?? _lastReport?.ThermalSeries;
        }
    }

    /// <summary>Longest the one-time presence check may take before the NPU test is treated as absent (hidden).</summary>
    public static readonly TimeSpan DetectionTimeout = TimeSpan.FromSeconds(20);
    private Task<bool>? _detect;
    private volatile bool _present;

    public bool IsPresent => _present;

    /// <summary>One cached detection on a background thread. Exceptions, an empty list or a timeout = no NPU (the test stays hidden).</summary>
    public Task<bool> DetectPresenceAsync(CancellationToken ct = default)
    {
        lock (Gate) _detect ??= DetectCoreAsync();
        return ct.CanBeCanceled ? _detect.WaitAsync(ct) : _detect;
    }

    private async Task<bool> DetectCoreAsync()
    {
        try
        {
            var list = await Task.Run(() => io.ListDevices()).WaitAsync(DetectionTimeout).ConfigureAwait(false);
            _present = list is { Count: > 0 };
            Log($"{Name}: presence check found {list?.Count ?? 0} NPU(s){(_present ? "" : "; test hidden")}");
        }
        catch (Exception ex) { _present = false; LogWarn($"{Name}: presence check failed, test hidden: {ex.Message}"); }
        return _present;
    }

    public static ModuleInstance InstanceOf(NpuDevice d) => new(InstanceKeys.From(d.HardwareId is { Length: > 0 } hw ? hw + "|" + d.Id : d.Id), d.Name, d.Id);

    /// <summary>Lists NPUs (bounded by <see cref="DetectionTimeout"/>); runs nothing on them.</summary>
    public async Task<ModuleDetection> DetectAsync(CancellationToken ct = default)
    {
        IReadOnlyList<NpuDevice> list;
        try { list = await Task.Run(() => io.ListDevices(), ct).WaitAsync(DetectionTimeout, ct).ConfigureAwait(false) ?? []; }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _present = false;
            LogWarn($"{Name}: detection failed, test hidden: {ex.Message}");
            return ModuleDetection.NotApplicable("Couldn't look for an NPU");
        }
        _present = list.Count > 0;
        Log($"{Name}: found {list.Count} NPU(s){(_present ? "" : "; test hidden")}");
        return list.Count == 0 ? ModuleDetection.NotApplicable("This PC has no NPU (AI accelerator), or Windows has no driver for it")
            : ModuleDetection.For(list.Select(InstanceOf));
    }

    /// <summary>Tests one NPU with the whole time budget.</summary>
    public Task<DiagnosticResult> RefreshAsync(ModuleInstance instance, IProgress<string>? progress, CancellationToken ct = default) =>
        RunGuardedAsync(async token =>
        {
            try
            {
                ResetLiveState();
                var budget = ClampDuration(Settings.Duration);
                var device = (await Task.Run(Devices, token).ConfigureAwait(false)).FirstOrDefault(d => d.Id == instance.Details);
                if (device is null) return CouldNotRun.Result(Name, $"{instance.Label} is no longer connected.");
                var (a, b) = Inputs(MatrixSize);
                float[] reference = [];
                var cpu = await StressTaskScheduler.Run(() => CpuBaseline(a, b, MatrixSize, out reference), token).ConfigureAwait(false);
                progress?.Report($"Testing {device.Name}…");
                var report = await TestDeviceCoreAsync(io, device, a, b, reference, cpu, budget, WatchdogGrace, token, Logger,
                    sensors, clockFactory?.Invoke(), SetLiveState).ConfigureAwait(false);
                Log($"{Name}: {device.Name}: {report.Verdict} {report.Message}");
                var full = new NpuTestReport([report], MatrixSize, budget, report.Verdict, null) { ThermalSeries = report.ThermalSeries };
                FinishLiveState(full);
                return ToResult(full);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { ClearLiveOnly(); throw; }
            catch (Exception ex)
            {
                ClearLiveOnly();
                LogError($"{Name}: {ex}");
                return new DiagnosticResult(Name, DiagnosticStatus.Error, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Npu.CouldNotFinish"), DateTimeOffset.Now);
            }
        }, ct);

    /// <summary>One report listing every NPU's latest result, for the page.</summary>
    public object? Combine(IReadOnlyList<DiagnosticResult> instanceResults)
    {
        var reports = instanceResults.Select(r => r.Payload).OfType<NpuTestReport>().ToList();
        if (reports.Count == 0) return null;
        var devices = reports.SelectMany(r => r.Devices).ToList();
        var overall = Worst(devices.Select(d => d.Verdict));
        var chosenSeries = (devices.FirstOrDefault(d => d.Verdict == overall && d.ThermalSeries is { Samples.Count: > 0 })
            ?? devices.FirstOrDefault(d => d.ThermalSeries is { Samples.Count: > 0 }))?.ThermalSeries
            ?? reports.Select(r => r.ThermalSeries).FirstOrDefault(s => s is { Samples.Count: > 0 });
        var combined = new NpuTestReport(devices, MatrixSize, reports.Max(r => r.Budget), overall,
            reports.Select(r => r.Notice).FirstOrDefault(n => n is not null))
        {
            ThermalSeries = chosenSeries,
        };
        lock (_seriesGate) _lastReport = combined;
        return combined;
    }

    public IReadOnlyList<NpuDevice> Devices()
    {
        try { return io.ListDevices(); }
        catch (Exception ex) { LogWarn($"{Name}: device list failed: {ex.Message}"); return []; }
    }

    public static TimeSpan ClampDuration(TimeSpan d) => d <= TimeSpan.Zero ? DefaultDuration : d > MaxDuration ? MaxDuration : d;

    protected override async Task<DiagnosticResult> RunCoreAsync(IProgress<string>? progress, CancellationToken ct)
    {
        try { return await RunAllDevicesAsync(progress, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { ClearLiveOnly(); throw; }
        catch (Exception ex)
        {
            ClearLiveOnly();
            LogError($"{Name}: {ex}");
            return new DiagnosticResult(Name, DiagnosticStatus.Error, "The NPU test couldn't finish on this PC. Please try again.", DateTimeOffset.Now);
        }
    }

    private async Task<DiagnosticResult> RunAllDevicesAsync(IProgress<string>? progress, CancellationToken ct)
    {
        ResetLiveState();
        progress?.Report("Looking for an NPU…");
        var devices = await Task.Run(Devices, ct).ConfigureAwait(false);
        var budget = ClampDuration(Settings.Duration);
        if (devices.Count == 0)
        {
            Log($"{Name}: no NPU found");
            var empty = new NpuTestReport([], MatrixSize, budget, NpuVerdict.NoNpu, "This PC has no NPU (AI accelerator), or Windows has no driver for it.");
            FinishLiveState(empty);
            return ToResult(empty);
        }
        var (a, b) = Inputs(MatrixSize);
        float[] reference = [];
        var cpu = await StressTaskScheduler.Run(() => CpuBaseline(a, b, MatrixSize, out reference), ct).ConfigureAwait(false);
        var per = budget / devices.Count;
        var reports = new List<NpuDeviceReport>();
        foreach (var d in devices)
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report($"Testing {d.Name}…");
            reports.Add(await TestDeviceCoreAsync(io, d, a, b, reference, cpu, per, WatchdogGrace, ct, Logger,
                sensors, clockFactory?.Invoke(), SetLiveState).ConfigureAwait(false));
        }
        var overall = Worst(reports.Select(r => r.Verdict));
        var chosenSeries = (reports.FirstOrDefault(r => r.Verdict == overall && r.ThermalSeries is { Samples.Count: > 0 })
            ?? reports.FirstOrDefault(r => r.ThermalSeries is { Samples.Count: > 0 }))?.ThermalSeries;
        var rep = new NpuTestReport(reports, MatrixSize, budget, overall, null) { ThermalSeries = chosenSeries };
        FinishLiveState(rep);
        Log($"{Name}: {rep.Overall}; " + string.Join("; ", reports.Select(r => $"{r.Device.Name}: {r.Verdict} {r.Message}")));
        return ToResult(rep);
    }

    private void ResetLiveState()
    {
        lock (_seriesGate)
        {
            _liveProgress = null;
            _liveSeries = null;
            _lastReport = null;
        }
        LiveProgressChanged?.Invoke(this, EventArgs.Empty);
    }

    private void SetLiveState(LiveProgress live, StressThermalSeries? series)
    {
        lock (_seriesGate)
        {
            _liveProgress = live;
            _liveSeries = series;
        }
        LiveProgressChanged?.Invoke(this, EventArgs.Empty);
    }

    private void FinishLiveState(NpuTestReport report)
    {
        lock (_seriesGate)
        {
            _liveProgress = null;
            _liveSeries = null;
            _lastReport = report;
        }
        LiveProgressChanged?.Invoke(this, EventArgs.Empty);
    }

    private void ClearLiveOnly()
    {
        lock (_seriesGate)
        {
            _liveProgress = null;
            _liveSeries = null;
        }
        LiveProgressChanged?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Driver check, watchdog-bounded sustained workload loop, then the decision table. Public for tests.</summary>
    public static Task<NpuDeviceReport> TestDeviceAsync(INpuIo io, NpuDevice d, float[] a, float[] b, float[] reference, double cpuMs,
        TimeSpan budget, TimeSpan grace, CancellationToken ct, ILogger? log = null) =>
        TestDeviceCoreAsync(io, d, a, b, reference, cpuMs, budget, grace, ct, log, sensors: null, clock: null, onLive: null);

    internal static async Task<NpuDeviceReport> TestDeviceCoreAsync(
        INpuIo io,
        NpuDevice d,
        float[] a,
        float[] b,
        float[] reference,
        double cpuMs,
        TimeSpan budget,
        TimeSpan grace,
        CancellationToken ct,
        ILogger? log,
        ISensorProvider? sensors,
        IStressClock? clock,
        Action<LiveProgress, StressThermalSeries?>? onLive)
    {
        if (!d.DriverHealthy)
            return Report(d, NpuVerdict.DriverProblem, null, cpuMs, null, null);
        if (!d.HasAdapter)
            return Report(d, NpuVerdict.NoAdapter, null, cpuMs, null, null);

        var clk = clock ?? new StopwatchStressClock();
        var start = clk.Elapsed;
        var n = (int)Math.Sqrt(a.Length);
        var flopsPerOp = 2.0 * n * n * n;
        var sensorsOk = SafeSensorsAvailable(sensors, log);
        // NPU load % (Windows: PDH "NPU engine" counters). Only for real runs (onLive set), not the static test entry point.
        INpuUtilizationSampler? utilSampler = null;
        if (onLive is not null)
        {
            try { utilSampler = io.StartUtilizationSampler(d); }
            catch (Exception ex) { log.Warn($"NpuTest: {d.Name} utilization sampler failed: {ex.Message}"); }
        }

        var sampleGate = new object();
        var thermalSamples = new List<StressThermalSample>();
        var gflopsSamples = new List<StressThermalSample>();
        double? criticalC = null;
        double? maxTempC = null;

        long completedIterations = 0;
        double completedComputeMs = 0;
        long currentSliceIterations = 0;
        double currentSliceMs = 0;
        var activeKind = NpuWorkloadKind.None;

        StressThermalSeries? BuildCurrentSeries()
        {
            lock (sampleGate)
            {
                if (thermalSamples.Any(s => s.PrimaryTempC is not null || s.UtilizationPercent is not null))
                {
                    var lim = criticalC ?? 100;
                    var limLabel = criticalC is { } c ? $"Limit ({c:0} °C)" : "Tj max (100 °C)";
                    return new StressThermalSeries("CPU °C", lim, limLabel,
                        PlannedDurationSeconds: Math.Max(1, budget.TotalSeconds),
                        Samples: [.. thermalSamples],
                        UtilizationLabel: thermalSamples.Any(s => s.UtilizationPercent is not null) ? "NPU load %" : null);
                }
                if (gflopsSamples.Count > 0)
                {
                    return new StressThermalSeries("NPU GFLOPS", null,
                        PlannedDurationSeconds: Math.Max(1, budget.TotalSeconds),
                        Samples: [.. gflopsSamples],
                        PrimaryUnit: "GFLOPS");
                }
                return null;
            }
        }

        void RecordTick(bool force)
        {
            var elapsed = clk.Elapsed - start;
            if (elapsed < TimeSpan.Zero) elapsed = TimeSpan.Zero;
            var sec = Math.Min(budget.TotalSeconds, elapsed.TotalSeconds);
            var (tempC, fanRpm, critC) = sensorsOk ? ReadSocSensors(sensors, log) : (null, null, null);
            double? util = null;
            if (Volatile.Read(ref utilSampler) is { } us)
            {
                try { util = us.Sample(); } catch { }
            }
            var totalIters = Volatile.Read(ref completedIterations) + Volatile.Read(ref currentSliceIterations);
            var totalMs = completedComputeMs + Volatile.Read(ref currentSliceMs);
            double? liveGflops = totalIters > 0 && totalMs > 0 && activeKind is NpuWorkloadKind.MatMulComputeShader or NpuWorkloadKind.None
                ? flopsPerOp * totalIters / (totalMs * 1e6)
                : null;

            lock (sampleGate)
            {
                if (critC is { } c) criticalC = c;
                if (tempC is { } t) maxTempC = maxTempC is { } prev ? Math.Max(prev, t) : t;

                if (tempC is not null || fanRpm is not null || util is not null)
                {
                    if (force || thermalSamples.Count == 0 || sec - thermalSamples[^1].ElapsedSeconds >= 0.45)
                    {
                        if (thermalSamples.Count >= MaxThermalSamples) thermalSamples.RemoveAt(0);
                        thermalSamples.Add(new StressThermalSample(sec, tempC, FanRpm: fanRpm, UtilizationPercent: util));
                    }
                }
                if (liveGflops is > 0)
                {
                    if (force || gflopsSamples.Count == 0 || sec - gflopsSamples[^1].ElapsedSeconds >= 0.45)
                    {
                        if (gflopsSamples.Count >= MaxThermalSamples) gflopsSamples.RemoveAt(0);
                        gflopsSamples.Add(new StressThermalSample(sec, Math.Round(liveGflops.Value, 1), FanRpm: fanRpm));
                    }
                }
            }

            if (onLive is not null)
            {
                var shownElapsed = elapsed > budget ? budget : elapsed;
                var frac = budget <= TimeSpan.Zero ? 1.0 : Math.Clamp(shownElapsed / budget, 0, 1);
                // CPU temperature and NPU load are on the live chart, so the header shows only the NPU's name and, on its own line, GFLOPS.
                var reading = liveGflops is { } gf ? $"{gf.ToString("0.0", CultureInfo.InvariantCulture)} GFLOPS" : null;
                onLive(new LiveProgress($"{LiveProgress.Clock(shownElapsed)} of {LiveProgress.Clock(budget)}", frac, [d.Name], Reading: reading), BuildCurrentSeries());
            }
        }

        RecordTick(force: true);

        using var samplerCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var samplerTask = Task.Run(async () =>
        {
            try
            {
                while (!samplerCts.IsCancellationRequested)
                {
                    await clk.DelayAsync(TimeSpan.FromSeconds(1), samplerCts.Token).ConfigureAwait(false);
                    RecordTick(force: false);
                }
            }
            catch (OperationCanceledException) { }
        }, CancellationToken.None);

        NpuWorkloadResult? firstResult = null;
        double? worstErr = null;
        string? lastAdapter = null;
        string? lastNote = null;

        try
        {
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                var elapsed = clk.Elapsed - start;
                var remaining = budget - elapsed;
                if (firstResult is not null && remaining <= TimeSpan.Zero)
                    break;
                var sliceBudget = remaining > TimeSpan.Zero ? remaining : TimeSpan.FromMilliseconds(10);
                Volatile.Write(ref currentSliceIterations, 0);
                Volatile.Write(ref currentSliceMs, 0);

                var req = new NpuWorkloadRequest(n, a, b, sliceBudget, MaxIterations, (iters, sliceElapsed) =>
                {
                    Volatile.Write(ref currentSliceIterations, iters);
                    Volatile.Write(ref currentSliceMs, Math.Max(0.001, sliceElapsed.TotalMilliseconds));
                });

                var sliceStart = clk.Elapsed;
                // The driver call runs on its own task; if it hangs we stop waiting (abandon it) and report, so the app never freezes.
                var work = StressTaskScheduler.Run(() => io.RunWorkloadAsync(d, req, ct), CancellationToken.None);
                NpuWorkloadResult res;
                try { res = await work.WaitAsync(sliceBudget + grace, ct).ConfigureAwait(false); }
                catch (TimeoutException)
                {
                    _ = work.ContinueWith(t => _ = t.Exception, TaskScheduler.Default); // observe a late fault
                    log.Warn($"NpuTest: {d.Name} timed out after {sliceBudget + grace}");
                    return Report(d, NpuVerdict.TimedOut, null, cpuMs, null, null, maxTempC, BuildCurrentSeries());
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (NpuDirect3DUnsupportedException ex)
                {
                    log.Info($"NpuTest: {d.Name} does not support Direct3D 12: {ex.Message}");
                    return Report(d, NpuVerdict.NoAdapter, null, cpuMs, null, ex.Message, maxTempC, BuildCurrentSeries());
                }
                catch (Exception ex)
                {
                    log.Error($"NpuTest: {d.Name} workload failed: {ex}");
                    return Report(d, NpuVerdict.WorkloadFailed, null, cpuMs, null, ex.Message, maxTempC, BuildCurrentSeries());
                }

                firstResult ??= res;
                activeKind = res.Kind;
                lastAdapter = res.AdapterDescription ?? lastAdapter;
                lastNote = res.Note ?? lastNote;

                double? sliceErr = res.Output is null ? null : MaxError(res.Output, reference);
                if (sliceErr is { } se)
                    worstErr = worstErr is { } prevErr ? (double.IsNaN(se) || double.IsNaN(prevErr) ? double.NaN : Math.Max(prevErr, se)) : se;

                var sliceVerdict = Decide(res, sliceErr, cpuMs);
                Interlocked.Add(ref completedIterations, Math.Max(0, res.Iterations));
                completedComputeMs += Math.Max(0.001, res.AverageMs * Math.Max(1, res.Iterations));
                Volatile.Write(ref currentSliceIterations, 0);
                Volatile.Write(ref currentSliceMs, 0);

                RecordTick(force: false);

                // Stop immediately if this pass failed, mismatched, or could not run a full compute workload.
                if (sliceVerdict is not (NpuVerdict.Pass or NpuVerdict.SmokeOnly or NpuVerdict.Slow))
                    return Report(d, sliceVerdict, res, cpuMs, worstErr, lastNote, maxTempC, BuildCurrentSeries());

                var nowElapsed = clk.Elapsed - start;
                if (nowElapsed >= budget)
                    break;

                // If a single RunWorkloadAsync call returned much faster than the requested slice (e.g. a batch-at-a-time backend or a
                // synchronous test fake), yield briefly before re-running so we keep steady sampling without tight-loop GC churn.
                var sliceWall = clk.Elapsed - sliceStart;
                var left = budget - nowElapsed;
                if (sliceWall < TimeSpan.FromMilliseconds(25) && left > TimeSpan.Zero)
                {
                    var pause = left < TimeSpan.FromMilliseconds(25) ? left : TimeSpan.FromMilliseconds(25);
                    await clk.DelayAsync(pause, ct).ConfigureAwait(false);
                }
            }
        }
        finally
        {
            try { samplerCts.Cancel(); } catch { }
            try { await samplerTask.ConfigureAwait(false); } catch { }
            try { Interlocked.Exchange(ref utilSampler, null)?.Dispose(); } catch { }
        }

        RecordTick(force: true);

        var totalRuns = (int)Math.Clamp(completedIterations, 1, int.MaxValue);
        var overallAvgMs = completedComputeMs / Math.Max(1, completedIterations);
        var aggregate = new NpuWorkloadResult(
            firstResult!.Kind,
            firstResult.Output,
            firstResult.FirstRunMs,
            overallAvgMs,
            totalRuns,
            lastAdapter,
            lastNote);

        return Report(d, Decide(aggregate, worstErr, cpuMs), aggregate, cpuMs, worstErr, lastNote, maxTempC, BuildCurrentSeries());
    }

    private static bool SafeSensorsAvailable(ISensorProvider? sensors, ILogger? log)
    {
        if (sensors is null) return false;
        try { return sensors.CheckAvailability().IsAvailable; }
        catch (Exception ex) { log.Warn($"NpuTest: sensor availability failed: {ex.Message}"); return false; }
    }

    private static (double? TempC, double? FanRpm, double? CriticalC) ReadSocSensors(ISensorProvider? sensors, ILogger? log)
    {
        if (sensors is null) return (null, null, null);
        try
        {
            var snap = sensors.Read();
            var cpu = snap.Readings.Where(r => r.SensorType == SensorKind.Temperature && r.HardwareType == HardwareKind.Cpu && r.IsLive).ToList();
            var hottest = cpu.OrderByDescending(r => r.Value).FirstOrDefault();
            var fans = snap.Readings.Where(r => r.SensorType == SensorKind.Fan && r.HasData && r.Value > 0).Select(r => r.Value).ToList();
            var fan = fans.Count > 0 ? fans.Max() : (double?)null;
            return (hottest?.Value, fan, hottest is null ? null : SensorThresholds.For(hottest)?.Critical);
        }
        catch (Exception ex)
        {
            log.Warn($"NpuTest: sensor read failed: {ex.Message}");
            return (null, null, null);
        }
    }

    /// <summary>Decision table for a workload that returned (driver/no-adapter/timeout/exception are handled before).</summary>
    public static NpuVerdict Decide(NpuWorkloadResult res, double? maxAbsError, double cpuAverageMs)
    {
        if (res.Kind == NpuWorkloadKind.None || res.Iterations <= 0) return NpuVerdict.WorkloadFailed;
        if (res.Kind == NpuWorkloadKind.MatMulComputeShader)
        {
            if (maxAbsError is null || double.IsNaN(maxAbsError.Value) || maxAbsError > MaxAbsError) return NpuVerdict.Mismatch;
            if (cpuAverageMs > 0 && res.AverageMs / cpuAverageMs > SlowFactor) return NpuVerdict.Slow;
            return NpuVerdict.Pass;
        }
        return NpuVerdict.SmokeOnly;
    }

    public static DiagnosticStatus StatusOf(NpuVerdict v) => v switch
    {
        NpuVerdict.Pass => DiagnosticStatus.Ok,
        NpuVerdict.NoNpu or NpuVerdict.NoAdapter or NpuVerdict.Slow or NpuVerdict.SmokeOnly => DiagnosticStatus.Warning,
        _ => DiagnosticStatus.Error,
    };

    /// <summary>Worst verdict across devices (errors beat warnings beat pass).</summary>
    public static NpuVerdict Worst(IEnumerable<NpuVerdict> vs)
    {
        var list = vs.ToList();
        if (list.Count == 0) return NpuVerdict.NoNpu;
        return list.OrderByDescending(v => StatusOf(v) switch { DiagnosticStatus.Error => 3, DiagnosticStatus.Warning => 2, _ => 1 })
            .ThenBy(v => (int)v).First();
    }

    private static NpuDeviceReport Report(NpuDevice d, NpuVerdict v, NpuWorkloadResult? res, double cpuMs, double? err, string? detail,
        double? maxTempC = null, StressThermalSeries? series = null)
    {
        double? gflops = res is { Kind: NpuWorkloadKind.MatMulComputeShader, AverageMs: > 0 } ? 2.0 * MatrixSizeOf(res) / (res.AverageMs * 1e6) : null;
        double? slow = res is { Kind: NpuWorkloadKind.MatMulComputeShader, AverageMs: > 0 } && cpuMs > 0 ? res.AverageMs / cpuMs : null;
        var tempSuffix = maxTempC is { } mt ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Npu.PeakSuffix", mt.ToString("0", CultureInfo.InvariantCulture)) : "";
        var msg = v switch
        {
            NpuVerdict.DriverProblem => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Npu.DriverProblem", d.ProblemCode is { } c and not 0 ? NpuDetection.ProblemText(c) : $"status {d.Status}"),
            NpuVerdict.NoAdapter => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Npu.NoAdapter"),
            NpuVerdict.TimedOut => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Npu.TimedOut"),
            NpuVerdict.WorkloadFailed => detail is { Length: > 0 }
                ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Npu.WorkloadFailedDetail", detail)
                : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Npu.WorkloadFailed"),
            NpuVerdict.Mismatch => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Npu.Mismatch", $"{err:0.####}", MaxAbsError),
            NpuVerdict.Slow => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Npu.Slow", $"{slow:0}", RemotePCDiagnostics.Core.History.MeasurementFormat.Significant(res!.AverageMs, CultureInfo.InvariantCulture), RemotePCDiagnostics.Core.History.MeasurementFormat.Significant(cpuMs, CultureInfo.InvariantCulture)),
            NpuVerdict.SmokeOnly => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Npu.SmokeOnly", res!.Iterations, RemotePCDiagnostics.Core.History.MeasurementFormat.Significant(res.AverageMs, CultureInfo.InvariantCulture), tempSuffix),
            NpuVerdict.Pass => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Npu.Pass", res!.Iterations, (gflops ?? 0).ToString("0.0", CultureInfo.InvariantCulture), RemotePCDiagnostics.Core.History.MeasurementFormat.Significant(res.AverageMs, CultureInfo.InvariantCulture), tempSuffix),
            _ => "No NPU found.",
        };
        return new NpuDeviceReport(d, v, msg, res?.Kind ?? NpuWorkloadKind.None, res?.FirstRunMs, res?.AverageMs, res?.Iterations ?? 0, gflops, cpuMs, slow, err,
            res?.AdapterDescription, detail, maxTempC)
        {
            ThermalSeries = series is { Samples.Count: > 1 } ? series : null,
        };
    }

    private static double MatrixSizeOf(NpuWorkloadResult r) { var n = r.Output is null ? MatrixSize : Math.Sqrt(r.Output.Length); return n * n * n; }

    public DiagnosticResult ToResult(NpuTestReport r)
    {
        var msg = r.Overall switch
        {
            NpuVerdict.NoNpu => "Skipped: No NPU found.",
            _ when r.Devices.Count == 1 => r.Devices[0].Message,
            _ => $"{r.Devices.Count(d => d.Verdict == NpuVerdict.Pass)} of {r.Devices.Count} NPUs passed. " + r.Devices.First(d => d.Verdict == r.Overall).Message,
        };
        return new DiagnosticResult<NpuTestReport>(Name, StatusOf(r.Overall), msg, DateTimeOffset.Now, r);
    }

    /// <summary>Deterministic inputs in [-1, 1].</summary>
    public static (float[] A, float[] B) Inputs(int n, int seed = 12345)
    {
        n = Math.Clamp(n, 1, MaxMatrixSize);
        var rnd = new Random(seed);
        var a = new float[n * n]; var b = new float[n * n];
        for (var i = 0; i < a.Length; i++) { a[i] = (float)(rnd.NextDouble() * 2 - 1); b[i] = (float)(rnd.NextDouble() * 2 - 1); }
        return (a, b);
    }

    /// <summary>Row-major C = A·B on the CPU (single thread, float accumulate like the shader).</summary>
    public static float[] CpuMatMul(float[] a, float[] b, int n)
    {
        var c = new float[n * n];
        for (var i = 0; i < n; i++)
            for (var k = 0; k < n; k++)
            {
                var aik = a[i * n + k];
                for (var j = 0; j < n; j++) c[i * n + j] += aik * b[k * n + j];
            }
        return c;
    }

    /// <summary>Average ms of a CPU matmul (3 runs, best), and the reference result.</summary>
    public static double CpuBaseline(float[] a, float[] b, int n, out float[] reference)
    {
        reference = CpuMatMul(a, b, n);
        var best = double.MaxValue;
        for (var i = 0; i < 3; i++) { var sw = Stopwatch.StartNew(); CpuMatMul(a, b, n); best = Math.Min(best, sw.Elapsed.TotalMilliseconds); }
        return best;
    }

    public static double MaxError(float[] got, float[] expected)
    {
        if (got.Length != expected.Length) return double.PositiveInfinity;
        double m = 0;
        for (var i = 0; i < got.Length; i++)
        {
            var e = Math.Abs((double)got[i] - expected[i]);
            if (double.IsNaN(e)) return double.NaN;
            if (e > m) m = e;
        }
        return m;
    }
}
