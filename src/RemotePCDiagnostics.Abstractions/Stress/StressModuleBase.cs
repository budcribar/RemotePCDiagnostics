using System.Collections.Concurrent;

namespace RemotePCDiagnostics.Core.Stress;

/// <summary>
/// Custom <see cref="TaskScheduler"/> for stressor workloads: executes tasks on dedicated background threads at
/// <see cref="ThreadPriority.BelowNormal"/> so heavy CPU, GPU, disk, and network stress loops never starve the UI thread
/// or the <see cref="ThreadPool"/> (keeping progress updates and Stop button clicks responsive). The threads opt out of Windows
/// efficiency mode (<see cref="StressThreadQos"/>), so a minimized or windowless app still stresses at full speed.
/// </summary>
public sealed class StressTaskScheduler : TaskScheduler
{
    private const int IdleTimeoutMs = 2000;
    private readonly ConcurrentQueue<Task> _queue = new();
    private readonly SemaphoreSlim _signal = new(0);
    private int _idleWorkers;

    public static new StressTaskScheduler Default { get; } = new(); // deliberately hides TaskScheduler.Default: callers want this scheduler
    public static TaskFactory Factory { get; } = new(Default);

    public static Task Run(Action action, CancellationToken cancellationToken = default) =>
        Task.Factory.StartNew(action, cancellationToken, TaskCreationOptions.DenyChildAttach, Default);

    public static Task<T> Run<T>(Func<T> function, CancellationToken cancellationToken = default) =>
        Task.Factory.StartNew(function, cancellationToken, TaskCreationOptions.DenyChildAttach, Default);

    public static Task Run(Func<Task> function, CancellationToken cancellationToken = default) =>
        Task.Factory.StartNew(function, cancellationToken, TaskCreationOptions.DenyChildAttach, Default).Unwrap();

    public static Task<T> Run<T>(Func<Task<T>> function, CancellationToken cancellationToken = default) =>
        Task.Factory.StartNew(function, cancellationToken, TaskCreationOptions.DenyChildAttach, Default).Unwrap();

    /// <summary>Runs <paramref name="threadCount"/> concurrent worker loops on dedicated <see cref="ThreadPriority.BelowNormal"/> threads.</summary>
    public static Task RunParallel(int threadCount, Action<int> body)
    {
        int count = Math.Max(1, threadCount);
        var tasks = new Task[count];
        for (int i = 0; i < count; i++)
        {
            int index = i;
            tasks[i] = Run(() => body(index), CancellationToken.None);
        }
        return Task.WhenAll(tasks);
    }

    protected override void QueueTask(Task task)
    {
        if (Interlocked.Decrement(ref _idleWorkers) < 0)
        {
            Interlocked.Increment(ref _idleWorkers);
            var thread = new Thread(WorkerLoop)
            {
                IsBackground = true,
                Priority = ThreadPriority.BelowNormal,
                Name = "StressWorker",
            };
            thread.Start();
        }
        _queue.Enqueue(task);
        _signal.Release();
    }

    private void WorkerLoop()
    {
        try { Thread.CurrentThread.Priority = ThreadPriority.BelowNormal; } catch { }
        StressThreadQos.DisableForCurrentThread(); // full speed even when the app has no visible window (see StressThreadQos)
        while (true)
        {
            if (!_signal.Wait(IdleTimeoutMs, CancellationToken.None))
            {
                int current = Volatile.Read(ref _idleWorkers);
                if (current > 0 && Interlocked.CompareExchange(ref _idleWorkers, current - 1, current) == current)
                    return;
                continue;
            }
            if (_queue.TryDequeue(out var task))
            {
                try
                {
                    if (Thread.CurrentThread.Priority != ThreadPriority.BelowNormal)
                        try { Thread.CurrentThread.Priority = ThreadPriority.BelowNormal; } catch { }
                    TryExecuteTask(task);
                }
                finally
                {
                    Interlocked.Increment(ref _idleWorkers);
                }
            }
        }
    }

    protected override bool TryExecuteTaskInline(Task task, bool taskWasPreviouslyQueued) =>
        !Thread.CurrentThread.IsThreadPoolThread && Thread.CurrentThread.Priority <= ThreadPriority.BelowNormal && !taskWasPreviouslyQueued && TryExecuteTask(task);

    protected override IEnumerable<Task> GetScheduledTasks() => _queue.ToArray();
}

/// <summary>Live progress of a stress test run with elapsed/duration fraction calculation.</summary>
public interface IStressProgress
{
    TimeSpan Elapsed { get; }
    TimeSpan Duration { get; }
    double Fraction => Duration <= TimeSpan.Zero ? 1 : Math.Clamp(Elapsed / Duration, 0, 1);
}

/// <summary>Base record for stress test progress snapshots that provides <see cref="Fraction"/> on the concrete record type.</summary>
public abstract record StressProgressBase(TimeSpan Elapsed, TimeSpan Duration) : IStressProgress
{
    [System.Text.Json.Serialization.JsonIgnore]
    public double Fraction => Duration <= TimeSpan.Zero ? 1 : Math.Clamp(Elapsed / Duration, 0, 1);
}

/// <summary>Self-describing stress test report: supplies its status, headline, and suite classification flags directly.</summary>
public interface IStressReport : IRunEnd
{
    string Headline { get; }
    DiagnosticStatus Status { get; }
    bool IsOverheated => false;
    bool IsStoppedByUser => RunEnd == RunEnd.Cancelled;
    bool IsCouldNotRun => RunEnd == RunEnd.CouldNotRun;
    bool IsUnavailable => false;
}

/// <summary>
/// A running test's progress in one shape, so the Stress tests page shows every test's progress in the same place (the test's header
/// card): a headline ("0:12 of 1:00"), a bar when the share done is known, a few short facts, a live reading on its own line
/// (the NPU test's GFLOPS) and a problem found so far.
/// </summary>
public sealed record LiveProgress(string Headline, double? Fraction = null, IReadOnlyList<string>? Facts = null, string? Problem = null, string? Reading = null)
{
    /// <summary>m:ss, as the stress pages show times ("0:12", "12:05").</summary>
    public static string Clock(TimeSpan t) => $"{(int)t.TotalMinutes}:{t.Seconds:00}";
    public static string OfTotal(IStressProgress p) => $"{Clock(p.Elapsed)} of {Clock(p.Duration)}";
}

/// <summary>A module that reports <see cref="LiveProgress"/> while it runs.</summary>
public interface ILiveProgressSource
{
    /// <summary>The current run's progress, or null before its first report.</summary>
    LiveProgress? LiveProgress { get; }
    event EventHandler? LiveProgressChanged;
}

/// <summary>One timestamped thermal/utilization reading captured during a stress test run.</summary>
public sealed record StressThermalSample(double ElapsedSeconds, double? PrimaryTempC, double? SecondaryTempC = null, double? FanRpm = null, double? UtilizationPercent = null);

/// <summary>Thermal and utilization series metadata and samples for live and post-run SVG charting in <c>StressTestShell</c> and QA certificates.</summary>
public sealed record StressThermalSeries(
    string PrimaryLabel,
    double? LimitC,
    string? LimitLabel = null,
    string? SecondaryLabel = null,
    double PlannedDurationSeconds = 60,
    IReadOnlyList<StressThermalSample>? Samples = null,
    string? UtilizationLabel = null,
    string PrimaryUnit = "°C")
{
    public static double NiceCeiling(double raw)
    {
        if (raw <= 10) return Math.Max(2, Math.Ceiling(raw));
        if (raw <= 50) return Math.Ceiling(raw / 5.0) * 5;
        if (raw <= 200) return Math.Ceiling(raw / 10.0) * 10;
        var mag = Math.Pow(10, Math.Floor(Math.Log10(raw)));
        return Math.Ceiling(raw / (mag / 2.0)) * (mag / 2.0);
    }

    /// <summary>Removes a trailing unit token (e.g. " °C" or " GFLOPS") from a series label when the unit is shown next to the values.</summary>
    public static string StripUnit(string label, string unit)
    {
        if (string.IsNullOrWhiteSpace(label) || string.IsNullOrWhiteSpace(unit)) return label;
        var suffix = " " + unit;
        return label.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)
            ? label[..^suffix.Length]
            : label;
    }
}

/// <summary>A stress module that records live temperature/fan samples during a run.</summary>
public interface IStressThermalSource
{
    StressThermalSeries? ThermalSeries { get; }
}

/// <summary>A finished stress/load report carrying the time-series samples captured during its run.</summary>
public interface IThermalSeriesReport
{
    StressThermalSeries? ThermalSeries { get; }
}

/// <summary>
/// What every on-demand stress test module shares: the Stop token, progress forwarding, the <see cref="StressCleanup"/> registry that
/// <see cref="CleanupAsync"/> drains, and the module plumbing (never in Run All, default 1 minute). A concrete module only says how to run
/// its test (<see cref="RunTestAsync"/>) and how to describe a finished report (<see cref="Describe"/>).
/// </summary>
public abstract class StressModuleBase<TProgress, TReport>(ILogger? log) : IStressSuiteModule, ILiveProgressSource, IStressThermalSource
    where TProgress : class
{
    private const int MaxThermalSamples = 600;
    private CancellationTokenSource? _stop;
    private StressCleanup? _cleanup;
    private TimeSpan? _duration;
    private TReport? _lastReport;
    private readonly object _gate = new();
    private readonly List<StressThermalSample> _thermalSamples = [];

    /// <summary>The module's logger (null: nothing is logged).</summary>
    protected ILogger? Logger => log;

    public abstract string Name { get; }
    public abstract Guid Id { get; }
    public abstract string DisplayName { get; }
    public bool IncludeInRunAll => false;
    public event EventHandler<DiagnosticResult>? Updated;

    /// <summary>Raised with live progress while a run is in progress.</summary>
    public event EventHandler<TProgress>? ProgressChanged;
    /// <summary>The most recent progress of the current or last run (null before the first report).</summary>
    public TProgress? LastProgress { get; private set; }

    public event EventHandler? LiveProgressChanged;
    public LiveProgress? LiveProgress => LastProgress is { } p ? DescribeProgress(p) : null;
    /// <summary>The header card's progress for a report. Default: "0:12 of 1:00" and the share of the time done.</summary>
    protected virtual LiveProgress? DescribeProgress(TProgress p) => p is IStressProgress s ? new(LiveProgress.OfTotal(s), s.Fraction) : null;

    /// <summary>Extracts a thermal sample from a progress tick for live charting. Null disables charting for this module.</summary>
    protected virtual StressThermalSample? ExtractThermalSample(TProgress p) => null;
    /// <summary>Describes the thermal series labels and limit line for this module.</summary>
    protected virtual StressThermalSeries? DescribeThermalSeries(TProgress? p) => null;
    /// <summary>Attaches captured time-series samples onto the finished report payload so <c>ResultStore</c> and QA certificates retain them.</summary>
    protected virtual TReport AttachThermalSeries(TReport report, StressThermalSeries series) => report;

    public StressThermalSeries? ThermalSeries
    {
        get
        {
            List<StressThermalSample> copy;
            TReport? lastRep;
            lock (_gate)
            {
                copy = [.. _thermalSamples];
                lastRep = _lastReport;
            }
            if (copy.Count == 0 && lastRep is IThermalSeriesReport { ThermalSeries: { Samples.Count: > 0 } saved })
                return saved;
            if (DescribeThermalSeries(LastProgress) is not { } desc) return null;
            return desc with { Samples = copy };
        }
    }

    protected virtual TimeSpan DefaultDuration => TimeSpan.FromMinutes(1);
    public TimeSpan Duration { get => _duration ?? DefaultDuration; set => _duration = value; }

    public virtual Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default) => Task.FromResult(ModuleAvailability.Available);

    /// <summary>Builds and runs this module's test. Register everything the test holds with <paramref name="cleanup"/> (the test does this).</summary>
    protected abstract Task<TReport> RunTestAsync(StressCleanup cleanup, IProgress<TProgress> progress, CancellationToken cancellationToken);

    /// <summary>Status and headline for a finished report. Defaults to reading <see cref="IStressReport"/> when <typeparamref name="TReport"/> implements it.</summary>
    protected virtual (DiagnosticStatus Status, string Headline) Describe(TReport report) =>
        report is IStressReport sr ? (sr.Status, sr.Headline) : throw new NotImplementedException();

    /// <summary>Asks a running test to stop (the user pressed Stop, or the runner's watchdog fired).</summary>
    public void Stop()
    {
        lock (_gate) { try { _stop?.Cancel(); } catch (ObjectDisposedException) { } }
    }

    /// <summary>Gives back what the last run still holds (worker threads, helper process, temp file, device). Safe to call repeatedly.</summary>
    public Task CleanupAsync() => _cleanup?.RunAsync() ?? Task.CompletedTask;

    public async Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress, CancellationToken cancellationToken = default)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        lock (_gate)
        {
            _stop = stop;
            _lastReport = default;
            _thermalSamples.Clear();
        }
        try
        {
            LastProgress = null;
            LiveProgressChanged?.Invoke(this, EventArgs.Empty);
            var cleanup = _cleanup = new StressCleanup(log);
            var p = new InlineProgress(x =>
            {
                LastProgress = x;
                if (ExtractThermalSample(x) is { } sample && (sample.PrimaryTempC is not null || sample.SecondaryTempC is not null || sample.FanRpm is not null || sample.UtilizationPercent is not null))
                {
                    lock (_gate)
                    {
                        if (_thermalSamples.Count == 0 || sample.ElapsedSeconds - _thermalSamples[^1].ElapsedSeconds >= 0.45)
                        {
                            if (_thermalSamples.Count >= MaxThermalSamples)
                                _thermalSamples.RemoveAt(0);
                            _thermalSamples.Add(sample);
                        }
                    }
                }
                ProgressChanged?.Invoke(this, x);
                LiveProgressChanged?.Invoke(this, EventArgs.Empty);
            });
            var report = await RunTestAsync(cleanup, p, stop.Token).ConfigureAwait(false);
            if (ThermalSeries is { Samples.Count: > 0 } series)
                report = AttachThermalSeries(report, series);
            lock (_gate) _lastReport = report;
            var (status, headline) = Describe(report);
            return new DiagnosticResult<TReport>(Name, status, headline, DateTimeOffset.Now, report);
        }
        finally { lock (_gate) _stop = null; }
    }

    protected internal void RaiseUpdated(DiagnosticResult r) => Updated?.Invoke(this, r);

    private sealed class InlineProgress(Action<TProgress> a) : IProgress<TProgress> { public void Report(TProgress value) => a(value); }
}
