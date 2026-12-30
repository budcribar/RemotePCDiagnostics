using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Display;
using RemotePCDiagnostics.Core.Input;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Core;

/// <summary>A diagnostic module whose run is completed by a person through the interactive test UI.</summary>
public interface IHandsOnModule : IDiagnosticModule
{
    bool IsWaitingForPerson { get; }
}

/// <summary>Adapts an existing technician workflow into the diagnostics runner and shared result store.</summary>
public abstract class HandsOnDiagnosticModule : IHandsOnModule
{
    private readonly object _gate = new();
    private readonly string _defaultDisplayName;
    private TaskCompletionSource<DiagnosticResult>? _pending;

    protected HandsOnDiagnosticModule(Guid id, string name, string defaultDisplayName)
    {
        Id = id;
        Name = name;
        _defaultDisplayName = defaultDisplayName;
    }

    public Guid Id { get; }
    public string Name { get; }
    public string DisplayName => Localization.CoreText.ModuleName(Name, _defaultDisplayName);
    public bool IncludeInRunAll => false;
    public bool IsWaitingForPerson { get { lock (_gate) return _pending is not null; } }
    protected bool IsActive => IsWaitingForPerson;
    public event EventHandler<DiagnosticResult>? Updated;

    public virtual Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(ModuleAvailability.Available);

    protected abstract void ResetForRun();
    protected abstract DiagnosticResult? CurrentResult { get; }
    protected string ResultMessage(string key) => Localization.CoreText.L($"Module.Result.{key}", DisplayName);

    public async Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress, CancellationToken cancellationToken = default)
    {
        var pending = new TaskCompletionSource<DiagnosticResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_gate)
        {
            if (_pending is not null)
                return new DiagnosticResult(Name, DiagnosticStatus.Warning, ResultMessage("AlreadyRunning"), DateTimeOffset.Now);
            _pending = pending;
        }

        try
        {
            ResetForRun();
            cancellationToken.ThrowIfCancellationRequested();
            if (CurrentResult is { } current) Observe(current);
            using var registration = cancellationToken.Register(() => pending.TrySetCanceled(cancellationToken));
            return await pending.Task.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return new DiagnosticResult(Name, DiagnosticStatus.Warning, ResultMessage("Cancelled"), DateTimeOffset.Now) { Cancelled = true };
        }
        finally
        {
            lock (_gate) if (ReferenceEquals(_pending, pending)) _pending = null;
        }
    }

    protected void Observe(DiagnosticResult result)
    {
        if (result.Status == DiagnosticStatus.NotRun || result.Status == DiagnosticStatus.Running) return;
        Updated?.Invoke(this, result);
        lock (_gate) _pending?.TrySetResult(result);
    }

    protected void ReportProgress(DiagnosticResult? result)
    {
        if (result is null) return;
        Updated?.Invoke(this, result with { Status = DiagnosticStatus.Running });
    }
}

public sealed class KeyboardTestModule(PhysicalBenchQaService qa)
    : HandsOnDiagnosticModule(ModuleIds.KeyboardTest, ModuleSlugs.KeyboardTest, "Keyboard test (every key)")
{
    public KeyboardTestModule(PhysicalBenchQaService qa, bool observeContinuously) : this(qa)
    {
        if (observeContinuously) qa.Changed += OnChanged;
    }
    protected override void ResetForRun() => qa.Update(s => s with { KeyboardOutcome = PhysicalCheckOutcome.NotRun });
    protected override DiagnosticResult? CurrentResult => PhysicalResult(qa.Current.KeyboardOutcome, qa.Current);
    private void OnChanged()
    {
        var snapshot = qa.Current;
        if (PhysicalResult(snapshot.KeyboardOutcome, snapshot) is { } result) Observe(result);
        else if (IsActive) ReportProgress(new DiagnosticResult(Name, DiagnosticStatus.Running, ResultMessage("WaitingKeyboard"), DateTimeOffset.Now, snapshot));
    }
    internal static DiagnosticResult? PhysicalResult(PhysicalCheckOutcome outcome, object snapshot) => outcome switch
    {
        PhysicalCheckOutcome.Passed => new DiagnosticResult(ModuleSlugs.KeyboardTest, DiagnosticStatus.Ok, Localization.CoreText.L("Module.Result.Passed", Localization.CoreText.ModuleName(ModuleSlugs.KeyboardTest, "Keyboard test (every key)")), DateTimeOffset.Now, snapshot),
        PhysicalCheckOutcome.PassedWithNote => new DiagnosticResult(ModuleSlugs.KeyboardTest, DiagnosticStatus.Warning, Localization.CoreText.L("Module.Result.PassedWithNote", Localization.CoreText.ModuleName(ModuleSlugs.KeyboardTest, "Keyboard test (every key)")), DateTimeOffset.Now, snapshot),
        PhysicalCheckOutcome.Failed => new DiagnosticResult(ModuleSlugs.KeyboardTest, DiagnosticStatus.Error, Localization.CoreText.L("Module.Result.Failed", Localization.CoreText.ModuleName(ModuleSlugs.KeyboardTest, "Keyboard test (every key)")), DateTimeOffset.Now, snapshot),
        _ => null,
    };
}

public sealed class DisplayTestModule(PhysicalBenchQaService qa)
    : HandsOnDiagnosticModule(ModuleIds.DisplayTest, ModuleSlugs.DisplayTest, "Display test (dead pixels & touch)")
{
    public DisplayTestModule(PhysicalBenchQaService qa, bool observeContinuously) : this(qa)
    {
        if (observeContinuously) qa.Changed += OnChanged;
    }
    protected override void ResetForRun() => qa.Update(s => s with { DisplayOutcome = PhysicalCheckOutcome.NotRun });
    protected override DiagnosticResult? CurrentResult => qa.Current.DisplayOutcome switch
    {
        PhysicalCheckOutcome.Passed => new(Name, DiagnosticStatus.Ok, ResultMessage("Passed"), DateTimeOffset.Now, qa.Current),
        PhysicalCheckOutcome.PassedWithNote => new(Name, DiagnosticStatus.Warning, ResultMessage("PassedWithNote"), DateTimeOffset.Now, qa.Current),
        PhysicalCheckOutcome.Failed => new(Name, DiagnosticStatus.Error, ResultMessage("Failed"), DateTimeOffset.Now, qa.Current),
        _ => null,
    };
    private void OnChanged()
    {
        var snapshot = qa.Current;
        if (CurrentResult is { } result) Observe(result);
        else if (IsActive) ReportProgress(new DiagnosticResult(Name, DiagnosticStatus.Running, ResultMessage("WaitingDisplay"), DateTimeOffset.Now, snapshot));
    }
}

public sealed class PointerTestModule(PointerTestService pointer, PhysicalBenchQaService qa)
    : HandsOnDiagnosticModule(ModuleIds.PointerTest, ModuleSlugs.PointerTest, "Mouse, touchpad & touchscreen test")
{
    private int _pointerRunStarted;
    public PointerTestModule(PointerTestService pointer, PhysicalBenchQaService qa, bool observeContinuously) : this(pointer, qa)
    {
        if (observeContinuously) pointer.Changed += OnChanged;
    }
    protected override void ResetForRun()
    {
        qa.Update(s => s with { PointerOutcome = PhysicalCheckOutcome.NotRun, PointerSummary = null });
    }
    protected override DiagnosticResult? CurrentResult => Volatile.Read(ref _pointerRunStarted) == 0 ? null : PointerResult(pointer.Current);
    private void OnChanged()
    {
        var snap = pointer.Current;
        if (snap.Verdict == PointerTestVerdict.Running)
        {
            Volatile.Write(ref _pointerRunStarted, 1);
            ReportProgress(new DiagnosticResult(Name, DiagnosticStatus.Running, ResultMessage("Running"), DateTimeOffset.Now, new PointerTestDiagnosticPayload(qa.Current, snap)));
            return;
        }
        if (Volatile.Read(ref _pointerRunStarted) == 0 || PointerResult(snap) is null) return;
        var outcome = snap.Verdict switch
        {
            PointerTestVerdict.Passed when snap.Steps.Any(step => step.State == PointerStepState.Skipped) => PhysicalCheckOutcome.PassedWithNote,
            PointerTestVerdict.Passed => PhysicalCheckOutcome.Passed,
            PointerTestVerdict.Failed => PhysicalCheckOutcome.Failed,
            _ => PhysicalCheckOutcome.NotRun,
        };
        qa.Update(s => s with
        {
            PointerOutcome = outcome,
            PointerSummary = BenchQaRunner.PointerSummary(snap),
        });
        var result = PointerResult(snap);
        if (result is null) return;
        Volatile.Write(ref _pointerRunStarted, 0);
        Observe(result);
    }
    private DiagnosticResult? PointerResult(PointerTestSnapshot snapshot) => snapshot.Verdict switch
    {
        PointerTestVerdict.Passed => new(Name, DiagnosticStatus.Ok, ResultMessage("Passed"), DateTimeOffset.Now, new PointerTestDiagnosticPayload(qa.Current, snapshot)),
        PointerTestVerdict.Skipped => new(Name, DiagnosticStatus.Warning, ResultMessage("Skipped"), DateTimeOffset.Now, new PointerTestDiagnosticPayload(qa.Current, snapshot)),
        PointerTestVerdict.Failed => new(Name, DiagnosticStatus.Error, ResultMessage("Failed"), DateTimeOffset.Now, new PointerTestDiagnosticPayload(qa.Current, snapshot)),
        PointerTestVerdict.Cancelled => new(Name, DiagnosticStatus.Warning, ResultMessage("Cancelled"), DateTimeOffset.Now, new PointerTestDiagnosticPayload(qa.Current, snapshot)) { Cancelled = true },
        _ => null,
    };
}

/// <summary>Publishes benchmark passes into the common diagnostics result stream so History, exports and reports see them.</summary>
public sealed class BenchmarkDiagnosticModule : IDiagnosticModule, IDisposable
{
    private readonly BenchmarkService? _benchmark;
    private readonly ResultStore _results;
    public BenchmarkDiagnosticModule(BenchmarkService benchmark, ResultStore results)
    {
        _benchmark = benchmark;
        _results = results;
        _benchmark.PassFinished += OnPassFinished;
        if (_benchmark.Before is not null || _benchmark.After is not null)
            _results.SetIfMissing(BuildResult(_benchmark.Before ?? _benchmark.After!, _benchmark.Before, _benchmark.After));
    }
    public BenchmarkDiagnosticModule(ResultStore results) => _results = results;
    public Guid Id => ModuleIds.Benchmark;
    public string Name => ModuleSlugs.Benchmark;
    public string DisplayName => Localization.CoreText.ModuleName(Name, "Performance & responsiveness benchmark");
    public bool IncludeInRunAll => false;
    public event EventHandler<DiagnosticResult>? Updated;
    public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default) => Task.FromResult(ModuleAvailability.Available);
    public async Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress, CancellationToken cancellationToken = default)
    {
        if (_benchmark is null) return _results.Get(Name);
        if (_benchmark.Settings.Enabled.Count == 0)
            return new DiagnosticResult(Name, DiagnosticStatus.Warning, Localization.CoreText.L("Bench.NoMeasurements"), DateTimeOffset.Now);
        var phase = _benchmark.Before is null ? BenchmarkPhase.Before : BenchmarkPhase.After;
        var start = await _benchmark.BeginPassAsync(phase, restart: false, ct: cancellationToken).ConfigureAwait(false);
        if (!start.Started)
            return new DiagnosticResult(Name, DiagnosticStatus.Warning, start.Blocked?.Reason ?? Localization.CoreText.L("Bench.AlreadyRunning"), DateTimeOffset.Now);
        return _results.Get(Name);
    }
    private void OnPassFinished(BenchmarkRun run)
    {
        Updated?.Invoke(this, BuildResult(run, _benchmark?.Before, _benchmark?.After));
    }
    private DiagnosticResult BuildResult(BenchmarkRun run, BenchmarkRun? before, BenchmarkRun? after) =>
        new(Name, run.Completed ? DiagnosticStatus.Ok : DiagnosticStatus.Warning,
            run.Completed ? $"{run.Phase} benchmark pass completed." : $"{run.Phase} benchmark pass did not complete.", run.TimeUtc,
            new BenchmarkDiagnosticResults(before, after, run));
    public void Dispose() { if (_benchmark is not null) _benchmark.PassFinished -= OnPassFinished; }
}

/// <summary>Runs the read-only DISM scan and then SFC verification as one catalog test.</summary>
public sealed class WindowsIntegrityDiagnosticModule(DismScanHealthModule dism, SfcVerifyOnlyModule sfc) : IDiagnosticModule, Areas.ICancellableScan, Areas.IWindowsIntegrityOrchestrator
{
    public Guid Id => ModuleIds.WindowsIntegrity;
    public string Name => ModuleSlugs.WindowsIntegrity;
    public string DisplayName => Localization.CoreText.ModuleName(Name, "Windows image & system files (DISM, SFC)");
    public bool IncludeInRunAll => false;
    public event EventHandler<DiagnosticResult>? Updated;
    public void Cancel()
    {
        dism.Cancel();
        sfc.Cancel();
    }
    public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(OperatingSystem.IsWindows() ? ModuleAvailability.Available : ModuleAvailability.Unavailable("Windows integrity scans require Windows."));
    public async Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress, CancellationToken cancellationToken = default)
    {
        var dismResult = await dism.RefreshAsync(progress, cancellationToken).ConfigureAwait(false);
        if (dismResult.Cancelled)
            return Publish(dismResult, null);
        var sfcResult = await sfc.RefreshAsync(progress, cancellationToken).ConfigureAwait(false);
        return Publish(dismResult, sfcResult);
    }
    /// <summary>
    /// The worse of the two, but a scan that couldn't run (SFC with a restart pending) is no verdict on Windows: with one answer in, the
    /// check is a warning at most for the missing one, never a failure.
    /// </summary>
    internal static DiagnosticStatus Combine(DiagnosticResult dism, DiagnosticResult? sfc)
    {
        if (sfc is null) return dism.Status;
        var (dismMissing, sfcMissing) = (CheckRows.IsCouldNotRun(dism), CheckRows.IsCouldNotRun(sfc));
        if (dismMissing == sfcMissing) return (DiagnosticStatus)Math.Max((int)dism.Status, (int)sfc.Status);
        return (DiagnosticStatus)Math.Max((int)(dismMissing ? sfc.Status : dism.Status), (int)DiagnosticStatus.Warning);
    }

    private DiagnosticResult Publish(DiagnosticResult dismResult, DiagnosticResult? sfcResult)
    {
        var status = Combine(dismResult, sfcResult);
        var result = new DiagnosticResult(Name, status,
            sfcResult is null ? dismResult.Message : $"DISM: {dismResult.Message} · SFC: {sfcResult.Message}", DateTimeOffset.Now,
            new WindowsIntegrityResults(dismResult, sfcResult)) { Cancelled = dismResult.Cancelled || sfcResult?.Cancelled == true };
        Updated?.Invoke(this, result);
        return result;
    }
}

public sealed record WindowsIntegrityResults(DiagnosticResult Dism, DiagnosticResult? Sfc)
{
    public IReadOnlyList<DiagnosticResult> Components => Sfc is null ? [Dism] : [Dism, Sfc];

    /// <summary>
    /// Both scans' cards in one report, so remote tools read the evidence and the repairs the page offers. Each scan calls its card
    /// "integrity", so here the card id is the scan's own name. Null when neither scan has a report.
    /// </summary>
    public AreaReport? ToAreaReport(DiagnosticResult combined)
    {
        var cards = Components.Where(c => !c.Cancelled).SelectMany(c => c.Report() is AreaReport report
            ? report.Cards.Select(card => card with { Id = c.ModuleName.ToLowerInvariant() }) : []).ToList();
        return cards.Count == 0 ? null : new(cards, combined.Message, combined.Status);
    }
}
public sealed record BenchmarkDiagnosticResults(BenchmarkRun? Before, BenchmarkRun? After, BenchmarkRun Latest);
public sealed record PointerTestDiagnosticPayload(PhysicalBenchQaSnapshot Qa, PointerTestSnapshot Pointer);
