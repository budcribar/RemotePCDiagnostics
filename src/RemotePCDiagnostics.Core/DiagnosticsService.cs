using System.Collections.Concurrent;
using RemotePCDiagnostics.Core.Checks;

namespace RemotePCDiagnostics.Core;

/// <summary>Registers modules and runs them independently, recording results in the store.</summary>
public sealed class DiagnosticsService
{
    /// <summary>Optional logger (the Host passes one from App.Loggers).</summary>
    public ILogger? Log { get; set; }
    private int _suiteRunning;
    private readonly ConcurrentDictionary<string, (DateTimeOffset Stamp, string Label)> _suiteLabels = new(StringComparer.OrdinalIgnoreCase);
    private CancellationTokenSource? _suiteCts;

    /// <summary>True while a stress suite is running (both dashboard run buttons are disabled).</summary>
    public bool IsStressSuiteRunning => Volatile.Read(ref _suiteRunning) == 1;
    /// <summary>True while a stress suite or any individual stress test module is running.</summary>
    public bool IsAnyStressRunning => IsStressSuiteRunning || StressOrder.Any(IsRunning);

    /// <summary>The stress suite's run order (module slugs): the registered stress tests sorted on DependsOn and RunAfter, ties by group
    /// and Order. Built-ins chain CPU, Memory, Disk, GPU, Network through RunAfter; a plugin stress test joins by its own RunAfter.</summary>
    public IReadOnlyList<string> StressOrder => GetStressOrder();

    private IReadOnlyList<string> GetStressOrder() => ModuleOrdering.Sort(_modules.OfType<IStressSuiteModule>()
        .Select(m => Catalog.Get(m.Id)).OfType<ModuleDescriptor>().Where(d => d.Kind == ModuleKind.StressTest && IsRunnable(d.Id))).Select(d => d.Slug).ToList();
    /// <summary>Latest suite progress, so a page opened mid-run can show it.</summary>
    public StressSuiteProgress? LastStressSuiteProgress { get; private set; }
    /// <summary>Raised on every suite progress change.</summary>
    public event EventHandler<StressSuiteProgress>? StressSuiteProgressChanged;

    /// <summary>"short run"/"extended run" when the module's current result came from the stress suite; otherwise null.</summary>
    public string? StressRunLabel(string moduleName) =>
        _suiteLabels.TryGetValue(moduleName, out var l) && _store.Get(moduleName).Timestamp == l.Stamp ? l.Label : null;

    /// <summary>"short run"/"extended run" while a stress suite is running; otherwise null (for result logging).</summary>
    public string? CurrentSuiteLabel { get; private set; }

    /// <summary>Watchdog: how long past its set duration a stress test may run before the suite asks it to stop. Must exceed the longest
    /// self-timeout inside a test (the memory test kills its helper after 60 s).</summary>
    public TimeSpan StressHangGrace { get; set; } = TimeSpan.FromSeconds(90);
    /// <summary>Watchdog: how long a test gets to return after being asked to stop before the suite gives up on it and moves on.</summary>
    public TimeSpan StressStopGrace { get; set; } = TimeSpan.FromSeconds(15);
    /// <summary>Tests only: replaces duration + <see cref="StressHangGrace"/> as the first limit.</summary>
    public TimeSpan? StressHangLimitOverride { get; set; }

    /// <summary>How long a stress test's cleanup gets before the runner logs a warning and moves on.</summary>
    public TimeSpan StressCleanupGrace { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Watchdog: how long a standard diagnostic check (not a stress test or long cancellable scan) may run before being cancelled and
    /// failed with a timeout instead of staying stuck in <see cref="DiagnosticStatus.Running"/> forever. Set to
    /// <see cref="Timeout.InfiniteTimeSpan"/> or <see cref="TimeSpan.Zero"/> to disable.
    /// </summary>
    public TimeSpan CheckTimeout { get; set; } = TimeSpan.FromMinutes(3);

    /// <summary>Watchdog: how long a timed-out check gets to unwind after cancellation before being abandoned.</summary>
    public TimeSpan CheckStopGrace { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Calls the test's cleanup on its own thread, so a cleanup that blocks can't stall the runner. Always called after a stress test
    /// ends, however it ended (finished, stopped, failed, timed out and abandoned). Never throws.</summary>
    private async Task CleanupStressAsync(IStressSuiteModule m)
    {
        try
        {
            var task = Task.Factory.StartNew(() => m.CleanupAsync(), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default).Unwrap();
            using var d = new CancellationTokenSource();
            var first = await Task.WhenAny(task, Task.Delay(StressCleanupGrace, d.Token)).ConfigureAwait(false);
            await d.CancelAsync().ConfigureAwait(false);
            if (first != task)
            {
                Log.Info($"Stress suite: cleanup for {m.Name} did not finish within {StressCleanupGrace.TotalSeconds:0}s; moving on");
                _ = task.ContinueWith(t => { _ = t.Exception; }, TaskScheduler.Default);
                return;
            }
            await task.ConfigureAwait(false);
        }
        catch (Exception ex) { Log.Warn($"Stress suite: cleanup for {m.Name} failed: {ex.Message}"); }
    }

    /// <summary>Runs one stress test with a hang watchdog. Result is null when the test never returned (the message says why).
    /// A test that hangs keeps running in the background, since a stuck thread can't be killed safely.</summary>
    private async Task<(DiagnosticResult? Result, string Message)> RunWithWatchdogAsync(IStressSuiteModule m, CancellationToken suiteCt)
    {
        var run = StartRun(m, null, suiteCt, out var cleanupOnce);
        try { return await RunWatchedAsync(m, run, suiteCt).ConfigureAwait(false); }
        finally { await (cleanupOnce is not null ? cleanupOnce() : CleanupStressAsync(m)).ConfigureAwait(false); }
    }

    private async Task<(DiagnosticResult? Result, string Message)> RunWatchedAsync(IStressSuiteModule m, Task<DiagnosticResult> run, CancellationToken suiteCt)
    {
        var batchInstances = m is IPerDeviceModule perDev
            ? Math.Max(1, InstancesOf(perDev).Count(i => i.IncludeInBatch))
            : 1;
        var limit = StressHangLimitOverride ?? TimeSpan.FromTicks((m.Duration + StressHangGrace).Ticks * batchInstances);
        using (var d1 = CancellationTokenSource.CreateLinkedTokenSource(suiteCt))
        {
            var first = await Task.WhenAny(run, Task.Delay(limit, d1.Token)).ConfigureAwait(false);
            await d1.CancelAsync().ConfigureAwait(false);
            if (first == run) return (await run.ConfigureAwait(false), "");
        }
        if (!suiteCt.IsCancellationRequested)
        {
            Log.Warn($"Stress suite: {m.Name} ran past its time limit ({limit.TotalSeconds:0}s); asking it to stop");
            try { m.Stop(); } catch { }
        }
        using var d2 = new CancellationTokenSource();
        var second = await Task.WhenAny(run, Task.Delay(StressStopGrace, d2.Token)).ConfigureAwait(false);
        await d2.CancelAsync().ConfigureAwait(false);
        if (second == run) return (await run.ConfigureAwait(false), "");
        var reason = suiteCt.IsCancellationRequested
            ? "Stopped, but the test did not respond and is still running in the background"
            : "The test stopped responding and was skipped; it may still be running in the background";
        _store.Set(new DiagnosticResult(m.Name, DiagnosticStatus.Error, reason, DateTimeOffset.Now));
        return (null, reason);
    }

    /// <summary>Cancels a running stress suite (stops the current test and ends the sequence).</summary>
    public void CancelStressSuite()
    {
        lock (_gate) { try { _suiteCts?.Cancel(); } catch (ObjectDisposedException) { } }
    }

    private readonly List<IDiagnosticModule> _modules = new();
    private readonly ResultStore _store;
    private readonly TestSettingsService? _checks;
    private readonly ConcurrentDictionary<string, Task<DiagnosticResult>> _inFlight = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Func<Task>> _inFlightCleanups = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, CheckProgress> _progress = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>The run ID of each module run in flight.</summary>
    private readonly ConcurrentDictionary<string, Guid> _runIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();

    /// <summary>Current sub-step progress of a running module, or null when not running or no progress reported yet.</summary>
    private readonly ConcurrentDictionary<string, (DateTimeOffset StartedUtc, DateTimeOffset? ProgressUtc)> _runTimes = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>When the running check started and when its progress last changed, so a slow check can be told from a stuck one.</summary>
    public (DateTimeOffset StartedUtc, DateTimeOffset? ProgressUtc)? GetRunTimes(string moduleName) =>
        IsRunning(moduleName) && _runTimes.TryGetValue(moduleName, out var t) ? t : null;
    public CheckProgress? GetProgress(string moduleName) => _progress.TryGetValue(moduleName, out var p) ? p : null;

    /// <summary>Raised when a running module reports sub-step progress (or finishes, with null).</summary>
    public event EventHandler<(string ModuleName, CheckProgress? Progress)>? ProgressChanged;

    /// <summary>Every known module, including ones that can't run on this PC (hardware missing, retired). History and the export name
    /// results through it; <see cref="Modules"/> stays the list of runnable modules.</summary>
    public ModuleCatalog Catalog { get; }

    public DiagnosticsService(ResultStore store, IEnumerable<IDiagnosticModule>? modules = null, ModuleCatalog? catalog = null, TestSettingsService? checks = null)
    {
        _store = store;
        _checks = checks;
        Catalog = catalog ?? new ModuleCatalog();
        foreach (var m in modules ?? []) Register(m);
        RejectDependencyCycles();
        StartHardwareDetection();
    }

    /// <summary>
    /// Every module in a DependsOn / RunAfter loop is marked not executable (Disabled in the catalog, so History still names it) and the
    /// loop is logged. Runs at construction and again after plugin descriptors are applied to the catalog. Returns the loops found.
    /// </summary>
    public IReadOnlyList<IReadOnlyList<Guid>> RejectDependencyCycles()
    {
        var registered = _modules.Select(m => Catalog.Get(m.Id)).OfType<ModuleDescriptor>().ToList();
        var cycles = ModuleOrdering.FindCycles(registered);
        foreach (var cycle in cycles)
        {
            foreach (var id in cycle) Catalog.Disable(id);
            try { Log.Info($"Modules: dependency loop, not run: {string.Join(" -> ", cycle.Select(Catalog.DisplayName))}"); } catch { }
        }
        if (cycles.Count > 0) Volatile.Write(ref _visible, null);
        return cycles;
    }

    private bool IsRunnable(Guid id) => Catalog.StateOf(id) != ModuleState.Disabled;

    private IReadOnlyList<IDiagnosticModule>? _visible;
    /// <summary>The list <see cref="Modules"/> last gave out. Stays when <see cref="_visible"/> is cleared, so <see cref="RefreshPresence"/> still knows what pages show.</summary>
    private IReadOnlyList<IDiagnosticModule>? _shown;

    /// <summary>Registered modules, minus hardware-gated ones whose hardware wasn't found (see <see cref="IHardwareGatedModule"/>).</summary>
    public IReadOnlyList<IDiagnosticModule> Modules
    {
        get
        {
            var v = Volatile.Read(ref _visible);
            if (v is null) { v = _modules.Where(m => IsVisible(m) && IsRunnable(m.Id)).ToArray(); Volatile.Write(ref _visible, v); }
            Volatile.Write(ref _shown, v);
            return v;
        }
    }

    /// <summary>
    /// Looks again at which gated modules are here. For ones that need the Agent: it can start or stop while the app is open. Says nothing
    /// when the list stays the same.
    /// </summary>
    public void RefreshPresence()
    {
        // Not _visible: hardware detection clears that when it finishes, possibly just before this, and the change would go unsaid.
        var before = Volatile.Read(ref _shown);
        Volatile.Write(ref _visible, null);
        if (before is null) return;
        var now = Modules;
        var changed = before.Except(now).Concat(now.Except(before)).ToList();
        if (changed.Count == 0) return;
        Catalog.RaiseChanged();
        try { ModulesChanged?.Invoke(this, EventArgs.Empty); } catch { }
        foreach (var m in changed) _store.Touch(m.Name); // store-aware pages draw again
    }

    /// <summary><see cref="Modules"/> plus detectable modules whose detection hasn't finished yet: a run started right at startup still
    /// includes them (the run waits for detection), while pages only list them once they are known to apply.</summary>
    private IEnumerable<IDiagnosticModule> Runnable =>
        _modules.Where(m => IsRunnable(m.Id) && (m is IDetectableModule and not IHardwareGatedModule
            ? !_detections.TryGetValue(m.Id, out var d) || d.Applies // one read: detection may finish meanwhile
            : IsVisible(m)));

    /// <summary>Any registered module by name, hidden ones too (absent hardware, a check this OS doesn't run): for saying why a check
    /// isn't offered. Pages and runs use <see cref="Modules"/>.</summary>
    public IDiagnosticModule? FindRegistered(string moduleName) =>
        _modules.FirstOrDefault(m => string.Equals(m.Name, moduleName, StringComparison.OrdinalIgnoreCase));

    /// <summary>True when <see cref="RunAsync(string, IProgress{string}?, CancellationToken)"/> would accept the module: unlike
    /// <see cref="Modules"/> this includes a detectable module whose detection hasn't finished yet (the run waits for it).</summary>
    public bool CanRun(string moduleName) => FindRunnable(moduleName) is not null;

    private IDiagnosticModule? FindRunnable(string moduleName) =>
        Runnable.FirstOrDefault(m => string.Equals(m.Name, moduleName, StringComparison.OrdinalIgnoreCase));

    private bool IsVisible(IDiagnosticModule m) => m switch
    {
        IHardwareGatedModule g => g.IsPresent,
        IDetectableModule => _detections.TryGetValue(m.Id, out var d) && d.Applies,
        _ => true,
    };

    private readonly ConcurrentDictionary<Guid, ModuleDetection> _detections = new();
    private readonly Dictionary<Guid, Task<ModuleDetection>> _detectionTasks = new();

    /// <summary>What the module's last DetectAsync said, or null before detection finished (and for modules that don't detect).</summary>
    public ModuleDetection? DetectionOf(Guid moduleId) => _detections.GetValueOrDefault(moduleId);

    /// <summary>The instances a per-device module runs against (those the test applies to).</summary>
    public IReadOnlyList<ModuleInstance> InstancesOf(IDiagnosticModule module) =>
        _detections.TryGetValue(module.Id, out var d) ? d.Instances.Where(i => i.Applies).ToList() : [];

    /// <summary>Runs DetectAsync again for every detectable module (the host calls it on device arrival and removal).</summary>
    public Task RedetectAsync()
    {
        List<Task<ModuleDetection>> tasks;
        lock (_gate)
        {
            tasks = new List<Task<ModuleDetection>>();
            foreach (var d in _modules.OfType<IDetectableModule>())
            {
                _detectionTasks.TryGetValue(d.Id, out var prev);
                tasks.Add(StartDetectTaskLocked(d, prev is { IsCompleted: false } ? prev : null));
            }
        }
        return Task.WhenAll(tasks);
    }

    private Task<ModuleDetection> EnsureDetectedAsync(IDetectableModule m, CancellationToken ct = default)
    {
        Task<ModuleDetection> task;
        lock (_gate)
        {
            if (!_detectionTasks.TryGetValue(m.Id, out var existing))
                existing = StartDetectTaskLocked(m);
            task = existing;
        }
        return ct.CanBeCanceled ? task.WaitAsync(ct) : task;
    }

    private Task<ModuleDetection> StartDetectTaskLocked(IDetectableModule m, Task? after = null)
    {
        Interlocked.Increment(ref _detecting);
        var task = Task.Run(async () =>
        {
            try
            {
                if (after is not null)
                {
                    try { await after.ConfigureAwait(false); } catch { }
                }
                return await DetectCoreAsync(m).ConfigureAwait(false);
            }
            finally { Interlocked.Decrement(ref _detecting); }
        }, CancellationToken.None);
        _detectionTasks[m.Id] = task;
        return task;
    }

    private async Task<ModuleDetection> DetectCoreAsync(IDetectableModule m)
    {
        ModuleDetection detection;
        try { detection = await m.DetectAsync(CancellationToken.None).ConfigureAwait(false); }
        catch (Exception ex) { detection = ModuleDetection.NotApplicable($"Detection failed: {ex.Message}"); }
        _detections[m.Id] = detection;
        Catalog.SetApplies(m.Id, detection.Applies);
        Volatile.Write(ref _visible, null);
        try { ModulesChanged?.Invoke(this, EventArgs.Empty); } catch { }
        _store.Touch(m.Name); // store-aware pages re-render
        try { Log.Info(detection.Applies ? $"{m.Name}: {detection.Instances.Count(i => i.Applies)} instance(s)" : $"{m.Name}: doesn't apply ({detection.NotApplicableReason})"); } catch { }
        return detection;
    }

    /// <summary>True while hardware detection for a gated module is still running (pages show "looking…" instead of "not found").</summary>
    public bool IsDetectingHardware => Volatile.Read(ref _detecting) > 0;
    private int _detecting;

    /// <summary>Raised when the visible module list changes (a gated module's hardware was found).</summary>
    public event EventHandler? ModulesChanged;

    /// <summary>
    /// A run has fully ended: its module is no longer in <see cref="RunningModules"/> (<see cref="IsRunning"/> is false). That can be a while
    /// after its result is stored, because a stress test's cleanup runs after it (deleting the disk speed test's file, freeing the memory
    /// test's memory), so pages that show "Running" from <see cref="IsAnyStressRunning"/> listen for this as well as for results.
    /// </summary>
    public event EventHandler<string>? RunEnded;

    /// <summary>Runs each gated module's detection once in the background; never blocks the caller, never throws.</summary>
    private void StartHardwareDetection()
    {
        lock (_gate)
        {
            foreach (var d in _modules.OfType<IDetectableModule>())
                if (!_detectionTasks.ContainsKey(d.Id)) _ = StartDetectTaskLocked(d);
        }
        foreach (var g in _modules.OfType<IHardwareGatedModule>())
        {
            Interlocked.Increment(ref _detecting);
            _ = Task.Run(async () =>
            {
                var found = false;
                try { found = await g.DetectPresenceAsync(CancellationToken.None).ConfigureAwait(false); }
                catch (Exception ex) { try { Log.Warn($"{g.Name}: detection failed, hidden: {ex.Message}"); } catch { } }
                finally { Interlocked.Decrement(ref _detecting); }
                Volatile.Write(ref _visible, null);
                Catalog.RaiseChanged();
                try { ModulesChanged?.Invoke(this, EventArgs.Empty); } catch { }
                _store.Touch(g.Name); // nudges store-aware pages to re-render (keeps a result restored from the last session)
                if (found) try { Log.Info($"{g.Name}: hardware found, shown"); } catch { }
            }, CancellationToken.None);
        }
    }

    public void Register(IDiagnosticModule module)
    {
        if (_modules.Any(m => string.Equals(m.Name, module.Name, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException($"Module '{module.Name}' already registered.");
        if (module.Id == Guid.Empty)
            throw new InvalidOperationException($"Module '{module.Name}' has no Id.");
        if (_modules.FirstOrDefault(m => m.Id == module.Id) is { } clash)
            throw new InvalidOperationException($"Module '{module.Name}' has the same Id ({module.Id}) as '{clash.Name}'.");
        Catalog.Add(module);
        _modules.Add(module);
        Volatile.Write(ref _visible, null);
        module.Updated += (_, r) => _store.Set(MarkStopped(module, WithRunId(module, r)));
        // A result restored from the last app session (last-results.json) stays: Checks, Stress tests and Security audit show it.
        _store.SetIfMissing(DiagnosticResult.NotRun(module.Name));
    }

    /// <summary>A module's own live updates during a run (a scan's percent, a stress test's readings) carry no run ID. Give them the
    /// ID of the run in flight, so the stored result, and with it the page's data-run-id, names the run from start to finish.</summary>
    private DiagnosticResult WithRunId(IDiagnosticModule module, DiagnosticResult r) =>
        r.RunId is null && r.InstanceKey is null && _runIds.TryGetValue(module.Name, out var runId) ? r with { RunId = runId } : r;

    /// <summary>Stress tests know from their own report (not the message) when the user stopped them: flag it as cancelled.</summary>
    private static DiagnosticResult MarkStopped(IDiagnosticModule module, DiagnosticResult r) =>
        !r.Cancelled && module is IStressSuiteModule stress && stress.IsStoppedByUserResult(r) ? r with { Cancelled = true } : r;

    /// <summary>Every diagnostic check, including ones hidden because the hardware is missing, and whether each one is turned on.</summary>
    public IReadOnlyList<CheckChoice> CheckChoices() => CheckEnableRules.Choices(this, _checks);

    /// <summary>True when <paramref name="moduleName"/> is a diagnostic check that has been turned off on this PC.</summary>
    public bool IsTurnedOff(string moduleName)
    {
        var module = _modules.FirstOrDefault(m => string.Equals(m.Name, moduleName, StringComparison.OrdinalIgnoreCase));
        return module is not null && IsTurnedOff(module);
    }

    private bool IsTurnedOff(IDiagnosticModule module)
    {
        if (_checks is null || !module.IncludeInRunAll) return false;
        return _heldTestList.Value is { Ended: false } held ? held.TurnedOff.Contains(module.Name) : !_checks.IsEnabled(module.Name);
    }

    private readonly AsyncLocal<HeldTestList?> _heldTestList = new();

    /// <summary>
    /// A run of several checks keeps the test list it started with: the shop can save another list on the portal, or someone can tick
    /// checks, while it runs, and a check still waiting its turn must not come back Skipped because of that. The next run uses the new
    /// list. Counts for what the caller runs (its own async flow) until it is disposed; a list already held stays.
    /// </summary>
    public IDisposable? HoldTestList()
    {
        if (_checks is null || _heldTestList.Value is { Ended: false }) return null;
        return _heldTestList.Value = new HeldTestList(
            _modules.Where(m => m.IncludeInRunAll && !_checks.IsEnabled(m.Name)).Select(m => m.Name).ToHashSet(StringComparer.OrdinalIgnoreCase));
    }

    /// <summary>Ended: work that outlives the run (a timer it started) goes back to the current list.</summary>
    private sealed class HeldTestList(IReadOnlySet<string> turnedOff) : IDisposable
    {
        private volatile bool _ended;
        public IReadOnlySet<string> TurnedOff => turnedOff;
        public bool Ended => _ended;
        public void Dispose() => _ended = true;
    }

    public async Task<DiagnosticResult> RunAsync(string moduleName, IProgress<string>? progress = null, CancellationToken ct = default, bool isBackgroundAutoRun = false)
    {
        var module = FindRunnable(moduleName) ?? throw new ArgumentException($"Unknown module '{moduleName}'.", nameof(moduleName));
        return await RunAsync(module, progress, ct, isBackgroundAutoRun: isBackgroundAutoRun).ConfigureAwait(false);
    }

    /// <summary>Re-runs a module without switching its stored result to <see cref="DiagnosticStatus.Running"/>,
    /// so the UI keeps showing the current report and diffs in the updated result once it finishes.</summary>
    public async Task<DiagnosticResult> RefreshQuietlyAsync(string moduleName, CancellationToken ct = default, bool recordHistory = true)
    {
        var module = FindRunnable(moduleName) ?? throw new ArgumentException($"Unknown module '{moduleName}'.", nameof(moduleName));
        return await StartRun(module, null, ct, out _, silent: true, recordHistory: recordHistory).ConfigureAwait(false);
    }

    /// <summary>Runs one device of a per-device module (a webcam picked on its page). The module's result then counts this device's new
    /// result and the latest result of each other device.</summary>
    public async Task<DiagnosticResult> RunInstanceAsync(string moduleName, string instanceKey, IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var module = FindRunnable(moduleName) ?? throw new ArgumentException($"Unknown module '{moduleName}'.", nameof(moduleName));
        if (module is not IPerDeviceModule) throw new ArgumentException($"'{moduleName}' doesn't run per device.", nameof(moduleName));
        return await RunAsync(module, progress, ct, instanceKey).ConfigureAwait(false);
    }

    /// <summary>Runs every module concurrently; a slow or failing module does not block the others. A module with DependsOn or RunAfter
    /// waits for those that are part of the run; when a DependsOn didn't pass it is recorded as Skipped, and when one can't run here at all
    /// as Blocked (see <see cref="DependencyGate"/>). On-demand modules (<see cref="IDiagnosticModule.IncludeInRunAll"/> false) are left out.</summary>
    public Task<DiagnosticResult[]> RunAllAsync(CancellationToken ct = default) => RunSetAsync(Runnable.Where(m => m.IncludeInRunAll).ToArray(), ct);

    /// <summary>Runs one module after the DependsOn modules (and theirs) that haven't passed in this session; ones that already passed
    /// are not run again.</summary>
    public async Task<DiagnosticResult> RunWithDependenciesAsync(string moduleName, CancellationToken ct = default)
    {
        var target = FindRunnable(moduleName) ?? throw new ArgumentException($"Unknown module '{moduleName}'.", nameof(moduleName));
        var set = new List<IDiagnosticModule> { target };
        var queue = new Queue<Guid>(DescriptorOf(target).DependsOn);
        var seen = new HashSet<Guid> { target.Id };
        while (queue.TryDequeue(out var id))
        {
            if (!seen.Add(id)) continue;
            if (Modules.FirstOrDefault(m => m.Id == id) is not { } dep || ModuleOrdering.Passed(_store.Get(dep.Name))) continue;
            set.Add(dep);
            foreach (var next in DescriptorOf(dep).DependsOn) queue.Enqueue(next);
        }
        var results = await RunSetAsync(set, ct).ConfigureAwait(false);
        return results[0];
    }

    private ModuleDescriptor DescriptorOf(IDiagnosticModule m) =>
        Catalog.Get(m.Id) ?? new ModuleDescriptor(m.Id, m.Name, m.DisplayName, m.IncludeInRunAll ? ModuleKind.Check : ModuleKind.OnDemand);

    /// <summary>Runs <paramref name="modules"/> together in dependency order; results come back in the order given.</summary>
    private async Task<DiagnosticResult[]> RunSetAsync(IReadOnlyList<IDiagnosticModule> modules, CancellationToken ct)
    {
        using var list = HoldTestList();
        var tasks = StartSet(modules, null, ct);
        return await Task.WhenAll(modules.Select(m => tasks[m.Id])).ConfigureAwait(false);
    }

    /// <summary>
    /// Starts the given modules the way <see cref="RunAllAsync"/> does (DependsOn and RunAfter are waited for, a failed dependency gates
    /// the module), but with at most <paramref name="maxConcurrency"/> running at once, so Run all doesn't load an older PC with every
    /// scan together. <paramref name="started"/> is told when a module takes a slot (a gated module never does), and
    /// <paramref name="progressFor"/> gives each module its progress. Returns one task per module, by name; a module still waiting for
    /// a slot when <paramref name="ct"/> is cancelled ends cancelled without running.
    /// </summary>
    public IReadOnlyDictionary<string, Task<DiagnosticResult>> StartChecks(IReadOnlyList<IDiagnosticModule> modules, int maxConcurrency,
        Action<IDiagnosticModule>? started = null, Func<IDiagnosticModule, IProgress<string>?>? progressFor = null, CancellationToken ct = default)
    {
        var limit = Math.Max(1, maxConcurrency);
        var slots = new SetSlots(new SemaphoreSlim(limit, limit), started, progressFor);
        var tasks = StartSet(modules, slots, ct);
        _ = Task.WhenAll(tasks.Values).ContinueWith(_ => slots.Gate.Dispose(), CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
        return modules.GroupBy(m => m.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => tasks[g.First().Id], StringComparer.OrdinalIgnoreCase);
    }

    private sealed record SetSlots(SemaphoreSlim Gate, Action<IDiagnosticModule>? Started, Func<IDiagnosticModule, IProgress<string>?>? ProgressFor);

    private Dictionary<Guid, Task<DiagnosticResult>> StartSet(IReadOnlyList<IDiagnosticModule> modules, SetSlots? slots, CancellationToken ct)
    {
        var byId = modules.GroupBy(m => m.Id).ToDictionary(g => g.Key, g => g.First());
        var tasks = new Dictionary<Guid, Task<DiagnosticResult>>();
        foreach (var d in ModuleOrdering.Sort(byId.Values.Select(DescriptorOf)))
            tasks[d.Id] = RunGatedAsync(byId[d.Id], d, tasks, slots, ct);
        return tasks;
    }

    /// <summary>Runs the module, first taking a slot when the set limits how many run at once.</summary>
    private Task<DiagnosticResult> RunInSlotAsync(IDiagnosticModule module, SetSlots? slots, CancellationToken ct)
    {
        if (slots is null) return RunAsync(module, null, ct, gateInstances: true);
        return InSlotAsync();

        async Task<DiagnosticResult> InSlotAsync()
        {
            await slots.Gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                ct.ThrowIfCancellationRequested(); // a slot freed by Stop can still go to a waiter: it must not start
                slots.Started?.Invoke(module);
                return await RunAsync(module, slots.ProgressFor?.Invoke(module), ct, gateInstances: true).ConfigureAwait(false);
            }
            finally { slots.Gate.Release(); }
        }
    }

    private Task<DiagnosticResult> RunGatedAsync(IDiagnosticModule module, ModuleDescriptor d, IReadOnlyDictionary<Guid, Task<DiagnosticResult>> started, SetSlots? slots, CancellationToken ct)
    {
        if (d.DependsOn.Count == 0 && !d.RunAfter.Any(started.ContainsKey)) return RunInSlotAsync(module, slots, ct);
        // Taken now: every module this one waits for was started before it (topological order).
        var waitFor = d.DependsOn.Concat(d.RunAfter).Distinct().Where(started.ContainsKey).ToDictionary(id => id, id => started[id]);
        return WaitThenRunAsync();

        async Task<DiagnosticResult> WaitThenRunAsync()
        {
            var ran = new Dictionary<Guid, DiagnosticResult?>();
            foreach (var (id, t) in waitFor)
            {
                try { ran[id] = await t.ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch { ran[id] = null; }
            }
            ct.ThrowIfCancellationRequested();
            // Per-device gating needs to know this module's devices (SharesDevices).
            if (module is IDetectableModule detectable)
            {
                var detection = await EnsureDetectedAsync(detectable, ct).ConfigureAwait(false);
                if (!detection.Applies) return DiagnosticResult.NotRun(module.Name);
            }
            if (GateFor(d, ran) is { } gate)
            {
                var r = ModuleOrdering.GateResult(module.Name, gate);
                _store.Set(r);
                try { Log.Info($"{module.Name}: {r.Message}"); } catch { }
                return r;
            }
            return await RunInSlotAsync(module, slots, ct).ConfigureAwait(false);
        }
    }

    /// <summary>Why the module can't run now, or null. <paramref name="ranInThisRun"/> holds the results of modules that were part of the
    /// same run (null when one threw); a dependency outside the run counts when it passed earlier in this session.
    /// A per-device dependency that shares devices with a per-device module (<see cref="SharesDevices"/>) only blocks it here when it
    /// can't run at all; whether it passed is checked per device when the module runs (<see cref="InstanceGate"/>).</summary>
    public DependencyGate? GateFor(ModuleDescriptor d, IReadOnlyDictionary<Guid, DiagnosticResult?> ranInThisRun)
    {
        var dependent = _modules.FirstOrDefault(m => m.Id == d.Id);
        foreach (var dep in d.DependsOn)
            if (GateForDependency(dep, ranInThisRun) is { } gate && !(gate.Kind == GateKind.Skipped && PerDevicePair(dependent, dep) is not null)) return gate;
        return null;
    }

    /// <summary>True when both modules run per device and test some of the same devices (the same instance key): drive A's SMART check
    /// then gates only drive A's surface scan. Modules of one device class key their instances the same way.</summary>
    public bool SharesDevices(IDiagnosticModule a, IDiagnosticModule b) =>
        a is IPerDeviceModule && b is IPerDeviceModule && InstancesOf(a).Select(i => i.Key).Intersect(InstancesOf(b).Select(i => i.Key), StringComparer.OrdinalIgnoreCase).Any();

    private IDiagnosticModule? PerDevicePair(IDiagnosticModule? dependent, Guid dep) =>
        dependent is not null && _modules.FirstOrDefault(m => m.Id == dep) is { } depModule && SharesDevices(dependent, depModule) ? depModule : null;

    /// <summary>Why one device of a per-device module can't run: a per-device dependency that shares devices didn't pass on this same
    /// device, or (for a device it doesn't have) didn't pass on every device.</summary>
    private DependencyGate? InstanceGate(IDiagnosticModule module, ModuleInstance inst)
    {
        foreach (var dep in DescriptorOf(module).DependsOn)
        {
            if (PerDevicePair(module, dep) is not { } depModule) continue; // checked for the module as a whole
            var name = Catalog.Get(dep)?.DisplayName ?? depModule.DisplayName;
            var own = _store.GetInstance(depModule.Name, inst.Key);
            if (own is not null || InstancesOf(depModule).Any(i => string.Equals(i.Key, inst.Key, StringComparison.OrdinalIgnoreCase)))
            {
                if (!ModuleOrdering.Passed(own)) return new DependencyGate(GateKind.Skipped, $"{name} did not pass on this device", dep);
            }
            else if (!ModuleOrdering.Passed(_store.Get(depModule.Name)))
                return new DependencyGate(GateKind.Skipped, $"{name} did not pass", dep);
        }
        return null;
    }

    private static readonly IReadOnlyDictionary<Guid, DiagnosticResult?> NothingRan = new Dictionary<Guid, DiagnosticResult?>();

    private DependencyGate? GateForDependency(Guid dep, IReadOnlyDictionary<Guid, DiagnosticResult?> ranInThisRun)
    {
        var name = Catalog.Get(dep)?.DisplayName ?? dep.ToString("D");
        if (ranInThisRun.TryGetValue(dep, out var r) && r?.Status != DiagnosticStatus.NotRun)
            return ModuleOrdering.Passed(r) ? null : new DependencyGate(GateKind.Skipped, $"{name} did not pass", dep);
        var state = Catalog.StateOf(dep);
        var runnable = Modules.FirstOrDefault(m => m.Id == dep);
        if (state != ModuleState.Available || runnable is null)
            return new DependencyGate(GateKind.Blocked, state switch
            {
                ModuleState.NotPresent => $"{name} doesn't apply to this PC",
                ModuleState.Disabled => $"{name} is turned off",
                _ when Catalog.Get(dep) is null => $"it needs module {dep:D}, which isn't installed",
                _ => $"{name} is no longer available",
            }, dep);
        return ModuleOrdering.Passed(_store.Get(runnable.Name)) ? null
            : new DependencyGate(GateKind.Skipped, $"{name} has not passed in this session", dep);
    }

    /// <summary>The DependsOn modules (and theirs) that haven't passed in this session, nearest first: what
    /// <see cref="RunWithDependenciesAsync"/> would run before <paramref name="moduleName"/> (Skipped), or what stops it (Blocked).
    /// Empty when every dependency has passed, or the module has none.</summary>
    public IReadOnlyList<DependencyGate> UnmetDependencies(string moduleName)
    {
        var target = Modules.FirstOrDefault(m => string.Equals(m.Name, moduleName, StringComparison.OrdinalIgnoreCase));
        if (target is null) return [];
        var unmet = new List<DependencyGate>();
        var queue = new Queue<Guid>(DescriptorOf(target).DependsOn);
        var seen = new HashSet<Guid> { target.Id };
        while (queue.TryDequeue(out var id))
        {
            if (!seen.Add(id) || GateForDependency(id, NothingRan) is not { } gate) continue;
            unmet.Add(gate);
            if (gate.Kind == GateKind.Skipped && Modules.FirstOrDefault(m => m.Id == id) is { } dep)
                foreach (var next in DescriptorOf(dep).DependsOn) queue.Enqueue(next);
        }
        return unmet;
    }

    private void MarkRunning(IDiagnosticModule module, Guid runId)
    {
        _progress.TryRemove(module.Name, out _);
        _store.Set(new DiagnosticResult(module.Name, DiagnosticStatus.Running, "Running…", DateTimeOffset.Now) { RunId = runId });
    }

    /// <summary>True while a run of the module is in flight.</summary>
    public bool IsRunning(string moduleName) => _inFlight.ContainsKey(moduleName);

    /// <summary>True while any module or the stress suite is running.</summary>
    public bool IsAnyRunning => !_inFlight.IsEmpty || IsStressSuiteRunning;

    private readonly HashSet<string> _backgroundAutoRun = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>True when <paramref name="moduleName"/> is running solely because of launch-time background <see cref="AutoRun"/>.</summary>
    public bool IsBackgroundAutoRun(string moduleName)
    {
        lock (_gate) return _backgroundAutoRun.Contains(moduleName);
    }

    private System.Collections.Immutable.ImmutableArray<(string ModuleName, Guid? RunId)> _runningModules = [];

    /// <summary>Every module run in flight now, with its run ID (null for a run that has none, such as a per-instance run).</summary>
    public IReadOnlyList<(string ModuleName, Guid? RunId)> RunningModules { get { lock (_gate) return _runningModules; } }

    private void RefreshRunningModulesNoLock() =>
        _runningModules = [.. _inFlight.Keys.Select(name => (name, _runIds.TryGetValue(name, out var id) ? id : (Guid?)null))];

    /// <summary>Starts a run unless one is already in progress, in which case the in-flight task is returned (no double-runs).</summary>
    private Task<DiagnosticResult> RunAsync(IDiagnosticModule module, IProgress<string>? progress, CancellationToken ct, string? onlyInstance = null, bool gateInstances = false, bool isBackgroundAutoRun = false) =>
        StartRun(module, progress, ct, out _, onlyInstance, gateInstances, isBackgroundAutoRun: isBackgroundAutoRun);

    private Task<DiagnosticResult> StartRun(IDiagnosticModule module, IProgress<string>? progress, CancellationToken ct, out Func<Task>? cleanupOnce, string? onlyInstance = null, bool gateInstances = false, bool silent = false, bool isBackgroundAutoRun = false, bool recordHistory = true)
    {
        if (TurnedOffResult(module) is { } skipped)
        {
            cleanupOnce = null;
            return Task.FromResult(skipped);
        }
        Task<DiagnosticResult> task;
        lock (_gate)
        {
            if (!_inFlight.TryGetValue(module.Name, out var existing))
            {
                var runId = Guid.NewGuid();
                _runIds[module.Name] = runId;
                _runTimes[module.Name] = (DateTimeOffset.UtcNow, null);
                if (isBackgroundAutoRun) _backgroundAutoRun.Add(module.Name);
                else _backgroundAutoRun.Remove(module.Name);
                if (!silent) MarkRunning(module, runId);
                var tcs = new TaskCompletionSource<DiagnosticResult>(TaskCreationOptions.RunContinuationsAsynchronously);
                _inFlight[module.Name] = existing = tcs.Task;
                RefreshRunningModulesNoLock();
                Func<Task>? cleanup = null;
                if (module is IStressSuiteModule stress)
                {
                    var cleanupGate = new object();
                    Task? cleanupTask = null;
                    cleanup = () =>
                    {
                        lock (cleanupGate) return cleanupTask ??= CleanupStressAsync(stress);
                    };
                    _inFlightCleanups[module.Name] = cleanup;
                }
                cleanupOnce = cleanup;
                var applyTimeout = ShouldApplyCheckTimeout(module);
                var checkTimeout = CheckTimeout;
                var stopGrace = CheckStopGrace;
                _ = Task.Run(async () =>
                {
                    DiagnosticResult? res = null;
                    Exception? err = null;
                    var abandoned = 0;
                    using var timeoutCts = applyTimeout ? new CancellationTokenSource(checkTimeout) : null;
                    using var linkedCts = timeoutCts is not null ? CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token) : null;
                    var runCt = linkedCts?.Token ?? ct;
                    bool IsTimedOut() => timeoutCts is { IsCancellationRequested: true } && !ct.IsCancellationRequested;
                    bool IsAbandoned() => Volatile.Read(ref abandoned) == 1;
                    try
                    {
                        var coreTask = RunCoreAsync(module, runId, progress, runCt, onlyInstance, gateInstances, silent,
                            IsTimedOut, checkTimeout, IsAbandoned, recordHistory);
                        if (applyTimeout)
                        {
                            using var graceCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                            var hardLimit = checkTimeout + (stopGrace > TimeSpan.Zero ? stopGrace : TimeSpan.Zero);
                            var delayTask = Task.Delay(hardLimit, graceCts.Token);
                            var winner = await Task.WhenAny(coreTask, delayTask).ConfigureAwait(false);
                            if (winner == coreTask)
                            {
                                await graceCts.CancelAsync().ConfigureAwait(false);
                                res = await coreTask.ConfigureAwait(false);
                            }
                            else if (ct.IsCancellationRequested)
                            {
                                // Caller cancelled — let RunCoreAsync unwind normally.
                                res = await coreTask.ConfigureAwait(false);
                            }
                            else
                            {
                                Volatile.Write(ref abandoned, 1);
                                _ = coreTask.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
                                var msg = $"Timed out after {FormatCheckTimeout(checkTimeout)}";
                                Log.Warn($"{module.Name}: {msg} and did not respond to cancellation; abandoning hung run");
                                _progress.TryRemove(module.Name, out _);
                                try { ProgressChanged?.Invoke(this, (module.Name, null)); } catch { }
                                res = MarkStopped(module, new DiagnosticResult(module.Name, DiagnosticStatus.Error, msg, DateTimeOffset.Now)) with { RunId = runId };
                                _store.Set(res);
                            }
                        }
                        else
                        {
                            res = await coreTask.ConfigureAwait(false);
                        }
                    }
                    catch (Exception ex) { err = ex; }
                    finally
                    {
                        if (cleanup is not null) await cleanup().ConfigureAwait(false);
                        lock (_gate)
                        {
                            _inFlight.TryRemove(module.Name, out _);
                            _runIds.TryRemove(module.Name, out _);
                            _backgroundAutoRun.Remove(module.Name);
                            _inFlightCleanups.Remove(module.Name);
                            RefreshRunningModulesNoLock();
                        }
                        try { RunEnded?.Invoke(this, module.Name); } catch (Exception ex) { Log.Warn($"RunEnded handler failed: {ex.Message}"); }
                    }
                    if (err is not null) tcs.SetException(err);
                    else tcs.SetResult(res!);
                }, CancellationToken.None);
                return existing;
            }
            if (!isBackgroundAutoRun)
                _backgroundAutoRun.Remove(module.Name);
            task = existing;
            cleanupOnce = _inFlightCleanups.GetValueOrDefault(module.Name);
        }
        if (progress is not null)
        {
            if (_progress.TryGetValue(module.Name, out var current))
                progress.ReportStep(current.Step, current.Total, current.Message);
            void OnProgress(object? sender, (string ModuleName, CheckProgress? Progress) e)
            {
                if (string.Equals(e.ModuleName, module.Name, StringComparison.OrdinalIgnoreCase) && e.Progress is { } cp)
                    progress.ReportStep(cp.Step, cp.Total, cp.Message);
            }
            ProgressChanged += OnProgress;
            _ = task.ContinueWith(_ => ProgressChanged -= OnProgress, TaskScheduler.Default);
        }
        return ct.CanBeCanceled ? task.WaitAsync(ct) : task;
    }

    private bool ShouldApplyCheckTimeout(IDiagnosticModule module) =>
        CheckTimeout > TimeSpan.Zero && CheckTimeout != Timeout.InfiniteTimeSpan
        && module is not (IStressSuiteModule or Areas.ICancellableScan)
        && Catalog.Get(module.Id)?.Kind is null or ModuleKind.Check;

    private static string FormatCheckTimeout(TimeSpan timeout) =>
        timeout.TotalSeconds >= 60 && timeout.Seconds == 0
            ? $"{(int)timeout.TotalMinutes} min"
            : $"{Math.Max(1, (int)Math.Ceiling(timeout.TotalSeconds))}s";

    /// <summary>A turned-off diagnostic check is recorded as skipped and not run. Other modules (stress tests, on-demand scans) are unchanged.</summary>
    private DiagnosticResult? TurnedOffResult(IDiagnosticModule module)
    {
        if (!IsTurnedOff(module)) return null;
        var result = CheckEnableRules.SkippedResult(module.Name, module.Id);
        _store.Set(result);
        try { Log.Info($"{module.Name}: {result.Message}"); } catch { }
        return result;
    }

    private async Task<DiagnosticResult> RunCoreAsync(IDiagnosticModule module, Guid runId, IProgress<string>? progress, CancellationToken ct, string? onlyInstance, bool gateInstances, bool silent = false,
        Func<bool>? isTimedOut = null, TimeSpan checkTimeout = default, Func<bool>? isAbandoned = null, bool recordHistory = true)
    {
        var startedAt = _store.Get(module.Name) is { Status: DiagnosticStatus.Running } cur ? cur.Timestamp : DateTimeOffset.Now;
        var trackedProgress = CheckProgressExtensions.Create(cp =>
        {
            if (silent || isAbandoned?.Invoke() == true) return;
            if (!_progress.TryGetValue(module.Name, out var before) || before != cp)
                _runTimes.AddOrUpdate(module.Name, _ => (startedAt, DateTimeOffset.UtcNow), (_, t) => (t.StartedUtc, DateTimeOffset.UtcNow));
            _progress[module.Name] = cp;
            if (!string.IsNullOrWhiteSpace(cp.Message))
                _store.Set(new DiagnosticResult(module.Name, DiagnosticStatus.Running, cp.Message, startedAt) { RunId = runId });
            try { ProgressChanged?.Invoke(this, (module.Name, cp)); } catch { }
        }, progress);
        DiagnosticResult result;
        // What this check reads is recorded (and replayed) under its name, so checks running together each keep their own answers.
        using var asking = Recording.RecordedCheck.Begin(module.Name);
        try
        {
            if (module is IDetectableModule detectable)
            {
                var detection = await EnsureDetectedAsync(detectable, ct).ConfigureAwait(false);
                if (!detection.Applies && onlyInstance is null)
                {
                    if (isAbandoned?.Invoke() == true)
                        return DiagnosticResult.NotRun(module.Name) with { RunId = runId };
                    _progress.TryRemove(module.Name, out _);
                    try { ProgressChanged?.Invoke(this, (module.Name, null)); } catch { }
                    var notRun = DiagnosticResult.NotRun(module.Name) with
                    {
                        Message = detection.NotApplicableReason ?? "Not applicable on this computer",
                        RunId = runId
                    };
                    _store.Set(notRun);
                    return notRun;
                }
            }
            var availability = await module.CheckAvailabilityAsync(ct).ConfigureAwait(false);
            if (!availability.IsAvailable) result = CouldNotRun.Result(module.Name, availability.Reason ?? "Couldn't run");
            else if (module is IPerDeviceModule perDevice) result = await RunInstancesAsync(perDevice, trackedProgress, ct, onlyInstance, gateInstances).ConfigureAwait(false);
            else
            {
                using var answers = DataSources.WmiAnswers.Begin();
                result = DataSources.NotOnThisPc.Apply(await module.RefreshAsync(trackedProgress, ct).ConfigureAwait(false), answers);
            }
        }
        catch (OperationCanceledException) when (isTimedOut?.Invoke() == true)
        {
            var msg = $"Timed out after {FormatCheckTimeout(checkTimeout)}";
            Log.Warn($"{module.Name}: {msg}");
            result = new DiagnosticResult(module.Name, DiagnosticStatus.Error, msg, DateTimeOffset.Now);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            result = new DiagnosticResult(module.Name, DiagnosticStatus.Warning, "Cancelled", DateTimeOffset.Now) { Cancelled = true };
        }
        catch (Exception ex)
        {
            result = new DiagnosticResult(module.Name, DiagnosticStatus.Error, ex.Message, DateTimeOffset.Now, ex);
        }
        if (isAbandoned?.Invoke() == true)
            return result with { RunId = runId };
        _progress.TryRemove(module.Name, out _);
        try { ProgressChanged?.Invoke(this, (module.Name, null)); } catch { }
        result = MarkStopped(module, result) with { RunId = runId };
        if (recordHistory) _store.Set(result);
        else _store.SetWithoutHistory(result);
        return result;
    }

    /// <summary>One run per instance, one after another; each instance result is stored (and logged) on its own. The module's result is
    /// the worst of them, with the instance results as its payload. With <paramref name="onlyInstance"/> only that instance runs, and the
    /// module's result also counts the latest stored result of each other instance.</summary>
    private async Task<DiagnosticResult> RunInstancesAsync(IPerDeviceModule module, ICheckProgress progress, CancellationToken ct, string? onlyInstance = null, bool gateInstances = false)
    {
        await EnsureDetectedAsync(module, ct).ConfigureAwait(false);
        var all = InstancesOf(module);
        var batchTargets = all.Where(i => i.IncludeInBatch).ToList();
        if (batchTargets.Count == 0) batchTargets = [.. all];
        var instances = onlyInstance is null ? batchTargets : all.Where(i => string.Equals(i.Key, onlyInstance, StringComparison.OrdinalIgnoreCase)).ToList();
        if (instances.Count == 0)
            return CouldNotRun.Result(module.Name, onlyInstance is not null && all.Count > 0 ? "That device is no longer connected"
                : DetectionOf(module.Id)?.NotApplicableReason ?? "No hardware to test");
        var ran = new List<DiagnosticResult>(instances.Count);
        for (var i = 0; i < instances.Count; i++)
        {
            var inst = instances[i];
            ct.ThrowIfCancellationRequested();
            progress.Report(i + 1, instances.Count, inst.Label);
            _store.Set(new DiagnosticResult(module.Name, DiagnosticStatus.Running, "Running…", DateTimeOffset.Now) { InstanceKey = inst.Key, InstanceLabel = inst.Label });
            DiagnosticResult r;
            if (gateInstances && InstanceGate(module, inst) is { } gate)
            {
                r = ModuleOrdering.GateResult(module.Name, gate);
                try { Log.Info($"{module.Name} ({inst.Label}): {r.Message}"); } catch { }
            }
            else
            {
                try
                {
                    using var answers = DataSources.WmiAnswers.Begin();
                    r = DataSources.NotOnThisPc.Apply(await module.RefreshAsync(inst, progress, ct).ConfigureAwait(false), answers);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (Exception ex) { r = new DiagnosticResult(module.Name, DiagnosticStatus.Error, ex.Message, DateTimeOffset.Now, ex); }
            }
            r = MarkStopped(module, r with { ModuleName = module.Name, InstanceKey = inst.Key, InstanceLabel = inst.Label });
            _store.Set(r);
            ran.Add(r);
            if (r.Cancelled) break;
        }
        // Every instance in detection order: this run's result, or the latest one from earlier.
        var results = all.Select(inst => ran.FirstOrDefault(r => r.InstanceKey == inst.Key) ?? Prior(inst.Key)).OfType<DiagnosticResult>().ToList();
        var worst = results.OrderByDescending(r => Severity(r.Status)).First();
        object? summary = null;
        if (module is IInstanceSummary combiner)
        {
            try { summary = combiner.Combine(results); }
            catch (Exception ex) { try { Log.Warn($"{module.Name}: combining device results failed: {ex.Message}"); } catch { } }
        }
        // When every device passed, the module's own one-line summary says more than a count ("2 drives · all healthy · 300 GB free").
        var message = results.Count == 1 ? worst.Message
            : results.All(r => r.Status == DiagnosticStatus.Ok)
                ? summary is Areas.AreaReport { Summary: { Length: > 0 } combined } ? combined : $"All {results.Count} passed"
            : $"{results.Count(r => r.Status != DiagnosticStatus.Ok)} of {results.Count} need attention: {worst.InstanceLabel}: {worst.Message}";
        return new DiagnosticResult(module.Name, worst.Status, message, DateTimeOffset.Now, new InstanceResults(results) { Summary = summary })
            { Cancelled = ran.Any(r => r.Cancelled) };

        DiagnosticResult? Prior(string key) =>
            _store.GetInstance(module.Name, key) is { Status: not (DiagnosticStatus.NotRun or DiagnosticStatus.Running) } prior ? prior : null;
        static int Severity(DiagnosticStatus s) => s switch { DiagnosticStatus.Error => 3, DiagnosticStatus.Warning => 2, DiagnosticStatus.Ok => 1, _ => 0 };
    }

    /// <summary>Runs the quick checks (<see cref="RunAllAsync"/>) and then the stress tests one after another
    /// (CPU, Memory, Disk, GPU, Network; never in parallel). Each test's Duration (and mode) is set for the run and
    /// restored afterwards. Unavailable tests are skipped; an overheated or failed test stops the sequence.
    /// Throws <see cref="InvalidOperationException"/> if a suite is already running.</summary>
    /// <param name="only">When set, only these stress tests run (suite order kept).</param>
    /// <param name="runQuickChecks">False skips the Run All quick checks before the stress tests.</param>
    public async Task<StressSuiteResult> RunStressSuiteAsync(StressSuiteMode mode, IProgress<StressSuiteProgress>? progress, CancellationToken ct = default,
        IReadOnlyCollection<string>? only = null, bool runQuickChecks = true)
    {
        if (Interlocked.CompareExchange(ref _suiteRunning, 1, 0) != 0)
            throw new InvalidOperationException("A stress test run is already in progress.");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        lock (_gate) _suiteCts = cts;
        var modules = StressOrder
            .Where(n => only is null || only.Contains(n, StringComparer.OrdinalIgnoreCase))
            .Select(n => _modules.FirstOrDefault(m => string.Equals(m.Name, n, StringComparison.OrdinalIgnoreCase)) as IStressSuiteModule)
            .Where(m => m is not null).Cast<IStressSuiteModule>().ToList();
        var steps = modules.Select(m => new StressSuiteStep(m.Name, m.SuiteName, StressSuiteStepState.Pending)).ToArray();
        var failed = new bool[steps.Length]; // the test found a problem (Error), as opposed to a warning
        var label = StressSuite.RunLabel(mode);
        void Report(int index, bool finished, string? message)
        {
            var p = new StressSuiteProgress(mode, index, steps.Length, index > 0 && index <= steps.Length ? steps[index - 1].DisplayName : null, steps.ToArray(), finished, message);
            LastStressSuiteProgress = p;
            try { progress?.Report(p); } catch { }
            try { StressSuiteProgressChanged?.Invoke(this, p); } catch { }
        }
        StressSuiteResult Finish(StressSuiteOutcome outcome, string message, int from)
        {
            for (int j = from; j < steps.Length; j++)
                if (steps[j].State is StressSuiteStepState.Pending or StressSuiteStepState.Running)
                    steps[j] = steps[j] with { State = StressSuiteStepState.NotRun, Message = "Not run" };
            Report(steps.Length, true, message);
            CurrentSuiteLabel = null;
            Log.Info($"Stress suite ({label}) finished: {outcome} - {message} Steps: {string.Join("; ", steps.Select(s => $"{s.DisplayName}={s.State}"))}");
            return new StressSuiteResult(mode, outcome, steps.ToArray(), message);
        }
        try
        {
            CurrentSuiteLabel = label;
            Log.Info($"Stress suite ({label}) started");
            Report(0, false, null);
            if (runQuickChecks) await RunAllAsync(cts.Token).ConfigureAwait(false);
            for (int i = 0; i < modules.Count; i++)
            {
                var m = modules[i];
                if (cts.IsCancellationRequested) return Finish(StressSuiteOutcome.Cancelled, "Stress tests cancelled.", i);
                if (Catalog.Get(m.Id) is { DependsOn.Count: > 0 } descriptor)
                {
                    var ran = new Dictionary<Guid, DiagnosticResult?>();
                    for (var k = 0; k < i; k++)
                        ran[modules[k].Id] = steps[k].State is StressSuiteStepState.Passed or StressSuiteStepState.Problem ? _store.Get(modules[k].Name) : null;
                    if (GateFor(descriptor, ran) is { } gate)
                    {
                        var gr = ModuleOrdering.GateResult(m.Name, gate);
                        _store.Set(gr);
                        steps[i] = steps[i] with { State = StressSuiteStepState.Skipped, Message = gr.Message };
                        Log.Info($"Stress suite: {m.Name} {gr.Message}");
                        continue;
                    }
                }
                steps[i] = steps[i] with { State = StressSuiteStepState.Running };
                Report(i + 1, false, null);
                ModuleAvailability availability;
                try { availability = await m.CheckAvailabilityAsync(cts.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) when (cts.IsCancellationRequested) { return Finish(StressSuiteOutcome.Cancelled, "Stress tests cancelled.", i); }
                catch (Exception ex) { availability = ModuleAvailability.Unavailable(ex.Message); }
                if (!availability.IsAvailable)
                {
                    steps[i] = steps[i] with { State = StressSuiteStepState.Skipped, Message = "Skipped: not available on this PC" };
                    Log.Info($"Stress suite: {m.Name} skipped (unavailable: {availability.Reason})");
                    continue;
                }
                var saved = m.SaveSuiteSettings();
                DiagnosticResult r;
                try
                {
                    m.ApplySuiteMode(mode);
                    m.PrepareBatchSuiteRun();
                    using (cts.Token.Register(() => { try { m.Stop(); } catch { } }))
                    {
                        var hung = await RunWithWatchdogAsync(m, cts.Token).ConfigureAwait(false);
                        if (hung.Result is null)
                        {
                            steps[i] = steps[i] with { State = StressSuiteStepState.Skipped, Message = hung.Message };
                            Log.Info($"Stress suite: {m.Name} skipped ({hung.Message})");
                            if (cts.IsCancellationRequested) return Finish(StressSuiteOutcome.Cancelled, "Stress tests cancelled.", i + 1);
                            continue;
                        }
                        r = hung.Result;
                    }
                }
                finally
                {
                    try { m.RestoreSuiteSettings(saved); } catch (Exception ex) { Log.Warn($"Stress suite: restoring {m.Name} settings failed: {ex.Message}"); }
                }
                _suiteLabels[m.Name] = (r.Timestamp, label);
                if (cts.IsCancellationRequested || m.IsStoppedByUserResult(r))
                {
                    steps[i] = steps[i] with { State = StressSuiteStepState.NotRun, Message = "Stopped" };
                    return Finish(StressSuiteOutcome.Cancelled, "Stress tests cancelled.", i + 1);
                }
                if (m.IsUnavailableResult(r))
                {
                    steps[i] = steps[i] with { State = StressSuiteStepState.Skipped, Message = "Skipped: not available on this PC" };
                    continue;
                }
                if (!m.IsOverheatedResult(r) && m.IsCouldNotRunResult(r))
                {
                    // Couldn't run (e.g. not enough free memory) is not a hardware problem: skip it and run the rest.
                    steps[i] = steps[i] with { State = StressSuiteStepState.Skipped, Message = $"Skipped: {r.Message}" };
                    Log.Warn($"Stress suite: {m.Name} skipped (couldn't run: {r.Message})");
                    continue;
                }
                if (m.IsOverheatedResult(r))
                {
                    // Too hot is the one result that ends the run: more load on a PC that just overheated is not safe.
                    steps[i] = steps[i] with { State = StressSuiteStepState.Problem, Message = r.Message };
                    return Finish(StressSuiteOutcome.StoppedOnProblem,
                        $"Stress tests stopped: the PC got too hot during the {m.SuiteName} test. The remaining tests were not run." + ProblemNote(i) + SkippedNote(i), i + 1);
                }
                // A test that found a problem does not end the run: the rest still run, so one run shows every failure.
                steps[i] = steps[i] with { State = r.Status == DiagnosticStatus.Ok ? StressSuiteStepState.Passed : StressSuiteStepState.Problem, Message = r.Message };
                if (r.Status == DiagnosticStatus.Error)
                {
                    failed[i] = true;
                    Log.Warn($"Stress suite: {m.Name} found a problem ({r.Message}); continuing with the remaining tests");
                }
            }
            return Finish(StressSuiteOutcome.Completed, $"Stress tests finished ({label})." + ProblemNote(steps.Length) + SkippedNote(steps.Length), steps.Length);

            // " The Memory test found a problem (Memory errors found)." / " 2 tests found a problem: Memory (...); Disk (...)." for the
            // failed (Error) steps so far. Warnings are shown on their rows and are not repeated here.
            string ProblemNote(int upTo)
            {
                var parts = new List<(string Name, string Message)>();
                for (var k = 0; k < upTo && k < steps.Length; k++)
                    if (failed[k])
                        parts.Add((steps[k].DisplayName, steps[k].Message ?? ""));
                return parts.Count switch
                {
                    0 => "",
                    1 => $" The {parts[0].Name} test found a problem ({parts[0].Message}).",
                    _ => $" {parts.Count} tests found a problem: {string.Join("; ", parts.Select(x => $"{x.Name} ({x.Message})"))}.",
                };
            }

            // " Skipped: Memory (couldn't run: not enough free memory)." for steps skipped so far (not "not available" ones).
            string SkippedNote(int upTo)
            {
                var parts = new List<string>();
                for (var k = 0; k < upTo && k < steps.Length; k++)
                    if (steps[k].State == StressSuiteStepState.Skipped && steps[k].Message is { } msg && msg.StartsWith("Skipped: ", StringComparison.Ordinal))
                        parts.Add($"{steps[k].DisplayName} ({msg["Skipped: ".Length..]})");
                return parts.Count == 0 ? "" : $" Skipped: {string.Join("; ", parts)}.";
            }
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested)
        {
            return Finish(StressSuiteOutcome.Cancelled, "Stress tests cancelled.", 0);
        }
        finally
        {
            lock (_gate) _suiteCts = null;
            Volatile.Write(ref _suiteRunning, 0);
        }
    }
}

