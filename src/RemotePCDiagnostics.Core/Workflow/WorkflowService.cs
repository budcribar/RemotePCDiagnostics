using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Checks;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Logging;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Workflow;

/// <summary>Queue state of a fix's post-run Undo / Redo button.</summary>
public enum PostRunChangeState { Idle, Queued, Running, Done }

/// <summary>
/// Runs the whole service call with one decision from the tech. State is saved after every step, and the app is started again
/// (elevated, same session) after each restart, so the workflow carries on by itself.
/// </summary>
public sealed partial class WorkflowService(
    DiagnosticsService diag, ResultStore results, RemediationService remediation, BenchmarkService bench, IWorkflowSystem sys, IWorkflowStore store,
    MemorySuggestionService? memory = null, ISessionContext? session = null, Action<LogLevel, string>? events = null, ILogger? log = null,
    Func<TimeSpan, CancellationToken, Task>? delay = null, IChangeJournal? journal = null, Preferences.PreferencesService? prefs = null,
    Platform.IMachineEnvironment? machineEnvironment = null)
{
    /// <summary>True on a simulated PC: the certificate and the client report are stamped Simulated.</summary>
    private bool SimulatedPc => machineEnvironment?.Simulated == true;

    public const int RestartsInWorkflow = 2;
    /// <summary>Task Scheduler task that starts the app again (elevated) after each restart; removed when the workflow ends.</summary>
    public const string ResumeTaskName = "Remote PC Diagnostics - continue service workflow";
    public static readonly TimeSpan RestartDelay = TimeSpan.FromSeconds(30);

    private readonly object _gate = new();
    /// <summary>7: Windows Search only on small, nearly-full PCs without classic Outlook, and opt-in (unticked); Widgets and Search highlights fixes.
    /// 8: Microsoft Teams startup is opt-in (unticked).</summary>
    /// 14: Windows repair (DISM RestoreHealth, SFC /scannow) offered when the integrity scans found corruption.</summary>
    public const int CurrentReviewRulesVersion = 14;
    private readonly QaDraftStore? _qaDrafts = store is FileWorkflowStore ? QaDraftStore.Default : null;
    private WorkflowState _state = LoadState(store);

    private static WorkflowState LoadState(IWorkflowStore store)
    {
        var saved = store.Load();
        // Checking runs only inside the app process that started it, so a saved Checking stage belongs to an app that closed
        // mid-check (an update, a crash). Nothing can resume it, so start over instead of showing it, and holding updates, forever.
        if (saved is { Stage: WorkflowStage.Checking })
            return new WorkflowState { Error = saved.Service?.StartedUtc > DateTimeOffset.UtcNow.AddDays(-1) ? Localization.CoreText.L("Workflow.CheckInterrupted") : null };
        // Old approvals may include recommendations that current rules deliberately suppress.
        // Never invalidate an in-progress workflow: its resume and cleanup state must survive.
        return saved is { Stage: WorkflowStage.Review } && saved.ReviewRulesVersion != CurrentReviewRulesVersion
            ? new WorkflowState() : saved ?? new WorkflowState();
    }
    private CancellationTokenSource? _cts;
    private readonly List<WorkflowCheckItem> _checkItems = [];
    private System.Collections.Immutable.ImmutableArray<WorkflowCheckItem> _checkItemsSnapshot = [];
    private bool _workflowBusy;
    private bool _changeQueueBusy;
    private readonly List<QueuedPostRunChange> _changeQueue = [];
    private string? _activeChangeKey;
    private readonly HashSet<string> _completedChangeKeys = new(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<WorkflowCheckItem> CheckItems { get { lock (_gate) return _checkItemsSnapshot; } }
    public int CompletedChecksCount => CheckItems.Count(c => c.Status is DiagnosticStatus.Ok or DiagnosticStatus.Warning or DiagnosticStatus.Error);
    public int TotalChecksCount => CheckItems.Count;

    public double CheckProgressFraction
    {
        get
        {
            var items = CheckItems;
            if (items.Count == 0) return 0;
            var sum = 0.0;
            foreach (var c in items)
            {
                if (c.Status is DiagnosticStatus.Ok or DiagnosticStatus.Warning or DiagnosticStatus.Error) sum += 1.0;
                else if (c.Status == DiagnosticStatus.Running && c.Total > 0) sum += Math.Clamp(c.Fraction, 0.0, 0.95);
            }
            return Math.Clamp(sum / items.Count, 0.0, 1.0);
        }
    }

    private void UpdateCheckItem(string id, Func<WorkflowCheckItem, WorkflowCheckItem> change)
    {
        lock (_gate)
        {
            var idx = _checkItems.FindIndex(x => x.Id == id);
            if (idx >= 0)
            {
                _checkItems[idx] = change(_checkItems[idx]);
                _checkItemsSnapshot = [.. _checkItems];
            }
        }
    }
    private TaskCompletionSource? _resuming;

    public event Action? Changed;
    public WorkflowState State { get { lock (_gate) return _state; } }
    public string? Status { get; private set; }
    /// <summary>0..1 progress of the DISM/SFC repair running right now (null when none runs or it hasn't reported a percent yet).</summary>
    public double? RepairFraction { get; private set; }
    /// <summary>The integrity scan running again after the restart to confirm a repair (null when none runs). It takes minutes and
    /// reports no percent, so the page shows it as its own running step instead of looking stuck on the finished benchmark.</summary>
    public WorkflowRescan? Rescan { get; private set; }
    public TimeSpan? SettleRemaining { get; private set; }
    public TimeSpan? SettleTotal { get; private set; }
    public double? SettleFraction { get; private set; }
    public bool Busy { get { lock (_gate) return _workflowBusy || _changeQueueBusy || _starting; } }

    private string Actor => ServiceActor.From(session);
    private void Log(string m) => log.Info("[workflow] " + m);
    private void LogWarn(string m) => log.Warn("[workflow] " + m);
    private void LogError(string m) => log.Error("[workflow] " + m);
    private void LogLine(string m) => log.Line("[workflow] " + m);
    private void Raise() { try { Changed?.Invoke(); } catch (Exception ex) { LogWarn("Changed handler failed: " + ex.Message); } }

    private void Save(Func<WorkflowState, WorkflowState> change)
    {
        lock (_gate) _state = change(_state);
        // One save at a time, always the latest state, so the file never ends up with the older of two changes.
        lock (_saveGate)
        {
            WorkflowState s;
            lock (_gate) s = _state;
            store.Save(s);
        }
        Raise();
    }

    private readonly object _saveGate = new();
    /// <summary>True from the press of Start until the workflow has left the review: nothing else may start or change the ticks meanwhile.</summary>
    private bool _starting;

    private void Note(string line)
    {
        Status = line;
        LogLine(line);
        Save(s => s with { Log = [.. s.Log.TakeLast(199), $"{DateTimeOffset.Now:g}  {line}"] });
    }

    private Task Delay(TimeSpan t, CancellationToken ct) => (delay ?? Task.Delay)(t, ct);

    // ---- step 1: checks → review ----

    public bool HasCompletedCheckModuleResults =>
        diag.Modules.Where(m => m.IncludeInRunAll).All(m => IsCompletedResult(results.Get(m.Name)));

    private static bool IsCompletedResult(DiagnosticResult r) =>
        r.Status is DiagnosticStatus.Ok or DiagnosticStatus.Warning or DiagnosticStatus.Error && !Cancellation.IsCancelled(r);

    public Task RunChecksAsync(CancellationToken ct = default, bool forceRerun = false) => RunChecksAsync(null, forceRerun, ct);

    private async Task RunChecksAsync(ServicePlan? plan, bool forceRerun, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        lock (_gate)
        {
            if (Busy || State.IsRunning) return;
            _workflowBusy = true;
            // Together with busy: a cancel that sees the run always has something to cancel.
            _cts = cts;
            _completedChangeKeys.Clear();
        }
        // The Windows integrity orchestrator isn't in Run all, but the workflow needs it to decide on repairs.
        // A service runs its own tests instead, stress and hands-on ones included.
        var modules = plan is null ? diag.Modules.Where(m => m.IncludeInRunAll || m is IWindowsIntegrityOrchestrator).ToList() : ServiceModules(plan.Tests);
        lock (_gate)
        {
            _checkItems.Clear();
            foreach (var m in modules)
                _checkItems.Add(new(m.Name, m.DisplayName, DiagnosticStatus.NotRun, Localization.CoreText.L("Workflow.Waiting")));
            if (plan?.Benchmark == true) // first, as it runs: the PC is still idle and cool
                _checkItems.Insert(0, new(TestPlan.TestCatalog.Benchmark, TestPlan.TestCatalog.Find(TestPlan.TestCatalog.Benchmark)!.Title, DiagnosticStatus.NotRun, Localization.CoreText.L("Workflow.Waiting")));
            _checkItemsSnapshot = [.. _checkItems];
        }
        Save(_ => new WorkflowState { Stage = WorkflowStage.Checking, Actor = Actor, Service = plan });
        // The checks of this run are the ones ticked now; a service has its own list (UseForService).
        using var list = plan is null ? diag.HoldTestList() : null;
        var token = cts.Token;
        try
        {
            token.ThrowIfCancellationRequested();
            Note(Localization.CoreText.L("Workflow.RunningAllChecks"));
            if (plan is not null) await RunServiceTestsAsync(plan, plan.Tests, token).ConfigureAwait(false);
            foreach (var m in plan is null ? modules : [])
            {
                token.ThrowIfCancellationRequested();
                // A check turned off on this PC is skipped even when an earlier result is still stored, so the review doesn't keep that result.
                var existing = !forceRerun && !diag.IsTurnedOff(m.Name) ? results.Get(m.Name) : null;
                if (existing is not null && IsCompletedResult(existing) && m is not CleanupScanModule { Scanned: false })
                {
                    UpdateCheckItem(m.Name, item => item with { Status = existing.Status, Message = existing.Message, Step = 1, Total = 1 });
                    Note($"{m.DisplayName}: {existing.Message} ({CompletedChecksCount} of {TotalChecksCount})");
                    continue;
                }
                UpdateCheckItem(m.Name, item => item with { Status = DiagnosticStatus.Running, Message = Localization.CoreText.L("Status.Running") });
                Status = Localization.CoreText.L("Workflow.RunningProgress", CompletedChecksCount, TotalChecksCount);
                Raise();
                var progress = CheckProgressExtensions.Create(cp =>
                {
                    UpdateCheckItem(m.Name, item => item with { Status = DiagnosticStatus.Running, Message = cp.Message, Step = cp.Step, Total = cp.Total });
                    Status = Localization.CoreText.L("Workflow.RunningProgress", CompletedChecksCount, TotalChecksCount);
                    Raise();
                });
                var r = await diag.RunAsync(m.Name, progress, token).ConfigureAwait(false);
                UpdateCheckItem(m.Name, item => item with { Status = r.Status, Message = r.Message, Step = item.Total > 0 ? item.Total : 1, Total = item.Total > 0 ? item.Total : 1 });
                Note($"{m.DisplayName}: {r.Message} ({CompletedChecksCount} of {TotalChecksCount})");
            }
            // The last check may finish normally although the workflow was cancelled while it ran.
            token.ThrowIfCancellationRequested();
            if (plan is not null) SaveFirstCheck();
            _benchmarkFixes = await FindBenchmarkFixesAsync(token).ConfigureAwait(false);
            SaveReview(SuggestionsOf(modules), State.Service, plan is null ? null : modules.Select(m => m.Name).ToHashSet(StringComparer.OrdinalIgnoreCase));
            Note(Localization.CoreText.L("Workflow.ChecksFinished", State.Fixes.Count));
        }
        catch (OperationCanceledException)
        {
            Log("checks cancelled");
            if (State.Stage == WorkflowStage.Checking)
                Save(s => s with { Stage = WorkflowStage.Cancelled });
        }
        catch (Exception ex)
        {
            LogWarn("checks failed: " + ex);
            Save(s => s with { Stage = WorkflowStage.Failed, Error = Localization.CoreText.L("Workflow.ChecksFailed") });
        }
        finally
        {
            lock (_gate)
            {
                if (ReferenceEquals(_cts, cts)) _cts = null;
                _workflowBusy = false;
            }
            Raise();
        }
        // Nothing to choose in the review: straight on to the report.
        if (State is { Stage: WorkflowStage.Review, Fixes.Count: 0 } && OnlyMeasures && MeasuredInFirstCheck) await StartAsync(CancellationToken.None).ConfigureAwait(false);
    }

    /// <summary>The review from the latest results: the fixes to choose from and what was found.</summary>
    /// <param name="only">Only these modules' results count (a service's own tests); null: every result.</param>
    private void SaveReview(IReadOnlyList<MemorySuggestion> suggestions, ServicePlan? plan, IReadOnlySet<string>? only)
    {
        var snapshot = results.Snapshot.Values.Where(r => only is null || only.Contains(r.ModuleName)).ToList();
        var fixes = FixCatalog.Build(_benchmarkFixes is { } measured ? [.. snapshot, measured] : snapshot, suggestions, remediation, diag.Catalog, journal?.All);
        var notOffered = FixCatalog.NotOffered(snapshot, suggestions, remediation);
        var findingResults = snapshot
            .Where(r => r.Status is DiagnosticStatus.Warning or DiagnosticStatus.Error && !Cancellation.IsCancelled(r) && !CheckEnableRules.IsTurnedOff(r))
            .OrderBy(r => r.Status == DiagnosticStatus.Error ? 0 : 1)
            .ToList();
        var findings = findingResults.Select(r => $"{diag.Catalog.DisplayName(r.ModuleName)}: {r.Message}").ToList();
        var findingItems = findingResults.Select(r => new WorkflowFinding($"{diag.Catalog.DisplayName(r.ModuleName)}: {r.Message}", r.Status == DiagnosticStatus.Error)).ToList();
        var hw = results.Get(ModuleSlugs.Osquery).Payload is HardwareInventory inv ? inv.FriendlySummary() : "";
        Save(s => s with
        {
            Stage = WorkflowStage.Review, Service = plan, ReviewRulesVersion = CurrentReviewRulesVersion, ReviewedUtc = DateTimeOffset.UtcNow,
            // Ticked: what the remote user chose for this fix last time, otherwise its default (everything except opt-in fixes).
            // After a test was run again, the ticks stay as the person left them.
            Fixes = fixes, Approved = fixes.Where(f => s.Fixes.Any(old => old.Id == f.Id) ? s.IsApproved(f.Id) : prefs?.IsTicked(f.Id, f.DefaultOn) ?? f.DefaultOn).Select(f => f.Id).ToList(),
            Findings = findings, FindingItems = findingItems, NotOffered = notOffered, Recommendations = FixCatalog.Recommendations(suggestions), Machine = session?.MachineName ?? Environment.MachineName, HardwareSummary = hw,
        });
    }

    public void SetApproved(string id, bool on)
    {
        if (SaveReviewTicks(s => on ? s.Approved.Union([id]) : s.Approved.Where(x => x != id)))
            prefs?.RememberFixChoices([(id, on)]);
    }

    /// <summary>Ticks exactly <paramref name="ids"/> in one change. False when the review was already left (the workflow was started).</summary>
    public bool SetApproved(IReadOnlySet<string> ids)
    {
        IReadOnlyList<(string Id, bool On)> changed = [];
        if (!SaveReviewTicks(s =>
            {
                changed = s.Fixes.Where(f => s.IsApproved(f.Id) != ids.Contains(f.Id)).Select(f => (f.Id, ids.Contains(f.Id))).ToList();
                return s.Fixes.Where(f => ids.Contains(f.Id)).Select(f => f.Id);
            })) return false;
        if (changed.Count > 0) prefs?.RememberFixChoices(changed);
        return true;
    }

    /// <summary>Changes the ticks only while the review is open: once Start was pressed, the fixes that run are the ones ticked then.</summary>
    private bool SaveReviewTicks(Func<WorkflowState, IEnumerable<string>> approved)
    {
        var open = false;
        Save(s => (open = s.Stage == WorkflowStage.Review && !_starting) ? s with { Approved = approved(s).ToList() } : s);
        return open;
    }

    public void SetAllApproved(bool on)
    {
        if (!SaveReviewTicks(s => on ? s.Fixes.Select(f => f.Id) : [])) return;
        prefs?.RememberFixChoices(State.Fixes.Select(f => (f.Id, on)));
    }

    public void SetRecommendedApproved()
    {
        if (!SaveReviewTicks(s => s.Fixes.Where(f => f.DefaultOn).Select(f => f.Id))) return;
        prefs?.ForgetFixChoices(State.Fixes.Select(f => f.Id).ToList()); // back to the defaults, also for next time
    }

    public RestartSignInStatus RestartSignIn() => sys.GetRestartSignIn();

    /// <summary>Continuing after a restart is set up by the Agent: the app never runs as administrator.</summary>
    public static string NeedsAgentMessage => Localization.CoreText.L("Workflow.NeedsAgent");

    // ---- step 2: the tech's one click; everything after runs by itself ----

    /// <summary>True when a non-empty baseline (<c>Before</c>) benchmark is already saved (for example from an Intake QA run) and can be reused to skip the pre-fix restart.</summary>
    public bool CanReuseBeforeBenchmark => bench.Before is { } b && b.Measurements.Any(m => m.Median is not null);

    /// <summary>
    /// Starts the unattended part. Windows signs the PC back in after each restart where it can (shutdown /g); otherwise someone signs in
    /// and the workflow carries on from there. No password is asked for or stored.
    /// When <paramref name="reuseExistingBaseline"/> is true and <see cref="CanReuseBeforeBenchmark"/> holds, skips the first restart and
    /// baseline benchmark pass so fixes start right away while keeping the saved Intake baseline for the post-fix comparison.
    /// </summary>
    public async Task<string?> StartAsync(CancellationToken ct = default, bool reuseExistingBaseline = false)
    {
        lock (_gate)
        {
            if (_state.Stage != WorkflowStage.Review) return Localization.CoreText.L("Workflow.RunChecksFirst");
            if (Busy) return null;
            _starting = true; // a second press (here or on the portal) while the Agent sets up the restart must not start it twice
        }
        string? error;
        bool resume;
        try { (error, resume) = await StartFromReviewAsync(ct, reuseExistingBaseline).ConfigureAwait(false); }
        finally { lock (_gate) _starting = false; }
        if (resume) _ = ResumeAsync(CancellationToken.None);
        return error;
    }

    /// <summary>Resume: the next step runs now, without a restart first.</summary>
    private async Task<(string? Error, bool Resume)> StartFromReviewAsync(CancellationToken ct, bool reuseExistingBaseline)
    {
        if (NothingToFix)
        {
            // Nothing to change, so nothing to restart for: the first check's speed counts (measured now if it couldn't be), then the reports.
            Save(s => s with
            {
                Stage = s.Service!.Benchmark && !MeasuredInFirstCheck ? WorkflowStage.BeforeBenchmark : WorkflowStage.Reporting, StartedUtc = DateTimeOffset.UtcNow, Actor = Actor, Error = null,
                ResumeTaskCreated = false, ResumeTaskRemoved = null, Restarts = [], RestartAborted = false, Outcomes = [], ChangesTracked = journal is not null,
                ReportPath = null, ReportHtml = null, Speed = null,
            });
            return (null, true);
        }
        var signsIn = false;
        try { signsIn = sys.GetRestartSignIn().SignsInBySelf; } catch (Exception ex) { Log("restart sign-in status: " + ex.Message); }
        if (!await sys.RegisterResumeAsync(ct).ConfigureAwait(false))
            return (sys.RegisterResumeError is { Length: > 0 } why
                ? Localization.CoreText.L("Workflow.ResumeRefused", why.Trim())
                : Localization.CoreText.L("Workflow.ResumeFailed") + " " + NeedsAgentMessage, false);
        // A service without the speed test has nothing to measure before the fixes: only the restart after them is left.
        var measures = State.Service?.Benchmark != false;
        var reuseBaseline = !measures || (reuseExistingBaseline && CanReuseBeforeBenchmark);
        if (reuseBaseline)
        {
            Save(s => s with
            {
                Stage = WorkflowStage.Applying, StartedUtc = DateTimeOffset.UtcNow, Actor = Actor, Error = null, SignsInAfterRestart = signsIn,
                ResumeTaskCreated = true, ResumeTaskRemoved = null, Restarts = [], RestartAborted = false,
                Outcomes = [], ChangesTracked = journal is not null, ReportPath = null, ReportHtml = null, Speed = null,
            });
            if (measures) Note(Localization.CoreText.L("Core.Workflow.ReuseIntakeBaseline"));
            Event(LogLevel.Information, $"Service workflow started ({(measures ? "reusing saved baseline benchmark" : "no benchmark")})\r\nActor: {Actor}\r\nFixes approved: {State.Approved.Count} of {State.Fixes.Count}\r\nWindows signs back in after restarts: {(signsIn ? "yes" : "no, someone signs in")}");
            return (null, true);
        }
        Save(s => s with
        {
            Stage = WorkflowStage.RestartBefore, StartedUtc = DateTimeOffset.UtcNow, Actor = Actor, Error = null, SignsInAfterRestart = signsIn,
            ResumeTaskCreated = true, ResumeTaskRemoved = null, Restarts = [], RestartAborted = false,
            Outcomes = [], ChangesTracked = journal is not null, ReportPath = null, ReportHtml = null, Speed = null,
        });
        Event(LogLevel.Information, $"Service workflow started\r\nActor: {Actor}\r\nFixes approved: {State.Approved.Count} of {State.Fixes.Count}\r\nWindows signs back in after restarts: {(signsIn ? "yes" : "no, someone signs in")}");
        return (await RestartAsync(Localization.CoreText.L("Core.Workflow.RestartBeforeBenchmark"), ct).ConfigureAwait(false), false);
    }

    private async Task<string?> RestartAsync(string why, CancellationToken ct)
    {
        Note(why);
        var asked = Clock.GetUtcNow();
        Save(s => s with { RestartRequestedUtc = asked });
        var ok = await sys.RestartAsync(RestartDelay, Localization.CoreText.L("Core.Workflow.RestartShutdownNotice"), ct).ConfigureAwait(false);
        Save(s => s with { Restarts = [.. s.Restarts, new WorkflowRestart(why, asked, ok)] });
        if (ok)
        {
            if (sys.RestartSignsBackIn is { } signsBackIn) Save(s => s with { SignsInAfterRestart = signsBackIn });
            if (sys.RestartSignInNote is { Length: > 0 } note) Note($"{why} {note}");
            return null;
        }
        var restartErr = OperatingSystem.IsWindows() || Simulation.SimulationMode.IsOn
            ? "Windows didn't accept the restart."
            : Localization.CoreText.L("Core.Workflow.ComputerRefusedRestart");
        await FailAsync(restartErr, ct).ConfigureAwait(false);
        return restartErr;
    }

    /// <summary>True when Windows started after the restart was requested (so this is the new boot, not the old one).</summary>
    public bool RestartHappened(DateTimeOffset now) =>
        State.RestartRequestedUtc is { } asked && now - sys.Uptime > asked;

    // ---- after each restart ----

    /// <summary>Called once when the app starts: continues a workflow that was waiting for a restart (or was interrupted mid-step).</summary>
    public async Task ResumeAsync(CancellationToken ct = default)
    {
        WorkflowStage stage;
        TaskCompletionSource resuming;
        var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        lock (_gate)
        {
            stage = State.Stage;
            if (!State.IsRunning || Busy)
            {
                cts.Dispose();
                return;
            }
            if (stage is WorkflowStage.RestartBefore or WorkflowStage.RestartAfter && !RestartHappened(Clock.GetUtcNow()))
            {
                cts.Dispose();
                Note(Localization.CoreText.L("Workflow.WaitingForRestart"));
                return;
            }
            _workflowBusy = true;
            _resuming = resuming = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _cts = cts;
        }
        var token = cts.Token;
        if (stage is WorkflowStage.RestartBefore or WorkflowStage.RestartAfter)
        {
            var booted = DateTimeOffset.UtcNow - sys.Uptime;
            // The restart has happened: leave the restart stage right away (before settling), so the page stops offering "Restart now"
            // and a second press can't restart the PC again while start-up settles.
            var next = stage == WorkflowStage.RestartBefore ? WorkflowStage.BeforeBenchmark : WorkflowStage.AfterBenchmark;
            Save(s => s with { Stage = next, Restarts = s.Restarts.Select((r, i) => i == s.Restarts.Count - 1 && r.BootedUtc is null ? r with { BootedUtc = booted } : r).ToList(),
                Outcomes = next == WorkflowStage.AfterBenchmark ? s.Outcomes.Select(AfterRestart).ToList() : s.Outcomes });
            stage = next;
        }
        try
        {
            if (stage is WorkflowStage.RestartBefore or WorkflowStage.BeforeBenchmark)
            {
                if (State.Restarts.Count > 0) await SettleAsync(token).ConfigureAwait(false);
                Save(s => s with { Stage = WorkflowStage.BeforeBenchmark });
                Note(Localization.CoreText.L("Workflow.RunningBeforeBenchmark"));
                bench.Clear();
                await UseServiceBenchmarkTestsAsync(token).ConfigureAwait(false);
                // Only the start-up after the workflow's own restart, so before and after are both a restart the app asked for.
                var bootedBefore = State.Restarts.LastOrDefault(r => r.BootedUtc is not null)?.BootedUtc;
                if (await bench.RunAsync(BenchmarkPhase.Before, token, bootedBefore?.AddSeconds(-30)).ConfigureAwait(false) is null) throw new InvalidOperationException("before benchmark didn't start");
                stage = NothingToFix ? WorkflowStage.Reporting : WorkflowStage.Applying;
                Save(s => s with { Stage = stage });
            }
            if (stage is WorkflowStage.Applying)
            {
                await ApplyAsync(token).ConfigureAwait(false);
                Save(s => s with { Stage = WorkflowStage.RestartAfter });
                await RestartAsync(Localization.CoreText.L("Workflow.RestartForAfterBenchmark"), token).ConfigureAwait(false);
                return;
            }
            if (stage is WorkflowStage.RestartAfter or WorkflowStage.AfterBenchmark)
            {
                if (State.Service?.Benchmark != false)
                {
                    await SettleAsync(token).ConfigureAwait(false);
                    Save(s => s with { Stage = WorkflowStage.AfterBenchmark });
                    Note(Localization.CoreText.L("Workflow.RunningAfterBenchmark"));
                    // Reload saved benchmark state if the app started before the Agent pipe connected; otherwise
                    // UseServiceBenchmarkTestsAsync would persist settings over benchmarks.json with Before = null.
                    if (bench.Before is null)
                    {
                        bench.Reload();
                        if (bench.Before is null) LogWarn("after benchmark: no saved before baseline found in benchmark state");
                    }
                    await UseServiceBenchmarkTestsAsync(token).ConfigureAwait(false);
                    try { await RunAfterBenchmarkAsync(token).ConfigureAwait(false); }
                    finally { if (State.NewDevDrive is not null) bench.UpdateSettings(s => s with { BuildWorkRoot = null }); }
                }
                // After the benchmark (so the scans don't load the PC while it's measured): confirm the repairs on the fresh boot.
                await RescanAfterRepairAsync(token).ConfigureAwait(false);
                await CheckServiceAgainAsync(token).ConfigureAwait(false);
                stage = WorkflowStage.Reporting;
                Save(s => s with { Stage = WorkflowStage.Reporting });
            }
            if (stage is WorkflowStage.Reporting)
            {
                // Clean up first, so the report can say whether the restart task is really gone.
                await CleanupAsync(token).ConfigureAwait(false);
                Note(Localization.CoreText.L("Workflow.WritingClientReport"));
                SaveLastCheck();
                Save(s => s with { Stage = WorkflowStage.Done });
                var path = WriteReport();
                EnsureBenchReportSync();
                Note(path is null ? Localization.CoreText.L("Workflow.ReportShownUnsaved") : Localization.CoreText.L("Workflow.ReportSaved", path));
                Event(State.ResumeTaskRemoved != false ? LogLevel.Information : LogLevel.Warning,
                    $"Service workflow finished\r\nActor: {State.Actor}\r\n{bench.Comparison.OverallText}\r\nApplied: {State.Outcomes.Count(o => o.Success && !o.Skipped)} · Failed: {State.Outcomes.Count(o => !o.Success && !o.Skipped)} · Skipped: {State.Outcomes.Count(o => o.Skipped)}\r\n{CleanupText()}\r\nReport: {path ?? "(not saved)"}");
            }
        }
        catch (OperationCanceledException) { Log("resume cancelled"); }
        catch (Exception ex) { LogWarn("resume failed: " + ex); await FailAsync("Something went wrong while continuing the workflow.", CancellationToken.None).ConfigureAwait(false); }
        finally
        {
            lock (_gate)
            {
                _workflowBusy = false;
                if (ReferenceEquals(_cts, cts)) _cts = null;
            }
            cts.Dispose();
            resuming.TrySetResult();
            Raise();
        }
    }

    private bool _benchReportSyncHooked;

    private void EnsureBenchReportSync()
    {
        lock (_gate)
        {
            if (_benchReportSyncHooked) return;
            _benchReportSyncHooked = true;
        }
        bench.PassFinished += run =>
        {
            if (run.Phase != BenchmarkPhase.After) return;
            var s = State;
            if (s.Stage != WorkflowStage.Done || s.ReportHtml is null) return;
            // A new after pass for the same before pass replaces this report's; one that belongs to a later before pass isn't about it.
            if (bench.Before is not { } before || s.Speed?.Before?.TimeUtc != before.TimeUtc) return;
            Save(x => x with { Speed = new(before, run) });
            try { RefreshReportBranding(); } catch (Exception ex) { LogWarn("report refresh after benchmark failed: " + ex.Message); }
        };
    }

    private async Task RunAfterBenchmarkAsync(CancellationToken ct)
    {
        var run = await bench.RunAsync(BenchmarkPhase.After, ct).ConfigureAwait(false);
        if (run is not null) return;
        // If another benchmark pass (e.g. startup resume) was already in flight, wait for it instead of writing a report with no After run.
        if (bench.Running is not null || bench.Settling is not null)
        {
            await WaitForBenchmarkIdleAsync(ct).ConfigureAwait(false);
            if (bench.After is not null) return;
            run = await bench.RunAsync(BenchmarkPhase.After, ct).ConfigureAwait(false);
        }
        if (run is null && bench.After is null) Log("after benchmark didn't run");
    }

    private async Task WaitForBenchmarkIdleAsync(CancellationToken ct)
    {
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void Check()
        {
            if (bench.Running is null && bench.Settling is null) tcs.TrySetResult();
        }
        bench.Changed += Check;
        try
        {
            Check();
            using var reg = ct.Register(() => tcs.TrySetCanceled(ct));
            await tcs.Task.ConfigureAwait(false);
        }
        finally { bench.Changed -= Check; }
    }

    private async Task SettleAsync(CancellationToken ct)
    {
        var wait = bench.Settings.SettleAfterRestart;
        Note(Localization.CoreText.L("Workflow.RestartComplete", wait.TotalMinutes.ToString("0", System.Globalization.CultureInfo.CurrentCulture)));
        try
        {
            await BenchmarkService.WaitWithCountdownAsync(wait, Delay, (rem, frac) =>
            {
                SettleRemaining = rem;
                SettleTotal = wait;
                SettleFraction = frac;
                Status = Localization.CoreText.L("Workflow.RestartCompleteCountdown", BenchmarkService.FormatCountdown(rem), wait.TotalMinutes.ToString("0", System.Globalization.CultureInfo.CurrentCulture));
                Raise();
            }, ct).ConfigureAwait(false);
        }
        finally
        {
            SettleRemaining = null;
            SettleTotal = null;
            SettleFraction = null;
            Raise();
        }
    }

    private async Task ApplyAsync(CancellationToken ct)
    {
        var approved = State.Fixes.Where(f => State.IsApproved(f.Id)).OrderBy(f => f.Order).ToList();
        IReadOnlyList<MemorySuggestion> fresh = [];
        if (memory is not null && approved.Any(f => f.Source == FixSource.Memory))
        {
            await memory.ScanAsync(ct).ConfigureAwait(false); // suggestions are matched again on the fresh boot
            // Storage cleanups are measured again too; each one re-checks its rules on disk again right before deleting.
            if (approved.Any(f => f.MemoryAction == MemoryActionType.CleanStorage)) await memory.ScanStorageAsync(refresh: true, ct).ConfigureAwait(false);
            fresh = [.. memory.Suggestions, .. memory.StorageSuggestions];
        }
        // The PC or the app can stop halfway (a driver restarts it): the fixes done by then stay on record and don't run again.
        var outcomes = State.Outcomes.ToList();
        var interrupted = UnrecordedChanges(outcomes);
        for (var i = 0; i < approved.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            var f = approved[i];
            if (outcomes.Any(o => o.FixId == f.Id)) continue;
            Note(Localization.CoreText.L("Workflow.ApplyingFix", i + 1, approved.Count, f.Title));
            var journalBefore = JournalIds();
            // What the fix had already changed when it was interrupted is its change too.
            journalBefore.ExceptWith(interrupted);
            interrupted = [];
            FixOutcome o;
            try { o = await ApplyOneAsync(f, fresh, ct).ConfigureAwait(false); }
            catch (OperationCanceledException)
            {
                // Stopped mid-fix: record it (and anything it already journaled) so the report doesn't lose a change.
                outcomes.Add(new(f.Id, f.Title, false, Localization.CoreText.L("Workflow.StoppedDuringFix"), Changes: NewChanges(journalBefore)));
                Save(s => s with { Outcomes = outcomes.ToList() });
                throw;
            }
            catch (Exception ex) { LogError($"fix {f.Id} failed: {ex}"); o = new(f.Id, f.Title, false, Localization.CoreText.L("Workflow.ChangeFailed")); }
            outcomes.Add(o with { Changes = NewChanges(journalBefore) });
            Save(s => s with { Outcomes = outcomes.ToList() });
        }
        Note(Localization.CoreText.L("Workflow.AppliedFixes", outcomes.Count(o => o.Success && !o.Skipped), approved.Count));
    }

    private HashSet<Guid> JournalIds()
    {
        try { return journal?.All.Select(c => c.Id).ToHashSet() ?? []; } catch (Exception ex) { Log("journal read: " + ex.Message); return []; }
    }

    /// <summary>This run's journal entries that no outcome has: the fix that wrote them was interrupted.</summary>
    private HashSet<Guid> UnrecordedChanges(IReadOnlyList<FixOutcome> outcomes)
    {
        try
        {
            var recorded = outcomes.SelectMany(o => o.Changes ?? []).Select(c => c.JournalId).ToHashSet();
            return journal?.All.Where(c => c.TimeUtc >= State.StartedUtc && !recorded.Contains(c.Id)).Select(c => c.Id).ToHashSet() ?? [];
        }
        catch (Exception ex) { Log("journal read: " + ex.Message); return []; }
    }

    /// <summary>Journal entries written since <paramref name="before"/> (by the fix that just ran).</summary>
    private IReadOnlyList<FixChange> NewChanges(HashSet<Guid> before)
    {
        try
        {
            return journal?.All.Where(c => !before.Contains(c.Id)).OrderBy(c => c.TimeUtc)
                .Select(c => new FixChange(c.Id, Undoability.Describe(c), Undoability.Of(c))).ToList() ?? [];
        }
        catch (Exception ex) { Log("journal read: " + ex.Message); return []; }
    }

    private async Task<FixOutcome> ApplyOneAsync(WorkflowFix f, IReadOnlyList<MemorySuggestion> fresh, CancellationToken ct)
    {
        if (f.Source == FixSource.Remediation && f.Remediation is { Kind: RemediationKind.RepairComponentStore or RemediationKind.RepairSystemFiles } rep)
            return await ApplyRepairAsync(f, rep, ct).ConfigureAwait(false);
        if (f.Source == FixSource.Remediation && f.Remediation is { } skip && FixCatalog.SkippedRemediation.Contains(skip.Kind))
            return new(f.Id, f.Title, true, Localization.CoreText.L("Workflow.SkippedOutsideWorkflow"), Skipped: true);
        if (f.Source == FixSource.Remediation && f.Remediation is { } a)
        {
            var r = await remediation.ExecuteAsync(a, ct).ConfigureAwait(false);
            if (r is { Success: true, CreatedDriveRoot: { Length: > 0 } drive }) Save(s => s with { NewDevDrive = drive });
            return new(f.Id, f.Title, r.Success, r.Message, Skipped: r.Skipped);
        }
        if (f.Source == FixSource.Memory && memory is not null && f.MemoryAction is { } t)
        {
            var s = fresh.FirstOrDefault(x => x.Id == f.SuggestionId);
            var action = s?.Actions.FirstOrDefault(x => x.Type == t && x.Target == f.MemoryTarget);
            if ((s is null || action is null)
                && t is MemoryActionType.SetServiceManual or MemoryActionType.SetServiceDisabled
                && !string.IsNullOrWhiteSpace(f.MemoryTarget)
                && !string.IsNullOrWhiteSpace(f.SuggestionId)
                && memory.Snapshot is { } snap)
            {
                // Startup-type changes don't require the service to be running yet on the fresh boot;
                // apply as long as the service is still installed, eligible, and still needs the change.
                var svc = snap.Services?.FirstOrDefault(x => x.Info.Name.Equals(f.MemoryTarget, StringComparison.OrdinalIgnoreCase))?.Info;
                var candidate = svc is null ? null : MemorySuggestionEngine.CandidateFor(svc);
                var stillNeeded = svc is not null && candidate is not null && candidate.NeededWhen?.Invoke(snap) != true
                    && (t == MemoryActionType.SetServiceManual ? svc.IsAutomatic : !svc.IsDisabled);
                if (stillNeeded)
                {
                    action = new(t, svc!.Name, t == MemoryActionType.SetServiceManual ? Localization.CoreText.L("Workflow.SetServiceManual") : Localization.CoreText.L("Workflow.DisableService"));
                    s = new(f.SuggestionId, f.Title, f.Why, null, f.Risk, SuggestionKind.Automated, [], [action], f.Area);
                }
            }
            if (s is null || action is null) return new(f.Id, f.Title, true, Localization.CoreText.L("Workflow.NoLongerNeeded"), Skipped: true);
            var r = await memory.ApplyAsync(s, action, ct).ConfigureAwait(false);
            return new(f.Id, f.Title, r.Success, r.Message, Skipped: r.Skipped);
        }
        return new(f.Id, f.Title, false, Localization.CoreText.L("Workflow.FixUnavailable"), Skipped: true);
    }

    private async Task<FixOutcome> ApplyRepairAsync(WorkflowFix f, AreaAction a, CancellationToken ct)
    {
        var title = f.Title;
        RepairFraction = null;
        remediation.RepairProgress = new InlineProgress(p =>
        {
            Status = $"{title}: {p}";
            var m = System.Text.RegularExpressions.Regex.Match(p, @"(\d{1,3}(?:[.,]\d+)?)\s*%", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(2));
            if (m.Success && double.TryParse(m.Groups[1].Value.Replace(',', '.'), System.Globalization.NumberStyles.AllowDecimalPoint, System.Globalization.CultureInfo.InvariantCulture, out var pct))
                RepairFraction = Math.Clamp(pct / 100.0, 0, 1);
            Raise();
        });
        RemediationResult r;
        try { r = await remediation.ExecuteAsync(a, ct).ConfigureAwait(false); }
        finally { remediation.RepairProgress = null; RepairFraction = null; }
        if (remediation.LastRepair is { } rr && (rr.Id == WindowsRepair.DismId) == (a.Kind == RemediationKind.RepairComponentStore))
        {
            Save(s => s with
            {
                RepairFindings = [.. s.RepairFindings, ToFinding(rr, afterRestart: false)],
                RepairRebootPending = s.RepairRebootPending || rr.RebootRequired,
            });
            if (rr.RebootRequired) Note(Localization.OsTerminology.Adapt($"{title}: Windows asked for a restart; the restart after the fixes covers it."));
        }
        return new(f.Id, f.Title, r.Success, r.Message);
    }

    private static RepairFinding ToFinding(RepairResult r, bool afterRestart) =>
        new(r.Id, r.Title, r.Status, r.Summary, r.Evidence, r.Details.Select(d => new RepairDetail(d.Label, d.Value)).ToList(), r.RebootRequired, afterRestart);

    /// <summary>After the restart: scan again (DISM ScanHealth, SFC verify-only) for the repairs that ran, so the report shows the state after.</summary>
    private async Task RescanAfterRepairAsync(CancellationToken ct)
    {
        var ran = State.RepairFindings.Where(x => !x.AfterRestart).Select(x => x.Id).ToHashSet();
        if (ran.Count == 0 || State.RepairFindings.Any(x => x.AfterRestart)) return;
        var scans = diag.Modules.OfType<WindowsIntegrityModule>()
            .Select(m => (Module: m, Id: m is DismScanHealthModule ? WindowsRepair.DismId : WindowsRepair.SfcId))
            .Where(x => ran.Contains(x.Id)).ToList();
        try
        {
            for (var i = 0; i < scans.Count; i++)
                await RescanOneAsync(scans[i].Module, scans[i].Id, i + 1, scans.Count, ct).ConfigureAwait(false);
        }
        finally { Rescan = null; Raise(); }
    }

    private async Task RescanOneAsync(WindowsIntegrityModule m, string id, int number, int count, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        Rescan = new(m.DisplayName, number, count, DateTimeOffset.UtcNow, null);
        Note(Localization.CoreText.L("Core.Workflow.RescanAfterRestart", number, count, m.DisplayName));
        var progress = CheckProgressExtensions.Create(cp =>
        {
            if (Rescan is { } now) Rescan = now with { Message = cp.Message };
            Status = Localization.CoreText.L("Core.Workflow.RescanAfterRestartProgress", number, count, m.DisplayName, cp.Message);
            Raise();
        });
        DiagnosticResult r;
        try { r = await diag.RunAsync(m.Name, progress, ct).ConfigureAwait(false); }
        catch (Exception ex) when (ex is not OperationCanceledException) { LogWarn("re-scan failed: " + ex.Message); return; }
        var card = (r.Report() as AreaReport)?.Cards.FirstOrDefault();
        var finding = new RepairFinding($"{id}-after", Localization.CoreText.L("Repair.AfterRestart", m.DisplayName),
            r.Status, r.Message, card?.Meta ?? "", card?.Rows.Select(x => new RepairDetail(x.Values.Count > 0 ? x.Values[0] : "", x.Values.Count > 1 ? x.Values[1] : "")).ToList() ?? [],
            AfterRestart: true);
        Save(s => s with { RepairFindings = [.. s.RepairFindings, finding] });
    }

    private sealed class InlineProgress(Action<string> a) : IProgress<string> { public void Report(string v) { try { a(v); } catch { } } }

    // ---- control ----

    public TimeProvider Clock { get; init; } = TimeProvider.System;

    /// <summary>Retries a restart that was cancelled or didn't happen.</summary>
    /// <summary>True only while the workflow is really waiting for a restart (not once it has restarted and is continuing).</summary>
    /// <summary>
    /// A fix's result once the PC has restarted after it: without "Restart the PC to finish", so the report doesn't ask the customer for a
    /// restart that has already happened.
    /// </summary>
    public static FixOutcome AfterRestart(FixOutcome o) => o with
    {
        Message = WithoutRestartAdvice(o.Message),
        Changes = o.Changes?.Select(c => c with { Text = WithoutRestartAdvice(c.Text) }).ToList(),
    };

    private static string WithoutRestartAdvice(string text)
    {
        if (string.IsNullOrEmpty(text)) return text;
        var cleaned = Localization.CoreText.L("Fix.Outcome.ComponentStoreCleanedDone");
        text = text.Replace(Localization.CoreText.L("Fix.Outcome.ComponentStoreCleanedReboot"), cleaned, StringComparison.Ordinal)
            .Replace(Localization.CoreText.L("Fix.Outcome.ComponentStoreCleaned"), cleaned, StringComparison.Ordinal);
        foreach (var advice in new[]
                 {
                     Localization.CoreText.L("Fix.Outcome.RestartToFinish"), Localization.CoreText.L("Fix.Outcome.TakesFullEffectRestart"), Localization.CoreText.L("Fix.Outcome.Deferred"),
                     Localization.CoreText.L("Opt.TakesEffectRestart"),
                     "Restart the PC to finish.", "Takes effect after the next restart.", "Takes full effect after a restart.",
                 })
            text = text.Replace(advice, "", StringComparison.Ordinal);
        return text.Trim();
    }

    public bool WaitingForRestart => !Busy && State.Stage is WorkflowStage.RestartBefore or WorkflowStage.RestartAfter && !RestartHappened(Clock.GetUtcNow());

    /// <summary>Active 30-second countdown right after <see cref="RestartAsync"/> schedules a workflow reboot.</summary>
    public PendingRestartCountdown? PendingRestart =>
        WaitingForRestart && State.RestartRequestedUtc is { } asked
            ? new PendingRestartCountdown(asked, RestartDelay, State.Stage == WorkflowStage.RestartBefore ? "before" : "after")
            : null;

    public int? RestartRemainingSeconds => PendingRestart?.RemainingSeconds(Clock.GetUtcNow());

    /// <summary>When the app starts with a workflow in progress, it opens on the Service workflow page.</summary>
    public bool ShouldOpenWorkflowPage => State.IsRunning;

    public Task<string?> RestartNowAsync(CancellationToken ct = default) =>
        WaitingForRestart ? RestartAsync("Restarting now…", ct) : Task.FromResult<string?>("Nothing is waiting for a restart.");

    /// <summary>Stops the workflow: aborts a pending restart and removes the restart task. Fixes already applied stay (use Undo).</summary>
    public async Task CancelAsync()
    {
        var wasRunning = State.IsRunning;
        var restartPending = State.Stage is WorkflowStage.RestartBefore or WorkflowStage.RestartAfter;
        CancellationTokenSource? cts;
        TaskCompletionSource? resuming;
        lock (_gate)
        {
            cts = _cts;
            resuming = _resuming;
        }
        try { if (cts is not null) await cts.CancelAsync().ConfigureAwait(false); } catch (ObjectDisposedException) { }
        try { bench.Stop(); } catch { }
        // Let a running step finish recording what it did before the report is written.
        if (resuming is { } r) try { await r.Task.WaitAsync(TimeSpan.FromSeconds(60), CancellationToken.None).ConfigureAwait(false); } catch (TimeoutException) { Log("cancel: the running step didn't stop in time"); }
        try { await sys.AbortRestartAsync(CancellationToken.None).ConfigureAwait(false); } catch (Exception ex) { LogWarn("abort restart: " + ex.Message); }
        await CleanupAsync(CancellationToken.None).ConfigureAwait(false);
        Save(s => s with { Stage = WorkflowStage.Cancelled, RestartAborted = s.RestartAborted || restartPending });
        Note(Localization.CoreText.L("Workflow.Cancelled"));
        var path = wasRunning && State.StartedUtc is not null ? WriteReport() : null;
        Event(LogLevel.Warning, $"Service workflow cancelled\r\nActor: {Actor}\r\nApplied before cancelling: {State.Outcomes.Count(o => o.Success && !o.Skipped)}\r\n{CleanupText()}\r\nReport: {path ?? "(not saved)"}");
    }

    /// <summary>
    /// Reads the saved workflow again: the Agent keeps it, and it may connect after the app started (nothing could be read then).
    /// Only while nothing has happened in this run, so it never replaces a workflow in progress. True when it got a saved workflow.
    /// </summary>
    public bool Reload()
    {
        if (Busy) return false;
        var saved = LoadState(store);
        lock (_gate)
        {
            var untouched = _state is { Stage: WorkflowStage.Idle, StartedUtc: null, ReviewedUtc: null, Fixes.Count: 0, Log.Count: 0 };
            if (!untouched || saved is { Stage: WorkflowStage.Idle, Error: null }) return false;
            _state = saved;
        }
        Log($"Saved workflow read after the Agent connected (stage {saved.Stage}).");
        Raise();
        return true;
    }

    /// <summary>Back to the start (keeps nothing of the old run except saved benchmark results).</summary>
    public void Reset()
    {
        if (State.IsRunning || Busy) return;
        Status = null;
        lock (_gate)
        {
            _checkItems.Clear();
            _checkItemsSnapshot = [];
            _completedChangeKeys.Clear();
        }
        Save(_ => new WorkflowState());
    }

    /// <summary>
    /// Drops a review that is only parked. The person left the Service workflow page, chose Start over, or a remote caller
    /// dismissed it. An active stage is left as it is. True when a review was cleared and the workflow is Idle.
    /// </summary>
    public bool DismissParkedReview()
    {
        // A service's first check took a while and stays until someone starts another: leaving the page doesn't drop it.
        if (Busy || State.Stage != WorkflowStage.Review || State.Service is not null)
            return false;
        Reset();
        return State.Stage == WorkflowStage.Idle;
    }

    // ---- after the run: queued sequential Undo and Redo of whole fixes, from the report box ----

    private sealed class QueuedPostRunChange(
        string key,
        Func<CancellationToken, Task<(bool Succeeded, string Message, IReadOnlyList<string>? CompletedKeys)>> work,
        CancellationToken ct)
    {
        public string Key { get; } = key;
        public Func<CancellationToken, Task<(bool Succeeded, string Message, IReadOnlyList<string>? CompletedKeys)>> Work { get; } = work;
        public CancellationToken Ct { get; } = ct;
        public TaskCompletionSource<string> Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    /// <summary>True when a finished or stopped run is idle and ready for an immediate change (no workflow or queued change running).</summary>
    public bool CanChangeAfterRun => !Busy && State.StartedUtc is not null && State.Stage is WorkflowStage.Done or WorkflowStage.Cancelled or WorkflowStage.Failed;

    /// <summary>True when report-box actions may be queued (the run has finished or stopped, even if earlier clicks are still draining sequentially).</summary>
    public bool CanQueueChangeAfterRun
    {
        get
        {
            bool wfBusy;
            lock (_gate) wfBusy = _workflowBusy;
            return !wfBusy && State.StartedUtc is not null && State.Stage is WorkflowStage.Done or WorkflowStage.Cancelled or WorkflowStage.Failed;
        }
    }

    /// <summary>Number of post-run actions currently waiting in the queue behind the active one.</summary>
    public int QueuedChangeCount { get { lock (_gate) return _changeQueue.Count; } }

    /// <summary>Fix id of the post-run Undo or Redo currently executing, or null.</summary>
    public string? ActiveChangeKey { get { lock (_gate) return _activeChangeKey; } }

    /// <summary>Queue state for a fix's report-box button (its fix id).</summary>
    public PostRunChangeState GetChangeQueueState(string key)
    {
        if (string.IsNullOrWhiteSpace(key)) return PostRunChangeState.Idle;
        lock (_gate)
        {
            if (string.Equals(_activeChangeKey, key, StringComparison.OrdinalIgnoreCase))
                return PostRunChangeState.Running;
            if (_changeQueue.Any(x => string.Equals(x.Key, key, StringComparison.OrdinalIgnoreCase)))
                return PostRunChangeState.Queued;
            return _completedChangeKeys.Contains(key) ? PostRunChangeState.Done : PostRunChangeState.Idle;
        }
    }

    /// <summary>Removes a queued post-run action before it starts. Returns true if it was waiting in the queue and removed.</summary>
    public bool DequeueChange(string key)
    {
        if (string.IsNullOrWhiteSpace(key)) return false;
        QueuedPostRunChange? removed = null;
        lock (_gate)
        {
            var idx = _changeQueue.FindIndex(x => string.Equals(x.Key, key, StringComparison.OrdinalIgnoreCase));
            if (idx < 0) return false;
            removed = _changeQueue[idx];
            _changeQueue.RemoveAt(idx);
            if (_changeQueue.Count == 0 && _activeChangeKey is null)
                _changeQueueBusy = false;
        }
        removed.Completion.TrySetResult("Removed from queue.");
        Raise();
        return true;
    }

    /// <summary>
    /// Undoes a whole fix this run applied: puts back every change it made that can be put back (newest first; Reinstall for a removed Store
    /// app) through <paramref name="undo"/>, whose admin parts run in the Agent like "Undo all". Permanent changes stay. Queued sequentially so
    /// multiple clicks run one after another without waiting between clicks. Marks the changes undone in the report and saves the report again.
    /// Returns the message to show.
    /// </summary>
    public Task<string> UndoFixAsync(UndoService undo, string fixId, CancellationToken ct = default)
    {
        if (!CanQueueChangeAfterRun) return Task.FromResult(Localization.CoreText.L("Core.Workflow.WaitUntilFinished"));
        var owner = State.Outcomes.FirstOrDefault(o => o.FixId == fixId && !o.Skipped);
        if (owner is null) return Task.FromResult(Localization.CoreText.L("Core.Workflow.FixNotPartOfService"));
        if (ReportItems.Undoable(owner).Count == 0)
            return Task.FromResult(owner.Changes?.Any(c => c.UndoneUtc is not null) == true ? Localization.CoreText.L("Undo.AlreadyUndone") : Localization.CoreText.L("Undo.FixCantBeUndone"));
        if (journal is { IsLoaded: false }) return Task.FromResult(Localization.CoreText.L("Core.Workflow.UndoNeedsAgent"));

        return EnqueuePostRunChangeAsync(fixId, async token =>
        {
            var current = State.Outcomes.FirstOrDefault(o => o.FixId == fixId && !o.Skipped);
            if (current is null) return (false, Localization.CoreText.L("Core.Workflow.FixNotPartOfService"), null);
            var pending = ReportItems.Undoable(current);
            if (pending.Count == 0) return (false, Localization.CoreText.L("Undo.AlreadyUndone"), null);
            if (journal is { IsLoaded: false }) return (false, Localization.CoreText.L("Core.Workflow.UndoNeedsAgent"), null);

            var undone = 0;
            string? failure = null;
            foreach (var change in pending)
            {
                token.ThrowIfCancellationRequested();
                var r = await undo.UndoChangeAsync(change.JournalId, Actor, token).ConfigureAwait(false);
                // Not in the journal any more: "Undo all" (or the History page) already put it back.
                if (r is null || r.Success)
                {
                    MarkUndone(change.JournalId, DateTimeOffset.UtcNow);
                    undone++;
                }
                else
                {
                    failure ??= $"{change.Text}: {r.Message}";
                    Note($"Couldn't undo \"{change.Text}\": {r.Message}");
                }
            }
            if (undone > 0) RewriteReport();
            var title = current.Title;
            if (failure is null)
            {
                var message = pending.Count == 1 ? Localization.CoreText.L("Undo.FixDone", title) : Localization.CoreText.L("Undo.FixDoneMany", title, pending.Count);
                Note(message);
                IReadOnlyList<string> done = [fixId];
                return (true, message, done);
            }
            var partly = undone == 0 ? Localization.CoreText.L("Undo.FixFailed", title, failure) : Localization.CoreText.L("Undo.FixPartly", undone, pending.Count, title, failure);
            return (false, partly, null);
        }, ct);
    }

    /// <summary>
    /// Runs an undone fix again (Redo), the same way the workflow applied it, and records what
    /// it changed this time so it can be undone again. Queued sequentially so multiple clicks run one after another. Saves the report again.
    /// Returns the message to show.
    /// </summary>
    public Task<string> RedoFixAsync(string fixId, CancellationToken ct = default)
    {
        if (!CanQueueChangeAfterRun) return Task.FromResult(Localization.CoreText.L("Core.Workflow.WaitUntilFinished"));
        var outcome = State.Outcomes.FirstOrDefault(o => o.FixId == fixId);
        var fix = State.Fixes.FirstOrDefault(f => f.Id == fixId);
        if (outcome is null || fix is null || !ReportItems.CanReapply(State, outcome)) return Task.FromResult(Localization.CoreText.L("Core.Workflow.UndoBeforeRedo"));

        return EnqueuePostRunChangeAsync(fixId, async token =>
        {
            var currentOutcome = State.Outcomes.FirstOrDefault(o => o.FixId == fixId);
            var currentFix = State.Fixes.FirstOrDefault(f => f.Id == fixId);
            if (currentOutcome is null || currentFix is null || !ReportItems.CanReapply(State, currentOutcome))
                return (false, Localization.CoreText.L("Core.Workflow.UndoBeforeRedo"), null);

            IReadOnlyList<MemorySuggestion> fresh = [];
            if (currentFix.Source == FixSource.Memory && memory is not null)
            {
                await memory.ScanAsync(token).ConfigureAwait(false);
                fresh = [.. memory.Suggestions, .. memory.StorageSuggestions];
            }
            var before = JournalIds();
            FixOutcome o;
            try { o = await ApplyOneAsync(currentFix, fresh, token).ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException) { LogError($"redo {fixId} failed: {ex}"); o = new(currentFix.Id, currentFix.Title, false, Localization.OsTerminology.Adapt("Windows didn't allow this change.")); }
            var added = NewChanges(before);
            if (o.Success && !o.Skipped && added.Count > 0)
            {
                Save(s => s with
                {
                    Outcomes = s.Outcomes.Select(x => x.FixId != fixId ? x
                        : x with { Message = o.Message, Changes = [.. (x.Changes ?? []).Where(c => c.UndoneUtc is null), .. added] }).ToList(),
                });
                RewriteReport();
                Note($"Redid \"{currentFix.Title}\": {o.Message}");
                var done = new List<string>(added.Count + 1) { fixId };
                done.AddRange(added.Select(c => c.JournalId.ToString("N")));
                return (true, o.Message, done);
            }
            var why = o.Success ? (o.Skipped ? o.Message : Localization.CoreText.L("Core.Workflow.NothingNeededChanging")) : o.Message;
            Note($"Couldn't redo \"{currentFix.Title}\": {why}");
            return (false, why, null);
        }, ct);
    }

    private Task<string> EnqueuePostRunChangeAsync(
        string key,
        Func<CancellationToken, Task<(bool Succeeded, string Message, IReadOnlyList<string>? CompletedKeys)>> work,
        CancellationToken ct)
    {
        QueuedPostRunChange item;
        bool startWorker;
        lock (_gate)
        {
            if (_workflowBusy || _state.StartedUtc is null || _state.Stage is not (WorkflowStage.Done or WorkflowStage.Cancelled or WorkflowStage.Failed))
                return Task.FromResult(Localization.CoreText.L("Core.Workflow.WaitUntilFinished"));
            if (string.Equals(_activeChangeKey, key, StringComparison.OrdinalIgnoreCase))
                return Task.FromResult("Already running.");
            if (_changeQueue.Any(x => string.Equals(x.Key, key, StringComparison.OrdinalIgnoreCase)))
                return Task.FromResult("Already queued.");

            _completedChangeKeys.Remove(key);
            item = new QueuedPostRunChange(key, work, ct);
            _changeQueue.Add(item);
            startWorker = !_changeQueueBusy;
            if (startWorker) _changeQueueBusy = true;
        }
        Raise();
        if (startWorker) _ = DrainPostRunChangesAsync();
        return item.Completion.Task;
    }

    private async Task DrainPostRunChangesAsync()
    {
        while (true)
        {
            QueuedPostRunChange next;
            lock (_gate)
            {
                if (_changeQueue.Count == 0)
                {
                    _activeChangeKey = null;
                    _changeQueueBusy = false;
                    break;
                }
                next = _changeQueue[0];
                _changeQueue.RemoveAt(0);
                _activeChangeKey = next.Key;
            }
            Raise();

            bool succeeded = false;
            string message;
            IReadOnlyList<string>? completedKeys = null;
            try
            {
                (succeeded, message, completedKeys) = await next.Work(next.Ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                message = "Cancelled.";
            }
            catch (Exception ex)
            {
                LogError($"post-run change {next.Key} failed: {ex}");
                message = Localization.OsTerminology.Adapt("Windows didn't allow this change.");
            }

            bool drained;
            lock (_gate)
            {
                if (succeeded && completedKeys is not null)
                    foreach (var k in completedKeys)
                        if (!string.IsNullOrWhiteSpace(k)) _completedChangeKeys.Add(k);
                _activeChangeKey = null;
                drained = _changeQueue.Count == 0;
                if (drained) _changeQueueBusy = false;
            }
            next.Completion.TrySetResult(message);
            Raise();
            if (drained) return;
        }
        Raise();
    }

    private void MarkUndone(Guid journalId, DateTimeOffset when) => MarkUndone([journalId], when);

    private void MarkUndone(HashSet<Guid> journalIds, DateTimeOffset when) =>
        Save(s => s with
        {
            Outcomes = s.Outcomes.Select(o => o.Changes is { } ch && ch.Any(c => journalIds.Contains(c.JournalId))
                ? o with { Changes = ch.Select(c => journalIds.Contains(c.JournalId) ? c with { UndoneUtc = when } : c).ToList() }
                : o).ToList(),
        });

    /// <summary>
    /// Marks changes put back somewhere else (History's undo, "Undo all", the AI connector) as undone here too and saves the report again,
    /// so the client's report never says a change is in place when it isn't.
    /// </summary>
    public void NoteUndone(IReadOnlyCollection<Guid> journalIds)
    {
        var ours = State.Outcomes.SelectMany(o => o.Changes ?? []).Where(c => c.UndoneUtc is null && journalIds.Contains(c.JournalId))
            .Select(c => c.JournalId).ToHashSet();
        if (ours.Count == 0) return;
        MarkUndone(ours, DateTimeOffset.UtcNow);
        bool undoingHere;
        lock (_gate) undoingHere = _activeChangeKey is not null;
        // UndoFixAsync saves the report once, after its last change.
        if (undoingHere || State.IsRunning || State.ReportHtml is null) return; // a cancelled run has a report too
        RewriteReport();
        Raise();
    }

    /// <summary>Saves the report again in the same file, so the file and the page show what's undone now.</summary>
    private void RewriteReport()
    {
        try { SaveAndStoreReport(State.FinishedUtc?.ToLocalTime() ?? DateTimeOffset.Now, State.Branding, preferredPath: State.ReportPath); }
        catch (Exception ex) { LogWarn("report rewrite failed: " + ex.Message); }
    }

    /// <summary>True when <paramref name="baseRelativePath"/> is the Service workflow page (no leading slash, query ignored).</summary>
    public static bool IsWorkflowRoute(string? baseRelativePath)
    {
        var path = (baseRelativePath ?? "").Split('?', '#')[0].Trim().Trim('/');
        return path.Equals("workflow", StringComparison.OrdinalIgnoreCase);
    }

    private async Task FailAsync(string message, CancellationToken ct)
    {
        await CleanupAsync(ct).ConfigureAwait(false);
        Save(s => s with { Stage = WorkflowStage.Failed, Error = message });
        Note(message);
        var path = State.StartedUtc is not null ? WriteReport() : null;
        Event(LogLevel.Warning, $"Service workflow failed\r\n{message}\r\n{CleanupText()}\r\nReport: {path ?? "(not saved)"}");
    }

    /// <summary>Removes the restart task, recording whether it really went (for the report).</summary>
    private async Task CleanupAsync(CancellationToken ct)
    {
        if (State.ResumeTaskRemoved != true) // also when nothing was registered: removing a missing task is harmless
        {
            bool removed;
            try { removed = await sys.RemoveResumeAsync(ct).ConfigureAwait(false); }
            catch (Exception ex) { Log("remove resume task: " + ex.Message); removed = false; }
            Save(s => s with { ResumeTaskRemoved = removed });
            if (!removed) Note(Localization.CoreText.L("Core.Workflow.RemoveTaskFailed", ResumeTaskName));
        }
    }

    private string CleanupText() =>
        State.ResumeTaskRemoved == false ? $"Scheduled task \"{ResumeTaskName}\": COULD NOT BE REMOVED" : "Scheduled task: removed";

    /// <summary>
    /// Builds the client report from the current state, saves it, and keeps the exact HTML in the state so the page shows the same report
    /// as the file. Returns the saved path (null = couldn't be saved).
    /// </summary>
    private string? WriteReport()
    {
        var when = DateTimeOffset.Now;
        var earlier = 0;
        try
        {
            var mine = State.Outcomes.SelectMany(o => o.Changes ?? []).Select(c => c.JournalId).ToHashSet();
            earlier = journal?.All.Count(c => !mine.Contains(c.Id)) ?? 0;
        }
        catch (Exception ex) { Log("journal read: " + ex.Message); }
        var branding = ResolveBranding(State.Branding);
        Save(s => s with { FinishedUtc = when.ToUniversalTime(), EarlierChanges = earlier, Branding = branding });
        return SaveAndStoreReport(when, branding);
    }

    /// <summary>Re-renders and re-saves the current workflow's client report after shop branding or per-report technician notes are edited.</summary>
    public string? RefreshReportBranding(ShopBranding? overrideBranding = null)
    {
        var when = State.FinishedUtc?.ToLocalTime() ?? DateTimeOffset.Now;
        var branding = ResolveBranding(overrideBranding ?? State.Branding);
        Save(s => s with { Branding = branding });
        var path = SaveAndStoreReport(when, branding, preferredPath: State.ReportPath);
        Changed?.Invoke();
        return path;
    }

    /// <summary>Builds and saves a 1-page Buyer Hardware QA Certificate from the latest diagnostic results.</summary>
    public string? SaveHardwareQaCertificate(ShopBranding? overrideBranding = null, PhysicalBenchQaSnapshot? physicalQa = null, HardwareQaStage? stage = null) =>
        SaveHardwareQaCertificate(out _, out _, overrideBranding, physicalQa, stage);

    /// <summary>Builds and saves a 1-page Buyer Hardware QA Certificate (or Intake report) from the latest diagnostic results.</summary>
    public string? SaveHardwareQaCertificate(
        out HardwareQaSnapshot snapshot,
        out string html,
        ShopBranding? overrideBranding = null,
        PhysicalBenchQaSnapshot? physicalQa = null,
        HardwareQaStage? stage = null,
        QaDraft? draft = null,
        bool forService = true)
    {
        html = BuildHardwareQaCertificate(out snapshot, out var path, overrideBranding, physicalQa, stage, draft, forService);
        return path is not null && WriteHardwareQaCertificate(path, html) ? path : null;
    }

    /// <summary>
    /// Builds the certificate without saving it, so the page can ask where it goes first. <paramref name="defaultPath"/> is where
    /// <see cref="SaveHardwareQaCertificate(ShopBranding?, PhysicalBenchQaSnapshot?, HardwareQaStage?)"/> would put it (null when this
    /// PC has no such folder).
    /// </summary>
    /// <param name="forService">False for a run of its own (the QA page), also while a finished service is still open.</param>
    public string BuildHardwareQaCertificate(
        out HardwareQaSnapshot snapshot,
        out string? defaultPath,
        ShopBranding? overrideBranding = null,
        PhysicalBenchQaSnapshot? physicalQa = null,
        HardwareQaStage? stage = null,
        QaDraft? draft = null,
        bool forService = true)
    {
        var when = DateTimeOffset.Now;
        snapshot = CaptureHardwareQa(when, overrideBranding, physicalQa, stage, draft, forService);
        _qaDrafts?.SaveFromSnapshot(snapshot);
        try { defaultPath = sys.CertificateFile(when, snapshot.CertificateId); }
        catch (Exception ex)
        {
            LogWarn("qa certificate path failed: " + ex.Message);
            defaultPath = null;
        }
        return HardwareQaCertificate.BuildHtml(snapshot);
    }

    /// <summary>What the certificate would hold now, without saving anything.</summary>
    private HardwareQaSnapshot CaptureHardwareQa(DateTimeOffset when, ShopBranding? overrideBranding, PhysicalBenchQaSnapshot? physicalQa,
        HardwareQaStage? stage, QaDraft? draft, bool forService)
    {
        var branding = ResolveBranding(overrideBranding);
        var machine = !string.IsNullOrWhiteSpace(session?.MachineName) ? session.MachineName : State.Machine;
        var activeDraft = draft ?? _qaDrafts?.Load();
        // During a service the certificate is about that service: its tests, and the speed only when it was measured for it.
        var service = forService ? State.Service : null;
        var measured = service is null || MeasuredFor(service);
        var effectiveStage = stage ?? activeDraft?.Stage ?? HardwareQaStage.Final;
        return HardwareQaCertificate.Capture(
            results,
            machine,
            when,
            branding,
            physicalQa: physicalQa,
            simulated: SimulatedPc,
            stage: effectiveStage,
            draft: activeDraft,
            beforeBenchmark: measured ? bench.Before : null,
            afterBenchmark: measured ? bench.After : null,
            certificateItems: service is null ? null : TestsOf(service).Select(TestPlan.TestCatalog.EffectiveCertItemId).ToList(),
            catalog: diag.Catalog,
            changes: service is null ? null : AppliedFixes(State));
    }

    /// <summary>Writes a built certificate to <paramref name="path"/> (the default one or one the person picked); false when it can't.</summary>
    public bool WriteHardwareQaCertificate(string path, string html)
    {
        try
        {
            sys.SaveReport(path, html);
            return true;
        }
        catch (Exception ex)
        {
            LogWarn("qa certificate save failed: " + ex.Message);
            return false;
        }
    }

    private ShopBranding? ResolveBranding(ShopBranding? reportSpecific)
    {
        var global = prefs?.Current.Branding?.Normalized();
        var specific = reportSpecific?.Normalized();
        if (global is null) return specific?.HasAny == true ? specific : null;
        if (specific is null) return global.HasAny ? global : null;
        var merged = global with
        {
            TechnicianName = specific.TechnicianName ?? global.TechnicianName,
            TechnicianNotes = specific.TechnicianNotes ?? global.TechnicianNotes,
        };
        return merged.HasAny ? merged : null;
    }

    /// <summary>The speed of this run: as kept with its report, or what is measured so far.</summary>
    public WorkflowSpeed Speed => State.Speed ?? (State is { FinishedUtc: { } finished } s && (s.ReportHtml ?? s.ReportPath) is not null
        // A report written before runs kept their own numbers: passes measured after it was written aren't about it.
        ? new(UpTo(bench.Before, finished), UpTo(bench.After, finished))
        : new(bench.Before, bench.After));

    private static BenchmarkRun? UpTo(BenchmarkRun? run, DateTimeOffset finished) => run is not null && run.TimeUtc <= finished ? run : null;

    /// <summary>The speed as it belongs to this run, for its page and exports: null when the run's service didn't measure it, or nothing did yet.</summary>
    public WorkflowSpeed? MeasuredSpeed => ReviewBenchmark is null ? null
        : State.Stage is WorkflowStage.Done or WorkflowStage.Cancelled or WorkflowStage.Failed ? Speed
        : State.Stage == WorkflowStage.Review ? new(Speed.Before, null) : null;

    private string? SaveAndStoreReport(DateTimeOffset when, ShopBranding? branding, string? preferredPath = null)
    {
        var speed = Speed;
        if (State.Speed is null) Save(s => s with { Speed = speed });
        string? path = preferredPath;
        if (string.IsNullOrWhiteSpace(path))
        {
            try { path = sys.ReportFile(when); } catch (Exception ex) { Log("report path: " + ex.Message); path = null; }
        }
        var html = path is null ? null : ClientReport.Build(State with { ReportPath = path, Branding = branding }, speed.Before, speed.After, speed.Comparison, when, branding, SimulatedPc);
        if (path is not null)
        {
            try { sys.SaveReport(path, html!); }
            catch (Exception ex) { LogWarn("report save failed: " + ex.Message); path = null; }
        }
        if (path is null) html = ClientReport.Build(State with { ReportPath = null, Branding = branding }, speed.Before, speed.After, speed.Comparison, when, branding, SimulatedPc);
        Save(s => s with { ReportPath = path, ReportHtml = html, Branding = branding });
        return path;
    }

    private void Event(LogLevel l, string text) { try { events?.Invoke(l, text); } catch { } }
}
