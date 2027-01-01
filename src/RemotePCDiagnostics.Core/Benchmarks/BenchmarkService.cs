using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Logging;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Benchmarks;

/// <summary>Why a pass cannot start. <see cref="Setting"/> is the control that blocks it (<c>restartBeforeAfter</c>, <c>enabled</c>, <c>baseline</c> or <c>benchmark</c>).</summary>
public sealed record BenchmarkBlock(string Setting, string Reason);

/// <summary>One pass an agent can start, and why it cannot when <see cref="Available"/> is false.</summary>
public sealed record BenchmarkStartChoice(string Pass, bool Restart, string Control, bool Available, string? Setting = null, string? Reason = null);

/// <summary>
/// One benchmark kind an agent can turn on or off. <see cref="Control"/> is the checkbox test id when <see cref="Available"/> is true.
/// A kind the PC cannot run has no control: it is reported, and it cannot be enabled.
/// </summary>
public sealed record BenchmarkTestChoice(string Id, bool Available, bool Enabled, string? Control = null, string? Reason = null);

/// <summary>Which benchmark kinds are saved as enabled, and which this PC can turn on.</summary>
public static class BenchmarkTestRules
{
    /// <summary>Shown when a kind is hidden because this PC lacks the hardware or software it measures.</summary>
    public static string UnavailableReason => Localization.CoreText.L("Bench.UnavailableReason");

    /// <summary>The checkbox test id for one kind. The id is the kind's name, the same string as <c>settings.enabled</c>.</summary>
    public static string Control(BenchmarkKind kind) => "bench-enable-" + kind;

    /// <summary>Every kind, in catalog order. Hidden kinds are included as unavailable and have no <see cref="BenchmarkTestChoice.Control"/>.</summary>
    public static IReadOnlyList<BenchmarkTestChoice> Choices(BenchmarkSettings settings, Func<BenchmarkKind, bool> isAvailable) =>
        Benchmarks.All.Select(info =>
        {
            var available = isAvailable(info.Kind);
            return new BenchmarkTestChoice(
                info.Kind.ToString(), available, settings.IsEnabled(info.Kind),
                available ? Control(info.Kind) : null, available ? null : UnavailableReason);
        }).ToList();

    /// <summary>
    /// The enabled list after turning <paramref name="kind"/> on or off, in enum order, the same list the Benchmark page saves.
    /// Turning a hidden kind on leaves the list as it was.
    /// </summary>
    public static IReadOnlyList<BenchmarkKind> WithEnabled(BenchmarkSettings settings, BenchmarkKind kind, bool on, bool available)
    {
        if (on && !available)
            return settings.Enabled;
        var set = settings.Enabled.ToList();
        if (on && !set.Contains(kind)) set.Add(kind);
        if (!on) set.Remove(kind);
        return Enum.GetValues<BenchmarkKind>().Where(set.Contains).ToList();
    }
}

/// <summary>Result of asking for a pass. <see cref="Started"/> is false when nothing ran and the restart choice was left as it was.</summary>
public sealed record BenchmarkPassStart(bool Started, BenchmarkBlock? Blocked, RemediationResult? Restart);

/// <summary>Rules for starting a benchmark pass. A refusal names the blocking setting and does not change the restart choice.</summary>
public static class BenchmarkStartRules
{
    public const string RestartSetting = "restartBeforeAfter";
    public const string EnabledSetting = "enabled";
    public const string BaselineSetting = "baseline";
    public const string RunningSetting = "benchmark";

    public static string Control(BenchmarkPhase phase, bool restart) =>
        (restart ? "bench-restart-" : "bench-run-") + (phase == BenchmarkPhase.Before ? "before" : "after");

    /// <param name="restartPending">A pass is saved to run after a restart.</param>
    /// <param name="restartImminent">This app asked Windows to restart moments ago, so the restart is still counting down.</param>
    public static BenchmarkBlock? Block(BenchmarkPhase phase, bool restart, bool busy, bool hasBaseline, bool hasMeasurements, bool restartPending, bool canRestart,
        bool restartImminent = false)
    {
        if (busy)
            return new(RunningSetting, Localization.CoreText.L("Bench.AlreadyRunning"));
        if (!hasMeasurements)
            return new(EnabledSetting, Localization.CoreText.L("Bench.NoMeasurements"));
        if (phase == BenchmarkPhase.After && !hasBaseline)
            return new(BaselineSetting, Localization.CoreText.L("Bench.RunBeforeFirst"));
        if (restartImminent)
            return new(RestartSetting, Localization.CoreText.L("Bench.RestartImminent"));
        // A pass without a restart may still start: the restart may have been cancelled in Windows, and starting it drops the waiting one.
        if (restart && restartPending)
            return new(RestartSetting, Localization.CoreText.L("Bench.RestartPending"));
        if (restart && !canRestart)
            return new(RestartSetting, Localization.CoreText.L("Bench.RestartUnavailable"));
        return null;
    }
}

/// <summary>
/// Before/after benchmarks for one service call. State (settings, the "before" run, a pending "after") is saved, so the
/// "before" survives the restart and the "after" can run by itself once the PC is back.
/// </summary>
public sealed class BenchmarkService(BenchmarkRunner runner, IBenchmarkStore store, RemediationService? remediation = null,
    ISessionContext? session = null, Action<LogLevel, string>? events = null, ILogger? log = null, Func<TimeSpan, CancellationToken, Task>? delay = null,
    DeveloperBuildRunner? devRunner = null, IDeveloperEnvironmentProbe? devEnv = null, Osquery.IProcessLauncher? launcher = null)
{
    private readonly object _gate = new();
    private BenchmarkState _state = LoadState(store);

    private static BenchmarkState LoadState(IBenchmarkStore store) => store.Load() ?? new BenchmarkState(new BenchmarkSettings());
    private CancellationTokenSource? _cts;

    public event Action? Changed;
    /// <summary>A pass finished (completed or stopped with results kept) and was saved. Raised after the save, off the UI thread.</summary>
    public event Action<BenchmarkRun>? PassFinished;
    /// <summary>
    /// True while the Agent can do admin work. False (the Store app with no Agent) leaves out Start-up time and the restart around a pass:
    /// the boot log is for administrators only, and only the Agent keeps a pass going across a restart. Null (tests) keeps them.
    /// </summary>
    public Func<bool>? HasAgent { get; init; }

    private bool NoAgent => HasAgent?.Invoke() == false;

    /// <summary>The saved settings, without Start-up time/restart when there is no Agent, and without probed AI/developer kinds this PC cannot run.</summary>
    public BenchmarkSettings Settings => WithoutUnavailable(_state.Settings);

    private bool IsKnownUnavailable(BenchmarkKind k) =>
        (NoAgent && k == BenchmarkKind.BootTime)
        || (_aiProbed && Benchmarks.IsAiKind(k) && !IsKindAvailable(k))
        || (_toolchainsProbed && Benchmarks.IsDeveloperKind(k) && !IsKindAvailable(k));

    private BenchmarkSettings WithoutUnavailable(BenchmarkSettings s)
    {
        var stripRestart = NoAgent && s.RestartBeforeAfter;
        var hasUnavailable = s.Enabled.Any(IsKnownUnavailable);
        if (!stripRestart && !hasUnavailable) return s;
        return s with
        {
            Enabled = hasUnavailable ? s.Enabled.Where(k => !IsKnownUnavailable(k)).ToList() : s.Enabled,
            RestartBeforeAfter = stripRestart ? false : s.RestartBeforeAfter,
        };
    }
    public BenchmarkRun? Before => _state.Before;
    public BenchmarkRun? After => _state.After;
    public bool AfterPendingRestart => _state.RunAfterOnStartup;
    public bool BeforePendingRestart => _state.RunBeforeOnStartup;
    public BenchmarkPhase? Running { get; private set; }
    public BenchmarkPhase? Settling { get; private set; }
    public TimeSpan? SettleRemaining { get; private set; }
    public TimeSpan? SettleTotal { get; private set; }
    public double? SettleFraction { get; private set; }
    public string? Progress { get; private set; }
    public string? Message { get; private set; }
    /// <summary>The last start that was refused. Cleared when a pass actually starts. A refusal does not change <see cref="BenchmarkSettings.RestartBeforeAfter"/>.</summary>
    public BenchmarkBlock? Blocked { get; private set; }

    /// <summary>Clock for the restart countdown (tests replace it).</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;

    /// <summary>How long Windows has been running (tests replace it): a pass saved for after a restart runs only on a later boot.</summary>
    public Func<TimeSpan> Uptime { get; init; } = () => TimeSpan.FromMilliseconds(Environment.TickCount64);

    /// <summary>
    /// True when Windows has started since the restart was asked for. A pass saved before this change has no request time and is
    /// taken as restarted, as it always was.
    /// </summary>
    private bool RestartedSince(DateTimeOffset? asked) => asked is not { } at || Clock.GetUtcNow() - Uptime() >= at;

    /// <summary>How long after this app asks Windows to restart (60 s warning) a pass without a restart stays blocked.</summary>
    public static readonly TimeSpan RestartCountdown = TimeSpan.FromMinutes(2);
    private DateTimeOffset? _restartScheduledAt;
    private bool RestartImminent => _restartScheduledAt is { } at && Clock.GetUtcNow() - at < RestartCountdown
        && (BeforePendingRestart || AfterPendingRestart);

    /// <summary>Active 60-second restart countdown before a scheduled Before/After benchmark pass.</summary>
    public Workflow.PendingRestartCountdown? PendingRestart =>
        _restartScheduledAt is { } at && (BeforePendingRestart || AfterPendingRestart)
            ? new Workflow.PendingRestartCountdown(at, RemediationService.CleanRestartDuration, BeforePendingRestart ? "before" : "after")
            : null;

    public int? RestartRemainingSeconds => PendingRestart?.RemainingSeconds(Clock.GetUtcNow());

    /// <summary>
    /// True after a benchmark-triggered restart while the resumed pass is pending, settling, or running,
    /// so the app navigates straight to the Benchmark page instead of staying on the Dashboard.
    /// </summary>
    public bool ShouldOpenBenchmarkPage =>
        ((BeforePendingRestart || AfterPendingRestart) && RestartedSince(_state.RestartRequestedUtc))
        || Settling is not null
        || Running is not null;

    public BenchmarkComparison Comparison => BenchmarkComparison.Build(Before, After);

    // ---- Developer benchmarks (Phase 1 & 2) ----
    public IReadOnlyList<DetectedToolchain> DetectedToolchains { get; private set; } = [];
    /// <summary>The AI tokens/sec tests this PC can run (none until <see cref="RefreshDeveloperEnvironmentAsync"/> has looked).</summary>
    public IReadOnlyList<AiAcceleratorKind> AiAccelerators { get; private set; } = [];
    public DevDrivePrecheckResult? DevDrivePrecheck { get; private set; }
    public DeveloperBuildResult? LastAntivirusComparison { get; private set; }
    public DevDriveComparisonResult? LastDevDriveComparison { get; private set; }
    public bool RunningDeveloperAction { get; private set; }
    public double? DeveloperActionFraction { get; private set; }

    /// <summary>
    /// True when a benchmark kind should be shown on this PC. Developer kinds are hidden when their toolchain is absent,
    /// and the C# clean build is also hidden when the installed SDK is older than the pin can target (NPU rule: do not offer a test this PC cannot run).
    /// </summary>
    public bool IsKindAvailable(BenchmarkKind kind)
    {
        if (kind == BenchmarkKind.BootTime) return !NoAgent;
        if (kind == BenchmarkKind.AiGpuTokens) return AiAccelerators.Contains(AiAcceleratorKind.Gpu);
        if (kind == BenchmarkKind.AiNpuTokens) return AiAccelerators.Contains(AiAcceleratorKind.Npu);
        if (!Benchmarks.IsDeveloperKind(kind)) return true;
        var lang = Benchmarks.LanguageFor(kind);
        if (lang is null) return false;
        var tc = DetectedToolchains.FirstOrDefault(t => t.Language == lang.Value);
        if (tc is null) return false;
        if (lang == DeveloperLanguage.CSharp)
            return DeveloperCSharpPin.TargetFrameworkForSdk(tc.MajorVersion) is not null;
        return true;
    }

    public IReadOnlyList<BenchmarkInfo> AvailableBenchmarks => GetAvailableBenchmarks();

    private IReadOnlyList<BenchmarkInfo> GetAvailableBenchmarks() =>
        Benchmarks.All.Where(i => IsKindAvailable(i.Kind)).ToList();

    public static string FormatCountdown(TimeSpan remaining)
    {
        var secs = Math.Max(0, (int)Math.Ceiling(remaining.TotalSeconds));
        return $"{secs / 60}:{secs % 60:00}";
    }

    public static async Task WaitWithCountdownAsync(TimeSpan duration, Func<TimeSpan, CancellationToken, Task> delay,
        Action<TimeSpan, double> onTick, CancellationToken ct, TimeSpan? tickInterval = null)
    {
        onTick(duration, 0.0);
        var waitTask = delay(duration, ct);
        if (!waitTask.IsCompleted && duration > TimeSpan.Zero)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var step = tickInterval ?? TimeSpan.FromSeconds(1);
            while (!waitTask.IsCompleted)
            {
                await Task.WhenAny(waitTask, Task.Delay(step, ct)).ConfigureAwait(false);
                if (waitTask.IsCompleted) break;
                var elapsed = sw.Elapsed;
                var rem = duration - elapsed;
                if (rem < TimeSpan.Zero) rem = TimeSpan.Zero;
                var frac = Math.Clamp(elapsed.TotalSeconds / duration.TotalSeconds, 0.0, 1.0);
                onTick(rem, frac);
            }
        }
        await waitTask.ConfigureAwait(false);
    }

    private void Log(string m) => log.Info("[benchmark] " + m);
    private void LogWarn(string m) => log.Warn("[benchmark] " + m);
    private void Raise() { try { Changed?.Invoke(); } catch (Exception ex) { LogWarn("Changed handler failed: " + ex.Message); } }
    private readonly object _saveGate = new();

    /// <summary>Changes the state from what it is now (two changes at once both stay) and saves it.</summary>
    private void Save(Func<BenchmarkState, BenchmarkState> change)
    {
        lock (_gate) _state = change(_state);
        SaveLatest();
        Raise();
    }

    /// <summary>As <see cref="Save"/>, unless a pass runs or waits: a pass that started just before keeps its state. False when it did.</summary>
    private bool SaveWhenIdle(Func<BenchmarkState, BenchmarkState> change, bool orExperiment = false)
    {
        lock (_gate)
        {
            if (Running is not null || Settling is not null || (orExperiment && ExperimentRunning)) return false;
            _state = change(_state);
        }
        SaveLatest();
        Raise();
        return true;
    }

    /// <summary>Saves the state as it is now, one save at a time, so the file always ends up with the latest change.</summary>
    private void SaveLatest()
    {
        lock (_saveGate)
        {
            BenchmarkState s;
            lock (_gate) s = _state;
            store.Save(s);
        }
    }

    /// <summary>
    /// Reads the saved state again: the app reads it through the Agent, which may connect after the service was made. Does nothing while a
    /// benchmark runs or waits, or when nothing could be read. True when it read the state.
    /// </summary>
    public bool Reload()
    {
        if (Running is not null || Settling is not null) return false;
        var saved = store.Load();
        if (saved is null) return false;
        lock (_gate)
        {
            if (Running is not null || Settling is not null) return false;
            _state = saved;
        }
        Raise();
        return true;
    }

    public void UpdateSettings(BenchmarkSettings s) => UpdateSettings(_ => s);

    /// <summary>Changes the settings from what they are now, so two changes at once (tests and runs per test) both stay. False, with nothing
    /// changed, while a pass runs or waits: it keeps the settings it started with.</summary>
    public bool UpdateSettings(Func<BenchmarkSettings, BenchmarkSettings> change) => SaveWhenIdle(state =>
    {
        var s = change(state.Settings);
        // A new test list is the saved choice from now on: nothing is put back over it.
        var restore = s.Enabled.Where(k => !IsKnownUnavailable(k)).SequenceEqual(state.Settings.Enabled.Where(k => !IsKnownUnavailable(k))) ? state.RestoreEnabled : null;
        return state with { Settings = s with { Runs = Math.Clamp(s.Runs, 1, 5), Enabled = s.Enabled.Where(k => !IsKnownUnavailable(k)).Distinct().ToList() }, RestoreEnabled = restore };
    });

    /// <summary>Uses exactly <paramref name="kinds"/> for the next pass only; the saved test list comes back when that pass ends or doesn't start.
    /// Tests this PC can't run keep their saved choice. False, with nothing changed, while a pass runs or waits.</summary>
    public bool UseTestsForNextPass(IReadOnlyList<BenchmarkKind> kinds) => SaveWhenIdle(state => state with
    {
        Settings = state.Settings with { Enabled = state.Settings.Enabled.Where(k => !IsKindAvailable(k)).Concat(kinds).Distinct().ToList() },
        RestoreEnabled = state.RestoreEnabled ?? state.Settings.Enabled,
    });

    /// <summary>Puts the saved test list back after <see cref="UseTestsForNextPass"/>. Does nothing when no list is waiting.</summary>
    public void RestoreTests()
    {
        if (_state.RestoreEnabled is not null) Save(WithSavedTests);
    }

    private static BenchmarkState WithSavedTests(BenchmarkState s) =>
        s.RestoreEnabled is { } saved ? s with { Settings = s.Settings with { Enabled = saved }, RestoreEnabled = null } : s;

    private Task? _environmentKnown;

    /// <summary>Looks once for what the optional tests need (<see cref="RefreshDeveloperEnvironmentAsync"/>), so the test list is right before
    /// the Benchmark page was ever opened. Waits at most <paramref name="wait"/>; a slower look goes on in the background.</summary>
    public async Task EnsureEnvironmentKnownAsync(TimeSpan wait)
    {
        Task look;
        lock (_gate) look = _environmentKnown ??= Task.Run(() => RefreshDeveloperEnvironmentAsync());
        await Task.WhenAny(look, Task.Delay(wait)).ConfigureAwait(false);
    }

    /// <summary>True when this PC can run the test of the shop's test list.</summary>
    public bool CanRunTest(TestPlan.BenchmarkTestInfo test) => IsKindAvailable(Enum.Parse<BenchmarkKind>(test.Id));

    /// <summary>
    /// Ticks the benchmark tests of the shop's test list (<see cref="TestPlan.BenchmarkTestList"/>) for a service or a QA certificate,
    /// whatever the Benchmark page last had ticked. Leaves out the ones this PC can't run. Does nothing while a benchmark runs or waits.
    /// </summary>
    public async Task UseTestsAsync(IReadOnlyList<string> testIds, CancellationToken ct = default)
    {
        var kinds = ShopBenchmarkTests.Kinds(testIds);
        // Whether these can run here is only known once someone has looked.
        if (kinds.Any(k => (Benchmarks.IsDeveloperKind(k) || Benchmarks.IsAiKind(k)) && !IsKindAvailable(k)))
            await RefreshDeveloperEnvironmentAsync(ct).ConfigureAwait(false);
        UpdateSettings(s => s with { Goal = BenchmarkGoals.TuneUp, Enabled = kinds.Where(IsKindAvailable).ToList() });
    }

    public BenchmarkBlock? BlockFor(BenchmarkPhase phase, bool restart) => BenchmarkStartRules.Block(
        phase, restart, Running is not null || Settling is not null || RunningDeveloperAction || ExperimentRunning, Before is not null,
        Settings.Enabled.Count > 0, BeforePendingRestart || AfterPendingRestart, remediation is not null, RestartImminent);

    /// <summary>Every benchmark kind, including kinds hidden on this PC, and the checkbox that toggles each available one.</summary>
    public IReadOnlyList<BenchmarkTestChoice> TestChoices() => BenchmarkTestRules.Choices(Settings, IsKindAvailable);

    public IReadOnlyList<BenchmarkStartChoice> StartChoices() =>
        new[] { BenchmarkPhase.Before, BenchmarkPhase.After }
            .SelectMany(phase => new[] { false, true }.Select(restart =>
            {
                var block = BlockFor(phase, restart);
                return new BenchmarkStartChoice(
                    phase == BenchmarkPhase.Before ? "before" : "after", restart, BenchmarkStartRules.Control(phase, restart),
                    block is null, block?.Setting, block?.Reason);
            }))
            .ToList();

    /// <summary>
    /// Starts <paramref name="phase"/> with the requested restart choice. The choice is saved only once the pass has started
    /// (the run is underway, or Windows has been asked to restart). A refusal leaves <see cref="BenchmarkSettings.RestartBeforeAfter"/> as it was.
    /// </summary>
    public async Task<BenchmarkPassStart> BeginPassAsync(BenchmarkPhase phase, bool restart, CancellationToken ct = default)
    {
        var block = BlockFor(phase, restart);
        if (block is not null)
        {
            Blocked = block;
            Raise();
            return new(false, block, null);
        }

        Blocked = null;
        if (restart)
        {
            var result = phase == BenchmarkPhase.Before
                ? await RestartThenRunBeforeAsync(ct).ConfigureAwait(false)
                : await RestartThenRunAfterAsync(ct).ConfigureAwait(false);
            if (!result.Success)
            {
                Blocked = new BenchmarkBlock(BenchmarkStartRules.RestartSetting, result.Message);
                Raise();
                return new(false, Blocked, result);
            }
            return new(true, null, result);
        }

        var run = await RunAsync(phase, ct, restartChoice: false).ConfigureAwait(false);
        if (run is null)
        {
            Blocked = new BenchmarkBlock(BenchmarkStartRules.RunningSetting, Localization.CoreText.L("Bench.AlreadyRunning"));
            Raise();
            return new(false, Blocked, null);
        }
        return new(true, null, null);
    }

    /// <summary>Starts a new comparison session: forgets active Before/After results while keeping settings and saved baselines.</summary>
    public void Clear()
    {
        if (!SaveWhenIdle(s => new BenchmarkState(WithSavedTests(s).Settings, SavedBaselines: s.SavedBaselines))) return;
        Message = null;
        LastExperiment = null;
        Raise();
    }

    public void Stop() { try { _cts?.Cancel(); } catch (ObjectDisposedException) { } }

    /// <param name="bootsSince">Before only: count just the start-ups after this time (the service workflow's restart before the baseline).</param>
    /// <param name="restartChoice">When set, saved as soon as this run starts and not before. Null leaves the saved choice alone (resume after a restart already recorded it).
    /// False also drops a pass waiting for a restart: the person chose to run now instead.</param>
    public async Task<BenchmarkRun?> RunAsync(BenchmarkPhase phase, CancellationToken ct = default, DateTimeOffset? bootsSince = null, bool? restartChoice = null)
    {
        var changed = false;
        lock (_gate)
        {
            // One admission rule for every caller (the page, the service workflow, a resume): never beside a developer action or experiment.
            if (Running is not null || Settling is not null || RunningDeveloperAction || ExperimentRunning) return null;
            if (restartChoice is { } choice)
            {
                var next = _state with { Settings = _state.Settings with { RestartBeforeAfter = choice } };
                if (!choice) next = next with { RunBeforeOnStartup = false, RunAfterOnStartup = false, RestartRequestedUtc = null };
                if (next != _state)
                {
                    _state = next;
                    changed = true;
                }
            }
            Running = phase;
            _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        }
        var cts = _cts;
        try
        {
            if (changed) SaveLatest();
            Message = null;
            Raise();
            var settings = Settings;
            var prog = new SyncProgress(p => { Progress = p; Raise(); });
            var preferredSpeedometerEngine = phase == BenchmarkPhase.After
                ? Before?.Get(BenchmarkKind.Speedometer)?.RunIdentity?.Engine
                : null;
            var run = await runner.RunAsync(phase, settings, phase == BenchmarkPhase.After ? Before?.TimeUtc : null, prog, cts.Token,
                phase == BenchmarkPhase.Before ? bootsSince : null, preferredSpeedometerEngine).ConfigureAwait(false);
            // A stopped pass never overwrites an existing completed pass for the same phase, and a stopped pass that measured nothing replaces nothing.
            var measuredSomething = run.Completed || run.Measurements.Any(m => m.Median is not null);
            var existingCompleted = phase == BenchmarkPhase.Before ? Before?.Completed == true : After?.Completed == true;
            var keepExisting = !run.Completed && existingCompleted;
            if (!measuredSomething || keepExisting)
                Save(s => phase == BenchmarkPhase.Before ? s with { RunBeforeOnStartup = false } : s);
            else
                Save(s => phase == BenchmarkPhase.Before
                    ? s with { Before = run, After = null, ActiveBaselineId = null, RunBeforeOnStartup = false }
                    : s with { After = run });
            Message = run.Completed ? null
                : keepExisting ? Localization.CoreText.L(measuredSomething ? "Bench.StoppedKeptEarlier" : "Bench.StoppedNone")
                : measuredSomething ? Localization.CoreText.L("Bench.StoppedPartial")
                : Localization.CoreText.L("Bench.StoppedNone");
            WriteEvent(run);
            try { PassFinished?.Invoke(run); } catch (Exception ex) { LogWarn("PassFinished handler failed: " + ex.Message); }
            return run;
        }
        finally
        {
            RestoreTests();
            lock (_gate) { Running = null; Progress = null; _cts = null; }
            cts.Dispose();
            Raise();
        }
    }

    private sealed class SyncProgress(Action<string> onReport) : IProgress<string>
    {
        public void Report(string value) => onReport(value);
    }

    /// <summary>
    /// Remembers to run the "before" benchmark when the app starts again, then restarts the PC (60 s warning, auto-resume). Then the before and after
    /// start-up times are each one full restart the app asked for, instead of whatever the last few start-ups in Windows' log were.
    /// </summary>
    public async Task<RemediationResult> RestartThenRunBeforeAsync(CancellationToken ct = default)
    {
        if (remediation is null) return new(false, Localization.CoreText.L("Bench.RestartUnavailable"));
        if (Running is not null || Settling is not null) return new(false, Localization.CoreText.L("Bench.AlreadyRunning"));
        var previous = _state;
        // Keep existing Before/After intact while the restart counts down so cancelling the restart doesn't lose previous results.
        if (!SaveWhenIdle(s => s with { Settings = s.Settings with { RestartBeforeAfter = true }, RunBeforeOnStartup = true, RestartRequestedUtc = Clock.GetUtcNow() }))
            return new(false, Localization.CoreText.L("Bench.AlreadyRunning"));
        if (store.Load() is not { RunBeforeOnStartup: true }) return RestartNotSaved(previous);
        var r = await ScheduleRestartAsync(previous, ct).ConfigureAwait(false);
        Message = r.Success ? Localization.CoreText.L("Bench.RestartBeforeMessage") : r.Message;
        Raise();
        return r;
    }

    /// <summary>Remembers to run the "after" benchmark when the app starts again, then restarts the PC (60 s warning, auto-resume).</summary>
    public async Task<RemediationResult> RestartThenRunAfterAsync(CancellationToken ct = default)
    {
        if (remediation is null) return new(false, Localization.CoreText.L("Bench.RestartUnavailable"));
        if (Running is not null || Settling is not null) return new(false, Localization.CoreText.L("Bench.AlreadyRunning"));
        if (Before is null) return new(false, Localization.CoreText.L("Bench.RunBeforeFirst"));
        var previous = _state;
        if (!SaveWhenIdle(s => s with { Settings = s.Settings with { RestartBeforeAfter = true }, RunAfterOnStartup = true, RestartRequestedUtc = Clock.GetUtcNow() }))
            return new(false, Localization.CoreText.L("Bench.AlreadyRunning"));
        if (store.Load() is not { RunAfterOnStartup: true }) return RestartNotSaved(previous);
        var r = await ScheduleRestartAsync(previous, ct).ConfigureAwait(false);
        Message = r.Success ? Localization.CoreText.L("Bench.RestartAfterMessage") : r.Message;
        Raise();
        return r;
    }

    /// <summary>
    /// Asks Windows to restart. When it doesn't, everything saved for the restart is put back as it was: the earlier results and the restart choice.
    /// </summary>
    private async Task<RemediationResult> ScheduleRestartAsync(BenchmarkState previous, CancellationToken ct)
    {
        RemediationResult r;
        try
        {
            r = await remediation!.ExecuteAsync(new AreaAction(RemediationKind.ScheduleCleanRestart, "Restart, then benchmark"), ct).ConfigureAwait(false);
        }
        catch
        {
            Save(_ => previous);
            throw;
        }
        if (r.Success) _restartScheduledAt = Clock.GetUtcNow();
        else Save(_ => previous);
        return r;
    }

    /// <summary>Calls off a scheduled 60-second benchmark restart (<c>shutdown /a</c>) and clears the pending startup pass.</summary>
    public async Task<RemediationResult> CancelPendingRestartAsync(CancellationToken ct = default)
    {
        _restartScheduledAt = null;
        Save(s => WithSavedTests(s) with { RunBeforeOnStartup = false, RunAfterOnStartup = false, RestartRequestedUtc = null });
        var r = remediation is not null
            ? await remediation.ExecuteAsync(new AreaAction(RemediationKind.CancelScheduledRestart, "Cancel scheduled restart"), ct).ConfigureAwait(false)
            : new RemediationResult(true, "Cancelled the scheduled benchmark restart.");
        Message = r.Message;
        Raise();
        return r;
    }

    /// <summary>
    /// The restart must not go ahead when the request to run afterwards didn't reach the disk (the state folder is for administrators
    /// only, so the app saves it through the Agent, which may not be connected): the PC would restart and nothing would follow.
    /// </summary>
    private RemediationResult RestartNotSaved(BenchmarkState previous)
    {
        lock (_gate) _state = previous;
        var detail = store is Session.AgentBenchmarkStore { LastError: { Length: > 0 } err }
            ? err
            : ElevationService.AdminRepairHint;
        Message = Localization.CoreText.L("Bench.RestartSaveFailed", detail);
        LogWarn($"restart refused: the pending benchmark could not be saved ({detail})");
        Raise();
        return new(false, Message);
    }

    /// <summary>
    /// Called once at app start: if a "before" or "after" was requested before a restart, wait for start-up to settle and run it.
    /// The request stays saved through the settle wait and is dropped when the pass starts (or the wait is stopped by hand), so
    /// an app that is itself restarted while waiting (a browser refresh starts a new copy) waits again and still runs the pass.
    /// Once the pass has started it is not tried again, even if it fails.
    /// </summary>
    public async Task ResumeAfterRestartAsync(CancellationToken ct = default)
    {
        if (!BeforePendingRestart && !AfterPendingRestart) return;
        // The app can start again without a restart (closed and reopened, the restart canceled or still counting down): the pass waits
        // for the boot it was saved for, as the service workflow does.
        if (!RestartedSince(_state.RestartRequestedUtc))
        {
            Log("resume: the PC hasn't restarted since the benchmark was saved for after a restart; waiting for it");
            return;
        }
        var phase = BeforePendingRestart ? BenchmarkPhase.Before : BenchmarkPhase.After;
        var since = BeforePendingRestart ? _state.RestartRequestedUtc : null;
        var label = phase == BenchmarkPhase.Before ? "before" : "after";
        void Forget() => Save(s => phase == BenchmarkPhase.Before ? s with { RunBeforeOnStartup = false } : s with { RunAfterOnStartup = false });

        var wait = Settings.SettleAfterRestart;
        CancellationTokenSource settleCts;
        lock (_gate)
        {
            if (Running is not null || Settling is not null) return;
            Settling = phase;
            _cts = settleCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        }
        Log($"resume: {label} benchmark scheduled after settle");
        try
        {
            await WaitWithCountdownAsync(wait, delay ?? Task.Delay, (rem, frac) =>
            {
                SettleRemaining = rem;
                SettleTotal = wait;
                SettleFraction = frac;
                Message = Localization.CoreText.L("Bench.WaitForStartup", wait.TotalMinutes.ToString("0", System.Globalization.CultureInfo.CurrentCulture), label, FormatCountdown(rem));
                Raise();
            }, settleCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            Forget(); // stopped by hand: it must not start by itself at the next app start
            RestoreTests();
            Message = Localization.CoreText.L("Bench.StoppedWaiting", label);
            return;
        }
        finally
        {
            lock (_gate)
            {
                Settling = null;
                SettleRemaining = null;
                SettleTotal = null;
                SettleFraction = null;
                if (ReferenceEquals(_cts, settleCts)) _cts = null;
            }
            settleCts.Dispose();
            Raise();
        }
        Forget(); // once only from here on, even if this run fails
        await RunAsync(phase, ct, since).ConfigureAwait(false);
    }

    public string? ExistingDevDriveRoot { get; private set; }
    public IReadOnlyList<int> InstalledDotNetSdkMajors { get; private set; } = [];

    /// <summary>Read-only probe of what the optional tests need: installed toolchains, Dev Drive comparison eligibility, and a GPU or NPU
    /// for the AI tests. Never builds, runs or downloads anything.</summary>
    public Task RefreshDeveloperEnvironmentAsync(CancellationToken ct = default) =>
        Task.WhenAll(RefreshAiAcceleratorsAsync(ct), RefreshToolchainsAsync(ct));

    private bool _aiProbed;
    private bool _toolchainsProbed;

    private async Task RefreshAiAcceleratorsAsync(CancellationToken ct)
    {
        try
        {
            var found = await runner.DetectAiAcceleratorsAsync(ct).ConfigureAwait(false);
            var changed = !found.SequenceEqual(AiAccelerators);
            AiAccelerators = found;
            var pruned = !_aiProbed && _state.Settings.Enabled.Any(k => Benchmarks.IsAiKind(k) && !IsKindAvailable(k));
            _aiProbed = true;
            if (changed || pruned) Raise();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogWarn("AI accelerator detection failed: " + ex.Message);
        }
    }

    private async Task RefreshToolchainsAsync(CancellationToken ct)
    {
        if (devEnv is null) return;
        try
        {
            DetectedToolchains = await devEnv.DetectToolchainsAsync(ct).ConfigureAwait(false);
            _toolchainsProbed = true;
            ExistingDevDriveRoot = await DetectExistingDevDriveRootAsync(ct).ConfigureAwait(false);
            var majors = await new DeveloperToolchainDetector(launcher).DetectInstalledDotNetSdkMajorsAsync(ct).ConfigureAwait(false);
            if (majors.Count == 0 && DetectedToolchains.FirstOrDefault(t => t.Language == DeveloperLanguage.CSharp)?.MajorVersion is { } fallbackMajor)
                majors = [fallbackMajor];
            InstalledDotNetSdkMajors = majors;
            if (devRunner is not null)
                DevDrivePrecheck = await devRunner.EvaluateDevDrivePrecheckAsync(ct).ConfigureAwait(false);
            Raise();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogWarn("developer environment refresh failed: " + ex.Message);
        }
    }

    private async Task<string?> DetectExistingDevDriveRootAsync(CancellationToken ct)
    {
        // Fast non-admin check first: a Dev Drive is formatted as ReFS; per-drive try/catch ensures one offline/locked drive never hides it.
        if (TryFindExistingDevDriveRoot() is { } refsRoot)
            return refsRoot;

        if (devEnv is not null)
        {
            try
            {
                var tempStatus = await devEnv.QueryDevDriveAsync(null, ct).ConfigureAwait(false);
                if (tempStatus.IsDevDrive)
                    return DevDrivePackageCaches.NormalizeDriveRoot(Path.GetPathRoot(Path.GetTempPath()));

                if (OperatingSystem.IsWindows())
                {
                    foreach (var d in DriveInfo.GetDrives())
                    {
                        try
                        {
                            if (!d.IsReady) continue;
                            var root = DevDrivePackageCaches.NormalizeDriveRoot(d.Name);
                            if (string.IsNullOrEmpty(root)) continue;
                            var q = await devEnv.QueryDevDriveAsync(root, ct).ConfigureAwait(false);
                            if (q.IsDevDrive) return root;
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }
        return null;
    }

    /// <summary>
    /// Approval-gated antivirus comparison: runs the C# clean build under current policy, then with a temporary Agent Defender
    /// exclusion on the RPCD temp folder, then removes the exclusion. Requires explicit <paramref name="userConfirmed"/> for this run.
    /// </summary>
    public async Task<DeveloperBuildResult?> RunAntivirusComparisonAsync(bool userConfirmed, CancellationToken ct = default)
    {
        if (!userConfirmed)
        {
            Message = Localization.CoreText.L("Bench.AntivirusApproval");
            Raise();
            return null;
        }
        if (devRunner is null)
        {
            Message = Localization.CoreText.L("Bench.DeveloperRunnerMissing");
            Raise();
            return null;
        }
        CancellationTokenSource cts;
        lock (_gate)
        {
            if (Running is not null || Settling is not null || RunningDeveloperAction) return null;
            RunningDeveloperAction = true;
            _cts = cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        }
        Message = DeveloperScoring.BusyPcWarning;
        Raise();
        try
        {
            var prog = CheckProgressExtensions.Create(cp =>
            {
                Progress = cp.Message;
                if (cp.Total > 0) DeveloperActionFraction = Math.Clamp((double)cp.Step / cp.Total, 0, 1);
                Raise();
            });
            var res = await devRunner.RunCSharpCleanBuildAsync(new DeveloperBuildOptions(IncludeAntivirusComparison: true), prog, cts.Token).ConfigureAwait(false);
            LastAntivirusComparison = res;
            Message = res.Succeeded ? res.FormatDetail() : res.Note ?? Localization.CoreText.L("Bench.AntivirusIncomplete");
            return res;
        }
        catch (BenchmarkCleanupException ex)
        {
            LastAntivirusComparison = null;
            Message = ex.Message;
            return null;
        }
        catch (OperationCanceledException)
        {
            Message = Localization.CoreText.L("Bench.AntivirusCancelled");
            return null;
        }
        finally
        {
            lock (_gate) { RunningDeveloperAction = false; DeveloperActionFraction = null; Progress = null; if (ReferenceEquals(_cts, cts)) _cts = null; }
            cts.Dispose();
            Raise();
        }
    }

    /// <summary>
    /// Phase 2 opt-in Dev Drive comparison: builds the cached C# pin on NTFS, optionally with a temporary Defender exclusion,
    /// then on a temporary ~50 GB Dev Drive VHDX created and cleaned up by the elevated Agent.
    /// Requires explicit <paramref name="userConfirmed"/> for this run; never started by <see cref="RunAsync"/>.
    /// </summary>
    public async Task<DevDriveComparisonResult?> RunDevDriveComparisonAsync(
        bool userConfirmed,
        bool includeAntivirusComparison = false,
        CancellationToken ct = default)
    {
        if (!userConfirmed)
        {
            Message = Localization.CoreText.L("Bench.DevDriveApproval");
            Raise();
            return null;
        }
        if (devRunner is null)
        {
            Message = Localization.CoreText.L("Bench.DeveloperRunnerMissing");
            Raise();
            return null;
        }
        CancellationTokenSource cts;
        lock (_gate)
        {
            if (Running is not null || Settling is not null || RunningDeveloperAction) return null;
            RunningDeveloperAction = true;
            DeveloperActionFraction = 0;
            _cts = cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        }
        Message = DeveloperScoring.BusyPcWarning;
        Raise();
        try
        {
            var prog = CheckProgressExtensions.Create(cp =>
            {
                Progress = cp.Message;
                if (cp.Total > 0) DeveloperActionFraction = Math.Clamp((double)cp.Step / cp.Total, 0, 1);
                Raise();
            });
            var options = new DeveloperBuildOptions(IncludeAntivirusComparison: includeAntivirusComparison);
            var res = await devRunner.RunDevDriveComparisonAsync(options: options, progress: prog, ct: cts.Token).ConfigureAwait(false);
            LastDevDriveComparison = res;
            Message = res.FormatSummary();
            return res;
        }
        catch (BenchmarkCleanupException ex)
        {
            LastDevDriveComparison = null;
            Message = ex.Message;
            return null;
        }
        catch (OperationCanceledException)
        {
            Message = Localization.CoreText.L("Bench.DevDriveCancelled");
            return null;
        }
        finally
        {
            lock (_gate) { RunningDeveloperAction = false; DeveloperActionFraction = null; Progress = null; if (ReferenceEquals(_cts, cts)) _cts = null; }
            cts.Dispose();
            Raise();
        }
    }

    public bool ExperimentRunning { get; private set; }
    public string? ExperimentStep { get; private set; }
    public BenchmarkExperimentResult? LastExperiment { get; private set; }

    public bool HasUnmountedDevDrive { get; }

    /// <summary>Builds the current PC's improvement context for the Benchmark page goal checklist.</summary>
    public BenchmarkImprovementContext GetImprovementContext(
        string? existingDevDriveRoot = null,
        IUserEnvironmentStore? userEnv = null,
        int? acMaxProcessorStatePercent = null,
        string? activePowerPlan = null,
        bool? storageSenseEnabled = null)
    {
        var hasDev = IsKindAvailable(BenchmarkKind.DeveloperCSharp);
        var (detectedRoot, unmounted) = TryFindExistingDevDrive();
        var devRoot = existingDevDriveRoot ?? ExistingDevDriveRoot ?? detectedRoot;
        var hasUnmounted = string.IsNullOrWhiteSpace(devRoot) && (HasUnmountedDevDrive || unmounted);
        var toolchains = DetectedToolchains;
        var caches = hasDev
            ? DevDrivePackageCaches.CollectCaches(toolchains, devRoot, userEnv)
            : [];
        var latest = BenchmarkUpload.LatestRun(Before, After);
        var dotnetMajor = toolchains.FirstOrDefault(t => t.Language == DeveloperLanguage.CSharp)?.MajorVersion;
        var installedMajors = InstalledDotNetSdkMajors.Count > 0
            ? InstalledDotNetSdkMajors
            : dotnetMajor is { } dm ? [dm] : Array.Empty<int>();
        return new BenchmarkImprovementContext(
            HasDevEnvironment: hasDev,
            ExistingDevDriveRoot: devRoot,
            PackageCaches: caches,
            AcMaxProcessorStatePercent: acMaxProcessorStatePercent ?? latest?.Conditions.AcMaxProcessorStatePercent,
            ActivePowerPlan: activePowerPlan ?? latest?.Conditions.PowerPlan,
            StorageSenseEnabled: storageSenseEnabled,
            DotNetSdkMajorVersion: dotnetMajor,
            InstalledDotNetSdkMajors: installedMajors,
            HasUnmountedDevDrive: hasUnmounted);
    }

    private static string? TryFindExistingDevDriveRoot() => TryFindExistingDevDrive().Root;

    /// <summary>
    /// Detects an existing ReFS Dev Drive via <see cref="DriveInfo"/> (drive letters) and WMI <c>Win32_Volume</c>
    /// (which also discovers folder-mounted Dev Drives like <c>C:\DevDrive\</c> and unlettered Dev Drive volumes).
    /// </summary>
    private static (string? Root, bool HasUnmounted) TryFindExistingDevDrive()
    {
        if (!OperatingSystem.IsWindows()) return (null, false);
        try
        {
            foreach (var d in DriveInfo.GetDrives())
            {
                try
                {
                    if (!d.IsReady) continue;
                    if (d.DriveFormat.Contains("ReFS", StringComparison.OrdinalIgnoreCase))
                        return (DevDrivePackageCaches.NormalizeDriveRoot(d.Name), false);
                }
                catch { }
            }
        }
        catch { }

        return TryFindExistingDevDriveWmi();
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static (string? Root, bool HasUnmounted) TryFindExistingDevDriveWmi()
    {
        var sawUnmountedRefs = false;
        try
        {
            using var searcher = new System.Management.ManagementObjectSearcher(
                "SELECT Name, DriveLetter, FileSystem, Label FROM Win32_Volume WHERE FileSystem = 'ReFS'");
            using var results = searcher.Get();
            foreach (System.Management.ManagementBaseObject vol in results)
            {
                using (vol)
                {
                    var letter = vol["DriveLetter"] as string;
                    if (!string.IsNullOrWhiteSpace(letter))
                    {
                        var norm = DevDrivePackageCaches.NormalizeDriveRoot(letter);
                        if (norm.Length > 0) return (norm, false);
                    }
                    var name = (vol["Name"] as string)?.Trim();
                    if (!string.IsNullOrWhiteSpace(name) && !name.StartsWith(@"\\?\", StringComparison.Ordinal) && name.Length >= 3 && name[1] == ':')
                    {
                        return (name.TrimEnd('\\') + "\\", false);
                    }
                    sawUnmountedRefs = true;
                }
            }
        }
        catch { }
        return (null, sawUnmountedRefs);
    }

    public IReadOnlyList<SavedBenchmarkBaseline> SavedBaselines => _state.Baselines;
    public string? ActiveBaselineId => _state.ActiveBaselineId;
    public SavedBenchmarkBaseline? ActiveBaseline => _state.Baselines.FirstOrDefault(b => string.Equals(b.Id, _state.ActiveBaselineId, StringComparison.Ordinal));

    /// <summary>Builds a friendly default name for a baseline or after snapshot (e.g. "Build speed · .NET SDK 11.0.100").</summary>
    public static string SuggestRunName(BenchmarkRun? run)
    {
        var goalLabel = BenchmarkGoals.Normalize(run?.Goal) switch
        {
            BenchmarkGoals.Build => "Build speed",
            BenchmarkGoals.Browsing => "Web browsing",
            BenchmarkGoals.TuneUp => "Full tune-up",
            _ => "Custom",
        };
        var tc = run?.Measurements.Select(m => m.DeveloperBuild?.FormatToolchainVersion()).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x));
        if (!string.IsNullOrWhiteSpace(tc))
            return $"{goalLabel} · {tc}";
        var stamp = (run?.TimeUtc ?? DateTimeOffset.UtcNow).ToLocalTime().ToString("MMM d, h:mm tt", System.Globalization.CultureInfo.InvariantCulture);
        return $"{goalLabel} · {stamp}";
    }

    /// <summary>Saves the current Before run as a reusable named baseline and marks it active.</summary>
    public SavedBenchmarkBaseline? SaveCurrentBaseline(string? name)
    {
        if (Before is not { } run) return null;
        return UpsertSavedBaseline(run, name, clearAfter: false);
    }

    /// <summary>Promotes the current After run to a named saved baseline and makes it the active Before baseline.</summary>
    public SavedBenchmarkBaseline? SaveAfterAsBaseline(string? name)
    {
        if (After is not { } run) return null;
        var promotedRun = run with { Phase = BenchmarkPhase.Before };
        return UpsertSavedBaseline(promotedRun, name, clearAfter: true);
    }

    private SavedBenchmarkBaseline UpsertSavedBaseline(BenchmarkRun run, string? name, bool clearAfter)
    {
        var cleanName = string.IsNullOrWhiteSpace(name) ? SuggestRunName(run) : name.Trim();
        var item = new SavedBenchmarkBaseline(Guid.NewGuid().ToString("N")[..12], cleanName, DateTimeOffset.UtcNow, run);
        Save(s => s with
        {
            Before = run,
            After = clearAfter ? null : s.After,
            SavedBaselines = [item, .. s.Baselines.Take(19)],
            ActiveBaselineId = item.Id,
        });
        if (clearAfter) LastExperiment = null;
        return item;
    }

    /// <summary>Loads a saved baseline as the active Before run and aligns enabled tests to match it.</summary>
    public bool LoadSavedBaseline(string id)
    {
        if (Running is not null || Settling is not null || ExperimentRunning) return false;
        var found = _state.Baselines.FirstOrDefault(b => string.Equals(b.Id, id, StringComparison.Ordinal));
        if (found is null) return false;
        var enabled = found.Run.EnabledKinds is { Count: > 0 } ek
            ? ek.ToList()
            : found.Run.Measurements.Select(m => m.Kind).Distinct().ToList();
        LastExperiment = null;
        Message = null;
        return SaveWhenIdle(s => s with
        {
            Settings = enabled.Count > 0
                ? s.Settings with { Goal = BenchmarkGoals.Normalize(found.Run.Goal), Enabled = enabled }
                : s.Settings with { Goal = BenchmarkGoals.Normalize(found.Run.Goal) },
            Before = found.Run,
            After = null,
            ActiveBaselineId = found.Id,
            RunBeforeOnStartup = false,
            RunAfterOnStartup = false,
        }, orExperiment: true);
    }

    /// <summary>Deletes a saved baseline by id; clears active Before/After if it was currently loaded.</summary>
    public bool DeleteSavedBaseline(string id)
    {
        if (Running is not null || Settling is not null || ExperimentRunning) return false;
        var state = _state;
        if (!state.Baselines.Any(b => string.Equals(b.Id, id, StringComparison.Ordinal))) return false;
        var wasActive = false;
        if (!SaveWhenIdle(s =>
            {
                wasActive = string.Equals(s.ActiveBaselineId, id, StringComparison.Ordinal);
                return s with
                {
                    SavedBaselines = s.Baselines.Where(b => !string.Equals(b.Id, id, StringComparison.Ordinal)).ToList(),
                    ActiveBaselineId = wasActive ? null : s.ActiveBaselineId,
                    Before = wasActive ? null : s.Before,
                    After = wasActive ? null : s.After,
                };
            }, orExperiment: true)) return false;
        if (wasActive) LastExperiment = null;
        return true;
    }

    /// <summary>Discards the current After run while keeping the active Baseline intact.</summary>
    public void DiscardAfter()
    {
        if (Running is not null || Settling is not null || ExperimentRunning) return;
        LastExperiment = null;
        Message = null;
        SaveWhenIdle(s => s with { After = null, RunAfterOnStartup = false }, orExperiment: true);
    }

    /// <summary>
    /// Applies selected modifications (+ optional existing Dev Drive / .NET SDK target) and runs ONLY the After pass
    /// against the already-captured or loaded <see cref="Before"/> baseline.
    /// </summary>
    public async Task<BenchmarkExperimentResult> RunComparisonAsync(
        IReadOnlyList<BenchmarkImprovement> selectedImprovements,
        Func<AreaAction, CancellationToken, Task<RemediationResult>>? applyImprovement = null,
        CancellationToken ct = default,
        int? targetDotNetSdkMajor = null,
        IReadOnlyList<int>? installedDotNetSdkMajorsOverride = null,
        string? afterBuildWorkRoot = null,
        string? afterCustomSolutionPath = null)
    {
        if (Before is not { } beforeRun)
            return new(Settings.Goal, null, null, [], false, Localization.CoreText.L("Bench.CaptureBaselineFirst"));
        if (Settings.Enabled.Count == 0)
            return new(Settings.Goal, beforeRun, After, [], false, Localization.CoreText.L("Bench.NoBenchmarksSelected"));

        Func<AreaAction, CancellationToken, Task<RemediationResult>> apply = applyImprovement
            ?? (remediation is not null
                ? (a, token) => remediation.ExecuteAsync(a, token)
                : (_, _) => Task.FromResult(new RemediationResult(false, Localization.CoreText.L("Bench.RemediationUnavailable"))));

        CancellationTokenSource cts;
        BenchmarkSettings settings;
        lock (_gate)
        {
            if (Running is not null || Settling is not null || RunningDeveloperAction || ExperimentRunning)
                return new(Settings.Goal, beforeRun, After, [], false, Localization.CoreText.L("Bench.AlreadyRunning"));
            ExperimentRunning = true;
            ExperimentStep = Localization.CoreText.L("Bench.ApplyingSelected");
            Running = null;
            settings = Settings with { TargetDotNetSdkMajor = null, BuildWorkRoot = null };
            _cts = cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        }
        Blocked = null;
        Message = null;
        LastExperiment = null;
        Raise();

        BenchmarkRun? afterRun = null;
        var outcomes = new List<BenchmarkImprovementOutcome>();

        try
        {
            var prog = new Progress<string>(m => { Progress = m; Raise(); });
            var ordered = BenchmarkImprovements.OrderForExecution(selectedImprovements.Where(i => !i.AlreadyApplied));
            var useExistingDevDrive = !string.IsNullOrWhiteSpace(afterBuildWorkRoot);
            var effectiveSolutionPath = !string.IsNullOrWhiteSpace(afterCustomSolutionPath)
                ? afterCustomSolutionPath.Trim()
                : settings.CustomSolutionPath;
            var solutionChanged = !string.IsNullOrWhiteSpace(afterCustomSolutionPath)
                && !string.Equals(afterCustomSolutionPath.Trim(), settings.CustomSolutionPath?.Trim(), StringComparison.OrdinalIgnoreCase);
            var totalActions = ordered.Count + (useExistingDevDrive ? 1 : 0) + (targetDotNetSdkMajor is 10 or 11 ? 1 : 0) + (solutionChanged ? 1 : 0);

            if (totalActions > 0)
            {
                ExperimentStep = Localization.CoreText.L("Bench.Step1Apply", totalActions, totalActions == 1 ? "modification" : "modifications");
                Progress = ExperimentStep;
                Raise();
            }

            var effectiveAfterBuildWorkRoot = await ApplyImprovementsAndResolveBuildRootAsync(
                ordered, apply, afterBuildWorkRoot, outcomes, cts.Token).ConfigureAwait(false);

            if (solutionChanged)
            {
                outcomes.Add(new("solution:custom", Localization.CoreText.L("Bench.BuildSolution", Path.GetFileName(effectiveSolutionPath)),
                    Succeeded: true, Skipped: false, Localization.CoreText.L("Bench.RunningAfterBuild", effectiveSolutionPath)));
            }

            var effectiveAfterSdkMajor = await PrepareTargetDotNetSdkAsync(
                targetDotNetSdkMajor, installedDotNetSdkMajorsOverride, apply,
                "silently via Agent…", outcomes, cts.Token).ConfigureAwait(false);

            if (outcomes.Count > 0 && outcomes.All(o => !o.Succeeded))
            {
                Message = Localization.CoreText.L("Bench.StopBeforeComparison");
                return FinishExperiment(settings.Goal, beforeRun, null, outcomes, completed: false, error: Message);
            }

            lock (_gate)
            {
                Running = BenchmarkPhase.After;
                var parts = new List<string>();
                if (!string.IsNullOrWhiteSpace(effectiveSolutionPath)) parts.Add(Path.GetFileName(effectiveSolutionPath));
                if (effectiveAfterBuildWorkRoot is not null) parts.Add($"Dev Drive {effectiveAfterBuildWorkRoot}");
                if (effectiveAfterSdkMajor is { } m) parts.Add($".NET {m} SDK");
                ExperimentStep = parts.Count > 0
                    ? Localization.CoreText.L("Bench.RunningComparisonOn", string.Join(" + ", parts))
                    : Localization.CoreText.L("Bench.RunningComparisonBenchmark");
                Progress = ExperimentStep;
            }
            Raise();

            var afterSettings = settings with
            {
                TargetDotNetSdkMajor = effectiveAfterSdkMajor,
                BuildWorkRoot = effectiveAfterBuildWorkRoot,
                CustomSolutionPath = effectiveSolutionPath,
            };
            afterRun = await RunAfterPhaseAsync(afterSettings, prog, cts.Token).ConfigureAwait(false);

            var completed = afterRun.Completed;
            Message = completed ? null : Localization.CoreText.L("Bench.StoppedDuringComparison");
            return FinishExperiment(settings.Goal, beforeRun, afterRun, outcomes, completed, completed ? null : "Stopped during comparison benchmark.");
        }
        catch (OperationCanceledException)
        {
            Message = Localization.CoreText.L("Bench.ComparisonCancelled");
            return FinishExperiment(settings.Goal, beforeRun, afterRun, outcomes, false, Localization.CoreText.L("Bench.Cancelled"));
        }
        finally
        {
            EndExperiment(cts);
        }
    }

    /// <summary>
    /// Runs a closed-loop experiment: Before benchmark → Apply checked improvements (+ optional existing Dev Drive / mutually exclusive .NET 10 or .NET 11 SDK) → After benchmark.
    /// If <paramref name="targetDotNetSdkMajor"/> (10 or 11) is requested and not yet installed, it is installed automatically side-by-side before the After pass.
    /// </summary>
    public async Task<BenchmarkExperimentResult> RunExperimentAsync(
        IReadOnlyList<BenchmarkImprovement> selectedImprovements,
        Func<AreaAction, CancellationToken, Task<RemediationResult>>? applyImprovement = null,
        CancellationToken ct = default,
        int? targetDotNetSdkMajor = null,
        IReadOnlyList<int>? installedDotNetSdkMajorsOverride = null,
        string? afterBuildWorkRoot = null)
    {
        if (Settings.Enabled.Count == 0)
            return new(Settings.Goal, Before, After, [], false, Localization.CoreText.L("Bench.NoBenchmarksSelected"));

        Func<AreaAction, CancellationToken, Task<RemediationResult>> apply = applyImprovement
            ?? (remediation is not null
                ? (a, token) => remediation.ExecuteAsync(a, token)
                : (_, _) => Task.FromResult(new RemediationResult(false, "Remediation service is not available.")));

        CancellationTokenSource cts;
        BenchmarkSettings settings;
        lock (_gate)
        {
            if (Running is not null || Settling is not null || RunningDeveloperAction || ExperimentRunning)
                return new(Settings.Goal, Before, After, [], false, Localization.CoreText.L("Bench.AlreadyRunning"));
            ExperimentRunning = true;
            ExperimentStep = Localization.CoreText.L("Bench.Step1RunningBefore");
            Running = BenchmarkPhase.Before;
            settings = Settings with { TargetDotNetSdkMajor = null, BuildWorkRoot = null };
            _cts = cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        }
        Blocked = null;
        Message = null;
        LastExperiment = null;
        Raise();

        BenchmarkRun? beforeRun = null;
        BenchmarkRun? afterRun = null;
        var outcomes = new List<BenchmarkImprovementOutcome>();
        string? error = null;

        try
        {
            var prog = new Progress<string>(m => { Progress = m; Raise(); });

            // 1. Before benchmark (runs on current SDK/standard drive)
            beforeRun = await runner.RunAsync(BenchmarkPhase.Before, settings, null, prog, cts.Token).ConfigureAwait(false);
            Save(s => s with { Before = beforeRun, After = null, RunBeforeOnStartup = false, RunAfterOnStartup = false });
            WriteEvent(beforeRun);
            if (!beforeRun.Completed || cts.IsCancellationRequested)
            {
                error = Localization.CoreText.L("Bench.StoppedDuringBefore");
                return FinishExperiment(settings.Goal, beforeRun, null, outcomes, false, error);
            }

            // 2. Apply checked improvements + optional existing Dev Drive / mutually exclusive .NET 10/11 SDK target
            var ordered = BenchmarkImprovements.OrderForExecution(selectedImprovements.Where(i => !i.AlreadyApplied));
            var useExistingDevDrive = !string.IsNullOrWhiteSpace(afterBuildWorkRoot);
            var totalActions = ordered.Count
                + (useExistingDevDrive ? 1 : 0)
                + (targetDotNetSdkMajor is 10 or 11 ? 1 : 0);
            lock (_gate)
            {
                Running = null;
                ExperimentStep = Localization.CoreText.L("Bench.Step2Apply", totalActions, totalActions == 1 ? "improvement" : "improvements");
                Progress = ExperimentStep;
            }
            Raise();

            var effectiveAfterBuildWorkRoot = await ApplyImprovementsAndResolveBuildRootAsync(
                ordered, apply, afterBuildWorkRoot, outcomes, cts.Token).ConfigureAwait(false);

            var effectiveAfterSdkMajor = await PrepareTargetDotNetSdkAsync(
                targetDotNetSdkMajor, installedDotNetSdkMajorsOverride, apply,
                "side-by-side…", outcomes, cts.Token).ConfigureAwait(false);

            if (outcomes.Count > 0 && outcomes.All(o => !o.Succeeded))
            {
                Message = Localization.CoreText.L("Bench.StopBeforeAfter");
                return FinishExperiment(settings.Goal, beforeRun, null, outcomes, completed: false, error: Message);
            }

            // 3. After benchmark (pinned to chosen SDK major / Dev Drive when selected)
            lock (_gate)
            {
                Running = BenchmarkPhase.After;
                var parts = new List<string>();
                if (effectiveAfterBuildWorkRoot is not null) parts.Add($"Dev Drive {effectiveAfterBuildWorkRoot}");
                if (effectiveAfterSdkMajor is { } m) parts.Add($".NET {m} SDK");
                ExperimentStep = parts.Count > 0
                    ? Localization.CoreText.L("Bench.Step3RunningAfterOn", string.Join(" + ", parts))
                    : Localization.CoreText.L("Bench.Step3RunningAfter");
                Progress = ExperimentStep;
            }
            Raise();

            var afterSettings = settings with
            {
                TargetDotNetSdkMajor = effectiveAfterSdkMajor,
                BuildWorkRoot = effectiveAfterBuildWorkRoot,
            };
            afterRun = await RunAfterPhaseAsync(afterSettings, prog, cts.Token).ConfigureAwait(false);

            var completed = afterRun.Completed;
            var appliedCount = outcomes.Count(o => o.Succeeded);
            Message = completed
                ? Localization.CoreText.L("Core.Bench.ExperimentComplete", appliedCount, outcomes.Count)
                : "Stopped during After benchmark.";
            return FinishExperiment(settings.Goal, beforeRun, afterRun, outcomes, completed, completed ? null : "Stopped during After benchmark.");
        }
        catch (OperationCanceledException)
        {
            Message = Localization.CoreText.L("Bench.ExperimentCancelled");
            return FinishExperiment(settings.Goal, beforeRun, afterRun, outcomes, false, "Cancelled.");
        }
        finally
        {
            EndExperiment(cts);
        }
    }

    private async Task<string?> ApplyImprovementsAndResolveBuildRootAsync(
        IReadOnlyList<BenchmarkImprovement> ordered,
        Func<AreaAction, CancellationToken, Task<RemediationResult>> apply,
        string? afterBuildWorkRoot,
        List<BenchmarkImprovementOutcome> outcomes,
        CancellationToken ct)
    {
        string? createdDevDriveRoot = null;
        var devDriveFailed = false;
        foreach (var imp in ordered)
        {
            ct.ThrowIfCancellationRequested();
            if (imp.RequiresDevDrive && createdDevDriveRoot is null && imp.Action.Target.Contains(BenchmarkImprovements.NewDevDriveToken, StringComparison.Ordinal))
            {
                var reason = devDriveFailed
                    ? Localization.CoreText.L("Core.Bench.SkippedDevDriveFailed")
                    : Localization.CoreText.L("Core.Bench.SkippedNoDevDrive");
                outcomes.Add(new(imp.Id, imp.Title, Succeeded: false, Skipped: true, reason));
                continue;
            }

            Progress = $"Applying: {imp.Title}…";
            Raise();
            var resolved = BenchmarkImprovements.ResolveAction(imp.Action, createdDevDriveRoot);
            var res = await apply(resolved, ct).ConfigureAwait(false);
            outcomes.Add(new(imp.Id, imp.Title, res.Success, Skipped: false, res.Message));
            if (imp.Action.Kind == RemediationKind.CreatePersistentDevDrive)
            {
                if (res.Success && !string.IsNullOrWhiteSpace(res.CreatedDriveRoot))
                    createdDevDriveRoot = res.CreatedDriveRoot;
                else if (!res.Success)
                    devDriveFailed = true;
            }
        }

        if (!string.IsNullOrWhiteSpace(afterBuildWorkRoot))
        {
            var effectiveRoot = DevDrivePackageCaches.NormalizeDriveRoot(afterBuildWorkRoot);
            outcomes.Add(new("devdrive:use-existing", Localization.CoreText.L("Core.Bench.UseDevDriveAfterTitle", effectiveRoot),
                Succeeded: true, Skipped: false, Localization.CoreText.L("Core.Bench.UseDevDriveAfterDetail", effectiveRoot)));
            return effectiveRoot;
        }

        return !string.IsNullOrWhiteSpace(createdDevDriveRoot)
            ? DevDrivePackageCaches.NormalizeDriveRoot(createdDevDriveRoot)
            : null;
    }

    private async Task<int?> PrepareTargetDotNetSdkAsync(
        int? targetDotNetSdkMajor,
        IReadOnlyList<int>? installedDotNetSdkMajorsOverride,
        Func<AreaAction, CancellationToken, Task<RemediationResult>> apply,
        string installProgressSuffix,
        List<BenchmarkImprovementOutcome> outcomes,
        CancellationToken ct)
    {
        if (targetDotNetSdkMajor is not (10 or 11))
            return null;

        ct.ThrowIfCancellationRequested();
        var installedMajors = installedDotNetSdkMajorsOverride ?? InstalledDotNetSdkMajors;
        var sdkName = targetDotNetSdkMajor == 11 ? ".NET 11 SDK" : ".NET 10 LTS SDK";
        var sdkId = targetDotNetSdkMajor == 11 ? BenchmarkImprovements.InstallDotNet11SdkId : BenchmarkImprovements.InstallDotNet10SdkId;
        if (installedMajors.Contains(targetDotNetSdkMajor.Value))
        {
            outcomes.Add(new(sdkId, $"Run After on {sdkName}", Succeeded: true, Skipped: false, $"Already installed — pinning After pass to {sdkName}."));
            return targetDotNetSdkMajor.Value;
        }

        var pkgId = targetDotNetSdkMajor == 11 ? RemediationService.DotNet11SdkPackageId : RemediationService.DotNet10SdkPackageId;
        Progress = $"Installing {sdkName} {installProgressSuffix}";
        Raise();
        var installAction = new AreaAction(RemediationKind.InstallDotNetSdk, $"Install {sdkName}", pkgId, sdkName);
        var res = await apply(installAction, ct).ConfigureAwait(false);
        outcomes.Add(new(sdkId, Localization.CoreText.L("Core.Bench.InstallRunAfterSdk", sdkName), res.Success, Skipped: false, res.Message));
        if (!res.Success)
            return null;

        try { await RefreshDeveloperEnvironmentAsync(ct).ConfigureAwait(false); }
        catch { }
        return targetDotNetSdkMajor.Value;
    }

    private async Task<BenchmarkRun> RunAfterPhaseAsync(BenchmarkSettings afterSettings, IProgress<string> prog, CancellationToken ct)
    {
        var preferredSpeedometerEngine = Before?.Get(BenchmarkKind.Speedometer)?.RunIdentity?.Engine;
        var afterRun = await runner.RunAsync(BenchmarkPhase.After, afterSettings, Before?.TimeUtc, prog, ct,
            preferredSpeedometerEngine: preferredSpeedometerEngine).ConfigureAwait(false);
        var keepExisting = !afterRun.Completed && After?.Completed == true;
        if (keepExisting)
            Save(s => s with { RunAfterOnStartup = false });
        else if (afterRun.Completed || afterRun.Measurements.Any(m => m.Median is not null))
            Save(s => s with { After = afterRun, RunAfterOnStartup = false });
        else
            Save(s => s with { RunAfterOnStartup = false });
        WriteEvent(afterRun);
        try { PassFinished?.Invoke(afterRun); } catch (Exception ex) { LogWarn("PassFinished handler failed: " + ex.Message); }
        return afterRun;
    }

    private void EndExperiment(CancellationTokenSource cts)
    {
        lock (_gate)
        {
            ExperimentRunning = false;
            ExperimentStep = null;
            Running = null;
            Progress = null;
            if (ReferenceEquals(_cts, cts)) _cts = null;
        }
        cts.Dispose();
        Raise();
    }

    private BenchmarkExperimentResult FinishExperiment(
        string? goal, BenchmarkRun? before, BenchmarkRun? after,
        IReadOnlyList<BenchmarkImprovementOutcome> outcomes, bool completed, string? error)
    {
        var result = new BenchmarkExperimentResult(goal, before, after, outcomes, completed, error);
        LastExperiment = result;
        return result;
    }

    private void WriteEvent(BenchmarkRun run)
    {
        try
        {
            var actor = ServiceActor.From(session);
            var lines = run.Measurements.Select(m =>
            {
                var val = m.Median?.ToString("0.###", System.Globalization.CultureInfo.InvariantCulture) ?? "n/a";
                var tc = m.DeveloperBuild?.FormatToolchainVersion();
                return tc is { Length: > 0 } ? $"  {m.Kind}={val} ({tc})" : $"  {m.Kind}={val}";
            });
            var text = $"Performance benchmark ({run.Phase})\r\nActor: {actor}\r\nCompleted: {(run.Completed ? "yes" : "no")}\r\nOn battery: {run.Conditions.OnBattery?.ToString() ?? "unknown"}\r\nResults:\r\n{string.Join("\r\n", lines)}";
            if (run.Phase == BenchmarkPhase.After && Before is not null) text += "\r\n" + Comparison.OverallText;
            events?.Invoke(LogLevel.Information, text);
        }
        catch (Exception ex) { LogWarn("event write failed: " + ex.Message); }
    }
}
