using RemotePCDiagnostics.Core.Localization;
using RemotePCDiagnostics.Core.Logging;
using RemotePCDiagnostics.Core.Plans;
using RemotePCDiagnostics.Core.Security;

namespace RemotePCDiagnostics.Core;

public enum CheckGroup { Checks, Stress }
public enum RowKind { NotRun, Running, Passed, Warning, Critical, Cancelled, CouldNotRun, Skipped, Blocked }

/// <summary>Row display rules for the Checks &amp; Tests screen.</summary>
public static class CheckRows
{
    public static RowKind KindOf(DiagnosticResult r) => r.Status switch
    {
        DiagnosticStatus.NotRun => RowKind.NotRun,
        DiagnosticStatus.Running => RowKind.Running,
        _ => IsCancelled(r) ? RowKind.Cancelled : ResultEventLogger.Outcome(r) switch
        {
            "OK" => RowKind.Passed, "Warning" => RowKind.Warning, "Critical" => RowKind.Critical,
            "Cancelled" => RowKind.Cancelled, CouldNotRun.OutcomeText => RowKind.CouldNotRun, "Skipped" => RowKind.Skipped, "Blocked" => RowKind.Blocked,
            _ => RowKind.NotRun,
        },
    };

    /// <summary>A finished check that reached no verdict ("Couldn't run", e.g. the chips couldn't be listed): not a hardware problem,
    /// so the Dashboard and the nav badges don't count it as an error or a warning.</summary>
    public static bool IsCouldNotRun(DiagnosticResult r) => KindOf(r) == RowKind.CouldNotRun;

    /// <summary>A check turned off for this PC, or one with nothing to test here ("Not available on this PC", e.g. the cooling test on a
    /// PC that reports no CPU temperature): shown as Skipped, so the Dashboard and the Checks page banners don't list it as a problem.</summary>
    public static bool IsSkipped(DiagnosticResult r) => Checks.CheckEnableRules.IsTurnedOff(r) || KindOf(r) == RowKind.Skipped;

    private static bool IsCancelled(DiagnosticResult r) => ResultEventLogger.IsCancelled(r) || Cancellation.IsCancelled(r);

    /// <summary>The badge words every page shows for a pass, a warning and a failure: Pass, Warning, Fail.</summary>
    public const string OkText = "Pass", CheckText = "Warning", ProblemText = "Fail";

    public static string Text(RowKind k) => k switch
    {
        RowKind.Passed => CoreText.L("Status.Pass"), RowKind.Warning => CoreText.L("Status.Warning"), RowKind.Critical => CoreText.L("Status.Fail"), RowKind.Running => CoreText.L("Status.Running"),
        RowKind.Cancelled => CoreText.L("Status.Cancelled"), RowKind.CouldNotRun => CoreText.L("Status.CouldNotRun"), RowKind.Skipped => CoreText.L("Status.Skipped"), RowKind.Blocked => CoreText.L("Status.Blocked"),
        _ => CoreText.L("Status.NotRun"),
    };

    /// <summary>"Pass (extended run)": the mode the result actually ran in (never the currently selected mode).
    /// The short run is the default, so it adds no suffix ("Pass", not "Pass (short run)").</summary>
    public static string Label(RowKind k, string? runLabel) =>
        runLabel is { Length: > 0 } && runLabel != StressSuite.RunLabel(StressSuiteMode.Short) && k is RowKind.Passed or RowKind.Warning or RowKind.Critical
            ? $"{Text(k)} ({runLabel})" : Text(k);

    /// <summary>Existing chip CSS kind (chip-ok / chip-warn / chip-err / chip-run / chip-na).</summary>
    public static string ChipKind(RowKind k) => k switch
    {
        RowKind.Passed => "ok", RowKind.Warning => "warn", RowKind.Critical => "err", RowKind.Running => "run", _ => "na",
    };

    public static string DotKind(RowKind k) => k switch
    {
        RowKind.Passed => "ok", RowKind.Warning => "warning", RowKind.Critical => "error", RowKind.Running => "running", _ => "neutral",
    };

    /// <summary>Group pills, e.g. [(ok,"5 Pass"), (warn,"1 Warning"), (na,"2 not run")]; zero counts omitted.</summary>
    public static IReadOnlyList<(string Kind, string Text)> Pills(IEnumerable<RowKind> kinds)
    {
        var list = kinds.ToList();
        var culture = SupportedLanguages.ActiveCulture;
        var order = new (RowKind K, string Word)[]
        {
            (RowKind.Running, CoreText.L("Status.RunningWord").ToLower(culture)),
            (RowKind.Passed, CoreText.L("Status.Pass")),
            (RowKind.Warning, CoreText.L("Status.Warning")),
            (RowKind.Critical, CoreText.L("Status.Fail")),
            (RowKind.Cancelled, CoreText.L("Status.Cancelled").ToLower(culture)),
            (RowKind.CouldNotRun, CoreText.L("Status.CouldNotRun").ToLower(culture)),
            (RowKind.Skipped, CoreText.L("Status.Skipped").ToLower(culture)),
            (RowKind.Blocked, CoreText.L("Status.Blocked").ToLower(culture)),
            (RowKind.NotRun, CoreText.L("Status.NotRun").ToLower(culture)),
        };
        return order.Select(o => (o.K, N: list.Count(k => k == o.K))).Where(x => x.N > 0)
            .Select(x => (ChipKind(x.K), $"{x.N} {order.First(o => o.K == x.K).Word}")).ToList();
    }

    public static bool MatchesFilter(RowKind kind, CheckStatusFilter filter) => filter switch
    {
        CheckStatusFilter.Running => kind == RowKind.Running,
        CheckStatusFilter.Passed => kind == RowKind.Passed,
        CheckStatusFilter.Warning => kind == RowKind.Warning,
        CheckStatusFilter.Failed => kind is RowKind.Critical or RowKind.CouldNotRun or RowKind.Blocked,
        _ => true,
    };

    /// <summary>
    /// Clickable status filter pills for the Checks / Stress group header: Running, Pass, Warning, and Fail
    /// (critical / couldn't run / blocked). Uses the same labels as row chips.
    /// </summary>
    public static IReadOnlyList<CheckFilterPill> FilterPills(IEnumerable<RowKind> kinds, CheckStatusFilter? activeFilter = null)
    {
        var list = kinds.ToList();
        var buckets = new (CheckStatusFilter Filter, string ChipKind, string Word)[]
        {
            (CheckStatusFilter.Running, "run", CoreText.L("Status.RunningWord")),
            (CheckStatusFilter.Passed, "ok", CoreText.L("Status.Pass")),
            (CheckStatusFilter.Warning, "warn", CoreText.L("Status.Warning")),
            (CheckStatusFilter.Failed, "err", CoreText.L("Status.Fail")),
        };
        var result = new List<CheckFilterPill>(buckets.Length);
        foreach (var (filter, chipKind, word) in buckets)
        {
            var count = list.Count(k => MatchesFilter(k, filter));
            if (count > 0 || activeFilter == filter)
                result.Add(new(filter, chipKind, $"{count} {word}", count));
        }
        return result;
    }
}

/// <summary>Clickable status filter buckets on the Checks &amp; Tests page.</summary>
public enum CheckStatusFilter { Running, Passed, Warning, Failed }

/// <summary>One clickable status filter pill in the Checks group header.</summary>
public sealed record CheckFilterPill(CheckStatusFilter Filter, string ChipKind, string Text, int Count);

/// <summary>Group run progress for the banner.</summary>
public sealed record GroupRunProgress(CheckGroup Group, int Index, int Total, string Current);

/// <summary>
/// Shared state of the Checks &amp; Tests screen (one instance per app, so the local window and a remote user see the
/// same selection, runs and progress). Runs go through <see cref="DiagnosticsService"/> like every other page.
/// </summary>
public sealed class ChecksScreenState
{
    private readonly DiagnosticsService _diag;
    private readonly object _gate = new();
    private readonly HashSet<string> _selected = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (DiagnosticResult Result, string? RunLabel)> _lastCompleted = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string?> _runLabels = new(StringComparer.OrdinalIgnoreCase);
    private CancellationTokenSource? _cts;
    private readonly List<Workflow.WorkflowCheckItem> _checkItems = [];
    private System.Collections.Immutable.ImmutableArray<Workflow.WorkflowCheckItem> _checkItemsSnapshot = [];

    public IReadOnlyList<Workflow.WorkflowCheckItem> CheckItems { get { lock (_gate) return _checkItemsSnapshot; } }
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

    public IReadOnlyList<Workflow.WorkflowCheckItem> LiveCheckItems(ResultStore store)
    {
        lock (_gate)
        {
            if (RunningGroup == CheckGroup.Checks && _checkItems.Count > 0)
                return _checkItemsSnapshot;
        }
        return ChecksModules.Select(m =>
        {
            var r = store.Get(m.Name);
            var cp = r.Status == DiagnosticStatus.Running ? _diag.GetProgress(m.Name) : null;
            var msg = r.Status switch
            {
                DiagnosticStatus.NotRun => CoreText.L("Workflow.Waiting"),
                DiagnosticStatus.Running => !string.IsNullOrWhiteSpace(r.Message) ? r.Message : CoreText.L("Status.Running"),
                _ => r.Message
            };
            return new Workflow.WorkflowCheckItem(m.Name, m.DisplayName, r.Status, msg, cp?.Step ?? 0, cp?.Total ?? 0);
        }).ToList();
    }

    private void UpdateCheckItem(string id, Func<Workflow.WorkflowCheckItem, Workflow.WorkflowCheckItem> change)
    {
        lock (_gate)
        {
            var idx = _checkItems.FindIndex(x => string.Equals(x.Id, id, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0)
            {
                _checkItems[idx] = change(_checkItems[idx]);
                _checkItemsSnapshot = [.. _checkItems];
            }
        }
    }

    public event Action? Changed;

    private readonly ResultStore _store;
    private readonly Preferences.PreferencesService? _prefs;

    private readonly Optimizations.MemorySuggestionService? _memory;

    public ChecksScreenState(DiagnosticsService diag, ResultStore store, Preferences.PreferencesService? prefs = null, Optimizations.MemorySuggestionService? memory = null)
    {
        _diag = diag;
        _store = store;
        _memory = memory;
        _prefs = prefs;
        var saved = prefs?.Current;
        // Modules that aren't in the shop's test list (a plugin's check or stress test) keep a selection of their own, for this run only.
        foreach (var m in ChecksModules.Where(m => m.IncludeInRunAll)) _selected.Add(m.Name);
        foreach (var m in StressModules.Where(m => !IsSeparateStep(m))) _selected.Add(m.Name);
        if (saved?.ChecksCollapsed is { } cc) _collapsedChecks = cc;
        if (saved?.StressCollapsed is { } sc) _collapsedStress = sc;
        store.Changed += (_, r) => OnResult(r);
        foreach (var r in store.Snapshot.Values) OnResult(r);
    }

    public IReadOnlyList<IDiagnosticModule> ChecksModules => GetChecksModules();

    /// <remarks>A module the catalog puts on a page of its own (Interactive tests) is never listed here, even when the
    /// module itself still answers IncludeInRunAll true through <see cref="IDiagnosticModule"/>.
    /// With no Agent running (<see cref="NoAgentRunning"/>: none installed, or a stopped one) the checks that need one (DISM, SFC, the security audit) aren't
    /// listed either: they can't run. The Dashboard says when an installed Agent is stopped, and starts it.</remarks>
    private IReadOnlyList<IDiagnosticModule> GetChecksModules()
    {
        var noAgent = NoAgentRunning?.Invoke() == true;
        return _diag.Modules.Where(m => _diag.Catalog.Get(m.Id) is var d
            && OnChecksPage(m, d)
            && !(noAgent && d?.RequiresAgent == true)
            && PlanAccessFor(m, d) == PlanAccess.Unlocked)
            .OrderBy(m => m.DisplayName, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
    }

    private static bool OnChecksPage(IDiagnosticModule m, ModuleDescriptor? d) =>
        string.Equals(d?.Page, ChecksRoute, StringComparison.OrdinalIgnoreCase) || (m.IncludeInRunAll && d?.Page is null);

    /// <summary>
    /// The plan this PC is on (<see cref="PlanEntitlements"/>). Checks and tests the plan doesn't include are never listed or run;
    /// the Checks page shows the locked ones (<see cref="LockedChecks"/>) instead. Null (tests, hosts with no plans): everything unlocked.
    /// </summary>
    public PlanEntitlements? Plans { get; init; }

    private PlanAccess PlanAccessFor(IDiagnosticModule m, ModuleDescriptor? d) =>
        Plans?.AccessForModule(d, m.Name) ?? PlanAccess.Unlocked;

    /// <summary>
    /// Checks a higher plan includes, for the Checks page to show with a lock and an offer of the $9 plan (never run, never in Run all).
    /// Checks only the tech plans include aren't here: the Store app leaves them out.
    /// </summary>
    public IReadOnlyList<IDiagnosticModule> LockedChecks => Plans is null ? [] : _diag.Modules
        .Where(m => _diag.Catalog.Get(m.Id) is var d && OnChecksPage(m, d) && PlanAccessFor(m, d) == PlanAccess.Locked)
        .OrderBy(m => m.DisplayName, StringComparer.CurrentCultureIgnoreCase)
        .ToList();

    private static readonly HashSet<string> ExcludedFromStress = new(StringComparer.OrdinalIgnoreCase)
    {
        ModuleSlugs.Webcam,
        ModuleSlugs.MicToSpeaker,
        ModuleSlugs.SpeakerToMic
    };

    /// <summary>Stress tests page: automated hardware stress tests in suite order, then automated on-demand scans (e.g. NPU, DISM, SFC).
    /// Interactive media tests (audio, webcam) are on the interactive tests page.</summary>
    /// <remarks>Built from the catalog: stress tests in suite order, then on-demand tests by group and order.</remarks>
    public IReadOnlyList<IDiagnosticModule> StressModules => GetStressModules();

    /// <summary>
    /// True while the Agent can do admin work. False hides the DISM and SFC scans: they only run with administrator rights, so without an
    /// Agent (the Store app with none installed) the page lists fewer tests instead of ones that can't run. Null (tests) lists them all.
    /// </summary>
    public Func<bool>? HasAgent { get; init; }

    /// <summary>True when no Agent is running on this PC (<see cref="Session.IElevationContext.AgentReady"/> is false). Null (tests): false.</summary>
    public Func<bool>? NoAgentRunning { get; init; }

    private IReadOnlyList<IDiagnosticModule> GetStressModules()
    {
        var order = _diag.StressOrder.ToList();
        var noAgent = HasAgent?.Invoke() == false;
        var listed = _diag.Modules.Select(m => (Module: m, Descriptor: _diag.Catalog.Get(m.Id)))
            .Where(x => x.Descriptor is { OnStressPage: true } && !ExcludedFromStress.Contains(x.Module.Name)
                        && !(noAgent && x.Descriptor.RequiresAgent)
                        && PlanAccessFor(x.Module, x.Descriptor) == PlanAccess.Unlocked).ToList();
        var stress = listed.Where(x => x.Descriptor!.Kind == ModuleKind.StressTest)
            .OrderBy(x => order.FindIndex(n => string.Equals(n, x.Module.Name, StringComparison.OrdinalIgnoreCase)) is var i and >= 0 ? i : int.MaxValue)
            .ThenBy(x => ModuleGroups.Rank(x.Descriptor!.Group)).ThenBy(x => x.Descriptor!.Order);
        var onDemand = listed.Where(x => x.Descriptor!.Kind == ModuleKind.OnDemand)
            .OrderBy(x => ModuleGroups.Rank(x.Descriptor!.Group)).ThenBy(x => x.Descriptor!.Order);
        return stress.Concat(onDemand).Select(x => x.Module).ToList();
    }

    /// <summary>On-demand tests (e.g. NPU, SFC/DISM): listed with the stress tests but never part of the stress run,
    /// and not ticked by default.</summary>
    public static bool IsSeparateStep(IDiagnosticModule m) => m is not IStressSuiteModule && !m.IncludeInRunAll;

    public IReadOnlyList<IDiagnosticModule> Modules(CheckGroup g) => g == CheckGroup.Checks ? ChecksModules : StressModules;

    public const string ChecksRoute = "checks", StressRoute = "stress", InteractiveRoute = "interactive";

    /// <summary>Which list a page address shows: "stress" (any case, with or without query/fragment/trailing slash) is Stress tests,
    /// anything else (e.g. "checks") is Checks.</summary>
    public static CheckGroup GroupForPath(string? baseRelativePath) =>
        (baseRelativePath ?? "").Split('?', '#')[0].Trim('/').Equals(StressRoute, StringComparison.OrdinalIgnoreCase) ? CheckGroup.Stress : CheckGroup.Checks;

    /// <summary>Which page shows <paramref name="module"/>: "interactive", "stress" or "checks" (also for anything else).</summary>
    public string PageFor(string module) =>
        _diag.Catalog.Find(module)?.Page is { } page ? page
        : StressModules.Any(m => string.Equals(m.Name, module, StringComparison.OrdinalIgnoreCase)) ? StressRoute : ChecksRoute;

    /// <summary>The group (page) a module belongs to, or null for modules on neither page.</summary>
    public CheckGroup? GroupOf(string module) =>
        ChecksModules.Any(m => string.Equals(m.Name, module, StringComparison.OrdinalIgnoreCase)) ? CheckGroup.Checks
        : StressModules.Any(m => string.Equals(m.Name, module, StringComparison.OrdinalIgnoreCase)) ? CheckGroup.Stress : null;

    private readonly Dictionary<CheckGroup, string> _selectedByGroup = [];
    private readonly HashSet<CheckGroup> _clearedGroups = [];

    private bool HasAnyResult(CheckGroup g) =>
        Modules(g).Any(m => _store.Get(m.Name).Status != DiagnosticStatus.NotRun);

    /// <summary>The selected test on one page (each page remembers its own), or null when cleared / nothing is selected and no results exist.</summary>
    public IDiagnosticModule? SelectedIn(CheckGroup g)
    {
        var mods = Modules(g);
        string? name;
        bool cleared;
        lock (_gate)
        {
            name = _selectedByGroup.GetValueOrDefault(g);
            cleared = _clearedGroups.Contains(g);
        }
        if (name is not null && mods.FirstOrDefault(m => string.Equals(m.Name, name, StringComparison.OrdinalIgnoreCase)) is { } explicitMod)
            return explicitMod;
        if (cleared) return null;
        if (SelectedCount(g) == 0 && !HasAnyResult(g)) return null;
        return mods.FirstOrDefault(m => IsSelected(m.Name)) ?? mods.FirstOrDefault();
    }

    private bool _collapsedChecks = true, _collapsedStress = true;
    public bool CollapsedChecks { get => _collapsedChecks; set { _collapsedChecks = value; _prefs?.Update(p => p with { ChecksCollapsed = value }); } }
    public bool CollapsedStress { get => _collapsedStress; set { _collapsedStress = value; _prefs?.Update(p => p with { StressCollapsed = value }); } }
    public bool IsCollapsed(CheckGroup g) => g == CheckGroup.Checks ? CollapsedChecks : CollapsedStress;
    public void ToggleCollapsed(CheckGroup g)
    {
        if (g == CheckGroup.Checks)
        {
            CollapsedChecks = !CollapsedChecks;
        }
        else
        {
            CollapsedStress = !CollapsedStress;
        }
        Raise();
    }
    public void SetAllCollapsed(bool collapsed) { CollapsedChecks = CollapsedStress = collapsed; Raise(); }

    private StressSuiteMode _mode = StressSuiteMode.Short;

    /// <summary>Short or Extended stress tests: the length the PC's preset sets (<see cref="Tests"/>), changed here for this PC.</summary>
    public StressSuiteMode Mode
    {
        get => _tests is { } t ? (t.Settings.StressLength == TestPlan.StressLength.Extended ? StressSuiteMode.Extended : StressSuiteMode.Short) : _mode;
        set
        {
            _mode = value;
            _tests?.SetStressLength(value == StressSuiteMode.Extended ? TestPlan.StressLength.Extended : TestPlan.StressLength.Short);
        }
    }

    private Checks.TestSettingsService? _tests;

    /// <summary>
    /// The PC's ticked tests. A row's tick on Checks and Stress tests is the test's tick in the shop's test list for this PC: ticking it
    /// here changes this PC's tests (the picker then shows the PC differs from its preset). Null (tests): a selection of the page's own.
    /// </summary>
    public Checks.TestSettingsService? Tests
    {
        get => _tests;
        init
        {
            _tests = value;
            if (value is not null) value.Changed += Raise;
        }
    }

    private bool InPlan(string module) => _tests is not null && TestPlan.TestCatalog.ForModule(module) is not null;

    private bool Selected(string module) =>
        _tests?.IsTicked(module) is { } ticked ? ticked : _selected.Contains(module);

    /// <summary>Changes the ticks: tests in the shop's list change this PC's tests (one save), others change the page's own selection.</summary>
    private void ApplySelection(IReadOnlyDictionary<string, bool> byModule)
    {
        var tests = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        lock (_gate)
        {
            foreach (var (module, on) in byModule)
            {
                if (InPlan(module)) tests[TestPlan.TestCatalog.ForModule(module)!.Id] = on;
                else if (on) _selected.Add(module);
                else _selected.Remove(module);
            }
        }
        if (tests.Count > 0) _tests!.Update(s => s.WithTests(tests));
    }
    private string? _selectedModule;
    public string? SelectedModule
    {
        get => _selectedModule;
        set
        {
            _selectedModule = value;
            if (value is not null && GroupOf(value) is { } g)
            {
                lock (_gate)
                {
                    _selectedByGroup[g] = value;
                    _clearedGroups.Remove(g);
                }
            }
        }
    }

    /// <summary>Selects <paramref name="module"/> and expands the group containing it so the row is visible in the left pane.</summary>
    public void FocusModule(string module)
    {
        SelectedModule = module;
        if (ChecksModules.Any(m => string.Equals(m.Name, module, StringComparison.OrdinalIgnoreCase)))
            CollapsedChecks = false;
        else if (StressModules.Any(m => string.Equals(m.Name, module, StringComparison.OrdinalIgnoreCase)))
            CollapsedStress = false;
        Raise();
    }

    private CheckGroup? _openFocused;

    /// <summary>Opens <paramref name="module"/> focused, as a Dashboard link does: selects it, and the next time its page draws the list is
    /// tucked to the left so the test's details get the width. Opening the page any other way keeps the list open.</summary>
    public void OpenFocused(string module)
    {
        SelectedModule = module;
        _openFocused = GroupOf(module);
    }

    /// <summary>True once after <see cref="OpenFocused"/> for a test on page <paramref name="g"/>: the page tucks its list.</summary>
    public bool TakeOpenFocused(CheckGroup g)
    {
        if (_openFocused != g) return false;
        _openFocused = null;
        return true;
    }

    public bool IsSelected(string module) { lock (_gate) return Selected(module); }
    public void SetSelected(string module, bool on)
    {
        var group = GroupOf(module);
        var currentShown = !on && group is { } g ? SelectedIn(g)?.Name : null;
        ApplySelection(new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase) { [module] = on });
        lock (_gate)
        {
            if (on)
            {
                if (group is { } gOn) _clearedGroups.Remove(gOn);
            }
            else
            {
                if (group is { } gOff && string.Equals(currentShown, module, StringComparison.OrdinalIgnoreCase))
                {
                    _selectedByGroup.Remove(gOff);
                    _clearedGroups.Add(gOff);
                    if (string.Equals(_selectedModule, module, StringComparison.OrdinalIgnoreCase)) _selectedModule = null;
                }
            }
        }
        Raise();
    }

    public int SelectedCount(CheckGroup g) { var mods = Modules(g); lock (_gate) return mods.Count(m => Selected(m.Name)); }

    /// <summary>True = all, false = none, null = some (tri-state select-all).</summary>
    public bool? AllSelected(CheckGroup g)
    {
        var n = SelectedCount(g); var total = Modules(g).Count;
        return n == 0 ? false : n == total ? true : null;
    }

    public void SelectAll(CheckGroup g, bool on)
    {
        var mods = Modules(g);
        ApplySelection(mods.ToDictionary(m => m.Name, _ => on, StringComparer.OrdinalIgnoreCase));
        lock (_gate)
        {
            if (on)
            {
                _clearedGroups.Remove(g);
            }
            else
            {
                _selectedByGroup.Remove(g);
                _clearedGroups.Add(g);
                if (_selectedModule is not null && mods.Any(m => string.Equals(m.Name, _selectedModule, StringComparison.OrdinalIgnoreCase)))
                    _selectedModule = null;
            }
        }
        Raise();
    }

    /// <summary>Changes selection for only the named modules in a group, leaving filtered-out selections untouched.</summary>
    public void SelectModules(CheckGroup g, IReadOnlyCollection<string> modules, bool on)
    {
        var ids = modules.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var groupModules = Modules(g);
        var selectedModules = groupModules.Where(m => ids.Contains(m.Name)).ToList();
        if (selectedModules.Count == 0) return;
        ApplySelection(selectedModules.ToDictionary(m => m.Name, _ => on, StringComparer.OrdinalIgnoreCase));
        lock (_gate)
        {
            if (on)
            {
                _clearedGroups.Remove(g);
            }
            else if (!groupModules.Any(m => Selected(m.Name)))
            {
                _selectedByGroup.Remove(g);
                _clearedGroups.Add(g);
                if (_selectedModule is not null && groupModules.Any(m => string.Equals(m.Name, _selectedModule, StringComparison.OrdinalIgnoreCase)))
                    _selectedModule = null;
            }
        }
        Raise();
    }

    public CheckGroup? RunningGroup { get; private set; }

    /// <summary>The length the running stress tests use (a run asked for by Admin may differ from the PC's <see cref="Mode"/>); null when none run.</summary>
    public StressSuiteMode? RunningStressMode { get; private set; }
    public GroupRunProgress? Progress { get; private set; }
    public bool IsBusy => RunningGroup is not null;
    /// <summary>True while the running group run is Run all (every check), false for a run of the ticked checks or tests.</summary>
    public bool IsRunAll { get; private set; }
    private List<string> _runSteps = [];

    /// <summary>
    /// The steps of the running group run that have not started yet, by module name, in run order. Empty when nothing is running.
    /// On Checks the memory and storage scans that follow the checks are steps too (MemoryScan, StorageScan).
    /// </summary>
    public IReadOnlyList<string> RemainingSteps()
    {
        lock (_gate)
        {
            if (RunningGroup is null)
                return [];
            if (RunningGroup == CheckGroup.Checks)
                return _checkItems.Where(item => item.Status == DiagnosticStatus.NotRun).Select(item => item.Id).ToList();
            return _runSteps.Skip(Progress?.Index ?? 0).ToList();
        }
    }
    /// <summary>Outcome line of the last group run (stress suite summary with skipped/stopping tests, or an error that kept a
    /// test from running), shown on the page instead of being swallowed. Null until a run reports something.</summary>
    public string? LastRunNote { get; private set; }
    /// <summary>Last stress suite result from a group run.</summary>
    public StressSuiteResult? LastSuiteResult { get; private set; }

    /// <summary>The mode label ("short run"/"extended run") the module's current result ran in, if it came from a stress run.</summary>
    public string? RunLabel(string module) { lock (_gate) return _runLabels.GetValueOrDefault(module); }

    /// <summary>Latest finished, non-cancelled result this session (so a cancelled run never hides the previous result).</summary>
    public (DiagnosticResult Result, string? RunLabel)? LastCompleted(string module) { lock (_gate) return _lastCompleted.TryGetValue(module, out var v) ? v : null; }

    private void OnResult(DiagnosticResult r)
    {
        var kind = CheckRows.KindOf(r);
        lock (_gate)
        {
            if (kind is RowKind.NotRun or RowKind.Running) { if (kind == RowKind.Running) _runLabels.Remove(r.ModuleName); }
            else
            {
                var label = _diag.CurrentSuiteLabel;
                _runLabels[r.ModuleName] = label;
                if (kind != RowKind.Cancelled) _lastCompleted[r.ModuleName] = (r, label);
            }
        }
        Raise();
    }

    /// <summary>Runs the selected modules of a group: checks up to <see cref="MaxConcurrentChecks"/> at once (dependencies first), stress
    /// tests one after another. Stress tests use the stress suite (mode, overheat/error stop);
    /// the audio, webcam and NPU tests run on their own afterwards when ticked. No-op when anything is already running.</summary>
    public Task RunAllChecksAsync() => RunGroupAsync(CheckGroup.Checks, allModules: true);

    /// <param name="only">Run exactly these modules this time (Admin's run_checks / start_stress_tests), without changing the PC's ticks.</param>
    /// <param name="mode">The stress length for this run only; null uses the PC's (<see cref="Mode"/>).</param>
    public Task RunGroupAsync(CheckGroup g, bool allModules = false, IReadOnlyCollection<string>? only = null, StressSuiteMode? mode = null)
    {
        TryStartGroup(g, out var run, allModules, only, mode);
        return run;
    }

    /// <summary><see cref="RunGroupAsync"/> that says whether it started. False: another run was going (or came first), or there was nothing
    /// to run; <paramref name="run"/> is then already complete.</summary>
    public bool TryStartGroup(CheckGroup g, out Task run, bool allModules = false, IReadOnlyCollection<string>? only = null, StressSuiteMode? mode = null)
    {
        run = Task.CompletedTask;
        var runMode = mode ?? Mode;
        CancellationTokenSource cts;
        List<IDiagnosticModule> selected;
        lock (_gate)
        {
            if (RunningGroup is not null || _diag.IsStressSuiteRunning || (g == CheckGroup.Stress && _diag.IsAnyStressRunning)) return false;
            selected = (allModules ? Modules(g).Where(m => g != CheckGroup.Checks || m.IncludeInRunAll)
                : only is not null ? Modules(g).Where(m => only.Contains(m.Name, StringComparer.OrdinalIgnoreCase))
                : Modules(g).Where(m => Selected(m.Name))).ToList();
            if (selected.Count == 0) return false;
            if (g == CheckGroup.Checks)
            {
                _checkItems.Clear();
                foreach (var m in selected) _checkItems.Add(new(m.Name, m.DisplayName, DiagnosticStatus.NotRun, CoreText.L("Workflow.Waiting")));
                // Memory and storage cleanup scans only follow a full Run all, not an explicit subset of selected checks.
                if (allModules && _memory is not null)
                {
                    _checkItems.Add(new("MemoryScan", CoreText.L("Checks.MemoryStartupApps"), DiagnosticStatus.NotRun, CoreText.L("Workflow.Waiting"), 0, 5));
                    _checkItems.Add(new("StorageScan", CoreText.L("Checks.StorageCachesLeftovers"), DiagnosticStatus.NotRun, CoreText.L("Workflow.Waiting"), 0, Storage.StorageCleanupCatalog.All.Count + 3));
                }
                _checkItemsSnapshot = [.. _checkItems];
            }
            RunningGroup = g;
            RunningStressMode = g == CheckGroup.Stress ? runMode : null;
            IsRunAll = allModules;
            // Stress runs the suite's tests first and then the separate steps (audio, webcam, NPU), so the steps follow that order.
            _runSteps = g == CheckGroup.Checks ? selected.Select(m => m.Name).ToList()
                : selected.Where(m => !IsSeparateStep(m)).Concat(selected.Where(IsSeparateStep)).Select(m => m.Name).ToList();
            if (g == CheckGroup.Checks) CollapsedChecks = false; else CollapsedStress = false;
            _cts = cts = new CancellationTokenSource();
            LastRunNote = null;
        }
        run = RunStartedGroupAsync(g, selected, allModules, runMode, cts);
        return true;
    }

    private async Task RunStartedGroupAsync(CheckGroup g, List<IDiagnosticModule> selected, bool allModules, StressSuiteMode runMode, CancellationTokenSource cts)
    {
        using var list = _diag.HoldTestList();
        Raise();
        var errors = new List<string>();
        void Failed(IDiagnosticModule m, Exception ex)
        {
            if (ex is OperationCanceledException && cts.IsCancellationRequested) return;
            lock (_gate) errors.Add(CoreText.L("Checks.ModuleFailed", m.DisplayName, ex.Message));
        }
        try
        {
            if (g == CheckGroup.Checks)
            {
                var running = new List<IDiagnosticModule>();
                var startedCount = 0;
                void Started(IDiagnosticModule mod)
                {
                    UpdateCheckItem(mod.Name, item => item with { Status = DiagnosticStatus.Running, Message = CoreText.L("Status.Running") });
                    lock (_gate) { running.Add(mod); startedCount++; }
                    ShowRunning(g, selected.Count, running, startedCount, mod);
                }
                IProgress<string> ProgressFor(IDiagnosticModule mod) => CheckProgressExtensions.Create(cp =>
                {
                    UpdateCheckItem(mod.Name, item => item with { Status = DiagnosticStatus.Running, Message = cp.Message, Step = cp.Step, Total = cp.Total });
                    Raise();
                });
                async Task RunBatchAsync(IReadOnlyList<IDiagnosticModule> batch, int limit)
                {
                    if (batch.Count == 0 || cts.IsCancellationRequested) return;
                    var runs = _diag.StartChecks(batch, limit, Started, ProgressFor, cts.Token);
                    await Task.WhenAll(batch.Select(async mod =>
                    {
                        try
                        {
                            var r = await runs[mod.Name].ConfigureAwait(false);
                            UpdateCheckItem(mod.Name, item => item with { Status = r.Status, Message = r.Message, Step = item.Total > 0 ? item.Total : 1, Total = item.Total > 0 ? item.Total : 1 });
                        }
                        catch (Exception ex) { Failed(mod, ex); }
                        finally
                        {
                            bool wasRunning;
                            lock (_gate) wasRunning = running.Remove(mod);
                            if (wasRunning && !cts.IsCancellationRequested) ShowRunning(g, selected.Count, running, startedCount, null);
                        }
                    })).ConfigureAwait(false);
                }
                // Hardware inventory first, on its own, so the Dashboard's hardware cards fill in right away; then the rest side by side.
                var first = selected.Where(IsRunFirst).ToList();
                await RunBatchAsync(first, 1).ConfigureAwait(false);
                await RunBatchAsync(selected.Where(m => !IsRunFirst(m)).ToList(), MaxConcurrentChecks).ConfigureAwait(false);
                if (allModules && selected.Count > 0 && !cts.IsCancellationRequested)
                    await RunMemoryAndStorageScansAsync(cts.Token, errors).ConfigureAwait(false);
            }
            else
            {
                var stress = selected.Where(m => !IsSeparateStep(m)).Select(m => m.Name).ToList();
                var separate = selected.Where(IsSeparateStep).ToList();
                var total = stress.Count + separate.Count;
                if (stress.Count > 0)
                {
                    var p = new InlineProgress(sp =>
                    {
                        if (sp.Finished || sp.Index == 0) return;
                        var mod = _diag.Modules.FirstOrDefault(m => string.Equals(m.Name, sp.Steps[sp.Index - 1].ModuleName, StringComparison.OrdinalIgnoreCase));
                        if (mod is not null) SetProgress(g, sp.Index, total, mod);
                    });
                    try
                    {
                        var res = await _diag.RunStressSuiteAsync(runMode, p, cts.Token, stress, runQuickChecks: false).ConfigureAwait(false);
                        lock (_gate) { LastSuiteResult = res; errors.Insert(0, res.Message); }
                        // Cancelled from anywhere (this page's Stop, the Dashboard's Cancel, the test's own Stop button): the
                        // whole run stops, so the separate steps ticked after the stress tests are not started.
                        if (res.Outcome == StressSuiteOutcome.Cancelled) await cts.CancelAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (!(ex is OperationCanceledException && cts.IsCancellationRequested))
                    {
                        lock (_gate) errors.Insert(0, CoreText.L("Checks.StressFailed", ex.Message));
                    }
                    catch (OperationCanceledException) { }
                }
                for (var i = 0; i < separate.Count && !cts.IsCancellationRequested; i++)
                {
                    SetProgress(g, stress.Count + i + 1, total, separate[i]);
                    var npuMod = g == CheckGroup.Stress ? separate[i] as Npu.INpuTestModule : null;
                    var prevNpuDuration = npuMod?.Settings.Duration ?? TimeSpan.Zero;
                    if (npuMod is not null)
                        npuMod.Settings.Duration = StressSuite.PerTestDuration(runMode);
                    var selfTestMod = g == CheckGroup.Stress ? separate[i] as Storage.DriveSelfTestModule : null;
                    var prevSelfTestDisks = selfTestMod?.Disks;
                    if (selfTestMod is not null)
                        selfTestMod.Disks = null; // batch runs always stick to internal drives
                    try
                    {
                        if (separate[i] is IStressLengthFollower follower) follower.ApplyStressMode(runMode);
                        var r = await _diag.RunAsync(separate[i].Name, null, cts.Token).ConfigureAwait(false);
                        var kind = CheckRows.KindOf(r);
                        if (npuMod is not null)
                        {
                            var suiteLabel = StressSuite.RunLabel(runMode);
                            lock (_gate)
                            {
                                _runLabels[separate[i].Name] = suiteLabel;
                                if (kind != RowKind.Cancelled) _lastCompleted[separate[i].Name] = (r, suiteLabel);
                            }
                            Raise();
                        }
                        if (kind == RowKind.Cancelled) await cts.CancelAsync().ConfigureAwait(false); // stopped from its own page: the rest are not started
                    }
                    catch (Exception ex) { Failed(separate[i], ex); }
                    finally
                    {
                        if (npuMod is not null)
                            npuMod.Settings.Duration = prevNpuDuration;
                        if (selfTestMod is not null)
                            selfTestMod.Disks = prevSelfTestDisks;
                    }
                }
            }
        }
        finally
        {
            lock (_gate) { RunningGroup = null; RunningStressMode = null; Progress = null; IsRunAll = false; _runSteps = []; _cts = null; if (g == CheckGroup.Checks) { _checkItems.Clear(); _checkItemsSnapshot = []; } LastRunNote = errors.Count == 0 ? null : string.Join(" ", errors); }
            cts.Dispose();
            Raise();
        }
    }

    /// <summary>Stops the running group (current test is cancelled; remaining ones are not started).</summary>
    private async Task RunMemoryAndStorageScansAsync(CancellationToken ct, List<string> errors)
    {
        if (_memory is null || ct.IsCancellationRequested) return;
        try
        {
            UpdateCheckItem("MemoryScan", item => item with { Status = DiagnosticStatus.Running, Message = CoreText.L("Workflow.LookingForMemory"), Step = 1, Total = 5 });
            Raise();
            var memProgress = CheckProgressExtensions.Create(cp =>
            {
                UpdateCheckItem("MemoryScan", item => item with { Status = DiagnosticStatus.Running, Message = cp.Message, Step = cp.Step > 0 ? cp.Step : item.Step, Total = cp.Total > 0 ? cp.Total : item.Total });
                Raise();
            });
            if (_memory.Snapshot is null || _memory.ScanError is not null)
                await _memory.ScanAsync(ct, memProgress).ConfigureAwait(false);
            var memCount = _memory.Suggestions.Count;
            var memMsg = memCount == 0 ? CoreText.L("Workflow.NoMemoryIssues") : CoreText.L("Workflow.MemorySuggestions", memCount);
            UpdateCheckItem("MemoryScan", item => item with { Status = memCount > 0 ? DiagnosticStatus.Warning : DiagnosticStatus.Ok, Message = memMsg, Step = item.Total, Total = item.Total });
            Raise();

            if (!ct.IsCancellationRequested)
            {
                var storageTotal = Storage.StorageCleanupCatalog.All.Count + 3;
                UpdateCheckItem("StorageScan", item => item with { Status = DiagnosticStatus.Running, Message = CoreText.L("Workflow.MeasuringStorage"), Step = 1, Total = storageTotal });
                Raise();
                var storageProgress = CheckProgressExtensions.Create(cp =>
                {
                    UpdateCheckItem("StorageScan", item => item with { Status = DiagnosticStatus.Running, Message = cp.Message, Step = cp.Step > 0 ? cp.Step : item.Step, Total = cp.Total > 0 ? cp.Total : item.Total });
                    Raise();
                });
                if (!_memory.StorageScanned || _memory.StorageError is not null)
                    await _memory.ScanStorageAsync(refresh: true, ct, storageProgress).ConfigureAwait(false);
                var stCount = _memory.StorageSuggestions.Count;
                var stMsg = stCount == 0 ? CoreText.L("Workflow.NothingToClean") : CoreText.L("Workflow.CleanupItems", stCount);
                UpdateCheckItem("StorageScan", item => item with { Status = stCount > 0 ? DiagnosticStatus.Warning : DiagnosticStatus.Ok, Message = stMsg, Step = item.Total, Total = item.Total });
                Raise();
            }
        }
        catch (Exception ex) when (!(ex is OperationCanceledException && ct.IsCancellationRequested))
        {
            lock (_gate) errors.Add(CoreText.L("Checks.MemoryStorageFailed", ex.Message));
        }
    }

    private readonly List<CancellationTokenSource> _singleRuns = [];

    public void Stop()
    {
        CancellationTokenSource? c;
        List<CancellationTokenSource> singles;
        lock (_gate)
        {
            c = _cts;
            singles = [.. _singleRuns];
        }
        try { c?.Cancel(); } catch (ObjectDisposedException) { }
        foreach (var s in singles) { try { s.Cancel(); } catch (ObjectDisposedException) { } }
        try { _diag.CancelStressSuite(); } catch { }
        foreach (var m in _diag.Modules.OfType<IStressSuiteModule>()) { try { m.Stop(); } catch { } }
        foreach (var s in _diag.Modules.OfType<Areas.ICancellableScan>()) { try { s.Cancel(); } catch { } }
        foreach (var a in _diag.Modules.OfType<Audio.IAudioTestModule>()) { try { a.Cancel(); } catch { } }
        foreach (var w in _diag.Modules.OfType<Webcam.IWebcamTestModule>()) { try { w.Cancel(); } catch { } }
        foreach (var n in _diag.Modules.OfType<Npu.INpuTestModule>()) { try { n.Cancel(); } catch { } }
    }

    /// <summary>
    /// "Run just this" is allowed when this module is not already running, no stress suite is running, and the other Windows
    /// integrity scan is not running. A checks-group run that is only long scans (large files, duplicate files, DISM, SFC,
    /// or the memory and storage scans that follow Run all) does not block a quick check.
    /// </summary>
    public bool CanRunSingle(IDiagnosticModule m)
    {
        if (_diag.IsStressSuiteRunning || _diag.IsRunning(m.Name) || (m is IStressSuiteModule && _diag.IsAnyStressRunning))
            return false;
        if (BlockingIntegrityScan(m) is not null)
            return false;
        if (RunningGroup is null)
            return true;
        // Stress-group runs and a second long scan stay exclusive. A quick check may run beside long scans only.
        if (RunningGroup != CheckGroup.Checks || IsLongScan(m))
            return false;
        var running = _diag.RunningModules;
        var followUp = MemoryOrStorageScanRunning();
        var busy = running.Count + (followUp ? 1 : 0);
        if (busy == 0 || busy >= MaxConcurrentChecks)
            return false;
        return running.All(r => IsLongScanName(r.ModuleName));
    }

    private bool MemoryOrStorageScanRunning()
    {
        lock (_gate)
            return _checkItems.Any(item => item.Id is "MemoryScan" or "StorageScan" && item.Status == DiagnosticStatus.Running);
    }

    private static bool IsLongScan(IDiagnosticModule m) => m is Areas.ICancellableScan;

    private bool IsLongScanName(string name) =>
        _diag.Modules.FirstOrDefault(m => string.Equals(m.Name, name, StringComparison.OrdinalIgnoreCase)) is Areas.ICancellableScan;

    /// <summary>
    /// For a Windows integrity scan: another scan while it runs (from this page, the service workflow or an agent), else null.
    /// Both use the Windows servicing stack, so run together one of them ends without a result.
    /// </summary>
    public IDiagnosticModule? BlockingIntegrityScan(IDiagnosticModule m) => m is Areas.IWindowsIntegrityScanModule
        ? _diag.Modules.FirstOrDefault(other => other is Areas.IWindowsIntegrityScanModule && other.Name != m.Name && _diag.IsRunning(other.Name))
        : null;

    /// <summary>Tooltip on a disabled "Run just this", whatever the reason (a group run, a stress test, the other integrity scan).</summary>
    public static string UnavailableTooltip => CoreText.L("Checks.UnavailableTooltip");

    private readonly Dictionary<string, string?> _selectedInstances = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The hardware instance key currently selected on the Stress tests page for <paramref name="moduleName"/>, or null for the default first device.</summary>
    public string? SelectedInstance(string moduleName)
    {
        lock (_gate) return _selectedInstances.GetValueOrDefault(moduleName);
    }

    /// <summary>Selects a specific hardware instance (GPU, NPU, Drive) to view and run when pressing "Run this test".</summary>
    public void SetSelectedInstance(string moduleName, string? instanceKey)
    {
        lock (_gate)
        {
            if (string.IsNullOrWhiteSpace(instanceKey)) _selectedInstances.Remove(moduleName);
            else _selectedInstances[moduleName] = instanceKey;
        }
        Raise();
    }

    /// <summary>Number of hardware devices this module runs against during a batch stress run (internal drives / all GPUs / all NPUs).</summary>
    public int BatchInstanceCount(IDiagnosticModule m)
    {
        if (m is IPerDeviceModule)
            return Math.Max(1, _diag.InstancesOf(m).Count(i => i.IncludeInBatch));
        if (m is ISelectableInstanceModule sel)
            return Math.Max(1, sel.BatchDeviceCount);
        return 1;
    }

    /// <summary>The result shown in the Stress detail header: when 2+ hardware instances exist and the test is idle, the selected instance's own result.</summary>
    public DiagnosticResult DetailResult(IDiagnosticModule m, CheckGroup group)
    {
        var raw = _store.Get(m.Name);
        if (group != CheckGroup.Stress || raw.Status == DiagnosticStatus.Running) return raw;
        if (m is IPerDeviceModule)
        {
            var instances = _diag.InstancesOf(m);
            if (instances.Count <= 1) return raw;
            var selKey = SelectedInstance(m.Name);
            var targetKey = selKey is not null && instances.Any(i => string.Equals(i.Key, selKey, StringComparison.OrdinalIgnoreCase))
                ? selKey
                : instances[0].Key;
            if (_store.GetInstance(m.Name, targetKey) is { } stored) return stored;
            if (raw.Payload is InstanceResults ir
                && ir.Results.FirstOrDefault(r => string.Equals(r.InstanceKey, targetKey, StringComparison.OrdinalIgnoreCase)) is { } fromPayload)
                return fromPayload;
            return DiagnosticResult.NotRun(m.Name);
        }
        if (m is ISelectableInstanceModule sel && sel.SelectableInstanceCount > 1)
            return sel.ResultForSelectedInstance(SelectedInstance(m.Name), raw);
        return raw;
    }

    /// <summary>Runs one check or test on its own. A stress test runs for the Stress tests page's Short/Extended length, as it would in
    /// Run selected (the page has no per-test length), unless <paramref name="followPageLength"/> is false because the caller already
    /// set the test's own mode (the AI's graphics memory request names quick or extended). When the module has multiple hardware instances
    /// and an instance is selected, runs only that selected instance.</summary>
    public Task RunSingleAsync(IDiagnosticModule m, bool followPageLength = true)
    {
        // One start at a time: two requests at once must not both find the PC free. The run is marked before this returns.
        lock (_startGate) return CanRunSingle(m) ? RunSingleCoreAsync(m, followPageLength) : Task.CompletedTask;
    }

    private readonly object _startGate = new();

    private async Task RunSingleCoreAsync(IDiagnosticModule m, bool followPageLength)
    {
        if (followPageLength && m is IStressLengthFollower follower) follower.ApplyStressMode(Mode);
        // A suite test's own length (and mode) is put back after the run, as the suite does, so a run started elsewhere (benchmark,
        // QA) still starts from the test's own settings.
        var suite = followPageLength ? m as IStressSuiteModule : null;
        var saved = suite?.SaveSuiteSettings();
        suite?.ApplySuiteMode(Mode);
        var chosenInstance = SelectedInstance(m.Name);
        if (m is GpuMemory.GpuMemoryModule gpuMem && followPageLength)
        {
            var adapters = gpuMem.LastAdapters ?? gpuMem.Preview();
            if (adapters.Count > 1)
            {
                var targetAdapter = chosenInstance is not null && adapters.Any(a => string.Equals(a.Id, chosenInstance, StringComparison.OrdinalIgnoreCase))
                    ? chosenInstance
                    : adapters[0].Id;
                gpuMem.SelectedAdapterId = targetAdapter;
            }
        }
        // The last group run's note ("Stress tests finished (short run).") is about that run, not this one: drop it so the banner
        // doesn't show it under this test while it runs or after.
        var hadNote = false;
        lock (_gate) { hadNote = LastRunNote is not null; LastRunNote = null; }
        if (hadNote) Raise();
        using var cts = new CancellationTokenSource();
        lock (_gate) _singleRuns.Add(cts);
        try
        {
            if (m is IPerDeviceModule && _diag.InstancesOf(m) is { Count: > 1 } instances)
            {
                var targetKey = chosenInstance is not null && instances.Any(i => string.Equals(i.Key, chosenInstance, StringComparison.OrdinalIgnoreCase))
                    ? chosenInstance
                    : instances.FirstOrDefault(i => i.IncludeInBatch)?.Key ?? instances[0].Key;
                await _diag.RunInstanceAsync(m.Name, targetKey, null, cts.Token).ConfigureAwait(false);
            }
            else
            {
                await _diag.RunAsync(m.Name, null, cts.Token).ConfigureAwait(false);
            }
        }
        finally
        {
            lock (_gate) _singleRuns.Remove(cts);
            if (suite is not null && saved is not null)
            {
                try { suite.RestoreSuiteSettings(saved); } catch (Exception) { /* the next run applies its own length anyway */ }
            }
        }
    }

    /// <summary>Run all and Run selected start this many checks at once (the launch run used the same limit), so an older PC stays
    /// responsive while the run still finishes in a fraction of the one-at-a-time time.</summary>
    public const int MaxConcurrentChecks = 3;

    /// <summary>Checks a group run starts on their own before the others: hardware inventory (Osquery).</summary>
    private static bool IsRunFirst(IDiagnosticModule m) => string.Equals(m.Name, ModuleSlugs.Osquery, StringComparison.OrdinalIgnoreCase);

    /// <summary>Banner while checks run side by side: how many have started, and the ones running now ("Network, Services").</summary>
    private void ShowRunning(CheckGroup g, int total, List<IDiagnosticModule> running, int startedCount, IDiagnosticModule? justStarted)
    {
        lock (_gate)
        {
            if (running.Count == 0) return;
            Progress = new GroupRunProgress(g, startedCount, total, string.Join(", ", running.Select(m => m.DisplayName)));
        }
        if (justStarted is not null) SelectedModule = justStarted.Name;
        Raise();
    }

    private void SetProgress(CheckGroup g, int i, int n, IDiagnosticModule m)
    {
        lock (_gate) Progress = new GroupRunProgress(g, i, n, m.DisplayName);
        SelectedModule = m.Name;
        Raise();
    }

    /// <summary>Notifies listeners (such as the Stress page's top toolbar) that a module's own option/mode changed.</summary>
    public void NotifyOptionsChanged() => Raise();

    private void Raise() { try { Changed?.Invoke(); } catch { } }

    private sealed class InlineProgress(Action<StressSuiteProgress> a) : IProgress<StressSuiteProgress>
    {
        public void Report(StressSuiteProgress value) { try { a(value); } catch { } }
    }
}

/// <summary>Banner of the Checks &amp; Tests screen: run progress while a group runs, otherwise the Dashboard summary.</summary>
public static class ChecksBanner
{
    /// <returns>Kind: run / ok / warn / err; Title text.</returns>
    /// <param name="anyResult">Whether any test this page is about has a result in this session.</param>
    /// <param name="noResultTitle">Title when nothing has run yet.</param>
    public static (string Kind, string Title) Build(DashboardSummary summary, GroupRunProgress? progress, bool anyResult, string noResultTitle = "Not checked yet")
    {
        if (progress is { } p) return ("run", CoreText.L("Banner.RunningOfTotal", p.Index, p.Total, p.Current));
        if (summary.Problems.Count > 0) return (summary.HasError ? "err" : "warn", $"{summary.TitleLead}: {string.Join(", ", summary.Problems.Select(x => CoreText.ModuleName(x.Name, x.DisplayName)))}");
        return anyResult ? ("ok", CoreText.L("Banner.PcHealthy")) : ("ok", noResultTitle == "Not checked yet" ? CoreText.L("Banner.NotCheckedYet") : noResultTitle);
    }
}
