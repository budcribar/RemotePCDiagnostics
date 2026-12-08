using RemotePCDiagnostics.Commands;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

/// <summary>fixes.apply and fixes.state: the fixes a check's report offers, run as the confirmation dialog runs them.</summary>
public class FixCommandsTests
{
    private const string Display = "ms-settings:display";

    private sealed record Rig(FixCommands Commands, RemediationService Remediation, ResultStore Store, List<string> Opened);

    private static async Task<Rig> BuildAsync(AreaReport report, bool canOpen = true)
    {
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [new FixedReportCheck(report)]);
        await diag.RedetectAsync();
        await diag.RunAsync(ModuleSlugs.Displays);
        var opened = new List<string>();
        var remediation = new RemediationService(new SystemCommandRunner(new ScriptedLauncher((_, _) => new ProcessResult(0, "", "", false))),
            new SessionContext(SessionMode.Local), openUri: canOpen ? opened.Add : null);
        return new Rig(new FixCommands(diag, store, new ChecksScreenState(diag, store), remediation), remediation, store, opened);
    }

    private static AreaReport ReportWith(AreaAction action) =>
        new([new AreaCard("monitors", "Monitors", AreaLevel.Warning, "", "", [], []) { }.WithActions(action)], "", DiagnosticStatus.Warning);

    private static async Task WaitDoneAsync(RemediationService remediation)
    {
        for (var i = 0; i < 300 && remediation.Running is not null; i++) await Task.Delay(10);
        Assert.Null(remediation.Running);
    }

    [Fact]
    public async Task Apply_runs_the_offered_fix_and_state_reports_its_result()
    {
        var rig = await BuildAsync(ReportWith(new AreaAction(RemediationKind.OpenSettings, "Open display settings", Display, "Display settings")));

        var reply = await rig.Commands.ApplyAsync(new ApplyFixRequest("displays", "opensettings", Display), CancellationToken.None);

        Assert.Equal(FixOutcomes.FixStarted, reply.Outcome);
        Assert.Equal(Display, reply.Target);
        await WaitDoneAsync(rig.Remediation);
        Assert.Equal([Display], rig.Opened);
        var state = (await rig.Commands.StateAsync(new FixStateRequest(), CancellationToken.None)).Json;
        Assert.Contains("\"last\"", state);
        Assert.Contains("succeeded", state);
    }

    [Fact]
    public async Task Apply_refuses_a_fix_the_report_does_not_offer_or_rpcd_does_not_allow()
    {
        var rig = await BuildAsync(ReportWith(new AreaAction(RemediationKind.OpenSettings, "Open display settings", Display)), canOpen: false);

        Assert.Equal(FixOutcomes.UnknownCheck, (await rig.Commands.ApplyAsync(new ApplyFixRequest("Nope", "OpenSettings", Display), CancellationToken.None)).Outcome);
        Assert.Equal(FixOutcomes.FixNotOffered, (await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", "ms-settings:sound"), CancellationToken.None)).Outcome);
        var refused = await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", Display), CancellationToken.None);
        Assert.Equal(FixOutcomes.NotAllowed, refused.Outcome);
        Assert.Contains("not available", refused.Message);
        Assert.Null(rig.Remediation.Running);
    }

    [Fact]
    public async Task A_fix_with_choices_needs_an_offered_enabled_choice_and_runs_on_it()
    {
        var action = new AreaAction(RemediationKind.OpenSettings, "Open settings", "pick")
        {
            Choices = [new AreaChoice("ms-settings:sound", "Sound"), new AreaChoice("ms-settings:bluetooth", "Bluetooth", DisabledReason: "Off")],
        };
        var rig = await BuildAsync(ReportWith(action));

        Assert.Equal(FixOutcomes.ChoiceRequired, (await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", "pick"), CancellationToken.None)).Outcome);
        Assert.Equal(FixOutcomes.ChoiceNotOffered, (await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", "pick", "ms-settings:x"), CancellationToken.None)).Outcome);
        var unavailable = await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", "pick", "ms-settings:bluetooth"), CancellationToken.None);
        Assert.Equal((FixOutcomes.ChoiceUnavailable, "Off"), (unavailable.Outcome, unavailable.Message));

        var started = await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", "pick", "ms-settings:sound"), CancellationToken.None);
        Assert.Equal((FixOutcomes.FixStarted, "ms-settings:sound"), (started.Outcome, started.Target));
        await WaitDoneAsync(rig.Remediation);
        Assert.Equal(["ms-settings:sound"], rig.Opened);
    }

    [Fact]
    public async Task A_fix_with_a_consent_box_needs_consent()
    {
        var rig = await BuildAsync(ReportWith(new AreaAction(RemediationKind.OpenSettings, "Open display settings", Display) { Consent = "I agree" }));

        var refused = await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", Display), CancellationToken.None);
        var started = await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", Display, Consent: true), CancellationToken.None);

        Assert.Equal((FixOutcomes.ConsentRequired, "I agree"), (refused.Outcome, refused.Message));
        Assert.Equal(FixOutcomes.FixStarted, started.Outcome);
        await WaitDoneAsync(rig.Remediation);
    }

    [Fact]
    public async Task Apply_before_the_check_ran_says_run_it_first()
    {
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [new FixedReportCheck(ReportWith(new AreaAction(RemediationKind.OpenSettings, "Open", Display)))]);
        await diag.RedetectAsync();
        var commands = new FixCommands(diag, store, new ChecksScreenState(diag, store),
            new RemediationService(new SystemCommandRunner(new ScriptedLauncher((_, _) => new ProcessResult(0, "", "", false)))));

        Assert.Equal(FixOutcomes.RunCheckFirst, (await commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", Display), CancellationToken.None)).Outcome);
    }

    [Fact]
    public async Task Suggestions_scan_memory_once_and_a_suggestion_button_runs()
    {
        var sys = new MemSys();
        var svc = new MemorySuggestionService(sys, session: new SessionContext(SessionMode.Remote), settle: TimeSpan.Zero);
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, []);
        var commands = new FixCommands(diag, store, new ChecksScreenState(diag, store), null, suggestions: svc);

        Assert.Equal(FixOutcomes.UnknownCheck, (await commands.SuggestionsAsync(new SuggestionsRequest("Network"), CancellationToken.None)).Outcome);
        var first = await commands.SuggestionsAsync(new SuggestionsRequest("resourcehogs"), CancellationToken.None);
        Assert.Equal(FixOutcomes.Ok, first.Outcome);
        for (var i = 0; i < 300 && (svc.Scanning || svc.Snapshot is null); i++) await Task.Delay(10);
        var widgets = svc.Suggestions.Single(x => x.Id == "widgets");

        Assert.Equal(FixOutcomes.NotOffered, (await commands.SuggestionAsync(new SuggestionRequest("ResourceHogs", "CloseApp", "widgets"), CancellationToken.None)).Outcome);
        var started = await commands.SuggestionAsync(new SuggestionRequest("ResourceHogs", widgets.Actions[0].Type.ToString(), "widgets"), CancellationToken.None);
        Assert.Equal(FixOutcomes.Started, started.Outcome);
        for (var i = 0; i < 300 && svc.Busy is not null; i++) await Task.Delay(10);
        Assert.True(svc.ResultFor("widgets")!.Success);
        Assert.Contains("\"widgets\"", (await commands.SuggestionsAsync(new SuggestionsRequest("ResourceHogs"), CancellationToken.None)).Json);
        Assert.Equal(FixOutcomes.Started, (await commands.SuggestionAsync(new SuggestionRequest("ResourceHogs", "UndoSuggestion", "widgets"), CancellationToken.None)).Outcome);
    }

    private sealed class MemSys : IMemorySystem
    {
        private readonly Dictionary<string, int> _reg = new(StringComparer.OrdinalIgnoreCase);
        public MemoryReading ReadMemory() => new(16L << 30, 8L << 30);
        public Task<MemorySnapshot> CaptureAsync(IReadOnlyList<ServiceInfo> s, CancellationToken ct) =>
            Task.FromResult(new MemorySnapshot(ReadMemory(), [new AppUsage("WidgetBoard", 1, 43L << 20)], Feeds: new WindowsFeedsInfo(22631, WidgetsInstalled: true)));
        public Task<ActionOutcome> CloseAppAsync(string p, CancellationToken ct) => Task.FromResult(new ActionOutcome(true, ""));
        public Task<ActionOutcome> ForceCloseAppAsync(string p, CancellationToken ct) => Task.FromResult(new ActionOutcome(true, ""));
        public Task<ActionOutcome> RunCommandAsync(string f, IReadOnlyList<string> a, CancellationToken ct) => Task.FromResult(new ActionOutcome(true, ""));
        public byte[]? GetStartupApproved(string n) => null;
        public void SetStartupApproved(string n, byte[]? v) { }
        public bool IsBrowserRunning(BrowserKind k) => false;
        public string? ReadBrowserLocalState(BrowserKind k) => null;
        public void WriteBrowserLocalState(BrowserKind k, string json) { }
        public void OpenUri(string uri) { }
        public string GetServiceStartType(string n) => "Automatic";
        public void SetServiceStartType(string n, string t) { }
        public int? ReadDword(RegistrySetting s) => _reg.TryGetValue(s.Target, out var v) ? v : null;
        public void WriteDword(RegistrySetting s, int value) => _reg[s.Target] = value;
        public void DeleteDword(RegistrySetting s) => _reg.Remove(s.Target);
    }

    [Fact]
    public async Task Service_action_runs_on_the_services_row_and_keeps_the_page_rules()
    {
        var services = new List<ServiceInfo>
        {
            new("Spooler", "Print Spooler", "RUNNING", "AUTO_START", "LocalSystem", ""),
            new("RpcSs", "Remote Procedure Call", "RUNNING", "AUTO_START", "LocalSystem", ""),
        };
        var store = new ResultStore();
        var module = new ServicesModule(new ListServices(services));
        var diag = new DiagnosticsService(store, [module]);
        await diag.RedetectAsync();
        var backend = new SvcBackend { States = { ["Spooler"] = ServiceState.Running, ["RpcSs"] = ServiceState.Running } };
        var actions = new ServiceActionService(backend, new SessionContext(SessionMode.Remote), timeout: TimeSpan.FromSeconds(1));
        var commands = new FixCommands(diag, store, new ChecksScreenState(diag, store), null, serviceActions: actions);

        Assert.Equal(FixOutcomes.RunCheckFirst, (await commands.ServiceAsync(new("Spooler", "restart"), CancellationToken.None)).Outcome);
        await diag.RunAsync(ModuleSlugs.Services);

        Assert.Equal(FixOutcomes.InvalidArgument, (await commands.ServiceAsync(new("Spooler", "pause"), CancellationToken.None)).Outcome);
        Assert.Equal(FixOutcomes.UnknownService, (await commands.ServiceAsync(new("Nope", "stop"), CancellationToken.None)).Outcome);
        var refused = await commands.ServiceAsync(new("RpcSs", "stop"), CancellationToken.None);
        Assert.Equal(FixOutcomes.NotAllowed, refused.Outcome);
        Assert.DoesNotContain("stop:RpcSs", backend.Calls);

        var stopped = await commands.ServiceAsync(new("spooler", "Stop"), CancellationToken.None);
        Assert.Equal((FixOutcomes.Ok, "Spooler", "STOPPED", "Stop Print Spooler"), (stopped.Outcome, stopped.Service, stopped.Status, stopped.Title));
        Assert.Equal(["stop:Spooler"], backend.Calls);
        Assert.Single(actions.Recent);
    }

    [Fact]
    public async Task Review_marks_and_unmarks_rows_and_refreshes_the_check()
    {
        var reviewedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var key1 = "d3eaf5f651f311a2000000000000000000000000000000000000000000000001";
        var key2 = "0d0aab905190845b000000000000000000000000000000000000000000000002";
        var allRows = new[]
        {
            new AreaRow(AreaLevel.Error, ["Event 1"]) { ReviewKeys = [key1] },
            new AreaRow(AreaLevel.Warning, ["Event 2"]) { ReviewKeys = [key2] },
        };
        var module = new DynamicReviewCheck(ModuleSlugs.EventLog, ModuleIds.EventLog, () =>
        {
            var open = allRows.Where(r => !reviewedKeys.Contains(r.ReviewKeys![0])).ToList();
            var done = allRows.Where(r => reviewedKeys.Contains(r.ReviewKeys![0])).ToList();
            var card = new AreaCard("win-errors", "Windows errors", open.Count > 0 ? AreaLevel.Error : AreaLevel.Ok, "", "", ["Event"], open);
            var reviewedCards = done.Count > 0 ? new[] { new AreaCard("win-errors", "Windows errors", AreaLevel.Neutral, "", "", ["Event"], done) } : null;
            return new AreaReport([card], "summary", open.Count > 0 ? DiagnosticStatus.Error : DiagnosticStatus.Ok) { ReviewedCards = reviewedCards };
        });
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [module]);
        await diag.RedetectAsync();
        var commands = new FixCommands(diag, store, new ChecksScreenState(diag, store), null,
            setReview: (keys, rev) => { if (rev) reviewedKeys.UnionWith(keys); else reviewedKeys.ExceptWith(keys); });

        Assert.Equal(FixOutcomes.UnknownCheck, (await commands.ReviewAsync(new("Nope", "win-errors", null, true), CancellationToken.None)).Outcome);
        Assert.Equal(FixOutcomes.RunCheckFirst, (await commands.ReviewAsync(new(ModuleSlugs.EventLog, "win-errors", null, true), CancellationToken.None)).Outcome);

        await diag.RunAsync(ModuleSlugs.EventLog);
        Assert.Equal(FixOutcomes.CardNotFound, (await commands.ReviewAsync(new(ModuleSlugs.EventLog, "missing", null, true), CancellationToken.None)).Outcome);
        Assert.Equal(FixOutcomes.RowNotFound, (await commands.ReviewAsync(new(ModuleSlugs.EventLog, "win-errors", "deadbeefdeadbeef", true), CancellationToken.None)).Outcome);

        var marked = await commands.ReviewAsync(new(ModuleSlugs.EventLog, "win-errors", "d3eaf5f651f311a2", true), CancellationToken.None);
        Assert.Equal(FixOutcomes.Reviewed, marked.Outcome);
        Assert.Contains(key1, reviewedKeys);
        Assert.DoesNotContain(key2, reviewedKeys);
        Assert.Contains("\"reviewedRows\"", marked.Report);

        var unmarked = await commands.ReviewAsync(new(ModuleSlugs.EventLog, "win-errors", "d3eaf5f651f311a2", false), CancellationToken.None);
        Assert.Equal(FixOutcomes.Unreviewed, unmarked.Outcome);
        Assert.Empty(reviewedKeys);

        var markedAll = await commands.ReviewAsync(new(ModuleSlugs.EventLog, "win-errors", null, true), CancellationToken.None);
        Assert.Equal(FixOutcomes.Reviewed, markedAll.Outcome);
        Assert.Equal(2, reviewedKeys.Count);
    }

    private sealed class DynamicReviewCheck(string name, Guid id, Func<AreaReport> build) : IDiagnosticModule
    {
        public Guid Id => id;
        public string Name => name;
        public string DisplayName => name;
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) => Task.FromResult(ModuleAvailability.Available);
        public Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress, CancellationToken ct = default)
        {
            var r = build();
            return Task.FromResult(new DiagnosticResult(Name, r.Status, r.Summary, DateTimeOffset.Now, r));
        }
    }

    private sealed class ListServices(IReadOnlyList<ServiceInfo> services) : IServiceSource
    {
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) => Task.FromResult(ModuleAvailability.Available);
        public Task<IReadOnlyList<ServiceInfo>?> ReadServicesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ServiceInfo>?>(services);
    }

    private sealed class SvcBackend : IServiceControlBackend
    {
        public Dictionary<string, ServiceState> States { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<string> Calls { get; } = [];
        public ServiceState GetState(string name) => States.TryGetValue(name, out var s) ? s : ServiceState.NotFound;
        public bool IsDriver(string name) => false;
        public IReadOnlyList<DependentService> GetRunningDependents(string name) => [];
        public void Start(string name) { Calls.Add("start:" + name); States[name] = ServiceState.Running; }
        public void Stop(string name) { Calls.Add("stop:" + name); States[name] = ServiceState.Stopped; }
        public Task<bool> WaitForStateAsync(string name, ServiceState target, TimeSpan timeout, CancellationToken ct) => Task.FromResult(GetState(name) == target);
    }

    private sealed class FixedReportCheck(AreaReport report) : IDiagnosticModule
    {
        public Guid Id => ModuleIds.Displays;
        public string Name => ModuleSlugs.Displays;
        public string DisplayName => "Displays & video outputs";
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) => Task.FromResult(ModuleAvailability.Available);
        public Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress, CancellationToken ct = default) =>
            Task.FromResult(new DiagnosticResult(Name, DiagnosticStatus.Warning, "One monitor below native", DateTimeOffset.Now, report));
    }
}

internal static class AreaCardTestExtensions
{
    public static AreaCard WithActions(this AreaCard card, params AreaAction[] actions) => card with { Actions = actions };
}
