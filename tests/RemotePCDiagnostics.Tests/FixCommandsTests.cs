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

    /// <summary>The Windows integrity check holds DISM's and SFC's results: remote tools got no report from it, so its repairs weren't offered.</summary>
    [Fact]
    public async Task Windows_integrity_reports_both_scans_and_its_repair_runs()
    {
        var open = new AreaAction(RemediationKind.OpenSettings, "Repair", Display);
        AreaReport Scan(params AreaAction[] actions) =>
            new([new AreaCard("integrity", "Scan", AreaLevel.Warning, "", "", [], []).WithActions(actions)], "", DiagnosticStatus.Warning);
        var dism = new DiagnosticResult(ModuleSlugs.DismScanHealth, DiagnosticStatus.Warning, "repairable", DateTimeOffset.Now, Scan(open));
        var sfc = new DiagnosticResult(ModuleSlugs.SfcVerifyOnly, DiagnosticStatus.Ok, "clean", DateTimeOffset.Now, Scan());
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [new FakeModule(ModuleSlugs.WindowsIntegrity, _ => Task.FromResult(
            new DiagnosticResult(ModuleSlugs.WindowsIntegrity, DiagnosticStatus.Warning, "both", DateTimeOffset.Now, new WindowsIntegrityResults(dism, sfc))))]);
        await diag.RedetectAsync();
        await diag.RunAsync(ModuleSlugs.WindowsIntegrity);
        var screen = new ChecksScreenState(diag, store);
        var opened = new List<string>();
        var remediation = new RemediationService(new SystemCommandRunner(new ScriptedLauncher((_, _) => new ProcessResult(0, "", "", false))),
            new SessionContext(SessionMode.Local), openUri: opened.Add);

        var result = await new ChecksCommands(diag, store, screen, null).ResultAsync(new CheckResultRequest(ModuleSlugs.WindowsIntegrity), CancellationToken.None);
        Assert.NotNull(result.Report);
        Assert.Contains("\"dismscanhealth\"", result.Report);
        Assert.Contains("\"sfcverifyonly\"", result.Report);
        Assert.Contains("OpenSettings", result.Report);

        var reply = await new FixCommands(diag, store, screen, remediation).ApplyAsync(
            new ApplyFixRequest(ModuleSlugs.WindowsIntegrity, "OpenSettings", Display), CancellationToken.None);
        Assert.Equal(FixOutcomes.FixStarted, reply.Outcome);
        await WaitDoneAsync(remediation);
        Assert.Equal([Display], opened);
    }

    /// <summary>The AI connector only got "Nothing will be deleted." for a file another program had already deleted.</summary>
    [Fact]
    public async Task Deleting_a_file_that_is_already_gone_says_so()
    {
        var gone = Path.Combine(Path.GetTempPath(), $"rpcd-gone-{Guid.NewGuid():N}.bin");
        var rig = await BuildAsync(ReportWith(new AreaAction(RemediationKind.DeleteLargeFile, "Delete", gone)));

        var refused = await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "DeleteLargeFile", gone), CancellationToken.None);

        Assert.Equal(FixOutcomes.NotAllowed, refused.Outcome);
        Assert.Contains("no longer exists", refused.Message);
        Assert.Contains("Nothing will be deleted.", refused.Message);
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

    [Fact]
    public async Task Apply_DeviceDrivers_pending_vendor_fixes_accepts_offered_and_rejects_tampered_targets()
    {
        var p1 = new RemotePCDiagnostics.Core.Drivers.VendorDriverUpdate(
            "Alcor Micro Smart Card Reader Driver", "Driver - Storage", "1.9.15", "1.9.17.2325", null,
            "https://ftp.hp.com/pub/softpaq/sp154501-155000/sp154711.exe", PackageId: "sp154711");
        var p2 = new RemotePCDiagnostics.Core.Drivers.VendorDriverUpdate(
            "Intel Bluetooth Driver", "Driver - Network", "24.40.11.1", "24.60.0.4", null,
            "https://ftp.hp.com/pub/softpaq/sp173501-174000/sp173984.exe", PackageId: "sp173984");

        var installed = false;
        AreaReport BuildReport()
        {
            var updates = installed ? new[] { p2 } : new[] { p1, p2 };
            var scan = new RemotePCDiagnostics.Core.Drivers.VendorDriverScan("HP", updates, Compared: 20,
                AllPackages: [installed ? p1 with { InstalledVersion = p1.AvailableVersion } : p1, p2]);
            return DeviceDriversModule.WithPendingUpdates(DeviceDriversModule.Build([], []), new PendingUpdateList([], false), scan);
        }

        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [new DynamicReviewCheck(ModuleSlugs.DeviceDrivers, ModuleIds.DeviceDrivers, BuildReport)]);
        await diag.RedetectAsync();
        await diag.RunAsync(ModuleSlugs.DeviceDrivers);

        var bridge = new InlineAgentBridge(script =>
        {
            if (script.Args![0] == "stage")
                return new ProcessResult(0, System.Text.Json.JsonSerializer.Serialize(new { vendor = "HP", packageId = script.Args[2], stagedBytes = 794_500L, sha256 = new string('e', 64) }), "");
            installed = true;
            return new ProcessResult(0, System.Text.Json.JsonSerializer.Serialize(new { vendor = "HP", packageId = script.Args[2], exitCode = 0, rebootRequired = false }), "");
        });
        var runner = new SystemCommandRunner(new ScriptedLauncher((_, _) => new ProcessResult(0, "", "", false)), elevatedBridge: bridge, isProcessElevated: () => false, scripted: false);
        var remediation = new RemediationService(runner, new SessionContext(SessionMode.Remote),
            scanVendorDrivers: _ => Task.FromResult<RemotePCDiagnostics.Core.Drivers.VendorDriverScan?>(
                new RemotePCDiagnostics.Core.Drivers.VendorDriverScan("HP", installed ? [p2] : [p1, p2], 20,
                    AllPackages: [installed ? p1 with { InstalledVersion = p1.AvailableVersion } : p1, p2])),
            readPendingRestartSignals: () => []);
        var commands = new FixCommands(diag, store, new ChecksScreenState(diag, store), remediation);

        // Tampered targets (other host, non-https, bad package id) must be rejected with fix_not_offered and install nothing.
        Assert.Equal(FixOutcomes.FixNotOffered, (await commands.ApplyAsync(
            new ApplyFixRequest("DeviceDrivers", "ReinstallVendorDriver", "HP|sp154711|https://evil.example.com/sp154711.exe"), CancellationToken.None)).Outcome);
        Assert.Equal(FixOutcomes.FixNotOffered, (await commands.ApplyAsync(
            new ApplyFixRequest("DeviceDrivers", "ReinstallVendorDriver", "HP|sp154711|http://ftp.hp.com/pub/softpaq/sp154501-155000/sp154711.exe"), CancellationToken.None)).Outcome);
        Assert.Equal(FixOutcomes.FixNotOffered, (await commands.ApplyAsync(
            new ApplyFixRequest("DeviceDrivers", "ReinstallVendorDriver", "HP|../bad|https://ftp.hp.com/pub/softpaq/sp154501-155000/sp154711.exe"), CancellationToken.None)).Outcome);
        Assert.Empty(bridge.Scripts);

        // Exact offered target starts, installs, and automatic rerun drops sp154711 from pending-driver-updates.
        var offeredTarget = RemotePCDiagnostics.Core.Drivers.VendorDriverInstaller.FormatTarget("HP", "sp154711", p1.DownloadUrl)!;
        var started = await commands.ApplyAsync(new ApplyFixRequest("DeviceDrivers", "ReinstallVendorDriver", offeredTarget), CancellationToken.None);
        Assert.Equal(FixOutcomes.FixStarted, started.Outcome);
        await WaitDoneAsync(remediation);

        var state = (await commands.StateAsync(new FixStateRequest(), CancellationToken.None)).Json;
        Assert.Contains("\"outcome\":\"succeeded\"", state);
        Assert.Contains("\"restartNeeded\":false", state);

        // Wait briefly for the quiet refresh triggered by AfterFix to drop sp154711.
        for (var i = 0; i < 100; i++)
        {
            var latest = (AreaReport?)store.Get(ModuleSlugs.DeviceDrivers).Report();
            var pendingCard = latest?.Cards.FirstOrDefault(c => c.Id == PendingUpdates.DriverCardId);
            if (pendingCard is not null && pendingCard.Rows.All(r => r.Key != "hp:sp154711"))
                break;
            await Task.Delay(10);
        }
        var refreshedCard = ((AreaReport)store.Get(ModuleSlugs.DeviceDrivers).Report()!).Cards.Single(c => c.Id == PendingUpdates.DriverCardId);
        Assert.DoesNotContain(refreshedCard.Rows, r => r.Key == "hp:sp154711");
        Assert.Contains(refreshedCard.Rows, r => r.Key == "hp:sp173984");
    }

    private sealed class InlineAgentBridge(Func<AdminPipeScript, ProcessResult> onScript) : IElevatedCommandBridge
    {
        public bool IsConnected => true;
        public List<AdminPipeScript> Scripts { get; } = [];
        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null) =>
            Task.FromResult<ProcessResult?>(new ProcessResult(0, "", ""));
        public Task<ProcessResult> RunAgentScriptAsync(AdminPipeScript script, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null)
        {
            Scripts.Add(script);
            return Task.FromResult(onScript(script));
        }
        public Task<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) => Task.FromResult<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?>(null);
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DriveHealth>?>(null);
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
