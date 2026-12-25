using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Platform;
using RemotePCDiagnostics.Core.Recording;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Startup;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.Modules.StartupItems;

namespace RemotePCDiagnostics.Tests;

/// <summary>Startup apps &amp; bloatware: the list, who made each entry, the flags, the impact estimate, and the reversible fix.</summary>
public class StartupItemsTests
{
    private const string Cv = @"Software\Microsoft\Windows\CurrentVersion\";
    private const string Approved = Cv + @"Explorer\StartupApproved\";
    private const long Mb = 1L << 20;

    private static readonly byte[] Off = [3, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
    private static readonly byte[] On = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    private const string Teams = @"""C:\Users\a\AppData\Local\Teams\Teams.exe"" --start";
    private const string OldTool = @"C:\Tools\old tool\tool.exe /q";
    private const string McAfee = @"""C:\Program Files\McAfee\McUICnt.exe"" /platui";
    private const string JumpStart = @"""C:\Program Files (x86)\HP\HP JumpStart Launch\HPJumpStartLaunch.exe""";
    private const string PowerEngage = @"""C:\Program Files\PowerENGAGE\PowerENGAGE.exe""";
    private const string Touchpoint = @"""C:\Program Files\HP\HP Touchpoint Analytics\TouchpointAnalyticsClientService.exe""";
    private const string Backup = @"""C:\Program Files\Backup\backupsvc.exe""";
    private const string Shortcut = @"""C:\Program Files\Notes\notes.exe""";

    private static StartupProgramFact Fact(string command, string company, bool? signed = true, bool inWindows = false) =>
        new(command, StartupCommand.ProgramOf(command), true, company, null, signed, signed == true ? company : null, inWindows);

    private static StartupFilesSnapshot Files() => new(
        [new("Notes.lnk", false, Shortcut), new("Shared.lnk", true, Shortcut)],
        [new(@"AD2F1837.myHP_v10z8vjag6ke6\MyHPStartup", true), new(@"SpotifyAB.SpotifyMusic_zpdnekdrzrea0\Spotify", false)],
        [Fact(Teams, "Microsoft Corporation"), Fact(OldTool, "Old Tools", signed: false), Fact(McAfee, "McAfee, LLC"), Fact(JumpStart, "HP Inc."),
         Fact(PowerEngage, "Aviata, Inc."), Fact(Touchpoint, "HP Inc."), Fact(Backup, "Backup GmbH"), Fact(Shortcut, "Notes Ltd")]);

    private static Dictionary<string, (string Name, object Value)[]> Registry() => new(StringComparer.OrdinalIgnoreCase)
    {
        ["HKCU|" + Cv + "Run"] = [("Teams", Teams), ("Old tool", OldTool)],
        ["HKCU|" + Cv + "RunOnce"] = [("Finish setup", @"C:\Windows\setup.exe")],
        ["HKCU|" + Approved + "Run"] = [("Old tool", Off), ("Teams", On)],
        ["HKLM|" + Cv + "Run"] = [("McUICnt", McAfee), ("SecurityHealth", @"%windir%\system32\SecurityHealthSystray.exe")],
        ["HKLM32|" + Cv + "Run"] = [("HPJumpStart", JumpStart)],
        ["HKCU|" + Approved + "StartupFolder"] = [("Notes.lnk", Off)],
        ["HKLM|" + Approved + "StartupFolder"] = [("Shared.lnk", On)],
    };

    private sealed class FakeRegistry(Dictionary<string, (string Name, object Value)[]> keys, bool fail = false) : IRegistrySource
    {
        public Task<WmiQueryResult> ReadAsync(RegistryRead read, CancellationToken ct = default)
        {
            Assert.True(read.AllValues);
            if (fail) return Task.FromResult(WmiQueryResult.Failed(read.Location, read.Describe(), "Access is denied."));
            var root = (read.Root == Core.DataSources.RegistryRoot.CurrentUser ? "HKCU" : "HKLM") + (read.View32 ? "32" : "");
            var rows = keys.GetValueOrDefault(root + "|" + read.Path, []).Select(v => WmiRow.From(v.Value is byte[] b
                ? [new(RegistryRead.NameColumn, v.Name), new(RegistryRead.BinaryColumn, Convert.ToBase64String(b))]
                : [new(RegistryRead.NameColumn, v.Name), new(RegistryRead.ValueColumn, v.Value)])).ToList();
            return Task.FromResult(new WmiQueryResult(read.Location, read.Describe(), rows));
        }
    }

    private sealed class FakeWmi(bool agent = true) : IWmiSource
    {
        public Task<WmiQueryResult> QueryAsync(string ns, string wql, CancellationToken ct = default)
        {
            if (!agent) return Task.FromResult(WmiQueryResult.Failed(ns, wql, "The Agent isn't connected."));
            List<WmiRow> rows =
                StartupTaskList.IsQuery(wql) ? [
                    StartupTaskList.ToRow(new(@"\PowerENGAGE", "Aviata", PowerEngage, true, true, false)),
                    StartupTaskList.ToRow(new(@"\Backup\Nightly", "Backup GmbH", Backup, true, false, true))]
                : wql == StartupReader.ServicesSql ? [
                    Svc("HpTouchpointAnalyticsService", "HP Insights Analytics", Touchpoint), Svc("BackupSvc", "Backup Service", Backup),
                    Svc("Dnscache", "DNS Client", @"C:\Windows\system32\svchost.exe -k NetworkService")]
                : [Proc("Teams.exe", 150 * Mb), Proc("Teams.exe", 90 * Mb), Proc("PowerENGAGE.exe", 60 * Mb), Proc("backupsvc.exe", 5 * Mb)];
            return Task.FromResult(new WmiQueryResult(ns, wql, rows));
        }
        private static WmiRow Svc(string name, string display, string path) =>
            WmiRow.From([new("Name", name), new("DisplayName", display), new("State", "Running"), new("PathName", path)]);
        private static WmiRow Proc(string name, long bytes) => WmiRow.From([new("Name", name), new("PrivatePageCount", bytes)]);
    }

    private sealed class FakeFiles(StartupFilesSnapshot s) : IStartupFilesSource
    {
        public IReadOnlyList<string> Asked { get; private set; } = [];
        public Task<StartupFilesSnapshot> ReadAsync(IReadOnlyList<string> commands, CancellationToken ct = default) { Asked = commands; return Task.FromResult(s); }
    }

    private static Task<StartupReadings> Read(bool agent = true, StartupFilesSnapshot? files = null, IRegistrySource? registry = null) =>
        new StartupReader(registry ?? new FakeRegistry(Registry()), new FakeWmi(agent), new FakeFiles(files ?? Files())).ReadAsync(null, TestContext.Current.CancellationToken);

    private static async Task<IReadOnlyList<StartupItem>> Items() => StartupList.Build(await Read());

    // ---- the list ----

    [Fact]
    public async Task Every_place_is_listed_with_its_switch()
    {
        var items = await Items();
        Assert.Equal(["Backup Service", "Finish setup", "HP Insights Analytics", "HPJumpStart", "McUICnt", "Nightly", "Notes", "Old tool", "PowerENGAGE", "Shared", "Teams",
            "Windows Security notification icon"], items.Where(i => i.Place != StartupPlace.StoreApp).Select(i => i.Name).Order(StringComparer.OrdinalIgnoreCase));
        Assert.Equal(2, items.Count(i => i.Place == StartupPlace.StoreApp));
        Assert.Equal(["Notes", "Old tool"], items.Where(i => !i.Enabled && i.Place != StartupPlace.StoreApp).Select(i => i.Name).Order());
        Assert.DoesNotContain(items, i => i.Name == "DNS Client"); // Windows' own services are the Services check's
    }

    [Fact]
    public async Task Publisher_impact_and_fix_target_of_each_entry()
    {
        var items = await Items();
        StartupItem Get(string name) => items.Single(i => i.Name == name);
        Assert.Equal(PublisherClass.Microsoft, Get("Teams").Publisher.Class);
        Assert.Equal(new(ImpactLevel.High, 240 * Mb), Get("Teams").Impact); // both processes added up
        Assert.Equal("app:Teams", Get("Teams").FixTarget);
        Assert.Equal((PublisherClass.Unsigned, ImpactLevel.None, null), (Get("Old tool").Publisher.Class, Get("Old tool").Impact.Level, Get("Old tool").FixTarget)); // off already
        Assert.Equal((PublisherClass.PcMaker, "app:hklm32:HPJumpStart"), (Get("HPJumpStart").Publisher.Class, Get("HPJumpStart").FixTarget));
        Assert.Equal("app:hklmfolder:Shared.lnk", Get("Shared").FixTarget);
        Assert.Equal((ImpactLevel.Medium, @"task:\PowerENGAGE"), (Get("PowerENGAGE").Impact.Level, Get("PowerENGAGE").FixTarget));
        Assert.Equal("service:HpTouchpointAnalyticsService", Get("HP Insights Analytics").FixTarget);

        // Listed only: runs once, Windows Security, antivirus, a task or service that isn't a known extra.
        foreach (var name in new[] { "Finish setup", "Windows Security notification icon", "McUICnt", "Nightly", "Backup Service" })
            Assert.Null(Get(name).FixTarget);
        Assert.True(Get("McUICnt").Bloat!.Security);
    }

    [Fact]
    public async Task Report_flags_trials_as_a_warning_and_offers_the_fix()
    {
        var files = new FakeFiles(Files());
        var result = await new StartupItemsModule(new FakeRegistry(Registry()), new FakeWmi(), files).RefreshAsync(null, TestContext.Current.CancellationToken);
        var report = Assert.IsType<AreaReport>(result.Payload);
        Assert.Equal(DiagnosticStatus.Warning, result.Status);
        Assert.Contains(Teams, files.Asked);
        Assert.Contains(Touchpoint, files.Asked);
        var flagged = report.Cards.Single(c => c.Id == "startup-bloatware");
        Assert.Equal("3 trials or promotions and 1 optional PC maker extra start with Windows", flagged.Headline);
        Assert.Equal(["PowerENGAGE", "HPJumpStart", "McUICnt", "HP Insights Analytics"], flagged.Rows.Select(r => r.Values[0]));
        Assert.Contains("Uninstall it in Settings", flagged.Rows.Single(r => r.Values[0] == "McUICnt").Detail);
        Assert.All(report.Cards.Where(c => c.Id != "startup-bloatware"), c => Assert.Equal(AreaLevel.Ok, c.Level));
        // Each entry is on one card only.
        var keys = report.Cards.SelectMany(c => c.Rows).Select(r => r.Key).ToList();
        Assert.Equal(keys.Count, keys.Distinct().Count());
    }

    [Fact]
    public async Task Without_the_Agent_the_rest_is_still_listed_and_the_gap_is_said()
    {
        var report = StartupAnalysis.Build(await Read(agent: false));
        Assert.Contains("The Agent isn't connected.", report.Cards.Single(c => c.Id == "startup-tasks").ErrorText);
        Assert.NotNull(report.Cards.Single(c => c.Id == "startup-services").ErrorText);
        var teams = report.Cards.Single(c => c.Id == "startup-apps").Rows.Single(r => r.Values[0] == "Teams");
        Assert.Equal("Unknown", teams.Values[4]);
    }

    [Fact]
    public async Task Nothing_readable_is_a_failure_not_a_clean_result()
    {
        var report = StartupAnalysis.Build(await Read(agent: false, StartupFilesSnapshot.Unavailable("no"), new FakeRegistry([], fail: true)));
        Assert.NotEqual(DiagnosticStatus.Ok, report.Status);
        var partial = StartupAnalysis.Build(await Read(registry: new FakeRegistry([], fail: true)));
        Assert.Contains("may be incomplete", partial.Cards.Single(c => c.Id == "startup-apps").Note);
    }

    // ---- commands, publishers, flags ----

    [Theory]
    [InlineData(@"""C:\Program Files\A B\x.exe"" /s", @"C:\Program Files\A B\x.exe")]
    [InlineData(@"C:\Program Files\A B\x.exe /s", @"C:\Program Files\A B\x.exe")]
    [InlineData(@"rundll32.exe C:\Win\foo.dll,Start x", @"C:\Win\foo.dll")]
    [InlineData(@"C:\Windows\System32\rundll32.exe ""C:\Win dir\foo.dll"",Start", @"C:\Win dir\foo.dll")]
    [InlineData("notepad", "notepad")]
    [InlineData("", "")]
    public void ProgramOf_finds_the_program(string command, string program) => Assert.Equal(program, StartupCommand.ProgramOf(command));

    [Theory]
    [InlineData("HP Inc.", true)]
    [InlineData("Dell Technologies Inc.", true)]
    [InlineData("LENOVO", true)]
    [InlineData("Acer Incorporated", true)]
    [InlineData("HPB Software", false)]
    [InlineData("Acerbis Audio", false)]
    public void PC_makers_are_matched_by_whole_name(string company, bool maker) => Assert.Equal(maker, StartupPublisher.IsPcMaker(company));

    [Fact]
    public void Publisher_needs_a_signature_except_for_Windows_own_files()
    {
        Assert.Equal(PublisherClass.Unsigned, StartupPublisher.Of(Fact(@"C:\x\a.exe", "Microsoft Corporation", signed: false)).Class); // says Microsoft, isn't signed
        Assert.Equal(PublisherClass.Microsoft, StartupPublisher.Of(Fact(@"C:\Windows\a.exe", "Microsoft Corporation", signed: false, inWindows: true)).Class);
        Assert.Equal(PublisherClass.Unknown, StartupPublisher.Of(Fact(@"C:\Windows\System32\cmd.exe /c x.bat", "Microsoft Corporation")).Class); // a host says nothing
        Assert.Equal(PublisherClass.Unknown, StartupPublisher.Of(null).Class);
        Assert.Equal(PublisherClass.PcMaker, StartupPublisher.OfPackage("E046963F.LenovoCompanion_k1h2ywk1493x8").Class);
        Assert.Equal(PublisherClass.Microsoft, StartupPublisher.OfPackage("MSTeams_8wekyb3d8bbwe").Class);
        Assert.Equal(PublisherClass.ThirdParty, StartupPublisher.OfPackage("SpotifyAB.SpotifyMusic_zpdnekdrzrea0").Class);
    }

    [Theory]
    [InlineData(@"""C:\ProgramData\Lenovo\Vantage\LenovoVantage.exe""", "Lenovo Vantage")]
    [InlineData(@"""C:\Program Files\Dell\SupportAssistAgent\bin\SupportAssist.exe""", "Dell SupportAssist")]
    [InlineData(@"B9ECED6F.ASUSPCAssistant_qmba6cd70vzyy\MyASUS", "MyASUS")]
    [InlineData(@"C:\Program Files (x86)\Acer\Care Center\ACCStd.exe", "Acer Care Center")]
    [InlineData(@"C:\Program Files\ASUS\ASUSOptimization\AsusOptimization.exe", null)] // hotkeys
    [InlineData(@"C:\Program Files\HP\HP Hotkey Support\QLBCTRL.exe", null)]
    [InlineData(@"C:\Program Files\Slack\slack.exe", null)]
    public void Known_extras_are_flagged_and_hotkey_helpers_are_not(string text, string? rule) => Assert.Equal(rule, StartupBloatware.Match(text)?.Name);

    [Fact]
    public void Every_rule_has_marks_and_no_protected_service()
    {
        Assert.All(StartupBloatware.Rules, r => { Assert.NotEmpty(r.Marks); Assert.All(r.Marks, m => Assert.True(m.Length >= 6, m)); });
        Assert.All(StartupBloatware.Rules.Where(r => !r.Security).SelectMany(r => r.Services ?? []), s => Assert.True(StartupFixTarget.CanChangeService(s), s));
    }

    // ---- the fix ----

    [Theory]
    [InlineData("app:Teams", ChangeKind.StartupApp, "Teams", false)]
    [InlineData("app:hklm:Foo", ChangeKind.StartupApp, "hklm:Foo", true)]
    [InlineData("app:folder:Notes.lnk", ChangeKind.StartupApp, "folder:Notes.lnk", false)]
    [InlineData("app:hklmfolder:Notes.lnk", ChangeKind.StartupApp, "hklmfolder:Notes.lnk", true)]
    [InlineData("service:HpTouchpointAnalyticsService", ChangeKind.ServiceStartType, "HpTouchpointAnalyticsService", true)]
    [InlineData(@"task:\PowerENGAGE", ChangeKind.ScheduledTask, @"\PowerENGAGE", true)]
    public void Targets_parse_and_say_if_the_Agent_is_needed(string target, ChangeKind kind, string name, bool admin)
    {
        Assert.Equal((kind, name), StartupFixTarget.Parse(target));
        Assert.Equal(admin, StartupFixTarget.NeedsAdmin(target));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("Teams")]
    [InlineData("app:")]
    [InlineData("app:SecurityHealth")]
    [InlineData("app:hklm:SecurityHealth")]
    [InlineData("app:hklm:RemotePCDiagnostics")]
    [InlineData(@"app:folder:..\evil.lnk")]
    [InlineData("app:hklmfolder:..")]
    [InlineData(@"app:uwp:one\two\three")]
    [InlineData("service:WinDefend")]
    [InlineData("service:BackupSvc")]
    [InlineData(@"task:\Microsoft\Windows\UpdateOrchestrator\Schedule Scan")]
    public void Targets_outside_the_list_are_refused(string? target)
    {
        Assert.Null(StartupFixTarget.Parse(target));
        Assert.False(StartupFix.Plan(new(RemediationKind.DisableStartupItem, "x", target ?? ""), "x", null).Allowed);
    }

    [Theory]
    [InlineData("hklmfolder:Shared.lnk", true)]
    [InlineData(@"hklmfolder:..\Shared.lnk", false)]
    [InlineData("folder:Mine.lnk", false)] // this account's folder never goes to the Agent
    public void The_Agent_takes_only_plain_file_names(string target, bool allowed) =>
        Assert.Equal(allowed, AdminSettingsRules.Refusal(new(AdminPipeSetting.StartupApproved, Target: target, Bytes: Off)) is null);

    private sealed class Sys : IMemorySystem
    {
        public Dictionary<string, byte[]?> Switches = [];
        public Dictionary<string, string> Start = [];
        public string Task = "Ready";
        public Exception? Fail;
        public byte[]? GetStartupApproved(string n) => Switches.GetValueOrDefault(n);
        public void SetStartupApproved(string n, byte[]? v)
        {
            if (Fail is not null) throw Fail;
            // A Store app keeps its State as a number, as WindowsMemorySystem does.
            Switches[n] = n.StartsWith("uwp:", StringComparison.Ordinal) ? BitConverter.GetBytes(v is { Length: 4 } ? BitConverter.ToInt32(v) : StartupParsing.IsEnabled(v) ? 2 : 1) : v;
        }
        public string GetServiceStartType(string n) => Start.GetValueOrDefault(n, "Automatic");
        public void SetServiceStartType(string n, string t) => Start[n] = t;
        public Task<string?> GetScheduledTaskStateAsync(string p, CancellationToken ct) => System.Threading.Tasks.Task.FromResult<string?>(Task);
        public Task<string?> SetScheduledTaskEnabledAsync(string p, bool on, CancellationToken ct) { Task = on ? "Ready" : "Disabled"; return System.Threading.Tasks.Task.FromResult<string?>(Task); }

        public MemoryReading ReadMemory() => new(16L << 30, 4L << 30);
        public Task<MemorySnapshot> CaptureAsync(IReadOnlyList<ServiceInfo> s, CancellationToken ct) => System.Threading.Tasks.Task.FromResult(new MemorySnapshot(ReadMemory(), []));
        private static Task<ActionOutcome> Ok() => System.Threading.Tasks.Task.FromResult(new ActionOutcome(true, ""));
        public Task<ActionOutcome> CloseAppAsync(string p, CancellationToken ct) => Ok();
        public Task<ActionOutcome> ForceCloseAppAsync(string p, CancellationToken ct) => Ok();
        public Task<ActionOutcome> RunCommandAsync(string f, IReadOnlyList<string> a, CancellationToken ct) => Ok();
        public bool IsBrowserRunning(BrowserKind k) => false;
        public string? ReadBrowserLocalState(BrowserKind k) => null;
        public void WriteBrowserLocalState(BrowserKind k, string json) { }
        public void OpenUri(string uri) { }
        public bool? GetTransparency() => true;
        public void SetTransparency(bool on) { }
        public Task<ActionOutcome> EnableAutoPageFileAsync(CancellationToken ct) => Ok();
        public Task<string?> ReadPageFileSettingsAsync(CancellationToken ct) => System.Threading.Tasks.Task.FromResult<string?>(null);
        public Task<ActionOutcome> RestorePageFileAsync(string s, CancellationToken ct) => Ok();
    }

    private sealed class NoLauncher : IProcessLauncher
    {
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct) => Task.FromResult(new ProcessResult(0, "", ""));
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? onOutputLine) => RunAsync(fileName, arguments, timeout, ct);
    }

    private static AreaAction Fix(string target) => new(RemediationKind.DisableStartupItem, "Turn off at startup", target, "Teams");

    [Theory]
    [InlineData("app:Teams")]
    [InlineData("app:hklm:Teams")]
    [InlineData("app:folder:Teams.lnk")]
    [InlineData(@"app:uwp:MSTeams_8wekyb3d8bbwe\TeamsTfwStartupTask")]
    [InlineData("service:LenovoVantageService")]
    [InlineData(@"task:\PowerENGAGE")]
    public async Task Fix_turns_it_off_and_undo_puts_back_what_was_there(string target)
    {
        var ct = TestContext.Current.CancellationToken;
        var sys = new Sys();
        var (kind, name) = StartupFixTarget.Parse(target)!.Value;
        if (kind == ChangeKind.StartupApp) sys.Switches[name] = name.StartsWith("uwp:", StringComparison.Ordinal) ? BitConverter.GetBytes(2) : On;
        var runner = new SystemCommandRunner(new NoLauncher());
        var journal = new MemoryChangeJournal();
        var service = new RemediationService(runner, journal: journal, memory: sys);

        var result = await service.ExecuteAsync(Fix(target), ct);
        Assert.True(result.Success, result.Message);
        bool IsOn() => kind switch
        {
            ChangeKind.ServiceStartType => sys.GetServiceStartType(name) == "Automatic",
            ChangeKind.ScheduledTask => sys.Task == "Ready",
            _ => name.StartsWith("uwp:", StringComparison.Ordinal) ? sys.Switches[name]![0] == 2 : sys.Switches[name]!.SequenceEqual(On),
        };
        Assert.False(IsOn());
        Assert.Equal((kind, name), (Assert.Single(journal.All).Kind, journal.All[0].Target));

        // Again: nothing changes and the first "before" stays.
        Assert.True((await service.ExecuteAsync(Fix(target), ct)).Success);
        Assert.Single(journal.All);

        var undo = await new UndoService(journal, runner, sys).UndoAllAsync("test", ct);
        Assert.True(Assert.Single(undo.Items).Success, undo.Items[0].Message);
        Assert.True(IsOn());
    }

    [Fact]
    public async Task Fix_that_needs_a_missing_Agent_says_so_and_journals_nothing()
    {
        var journal = new MemoryChangeJournal();
        var service = new RemediationService(new SystemCommandRunner(new NoLauncher()), journal: journal, memory: new Sys { Fail = new AdminRequiredException("The Agent isn't connected.") });
        var result = await service.ExecuteAsync(Fix("app:hklm:Teams"), TestContext.Current.CancellationToken);
        Assert.Equal((false, "The Agent isn't connected."), (result.Success, result.Message));
        Assert.Empty(journal.All);
    }

    [Fact]
    public async Task Workflow_offers_it_unticked_and_drops_it_once_done()
    {
        var result = await new StartupItemsModule(new FakeRegistry(Registry()), new FakeWmi(), new FakeFiles(Files())).RefreshAsync(null, TestContext.Current.CancellationToken);
        var fixes = FixCatalog.Build([result], []).Where(f => f.Remediation?.Kind == RemediationKind.DisableStartupItem).ToList();
        Assert.Contains(fixes, f => f.Remediation!.Target == "app:Teams");
        Assert.All(fixes, f => Assert.False(f.DefaultOn));
        Assert.All(fixes, f => Assert.Equal(StartupFixTarget.NeedsAdmin(f.Remediation!.Target), f.NeedsAdmin));
        Assert.Equal(UndoSupport.Full, Undoability.Of(RemediationKind.DisableStartupItem));
        var done = ChangeRecord.New(ChangeKind.StartupApp, "Teams", null, "x", "test");
        Assert.True(FixCatalog.IsAlreadyApplied(fixes.Single(f => f.Remediation!.Target == "app:Teams"), [done]));
    }

    // ---- recording ----

    [Fact]
    public async Task Startup_files_are_recorded_scrubbed_and_replayed()
    {
        var ct = TestContext.Current.CancellationToken;
        var snapshot = Files() with { Programs = [Fact(@"""C:\Users\buddy\Teams.exe""", "Microsoft Corporation")] };
        var call = new RecordingScrubber("PC1", ["buddy"]).Scrub(RecordedCall.FromStartup(snapshot));
        Assert.DoesNotContain("buddy", call.StdOut);
        var back = await new RecordingReplay(new MachineRecording { Calls = [call] }).StartupFiles.ReadAsync([], ct);
        Assert.Null(back.Error);
        Assert.Equal(snapshot.Folder, back.Folder);
        Assert.Equal(snapshot.StoreApps, back.StoreApps);
        Assert.Equal("Not in the recording.", (await new RecordingReplay(new MachineRecording { Calls = [] }).StartupFiles.ReadAsync([], ct)).Error);
        Assert.NotNull(StartupFilesSnapshot.FromJson("{garbage").Error);
    }
}
