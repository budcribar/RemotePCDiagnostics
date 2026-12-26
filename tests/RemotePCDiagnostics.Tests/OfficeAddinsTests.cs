using RemotePCDiagnostics.Core;
using System.Text.Json;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Office;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Recording;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.Modules.OfficeAddins;
using Addins = RemotePCDiagnostics.Core.Office.OfficeAddins;
using Root = RemotePCDiagnostics.Core.DataSources.RegistryRoot;

namespace RemotePCDiagnostics.Tests;

/// <summary>The Outlook &amp; Office add-ins check (load times, data files, offline settings) and its "Turn off" fix.</summary>
public class OfficeAddinsTests
{
    private const string AppPaths = @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\";
    private const string OutlookAddins = @"Software\Microsoft\Office\Outlook\Addins";
    private const string Office16 = @"Software\Microsoft\Office\16.0\";
    private const string Policy16 = @"Software\Policies\Microsoft\Office\16.0\";
    private static readonly DateTimeOffset Now = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);

    // ---- reading the registry ----

    [Fact]
    public async Task Reads_each_addin_with_its_load_times_and_this_accounts_setting_wins()
    {
        var reg = Pc();
        reg.Set(Root.LocalMachine, OutlookAddins + @"\Contoso.Crm", ("FriendlyName", "Contoso CRM"), ("LoadBehavior", 3));
        reg.Set(Root.LocalMachine, OutlookAddins + @"\Off.ByUser", ("FriendlyName", "Off by user"), ("LoadBehavior", 3));
        reg.Set(Root.CurrentUser, OutlookAddins + @"\Off.ByUser", ("LoadBehavior", 2));
        reg.Set(Root.CurrentUser, OutlookAddins + @"\Mine.Only", ("FriendlyName", "@mine.dll,-101"), ("LoadBehavior", 9));
        reg.Set(Root.CurrentUser, OutlookAddins + @"\Left.Behind", ("FriendlyName", "Uninstalled"));
        reg.Set(Root.CurrentUser, Office16 + @"Outlook\AddInLoadTimes", ("Contoso.Crm", Times(900, 4200, 1500, 2000, 1800)));

        var r = await Addins.ReadAsync(reg, CancellationToken.None);

        Assert.Null(r.Error);
        Assert.Equal(["Outlook"], r.Apps);
        Assert.Equal(["Contoso.Crm", "Mine.Only", "Off.ByUser"], r.Addins.Select(a => a.ProgId));
        var crm = r.Addins[0];
        Assert.Equal(("Contoso CRM", AddinLoad.AtStart, 1800, true), (crm.Name, crm.Load, crm.MedianMs, crm.IsSlow));
        Assert.Equal([900, 4200, 1500, 2000, 1800], crm.LoadTimesMs);
        Assert.Equal(("Mine.Only", AddinLoad.WhenNeeded), (r.Addins[1].Name, r.Addins[1].Load));
        Assert.Equal(AddinLoad.Off, r.Addins[2].Load);
    }

    [Theory]
    [InlineData("x86", true)]
    [InlineData("x64", false)]
    public async Task Only_addins_of_Offices_own_bitness_count(string platform, bool is32)
    {
        var reg = Pc();
        reg.Set(Root.LocalMachine, @"SOFTWARE\Microsoft\Office\ClickToRun\Configuration", ("Platform", platform));
        reg.Set(Root.LocalMachine, OutlookAddins + @"\Addin.64", ("LoadBehavior", 3));
        reg.Set32(OutlookAddins + @"\Addin.32", ("LoadBehavior", 3));
        reg.Set(Root.LocalMachine, @"SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software\" + (is32 ? @"Wow6432Node\" : "") + @"Microsoft\Office\Outlook\Addins\Virtual.Addin",
            ("LoadBehavior", 3));

        var r = await Addins.ReadAsync(reg, CancellationToken.None);

        Assert.Equal([is32 ? "Addin.32" : "Addin.64", "Virtual.Addin"], r.Addins.Select(a => a.ProgId));
    }

    [Fact]
    public async Task An_organizations_policy_decides_and_leaves_nothing_to_turn_off()
    {
        var reg = Pc();
        foreach (var id in new[] { "Always.On", "Blocked.Addin", "Users.Choice" })
            reg.Set(Root.LocalMachine, OutlookAddins + "\\" + id, ("LoadBehavior", 3));
        reg.Set(Root.CurrentUser, Office16 + @"Outlook\AddInLoadTimes", ("Always.On", Times(3000, 3000, 3000)), ("Blocked.Addin", Times(3000, 3000, 3000)));
        reg.Set(Root.CurrentUser, Policy16 + @"Outlook\Resiliency\AddinList", ("Always.On", "1"), ("Blocked.Addin", "0"), ("Users.Choice", "2"));

        var r = await Addins.ReadAsync(reg, CancellationToken.None);

        Assert.Equal([AddinPolicy.AlwaysOn, AddinPolicy.Blocked, AddinPolicy.None], r.Addins.Select(a => a.Policy));
        Assert.True(r.Addins[0].IsSlow);
        Assert.False(r.Addins[0].CanTurnOff);
        Assert.False(r.Addins[1].IsSlow);
        var row = OfficeAddinReport.Build(r, new([]), Now).Cards[0].Rows.Single(x => x.Key == "Outlook|Always.On");
        Assert.Equal(AreaLevel.Warning, row.Level);
        Assert.Null(row.Actions);
    }

    [Fact]
    public async Task Offline_settings_come_from_the_default_profile()
    {
        var reg = Pc();
        reg.Set(Root.CurrentUser, Office16 + "Outlook", ("DefaultProfile", "Work"));
        reg.Set(Root.CurrentUser, Office16 + @"Outlook\Profiles\Work\aaaa", ("00036601", "84190000"), ("00036649", "0c000000"));
        reg.Set(Root.CurrentUser, Office16 + @"Outlook\Profiles\Work\bbbb", ("001f3001", "ff"));

        var cache = (await Addins.ReadAsync(reg, CancellationToken.None)).Cache;

        Assert.Equal(new OutlookCache(Cached: true, SharedFolders: true, SyncMonths: 12, SyncDays: null, HeadersOnly: false), cache);
    }

    [Fact]
    public async Task Cached_mode_off_and_policies_are_read()
    {
        var reg = Pc();
        reg.Set(Root.CurrentUser, Office16 + "Outlook", ("DefaultProfile", "Work"));
        reg.Set(Root.CurrentUser, Office16 + @"Outlook\Profiles\Work\aaaa", ("00036601", "04160000"));
        Assert.False((await Addins.ReadAsync(reg, CancellationToken.None)).Cache!.Cached);

        reg.Set(Root.CurrentUser, Office16 + @"Outlook\Profiles\Work\aaaa", ("00036601", "84190000"), ("00036649", "0c000000"));
        reg.Set(Root.CurrentUser, Policy16 + @"Outlook\Cached Mode", ("CacheOthersMail", 0), ("SyncWindowSetting", 0), ("CachedExchangeMode", 1));
        var cache = (await Addins.ReadAsync(reg, CancellationToken.None)).Cache!;
        Assert.True(cache.Cached);
        Assert.False(cache.SharedFolders);
        Assert.True(cache.KeepsAllMail);
        Assert.True(cache.HeadersOnly);
    }

    [Fact]
    public async Task No_mail_account_means_no_offline_settings_card()
    {
        var report = await Run(Pc());
        Assert.Equal(["office-addins", "outlook-files"], report.Cards.Select(c => c.Id));
        Assert.Equal(DiagnosticStatus.Ok, report.Status);
    }

    [Fact]
    public async Task Without_Office_the_check_is_not_available_and_an_unreadable_registry_is_not_a_pass()
    {
        Assert.True((await Run(new FakeRegistry())).NotOnThisPc);
        Assert.NotNull((await Run(new FakeRegistry { Error = "Access denied" })).CouldNotRunReason);
    }

    // ---- what counts as slow ----

    [Theory]
    [InlineData(3, new[] { 1000, 1000, 1000 }, true)]
    [InlineData(3, new[] { 999, 999, 9000 }, false)] // one bad start
    [InlineData(3, new[] { 5000, 5000 }, false)] // too few starts to tell
    [InlineData(9, new[] { 5000, 5000, 5000 }, false)] // loaded when it's needed, so it doesn't hold up the start
    [InlineData(2, new[] { 5000, 5000, 5000 }, false)] // already off
    public void An_addin_is_slow_only_when_several_starts_say_so(int loadBehavior, int[] times, bool slow) =>
        Assert.Equal(slow, Addin(loadBehavior, times).IsSlow);

    [Fact]
    public void A_slow_addin_is_listed_first_with_a_turn_off_button()
    {
        var report = OfficeAddinReport.Build(Reading([Addin(3, [10, 10, 10], "Fast.One"), Addin(3, [2500, 2500, 2500], "Slow.One")]), new([]), Now);

        var card = report.Cards[0];
        Assert.Equal(DiagnosticStatus.Warning, report.Status);
        Assert.Contains("Slow.One slows Outlook by 2.5", card.Headline);
        var action = Assert.Single(card.Rows[0].Actions!);
        Assert.Equal((RemediationKind.DisableOfficeAddin, "Outlook|Slow.One"), (action.Kind, action.Target));
        Assert.Null(card.Rows[1].Actions);
    }

    [Theory]
    [InlineData(20, "Outlook spends under 0.1 s loading")]
    [InlineData(400, "Outlook spends about 0.4 s loading")]
    public void Says_how_long_Outlook_spends_on_addins(int ms, string text) =>
        Assert.StartsWith(text, OfficeAddinReport.Build(Reading([Addin(3, [ms, ms, ms])]), new([]), Now).Cards[0].Meta);

    // ---- data files ----

    [Fact]
    public void Only_a_mailbox_in_use_that_is_large_is_a_problem()
    {
        OutlookDataFiles Files(long gb, int daysOld, string name = "mailbox.ost", bool network = false) => new([new(name, gb << 30, Now.AddDays(-daysOld), network)]);
        AreaCard Card(OutlookDataFiles f) => OfficeAddinReport.Build(Reading([]), f, Now).Cards.Single(c => c.Id == "outlook-files");

        Assert.Equal(AreaLevel.Ok, Card(Files(10, 0)).Level);
        Assert.Equal(AreaLevel.Warning, Card(Files(30, 0)).Level);
        Assert.Equal(AreaLevel.Ok, Card(Files(30, 90)).Level);
        Assert.Contains("limit", Card(Files(49, 0)).Rows[0].Detail);
        Assert.Contains("network", Card(Files(1, 0, "old.pst", network: true)).Rows[0].Detail);
        Assert.Equal(AreaLevel.Ok, Card(Files(1, 0, network: true)).Level);
    }

    [Fact]
    public void Offline_settings_warn_only_when_the_mailbox_copy_is_large()
    {
        var reading = Reading([]) with { Cache = new(true, SharedFolders: true, SyncMonths: 0, SyncDays: null, HeadersOnly: false) };
        AreaCard Card(long gb) => OfficeAddinReport.Build(reading, new([new("mailbox.ost", gb << 30, Now)]), Now).Cards.Single(c => c.Id == "outlook-cache");

        Assert.Equal(AreaLevel.Ok, Card(2).Level);
        Assert.Equal(AreaLevel.Warning, Card(30).Level);
        Assert.Contains("the whole mailbox and shared folders", Card(30).Headline);
    }

    [Fact]
    public void Lists_Outlook_files_without_the_mail_address_in_their_names()
    {
        var folder = Directory.CreateTempSubdirectory("rpcd-outlook-");
        try
        {
            File.WriteAllBytes(Path.Combine(folder.FullName, "pat@example.com.ost"), new byte[2048]);
            File.WriteAllBytes(Path.Combine(folder.FullName, "pat@example.com.pst"), new byte[10]);
            File.WriteAllBytes(Path.Combine(folder.FullName, "Old mail.pst"), new byte[10]);
            File.WriteAllText(Path.Combine(folder.FullName, "notes.txt"), "x");

            var files = new LocalOutlookDataFileSource([folder.FullName, Path.Combine(folder.FullName, "missing")]).Read();

            Assert.Null(files.Error);
            Assert.Equal(["archive.pst", "mailbox.ost", "Old mail.pst"], files.Files.Select(f => f.Name).Order(StringComparer.OrdinalIgnoreCase));
            Assert.Equal(2048, files.Files.Single(f => !f.IsArchive).Bytes);
        }
        finally { folder.Delete(recursive: true); }
    }

    // ---- the fix ----

    [Theory]
    [InlineData("Outlook|Contoso.Crm", true)]
    [InlineData("excel|Contoso Add-in 2", true)]
    [InlineData("Access|Contoso.Crm", false)]
    [InlineData("Outlook|", false)]
    [InlineData(@"Outlook|..\..\Run", false)]
    [InlineData(@"Outlook|A\B", false)]
    [InlineData("Outlook|A|B", false)]
    [InlineData("", false)]
    public void Only_an_addin_of_a_known_app_is_a_fix_target(string target, bool ok) => Assert.Equal(ok, Addins.TryParseTarget(target, out _, out _));

    [Theory]
    [InlineData(@"HKCU\Software\Microsoft\Office\Outlook\Addins\Contoso.Crm|LoadBehavior", true)]
    [InlineData(@"HKLM\Software\Microsoft\Office\Outlook\Addins\Contoso.Crm|LoadBehavior", false)]
    [InlineData(@"HKCU\Software\Microsoft\Office\Outlook\Addins\Contoso.Crm|FriendlyName", false)]
    [InlineData(@"HKCU\Software\Microsoft\Office\Outlook\Addins\A\B|LoadBehavior", false)]
    [InlineData(@"HKCU\Software\Microsoft\Office\Outlook\Addins\|LoadBehavior", false)]
    [InlineData(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run|LoadBehavior", false)]
    public void Undo_can_write_nothing_but_an_addins_LoadBehavior(string target, bool ok) => Assert.Equal(ok, RegistryAllowlist.Find(target) is not null);

    [Fact]
    public async Task Turning_an_addin_off_is_undone_by_removing_the_value_and_the_key_it_made()
    {
        var sys = new Tweaks();
        foreach (var k in RegistryKeyCleanup.Chain(OutlookAddins)) sys.Keys.Add(k);
        var journal = new Journal();
        var setting = Addins.Setting("Outlook", "Contoso.Crm");

        var res = await new RemediationService(new SystemCommandRunner(), journal: journal, registryTweaks: sys).ExecuteAsync(Fix, CancellationToken.None);

        Assert.True(res.Success, res.Message);
        Assert.Equal(2, sys.Values[setting.Target]);
        var change = Assert.Single(journal.All);
        Assert.Equal((ChangeKind.RegistryValue, setting.Target, setting.Key), (change.Kind, change.Target, change.CreatedKey));

        var undo = await new UndoService(journal, new SystemCommandRunner(), memory: sys).UndoAllAsync("test", CancellationToken.None);

        Assert.Equal(1, undo.Succeeded);
        Assert.False(sys.Values.ContainsKey(setting.Target));
        Assert.DoesNotContain(setting.Key, sys.Keys);
        Assert.Contains(OutlookAddins, sys.Keys);
    }

    [Fact]
    public async Task An_addin_installed_for_this_account_gets_its_own_value_back()
    {
        var sys = new Tweaks();
        var setting = Addins.Setting("Outlook", "Contoso.Crm");
        foreach (var k in RegistryKeyCleanup.Chain(setting.Key)) sys.Keys.Add(k);
        sys.Values[setting.Target] = 3;
        var journal = new Journal();

        Assert.True((await new RemediationService(new SystemCommandRunner(), journal: journal, registryTweaks: sys).ExecuteAsync(Fix, CancellationToken.None)).Success);
        await new UndoService(journal, new SystemCommandRunner(), memory: sys).UndoAllAsync("test", CancellationToken.None);

        Assert.Equal(3, sys.Values[setting.Target]);
        Assert.Contains(setting.Key, sys.Keys);
    }

    [Fact]
    public async Task Nothing_is_recorded_when_it_was_off_already_or_Windows_refuses()
    {
        var journal = new Journal();
        var off = new Tweaks();
        off.Values[Addins.Setting("Outlook", "Contoso.Crm").Target] = 2;
        Assert.True((await new RemediationService(new SystemCommandRunner(), journal: journal, registryTweaks: off).ExecuteAsync(Fix, CancellationToken.None)).Success);
        Assert.False((await new RemediationService(new SystemCommandRunner(), journal: journal, registryTweaks: new Tweaks { Refuse = true }).ExecuteAsync(Fix, CancellationToken.None)).Success);
        var bad = Fix with { Target = @"Outlook|..\Run" };
        Assert.False((await new RemediationService(new SystemCommandRunner(), journal: journal, registryTweaks: new Tweaks()).ExecuteAsync(bad, CancellationToken.None)).Success);
        Assert.Empty(journal.All);
    }

    [Fact]
    public void The_service_workflow_offers_it_unticked_and_not_again_once_done()
    {
        var report = OfficeAddinReport.Build(Reading([Addin(3, [2500, 2500, 2500])]), new([]), Now);
        var results = new[] { new DiagnosticResult(ModuleSlugs.OfficeAddins, report.Status, report.Summary, Now, report) };

        var fix = Assert.Single(FixCatalog.Build(results, Array.Empty<MemorySuggestion>(), new RemediationService(new SystemCommandRunner())));

        Assert.False(fix.DefaultOn);
        Assert.False(fix.NeedsAdmin);
        Assert.False(fix.Slow);
        Assert.Equal(UndoSupport.Full, fix.Undo);
        var done = ChangeRecord.New(ChangeKind.RegistryValue, Addins.Setting("Outlook", "Contoso.Crm").Target, null, "Turned off", "test");
        Assert.True(FixCatalog.IsAlreadyApplied(fix, [done]));
        Assert.False(FixCatalog.IsAlreadyApplied(fix, []));
    }

    // ---- recordings ----

    [Fact]
    public async Task A_scrubbed_recording_gives_the_same_report_and_keeps_no_mail_address()
    {
        const string profile = "pat@example.com";
        var reg = Pc();
        reg.Set(Root.LocalMachine, OutlookAddins + @"\Contoso.Crm", ("FriendlyName", "Contoso CRM"), ("LoadBehavior", 3));
        reg.Set(Root.CurrentUser, Office16 + @"Outlook\AddInLoadTimes", ("Contoso.Crm", Times(2000, 2000, 2000)));
        reg.Set(Root.CurrentUser, Office16 + "Outlook", ("DefaultProfile", profile));
        reg.Set(Root.CurrentUser, Office16 + @"Outlook\Profiles\" + profile + @"\aaaa", ("00036601", "84190000"));
        var recorder = new CallRecorder();
        var live = await Run(new RecordingRegistrySource(reg, recorder), new RecordingOutlookDataFileSource(new Files(new([new("mailbox.ost", 30L << 30, Now)])), recorder));

        var recording = new RecordingScrubber("PC", ["user"]).Scrub(new MachineRecording { CapturedAt = Now, Calls = recorder.Snapshot() });
        Assert.DoesNotContain(profile, JsonSerializer.Serialize(recording), StringComparison.OrdinalIgnoreCase);

        var replay = new RecordingReplay(recording);
        var again = await Run(replay.Registry, replay.OutlookFiles);
        Assert.Equal(["office-addins", "outlook-files", "outlook-cache"], again.Cards.Select(c => c.Id));
        Assert.Equal(JsonSerializer.Serialize(live), JsonSerializer.Serialize(again));
    }

    // ---- helpers ----

    private static readonly AreaAction Fix = new(RemediationKind.DisableOfficeAddin, "Turn off", "Outlook|Contoso.Crm", "Contoso CRM in Outlook");

    private static OfficeAddin Addin(int loadBehavior, int[] times, string id = "Contoso.Crm") => new("Outlook", id, id, null, loadBehavior, times);

    private static OfficeAddinReading Reading(IReadOnlyList<OfficeAddin> addins) => new(["Outlook"], addins, null, Addins.DefaultDataFileLimitBytes);

    /// <summary>AddInLoadTimes as Office writes it: the count, then each time in ms, as 32-bit little-endian numbers.</summary>
    private static string Times(params int[] ms) =>
        Convert.ToHexStringLower([.. BitConverter.GetBytes(ms.Length), .. ms.SelectMany(BitConverter.GetBytes)]);

    private static FakeRegistry Pc()
    {
        var reg = new FakeRegistry();
        reg.Set(Root.LocalMachine, AppPaths + "OUTLOOK.EXE", ("Path", @"C:\Program Files\Microsoft Office\Root\Office16\"));
        return reg;
    }

    private static async Task<AreaReport> Run(IRegistrySource registry, IOutlookDataFileSource? files = null)
    {
        var result = await new OfficeAddinsModule(registry, files ?? new Files(new([])), new FixedClock()).RefreshAsync(null, CancellationToken.None);
        return Assert.IsType<AreaReport>(result.Payload);
    }

    private sealed class FixedClock : TimeProvider { public override DateTimeOffset GetUtcNow() => Now; }

    private sealed class Files(OutlookDataFiles files) : IOutlookDataFileSource { public OutlookDataFiles Read(CancellationToken ct = default) => files; }

    /// <summary>A small registry: keys with values; binary values are given as the hex text a binary read returns.</summary>
    private sealed class FakeRegistry : IRegistrySource
    {
        private readonly Dictionary<string, Dictionary<string, object>> _keys = new(StringComparer.OrdinalIgnoreCase);
        public string? Error { get; init; }

        public void Set(Root root, string path, params (string Name, object Value)[] values) =>
            _keys[new RegistryRead(root, path, []).Location + "\\" + path] = values.ToDictionary(v => v.Name, v => v.Value, StringComparer.OrdinalIgnoreCase);

        public void Set32(string path, params (string Name, object Value)[] values) =>
            _keys["HKLM (32-bit)\\" + path] = values.ToDictionary(v => v.Name, v => v.Value, StringComparer.OrdinalIgnoreCase);

        public Task<WmiQueryResult> ReadAsync(RegistryRead read, CancellationToken ct = default)
        {
            if (Error is not null) return Task.FromResult(WmiQueryResult.Failed(read.Location, read.Describe(), Error));
            var path = read.Location + "\\" + read.Path;
            var rows = _keys.Where(k => read.SubKeys
                    ? k.Key.StartsWith(path + "\\", StringComparison.OrdinalIgnoreCase) && !k.Key[(path.Length + 1)..].Contains('\\')
                    : k.Key.Equals(path, StringComparison.OrdinalIgnoreCase))
                .Select(k =>
                {
                    var values = read.Values.Where(k.Value.ContainsKey).ToDictionary(v => v, v => JsonSerializer.SerializeToElement(k.Value[v]), StringComparer.OrdinalIgnoreCase);
                    if (read.SubKeys) values[RegistryRead.KeyColumn] = JsonSerializer.SerializeToElement(k.Key[(path.Length + 1)..]);
                    return new WmiRow(values);
                }).ToList();
            return Task.FromResult(new WmiQueryResult(read.Location, read.Describe(), rows));
        }
    }

    private sealed class Journal : IChangeJournal
    {
        private readonly List<ChangeRecord> _records = [];
        public event Action? Changed;
        public IReadOnlyList<ChangeRecord> All => _records.AsReadOnly();
        public void Add(ChangeRecord record) { _records.Add(record); Changed?.Invoke(); }
        public void Remove(Guid id) { _records.RemoveAll(r => r.Id == id); Changed?.Invoke(); }
        public void RemoveLatest(ChangeKind kind, string target)
        {
            var idx = _records.FindLastIndex(r => r.Kind == kind && string.Equals(r.Target, target, StringComparison.OrdinalIgnoreCase));
            if (idx < 0) return;
            _records.RemoveAt(idx);
            Changed?.Invoke();
        }
        public void Clear() { _records.Clear(); Changed?.Invoke(); }
    }

    private sealed class Tweaks : IMemorySystem
    {
        public Dictionary<string, int> Values { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Keys { get; } = new(StringComparer.OrdinalIgnoreCase);
        public bool Refuse { get; init; }

        public int? ReadDword(RegistrySetting s) => Values.TryGetValue(s.Target, out var v) ? v : null;
        public void WriteDword(RegistrySetting s, int value)
        {
            if (Refuse) throw new UnauthorizedAccessException("Access denied");
            Values[s.Target] = value;
            Keys.Add(s.Key);
        }
        public void DeleteDword(RegistrySetting s) => Values.Remove(s.Target);
        public bool RegistryKeyExists(Core.Changes.RegistryRoot root, string subKey) => Keys.Contains(subKey);
        public bool DeleteRegistryKeyIfEmpty(Core.Changes.RegistryRoot root, string key)
        {
            if (!RegistryKeyCleanup.IsCleanupKey(root, key) || Values.Keys.Any(v => v.Contains(key + "|", StringComparison.OrdinalIgnoreCase))) return false;
            return Keys.Remove(key);
        }

        public MemoryReading ReadMemory() => new(16L << 30, 8L << 30);
        public Task<MemorySnapshot> CaptureAsync(IReadOnlyList<ServiceInfo> s, CancellationToken ct) => Task.FromResult(new MemorySnapshot(ReadMemory(), []));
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
    }
}
