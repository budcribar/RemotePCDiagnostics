using System.Text.Json;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Recording;

namespace RemotePCDiagnostics.Tests;

/// <summary>The browsers' graphics acceleration settings and Firefox's add-ons, from their files to the cards of Programs &amp; updates.</summary>
public sealed class BrowserSourceTests : IDisposable
{
    private static readonly DateTime Now = new(2026, 12, 24, 12, 0, 0, DateTimeKind.Utc);
    private readonly string _root = Directory.CreateTempSubdirectory("rpcd-browsers-").FullName;
    public void Dispose() => Directory.Delete(_root, recursive: true);

    private string Local => Path.Combine(_root, "Local");
    private string Roaming => Path.Combine(_root, "Roaming");
    private string Programs => Path.Combine(_root, "Programs");
    private string FirefoxRoot => Path.Combine(Roaming, "Mozilla", "Firefox");

    private static string Write(string text, params string[] path)
    {
        var file = Path.Combine(path);
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, text);
        return file;
    }

    private Task<BrowserSnapshot> Read(FakeRegistry? registry = null) =>
        new WindowsBrowserSource(registry ?? new(), new BrowserFolders(Local, Roaming, [Programs]), () => Now).ReadAsync(TestContext.Current.CancellationToken);

    private void InstallChrome(string localState)
    {
        Write("", Programs, "Google", "Chrome", "Application", "chrome.exe");
        Write(localState, Local, "Google", "Chrome", "User Data", "Local State");
    }

    private string InstallFirefox(string prefs, string? extensions = null)
    {
        Write("", Programs, "Mozilla Firefox", "firefox.exe");
        Write("[Install308046B0AF4A39CB]\nDefault=Profiles/abc.default-release\nLocked=1\n\n[Profile1]\nName=default\nIsRelative=1\nPath=Profiles/old.default\nDefault=1\n\n"
            + "[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/abc.default-release\n", FirefoxRoot, "profiles.ini");
        var profile = Path.Combine(FirefoxRoot, "Profiles", "abc.default-release");
        Write(prefs, profile, "prefs.js");
        if (extensions is not null) Write(extensions, profile, "extensions.json");
        return profile;
    }

    private const string AddOnsJson = """
    {"schemaVersion":37,"addons":[
      {"id":"uBlock0@raymondhill.net","version":"1.61.0","type":"extension","location":"app-profile","active":true,"userDisabled":false,"appDisabled":false,"installDate":1760443200000,"foreignInstall":false,"blocklistState":0,"defaultLocale":{"name":"uBlock Origin"}},
      {"id":"toolbar@example.com","version":"2.0","type":"extension","location":"winreg-app-global","active":false,"userDisabled":true,"appDisabled":false,"foreignInstall":true,"defaultLocale":{"name":"Example Toolbar"}},
      {"id":"old@example.com","version":"0.9","type":"extension","location":"app-profile","active":false,"userDisabled":false,"appDisabled":true,"defaultLocale":{"name":"Abandoned Helper"}},
      {"id":"bad@example.com","version":"1.0","type":"extension","location":"app-profile","active":false,"appDisabled":true,"blocklistState":2,"defaultLocale":{"name":null}},
      {"id":"formautofill@mozilla.org","version":"1.0","type":"extension","location":"app-builtin","active":true,"defaultLocale":{"name":"Form Autofill"}},
      {"id":"newtab@mozilla.org","version":"1.0","type":"extension","location":"app-system-addons","active":true,"defaultLocale":{"name":"New Tab"}},
      {"id":"dark@mozilla.org","version":"1.0","type":"theme","location":"app-profile","active":true,"defaultLocale":{"name":"Dark"}},
      "not an object"
    ]}
    """;

    [Theory]
    [InlineData("""{"hardware_acceleration_mode":{"enabled":false}}""", true, false)]
    [InlineData("""{"hardware_acceleration_mode":{"enabled":true},"hardware_acceleration_mode_previous":true}""", true, true)]
    [InlineData("""{"hardware_acceleration_mode_previous":true}""", true, null)]
    [InlineData("""{"hardware_acceleration_mode":{}}""", true, null)]
    [InlineData("""{"hardware_acceleration_mode":{"enabled":"no"}}""", false, null)]
    [InlineData("""{"hardware_acceleration_mode":3}""", false, null)]
    [InlineData("[]", false, null)]
    [InlineData("{half", false, null)]
    [InlineData(null, false, null)]
    public void Chromium_setting(string? json, bool read, bool? on)
    {
        Assert.Equal(read, BrowserFiles.TryReadChromiumAcceleration(json, out var value));
        Assert.Equal(on, value);
    }

    [Theory]
    [InlineData("user_pref(\"layers.acceleration.disabled\", true);", false)]
    [InlineData("// comment\r\nuser_pref(\"gfx.webrender.software\", true);\r\n", false)]
    [InlineData("user_pref(\"layers.acceleration.disabled\", false);", null)]
    [InlineData("user_pref(\"layers.acceleration.disabled\", true);\nuser_pref(\"layers.acceleration.disabled\", false);", null)]
    [InlineData("user_pref(\"my.layers.acceleration.disabled\", true);", null)]
    [InlineData("//user_pref(\"layers.acceleration.disabled\", true);", null)]
    [InlineData("user_pref(\"layers.acceleration.disabled\", 1);\nuser_pref(\"layers.acceleration.disabled\"", null)]
    [InlineData(null, null)]
    public void Firefox_setting(string? prefs, bool? on) => Assert.Equal(on, BrowserFiles.FirefoxAcceleration(prefs));

    [Fact]
    public void Firefox_add_ons_leave_out_what_Firefox_ships()
    {
        var addOns = BrowserFiles.FirefoxAddOns(AddOnsJson)!;
        Assert.Equal(["Abandoned Helper", "bad@example.com", "Example Toolbar", "uBlock Origin"], addOns.Select(a => a.Name));
        Assert.True(addOns[3].Active);
        Assert.Equal(2025, addOns[3].InstalledOn!.Value.Year);
        Assert.True(addOns[2].FromAnotherProgram);
        Assert.True(addOns[1].BlockedByMozilla);
        Assert.True(addOns[0].TurnedOffByFirefox);
        Assert.Null(BrowserFiles.FirefoxAddOns("{half"));
        Assert.Null(BrowserFiles.FirefoxAddOns("""{"addons":{}}"""));
        Assert.Empty(BrowserFiles.FirefoxAddOns("""{"addons":[]}""")!);
    }

    [Fact]
    public async Task Nothing_installed_reads_no_browsers_and_adds_no_card()
    {
        var s = await Read();
        Assert.Null(s.Error);
        Assert.Empty(s.Browsers);
        Assert.Equal(["programs"], BrowserCards.AddTo(Report(), s).Cards.Select(c => c.Id));
    }

    [Fact]
    public async Task A_profile_left_by_an_uninstalled_browser_is_ignored()
    {
        InstallChrome("""{"hardware_acceleration_mode":{"enabled":false}}""");
        InstallFirefox("user_pref(\"layers.acceleration.disabled\", true);");
        Directory.Delete(Programs, recursive: true);
        Assert.Empty((await Read()).Browsers);
        // App Paths finds one installed somewhere else.
        var exe = Write("", _root, "Elsewhere", "chrome.exe");
        var registry = new FakeRegistry { [(RegistryRoot.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe", "")] = exe };
        Assert.Equal(["chrome"], (await Read(registry)).Browsers.Select(b => b.ExeName));
    }

    [Fact]
    public async Task On_Windows_the_real_registry_gives_a_program_s_App_Paths_entry()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Reads the Windows registry.");
        // The path is the key's unnamed (default) value; Edge comes with Windows, so its entry stands for every browser's.
        var read = await new SystemRegistrySource().ReadAsync(
            new RegistryRead(RegistryRoot.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe", [""]), TestContext.Current.CancellationToken);
        Assert.True(read.Success, read.Error);
        Assert.EndsWith("msedge.exe", read.Rows!.Single().Str("").Trim('"'), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Policy_wins_over_the_setting_and_the_PC_over_the_user()
    {
        const string key = @"SOFTWARE\Policies\Google\Chrome", name = "HardwareAccelerationModeEnabled";
        InstallChrome("""{"hardware_acceleration_mode":{"enabled":false}}""");
        Assert.False((await Read()).Browsers.Single().AccelerationOn);
        var on = new FakeRegistry { [(RegistryRoot.LocalMachine, key, name)] = 1, [(RegistryRoot.CurrentUser, key, name)] = 0 };
        Assert.True((await Read(on)).Browsers.Single().AccelerationOn);
        var off = await Read(new() { [(RegistryRoot.CurrentUser, key, name)] = 0 });
        Assert.False(off.Browsers.Single().AccelerationOn);
        // A policy's choice is shown but isn't the person's to fix, so it doesn't warn.
        var report = BrowserCards.AddTo(Report(), off);
        Assert.Equal(DiagnosticStatus.Ok, report.Status);
        Assert.Equal("Off (set by a policy on this PC)", Card(report, BrowserCards.AccelerationId).Rows[0].Values[1]);
    }

    [Fact]
    public async Task Firefox_policy_can_only_turn_it_off()
    {
        const string key = @"SOFTWARE\Policies\Mozilla\Firefox";
        InstallFirefox("user_pref(\"layers.acceleration.disabled\", true);");
        Assert.False((await Read(new() { [(RegistryRoot.LocalMachine, key, "HardwareAcceleration")] = 1 })).Browsers.Single().AccelerationOn);
        InstallFirefox("");
        Assert.False((await Read(new() { [(RegistryRoot.LocalMachine, key, "HardwareAcceleration")] = 0 })).Browsers.Single().AccelerationOn);
    }

    [Fact]
    public async Task Firefox_reads_the_installed_default_and_other_profiles_only_when_used_lately()
    {
        InstallFirefox("", AddOnsJson);
        var other = Write("user_pref(\"layers.acceleration.disabled\", true);", FirefoxRoot, "Profiles", "old.default", "prefs.js");
        File.SetLastWriteTimeUtc(other, Now.AddDays(-200));
        var one = (await Read()).Browsers.Single();
        Assert.True(one.AccelerationOn);
        Assert.Null(one.Profile);
        Assert.Equal(4, one.AddOns!.Count);

        File.SetLastWriteTimeUtc(other, Now.AddDays(-2));
        var both = await Read();
        Assert.Equal(["default", "default-release"], both.Browsers.Select(b => b.Profile));
        Assert.Equal([false, true], both.Browsers.Select(b => b.AccelerationOn));
        Assert.Equal("Profile", Card(BrowserCards.AddTo(Report(), both), BrowserCards.AddOnsId).Columns[^1]);
    }

    [Fact]
    public async Task Store_Firefox_is_read_from_its_package_folder()
    {
        var root = Path.Combine(Local, "Packages", WindowsBrowserSource.FirefoxPackage, "LocalCache", "Roaming", "Mozilla", "Firefox");
        Write("[Profile0]\r\nName=default\r\nIsRelative=1\r\nPath=Profiles/s.default\r\nDefault=1\r\n", root, "profiles.ini");
        Write("user_pref(\"media.hardware-video-decoding.enabled\", false);", root, "Profiles", "s.default", "prefs.js");
        var b = (await Read()).Browsers.Single();
        Assert.True(b.AccelerationOn);
        Assert.False(b.VideoDecoding);
        Assert.Null(b.AddOns);
        var report = BrowserCards.AddTo(Report(), new([b]));
        Assert.Equal(DiagnosticStatus.Warning, report.Status);
        Assert.Equal("On, but video decoding is off", Card(report, BrowserCards.AccelerationId).Rows[0].Values[1]);
        Assert.Equal("Firefox's list of add-ons couldn't be read.", Card(report, BrowserCards.AddOnsId).EmptyText);
    }

    [Fact]
    public void Acceleration_turned_off_warns_and_says_where_the_setting_is()
    {
        var report = BrowserCards.AddTo(Report(), new([new("chrome", true, Acceleration: false), new("msedge", true)]));
        Assert.Equal(DiagnosticStatus.Warning, report.Status);
        Assert.Equal("2 programs · graphics acceleration off in Google Chrome", report.Summary);
        var card = Card(report, BrowserCards.AccelerationId);
        Assert.Equal("Off in Google Chrome", card.Headline);
        Assert.Equal([AreaLevel.Warning, AreaLevel.Neutral], card.Rows.Select(r => r.Level));
        Assert.Contains("Use graphics acceleration when available", card.Rows[0].Detail);
        Assert.DoesNotContain(report.Cards, c => c.Id == BrowserCards.AddOnsId); // no Firefox
    }

    [Fact]
    public void Unreadable_settings_say_so_and_never_change_the_status()
    {
        var failed = BrowserCards.AddTo(Report(), BrowserSnapshot.Unavailable("denied"));
        Assert.Equal(DiagnosticStatus.Ok, failed.Status);
        Assert.Equal("Not checked", Card(failed, BrowserCards.AccelerationId).Headline);
        var one = BrowserCards.AddTo(Report(), new([new("chrome", SettingsRead: false), new("msedge", true)]));
        Assert.Equal(DiagnosticStatus.Ok, one.Status);
        Assert.Equal("Not known for Google Chrome", Card(one, BrowserCards.AccelerationId).Headline);
    }

    [Fact]
    public void Add_ons_card_lists_each_with_its_state()
    {
        var card = Card(BrowserCards.AddTo(Report(), new([new("firefox", true, AddOns: BrowserFiles.FirefoxAddOns(AddOnsJson))])), BrowserCards.AddOnsId);
        Assert.Equal("4 add-ons", card.Headline);
        Assert.Equal("3 turned off · 1 added by another program", card.Meta);
        Assert.Equal(["Turned off by Firefox", "Blocked by Mozilla", "Off", "On"], card.Rows.Select(r => r.Values[2]));
        Assert.All(card.Rows, r => Assert.Equal(card.Columns.Count, r.Values.Count));
        Assert.Contains("Another program", card.Rows[2].Detail);
    }

    [Fact]
    public async Task Snapshot_crosses_the_host_query_and_a_recording()
    {
        var s = new BrowserSnapshot([new("chrome", true, false), new("firefox", true, Profile: "Bud's", AddOns: BrowserFiles.FirefoxAddOns(AddOnsJson)), new("firefox", true, Profile: "Work")]);
        var back = JsonSerializer.SerializeToElement(s, HostCapabilities.Json).Deserialize<BrowserSnapshot>(HostCapabilities.Json)!;
        Assert.Equal(s.ToJson(), back.ToJson());
        Assert.Contains(HostCapabilities.BrowsersState, HostCapabilities.All);

        var call = RecordedCall.FromBrowsers(s);
        Assert.DoesNotContain("Bud", call.StdOut);
        var replay = new RecordingReplay(new MachineRecording { Calls = [call] });
        var replayed = await replay.Browsers.ReadAsync(TestContext.Current.CancellationToken);
        Assert.Equal([null, "Profile 1", "Profile 2"], replayed.Browsers.Select(b => b.Profile));
        Assert.Equal(4, replayed.Browsers[1].AddOns!.Count);

        // A recording from before this was kept: no browsers, and not a miss.
        var old = new RecordingReplay(new MachineRecording { Calls = [] });
        Assert.Empty((await old.Browsers.ReadAsync(TestContext.Current.CancellationToken)).Browsers);
        Assert.Empty(old.Misses);

        var failed = new RecordingReplay(new MachineRecording { Calls = [RecordedCall.FromBrowsers(BrowserSnapshot.Unavailable("denied"))] });
        Assert.Equal("denied", (await failed.Browsers.ReadAsync(TestContext.Current.CancellationToken)).Error);

        var plan = new FaultPlan([new FaultRule { Source = RecordedCall.BrowsersKind, Fault = Faults.Error }]);
        Assert.NotNull((await new FaultingSources(plan).Browsers(replay.Browsers).ReadAsync(TestContext.Current.CancellationToken)).Error);
        Assert.NotNull(BrowserSnapshot.FromJson("{garbage").Error);
    }

    private static AreaReport Report() => new([new("programs", "Installed programs", AreaLevel.Ok, "2 programs", "", [], [])], "2 programs", DiagnosticStatus.Ok);
    private static AreaCard Card(AreaReport r, string id) => r.Cards.Single(c => c.Id == id);

    private sealed class FakeRegistry : Dictionary<(RegistryRoot Root, string Path, string Value), object>, IRegistrySource
    {
        public Task<WmiQueryResult> ReadAsync(RegistryRead read, CancellationToken ct = default)
        {
            var values = read.Values.Where(v => ContainsKey((read.Root, read.Path, v)))
                .ToDictionary(v => v, v => JsonSerializer.SerializeToElement(this[(read.Root, read.Path, v)]));
            return Task.FromResult(new WmiQueryResult(read.Location, read.Describe(), values.Count == 0 ? [] : [new WmiRow(values)]));
        }
    }
}
