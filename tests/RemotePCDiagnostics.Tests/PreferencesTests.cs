using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Preferences;

namespace RemotePCDiagnostics.Tests;

public sealed class PreferencesTests : IDisposable
{
    private readonly string dir = Path.Combine(Path.GetTempPath(), "rpd-prefs-" + Guid.NewGuid().ToString("N"));
    private string PathOf => System.IO.Path.Combine(dir, "preferences.json");

    [Fact]
    public void FileStore_RoundTrips_AndMissingOrBrokenFileMeansDefaults()
    {
        var store = new FilePreferencesStore(PathOf);
        Assert.Null(store.Load().Theme);
        var svc = new PreferencesService(store);
        svc.Update(p => p with { Theme = "dark", ChecksCollapsed = false, WorkflowOpenAreas = ["Startup apps"] });
        svc.RememberFixChoices([("mem:startup-spotify:disablestartup:spotify", false), ("rem:cleantempfiles:", true)]);

        var again = new FilePreferencesStore(PathOf).Load();
        Assert.Equal("dark", again.Theme);
        Assert.False(again.ChecksCollapsed);
        Assert.Equal(["Startup apps"], again.WorkflowOpenAreas);
        Assert.False(again.WorkflowFixChoices["mem:startup-spotify:disablestartup:spotify"]);

        File.WriteAllText(PathOf, "{ not json");
        Assert.Null(new FilePreferencesStore(PathOf).Load().Theme);
    }

    [Fact]
    public void FixChoices_OverrideDefaults_ForgetGoesBackToDefault_AndAreCapped()
    {
        var svc = new PreferencesService(new MemoryPreferencesStore());
        Assert.True(svc.IsTicked("a", defaultOn: true));
        svc.RememberFixChoices([("a", false), ("b", true)]);
        Assert.False(svc.IsTicked("a", defaultOn: true));
        Assert.True(svc.IsTicked("b", defaultOn: false));   // an opt-in fix the remote user ticked stays ticked
        svc.ForgetFixChoices(["a"]);
        Assert.True(svc.IsTicked("a", defaultOn: true));

        svc.RememberFixChoices(Enumerable.Range(0, UserPreferences.MaxFixChoices + 50).Select(i => ($"x{i}", true)));
        Assert.Equal(UserPreferences.MaxFixChoices, svc.Current.WorkflowFixChoices.Count);

        var lru = new PreferencesService(new MemoryPreferencesStore());
        lru.RememberFixChoices(Enumerable.Range(0, UserPreferences.MaxFixChoices).Select(i => ($"item-{i}", true)));
        lru.RememberFixChoices([("item-0", false)]); // touched: moves to most-recently-used position
        lru.RememberFixChoices([($"item-{UserPreferences.MaxFixChoices}", true)]);
        Assert.Equal(UserPreferences.MaxFixChoices, lru.Current.WorkflowFixChoices.Count);
        Assert.True(lru.Current.WorkflowFixChoices.TryGetValue("item-0", out var item0On));
        Assert.False(item0On);
        Assert.False(lru.Current.WorkflowFixChoices.ContainsKey("item-1")); // oldest untouched item evicted
        Assert.True(lru.Current.WorkflowFixChoices.ContainsKey($"item-{UserPreferences.MaxFixChoices}"));
    }

    [Fact]
    public void ChecksScreen_RemembersTicksInThePcSettingsAndCollapseInPrefs()
    {
        var prefs = new PreferencesService(new MemoryPreferencesStore());
        var store = new ResultStore();
        static Task<DiagnosticResult> Ok(string n) => Task.FromResult(new DiagnosticResult(n, DiagnosticStatus.Ok, "ok", DateTimeOffset.Now));
        var diag = new DiagnosticsService(store, [new FakeModule(ModuleSlugs.Osquery, _ => Ok(ModuleSlugs.Osquery)), new FakeModule(ModuleSlugs.Sound, _ => Ok(ModuleSlugs.Sound))]);
        var saved = new RemotePCDiagnostics.Core.Checks.MemoryTestSettingsStore();
        var screen = new ChecksScreenState(diag, store, prefs) { Tests = new RemotePCDiagnostics.Core.Checks.TestSettingsService(saved) };
        Assert.True(screen.IsSelected(ModuleSlugs.Osquery));
        screen.SetSelected(ModuleSlugs.Osquery, false);
        screen.CollapsedChecks = false;
        screen.Mode = StressSuiteMode.Extended;

        // The ticks and stress length are the PC's test settings; collapse is this user's preference.
        var next = new ChecksScreenState(diag, store, prefs) { Tests = new RemotePCDiagnostics.Core.Checks.TestSettingsService(saved) };   // e.g. after the app restarts
        Assert.False(next.IsSelected(ModuleSlugs.Osquery));
        Assert.True(next.IsSelected(ModuleSlugs.Sound));
        Assert.False(next.CollapsedChecks);
        Assert.Equal(StressSuiteMode.Extended, next.Mode);
        Assert.True(saved.Saved!.IsChanged);
    }

    public void Dispose() { try { Directory.Delete(dir, true); } catch { } }
}
