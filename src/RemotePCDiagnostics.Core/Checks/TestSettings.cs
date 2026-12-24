using RemotePCDiagnostics.TestPlan;

namespace RemotePCDiagnostics.Core.Checks;

public interface ITestSettingsStore
{
    PcTestSettings? Load();
    void Save(PcTestSettings settings);
}

/// <summary>Reads and writes <see cref="PcTestSettings"/> as JSON.</summary>
public static class PcTestSettingsJson
{
    public static string ToJson(PcTestSettings settings) => TestPlanJson.Serialize(settings.Normalized());

    public static PcTestSettings? FromJson(string? json) => TestPlanJson.Deserialize<PcTestSettings>(json)?.Normalized();
}

/// <summary>JSON file in the protected state folder (%ProgramData%\RemotePCDiagnostics\state; see <see cref="ProtectedState"/>).</summary>
public sealed class FileTestSettingsStore(string path, ILogger? log = null) : ITestSettingsStore
{
    public static string DefaultPath() => ProtectedState.PathFor(ProtectedState.TestSettingsFile);

    public PcTestSettings? Load()
    {
        try { return File.Exists(path) ? PcTestSettingsJson.FromJson(File.ReadAllText(path)) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { log.Warn($"Test settings read failed: {ex.Message}"); return null; }
    }

    public void Save(PcTestSettings settings)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var tmp = path + ".tmp";
            File.WriteAllText(tmp, PcTestSettingsJson.ToJson(settings));
            File.Move(tmp, path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { log.Warn($"Test settings write failed: {ex.Message}"); }
    }
}

/// <summary>Keeps the settings in memory only (tests, and the replay host).</summary>
public sealed class MemoryTestSettingsStore(PcTestSettings? initial = null) : ITestSettingsStore
{
    public PcTestSettings? Saved { get; private set; } = initial;
    public int SaveCount { get; private set; }
    public PcTestSettings? Load() => Saved;
    public void Save(PcTestSettings settings) { Saved = settings; SaveCount++; }
}

/// <summary>
/// Which tests this PC runs: the shop's test list (<see cref="ShopTestPlan"/>, downloaded with the shop's branding) and the preset this
/// PC follows, or this PC's own ticks once a technician changed one. One file in the protected state folder, read and written through
/// the Agent, so the local window and a remote session share it, it survives a restart, and the Agent can report which shop version
/// the PC has. Checks, the Dashboard, the Service workflow, Stress tests and the QA certificate all read it.
/// </summary>
public sealed class TestSettingsService
{
    private readonly ITestSettingsStore _store;
    private readonly object _gate = new();
    private PcTestSettings _state;
    private int _stateVersion;

    public TestSettingsService(ITestSettingsStore store)
    {
        _store = store;
        var saved = store.Load();
        _state = saved ?? new PcTestSettings();
        InitialLoad = Task.FromResult(saved is not null);
    }

    /// <summary>
    /// Creates a settings service that starts with defaults immediately and loads from <paramref name="store"/> on a background thread
    /// (avoiding blocking the UI thread on Agent IPC/gRPC during startup). Raises <see cref="Changed"/> once loaded.
    /// </summary>
    public TestSettingsService(ITestSettingsStore store, bool loadInBackground)
    {
        _store = store;
        if (loadInBackground)
        {
            _state = new PcTestSettings();
            var startVersion = 0;
            InitialLoad = Task.Run(() => ReloadIfUnchanged(startVersion));
        }
        else
        {
            var saved = store.Load();
            _state = saved ?? new PcTestSettings();
            InitialLoad = Task.FromResult(saved is not null);
        }
    }

    /// <summary>Completes once the initial load (synchronous or background) has finished.</summary>
    public Task<bool> InitialLoad { get; }

    public event Action? Changed;

    public PcTestSettings Settings { get { lock (_gate) return _state; } }

    /// <summary>When this PC last took the shop's plan (null: never, or this session hasn't seen one yet).</summary>
    public DateTimeOffset? ShopPlanReceivedAt { get; private set; }

    /// <summary>
    /// True when the check <paramref name="moduleSlug"/> runs in Run all here. A check that isn't in the shop's test list (a plugin's)
    /// is always on.
    /// </summary>
    public bool IsEnabled(string moduleSlug) =>
        TestCatalog.ForModule(moduleSlug) is not { } test || (ServiceTests?.Contains(test.Id) ?? Settings.IsOn(test.Id));

    /// <summary>The ticks of the service that is checking the PC right now; they count instead of this PC's own until it is done. Never saved.</summary>
    public IReadOnlySet<string>? ServiceTests { get; private set; }

    public void UseForService(IEnumerable<string>? testIds)
    {
        ServiceTests = testIds?.ToHashSet(StringComparer.OrdinalIgnoreCase);
        Raise();
    }

    /// <summary>True when the test that runs <paramref name="moduleSlug"/> is ticked; null when the module isn't in the test list.</summary>
    public bool? IsTicked(string moduleSlug) =>
        TestCatalog.ForModule(moduleSlug) is { } test ? Settings.IsOn(test.Id) : null;

    /// <summary>
    /// Reads the saved file again: the app reads it through the Agent, which may connect after the service was made. Does nothing when
    /// nothing could be read. True when it read the file.
    /// </summary>
    public bool Reload()
    {
        var saved = _store.Load();
        if (saved is null) return false;
        lock (_gate)
        {
            _state = saved;
            _stateVersion++;
        }
        Raise();
        return true;
    }

    private bool ReloadIfUnchanged(int expectedVersion)
    {
        PcTestSettings? saved;
        try { saved = _store.Load(); }
        catch { return false; }
        if (saved is null) return false;
        lock (_gate)
        {
            if (_stateVersion != expectedVersion) return false;
            _state = saved;
            _stateVersion++;
        }
        Raise();
        return true;
    }

    /// <summary>Takes the shop's test list as just downloaded. Saves only when it changed. Null: this PC belongs to no shop.</summary>
    public void ApplyShopPlan(ShopTestPlan? plan)
    {
        ShopPlanReceivedAt = DateTimeOffset.Now;
        var clean = plan?.Normalized();
        lock (_gate)
        {
            var current = _state.Shop;
            if (current is null && clean is null) return;
            if (current is not null && clean is not null && current.Revision == clean.Revision && current.SameContent(clean)
                && current.UpdatedAt == clean.UpdatedAt) return;
        }
        Update(s => s.WithShop(clean));
    }

    /// <summary>
    /// Changes the settings and saves them. Reads the saved file first: the Agent saves a newly downloaded shop list into the same file,
    /// so a change made here never puts back an older shop list.
    /// </summary>
    public void Update(Func<PcTestSettings, PcTestSettings> change)
    {
        PcTestSettings next;
        PcTestSettings? saved = null;
        try { saved = _store.Load(); } catch { /* keep what this app has */ }
        lock (_gate)
        {
            if (saved is not null) _state = saved;
            next = change(_state).Normalized();
            if (PcTestSettingsJson.ToJson(next) == PcTestSettingsJson.ToJson(_state)) return;
            _state = next;
            _stateVersion++;
        }
        _store.Save(next);
        Raise();
    }

    /// <summary>
    /// The picker's new settings. Only this PC's own choices are taken from it (preset, ticks, stress length, order): the shop's list is
    /// whatever is saved, so a picker drawn before the Agent saved a newer shop list can't put the older one back.
    /// </summary>
    public void Replace(PcTestSettings settings) => Update(s => settings with { Shop = s.Shop, PcKind = s.PcKind });

    private Timer? _watch;

    /// <summary>Reads the saved file again every <paramref name="interval"/>, so a shop list the Agent saved shows without a restart.</summary>
    public void StartWatching(TimeSpan interval)
    {
        _watch?.Dispose();
        _watch = new Timer(_ =>
        {
            try
            {
                var saved = _store.Load();
                if (saved is null) return;
                bool changed;
                lock (_gate)
                {
                    changed = PcTestSettingsJson.ToJson(saved) != PcTestSettingsJson.ToJson(_state);
                    if (changed) _state = saved;
                }
                if (changed) Raise();
            }
            catch { /* try again next time */ }
        }, null, interval, interval);
    }

    /// <summary>What kind of PC this is (<see cref="PcKinds"/>): decides which of the shop's presets it follows until someone picks one.</summary>
    public void SetPcKind(string? kind) => Update(s => s with { PcKind = kind });

    public void SetTest(string testId, bool on) => Update(s => s.WithTest(testId, on));

    public void SetStressLength(StressLength length) => Update(s => s.WithStressLength(length));

    /// <summary>Turns the check <paramref name="moduleSlug"/> on or off on this PC (a check that isn't in the test list can't be turned off).</summary>
    public void SetEnabled(string moduleSlug, bool on) => SetMany(new Dictionary<string, bool> { [moduleSlug] = on });

    /// <summary>
    /// Turns several checks (by check id) on or off in one change and one save (the typed checks.set_enabled message). A check that
    /// isn't in <paramref name="availableIds"/> can't be turned on.
    /// </summary>
    public void SetMany(IReadOnlyDictionary<string, bool> changes, IEnumerable<string>? availableIds = null)
    {
        var available = availableIds?.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var tests = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        foreach (var (slug, on) in changes)
        {
            if (TestCatalog.ForModule(slug) is not { } test) continue;
            if (on && available is not null && !available.Contains(slug)) continue;
            tests[test.Id] = on;
        }
        if (tests.Count > 0) Update(s => s.WithTests(tests));
    }

    /// <summary>Turns every one of <paramref name="moduleSlugs"/> on or off.</summary>
    public void SetAll(IEnumerable<string> moduleSlugs, bool on) => SetMany(moduleSlugs.Distinct(StringComparer.OrdinalIgnoreCase).ToDictionary(id => id, _ => on));

    public void SetOrder(IEnumerable<string> orderedIds)
    {
        var order = CheckEnableRules.NormalizeOrder(orderedIds);
        Update(s => s with { Order = order });
    }

    public void Reorder(string fromId, string toId, IEnumerable<string> allIds)
    {
        var ids = allIds.ToList();
        Update(s => s with { Order = CheckEnableRules.Reorder(s.Order, ids, fromId, toId) });
    }

    private void Raise() { try { Changed?.Invoke(); } catch { } }
}
