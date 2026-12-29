using RemotePCDiagnostics.TestPlan;

namespace RemotePCDiagnostics.Core.Checks;

public interface ITestSettingsStore
{
    PcTestSettings? Load();
    void Save(PcTestSettings settings);

    /// <summary>
    /// <see cref="Load"/> that tells "nothing saved yet" (true, null) from "couldn't be read just now" (false): defaults must not be saved
    /// over settings that are there but couldn't be read.
    /// </summary>
    bool TryLoad(out PcTestSettings? settings) { settings = Load(); return true; }

    /// <summary>
    /// Reads the settings, changes them and saves them as one step, so a save of someone else can't land in between and be lost. The
    /// change gets null when nothing is saved and returns null to leave it. False: they couldn't be read or saved.
    /// </summary>
    bool Update(Func<PcTestSettings?, PcTestSettings?> change)
    {
        if (!TryLoad(out var saved)) return false;
        if (change(saved) is { } next) Save(next);
        return true;
    }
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

    public PcTestSettings? Load() => TryLoad(out var settings) ? settings : null;

    public bool TryLoad(out PcTestSettings? settings)
    {
        settings = null;
        try { settings = PcTestSettingsJson.FromJson(AtomicFile.ReadAllTextOrNull(path)); return true; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { log.Warn($"Test settings read failed: {ex.Message}"); return false; }
    }

    public bool Update(Func<PcTestSettings?, PcTestSettings?> change)
    {
        try
        {
            AtomicFile.Update(path, json => change(PcTestSettingsJson.FromJson(json)) is { } next ? PcTestSettingsJson.ToJson(next) : null);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { log.Warn($"Test settings weren't changed: {ex.Message}"); return false; }
    }

    public void Save(PcTestSettings settings)
    {
        try
        {
            AtomicFile.WriteAllText(path, PcTestSettingsJson.ToJson(settings), createDirectory: true);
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
    /// <summary>Held by a change from reading the saved file until it is saved, so two changes at once (the portal's and the person's) both
    /// stay. Reads that change nothing don't take it (a slow one at the start must not hold up a tick); they check
    /// <see cref="_stateVersion"/> instead. Taken before <see cref="_gate"/>.</summary>
    private readonly object _changeGate = new();
    private PcTestSettings _state;
    /// <summary>Goes up when a change is made and again when it is saved: a read that saw another number at its start may be of the older file.</summary>
    private int _stateVersion;
    /// <summary>True while a change is on its way to the file: a read now may still get the older file, so none is taken.</summary>
    private bool _saving;
    /// <summary>True once the saved file was read: what this app has is then safe to save even when the next read fails.</summary>
    private volatile bool _haveRead;

    public TestSettingsService(ITestSettingsStore store)
    {
        _store = store;
        _haveRead = store.TryLoad(out var saved);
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
            _haveRead = store.TryLoad(out var saved);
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
        int version;
        lock (_gate) version = _stateVersion;
        if (Read() is not { } saved) return false;
        // A change made meanwhile read the file itself; otherwise take what was read.
        TakeIfUnchanged(saved, version);
        Raise();
        return true;
    }

    private bool TakeIfUnchanged(PcTestSettings saved, int version)
    {
        lock (_gate)
        {
            if (_saving || _stateVersion != version) return false;
            _state = saved;
            _stateVersion++; // a read that began before this one is older
            return true;
        }
    }

    /// <summary>The saved settings, or null when there are none or they couldn't be read.</summary>
    private PcTestSettings? Read()
    {
        if (!_store.TryLoad(out var saved)) return null;
        _haveRead = true;
        return saved;
    }

    private bool ReloadIfUnchanged(int expectedVersion)
    {
        PcTestSettings? saved;
        try { saved = Read(); }
        catch { return false; }
        if (saved is null || !TakeIfUnchanged(saved, expectedVersion)) return false;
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
    /// so a change made here never puts back an older shop list. Settings that are saved but couldn't be read are never saved over with
    /// the defaults: the change then counts in this app only.
    /// </summary>
    public void Update(Func<PcTestSettings, PcTestSettings> change)
    {
        lock (_changeGate)
        {
            PcTestSettings next;
            PcTestSettings? saved = null;
            try { saved = Read(); } catch { /* keep what this app has */ }
            lock (_gate)
            {
                if (saved is not null) _state = saved;
                next = change(_state).Normalized();
                if (PcTestSettingsJson.ToJson(next) == PcTestSettingsJson.ToJson(_state)) return;
                _state = next;
                _stateVersion++;
                _saving = true;
            }
            try { if (_haveRead) _store.Save(next); }
            finally { lock (_gate) { _stateVersion++; _saving = false; } }
        }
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
                int version;
                PcTestSettings before;
                lock (_gate) (version, before) = (_stateVersion, _state);
                if (Read() is { } saved && PcTestSettingsJson.ToJson(saved) != PcTestSettingsJson.ToJson(before) && TakeIfUnchanged(saved, version))
                    Raise();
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
