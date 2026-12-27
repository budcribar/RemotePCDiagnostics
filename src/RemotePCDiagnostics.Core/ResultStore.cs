using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Runtime.CompilerServices;

namespace RemotePCDiagnostics.Core;

/// <summary>Latest result snapshot per module, and per (module, hardware instance) for per-device modules.</summary>
public sealed class ResultStore
{
    private readonly ConcurrentDictionary<string, DiagnosticResult> _results = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DiagnosticResult> _instances = new(StringComparer.OrdinalIgnoreCase);
    private ImmutableDictionary<string, DiagnosticResult> _snapshot = ImmutableDictionary.Create<string, DiagnosticResult>(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _restored = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>A module's result changed (never an instance result: pages keyed on the module name stay as they are).</summary>
    public event EventHandler<DiagnosticResult>? Changed;
    /// <summary>One instance's result changed (<see cref="DiagnosticResult.InstanceKey"/> set).</summary>
    public event EventHandler<DiagnosticResult>? InstanceChanged;

    private static string Key(string module, string instance) => module + "\u001f" + instance;

    /// <summary>The latest result for each instance of a module (in the order they were first stored).</summary>
    public IReadOnlyList<DiagnosticResult> InstancesOf(string moduleName) =>
        _instances.Where(kv => kv.Key.StartsWith(moduleName + "\u001f", StringComparison.OrdinalIgnoreCase)).Select(kv => kv.Value)
            .OrderBy(r => r.InstanceLabel, StringComparer.CurrentCultureIgnoreCase).ToList();

    public DiagnosticResult? GetInstance(string moduleName, string instanceKey) => _instances.GetValueOrDefault(Key(moduleName, instanceKey));

    public IReadOnlyDictionary<string, DiagnosticResult> Snapshot => _snapshot;

    public DiagnosticResult Get(string moduleName) =>
        _results.TryGetValue(moduleName, out var r) ? r : DiagnosticResult.NotRun(moduleName);

    /// <summary>Raises <see cref="Changed"/> with the module's current result without storing anything, so pages re-render (a write
    /// here could put back a result older than one a run stored meanwhile).</summary>
    public void Touch(string moduleName) => Changed?.Invoke(this, Get(moduleName));

    /// <summary>True while a module's result is one loaded from an earlier app session (<see cref="ResultStorePersistence"/>) and
    /// nothing in this session has stored a newer one. Reads that refresh what the app shows at start (the hardware inventory) still run.</summary>
    public bool IsRestored(string moduleName) => _restored.ContainsKey(moduleName);

    /// <summary>Every result object that was loaded from an earlier app session, modules' and instances' alike.</summary>
    private readonly ConditionalWeakTable<DiagnosticResult, object> _fromEarlierSession = new();

    /// <summary>Results from silent background UI refreshes (such as populating the Dashboard hardware header) that should not write Event 1100 history entries.</summary>
    private readonly ConditionalWeakTable<DiagnosticResult, object> _historySuppressed = new();

    /// <summary>True when <paramref name="result"/> itself was loaded from an earlier app session: it was logged when it was made, so it
    /// isn't news. Unlike <see cref="IsRestored"/> this covers instance results, and stays true for that result after a newer one replaced it.</summary>
    public bool IsFromEarlierSession(DiagnosticResult result) => _fromEarlierSession.TryGetValue(result, out _);

    /// <summary>True when <paramref name="result"/> was stored by a background refresh that should not append an Event 1100 history entry.</summary>
    public bool IsHistorySuppressed(DiagnosticResult result) => _historySuppressed.TryGetValue(result, out _);

    /// <summary>Stores <paramref name="result"/> like <see cref="Set"/>, while marking it so <see cref="Logging.ResultEventLogger"/> skips writing a history event.</summary>
    public void SetWithoutHistory(DiagnosticResult result)
    {
        _historySuppressed.AddOrUpdate(result, result.ModuleName);
        Set(result);
    }

    private readonly object _writeGate = new();

    /// <summary>Stores a result saved by an earlier app session (see <see cref="IsRestored"/>).</summary>
    public void Restore(DiagnosticResult result)
    {
        _fromEarlierSession.AddOrUpdate(result, result.ModuleName);
        if (result.InstanceKey is { } instance)
        {
            _instances[Key(result.ModuleName, instance)] = result;
            InstanceChanged?.Invoke(this, result);
            return;
        }
        lock (_writeGate)
        {
            _results[result.ModuleName] = result;
            _restored[result.ModuleName] = 0;
            ImmutableInterlocked.Update(ref _snapshot, static (d, r) => d.SetItem(r.ModuleName, r), result);
        }
        Changed?.Invoke(this, result);
    }

    /// <summary>
    /// Stores a result saved by an earlier app session only if no live (non-<see cref="DiagnosticStatus.NotRun"/>) result has already
    /// been recorded for the same module or instance. Used by background startup loading so stale disk state never overwrites a live run.
    /// </summary>
    public bool RestoreIfNotRun(DiagnosticResult result)
    {
        _fromEarlierSession.AddOrUpdate(result, result.ModuleName);
        if (result.InstanceKey is { } instance)
        {
            if (!_instances.TryAdd(Key(result.ModuleName, instance), result)) return false;
            InstanceChanged?.Invoke(this, result);
            return true;
        }
        lock (_writeGate)
        {
            if (_results.TryGetValue(result.ModuleName, out var existing) && existing.Status != DiagnosticStatus.NotRun)
                return false;
            _results[result.ModuleName] = result;
            _restored[result.ModuleName] = 0;
            ImmutableInterlocked.Update(ref _snapshot, static (d, r) => d.SetItem(r.ModuleName, r), result);
        }
        Changed?.Invoke(this, result);
        return true;
    }

    /// <summary>Stores <paramref name="result"/> unless the module already has one (a result restored from an earlier session).</summary>
    public void SetIfMissing(DiagnosticResult result)
    {
        if (result.InstanceKey is not null)
        {
            Set(result);
            return;
        }
        lock (_writeGate) // the check too: saved results load in the background, and "Not run" must not replace one stored meanwhile
        {
            if (_results.ContainsKey(result.ModuleName)) return;
            StoreLocked(result);
        }
        Changed?.Invoke(this, result);
    }

    private void StoreLocked(DiagnosticResult result)
    {
        _results[result.ModuleName] = result;
        _restored.TryRemove(result.ModuleName, out _);
        ImmutableInterlocked.Update(ref _snapshot, static (d, r) => d.SetItem(r.ModuleName, r), result);
    }

    public void Set(DiagnosticResult result)
    {
        if (result.InstanceKey is { } instance)
        {
            _instances[Key(result.ModuleName, instance)] = result;
            InstanceChanged?.Invoke(this, result);
            return;
        }
        lock (_writeGate) StoreLocked(result);
        Changed?.Invoke(this, result);
    }
}
