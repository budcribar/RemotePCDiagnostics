using System.Collections.Concurrent;
using System.Collections.Immutable;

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

    private readonly object _writeGate = new();

    /// <summary>Stores a result saved by an earlier app session (see <see cref="IsRestored"/>).</summary>
    public void Restore(DiagnosticResult result)
    {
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
        if (result.InstanceKey is null && _results.ContainsKey(result.ModuleName)) return;
        Set(result);
    }

    public void Set(DiagnosticResult result)
    {
        if (result.InstanceKey is { } instance)
        {
            _instances[Key(result.ModuleName, instance)] = result;
            InstanceChanged?.Invoke(this, result);
            return;
        }
        lock (_writeGate)
        {
            _results[result.ModuleName] = result;
            _restored.TryRemove(result.ModuleName, out _);
            ImmutableInterlocked.Update(ref _snapshot, static (d, r) => d.SetItem(r.ModuleName, r), result);
        }
        Changed?.Invoke(this, result);
    }
}
