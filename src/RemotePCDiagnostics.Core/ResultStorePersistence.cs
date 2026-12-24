using System.Runtime.Loader;
using System.Text.Json;
using System.Text.Json.Serialization;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Npu;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Core;

/// <summary>
/// Persists the latest finished <see cref="ResultStore"/> check results to disk (<c>last-results.json</c>)
/// so Checks, Security audit, and Dashboard retain their last findings across app restarts and PC reboots.
/// </summary>
public sealed class ResultStorePersistence(string path, ILogger? log = null, TimeSpan? maxAge = null, TimeProvider? clock = null)
{
    public static readonly TimeSpan DefaultMaxAge = TimeSpan.FromDays(7);

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly object _gate = new();
    private readonly TimeSpan _maxAge = maxAge ?? DefaultMaxAge;
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private int _restoring;
    private int _saveAfterRestore;

    public static string DefaultPath() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "RemotePCDiagnostics", "last-results.json");

    /// <summary>Loads saved results into <paramref name="store"/> and subscribes to persist future finished runs.</summary>
    public int Attach(ResultStore store)
    {
        var restored = LoadInto(store);
        store.Changed += (_, result) => OnStoreChanged(store, result);
        return restored;
    }

    /// <summary>
    /// Subscribes to persist future finished runs immediately and loads saved results on a background thread so startup never blocks
    /// on reading and deserializing <c>last-results.json</c>. Entries loaded from disk never overwrite live results produced meanwhile.
    /// </summary>
    public Task<int> AttachInBackground(ResultStore store)
    {
        Interlocked.Increment(ref _restoring);
        store.Changed += (_, result) => OnStoreChanged(store, result);
        return Task.Run(() =>
        {
            try
            {
                return LoadIntoCore(store, overwriteExisting: false);
            }
            finally
            {
                if (Interlocked.Decrement(ref _restoring) == 0 && Interlocked.Exchange(ref _saveAfterRestore, 0) != 0)
                    SaveSnapshot(store);
            }
        });
    }

    /// <summary>Loads non-expired saved results from disk into <paramref name="store"/>. Returns the count restored.</summary>
    public int LoadInto(ResultStore store)
    {
        Interlocked.Increment(ref _restoring);
        try
        {
            return LoadIntoCore(store, overwriteExisting: true);
        }
        finally
        {
            if (Interlocked.Decrement(ref _restoring) == 0 && Interlocked.Exchange(ref _saveAfterRestore, 0) != 0)
                SaveSnapshot(store);
        }
    }

    private int LoadIntoCore(ResultStore store, bool overwriteExisting)
    {
        try
        {
            if (!File.Exists(path)) return 0;
            var file = JsonSerializer.Deserialize<SavedResultsFile>(File.ReadAllText(path), Json);
            if (file?.Entries is not { Count: > 0 }) return 0;

            var cutoff = _clock.GetUtcNow() - _maxAge;
            var count = 0;
            foreach (var entry in file.Entries)
            {
                if (string.IsNullOrWhiteSpace(entry.ModuleName)) continue;
                if (entry.Status is DiagnosticStatus.NotRun or DiagnosticStatus.Running) continue;
                if (entry.Timestamp < cutoff) continue;

                var restored = TryRestore(entry);
                if (restored is null) continue;
                if (restored.Payload is InstanceResults ir)
                {
                    foreach (var inst in ir.Results)
                    {
                        if (overwriteExisting) store.Restore(inst);
                        else store.RestoreIfNotRun(inst);
                    }
                }
                if (overwriteExisting)
                {
                    store.Restore(restored);
                    count++;
                }
                else if (store.RestoreIfNotRun(restored))
                {
                    count++;
                }
            }
            return count;
        }
        catch (Exception ex)
        {
            log?.Warn($"last-results load failed: {ex.Message}");
            return 0;
        }
    }

    private void OnStoreChanged(ResultStore store, DiagnosticResult changed)
    {
        if (changed.Status is DiagnosticStatus.NotRun or DiagnosticStatus.Running) return;
        if (store.IsRestored(changed.ModuleName)) return; // a page refresh (Touch) of what was just loaded: nothing new to save
        if (Volatile.Read(ref _restoring) > 0)
        {
            Interlocked.Exchange(ref _saveAfterRestore, 1);
            return;
        }
        SaveSnapshot(store);
    }

    /// <summary>Saves all finished, serializable results currently in <paramref name="store"/> atomically.</summary>
    public void SaveSnapshot(ResultStore store)
    {
        lock (_gate)
        {
            try
            {
                var cutoff = _clock.GetUtcNow() - _maxAge;
                var entries = new List<SavedDiagnosticEntry>();
                foreach (var r in store.Snapshot.Values)
                {
                    if (r.Status is DiagnosticStatus.NotRun or DiagnosticStatus.Running) continue;
                    if (r.Timestamp < cutoff) continue;
                    if (TrySerialize(r) is { } entry)
                        entries.Add(entry);
                }

                var dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                var tmp = $"{path}.{Guid.NewGuid():N}.tmp";
                File.WriteAllText(tmp, JsonSerializer.Serialize(new SavedResultsFile(1, entries), Json));
                File.Move(tmp, path, overwrite: true);
            }
            catch (Exception ex)
            {
                log?.Warn($"last-results save failed: {ex.Message}");
            }
        }
    }

    private SavedDiagnosticEntry? TrySerialize(DiagnosticResult r)
    {
        if (r.Payload is InstanceResults ir)
        {
            var instEntries = new List<SavedInstanceEntry>(ir.Results.Count);
            foreach (var inst in ir.Results)
            {
                if (!TrySerializePayload(r.ModuleName, inst.Payload, out var instKind, out var instPayload))
                    continue;
                instEntries.Add(new SavedInstanceEntry(
                    inst.InstanceKey, inst.InstanceLabel, inst.Status, inst.Message, inst.Timestamp,
                    inst.RunId, inst.Cancelled, instKind, instPayload));
            }
            _ = TrySerializePayload(r.ModuleName, ir.Summary, out var sumKind, out var sumPayload);
            var irPayload = JsonSerializer.SerializeToElement(new SavedInstanceResults(instEntries, sumKind, sumPayload), Json);
            return new SavedDiagnosticEntry(r.ModuleName, r.Status, r.Message, r.Timestamp, r.RunId, r.Cancelled, "InstanceResults", irPayload);
        }

        if (!TrySerializePayload(r.ModuleName, r.Report(), out var kind, out var payload))
            return null;
        return new SavedDiagnosticEntry(r.ModuleName, r.Status, r.Message, r.Timestamp, r.RunId, r.Cancelled, kind, payload);
    }

    private bool TrySerializePayload(string moduleName, object? unwrapped, out string? kind, out JsonElement? payload)
    {
        if (unwrapped is null)
        {
            kind = null;
            payload = null;
            return true;
        }

        var (k, p) = unwrapped switch
        {
            AreaReport a => ("AreaReport", (JsonElement?)JsonSerializer.SerializeToElement(a, Json)),
            HardwareInventory h => ("HardwareInventory", JsonSerializer.SerializeToElement(h, Json)),
            SensorReport s => ("SensorReport", JsonSerializer.SerializeToElement(s, Json)),
            SecurityAuditReport sa => ("SecurityAuditReport", JsonSerializer.SerializeToElement(sa, Json)),
            DiskSpeedReport ds => ("DiskSpeedReport", JsonSerializer.SerializeToElement(ds, Json)),
            GpuStressReport gs => ("GpuStressReport", JsonSerializer.SerializeToElement(gs, Json)),
            NetworkTestReport nt => ("NetworkTestReport", JsonSerializer.SerializeToElement(nt, Json)),
            NpuTestReport npu => ("NpuTestReport", JsonSerializer.SerializeToElement(npu, Json)),
            CouldNotRun cnr => ("CouldNotRun", JsonSerializer.SerializeToElement(cnr, Json)),
            _ when TrySerializeOwnType(moduleName, unwrapped) is { } own => (own.Kind, (JsonElement?)own.Payload),
            IThermalSeriesReport { ThermalSeries: { } ts } => ("ThermalSeriesPayload", JsonSerializer.SerializeToElement(new ThermalSeriesPayload(ts), Json)),
            IThermalSeriesReport => ("None", null),
            _ => (null, null),
        };
        if (k is null)
        {
            kind = null;
            payload = null;
            return false;
        }
        if (k == "None")
        {
            kind = null;
            payload = null;
            return true;
        }
        kind = k;
        payload = p;
        return true;
    }

    private DiagnosticResult? TryRestore(SavedDiagnosticEntry e)
    {
        try
        {
            if (e.PayloadType == "InstanceResults" && e.Payload is { ValueKind: JsonValueKind.Object } irEl)
            {
                var savedIr = irEl.Deserialize<SavedInstanceResults>(Json);
                if (savedIr is null) return null;
                var results = new List<DiagnosticResult>(savedIr.Results.Count);
                foreach (var ie in savedIr.Results)
                {
                    var instRes = RestoreResult(e.ModuleName, ie.Status, ie.Message, ie.Timestamp, ie.RunId, ie.Cancelled,
                        ie.InstanceKey, ie.InstanceLabel, ie.PayloadType, ie.Payload);
                    if (instRes is not null)
                        results.Add(instRes);
                }
                object? summary = null;
                if (savedIr.SummaryType is not null && savedIr.Summary is { ValueKind: JsonValueKind.Object } sumEl)
                    summary = RestorePayloadObject(savedIr.SummaryType, sumEl);
                return new DiagnosticResult(e.ModuleName, e.Status, e.Message, e.Timestamp, new InstanceResults(results) { Summary = summary })
                {
                    RunId = e.RunId,
                    Cancelled = e.Cancelled,
                };
            }

            return RestoreResult(e.ModuleName, e.Status, e.Message, e.Timestamp, e.RunId, e.Cancelled, null, null, e.PayloadType, e.Payload);
        }
        catch (Exception ex)
        {
            log?.Warn($"last-results restore skipped for {e.ModuleName}: {ex.Message}");
            return null;
        }
    }

    private static DiagnosticResult? RestoreResult(
        string moduleName,
        DiagnosticStatus status,
        string message,
        DateTimeOffset timestamp,
        Guid? runId,
        bool cancelled,
        string? instanceKey,
        string? instanceLabel,
        string? payloadType,
        JsonElement? payload)
    {
        if (payloadType is null || payload is not { ValueKind: JsonValueKind.Object } el)
        {
            return new DiagnosticResult(moduleName, status, message, timestamp)
            {
                RunId = runId,
                Cancelled = cancelled,
                InstanceKey = instanceKey,
                InstanceLabel = instanceLabel,
            };
        }

        DiagnosticResult? Wrap<T>(T? data) => data is null ? null : new DiagnosticResult<T>(moduleName, status, message, timestamp, data)
        {
            RunId = runId,
            Cancelled = cancelled,
            InstanceKey = instanceKey,
            InstanceLabel = instanceLabel,
        };

        return payloadType switch
        {
            "AreaReport" => Wrap(el.Deserialize<AreaReport>(Json)),
            "HardwareInventory" => Wrap(el.Deserialize<HardwareInventory>(Json)),
            "SensorReport" => Wrap(el.Deserialize<SensorReport>(Json)),
            "SecurityAuditReport" => Wrap(el.Deserialize<SecurityAuditReport>(Json)),
            "DiskSpeedReport" => Wrap(el.Deserialize<DiskSpeedReport>(Json)),
            "GpuStressReport" => Wrap(el.Deserialize<GpuStressReport>(Json)),
            "NetworkTestReport" => Wrap(el.Deserialize<NetworkTestReport>(Json)),
            "NpuTestReport" => Wrap(el.Deserialize<NpuTestReport>(Json)),
            "CouldNotRun" => Wrap(el.Deserialize<CouldNotRun>(Json)),
            "ThermalSeriesPayload" => Wrap(el.Deserialize<ThermalSeriesPayload>(Json)),
            _ when RestoreOwnType(payloadType, el) is { } data => new DiagnosticResult(moduleName, status, message, timestamp, data)
            {
                RunId = runId,
                Cancelled = cancelled,
                InstanceKey = instanceKey,
                InstanceLabel = instanceLabel,
            },
            _ => null,
        };
    }

    private static object? RestorePayloadObject(string payloadType, JsonElement el) => payloadType switch
    {
        "AreaReport" => el.Deserialize<AreaReport>(Json),
        "HardwareInventory" => el.Deserialize<HardwareInventory>(Json),
        "SensorReport" => el.Deserialize<SensorReport>(Json),
        "SecurityAuditReport" => el.Deserialize<SecurityAuditReport>(Json),
        "DiskSpeedReport" => el.Deserialize<DiskSpeedReport>(Json),
        "GpuStressReport" => el.Deserialize<GpuStressReport>(Json),
        "NetworkTestReport" => el.Deserialize<NetworkTestReport>(Json),
        "NpuTestReport" => el.Deserialize<NpuTestReport>(Json),
        "CouldNotRun" => el.Deserialize<CouldNotRun>(Json),
        "ThermalSeriesPayload" => el.Deserialize<ThermalSeriesPayload>(Json),
        _ => RestoreOwnType(payloadType, el),
    };

    private const string OwnTypePrefix = "type:";

    /// <summary>The app's own report types (every stress test's report, the on-demand tests' reports) that have no case above, saved
    /// under their type name ("type:Namespace.Type, Assembly") so the page shows the whole report again after a restart, not only a status.
    /// Only types from the app's own RemotePCDiagnostics assemblies are saved or loaded.</summary>
    private (string Kind, JsonElement Payload)? TrySerializeOwnType(string module, object? payload)
    {
        if (payload?.GetType() is not { } type || !IsOwnAssembly(type.Assembly.GetName().Name) || type.FullName is null) return null;
        try
        {
            return (OwnTypePrefix + type.FullName + ", " + type.Assembly.GetName().Name, JsonSerializer.SerializeToElement(payload, type, Json));
        }
        catch (Exception ex)
        {
            log?.Warn($"last-results: {module} report ({type.Name}) not saved: {ex.Message}");
            return null;
        }
    }

    private static object? RestoreOwnType(string payloadType, JsonElement el)
    {
        if (!payloadType.StartsWith(OwnTypePrefix, StringComparison.Ordinal)) return null;
        var name = payloadType[OwnTypePrefix.Length..];
        var comma = name.LastIndexOf(',');
        if (comma <= 0) return null;
        var typeName = name[..comma].Trim();
        var assemblyName = name[(comma + 1)..].Trim();
        if (!IsOwnAssembly(assemblyName)) return null;
        var type = ResolveOwnType(name, typeName, assemblyName);
        if (type is null || type.IsAbstract || type.IsInterface || !IsOwnAssembly(type.Assembly.GetName().Name)) return null;
        return el.Deserialize(type, Json);
    }

    private static Type? ResolveOwnType(string qualifiedName, string typeName, string assemblyName)
    {
        if (Type.GetType(qualifiedName, throwOnError: false) is { } direct)
            return direct;
        // Bundled and external plugin modules (CpuStress, MemoryTest, etc.) load into dedicated AssemblyLoadContexts,
        // which Type.GetType from RemotePCDiagnostics.Core (Default ALC) does not probe.
        foreach (var alc in AssemblyLoadContext.All)
        {
            foreach (var asm in alc.Assemblies)
            {
                if (string.Equals(asm.GetName().Name, assemblyName, StringComparison.Ordinal)
                    && asm.GetType(typeName, throwOnError: false) is { } found)
                    return found;
            }
        }
        foreach (var asm in AppDomain.CurrentDomain.GetAssemblies())
        {
            if (string.Equals(asm.GetName().Name, assemblyName, StringComparison.Ordinal)
                && asm.GetType(typeName, throwOnError: false) is { } found)
                return found;
        }
        return null;
    }

    private static bool IsOwnAssembly(string? assemblyName) =>
        assemblyName is not null && assemblyName.StartsWith("RemotePCDiagnostics", StringComparison.Ordinal);

    private sealed record ThermalSeriesPayload(StressThermalSeries? ThermalSeries) : IThermalSeriesReport;

    private sealed record SavedResultsFile(int Schema, List<SavedDiagnosticEntry> Entries);

    private sealed record SavedInstanceResults(List<SavedInstanceEntry> Results, string? SummaryType, JsonElement? Summary);

    private sealed record SavedInstanceEntry(
        string? InstanceKey,
        string? InstanceLabel,
        DiagnosticStatus Status,
        string Message,
        DateTimeOffset Timestamp,
        Guid? RunId,
        bool Cancelled,
        string? PayloadType,
        JsonElement? Payload);

    private sealed record SavedDiagnosticEntry(
        string ModuleName,
        DiagnosticStatus Status,
        string Message,
        DateTimeOffset Timestamp,
        Guid? RunId,
        bool Cancelled,
        string? PayloadType,
        JsonElement? Payload);
}
