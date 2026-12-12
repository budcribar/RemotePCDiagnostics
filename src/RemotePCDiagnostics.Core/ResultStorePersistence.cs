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
    private bool _restoring;

    public static string DefaultPath() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "RemotePCDiagnostics", "last-results.json");

    /// <summary>Loads saved results into <paramref name="store"/> and subscribes to persist future finished runs.</summary>
    public int Attach(ResultStore store)
    {
        var restored = LoadInto(store);
        store.Changed += (_, result) => OnStoreChanged(store, result);
        return restored;
    }

    /// <summary>Loads non-expired saved results from disk into <paramref name="store"/>. Returns the count restored.</summary>
    public int LoadInto(ResultStore store)
    {
        try
        {
            if (!File.Exists(path)) return 0;
            var file = JsonSerializer.Deserialize<SavedResultsFile>(File.ReadAllText(path), Json);
            if (file?.Entries is not { Count: > 0 }) return 0;

            var cutoff = _clock.GetUtcNow() - _maxAge;
            var count = 0;
            _restoring = true;
            try
            {
                foreach (var entry in file.Entries)
                {
                    if (string.IsNullOrWhiteSpace(entry.ModuleName)) continue;
                    if (entry.Status is DiagnosticStatus.NotRun or DiagnosticStatus.Running) continue;
                    if (entry.Timestamp < cutoff) continue;

                    var restored = TryRestore(entry);
                    if (restored is null) continue;
                    store.Restore(restored);
                    count++;
                }
            }
            finally
            {
                _restoring = false;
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
        if (_restoring) return;
        if (changed.Status is DiagnosticStatus.NotRun or DiagnosticStatus.Running) return;
        if (store.IsRestored(changed.ModuleName)) return; // a page refresh (Touch) of what was just loaded: nothing new to save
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
        if (r.Payload is null)
            return new SavedDiagnosticEntry(r.ModuleName, r.Status, r.Message, r.Timestamp, r.RunId, r.Cancelled, null, null);

        var unwrapped = r.Report();
        var (kind, payload) = unwrapped switch
        {
            AreaReport a => ("AreaReport", JsonSerializer.SerializeToElement(a, Json)),
            HardwareInventory h => ("HardwareInventory", JsonSerializer.SerializeToElement(h, Json)),
            SensorReport s => ("SensorReport", JsonSerializer.SerializeToElement(s, Json)),
            SecurityAuditReport sa => ("SecurityAuditReport", JsonSerializer.SerializeToElement(sa, Json)),
            DiskSpeedReport ds => ("DiskSpeedReport", JsonSerializer.SerializeToElement(ds, Json)),
            GpuStressReport gs => ("GpuStressReport", JsonSerializer.SerializeToElement(gs, Json)),
            NetworkTestReport nt => ("NetworkTestReport", JsonSerializer.SerializeToElement(nt, Json)),
            NpuTestReport npu => ("NpuTestReport", JsonSerializer.SerializeToElement(npu, Json)),
            _ when TrySerializeOwnType(r.ModuleName, unwrapped) is { } own => own,
            IThermalSeriesReport { ThermalSeries: { } ts } => ("ThermalSeriesPayload", JsonSerializer.SerializeToElement(new ThermalSeriesPayload(ts), Json)),
            IThermalSeriesReport => ("None", default),
            _ => (null, default),
        };
        if (kind is null) return null;
        if (kind == "None")
            return new SavedDiagnosticEntry(r.ModuleName, r.Status, r.Message, r.Timestamp, r.RunId, r.Cancelled, null, null);
        return new SavedDiagnosticEntry(r.ModuleName, r.Status, r.Message, r.Timestamp, r.RunId, r.Cancelled, kind, payload);
    }

    private DiagnosticResult? TryRestore(SavedDiagnosticEntry e)
    {
        try
        {
            if (e.PayloadType is null || e.Payload is not { ValueKind: JsonValueKind.Object } el)
            {
                return new DiagnosticResult(e.ModuleName, e.Status, e.Message, e.Timestamp)
                {
                    RunId = e.RunId,
                    Cancelled = e.Cancelled,
                };
            }

            DiagnosticResult? Wrap<T>(T? data) => data is null ? null : new DiagnosticResult<T>(e.ModuleName, e.Status, e.Message, e.Timestamp, data)
            {
                RunId = e.RunId,
                Cancelled = e.Cancelled,
            };

            return e.PayloadType switch
            {
                "AreaReport" => Wrap(el.Deserialize<AreaReport>(Json)),
                "HardwareInventory" => Wrap(el.Deserialize<HardwareInventory>(Json)),
                "SensorReport" => Wrap(el.Deserialize<SensorReport>(Json)),
                "SecurityAuditReport" => Wrap(el.Deserialize<SecurityAuditReport>(Json)),
                "DiskSpeedReport" => Wrap(el.Deserialize<DiskSpeedReport>(Json)),
                "GpuStressReport" => Wrap(el.Deserialize<GpuStressReport>(Json)),
                "NetworkTestReport" => Wrap(el.Deserialize<NetworkTestReport>(Json)),
                "NpuTestReport" => Wrap(el.Deserialize<NpuTestReport>(Json)),
                "ThermalSeriesPayload" => Wrap(el.Deserialize<ThermalSeriesPayload>(Json)),
                _ when RestoreOwnType(e.PayloadType, el) is { } data => new DiagnosticResult(e.ModuleName, e.Status, e.Message, e.Timestamp, data)
                {
                    RunId = e.RunId,
                    Cancelled = e.Cancelled,
                },
                _ => null,
            };
        }
        catch (Exception ex)
        {
            log?.Warn($"last-results restore skipped for {e.ModuleName}: {ex.Message}");
            return null;
        }
    }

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
        if (comma < 0 || !IsOwnAssembly(name[(comma + 1)..].Trim())) return null;
        var type = Type.GetType(name, throwOnError: false);
        if (type is null || type.IsAbstract || type.IsInterface || !IsOwnAssembly(type.Assembly.GetName().Name)) return null;
        return el.Deserialize(type, Json);
    }

    private static bool IsOwnAssembly(string? assemblyName) =>
        assemblyName is not null && assemblyName.StartsWith("RemotePCDiagnostics", StringComparison.Ordinal);

    private sealed record ThermalSeriesPayload(StressThermalSeries? ThermalSeries) : IThermalSeriesReport;

    private sealed record SavedResultsFile(int Schema, List<SavedDiagnosticEntry> Entries);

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
