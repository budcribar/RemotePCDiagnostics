using System.Text.Json;
using System.Text.Json.Serialization;

namespace RemotePCDiagnostics.Core.Workflow;

/// <summary>
/// Persisted QA certificate draft (<c>qa-draft.json</c>) that survives shutdowns and reboots — e.g. when remote non-interactive
/// Intake tests run at the customer's home, when a clean-boot performance benchmark reboots before continuing QA checks, or when
/// interactive bench tests finish later at the shop.
/// </summary>
public sealed record QaDraft(
    HardwareQaStage Stage,
    DateTimeOffset UpdatedUtc,
    string MachineName,
    string ManufacturerModel,
    string SerialNumber,
    string Processor,
    string Memory,
    string Storage,
    string OperatingSystem,
    Dictionary<string, HardwareQaItem> Items,
    bool IntakeBaselineRecorded = false,
    QaBenchmarkSummary? Benchmark = null,
    IReadOnlyList<string>? PendingRunItems = null,
    Benchmarks.BenchmarkPhase? PendingBenchmarkPhase = null,
    DateTimeOffset? PendingRequestedUtc = null,
    IReadOnlyList<QaStressChart>? StressCharts = null)
{
    public static readonly TimeSpan MaxAge = TimeSpan.FromDays(14);
}

/// <summary>Reads, merges, and clears <see cref="QaDraft"/> on disk (or in memory when <paramref name="path"/> is null).</summary>
public sealed class QaDraftStore(string? path = null, ILogger? log = null)
{
    public const string FileName = "qa-draft.json";

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly object _gate = new();
    private QaDraft? _memory;

    public static string DefaultPath() => ProtectedState.PathFor(FileName);

    public static QaDraftStore Default { get; } = new(DefaultPath());

    public QaDraft? Load(DateTimeOffset? now = null)
    {
        lock (_gate)
        {
            var draft = path is null ? _memory : ReadFile();
            if (draft is null) return null;
            var current = now ?? DateTimeOffset.UtcNow;
            if (current - draft.UpdatedUtc > QaDraft.MaxAge)
                return null;
            return draft;
        }
    }

    /// <summary>
    /// Merges all completed items from <paramref name="snapshot"/> on top of any non-expired saved draft and persists it.
    /// Does nothing when neither the draft nor the snapshot has any completed items or benchmark summary.
    /// </summary>
    public QaDraft? SaveFromSnapshot(HardwareQaSnapshot snapshot, DateTimeOffset? now = null)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        lock (_gate)
        {
            var when = now ?? DateTimeOffset.UtcNow;
            var existing = LoadNoLock(when);
            var merged = existing is not null
                ? new Dictionary<string, HardwareQaItem>(existing.Items, StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, HardwareQaItem>(StringComparer.OrdinalIgnoreCase);

            foreach (var item in snapshot.Items.Where(HardwareQaSnapshot.ShouldShowOnReport))
                merged[item.Id] = item;

            var mergedCharts = new List<QaStressChart>();
            var seenChartIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (snapshot.StressCharts is { Count: > 0 } liveCharts)
            {
                foreach (var c in liveCharts)
                    if (seenChartIds.Add(c.Id))
                        mergedCharts.Add(c);
            }
            if (existing?.StressCharts is { Count: > 0 } savedCharts)
            {
                foreach (var c in savedCharts)
                {
                    if (!seenChartIds.Contains(c.Id)
                        && merged.TryGetValue(c.ItemId, out var ownerItem)
                        && HardwareQaSnapshot.IsTested(ownerItem)
                        && seenChartIds.Add(c.Id))
                    {
                        mergedCharts.Add(c);
                    }
                }
            }

            var benchSummary = snapshot.Benchmark ?? (existing?.Stage == snapshot.Stage ? existing.Benchmark : null);
            if (merged.Count == 0 && benchSummary is null && existing?.PendingBenchmarkPhase is null)
                return existing;

            static string Pick(string live, string? prev) =>
                !string.IsNullOrWhiteSpace(live) && !string.Equals(live, "Not reported", StringComparison.OrdinalIgnoreCase)
                    ? live
                    : !string.IsNullOrWhiteSpace(prev) ? prev : live;

            var intakeRecorded = (existing?.IntakeBaselineRecorded == true)
                || (snapshot.Stage == HardwareQaStage.Intake && snapshot.Benchmark is { Metrics.Count: > 0 });

            var draft = new QaDraft(
                Stage: snapshot.Stage,
                UpdatedUtc: when,
                MachineName: Pick(snapshot.MachineName, existing?.MachineName),
                ManufacturerModel: Pick(snapshot.ManufacturerModel, existing?.ManufacturerModel),
                SerialNumber: Pick(snapshot.SerialNumber, existing?.SerialNumber),
                Processor: Pick(snapshot.Processor, existing?.Processor),
                Memory: Pick(snapshot.Memory, existing?.Memory),
                Storage: Pick(snapshot.Storage, existing?.Storage),
                OperatingSystem: Pick(snapshot.OperatingSystem, existing?.OperatingSystem),
                Items: merged,
                IntakeBaselineRecorded: intakeRecorded,
                Benchmark: benchSummary,
                PendingRunItems: existing?.PendingRunItems,
                PendingBenchmarkPhase: existing?.PendingBenchmarkPhase,
                PendingRequestedUtc: existing?.PendingRequestedUtc,
                StressCharts: mergedCharts.Count > 0 ? mergedCharts : null);

            WriteNoLock(draft);
            return draft;
        }
    }

    public QaDraft? SetStage(HardwareQaStage stage, DateTimeOffset? now = null)
    {
        lock (_gate)
        {
            var when = now ?? DateTimeOffset.UtcNow;
            var existing = LoadNoLock(when);
            if (existing is null) return null;
            var updated = existing with { Stage = stage, UpdatedUtc = when };
            WriteNoLock(updated);
            return updated;
        }
    }

    /// <summary>
    /// Records the remaining QA items to run automatically right after a clean-boot performance benchmark pass finishes on the next boot.
    /// </summary>
    public QaDraft SetPendingContinuation(
        HardwareQaStage stage,
        Benchmarks.BenchmarkPhase phase,
        IReadOnlyList<string> remainingItems,
        string machineName = "Windows PC",
        DateTimeOffset? now = null)
    {
        ArgumentNullException.ThrowIfNull(remainingItems);
        lock (_gate)
        {
            var when = now ?? DateTimeOffset.UtcNow;
            var existing = LoadNoLock(when);
            var intakeRecorded = (existing?.IntakeBaselineRecorded == true) || stage == HardwareQaStage.Intake;
            var draft = existing is not null
                ? existing with
                {
                    Stage = stage,
                    UpdatedUtc = when,
                    IntakeBaselineRecorded = intakeRecorded,
                    PendingRunItems = remainingItems.ToList(),
                    PendingBenchmarkPhase = phase,
                    PendingRequestedUtc = when,
                }
                : new QaDraft(
                    Stage: stage,
                    UpdatedUtc: when,
                    MachineName: string.IsNullOrWhiteSpace(machineName) ? Localization.OsTerminology.Adapt("Windows PC") : machineName,
                    ManufacturerModel: "Not reported",
                    SerialNumber: "Not reported",
                    Processor: "Not reported",
                    Memory: "Not reported",
                    Storage: "Not reported",
                    OperatingSystem: Localization.OsTerminology.CurrentOsName,
                    Items: new Dictionary<string, HardwareQaItem>(StringComparer.OrdinalIgnoreCase),
                    IntakeBaselineRecorded: intakeRecorded,
                    PendingRunItems: remainingItems.ToList(),
                    PendingBenchmarkPhase: phase,
                    PendingRequestedUtc: when);
            WriteNoLock(draft);
            return draft;
        }
    }

    /// <summary>
    /// Atomically claims and clears any pending post-benchmark QA continuation matching <paramref name="finishedPhase"/>.
    /// </summary>
    public (HardwareQaStage Stage, IReadOnlyList<string> RemainingItems)? ConsumePendingContinuation(
        Benchmarks.BenchmarkPhase finishedPhase,
        DateTimeOffset? now = null)
    {
        lock (_gate)
        {
            var when = now ?? DateTimeOffset.UtcNow;
            var existing = LoadNoLock(when);
            if (existing?.PendingBenchmarkPhase != finishedPhase)
                return null;
            var remaining = existing.PendingRunItems ?? [];
            var stage = existing.Stage;
            var updated = existing with
            {
                UpdatedUtc = when,
                PendingRunItems = null,
                PendingBenchmarkPhase = null,
                PendingRequestedUtc = null,
            };
            WriteNoLock(updated);
            return (stage, remaining);
        }
    }

    public void ClearPendingContinuation(DateTimeOffset? now = null)
    {
        lock (_gate)
        {
            var when = now ?? DateTimeOffset.UtcNow;
            var existing = LoadNoLock(when);
            if (existing?.PendingBenchmarkPhase is null && existing?.PendingRunItems is null)
                return;
            WriteNoLock(existing with
            {
                UpdatedUtc = when,
                PendingRunItems = null,
                PendingBenchmarkPhase = null,
                PendingRequestedUtc = null,
            });
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _memory = null;
            if (path is null) return;
            try { if (File.Exists(path)) File.Delete(path); } catch (Exception ex) { log.Warn($"QA draft delete failed: {ex.Message}"); }
            try { if (File.Exists(path + ".tmp")) File.Delete(path + ".tmp"); } catch { }
        }
    }

    private QaDraft? LoadNoLock(DateTimeOffset now)
    {
        var draft = path is null ? _memory : ReadFile();
        if (draft is null || now - draft.UpdatedUtc > QaDraft.MaxAge) return null;
        return draft;
    }

    private QaDraft? ReadFile()
    {
        try
        {
            if (!File.Exists(path)) return null;
            var raw = JsonSerializer.Deserialize<QaDraft>(File.ReadAllText(path!), Json);
            if (raw?.Items is null) return null;
            return raw with { Items = new Dictionary<string, HardwareQaItem>(raw.Items, StringComparer.OrdinalIgnoreCase) };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            log.Warn($"QA draft read failed: {ex.Message}");
            return null;
        }
    }

    private void WriteNoLock(QaDraft draft)
    {
        _memory = draft;
        if (path is null) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var tmp = path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(draft, Json));
            File.Move(tmp, path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            log.Warn($"QA draft write failed: {ex.Message}");
        }
    }
}
