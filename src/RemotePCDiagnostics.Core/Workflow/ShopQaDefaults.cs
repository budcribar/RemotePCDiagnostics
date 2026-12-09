using System.Text.Json.Serialization;

namespace RemotePCDiagnostics.Core.Workflow;

/// <summary>
/// Controls which already-passing QA items are unticked automatically when continuing a QA report
/// (for example moving from Intake to Final QA, or opening the QA page when <c>qa-draft.json</c> / live results exist).
/// Failed and warning items always remain ticked so they get re-verified.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum QaSkipPassingMode
{
    Interactive,
    InteractiveAndLong,
    All,
    None,
}

public sealed record ShopQaDefaultsDto(
    string? DefaultStage = null,
    string? SkipPassing = null,
    bool AutoPointerOnBattery = true,
    IReadOnlyList<string>? SelectedItems = null,
    bool CleanBootBeforeBenchmark = true);

/// <summary>
/// Shop-level QA report defaults configured on the Portal's <c>/shop#qa-defaults</c> tab and synced down via
/// <c>GET /api/shops/{group}/branding</c> into <see cref="Preferences.UserPreferences.QaDefaults"/>.
/// </summary>
public sealed record ShopQaDefaults
{
    public HardwareQaStage DefaultStage { get; init; } = HardwareQaStage.Final;
    public QaSkipPassingMode SkipPassing { get; init; } = QaSkipPassingMode.Interactive;
    public bool AutoPointerOnBattery { get; init; } = true;
    public bool CleanBootBeforeBenchmark { get; init; } = true;
    public IReadOnlyList<string>? SelectedItems { get; init; }

    /// <summary>
    /// Long-running automated checks (stress suite, performance benchmark, drive self-test, cooling load, and DISM/SFC image integrity) skipped by
    /// <see cref="QaSkipPassingMode.InteractiveAndLong"/> when they already passed for the active stage, while fast ~5s hardware/SMART/battery/driver/sensor
    /// checks still re-run to verify post-repair state.
    /// </summary>
    public static readonly IReadOnlySet<string> LongAutomatedItemIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "benchmark",
        "cpu-stress",
        "ram-test",
        "disk-speed",
        "gpu-stress",
        "gpu-memory",
        "npu",
        "integrity",
        "drive-self-test",
        "cooling",
    };

    public ShopQaDefaults Normalized() => new()
    {
        DefaultStage = DefaultStage is HardwareQaStage.Intake ? HardwareQaStage.Intake : HardwareQaStage.Final,
        SkipPassing = Enum.IsDefined(SkipPassing) ? SkipPassing : QaSkipPassingMode.Interactive,
        AutoPointerOnBattery = AutoPointerOnBattery,
        CleanBootBeforeBenchmark = CleanBootBeforeBenchmark,
        SelectedItems = SelectedItems is null
            ? null
            : HardwareQaCertificate.AllSelectableItemIds
                .Where(id => SelectedItems.Contains(id, StringComparer.OrdinalIgnoreCase))
                .ToList(),
    };

    public static ShopQaDefaults? FromDto(ShopQaDefaultsDto? dto)
    {
        if (dto is null) return null;
        return new ShopQaDefaults
        {
            DefaultStage = ParseStage(dto.DefaultStage),
            SkipPassing = ParseSkipPassing(dto.SkipPassing),
            AutoPointerOnBattery = dto.AutoPointerOnBattery,
            CleanBootBeforeBenchmark = dto.CleanBootBeforeBenchmark,
            SelectedItems = dto.SelectedItems,
        }.Normalized();
    }

    public static HardwareQaStage ParseStage(string? value) =>
        string.Equals(value?.Trim(), "intake", StringComparison.OrdinalIgnoreCase)
            ? HardwareQaStage.Intake
            : HardwareQaStage.Final;

    public static QaSkipPassingMode ParseSkipPassing(string? value) => (value?.Trim().ToLowerInvariant()) switch
    {
        "interactive" => QaSkipPassingMode.Interactive,
        "interactive_and_long" or "interactiveandlong" => QaSkipPassingMode.InteractiveAndLong,
        "all" => QaSkipPassingMode.All,
        "none" => QaSkipPassingMode.None,
        _ => QaSkipPassingMode.Interactive,
    };

    public static bool ShouldSkipWhenPassing(string itemId, QaSkipPassingMode mode) => mode switch
    {
        QaSkipPassingMode.None => false,
        QaSkipPassingMode.Interactive => BenchQaRunner.GuidedItemIds.Contains(itemId, StringComparer.OrdinalIgnoreCase),
        QaSkipPassingMode.InteractiveAndLong => BenchQaRunner.GuidedItemIds.Contains(itemId, StringComparer.OrdinalIgnoreCase)
            || LongAutomatedItemIds.Contains(itemId),
        QaSkipPassingMode.All => true,
        _ => false,
    };

    /// <summary>
    /// Computes the initial QA checklist selection from <paramref name="defaults"/> (falling back to built-in defaults),
    /// optionally auto-adding <c>pointer</c> on PCs with a battery and unticking items that already passed (<see cref="DiagnosticStatus.Ok"/>)
    /// according to <see cref="SkipPassing"/>. Items that failed or warned always stay ticked so they get re-verified.
    /// </summary>
    public static HashSet<string> ResolveSelection(
        ShopQaDefaults? defaults,
        bool? hasBattery,
        IReadOnlyDictionary<string, DiagnosticStatus>? existingStatuses = null,
        bool applySkipRule = true)
    {
        var norm = defaults?.Normalized();
        var baseItems = norm?.SelectedItems ?? HardwareQaCertificate.DefaultSelectedItemIds;
        var set = new HashSet<string>(baseItems, StringComparer.OrdinalIgnoreCase);

        if ((norm?.AutoPointerOnBattery ?? true) && hasBattery == true)
            set.Add("pointer");

        if (applySkipRule && existingStatuses is { Count: > 0 })
        {
            var mode = norm?.SkipPassing ?? QaSkipPassingMode.Interactive;
            if (mode != QaSkipPassingMode.None)
            {
                set.RemoveWhere(id =>
                    existingStatuses.TryGetValue(id, out var status)
                    && status == DiagnosticStatus.Ok
                    && ShouldSkipWhenPassing(id, mode));
            }
        }

        return set;
    }

    /// <summary>Extracts non-cancelled tested item statuses from a <see cref="HardwareQaSnapshot"/> for <see cref="ResolveSelection"/>.</summary>
    public static Dictionary<string, DiagnosticStatus> StatusMapFrom(HardwareQaSnapshot? snapshot)
    {
        var map = new Dictionary<string, DiagnosticStatus>(StringComparer.OrdinalIgnoreCase);
        if (snapshot is null) return map;
        foreach (var item in snapshot.Items)
        {
            if (HardwareQaSnapshot.IsTested(item))
                map[item.Id] = item.Status;
        }
        return map;
    }
}
