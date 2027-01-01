namespace RemotePCDiagnostics.Core.Checks;

/// <summary>
/// One diagnostic check a technician can turn on or off. <see cref="Id"/> is the check id <c>list_checks</c> returns (the module slug).
/// A check the PC cannot run stays in the report with <see cref="Available"/> false and is not given a checkbox.
/// </summary>
public sealed record CheckChoice(string Id, string Title, string Category, bool Available, bool Enabled, string? Reason = null, bool Quick = false);

/// <summary>Which diagnostic checks are saved as enabled, and which this PC can turn on.</summary>
public static class CheckEnableRules
{
    /// <summary>Shown when a check is hidden because this PC lacks the hardware it measures.</summary>
    public static string UnavailableReason => Localization.CoreText.L("Core.Check.HardwareUnavailable");

    /// <summary>The reason stored on a result when a turned-off check is asked to run. History and the Checks row show it as Skipped.</summary>
    public const string TurnedOffReason = "this check is turned off";

    /// <summary>The checkbox test id for one check. The id is the check id, the same string <c>list_checks</c> returns.</summary>
    public static string Control(string checkId) => "check-enable-" + checkId;

    public static List<string> Normalize(IEnumerable<string>? ids)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (ids is not null)
            foreach (var id in ids)
                if (!string.IsNullOrWhiteSpace(id)) set.Add(id.Trim());
        return set.OrderBy(id => id, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Deduplicates and trims check ids while preserving their explicit display order.</summary>
    public static List<string> NormalizeOrder(IEnumerable<string>? ids)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<string>();
        if (ids is not null)
        {
            foreach (var id in ids)
            {
                var trimmed = id?.Trim();
                if (!string.IsNullOrWhiteSpace(trimmed) && seen.Add(trimmed))
                    list.Add(trimmed);
            }
        }
        return list;
    }

    /// <summary>Orders <paramref name="items"/> according to <paramref name="order"/>; unlisted items retain their original relative order at the end.</summary>
    public static List<T> ApplyOrder<T>(IEnumerable<T> items, Func<T, string> getId, IReadOnlyList<string>? order)
    {
        var list = items.ToList();
        if (order is null || order.Count == 0 || list.Count <= 1) return list;
        var rank = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < order.Count; i++)
            rank.TryAdd(order[i], i);
        return list
            .Select((item, idx) => (item, r: rank.TryGetValue(getId(item), out var pos) ? pos : int.MaxValue, idx))
            .OrderBy(x => x.r).ThenBy(x => x.idx)
            .Select(x => x.item)
            .ToList();
    }

    /// <summary>Moves <paramref name="fromId"/> to the position of <paramref name="toId"/> across the combined ordered list.</summary>
    public static IReadOnlyList<string> Reorder(IReadOnlyList<string> currentOrder, IEnumerable<string> allIds, string fromId, string toId)
    {
        if (string.IsNullOrWhiteSpace(fromId) || string.IsNullOrWhiteSpace(toId) || string.Equals(fromId, toId, StringComparison.OrdinalIgnoreCase))
            return NormalizeOrder(currentOrder);
        var combined = ApplyOrder(NormalizeOrder(allIds), id => id, currentOrder);
        var fromIdx = combined.FindIndex(id => string.Equals(id, fromId, StringComparison.OrdinalIgnoreCase));
        var toIdx = combined.FindIndex(id => string.Equals(id, toId, StringComparison.OrdinalIgnoreCase));
        if (fromIdx < 0 || toIdx < 0 || fromIdx == toIdx) return combined;
        var moved = combined[fromIdx];
        combined.RemoveAt(fromIdx);
        combined.Insert(toIdx, moved);
        return combined;
    }

    /// <summary>A result recorded instead of running a check that is turned off. Warning plus a skip gate: the row says Skipped, not failed.</summary>
    public static DiagnosticResult SkippedResult(string checkId, Guid moduleId) =>
        ModuleOrdering.GateResult(checkId, new DependencyGate(GateKind.Skipped, TurnedOffReason, moduleId));

    public static bool IsTurnedOff(DiagnosticResult result) =>
        result.Payload is DependencyGate { Kind: GateKind.Skipped, Reason: TurnedOffReason };

    /// <summary>
    /// Every diagnostic check (the ones <c>list_checks</c> lists: Run all checks), in catalog order, including ones hidden because the
    /// hardware is missing. A check whose hardware detection has not finished yet is left out, the same way the page hides it until it knows.
    /// </summary>
    public static IReadOnlyList<CheckChoice> Choices(DiagnosticsService diagnostics, TestSettingsService? settings)
    {
        var list = new List<CheckChoice>();
        foreach (var descriptor in diagnostics.Catalog.All)
        {
            var module = diagnostics.Catalog.ModuleFor(descriptor.Id);
            if (module is null || !module.IncludeInRunAll) continue;
            if (diagnostics.Catalog.StateOf(module.Id) == ModuleState.Disabled) continue;
            if (!TryAvailability(diagnostics, module, out var available, out var reason)) continue;
            list.Add(new CheckChoice(
                module.Name, module.DisplayName, ModuleGroups.DisplayName(descriptor.Group),
                available, settings?.IsEnabled(module.Name) ?? true, available ? null : reason, descriptor.Quick));
        }
        return list;
    }

    /// <summary>False when the check should be left out of the report (hardware detection is still running).</summary>
    private static bool TryAvailability(DiagnosticsService diagnostics, IDiagnosticModule module, out bool available, out string? reason)
    {
        available = true;
        reason = null;
        if (module is IHardwareGatedModule gated)
        {
            if (gated.IsPresent) return true;
            if (diagnostics.IsDetectingHardware) return false;
            available = false;
            reason = gated.NotPresentReason ?? UnavailableReason;
            return true;
        }
        if (module is IDetectableModule)
        {
            var detection = diagnostics.DetectionOf(module.Id);
            if (detection is null) return false;
            if (detection.Applies) return true;
            available = false;
            reason = string.IsNullOrWhiteSpace(detection.NotApplicableReason) ? UnavailableReason : detection.NotApplicableReason;
            return true;
        }
        return diagnostics.Catalog.StateOf(module.Id) == ModuleState.Available;
    }
}

