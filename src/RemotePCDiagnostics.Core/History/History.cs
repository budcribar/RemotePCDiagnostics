using System.Globalization;
using RemotePCDiagnostics.Core.Logging;

namespace RemotePCDiagnostics.Core.History;

public sealed record HistoryMeasurement(string Name, string Value);

/// <summary>One finished test, as kept in the history file (one JSON object per line).</summary>
public sealed record HistoryEntry(
    DateTimeOffset TimeUtc, string Module, string Test, string Outcome, string Summary, double? DurationSeconds,
    string? Suite, IReadOnlyList<HistoryMeasurement> Measurements, string Machine, string AppVersion, IReadOnlyList<string>? Details = null)
{
    public DateTimeOffset LocalTime => TimeUtc.ToLocalTime();
    /// <summary>The module's permanent id ("Module id:", format 3). History groups and matches on it.</summary>
    public Guid ModuleId { get; init; }
    /// <summary>The event's "Format:" version.</summary>
    public int Format { get; init; }
    /// <summary>The hardware instance the test ran against ("Instance id:"), or null for a system-wide test.</summary>
    public string? InstanceId { get; init; }
    /// <summary>The instance's label at run time ("Instance:"), so History can name a drive that has since been removed.</summary>
    public string? Instance { get; init; }
    public string? Measurement(string name) => Measurements.FirstOrDefault(m => m.Name == name)?.Value;
    /// <summary>The numbers the check tracks over time ("Key metrics:"), as it named them; empty for results written without any.</summary>
    public IReadOnlyList<KeyMetric> KeyMetrics { get; init; } = [];
}

/// <summary>Useful expansion fields, including cleanup of older generic payload snapshots.</summary>
public static class HistoryPresentation
{
    private static readonly System.Text.RegularExpressions.Regex AuditFindingLine =
        new(@"^(Failed|Warning):\s*(?:(?:[A-Z]{2,5}-\d+|\d{3,6})\s+)?(.+)$",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static readonly System.Text.RegularExpressions.Regex MoreTailLine =
        new(@"^…\s*and\s+(\d+)\s+more$",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static bool Generic(string name) => name is "Cards" or "Summary" or "Status" or "Outcome";

    public static IReadOnlyList<HistoryMeasurement> Measurements(HistoryEntry entry) =>
        entry.Measurements.Where(m => !Generic(m.Name) && !HistoryLabels.IsHidden(m.Name)).Distinct().ToList();

    public static IReadOnlyList<string> Details(HistoryEntry entry)
    {
        return (entry.Details ?? []).Where(line =>
        {
            var text = line.Trim();
            if (text.Length == 0) return false;
            if (IsRepeatedMeasurementSummary(entry, text)) return false;
            var split = text.IndexOfAny([':', '=']);
            if (split < 0) return text != entry.Summary;
            var name = text[..split].Trim();
            var value = text[(split + 1)..].Trim();
            return !Generic(name) && !entry.Measurements.Any(m => m.Name == name && m.Value == value);
        }).Distinct().ToList();
    }

    /// <summary>
    /// Short inline summary of failed/warning items stored in <see cref="HistoryEntry.Details"/> (for example,
    /// Security audit findings like "Failed: System disk encryption (LUKS) · Warning: UEFI Secure Boot") so the
    /// History table names what failed without requiring every row to be expanded.
    /// </summary>
    public static string? FailedPreview(HistoryEntry entry, int maxItems = 3)
    {
        if (entry.Details is not { Count: > 0 } || maxItems <= 0) return null;
        var failed = new List<string>();
        var warnings = new List<string>();
        var extraHidden = 0;
        foreach (var raw in Details(entry))
        {
            var more = MoreTailLine.Match(raw);
            if (more.Success && int.TryParse(more.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n))
            {
                extraHidden += n;
                continue;
            }
            var m = AuditFindingLine.Match(raw);
            if (!m.Success) continue;
            var label = m.Groups[1].Value;
            var title = m.Groups[2].Value.Trim();
            if (title.Length == 0) continue;
            if (label.Equals("Failed", StringComparison.OrdinalIgnoreCase))
                failed.Add($"Failed: {title}");
            else
                warnings.Add($"Warning: {title}");
        }
        if (failed.Count == 0 && warnings.Count == 0) return null;
        var combined = new List<string>(failed.Count + warnings.Count);
        combined.AddRange(failed);
        combined.AddRange(warnings);
        var shown = combined.Take(maxItems).ToList();
        var remaining = (combined.Count - shown.Count) + extraHidden;
        var text = string.Join(" · ", shown);
        return remaining > 0 ? $"{text} (+{remaining} more)" : text;
    }

    private static bool IsRepeatedMeasurementSummary(HistoryEntry entry, string text)
    {
        if (entry.Measurements.Count == 0 || !text.Contains('=')) return false;
        var tokens = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length < 2) return false;
        foreach (var token in tokens)
        {
            var eq = token.IndexOf('=');
            if (eq <= 0 || eq == token.Length - 1) return false;
            var k = token[..eq];
            var v = token[(eq + 1)..];
            if (!entry.Measurements.Any(m => string.Equals(m.Name, k, StringComparison.OrdinalIgnoreCase)
                && string.Equals(m.Value, v, StringComparison.OrdinalIgnoreCase)))
                return false;
        }
        return true;
    }
}

/// <summary>Result of reading history. Available=false when the source can't be read (Problem has the technical reason, log only).</summary>
public sealed record HistoryReadResult(IReadOnlyList<HistoryEntry> Entries, bool Available, string? Problem = null);

/// <summary>Read-only result history (Host: Windows Event Log, the RemotePCDiagnostics log, event 1100).</summary>
public interface IHistoryStore
{
    /// <summary>Entries newest first, limited to <paramref name="within"/> (null = all). Never throws.</summary>
    HistoryReadResult Read(TimeSpan? within);
}

/// <summary>Used where no history source exists (non-Windows, tests).</summary>
public sealed class NullHistoryStore : IHistoryStore
{
    public HistoryReadResult Read(TimeSpan? within) => new([], false, "no history source");
}

/// <summary>Raw event as read from the log: time created and rendered message.</summary>
public sealed record RawHistoryEvent(DateTimeOffset TimeCreated, string? Message);

/// <summary>
/// History from raw Event Log events: builds the query, parses each 1100 message (unparseable ones, including results written
/// before format 3, are skipped) and turns any reader failure (no source, access denied, not Windows) into Available=false.
/// </summary>
public sealed class EventLogHistoryStore(Func<string, int, IEnumerable<RawHistoryEvent>> query, ILogger? log = null) : IHistoryStore
{
    public const string ProviderName = "RemotePCDiagnostics";
    public const int MaxEvents = 5000;

    /// <summary>The events History reads: finished tests and fixes, memory suggestions, and undos. Every store reads the same ones.</summary>
    public static bool IsHistoryEvent(int eventId) => eventId is LogEventIds.TestResult or LogEventIds.MemorySuggestion or LogEventIds.Undo;

    /// <summary>XPath for the events History reads (<see cref="IsHistoryEvent"/>) of our provider, optionally within the last <paramref name="within"/>.</summary>
    public static string BuildXPath(TimeSpan? within)
    {
        var time = within is { } w ? $" and TimeCreated[timediff(@SystemTime) <= {(long)Math.Max(0, w.TotalMilliseconds)}]" : "";
        return $"*[System[Provider[@Name='{ProviderName}'] and (EventID={LogEventIds.TestResult} or EventID={LogEventIds.MemorySuggestion} or EventID={LogEventIds.Undo}){time}]]";
    }

    public HistoryReadResult Read(TimeSpan? within)
    {
        var list = new List<HistoryEntry>();
        var skipped = 0;
        try
        {
            foreach (var raw in query(BuildXPath(within), MaxEvents))
            {
                if (list.Count >= MaxEvents) break;
                if (HistoryEventParser.Parse(raw.Message, raw.TimeCreated) is not { } e) skipped++;
                else list.Add(e);
            }
        }
        catch (Exception ex)
        {
            try { log.Error($"History: Event Log read failed: {ex.GetType().Name}: {ex.Message}"); } catch { }
            return new(list.OrderByDescending(e => e.TimeUtc).ToList(), list.Count > 0, $"{ex.GetType().Name}: {ex.Message}");
        }
        if (skipped > 0) try { log.Info($"History: skipped {skipped} unparseable event(s)"); } catch { }
        return new(list.OrderByDescending(e => e.TimeUtc).ToList(), true);
    }
}

/// <summary>Parses the 1100 "Test result" message. Format 3 (current): "Key: value" lines including "Module id:", then "Measurements:"
/// ("  Name=value"). Results in an older format (no Format line, a lower Format, or no Module id) aren't read.</summary>
public static class HistoryEventParser
{
    public const int MaxDetailLines = 40;

    /// <summary>An undo from any of its places (the service report, History, Undo all): one entry, with what became of each change in its details.</summary>
    private static HistoryEntry? ParseUndo(string[] lines, DateTimeOffset timeCreated)
    {
        string? actor = null, result = null;
        var items = new List<string>();
        foreach (var raw in lines.Skip(1))
        {
            if (raw.StartsWith(' ')) { if (raw.Trim() is { Length: > 0 } item) items.Add(item); }
            else if (raw.StartsWith("Actor:", StringComparison.Ordinal)) actor ??= raw["Actor:".Length..].Trim();
            else if (raw.StartsWith("Result:", StringComparison.Ordinal)) result ??= raw["Result:".Length..].Trim();
        }
        if (items.Count == 0) return null; // nothing was there to undo
        bool Has(string word) => items.Any(i => i.StartsWith(word + ":", StringComparison.Ordinal));
        var outcome = Has(Changes.UndoEvent.Failed) ? "Warning" : Has(Changes.UndoEvent.Ok) ? "OK" : "Skipped";
        // One change: say which. Several: the counted result, with the changes below it.
        var summary = items.Count == 1 || string.IsNullOrEmpty(result) ? items[0][(items[0].IndexOf(':') + 1)..].Trim() : result;
        var details = items.Count == 1 ? [] : items.Take(MaxDetailLines).Select(i => i.Length > 300 ? i[..300] + "…" : i).ToList();
        if (items.Count > MaxDetailLines) details.Add($"… and {items.Count - MaxDetailLines} more");
        return new HistoryEntry(timeCreated.ToUniversalTime(), HistorySummary.UndoModuleId, "Undo", outcome, summary, null, null,
            [new("Actor", string.IsNullOrEmpty(actor) ? "Local user" : actor), new("Undone", "1")], "", "", details) { ModuleId = HistoryIds.Undo };
    }

    public static HistoryEntry? Parse(string? message, DateTimeOffset timeCreated)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(message)) return null;
            var lines = message.Replace("\r\n", "\n").Split('\n');
            if (Changes.UndoEvent.IsUndo(lines[0])) return ParseUndo(lines, timeCreated);
            var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var measurements = new List<HistoryMeasurement>();
            var details = new List<string>();
            var keyMetrics = new List<KeyMetric>();
            string? section = null;
            foreach (var raw in lines)
            {
                if (raw.Length == 0) continue;
                if (raw[0] == ' ')
                {
                    var t = raw.Trim();
                    if (section == "Key metrics") { if (KeyMetricText.Parse(t) is { } km) keyMetrics.Add(km); }
                    else if (section == "Measurements") { var i = t.IndexOf('='); if (i > 0) measurements.Add(new(t[..i].Trim(), t[(i + 1)..].Trim())); }
                    else if (section == "Details")
                    {
                        if (details.Count < MaxDetailLines)
                        {
                            details.Add(t.Length > 300 ? t[..300] + "…" : t);
                        }
                    }
                    continue;
                }
                var c = raw.IndexOf(':');
                if (c <= 0) continue;
                var key = raw[..c].Trim();
                var value = raw[(c + 1)..].Trim();
                if (value.Length == 0 && key is "Measurements" or "Details" or "Key metrics") { section = key; continue; }
                section = null;
                fields.TryAdd(key, value);
            }
            // An undo is read too, so History can take back what the undone fix had counted (see HistorySummary).
            var memUndone = lines[0].Trim().Equals("Memory suggestion undone", StringComparison.OrdinalIgnoreCase);
            if ((memUndone || lines[0].Trim().Equals("Memory suggestion applied", StringComparison.OrdinalIgnoreCase)) && fields.TryGetValue("Result", out var memRes) && fields.TryGetValue("Message", out var memMsg))
            {
                var memOk = string.Equals(memRes, "Success", StringComparison.OrdinalIgnoreCase) ? "OK" : "Warning";
                var memMeas = new List<HistoryMeasurement>
                {
                    new("Actor", fields.GetValueOrDefault("Actor") ?? "Local user"),
                    new("Kind", fields.GetValueOrDefault("Action") ?? HistorySummary.MemoryFixModuleId),
                };
                if (fields.GetValueOrDefault("Suggestion") is { Length: > 0 } sid) memMeas.Add(new("Suggestion", sid));
                if (fields.GetValueOrDefault("Target") is { Length: > 0 } memTarget) memMeas.Add(new("Target", memTarget));
                if (memUndone) memMeas.Add(new("Undone", "1"));
                if (memUndone && string.Equals(fields.GetValueOrDefault("Disk restored"), "Yes", StringComparison.OrdinalIgnoreCase)) memMeas.Add(new("DiskRestored", "1"));
                // The amounts are logged on their own lines (events written before that have none, and count as 0).
                foreach (var (field, name) in new[] { ("Freed memory bytes", "FreedMemoryBytes"), ("Freed disk bytes", "FreedDiskBytes"), ("Removed files", "RemovedFiles") })
                    if (fields.TryGetValue(field, out var raw) && long.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n > 0)
                        memMeas.Add(new(name, n.ToString(CultureInfo.InvariantCulture)));
                var memTime = fields.TryGetValue("Logged", out var lg) && DateTimeOffset.TryParse(lg, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var lt) ? lt : timeCreated;
                return new HistoryEntry(memTime.ToUniversalTime(), HistorySummary.MemoryFixModuleId, "Memory optimization", memOk, memMsg, null, null, memMeas, "", "")
                    { ModuleId = HistoryIds.MemoryOptimization };
            }
            if (!fields.TryGetValue("Test result", out var module) || module.Length == 0) return null;
            if (!fields.TryGetValue("Outcome", out var outcome) || outcome.Length == 0) return null;
            if (outcome.Equals("Unavailable", StringComparison.OrdinalIgnoreCase)) outcome = CouldNotRun.OutcomeText; // written before "Couldn't run"
            var time = fields.TryGetValue("Finished", out var f) && DateTimeOffset.TryParse(f, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var ft) ? ft : timeCreated;
            double? dur = fields.TryGetValue("Duration", out var d) && double.TryParse(d.Replace(" s", ""), NumberStyles.Float, CultureInfo.InvariantCulture, out var dv) ? dv : null;
            var format = fields.TryGetValue("Format", out var fv) && int.TryParse(fv, NumberStyles.Integer, CultureInfo.InvariantCulture, out var fn) ? fn : 0;
            var moduleId = fields.TryGetValue("Module id", out var mid) && Guid.TryParse(mid, out var g) ? g : Guid.Empty;
            if (format < ResultEventLogger.FormatVersion || moduleId == Guid.Empty) return null;
            return new HistoryEntry(time.ToUniversalTime(), module, fields.GetValueOrDefault("Test") is { Length: > 0 } t2 ? t2 : module, outcome,
                fields.GetValueOrDefault("Summary") ?? "", dur, fields.GetValueOrDefault("Stress suite"),
                measurements,
                fields.GetValueOrDefault("Machine") ?? "", fields.GetValueOrDefault("App version") ?? "", details)
                {
                    ModuleId = moduleId, Format = format,
                    InstanceId = fields.GetValueOrDefault("Instance id"), Instance = fields.GetValueOrDefault("Instance"),
                    KeyMetrics = keyMetrics,
                };
        }
        catch { return null; }
    }
}

/// <summary>Consistent test names: every result is named through the module catalog, which knows every module that ever shipped
/// (including ones whose hardware is missing or that were retired). Events from unknown modules keep the name they were logged with.</summary>
public static class HistoryNames
{
    /// <summary>Display name for a module slug from the catalog; the slug itself for unknown modules.</summary>
    public static string DisplayName(string module, ModuleCatalog catalog) => catalog.DisplayName(module);

    /// <inheritdoc cref="DisplayName(string, ModuleCatalog)"/>
    public static string DisplayName(string module, IEnumerable<IDiagnosticModule> modules) => DisplayName(module, ModuleCatalog.For(modules));

    /// <summary>
    /// Gives every known module its current display name (so a renamed test isn't listed twice).
    /// Unknown modules keep the name they were logged with.
    /// </summary>
    public static IReadOnlyList<HistoryEntry> Normalize(IEnumerable<HistoryEntry> entries, ModuleCatalog catalog) =>
        entries.Select(e =>
        {
            if (e.ModuleId != Guid.Empty && catalog.Get(e.ModuleId) is { } byId)
                return e with { Module = byId.Slug, ModuleId = byId.Id, Test = byId.DisplayName };
            var known = catalog.Find(e.Module) is not null;
            var test = known ? catalog.DisplayName(e.Module)
                : string.IsNullOrWhiteSpace(e.Test) || string.Equals(e.Test, e.Module, StringComparison.OrdinalIgnoreCase) ? e.Module : e.Test;
            return e with { Test = test };
        }).ToList();

    /// <inheritdoc cref="Normalize(IEnumerable{HistoryEntry}, ModuleCatalog)"/>
    public static IReadOnlyList<HistoryEntry> Normalize(IEnumerable<HistoryEntry> entries, IEnumerable<IDiagnosticModule> modules) =>
        Normalize(entries, ModuleCatalog.For(modules));

    /// <summary>Test filter options (module ID, name): every module present in the data, once, sorted by name.</summary>
    public static IReadOnlyList<(string Module, string Test)> FilterOptions(IEnumerable<HistoryEntry> entries, ModuleCatalog catalog) =>
        entries.GroupBy(e => e.Module, StringComparer.OrdinalIgnoreCase)
            .Select(g => (Module: g.Key, Test: catalog.Find(g.Key) is { } d ? d.DisplayName : g.First().Test))
            .OrderBy(t => t.Test, StringComparer.OrdinalIgnoreCase).ToList();

    /// <inheritdoc cref="FilterOptions(IEnumerable{HistoryEntry}, ModuleCatalog)"/>
    public static IReadOnlyList<(string Module, string Test)> FilterOptions(IEnumerable<HistoryEntry> entries, IEnumerable<IDiagnosticModule> modules) =>
        FilterOptions(entries, ModuleCatalog.For(modules));
}

public enum HistoryColumn { Time, Test, Result, Summary, Duration }
public enum HistoryRange { Last24Hours, Last7Days, Last30Days, All }

/// <summary>One local calendar day of history entries, rolled up with outcome counts.</summary>
public sealed record HistoryDayGroup(
    DateOnly Date,
    string Label,
    IReadOnlyList<HistoryEntry> Entries,
    int PassedCount,
    int WarningCount,
    int CriticalCount,
    int OtherCount)
{
    public string CountText => Entries.Count == 1 ? "1 run" : $"{Entries.Count} runs";
}

/// <summary>Filter, sort and trend logic for the History page.</summary>
public static class HistoryQuery
{
    public static readonly (HistoryColumn Col, bool Desc) DefaultSort = (HistoryColumn.Time, true);
    public static readonly IReadOnlyList<(HistoryColumn Col, string Title)> Columns =
        [(HistoryColumn.Time, "Time"), (HistoryColumn.Test, "Test"), (HistoryColumn.Result, "Result"), (HistoryColumn.Summary, "Summary"), (HistoryColumn.Duration, "Duration")];
    /// <summary>Result filter choices. Cancelled runs aren't part of history (see <see cref="WithoutCancelled"/>).</summary>
    public static readonly IReadOnlyList<string> Outcomes = ["OK", "Warning", "Critical", CouldNotRun.OutcomeText, "Skipped", "Blocked"];

    /// <summary>A cancelled run didn't produce a result, so history ignores it (lists, counts and trends).</summary>
    public static IReadOnlyList<HistoryEntry> WithoutCancelled(IEnumerable<HistoryEntry> entries) =>
        entries.Where(e => !string.Equals(e.Outcome, "Cancelled", StringComparison.OrdinalIgnoreCase)).ToList();

    /// <summary>
    /// Default gap between consecutive Security audit runs that belong to the same fix/re-check burst.
    /// Applying fixes on the Security audit page re-checks automatically after each fix; collapsing those rapid
    /// follow-up re-checks keeps History showing the latest result instead of a running countdown of failures.
    /// </summary>
    public static readonly TimeSpan SecurityAuditRecheckGap = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Collapses back-to-back Security audit re-checks within <paramref name="gap"/> into a single entry (the newest
    /// result in the burst), recording the initial audit summary in its expanded Details when it changed.
    /// Non-SecurityAudit entries and separate audits further apart are preserved untouched.
    /// </summary>
    public static IReadOnlyList<HistoryEntry> CollapseSecurityAuditRechecks(IEnumerable<HistoryEntry> entries, TimeSpan? gap = null)
    {
        var list = entries.ToList();
        var maxGap = gap ?? SecurityAuditRecheckGap;
        var auditIndices = new List<int>();
        for (var i = 0; i < list.Count; i++)
        {
            if (string.Equals(list[i].Module, ModuleSlugs.SecurityAudit, StringComparison.OrdinalIgnoreCase))
                auditIndices.Add(i);
        }
        if (auditIndices.Count < 2) return list;

        // Sort Security audit entries oldest-first so consecutive bursts group cleanly regardless of input order.
        auditIndices.Sort((a, b) => list[a].TimeUtc.CompareTo(list[b].TimeUtc));

        var drop = new HashSet<int>();
        var replacements = new Dictionary<int, HistoryEntry>();

        var burstStart = 0;
        while (burstStart < auditIndices.Count)
        {
            var burstEnd = burstStart;
            while (burstEnd + 1 < auditIndices.Count
                && list[auditIndices[burstEnd + 1]].TimeUtc - list[auditIndices[burstEnd]].TimeUtc <= maxGap)
            {
                burstEnd++;
            }
            if (burstEnd > burstStart)
            {
                var firstIdx = auditIndices[burstStart];
                var lastIdx = auditIndices[burstEnd];
                for (var k = burstStart; k < burstEnd; k++)
                    drop.Add(auditIndices[k]);

                var first = list[firstIdx];
                var latest = list[lastIdx];
                var rechecks = burstEnd - burstStart;
                var recheckText = rechecks == 1 ? "re-checked once" : $"re-checked {rechecks} times";
                var note = !string.Equals(first.Summary, latest.Summary, StringComparison.Ordinal)
                    ? $"Initial audit ({first.LocalTime.ToString("t", CultureInfo.InvariantCulture)}): {first.Summary} ({recheckText})"
                    : rechecks == 1 ? Localization.CoreText.L("Core.History.RecheckedOne") : Localization.CoreText.L("Core.History.RecheckedMany", rechecks);

                var existingDetails = latest.Details is { Count: > 0 } d ? d : [];
                var updatedDetails = new List<string>(existingDetails.Count + 1) { note };
                updatedDetails.AddRange(existingDetails);
                replacements[lastIdx] = latest with { Details = updatedDetails };
            }
            burstStart = burstEnd + 1;
        }

        if (drop.Count == 0) return list;
        var result = new List<HistoryEntry>(list.Count - drop.Count);
        for (var i = 0; i < list.Count; i++)
        {
            if (drop.Contains(i)) continue;
            result.Add(replacements.TryGetValue(i, out var updated) ? updated : list[i]);
        }
        return result;
    }

    /// <summary>Day heading for the history list: "Today", "Yesterday", "Tuesday, Oct 27" (year added when not this year).</summary>
    public static string DayLabel(DateTimeOffset localTime, DateTimeOffset localNow)
    {
        var d = localTime.Date; var today = localNow.Date;
        if (d == today) return "Today";
        if (d == today.AddDays(-1)) return "Yesterday";
        return localTime.ToString(d.Year == today.Year ? "dddd, MMM d" : "dddd, MMM d yyyy", CultureInfo.InvariantCulture);
    }

    /// <summary>Groups entries by local calendar day for collapsible day-by-day rollup on the History page.</summary>
    public static IReadOnlyList<HistoryDayGroup> GroupByDay(
        IEnumerable<HistoryEntry> entries,
        DateTimeOffset localNow,
        bool ascendingDays = false)
    {
        var groups = entries.GroupBy(e => DateOnly.FromDateTime(e.LocalTime.Date));
        var ordered = ascendingDays ? groups.OrderBy(g => g.Key) : groups.OrderByDescending(g => g.Key);
        return ordered.Select(g =>
        {
            var list = g.ToList();
            var passed = 0;
            var warning = 0;
            var critical = 0;
            var other = 0;
            foreach (var e in list)
            {
                if (string.Equals(e.Outcome, "OK", StringComparison.OrdinalIgnoreCase)) passed++;
                else if (string.Equals(e.Outcome, "Warning", StringComparison.OrdinalIgnoreCase)) warning++;
                else if (string.Equals(e.Outcome, "Critical", StringComparison.OrdinalIgnoreCase)) critical++;
                else other++;
            }
            return new HistoryDayGroup(
                g.Key,
                DayLabel(list[0].LocalTime, localNow),
                list,
                passed,
                warning,
                critical,
                other);
        }).ToList();
    }

    /// <summary>Newest result per module (cancelled runs ignored), for "last run" on tests not run in this session.</summary>
    public static IReadOnlyDictionary<string, HistoryEntry> LatestByModule(IEnumerable<HistoryEntry> entries) =>
        WithoutCancelled(entries).GroupBy(e => e.Module, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.MaxBy(e => e.TimeUtc)!, StringComparer.OrdinalIgnoreCase);

    /// <summary>Rows shown at first (and added per "Show more").</summary>
    public const int PageSize = 100;

    public static TimeSpan? RangeSpan(HistoryRange r) => r switch
    {
        HistoryRange.Last24Hours => TimeSpan.FromHours(24), HistoryRange.Last7Days => TimeSpan.FromDays(7), HistoryRange.Last30Days => TimeSpan.FromDays(30), _ => null,
    };

    public static IEnumerable<HistoryEntry> Filter(IEnumerable<HistoryEntry> entries, string? module, string? outcome, HistoryRange range, DateTimeOffset now)
    {
        var span = RangeSpan(range);
        return entries.Where(e => string.IsNullOrEmpty(module) || string.Equals(e.Module, module, StringComparison.OrdinalIgnoreCase))
            .Where(e => string.IsNullOrEmpty(outcome) || string.Equals(e.Outcome, outcome, StringComparison.OrdinalIgnoreCase))
            .Where(e => span is null || e.TimeUtc >= now - span.Value);
    }

    /// <summary>Critical first when ascending.</summary>
    public static int OutcomeRank(string o) => o switch { "Critical" => 0, "Warning" => 1, "Cancelled" => 2, CouldNotRun.OutcomeText => 3, "Skipped" => 4, "Blocked" => 5, "OK" => 6, _ => 7 };

    public static int Compare(HistoryEntry a, HistoryEntry b, HistoryColumn col) => col switch
    {
        HistoryColumn.Time => a.TimeUtc.CompareTo(b.TimeUtc),
        HistoryColumn.Test => string.Compare(a.Test, b.Test, StringComparison.OrdinalIgnoreCase),
        HistoryColumn.Result => OutcomeRank(a.Outcome).CompareTo(OutcomeRank(b.Outcome)),
        HistoryColumn.Summary => string.Compare(a.Summary, b.Summary, StringComparison.OrdinalIgnoreCase),
        HistoryColumn.Duration => (a.DurationSeconds is null, b.DurationSeconds is null) switch
        {
            (true, true) => 0, (true, false) => 1, (false, true) => -1, _ => a.DurationSeconds!.Value.CompareTo(b.DurationSeconds!.Value),
        },
        _ => 0,
    };

    /// <summary>Stable sort; ties fall back to newest first.</summary>
    public static IReadOnlyList<HistoryEntry> Sort(IEnumerable<HistoryEntry> entries, HistoryColumn col, bool desc)
    {
        var list = entries.Select((e, i) => (e, i)).ToList();
        list.Sort((p, q) =>
        {
            var c = Compare(p.e, q.e, col);
            if (desc) c = -c;
            if (c == 0) c = q.e.TimeUtc.CompareTo(p.e.TimeUtc);
            return c != 0 ? c : p.i.CompareTo(q.i);
        });
        return list.Select(p => p.e).ToList();
    }

    public static (HistoryColumn Col, bool Desc) Toggle((HistoryColumn Col, bool Desc) current, HistoryColumn col) =>
        current.Col == col ? (col, !current.Desc) : (col, col is HistoryColumn.Time or HistoryColumn.Duration);

    /// <summary>Key measurement per stress test for the trend list: (measurement, friendly label, unit).</summary>
    public static (string Name, string Label, string Unit)? TrendKey(string module) =>
        string.Equals(module, ModuleSlugs.CpuStress, StringComparison.OrdinalIgnoreCase) ? ("MaxCpuTemperatureC", "Peak CPU temperature", "°C")
        : string.Equals(module, ModuleSlugs.GpuStress, StringComparison.OrdinalIgnoreCase) ? ("MaxGpuTemperatureC", "Peak GPU temperature", "°C")
        : null;

    /// <summary>Last <paramref name="max"/> values of the module's key measurement, oldest first (runs without it are skipped).</summary>
    public static IReadOnlyList<(DateTimeOffset Time, double Value)> Trend(IEnumerable<HistoryEntry> entries, string module, int max = 12)
    {
        if (TrendKey(module) is not { } key) return [];
        return entries.Where(e => string.Equals(e.Module, module, StringComparison.OrdinalIgnoreCase))
            .Select(e => (e.TimeUtc, V: double.TryParse(e.Measurement(key.Name), NumberStyles.Float, CultureInfo.InvariantCulture, out var v) ? v : (double?)null))
            .Where(x => x.V is not null).OrderBy(x => x.TimeUtc).TakeLast(max).Select(x => (x.TimeUtc, x.V!.Value)).ToList();
    }

    public static string FormatDuration(double? seconds)
    {
        if (seconds is not { } raw || double.IsNaN(raw)) return "—";
        // Round once, then split, so 59.6 s reads "1 min 0 s" (not "60 s") and 3599.6 s reads "1 h 0 min".
        var s = (long)Math.Round(Math.Max(0, raw), MidpointRounding.AwayFromZero);
        return s < 60 ? $"{s} s" : s < 3600 ? $"{s / 60} min {s % 60} s" : $"{s / 3600} h {s % 3600 / 60} min";
    }

    /// <summary>CSV export (invariant, RFC 4180 quoting). The ids come first, next to the names, so any viewer can re-resolve the names in
    /// another language: Module id (GUID), Module (slug), Test (name at export), Instance id, Instance (label), then the result columns.</summary>
    public static string ToCsv(IEnumerable<HistoryEntry> entries, ModuleCatalog? catalog = null)
    {
        static string Q(string? s) => s is null ? "" : s.Contains('"') || s.Contains(',') || s.Contains('\n') ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
        var sb = new System.Text.StringBuilder("Module id,Module,Test,Instance id,Instance,TimeUtc,Result,Summary,DurationSeconds,Suite,Measurements,Machine,AppVersion\n");
        foreach (var e in entries)
        {
            var id = e.ModuleId != Guid.Empty ? e.ModuleId : HistoryIds.For(e.Module, catalog);
            var test = catalog?.Get(id)?.DisplayName ?? e.Test;
            sb.Append(id.ToString("D")).Append(',').Append(Q(e.Module)).Append(',').Append(Q(test)).Append(',')
              .Append(Q(e.InstanceId)).Append(',').Append(Q(e.Instance)).Append(',')
              .Append(Q(e.TimeUtc.ToString("O", CultureInfo.InvariantCulture))).Append(',').Append(Q(e.Outcome)).Append(',')
              .Append(Q(e.Summary)).Append(',').Append(e.DurationSeconds?.ToString(CultureInfo.InvariantCulture)).Append(',').Append(Q(e.Suite)).Append(',')
              .Append(Q(string.Join("; ", e.Measurements.Select(m => $"{m.Name}={MeasurementFormat.Round(m.Name, m.Value)}")))).Append(',').Append(Q(e.Machine)).Append(',').Append(Q(e.AppVersion)).Append('\n');
        }
        return sb.ToString();
    }
}

/// <summary>Friendly names for the measurements stored with each result (the raw names are for the log).</summary>
public static class HistoryLabels
{
    private static readonly Dictionary<string, string> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        ["MaxCpuTemperatureC"] = "Peak CPU temperature (°C)", ["MaxGpuTemperatureC"] = "Peak GPU temperature (°C)",
        ["MaxDriveTemperatureC"] = "Peak drive temperature (°C)", ["SequentialReadMBps"] = "Read speed (MB/s)",
        ["SequentialWriteMBps"] = "Write speed (MB/s)", ["RandomReadIops"] = "Random reads per second",
        ["RandomWriteIops"] = "Random writes per second", ["DownloadMbps"] = "Download speed (Mbps)", ["UploadMbps"] = "Upload speed (Mbps)",
        ["Ran"] = "Ran for", ["Requested"] = "Planned length", ["Threads"] = "Processor threads used", ["Errors"] = "Errors found",
        ["ChunksDone"] = "Work units completed", ["TestBytes"] = "Memory tested", ["Passes"] = "Test passes",
    };

    /// <summary>Measurements not worth showing to a person (already shown elsewhere on the row).</summary>
    public static bool IsHidden(string name) =>
        name.Equals("Outcome", StringComparison.OrdinalIgnoreCase)
        || name.Equals("Processors", StringComparison.OrdinalIgnoreCase); // CPU stress per-core list: only its count is stored, and the result text names any bad core

    /// <summary>Known label, otherwise the raw name split into words ("EarlyThroughput" → "Early throughput").</summary>
    public static string Measurement(string name)
    {
        if (Known.TryGetValue(name, out var k)) return k;
        var words = System.Text.RegularExpressions.Regex.Split(name, "(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(2))
            .Where(w => w.Length > 0).ToList();
        if (words.Count == 0) return name;
        return string.Join(' ', words.Select((w, i) => i == 0 ? char.ToUpperInvariant(w[0]) + w[1..] : w.All(char.IsUpper) && w.Length > 1 ? w : w.ToLowerInvariant()));
    }
}

/// <summary>Relative times for "Updated …" lines.</summary>
public static class TimeText
{
    /// <summary>"just now", "5 min ago", "3 h ago", "yesterday", else the date/time.</summary>
    public static string Ago(DateTimeOffset t, DateTimeOffset now)
    {
        var d = now - t;
        if (d < TimeSpan.FromMinutes(1)) return "just now";
        if (d < TimeSpan.FromHours(1)) return $"{(int)d.TotalMinutes} min ago";
        if (d < TimeSpan.FromHours(24) && t.ToLocalTime().Date == now.ToLocalTime().Date) return $"{(int)d.TotalHours} h ago";
        if (t.ToLocalTime().Date == now.ToLocalTime().Date.AddDays(-1)) return "yesterday " + t.ToLocalTime().ToString("h:mm tt", CultureInfo.InvariantCulture);
        return t.ToLocalTime().ToString("g", CultureInfo.InvariantCulture);
    }
}

