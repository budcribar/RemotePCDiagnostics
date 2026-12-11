using System.Text.RegularExpressions;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>Critical events and errors from the Windows System and Application logs over the last week (via <see cref="WindowsEventLog"/>).
/// In user mode (the module host) <paramref name="host"/> is set: the event logs and the reviewed list are read by the app
/// (<c>eventlog.query</c>, <c>events.reviewed</c>).</summary>
/// <param name="clock">The report's time zone (<see cref="ReportClock"/>); the PC's when null.</param>
public sealed partial class EventLogModule(SystemCommandRunner commands, bool excludeCrashEvents = false, Plugins.IHostQueries? host = null, TimeProvider? clock = null)
    : AreaModuleBase(commands.Log)
{
    public const string ModuleName = ModuleSlugs.EventLog;
    public const int Days = 7, MaxPerLog = 300, RepeatErrors = 5;
    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.EventLog;
    public override string DisplayName => "Windows error log";
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Failure.EventLog");
    private readonly WindowsEventLog _log = new(commands, host, ModuleName);

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        using var _ = ReportClock.Use(clock);
        progress.ReportStep(1, 2, "Reading the Windows System error log…");
        var q = WindowsEventLog.LevelQuery(Days, 1, 2);
        var system = await _log.QueryAsync("System", q, MaxPerLog, ct).ConfigureAwait(false);
        progress.ReportStep(2, 2, "Reading the Windows Application error log…");
        var app = await _log.QueryAsync("Application", q, MaxPerLog, ct).ConfigureAwait(false);
        Log($"{Name}: source=wevtutil (windows_events needs the osquery event subscriber) system={system?.Count.ToString() ?? "failed"} application={app?.Count.ToString() ?? "failed"}");
        if (excludeCrashEvents)
        {
            system = system?.Where(e => !BsodHistoryModule.IsBugCheckEvent(e) && !BsodHistoryModule.IsPowerLossEvent(e) && !BsodHistoryModule.IsWheaEvent(e)
                && !GraphicsDriverCrashes.IsDriverEvent(e)).ToList();
            app = app?.Where(e => !(e.EventId is 1000 or 1002 && (e.Provider.Contains("Application Error", StringComparison.OrdinalIgnoreCase) || e.Provider.Contains("Application Hang", StringComparison.OrdinalIgnoreCase)))).ToList();
        }
        var reviewed = await EventReviews.ReadAsync(host, ct).ConfigureAwait(false);

        var report = Build(system?.Where(e => !reviewed.Contains(EventReviews.Key(e))).ToList(),
            app?.Where(e => !reviewed.Contains(EventReviews.Key(e))).ToList());
        return report with { ReviewedCards = Build(system?.Where(e => reviewed.Contains(EventReviews.Key(e))).ToList(),
            app?.Where(e => reviewed.Contains(EventReviews.Key(e))).ToList()).Cards };
    }

    private static readonly string[] Cols = ["When", "Source", "Level", "What happened"];

    /// <summary>Who logged it; an event without a provider still gets a name.</summary>
    private static string SourceOf(WinEvent e) => e.Source.Trim().Length > 0 ? e.Source : "Unknown source";
    private static readonly string[] GroupedCols = ["When", "Source", "Level", "Times", "What happened"];
    public const int MaxDetailChars = 2000, MaxListedTimes = 20;
    private static AreaRow Row(WinEvent e) => new(e.Level == 1 ? AreaLevel.Error : AreaLevel.Warning, [WindowsEventLog.FormatTime(e.Time), SourceOf(e), e.Level == 1 ? "Critical" : "Error", e.ShortMessage],
        [AreaSort.TimeKey(e.Time), null, e.Level == 1 ? "2" : "1", null], Detail: FullMessage(e), GetHelpUri: GetHelpFor(e), EventCopyText: CopyText(e), ReviewKeys: [EventReviews.Key(e)]);

    private static string CopyText(WinEvent e) =>
        $"Source: {e.Provider}\nEvent ID: {e.EventId}\nLog: {e.Channel}\nTime: {e.Time:O}\n\n{e.Message}";

    private static string? GetHelpFor(WinEvent e) =>
        e.Source.Equals("WindowsUpdateClient", StringComparison.OrdinalIgnoreCase) ||
        (e.Source.Equals("DistributedCOM", StringComparison.OrdinalIgnoreCase) && e.EventId == 10005 &&
         e.Message.Contains(" wuauserv ", StringComparison.OrdinalIgnoreCase))
            ? "ms-contact-support://smc-to-emerald/WUTroubleshooter"
            : null;

    /// <summary>Full message for the expanded row, or null when the table cell already shows all of it.</summary>
    public static string? FullMessage(WinEvent e)
    {
        var m = e.Message.Trim();
        if (m.Length == 0 || m == e.ShortMessage) return null;
        return m.Length > MaxDetailChars ? m[..MaxDetailChars] + "…" : m;
    }

    // Strip per-process / per-thread IDs from grouping keys so repeated errors from different instances
    // (for example .NET Runtime 1022 "Process ID (decimal): 4148") collapse into one row.
    [GeneratedRegex(@"\b(Process|Thread)\s+ID(\s*\(decimal\))?\s*[:=]?\s*\d+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ProcessOrThreadIdPattern();

    [GeneratedRegex(@"\(\s*PID\s*[:=]?\s*\d+\s*\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ParenPidPattern();

    /// <summary>Normalizes per-instance process/thread IDs out of a message so repeated errors group together.</summary>
    public static string GroupMessageKey(string message)
    {
        var key = ProcessOrThreadIdPattern().Replace(message, "$1 ID$2: #");
        return ParenPidPattern().Replace(key, "(PID: #)");
    }

    /// <summary>
    /// Plain-English explanation when an error event is well-known Windows or .NET noise that does not indicate a real
    /// problem, or <see langword="null"/> for normal errors. Critical events (level 1) are never treated as benign.
    /// </summary>
    public static string? BenignReason(WinEvent e)
    {
        if (e.Level == 1) return null;
        if (e.Source.Equals(".NET Runtime", StringComparison.OrdinalIgnoreCase) && e.EventId == 1022
            && e.Message.Contains("profiling API attach infrastructure", StringComparison.OrdinalIgnoreCase))
            return "A sandboxed or restricted .NET Framework process couldn't open a profiler attach channel. The app still runs normally.";
        if (e.Source.Equals("DistributedCOM", StringComparison.OrdinalIgnoreCase) && e.EventId == 10016)
            return "Expected by design in Windows (Microsoft KB4022522): a component checked a restricted COM permission and fell back normally.";
        if (e.Source.Equals("DistributedCOM", StringComparison.OrdinalIgnoreCase) && e.EventId == 10010)
            return "A background Windows or Store COM server didn't respond before its startup timeout (common during boot, shutdown, or app activation). Normal PC operation is unaffected.";
        if (e.Source.Equals("WindowsUpdateClient", StringComparison.OrdinalIgnoreCase)
            && e.Message.Contains("0x80073D02", StringComparison.OrdinalIgnoreCase))
            return "Microsoft Store tried to update an app while it was open (0x80073D02). Windows retries automatically once the app closes.";
        if (e.Source.Equals("WindowsUpdateClient", StringComparison.OrdinalIgnoreCase)
            && e.Message.Contains("0x80240016", StringComparison.OrdinalIgnoreCase))
            return "Windows skipped an update install because another update was already running (0x80240016). It retries automatically.";
        if (e.Source.Equals("Windows Firewall With Advanced Security", StringComparison.OrdinalIgnoreCase)
            && e.Message.Contains("Config Read Failed", StringComparison.OrdinalIgnoreCase))
            return "Known Windows 11 firewall log bug on boot or network profile reload (Config Read Failed). The firewall remains active and unaffected.";
        if (e.Source.Equals("Service Control Manager", StringComparison.OrdinalIgnoreCase)
            && e.Message.Contains("Downloaded Maps Manager", StringComparison.OrdinalIgnoreCase))
            return "Known Windows issue where the unused offline-maps background service (MapsBroker) exits on idle. Normal PC operation is unaffected.";
        if (e.Source.Equals("DeviceSetupManager", StringComparison.OrdinalIgnoreCase) && e.EventId == 131)
            return "Windows couldn't fetch optional device icon or description metadata from Microsoft's servers. Hardware and drivers are unaffected.";
        if (e.Source.Equals("Kernel-EventTracing", StringComparison.OrdinalIgnoreCase) && e.EventId == 2
            && (e.Message.Contains("0xC0000035", StringComparison.OrdinalIgnoreCase)
                || e.Message.Contains("Cloud Files Diagnostic Event Listener", StringComparison.OrdinalIgnoreCase)))
            return "A built-in Windows diagnostic trace session was already running or skipped. Normal PC operation is unaffected.";
        if (e.Source.Equals("Perflib", StringComparison.OrdinalIgnoreCase) && e.EventId is 1008 or 1023)
            return "An optional Windows performance counter couldn't be loaded. Normal apps and system stability are unaffected.";
        return null;
    }

    public static bool IsBenign(WinEvent e) => BenignReason(e) is not null;

    /// <summary>
    /// Identical events (same source, level and normalized message) collapse into one row with a count; expanding it shows
    /// when each happened (newest first) and the full message. Rows stay newest first.
    /// </summary>
    public static IReadOnlyList<AreaRow> GroupedRows(IEnumerable<WinEvent> events, bool benign = false) =>
        events.GroupBy(e => (Source: e.Source.ToUpperInvariant(), e.Level, Message: GroupMessageKey(e.ShortMessage)))
            .Select(g =>
            {
                var list = g.OrderByDescending(e => e.Time).ToList();
                var e = list[0];
                var reason = benign && BenignReason(e) is { } r ? "Why it's likely benign: " + r : null;
                var times = list.Count > 1
                    ? "Happened " + list.Count + " times: " + string.Join(", ", list.Take(MaxListedTimes).Select(x => WindowsEventLog.FormatTime(x.Time))) + (list.Count > MaxListedTimes ? ", …" : "")
                    : null;
                var detail = string.Join("\n\n", new[] { reason, times, FullMessage(e) }.Where(x => x is not null));
                return new AreaRow(benign ? AreaLevel.Neutral : e.Level == 1 ? AreaLevel.Error : AreaLevel.Warning,
                    [WindowsEventLog.FormatTime(e.Time), SourceOf(e), benign ? "Benign" : e.Level == 1 ? "Critical" : "Error", list.Count.ToString(System.Globalization.CultureInfo.InvariantCulture), e.ShortMessage],
                    [AreaSort.TimeKey(e.Time), null, benign ? "0" : e.Level == 1 ? "2" : "1", list.Count.ToString(System.Globalization.CultureInfo.InvariantCulture), null],
                    Detail: detail.Length > 0 ? detail : null, GetHelpUri: GetHelpFor(e), EventCopyText: CopyText(e), ReviewKeys: list.Select(EventReviews.Key).ToList());
            })
            .OrderByDescending(r => r.SortKeys![0], StringComparer.Ordinal).ToList();

    public const int MaxSourceMessages = 5;

    /// <summary>The distinct messages a source logged (most frequent first, with counts), for the "Most frequent" drill-down.</summary>
    public static string SourceDetail(IEnumerable<WinEvent> events) =>
        string.Join("\n", events.GroupBy(e => GroupMessageKey(e.ShortMessage)).OrderByDescending(m => m.Count()).ThenByDescending(m => m.Max(e => e.Time))
            .Take(MaxSourceMessages)
            .Select(m =>
            {
                var latest = m.OrderByDescending(e => e.Time).First();
                return $"{m.Count()}× (last {WindowsEventLog.FormatTime(latest.Time)}): {latest.ShortMessage}";
            }));

    /// <summary>
    /// Full, untruncated copy text for a "Most frequent" source row, including Event IDs, counts,
    /// ISO-8601 timestamps, and complete multi-line event messages (e.g., TPM-WMI DeviceAttributes).
    /// </summary>
    public static string SourceCopyText(IEnumerable<WinEvent> events)
    {
        var list = events.ToList();
        if (list.Count == 0) return "";
        var first = list[0];
        var header = $"Source: {first.Provider}\nLog: {first.Channel}";
        var blocks = list
            .GroupBy(e => (e.EventId, Message: GroupMessageKey(e.ShortMessage)))
            .OrderByDescending(m => m.Count())
            .ThenByDescending(m => m.Max(e => e.Time))
            .Take(MaxSourceMessages)
            .Select(m =>
            {
                var latest = m.OrderByDescending(e => e.Time).First();
                var full = latest.Message.Trim();
                return $"{m.Count()}× | Event ID: {latest.EventId} | Last: {latest.Time:O}\n{full}";
            });
        return header + "\n\n" + string.Join("\n\n", blocks);
    }

    public static AreaReport Build(IReadOnlyList<WinEvent>? system, IReadOnlyList<WinEvent>? app)
    {
        if (system is null && app is null) return AreaReport.Failed("Couldn't read the Windows error log on this PC.");
        var systemReal = system?.Where(e => !IsBenign(e)).ToList();
        var appReal = app?.Where(e => !IsBenign(e)).ToList();
        var benign = (system ?? []).Concat(app ?? []).Where(IsBenign).OrderByDescending(e => e.Time).ToList();
        var all = (systemReal ?? []).Concat(appReal ?? []).OrderByDescending(e => e.Time).ToList();
        var critical = all.Where(e => e.Level == 1).ToList();
        // Yellow only for critical problems or 5+ non-benign errors from the same source; routine/isolated errors stay green but listed.
        static (string Source, string Channel) Key(WinEvent e) => (e.Source.ToUpperInvariant(), e.Channel.ToUpperInvariant());
        var repeated = all.Where(e => e.Level is 1 or 2).GroupBy(Key).Where(g => g.Count() >= RepeatErrors).Select(g => g.Key).ToHashSet();
        var cards = new List<AreaCard>
        {
            new("critical", "Critical problems", critical.Count > 0 ? AreaLevel.Error : AreaLevel.Ok,
                critical.Count == 0 ? "None" : AreaModuleBase.Plural(critical.Count, "critical problem"),
                critical.FirstOrDefault() is { } c ? $"Latest: {SourceOf(c)}, {WindowsEventLog.FormatTime(c.Time)}" : $"In the last {Days} days",
                Cols, critical.Select(Row).ToList(),
                Note: "Critical problems often mean Windows shut down or restarted unexpectedly (for example a power loss or a crash)."),
        };
        AreaCard LogCard(string id, string title, IReadOnlyList<WinEvent>? events, string what) => events is null
            ? AreaCard.Failed(id, title, $"Couldn't read {what}.")
            : new(id, title, events.Any(e => e.Level == 1 || (e.Level == 2 && repeated.Contains(Key(e)))) ? AreaLevel.Warning : AreaLevel.Ok,
                events.Count == 0 ? "No errors" : AreaModuleBase.Plural(events.Count, "error") + (events.Count >= MaxPerLog ? " or more" : ""),
                $"In the last {Days} days", GroupedCols, GroupedRows(events),
                Note: "Most PCs log some errors; they only matter if they repeat or match a problem you're seeing. Identical errors are grouped; click a row for the full message.");
        cards.Add(LogCard("system", "Windows errors", systemReal, "Windows' own error list"));
        cards.Add(LogCard("apps", "App errors", appReal, "the app error list"));
        cards.Add(new("benign", "Likely benign", AreaLevel.Ok,
            benign.Count == 0 ? "None" : AreaModuleBase.Plural(benign.Count, "event"),
            $"In the last {Days} days", GroupedCols, GroupedRows(benign, benign: true),
            Note: "Known Windows and .NET log entries that usually don't affect apps or stability. Use \"Mark group as reviewed\" to clear them all at once."));

        var groups = all.GroupBy(Key).OrderByDescending(g => g.Count()).ThenByDescending(g => g.Max(e => e.Time)).ToList();
        var top = groups.FirstOrDefault();
        cards.Add(new("sources", "Most frequent", top is null ? AreaLevel.Ok : AreaLevel.Neutral,
            top is null ? "Nothing repeated" : SourceOf(top.First()), top is null ? "" : $"{AreaModuleBase.Plural(top.Count(), "time")} in the last {Days} days",
            ["Source", "Where", "Times", "Last seen"],
            groups.Select(g => new AreaRow(g.Any(e => e.Level == 1) ? AreaLevel.Error : AreaLevel.Warning,
                [SourceOf(g.First()), string.Equals(g.First().Channel, "System", StringComparison.OrdinalIgnoreCase) ? "Windows" : "Apps", g.Count().ToString(), WindowsEventLog.FormatTime(g.Max(e => e.Time))],
                [null, null, null, AreaSort.TimeKey(g.Max(e => e.Time))],
                Detail: SourceDetail(g), EventCopyText: SourceCopyText(g), ReviewKeys: g.Select(EventReviews.Key).ToList())).ToList(),
            Note: "Click a source to see what it reported."));

        var summary = system is not null && app is not null && all.Count == 0 && benign.Count == 0
            ? $"No errors in the last {Days} days"
            : $"Last {Days} days: " + string.Join(", ", new[]
            {
                critical.Count > 0 ? AreaModuleBase.Plural(critical.Count, "critical problem") : null,
                systemReal is not null ? $"{systemReal.Count(e => e.Level == 2)} Windows errors" : "couldn't read Windows errors",
                appReal is not null ? $"{appReal.Count(e => e.Level == 2)} app errors" : "couldn't read app errors",
                benign.Count > 0 ? $"{benign.Count} likely benign" : null,
            }.Where(x => x is not null));
        var status = critical.Count > 0 || repeated.Count > 0 || system is null || app is null ? DiagnosticStatus.Warning : DiagnosticStatus.Ok;
        return new(cards, summary, status);
    }
}
