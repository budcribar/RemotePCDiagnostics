using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// Sleep & wake on Linux (Windows: powercfg's sleep states, sleep study and wake history): the sleep the kernel offers and uses
/// (<c>/sys/power/mem_sleep</c>: s2idle is like Windows' Modern Standby, deep is S3), the last week's sleeps from systemd-sleep's journal
/// entries (how long each lasted, and any that failed), and the devices allowed to wake the computer (<c>/proc/acpi/wakeup</c>).
/// </summary>
public sealed class LinuxSleepWakeCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log = null) : LinuxCheck(files, commands, log)
{
    public const int Days = 7;
    public override string Name => ModuleSlugs.SleepWake;
    public override Guid Id => ModuleIds.SleepWake;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Sleep & wake");
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.SleepWake.Failed");

    public sealed record Sleep(DateTimeOffset Start, DateTimeOffset? End, string Kind, bool Failed);

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress.ReportStep(1, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.SleepStates"));
        var memSleep = Files.Text("/sys/power/mem_sleep");
        var states = Files.Text("/sys/power/state");
        progress.ReportStep(2, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.SleepWeek"));
        var journal = await RunAsync("journalctl", ["--since", $"-{Days}d", "--identifier", "systemd-sleep", "--output", "json", "--no-pager"], ct).ConfigureAwait(false);
        var sleeps = journal is null ? null : Sleeps(LinuxJournal.Parse(journal));
        return Build(memSleep, states, sleeps, WakeDevices(Files.Lines("/proc/acpi/wakeup")));
    }

    /// <summary>"s2idle [deep]": the choices, and the one in use (in brackets).</summary>
    public static (IReadOnlyList<string> Choices, string? Current) MemSleep(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return ([], null);
        var words = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return (words.Select(w => w.Trim('[', ']')).ToList(), words.FirstOrDefault(w => w.StartsWith('['))?.Trim('[', ']'));
    }

    /// <summary>
    /// Pairs systemd-sleep's "Performing sleep operation 'suspend'..." (older: "Entering sleep state 'suspend'...") with the next
    /// "System returned from sleep operation" ("System resumed."); "Failed to put system to sleep" / "Failed to suspend" mark a failure.
    /// </summary>
    public static IReadOnlyList<Sleep> Sleeps(IEnumerable<JournalEntry> entries)
    {
        var list = new List<Sleep>();
        Sleep? open = null;
        foreach (var e in entries.OrderBy(e => e.Time))
        {
            var m = e.Message;
            if (m.StartsWith("Performing sleep operation", StringComparison.Ordinal) || m.StartsWith("Entering sleep state", StringComparison.Ordinal))
            {
                if (open is not null) list.Add(open);
                var q1 = m.IndexOf('\'');
                var q2 = q1 >= 0 ? m.IndexOf('\'', q1 + 1) : -1;
                open = new Sleep(e.Time, null, q2 > q1 ? m[(q1 + 1)..q2] : "suspend", false);
            }
            else if (m.StartsWith("System returned from sleep", StringComparison.Ordinal) || m.StartsWith("System resumed", StringComparison.Ordinal))
            {
                if (open is not null) { list.Add(open with { End = e.Time }); open = null; }
            }
            else if (m.StartsWith("Failed to put system to sleep", StringComparison.Ordinal) || m.StartsWith("Failed to suspend", StringComparison.Ordinal)
                     || m.StartsWith("Failed to hibernate", StringComparison.Ordinal))
            {
                list.Add((open ?? new Sleep(e.Time, null, "suspend", false)) with { Failed = true, End = e.Time });
                open = null;
            }
        }
        if (open is not null) list.Add(open);
        return list;
    }

    /// <summary>/proc/acpi/wakeup: "Device S-state Status Sysfs-node", e.g. "XHC   S3 *enabled  pci:0000:00:14.0"; the enabled ones.</summary>
    public static IReadOnlyList<(string Device, string Node)> WakeDevices(IReadOnlyList<string> lines) =>
        lines.Skip(1).Select(l => l.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries))
            .Where(f => f.Length >= 3 && f[2] == "*enabled").Select(f => (f[0], f.Length > 3 ? f[3] : "")).ToList();

    public static AreaReport Build(string? memSleep, string? powerStates, IReadOnlyList<Sleep>? sleeps, IReadOnlyList<(string Device, string Node)> wake)
    {
        var (choices, current) = MemSleep(memSleep);
        var stateRows = new List<AreaRow>();
        if (current is not null)
            stateRows.Add(new AreaRow(AreaLevel.Neutral, ["Sleep in use", current switch
            {
                "deep" => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.SleepWake.DeepSleep"), "s2idle" => "Suspend-to-idle (like Windows Modern Standby)",
                "shallow" => "Standby (S1)", _ => current,
            }], Detail: "Offered: " + string.Join(", ", choices)));
        var hibernate = powerStates?.Split(' ').Contains("disk") == true;
        stateRows.Add(new AreaRow(AreaLevel.Neutral, ["Hibernate", hibernate ? "Offered by the kernel" : "Not offered"]));
        if (powerStates is null || !powerStates.Split(' ').Contains("mem") && !powerStates.Split(' ').Contains("freeze"))
            stateRows.Add(new AreaRow(AreaLevel.Warning, ["Sleep", global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.SleepWake.NoSleep")]));
        var states = new AreaCard("states", "Sleep states", stateRows.Any(r => r.Level == AreaLevel.Warning) ? AreaLevel.Warning : AreaLevel.Ok,
            current is null ? "Sleep not reported" : stateRows[0].Values[1].Split(':')[0], "", ["Item", "Value"], stateRows, PreserveRowOrder: true);

        AreaCard history;
        if (sleeps is null)
            history = AreaCard.Failed("history", "Last week's sleeps", global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.SystemLogUnreadable"));
        else
        {
            var rows = sleeps.OrderByDescending(s => s.Start).Select(s => new AreaRow(s.Failed ? AreaLevel.Warning : AreaLevel.Neutral,
                [When(s.Start), s.Kind, s.Failed ? "Failed" : s.End is { } end ? Duration(end - s.Start) : "Still asleep or log ends", s.Failed ? "Didn't sleep" : "OK"],
                [SortKey(s.Start), null, s.End is { } e2 ? ((long)(e2 - s.Start).TotalSeconds).ToString("D10", System.Globalization.CultureInfo.InvariantCulture) : null, null])).ToList();
            var failed = sleeps.Count(s => s.Failed);
            history = new AreaCard("history", "Last week's sleeps", failed > 0 ? AreaLevel.Warning : AreaLevel.Ok,
                sleeps.Count == 0 ? "No sleeps" : AreaModuleBase.Plural(sleeps.Count, "sleep") + (failed > 0 ? $", {failed} failed" : ""), $"Last {Days} days",
                ["When", "Kind", "How long", "Result"], rows, EmptyText: "The computer didn't sleep in the last week.");
        }

        var wakeRows = wake.Select(w => new AreaRow(AreaLevel.Neutral, [w.Device, w.Node])).ToList();
        var wakeCard = new AreaCard("wake", "Devices that can wake the computer", AreaLevel.Neutral, AreaModuleBase.Plural(wakeRows.Count, "device"),
            "/proc/acpi/wakeup", ["Device", "Where"], wakeRows, EmptyText: "No device is allowed to wake the computer (or the firmware doesn't say).");

        var cards = new[] { states, history, wakeCard };
        var failedCount = sleeps?.Count(s => s.Failed) ?? 0;
        var summary = string.Join(" · ", new[] { current is null ? null : current == "deep" ? "Deep sleep" : current == "s2idle" ? "Suspend-to-idle" : current,
            sleeps is null ? null : AreaModuleBase.Plural(sleeps.Count, "sleep") + " this week", failedCount > 0 ? $"{failedCount} failed" : null }.Where(s => s is not null));
        return new AreaReport(cards, summary.Length > 0 ? summary : "Sleep not reported", AreaReport.Worst(cards.Select(c => c.ErrorText is not null ? AreaLevel.Warning : c.Level)));
    }

    private static string Duration(TimeSpan t) => t.TotalHours >= 1 ? $"{(int)t.TotalHours}h {t.Minutes}m" : t.TotalMinutes >= 1 ? $"{(int)t.TotalMinutes}m" : $"{(int)t.TotalSeconds}s";
}
