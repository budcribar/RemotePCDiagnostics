using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// The error log on Linux (Windows: EventLogModule, the System and Application logs): critical entries and errors in the
/// systemd journal over the last week, the kernel's in one card and the system's and apps' in another. Repeats of one error are one row with
/// a count. App crashes (core dumps) belong to the Crashes check and are left out here.
/// </summary>
public sealed class LinuxEventLogCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log = null) : LinuxCheck(files, commands, log)
{
    public const int Days = 7, MaxEntries = 2000, RepeatErrors = 5;
    public override string Name => ModuleSlugs.EventLog;
    public override Guid Id => ModuleIds.EventLog;
    public override string DisplayName => "System error log";
    protected override string FailedMessage => "The system log (journalctl) couldn't be read.";

    public const string NoJournal = "No journal files were found";
    public const string NoLogMessage = "This computer keeps no system log (the systemd journal isn't running), so errors can't be checked.";

    private static readonly string[] Columns = ["When", "Source", "Level", "Times", "What happened"];

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress.ReportStep(1, 1, "Reading the system log…");
        var res = await RunRawAsync("journalctl", ["--since", $"-{Days}d", "--priority", "0..3", "--output", "json", "--no-pager", "--lines", MaxEntries.ToString(System.Globalization.CultureInfo.InvariantCulture)], ct).ConfigureAwait(false);
        if (res is null || (res.ExitCode != 0 && res.StdOut.Length == 0)) return AreaReport.Failed(FailedMessage);
        // journald not running (a container, or a system that logs only to files): an empty log here isn't "no errors".
        if (res.StdOut.Trim().Length == 0 && res.StdErr.Contains(NoJournal, StringComparison.OrdinalIgnoreCase)) return AreaReport.Failed(NoLogMessage);
        var entries = LinuxJournal.Parse(res.StdOut).Where(e => !IsCrashEntry(e)).ToList();
        var partial = res.StdErr.Contains(LinuxJournal.PartialHint, StringComparison.OrdinalIgnoreCase)
            || res.StdOut.Contains(LinuxJournal.PartialHint, StringComparison.OrdinalIgnoreCase);
        Log($"{Name}: journalctl entries={entries.Count} partial={partial}");
        return Build(entries, partial);
    }

    /// <summary>systemd-coredump's entries and the kernel's segfault lines are crashes (the Crashes check shows them).</summary>
    public static bool IsCrashEntry(JournalEntry e) =>
        e.Source is "systemd-coredump" || (e.Kernel && e.Message.Contains(" segfault at ", StringComparison.Ordinal));

    /// <summary>
    /// Plain-English explanation when a journal error is well-known harmless Linux kernel/BIOS/desktop noise that does
    /// not indicate a real problem, or <see langword="null"/> for normal errors. Critical entries (priority &lt;= 2)
    /// are never treated as benign except cancelled polkit password prompts (which <c>pam_unix</c> logs at LOG_CRIT).
    /// </summary>
    public static string? BenignReason(JournalEntry e)
    {
        var m = e.Message;
        if (!e.Kernel
            && e.Source.Equals("polkit-agent-helper-1", StringComparison.OrdinalIgnoreCase)
            && m.Contains("pam_unix(polkit-1:auth):", StringComparison.OrdinalIgnoreCase)
            && (m.Contains("auth could not identify password", StringComparison.OrdinalIgnoreCase)
                || m.Contains("conversation failed", StringComparison.OrdinalIgnoreCase)))
            return "An administrator password prompt (polkit) was cancelled or closed without entering a password.";

        if (e.Priority <= 2) return null;

        if (e.Kernel)
        {
            if (m.Contains("ACPI BIOS Error (bug):", StringComparison.OrdinalIgnoreCase)
                || m.Contains("ACPI Error: Aborting method ", StringComparison.OrdinalIgnoreCase)
                || m.Contains("ACPI Error: AE_AML_", StringComparison.OrdinalIgnoreCase)
                || m.Contains("ACPI Error: Method parse/execution failed", StringComparison.OrdinalIgnoreCase))
                return "A firmware (ACPI/BIOS) table quirk logged by the Linux kernel at boot. Common on OEM laptops and usually harmless.";
            if (m.Contains("x86/cpu: VMX", StringComparison.OrdinalIgnoreCase)
                && m.Contains("disabled by BIOS", StringComparison.OrdinalIgnoreCase))
                return "Hardware virtualization (Intel VT-x/VMX) is turned off in BIOS. Only needed if you run virtual machines; normal desktop use is unaffected.";
            if (m.Contains("x86/cpu: SGX disabled", StringComparison.OrdinalIgnoreCase))
                return "Intel SGX is disabled or unsupported by this PC's BIOS. Normal desktop and app operation is unaffected.";
            if (m.Contains("KHO: Failed to reserve lowmem scratch buffer", StringComparison.OrdinalIgnoreCase))
                return "Optional Linux kexec handover (KHO) boot memory reservation wasn't used on this system. Normal operation is unaffected.";
            return null;
        }

        if (e.Source.Equals("colord-sane", StringComparison.OrdinalIgnoreCase)
            && m.Contains("Invalid usb_open: Permission denied", StringComparison.OrdinalIgnoreCase))
            return "Ubuntu's color-profile service (colord-sane) probed non-scanner USB devices without scanner permissions. Harmless unless an HP USB scanner isn't detected.";
        if (m.Contains("gkr-pam: unable to locate daemon control file", StringComparison.OrdinalIgnoreCase))
            return "GNOME Keyring checked for its session socket before the desktop daemon started at login. Normal desktop operation is unaffected.";
        if (m.Contains("gkr-pam: couldn't unlock the login keyring", StringComparison.OrdinalIgnoreCase))
            return "Automatic login signs in without a password, so GNOME Keyring couldn't unlock automatically at boot.";
        return null;
    }

    public static bool IsBenign(JournalEntry e) => BenignReason(e) is not null;

    public static AreaReport Build(IReadOnlyList<JournalEntry> entries, bool partial)
    {
        var real = entries.Where(e => !IsBenign(e)).ToList();
        var benign = entries.Where(IsBenign).ToList();
        var kernel = Card("kernel", "Kernel", real.Where(e => e.Kernel).ToList());
        var system = Card("system", "System and apps", real.Where(e => !e.Kernel).ToList());
        var benignCard = BenignCard(benign);
        var cards = new[] { kernel, system, benignCard };
        var critical = real.Count(e => e.Priority <= 2);
        string summary;
        if (real.Count == 0 && benign.Count == 0)
            summary = $"No errors in the last {Days} days";
        else if (real.Count == 0)
            summary = $"No errors in the last {Days} days · {benign.Count} likely benign";
        else
            summary = $"{AreaModuleBase.Plural(real.Count, "error")} in the last {Days} days"
                + (critical > 0 ? $" · {critical} critical" : "")
                + (benign.Count > 0 ? $" · {benign.Count} likely benign" : "");
        return new AreaReport(cards, summary, AreaReport.Worst(cards.Select(c => c.Level)), partial ? LinuxJournal.PartialNotice : null);
    }

    private static AreaCard Card(string id, string title, IReadOnlyList<JournalEntry> entries)
    {
        var groups = entries.GroupBy(e => (e.Source, Key: LinuxJournal.GroupKey(e.Message)))
            .Select(g => (Last: g.MaxBy(e => e.Time)!, Count: g.Count(), Critical: g.Any(e => e.Priority <= 2)))
            .OrderByDescending(g => g.Last.Time).ToList();
        var rows = groups.Select(g => new AreaRow(
            // As on Windows: a critical entry, or an error that keeps coming back, needs attention; a one-off error is worth a look.
            g.Critical || g.Count >= RepeatErrors ? AreaLevel.Warning : AreaLevel.Neutral,
            [When(g.Last.Time), g.Last.Source, g.Critical ? "Critical" : "Error", g.Count.ToString(System.Globalization.CultureInfo.InvariantCulture), Short(g.Last.Message)],
            [SortKey(g.Last.Time), null, g.Critical ? "2" : "1", g.Count.ToString("D6", System.Globalization.CultureInfo.InvariantCulture), null],
            Detail: g.Last.Message.Length > 160 ? g.Last.Message : null,
            EventCopyText: $"Source: {g.Last.Source}\nUnit: {g.Last.Unit}\nPriority: {g.Last.Priority}\nTime: {g.Last.Time:O}\nTimes: {g.Count}\n\n{g.Last.Message}")).ToList();
        var level = rows.Any(r => r.Level == AreaLevel.Warning) ? AreaLevel.Warning : AreaLevel.Ok;
        var headline = rows.Count == 0 ? "No errors" : AreaModuleBase.Plural(entries.Count, "error") + (groups.Count < entries.Count ? $" ({AreaModuleBase.Plural(groups.Count, "kind")})" : "");
        return new AreaCard(id, title, level, headline, $"Last {Days} days", Columns, rows, EmptyText: "No critical entries or errors.")
            { EventCount = entries.Count, WindowDays = Days };
    }

    private static AreaCard BenignCard(IReadOnlyList<JournalEntry> entries)
    {
        var groups = entries.GroupBy(e => (e.Source, Key: LinuxJournal.GroupKey(e.Message)))
            .Select(g => (Last: g.MaxBy(e => e.Time)!, Count: g.Count()))
            .OrderByDescending(g => g.Last.Time).ToList();
        var rows = groups.Select(g =>
        {
            var reason = BenignReason(g.Last) is { } r ? "Why it's likely benign: " + r : null;
            var full = g.Last.Message.Length > 160 ? g.Last.Message : null;
            var detail = string.Join("\n\n", new[] { reason, full }.Where(x => x is not null));
            return new AreaRow(
                AreaLevel.Neutral,
                [When(g.Last.Time), g.Last.Source, "Benign", g.Count.ToString(System.Globalization.CultureInfo.InvariantCulture), Short(g.Last.Message)],
                [SortKey(g.Last.Time), null, "0", g.Count.ToString("D6", System.Globalization.CultureInfo.InvariantCulture), null],
                Detail: detail.Length > 0 ? detail : null,
                EventCopyText: $"Source: {g.Last.Source}\nUnit: {g.Last.Unit}\nPriority: {g.Last.Priority}\nTime: {g.Last.Time:O}\nTimes: {g.Count}\n\n{g.Last.Message}");
        }).ToList();
        var headline = rows.Count == 0 ? "None" : AreaModuleBase.Plural(entries.Count, "event");
        return new AreaCard("benign", "Likely benign", AreaLevel.Ok, headline, $"Last {Days} days", Columns, rows,
            EmptyText: "No known benign boot, firmware, or desktop messages.",
            Note: "Known harmless Linux kernel, firmware, and desktop messages that usually don't affect apps or stability.")
            { EventCount = entries.Count, WindowDays = Days };
    }

    private static string Short(string message)
    {
        var line = message.Split('\n')[0].Trim();
        return line.Length > 160 ? line[..160] + "…" : line;
    }
}
