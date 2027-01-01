using System.Globalization;
using System.Text.Json;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// Crashes on Linux (Windows: blue screens, app crashes and hangs from the event log and dumps): app crashes from systemd-coredump
/// (<c>coredumpctl</c>) and Ubuntu's crash reports (<c>/var/crash</c>), and the kernel's own failures over the last week from the
/// kernel log: oopses, BUGs, panics, lockups, machine-check (hardware) errors and graphics hangs.
/// </summary>
public sealed class LinuxCrashesCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log = null) : LinuxCheck(files, commands, log)
{
    public const int Days = 7;
    public override string Name => ModuleSlugs.Crashes;
    public override Guid Id => ModuleIds.Crashes;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Crashes");
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Crashes.Failed");

    /// <summary>Kernel log text that means the kernel itself failed, and what to call it.</summary>
    public static readonly (string Text, string Kind)[] KernelFailures =
    [
        // Most specific first: "watchdog: BUG: soft lockup" is a lockup, not a plain BUG.
        ("Kernel panic", "Kernel panic"), ("soft lockup", "System froze (soft lockup)"), ("hard LOCKUP", "System froze (hard lockup)"),
        ("Oops", "Kernel oops"), ("kernel BUG", "Kernel bug"), ("BUG: ", "Kernel bug"), ("general protection fault", "Kernel fault"),
        ("Machine check", "Hardware error (machine check)"), ("Hardware Error", "Hardware error"), ("GPU HANG", "Graphics hang"),
        ("ring gfx timeout", "Graphics hang"), ("GPU reset", "Graphics reset"), ("watchdog: ", "Watchdog"),
    ];

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress.ReportStep(1, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.AppCrashes"));
        var since = $"-{Days}d";
        var dumps = await RunAsync("coredumpctl", ["list", "--since", since, "--json=short", "--no-pager"], ct, 1).ConfigureAwait(false);
        var apps = dumps is null ? null : ParseCoredumps(dumps).ToList();
        var reports = Files.Names("/var/crash").Where(n => n.EndsWith(".crash", StringComparison.Ordinal)).ToList();
        progress.ReportStep(2, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.KernelLog"));
        var kernelOut = await RunAsync("journalctl", ["--dmesg", "--since", since, "--priority", "0..4", "--output", "json", "--no-pager"], ct).ConfigureAwait(false);
        var kernel = kernelOut is null ? null : KernelProblems(LinuxJournal.Parse(kernelOut)).ToList();
        Log($"{Name}: coredumps={apps?.Count.ToString(CultureInfo.InvariantCulture) ?? "n/a"} crashReports={reports.Count} kernel={kernel?.Count.ToString(CultureInfo.InvariantCulture) ?? "n/a"}");
        return Build(apps, reports, kernel);
    }

    public sealed record AppCrash(DateTimeOffset Time, string App, string Path, int Signal);

    /// <summary><c>coredumpctl list --json=short</c>: an array of {time (µs), pid, sig, exe, …}. "No coredumps found" exits 1 with no JSON.</summary>
    public static IEnumerable<AppCrash> ParseCoredumps(string json)
    {
        var list = new List<AppCrash>();
        try
        {
            using var doc = JsonDocument.Parse(json.Trim().Length == 0 ? "[]" : json);
            foreach (var d in doc.RootElement.EnumerateArray())
            {
                var exe = d.TryGetProperty("exe", out var e) ? e.GetString() ?? "" : "";
                var time = d.TryGetProperty("time", out var t) && t.TryGetInt64(out var us) ? DateTimeOffset.FromUnixTimeMilliseconds(us / 1000) : DateTimeOffset.MinValue;
                var sig = d.TryGetProperty("sig", out var s) && s.TryGetInt32(out var n) ? n : 0;
                list.Add(new AppCrash(time, System.IO.Path.GetFileName(exe) is { Length: > 0 } name ? name : exe, exe, sig));
            }
        }
        catch (JsonException) { }
        return list;
    }

    public sealed record KernelProblem(DateTimeOffset Time, string Kind, string Message);

    public static IEnumerable<KernelProblem> KernelProblems(IEnumerable<JournalEntry> entries)
    {
        foreach (var e in entries)
            foreach (var (text, kind) in KernelFailures)
                if (e.Message.Contains(text, StringComparison.Ordinal))
                {
                    yield return new KernelProblem(e.Time, kind, e.Message);
                    break;
                }
    }

    public static string SignalName(int sig) => sig switch
    {
        4 => "illegal instruction (SIGILL)", 6 => "aborted (SIGABRT)", 7 => "bus error (SIGBUS)", 8 => "arithmetic error (SIGFPE)",
        11 => "segmentation fault (SIGSEGV)", 5 => "trap (SIGTRAP)", 31 => "bad system call (SIGSYS)", 0 => "", _ => $"signal {sig}",
    };

    public static AreaReport Build(IReadOnlyList<AppCrash>? apps, IReadOnlyList<string> crashReports, IReadOnlyList<KernelProblem>? kernel)
    {
        var cards = new List<AreaCard>();
        if (kernel is null)
            cards.Add(AreaCard.Failed("kernel", "System crashes", global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.KernelLogUnreadable")));
        else
        {
            var rows = kernel.OrderByDescending(k => k.Time).Select(k => new AreaRow(AreaLevel.Error, [When(k.Time), k.Kind, Short(k.Message)],
                [SortKey(k.Time), null, null], Detail: k.Message.Length > 160 ? k.Message : null)).ToList();
            cards.Add(new AreaCard("kernel", "System crashes", rows.Count > 0 ? AreaLevel.Error : AreaLevel.Ok,
                rows.Count == 0 ? "No system crashes" : AreaModuleBase.Plural(rows.Count, "system problem"), $"Kernel log, last {Days} days",
                ["When", "What", "Kernel message"], rows, EmptyText: "The kernel reported no panics, oopses, lockups or hardware errors."));
        }

        var appRows = new List<AreaRow>();
        foreach (var g in (apps ?? []).GroupBy(a => a.Path).OrderByDescending(g => g.Max(a => a.Time)))
        {
            var last = g.MaxBy(a => a.Time)!;
            appRows.Add(new AreaRow(g.Count() >= 3 ? AreaLevel.Warning : AreaLevel.Neutral,
                [When(last.Time), last.App, g.Count().ToString(CultureInfo.InvariantCulture), SignalName(last.Signal)],
                [SortKey(last.Time), null, g.Count().ToString("D6", CultureInfo.InvariantCulture), null], Detail: last.Path));
        }
        // Ubuntu's apport keeps one report per program: /var/crash/_usr_bin_gnome-shell.1000.crash.
        foreach (var report in crashReports)
        {
            var program = report[..^".crash".Length];
            var dot = program.LastIndexOf('.');
            if (dot > 0 && program[(dot + 1)..].All(char.IsAsciiDigit)) program = program[..dot];
            var path = program.Replace('_', '/');
            if (appRows.Any(r => r.Detail == path)) continue;
            appRows.Add(new AreaRow(AreaLevel.Neutral, ["", System.IO.Path.GetFileName(path), "1", "crash report"], Detail: "/var/crash/" + report));
        }
        var appLevel = appRows.Any(r => r.Level == AreaLevel.Warning) ? AreaLevel.Warning : AreaLevel.Ok;
        cards.Add(apps is null && crashReports.Count == 0
            ? new AreaCard("apps", "App crashes", AreaLevel.Neutral, "Not recorded", "", ["When", "App", "Times", "How"], [],
                Note: "systemd-coredump isn't installed, so app crashes aren't recorded on this computer (sudo apt install systemd-coredump).")
            : new AreaCard("apps", "App crashes", appLevel, appRows.Count == 0 ? "No app crashes" : AreaModuleBase.Plural(appRows.Count, "app") + " crashed",
                $"Last {Days} days", ["When", "App", "Times", "How"], appRows, EmptyText: "No app crashed."));

        var kernelCount = kernel?.Count ?? 0;
        var summary = kernelCount == 0 && appRows.Count == 0 ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Crashes.NoCrashesDays", Days)
            : string.Join(" · ", new[] { kernelCount > 0 ? AreaModuleBase.Plural(kernelCount, "system problem") : null,
                appRows.Count > 0 ? AreaModuleBase.Plural(appRows.Count, "app") + " crashed" : null }.Where(s => s is not null));
        return new AreaReport(cards, summary, AreaReport.Worst(cards.Select(c => c.ErrorText is not null ? AreaLevel.Warning : c.Level)));
    }

    private static string Short(string message)
    {
        var line = message.Split('\n')[0].Trim();
        return line.Length > 160 ? line[..160] + "…" : line;
    }
}
