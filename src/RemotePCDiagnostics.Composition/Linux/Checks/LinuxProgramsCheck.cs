using System.Globalization;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// Programs & updates on Linux (Windows: the Windows version, installed updates and programs): the distribution and kernel, updates waiting
/// in the package manager (apt or dnf; security updates called out), whether a restart is needed to finish an update, when updates last
/// ran, and how many packages, snaps and Flatpak apps are installed. Listing waiting updates needs no administrator rights; it uses the
/// package lists from the last refresh, which Ubuntu does every day by itself.
/// </summary>
public sealed class LinuxProgramsCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log = null, Func<DateTimeOffset>? now = null)
    : LinuxCheck(files, commands, log)
{
    public const int StaleUpdateDays = 30;
    public override string Name => ModuleSlugs.Programs;
    public override Guid Id => ModuleIds.Programs;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Programs & updates");
    protected override string FailedMessage => L("Mod.Programs.ReadFailed");

    public sealed record Update(string Package, string Version, bool Security, AptHold Hold = AptHold.None);

    /// <summary>Tags each update apt would leave alone in a plain upgrade (phased rollout, or needs removals).</summary>
    public static IReadOnlyList<Update> MarkHeld(IReadOnlyList<Update> updates, IReadOnlyDictionary<string, AptHold> held) =>
        held.Count == 0 ? updates
            : updates.Select(u => held.TryGetValue(u.Package, out var h) ? u with { Hold = h } : u).ToList();

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress.ReportStep(1, 3, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.OsVersion"));
        var os = Files.KeyValues("/etc/os-release");
        progress.ReportStep(2, 3, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.Updates"));
        IReadOnlyList<Update>? updates = null;
        string manager = "";
        if (Files.Exists("/usr/bin/apt"))
        {
            manager = "apt";
            if (await RunAsync("env", ["LC_ALL=C", "apt", "list", "--upgradable"], ct).ConfigureAwait(false) is { } apt)
            {
                updates = ParseApt(apt);
                if (updates.Count > 0 && await RunAsync("env", ["LC_ALL=C", "apt-get", "-s", "--with-new-pkgs", "upgrade"], ct).ConfigureAwait(false) is { } sim)
                    updates = MarkHeld(updates, AptOutput.Held(sim));
            }
        }
        else if (Files.Exists("/usr/bin/dnf"))
        {
            manager = "dnf";
            // check-update exits 100 when updates are waiting.
            if (await RunAsync("dnf", ["-q", "check-update"], ct, 100).ConfigureAwait(false) is { } dnf) updates = ParseDnf(dnf);
        }
        progress.ReportStep(3, 3, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.Programs"));
        int? packages = manager == "apt" ? Lines(await RunAsync("dpkg-query", ["-W", "-f=${Package}\\n"], ct).ConfigureAwait(false))
            : Lines(await RunAsync("rpm", ["-qa"], ct).ConfigureAwait(false));
        var snaps = Lines(await RunAsync("snap", ["list"], ct).ConfigureAwait(false)) is > 0 and var s ? s - 1 : (int?)null; // header line
        var flatpaks = Lines(await RunAsync("flatpak", ["list", "--app", "--columns=application"], ct).ConfigureAwait(false));
        return Build(os, Files.Text("/proc/sys/kernel/osrelease") ?? "", manager, updates, Files.Exists("/var/run/reboot-required"),
            Files.Lines("/var/run/reboot-required.pkgs"), LastAptRun(Files.Lines("/var/log/apt/history.log")), packages, snaps, flatpaks, (now ?? (() => DateTimeOffset.Now))());
    }

    private static int? Lines(string? output) => output is null ? null : output.Split('\n').Count(l => l.Trim().Length > 0);

    private static string Kind(Update u) => u.Hold switch
    {
        AptHold.Phased => L("Mod.Programs.PhasedRollout"),
        AptHold.KeptBack => L("Mod.Programs.KeptBack"),
        _ => L(u.Security ? "Mod.Programs.Security" : "Mod.Programs.Update"),
    };

    /// <summary><c>apt list --upgradable</c>: "firefox/noble-security 133.0+build1 amd64 [upgradable from: 132.0]" after a "Listing..." line.</summary>
    public static IReadOnlyList<Update> ParseApt(string output)
    {
        var list = new List<Update>();
        foreach (var line in output.Split('\n'))
        {
            var slash = line.IndexOf('/');
            if (slash <= 0 || !line.Contains("upgradable", StringComparison.Ordinal)) continue;
            var f = line[(slash + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (f.Length < 2) continue;
            list.Add(new Update(line[..slash], f[1], f[0].Contains("-security", StringComparison.Ordinal)));
        }
        return list;
    }

    /// <summary><c>dnf -q check-update</c>: "name.arch  version  repo" per line; "Security:" lines and blank lines aren't packages.</summary>
    public static IReadOnlyList<Update> ParseDnf(string output)
    {
        var list = new List<Update>();
        foreach (var line in output.Split('\n'))
        {
            var f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (f.Length != 3 || !f[0].Contains('.')) continue;
            list.Add(new Update(f[0][..f[0].LastIndexOf('.')], f[1], f[2].Contains("security", StringComparison.OrdinalIgnoreCase)));
        }
        return list;
    }

    /// <summary>When apt last installed or upgraded something: the last "Start-Date: 2026-12-01  10:22:33" of its history log.</summary>
    public static DateTimeOffset? LastAptRun(IReadOnlyList<string> history)
    {
        for (var i = history.Count - 1; i >= 0; i--)
        {
            var line = history[i];
            if (!line.StartsWith("Start-Date:", StringComparison.Ordinal)) continue;
            var text = string.Join(' ', line["Start-Date:".Length..].Split(' ', StringSplitOptions.RemoveEmptyEntries));
            if (DateTime.TryParseExact(text, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var d))
                return new DateTimeOffset(d);
        }
        return null;
    }

    public static AreaReport Build(IReadOnlyDictionary<string, string> os, string kernel, string manager, IReadOnlyList<Update>? updates,
        bool rebootRequired, IReadOnlyList<string> rebootPackages, DateTimeOffset? lastRun, int? packages, int? snaps, int? flatpaks, DateTimeOffset now)
    {
        var cards = new List<AreaCard>();
        var name = os.GetValueOrDefault("PRETTY_NAME") ?? os.GetValueOrDefault("NAME") ?? "Linux";
        var systemRows = new List<AreaRow>
        {
            new(AreaLevel.Neutral, [L("Mod.Programs.System"), name]),
            new(AreaLevel.Neutral, [L("Mod.Programs.Kernel"), kernel]),
        };
        if (rebootRequired)
            systemRows.Add(new AreaRow(AreaLevel.Warning, [L("Mod.Programs.RestartNeeded"), L("Mod.Programs.RestartFinishesOnBoot")],
                Detail: rebootPackages.Count > 0 ? L("Mod.Programs.UpdatedPackages", string.Join(", ", rebootPackages.Distinct())) : null));
        if (lastRun is { } last)
        {
            var days = (int)(now - last).TotalDays;
            systemRows.Add(new AreaRow(days > StaleUpdateDays ? AreaLevel.Warning : AreaLevel.Ok,
                [L("Mod.Programs.LastUpdate"), L(days == 1 ? "Mod.Programs.UpdatedDayAgo" : "Mod.Programs.UpdatedDaysAgo", When(last), days)]));
        }
        var installed = string.Join(" · ", new[]
        {
            packages is { } p ? CountText(p, "Mod.Programs.PackageCount", "Mod.Programs.PackagesCount") : null,
            snaps is > 0 ? CountText(snaps.Value, "Mod.Programs.SnapCount", "Mod.Programs.SnapsCount") : null,
            flatpaks is > 0 ? CountText(flatpaks.Value, "Mod.Programs.FlatpakCount", "Mod.Programs.FlatpaksCount") : null,
        }.Where(x => x is not null));
        if (installed.Length > 0) systemRows.Add(new AreaRow(AreaLevel.Neutral, [L("Mod.Programs.Installed"), installed]));
        cards.Add(new AreaCard("system", L("Mod.Programs.System"), systemRows.Any(r => r.Level == AreaLevel.Warning) ? AreaLevel.Warning : AreaLevel.Ok,
            name, kernel, [L("Mod.Programs.ColItem"), L("Mod.Programs.ColValue")], systemRows, PreserveRowOrder: true));

        var packageColumns = new[] { L("Mod.Programs.ColPackage"), L("Mod.Programs.ColNewVersion"), L("Mod.Programs.ColKind") };
        if (updates is null)
            cards.Add(manager.Length == 0
                ? new AreaCard("updates", L("Mod.Programs.WaitingTitle"), AreaLevel.Neutral, L("Mod.Programs.NotChecked"), "", packageColumns, [],
                    Note: L("Mod.Programs.UpdatesNotCheckedNote"))
                : AreaCard.Failed("updates", L("Mod.Programs.WaitingTitle"), L("Mod.Programs.UpdatesListFailed", manager)));
        else
        {
            var installable = updates.Where(u => u.Hold == AptHold.None).ToList();
            var held = updates.Count - installable.Count;
            var security = installable.Count(u => u.Security);
            var rows = updates.OrderBy(u => u.Hold != AptHold.None).ThenByDescending(u => u.Security).ThenBy(u => u.Package, StringComparer.Ordinal)
                .Select(u => new AreaRow(u.Security && u.Hold == AptHold.None ? AreaLevel.Warning : AreaLevel.Neutral, [u.Package, u.Version, Kind(u)])).ToList();
            var actions = installable.Count > 0 && manager is "apt" or "dnf"
                ? new[] { new AreaAction(RemediationKind.InstallLinuxUpdates, L("Mod.Programs.InstallUpdates"), manager,
                    $"{CountText(installable.Count, "Mod.Programs.UpdateCount", "Mod.Programs.UpdatesCount")} ({manager})") }
                : null;
            var value = installable.Count > 0
                ? WaitingPhrase(installable.Count, security) + (held > 0 ? " · " + L("Mod.Programs.HeldBackCount", held) : "")
                : held > 0 ? L("Mod.Programs.UpdatesHeldBack", held) : L("Mod.Programs.UpToDate");
            var notes = new List<string>();
            if (installable.Count > 0)
                notes.Add(manager == "apt" ? L("Mod.Programs.InstallHintApt") : L("Mod.Programs.InstallHintDnf"));
            if (updates.Any(u => u.Hold == AptHold.Phased))
                notes.Add(L("Mod.Programs.PhasedNote"));
            if (updates.Any(u => u.Hold == AptHold.KeptBack))
                notes.Add(L("Mod.Programs.KeptBackNote"));
            cards.Add(new AreaCard("updates", L("Mod.Programs.WaitingTitle"), security > 0 ? AreaLevel.Warning : AreaLevel.Ok,
                value, manager, packageColumns, rows, EmptyText: L("Mod.Programs.NoUpdatesWaiting"),
                Actions: actions,
                Note: notes.Count > 0 ? string.Join(" ", notes) : null));
        }

        var waiting = updates?.Count(u => u.Hold == AptHold.None) ?? 0;
        var heldBack = (updates?.Count ?? 0) - waiting;
        var summary = string.Join(" · ", new[] { name, waiting > 0 ? WaitingPhrase(waiting, 0)
                : heldBack > 0 ? L("Mod.Programs.UpdatesHeldBack", heldBack) : updates is null ? null : L("Mod.Programs.UpToDate"),
            rebootRequired ? L("Mod.Programs.RestartNeededSummary") : null }.Where(s => s is not null));
        return new AreaReport(cards, summary, AreaReport.Worst(cards.Select(c => c.ErrorText is not null ? AreaLevel.Warning : c.Level)));
    }

    /// <summary>"2 updates waiting" or "2 updates waiting (1 security)". The summary omits the security count.</summary>
    private static string WaitingPhrase(int count, int security) =>
        (count == 1, security > 0) switch
        {
            (true, true) => L("Mod.Programs.UpdateWaitingSecurity", count, security),
            (false, true) => L("Mod.Programs.UpdatesWaitingSecurity", count, security),
            (true, false) => L("Mod.Programs.UpdateWaiting", count),
            _ => L("Mod.Programs.UpdatesWaiting", count),
        };

    private static string CountText(int count, string oneKey, string manyKey) =>
        L(count == 1 ? oneKey : manyKey, count);

    private static string L(string key) =>
        global::RemotePCDiagnostics.Core.Localization.CoreText.L(key);

    private static string L(string key, params object?[] args) =>
        global::RemotePCDiagnostics.Core.Localization.CoreText.L(key, args);
}
