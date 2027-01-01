using System.Globalization;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>Windows version, installed updates and installed programs, read from <paramref name="source"/> (WMI and the registry in the app,
/// osquery in the Store edition without an Agent).</summary>
/// <remarks>With a command runner it also lists the updates Windows has waiting, each with its own Install button. With <paramref name="browsers"/>
/// it also shows each browser's graphics acceleration setting and Firefox's add-ons (<see cref="BrowserCards"/>).</remarks>
public sealed class ProgramsModule(IProgramsSource source, Func<DateOnly>? today = null, SystemCommandRunner? commands = null, ILogger? log = null,
    IBrowserSource? browsers = null) : AreaModuleBase(log)
{
    public const string ModuleName = ModuleSlugs.Programs;
    /// <summary>Monthly Windows updates; older than this is flagged.</summary>
    public const int StaleUpdateDays = 60;

    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.Programs;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Programs & updates");
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Failure.Programs");
    public override Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default) => source.CheckAvailabilityAsync(cancellationToken);

    private readonly Func<DateOnly> _today = today ?? (() => DateOnly.FromDateTime(DateTime.Today));

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        // Asked alongside the other reads; scripted test runners aren't asked.
        var pendingRead = commands is { IsScripted: false } ? PendingUpdates.ReadAsync(commands, ct) : null;
        progress.ReportStep(1, 3, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Programs.Version"));
        var os = await source.ReadWindowsVersionAsync(ct).ConfigureAwait(false);
        progress.ReportStep(2, 3, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Programs.Updates"));
        var updates = await source.ReadUpdatesAsync(ct).ConfigureAwait(false);
        progress.ReportStep(3, 3, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Programs.List"));
        var programs = await source.ReadProgramsAsync(ct).ConfigureAwait(false);
        var report = Build(os.Values, os.Ok, updates, programs, _today());
        if (browsers is not null) report = BrowserCards.AddTo(report, await browsers.ReadAsync(ct).ConfigureAwait(false));
        return pendingRead is null ? report : WithPendingUpdates(report, await PendingOrNullAsync(pendingRead, ct).ConfigureAwait(false));
    }

    private async Task<PendingUpdateList?> PendingOrNullAsync(Task<PendingUpdateList?> read, CancellationToken ct)
    {
        try { return await read.ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex) { LogWarn($"{Name}: pending updates unreadable: {ex.Message}"); return null; }
    }

    /// <summary>Adds the pending-updates card (and the failed-updates card when any recent install failed) after the installed-updates
    /// card. Pending updates never change the check's status; recent failed updates raise it to at least Warning.</summary>
    public static AreaReport WithPendingUpdates(AreaReport report, PendingUpdateList? pending)
    {
        if (report.Cards.Count == 0) return report;
        var cards = report.Cards.ToList();
        var at = cards.FindIndex(c => c.Id == "updates");
        var insertAt = at < 0 ? cards.Count : at + 1;
        cards.Insert(insertAt, PendingUpdates.Card(pending, drivers: false, searching: pending is null && PendingUpdates.IsSearchingOnline));

        var failedCard = PendingUpdates.FailedCard(pending);
        if (failedCard is null)
            return report with { Cards = cards };

        cards.Insert(insertAt + 1, failedCard);
        var status = (DiagnosticStatus)Math.Max((int)report.Status, (int)DiagnosticStatus.Warning);
        var summary = string.IsNullOrWhiteSpace(report.Summary)
            ? failedCard.Headline
            : $"{report.Summary} · {failedCard.Headline}";
        return report with { Cards = cards, Status = status, Summary = summary };
    }

    public static DateOnly? ParseDate(string s) => OsqueryDates.Parse(s);
    public static string FormatDate(DateOnly? d) => OsqueryDates.Format(d);
    public static string DateKey(DateOnly? d) => OsqueryDates.SortKey(d);

    public static AreaReport Build(IReadOnlyDictionary<string, string>? os, bool osOk, IReadOnlyList<InstalledUpdate>? updates, IReadOnlyList<InstalledProgram>? programs, DateOnly today)
    {
        if (!osOk && updates is null && programs is null)
            return AreaReport.Failed(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Failure.Programs"));
        var cards = new List<AreaCard>();
        var parts = new List<string>();

        // Windows version
        if (!osOk) cards.Add(AreaCard.Failed("windows", "Windows version", "Couldn't read the Windows version."));
        else if (os is null) cards.Add(new("windows", "Windows version", AreaLevel.Neutral, "", "", [], [], EmptyText: "Windows version isn't available."));
        else
        {
            var name = os.Str("name");
            var display = os.Str("display_version"); // e.g. 23H2, when reported
            var build = os.Str("build");
            var meta = string.Join(" · ", new[] { display.Length > 0 ? $"Version {display}" : null, build.Length > 0 ? $"Build {build}" : null }.Where(x => x is not null));
            var rows = new List<AreaRow>();
            void Add(string l, string v) { if (v.Length > 0) rows.Add(new(AreaLevel.Neutral, [l, v])); }
            Add("Edition", name); Add("Version", display); Add("Build", build); Add("Full version number", os.Str("version")); Add("Architecture", os.Str("arch"));
            Add("Installed on", FormatDate(ParseDate(os.Str("install_date"))));
            cards.Add(new("windows", "Windows version", AreaLevel.Ok, name.Length > 0 ? name : "Windows", meta, ["Detail", "Value"], rows));
            if (name.Length > 0) parts.Add(name);
        }

        // Windows updates
        if (updates is null) cards.Add(AreaCard.Failed("updates", "Windows updates", "Couldn't read installed updates."));
        else
        {
            var latest = updates.Select(u => u.InstalledOn).Where(d => d is not null).DefaultIfEmpty(null).Max();
            var age = latest is { } l ? today.DayNumber - l.DayNumber : (int?)null;
            var level = updates.Count == 0 || age > StaleUpdateDays ? AreaLevel.Warning : AreaLevel.Ok;
            var headline = updates.Count == 0 ? "No updates found"
                : latest is null ? AreaModuleBase.Plural(updates.Count, "update") + " installed"
                : $"Last update {Ago(age!.Value)}";
            var meta = updates.Count == 0 ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Programs.RunWindowsUpdateMeta")
                : (age > StaleUpdateDays ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Programs.StaleUpdatesPrefix", StaleUpdateDays) : "") + AreaModuleBase.Plural(updates.Count, "update") + " installed";
            var rows = updates.OrderByDescending(u => u.InstalledOn ?? DateOnly.MinValue)
                .Select(u => new AreaRow(AreaLevel.Neutral, [u.Id, u.Description, u.InstalledOn is null ? "Unknown" : FormatDate(u.InstalledOn)],
                    [null, null, DateKey(u.InstalledOn)])).ToList();
            cards.Add(new("updates", "Windows updates", level, headline, meta, ["Update", "Type", "Installed"], rows,
                Note: global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Programs.UpdatesNote"),
                Actions: [new(RemediationKind.CheckAndInstallWindowsUpdates, "Check & install updates")]));
            parts.Add(updates.Count == 0 ? "no updates found" : latest is null ? AreaModuleBase.Plural(updates.Count, "update") : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.LastUpdate", Ago(age!.Value)));
        }

        // Installed programs
        if (programs is null) cards.Add(AreaCard.Failed("programs", "Installed programs", "Couldn't read installed programs."));
        else
        {
            var list = programs.Where(p => p.Name.Length > 0)
                .DistinctBy(p => (p.Name.ToUpperInvariant(), p.Version))
                .OrderBy(p => p.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
            var recent = list.Where(p => p.InstalledOn is { } d && today.DayNumber - d.DayNumber <= 30).ToList();
            cards.Add(new("programs", "Installed programs", AreaLevel.Ok, AreaModuleBase.Plural(list.Count, "program"),
                recent.Count > 0 ? $"{recent.Count} installed or updated in the last 30 days" : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Programs.NoneRecent30Days"),
                ["Program", "Version", "Publisher", "Installed"],
                list.Select(p => new AreaRow(AreaLevel.Neutral, [p.Name, p.Version, p.Publisher, FormatDate(p.InstalledOn)],
                    [null, null, null, DateKey(p.InstalledOn)])).ToList(),
                EmptyText: list.Count == 0 ? "No installed programs were found." : null));
            parts.Add(list.Count == 1 ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.ProgramsCountOne") : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.ProgramsCountMany", list.Count));
        }

        var status = AreaReport.Worst(cards.Select(c => c.ErrorText is not null ? AreaLevel.Warning : c.Level));
        return new(cards, parts.Count > 0 ? string.Join(" · ", parts) : "Some details couldn't be read.", status);
    }

    public static string Ago(int days) => days switch { <= 0 => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.AgoToday"), 1 => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.AgoYesterday"), < 60 => $"{days} days ago", _ => $"{days / 30} months ago" };
}
