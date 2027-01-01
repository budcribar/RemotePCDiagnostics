using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Core.Startup;

/// <summary>Builds the Startup apps &amp; bloatware report. Each entry is listed once: trials and PC makers' extras first, then the rest by where they start.</summary>
public static class StartupAnalysis
{
    private static readonly string[] Columns = ["Name", "Publisher", "Starts from", "Status", "Impact"];

    private static string ImpactNote => Localization.CoreText.L("Core.Startup.ImpactNote");

    private static string Plural(int n, string one, string? many = null) => n == 1 ? $"1 {one}" : $"{n} {many ?? one + "s"}";

    public static AreaReport Build(StartupReadings r)
    {
        var items = StartupList.Build(r);
        if (items.Count == 0 && r.Tasks is null && r.Services is null && r.Unreadable.Count > 0)
            return AreaReport.Failed(Localization.CoreText.L("Core.Startup.ReadFailed"));

        var flagged = items.Where(i => i.Bloat is not null).ToList();
        var rest = items.Where(i => i.Bloat is null).ToList();
        var cards = new List<AreaCard> { Flagged(flagged) };
        cards.Add(Card("startup-apps", "Other apps at sign-in", rest.Where(i => i.Place is StartupPlace.Run or StartupPlace.RunOnce or StartupPlace.Folder or StartupPlace.StoreApp).ToList(),
            "Run keys, Startup folders and Store apps", "Nothing else starts at sign-in.",
            (r.Unreadable.Count > 0 ? $"Couldn't read {string.Join(", ", r.Unreadable)}, so this list may be incomplete. " : "") + ImpactNote));
        cards.Add(r.Tasks is null
            ? Unread("startup-tasks", "Other scheduled tasks", "The scheduled tasks couldn't be read: " + (r.TasksError ?? "no answer."))
            : Card("startup-tasks", "Other scheduled tasks", rest.Where(i => i.Place == StartupPlace.Task).ToList(),
                Localization.CoreText.L("Core.Startup.TasksMeta"), Localization.CoreText.L("Core.Startup.TasksEmpty"), null));
        cards.Add(r.Services is null
            ? Unread("startup-services", "Other services", "The services couldn't be read.")
            : Card("startup-services", "Other services", rest.Where(i => i.Place == StartupPlace.Service).ToList(),
                Localization.CoreText.L("Core.Startup.ServicesMeta"), Localization.CoreText.L("Core.Startup.ServicesEmpty"),
                Localization.CoreText.L("Core.Startup.ServicesNote")));

        var on = items.Count(i => i.Enabled);
        var flaggedOn = flagged.Count(i => i.Enabled);
        var summary = $"{Plural(on, "thing")} start{(on == 1 ? "s" : "")} with Windows" + (flaggedOn > 0 ? $" · {flaggedOn} preinstalled extra{(flaggedOn == 1 ? "" : "s")}" : "");
        return new(cards, summary, AreaReport.Worst(cards.Select(c => c.ErrorText is not null ? AreaLevel.Neutral : c.Level)))
        {
            KeyMetrics =
            [
                new("startup.enabled", "Things that start with Windows", on, "", MetricTrend.LowerIsBetter),
                new("startup.flagged", "Preinstalled extras that start with Windows", flaggedOn, "", MetricTrend.LowerIsBetter),
            ],
        };
    }

    private static AreaCard Unread(string id, string title, string reason) => new(id, title, AreaLevel.Neutral, "Not read", "", Columns, [], ErrorText: reason);

    private static AreaCard Flagged(List<StartupItem> items)
    {
        var trials = items.Count(i => i is { Enabled: true, Bloat.Kind: BloatKind.Trial });
        var extras = items.Count(i => i is { Enabled: true, Bloat.Kind: BloatKind.MakerExtra });
        var found = new List<string>();
        if (trials > 0) found.Add(Plural(trials, "trial or promotion", "trials or promotions"));
        if (extras > 0) found.Add(Plural(extras, "optional PC maker extra"));
        var headline = found.Count > 0 ? $"{string.Join(" and ", found)} start{(trials + extras == 1 ? "s" : "")} with Windows"
            : items.Count > 0 ? Localization.CoreText.L("Core.Startup.KnownExtrasNoneStart") : "None found";
        return new("startup-bloatware", "Bloatware & trial software", trials > 0 ? AreaLevel.Warning : AreaLevel.Ok, headline,
            Localization.CoreText.L("Core.Startup.FlaggedMeta"), Columns, Rows(items),
            EmptyText: Localization.CoreText.L("Core.Startup.FlaggedEmpty"),
            Note: items.Count == 0 ? null : Localization.CoreText.L("Core.Startup.DisableNote")
                + (items.Any(i => i.Uninstall is not null) ? Localization.CoreText.L("Core.Startup.UninstallNote") : "") + ImpactNote,
            PreserveRowOrder: true);
    }

    private static AreaCard Card(string id, string title, List<StartupItem> items, string meta, string empty, string? note)
    {
        var on = items.Count(i => i.Enabled);
        var high = items.Count(i => i.Impact.Level == ImpactLevel.High);
        var headline = items.Count == 0 ? "None" : $"{on} on" + (on < items.Count ? $", {items.Count - on} off" : "") + (high > 0 ? $", {high} with high impact" : "");
        return new(id, title, AreaLevel.Ok, headline, meta, Columns, Rows(items), EmptyText: empty, Note: note, PreserveRowOrder: true);
    }

    private static List<AreaRow> Rows(IEnumerable<StartupItem> items) =>
        [.. items.OrderByDescending(i => i.Enabled).ThenBy(i => i.Bloat?.Kind).ThenByDescending(i => i.Impact.Level).ThenByDescending(i => i.Impact.Bytes ?? 0)
            .ThenBy(i => i.Name, StringComparer.OrdinalIgnoreCase).Select(Row)];

    private static AreaRow Row(StartupItem i)
    {
        var from = i.Place switch { StartupPlace.Task => "Scheduled task", StartupPlace.Service => "Service", _ => i.Where ?? "" };
        var detail = new List<string>();
        if (i.Bloat is { } b)
        {
            detail.Add($"{b.Name}: {(b.Kind == BloatKind.Trial ? "trial or promotion" : "PC maker extra")}. {b.Why}");
            if (b.Security) detail.Add(Localization.CoreText.L("Core.Startup.SecurityNotDisabled")
                + (i.Uninstall is null ? Localization.CoreText.L("Core.Startup.UninstallInSettings") : "Uninstall it instead."));
        }
        if (i.Place is StartupPlace.Task) detail.Add("Task: " + i.Where);
        if (i.Place is StartupPlace.Service) detail.Add("Service name: " + i.Where);
        if (i.Place is StartupPlace.RunOnce) detail.Add(Localization.CoreText.L("Core.Startup.RunOnceDetail"));
        if (i.Publisher.Class == PublisherClass.Unsigned) detail.Add(Localization.CoreText.L("Core.Startup.UnsignedDetail"));
        if (i.Command.Length > 0) detail.Add("Runs: " + i.Command);
        var actions = new List<AreaAction>();
        if (i.FixTarget is { } target) actions.Add(new(RemediationKind.DisableStartupItem, i.Place == StartupPlace.Service ? "Start only when needed" : "Turn off at startup", target, i.Name));
        if (i.Uninstall is { } program) actions.Add(new(RemediationKind.UninstallProgram, "Uninstall", program.Id, program.Label));
        else if (i.Bloat?.Kind == BloatKind.Trial) actions.Add(new(RemediationKind.OpenSettings, "Open Installed apps", StartupUninstall.InstalledAppsUri, "Settings (Installed apps)"));
        return new(i is { Enabled: true, Bloat.Kind: BloatKind.Trial } ? AreaLevel.Warning : AreaLevel.Neutral,
            [i.Name, i.Publisher.Label, from, i.Enabled ? "On" : "Off", i.Impact.Text],
            [null, null, null, null, ((int)i.Impact.Level).ToString(System.Globalization.CultureInfo.InvariantCulture) + (i.Impact.Bytes ?? 0).ToString("D15", System.Globalization.CultureInfo.InvariantCulture)],
            Key: $"{i.Place}:{(i.AllUsers ? "pc" : "me")}:{i.Name}", Actions: actions.Count > 0 ? actions : null, Detail: string.Join("\n", detail));
    }
}
