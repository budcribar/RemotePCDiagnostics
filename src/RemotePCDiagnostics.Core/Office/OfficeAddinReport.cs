using System.Globalization;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Core.Office;

/// <summary>Turns what was read about Office's add-ins, Outlook's data files and its cached mode into the check's cards.</summary>
public static class OfficeAddinReport
{
    /// <summary>A mailbox copy this large makes Outlook pause on ordinary disks, however few add-ins there are.</summary>
    public const long LargeMailboxBytes = 25L << 30;

    /// <summary>Outlook warns at 95% of the size limit, and at the limit it stops taking new mail into the file.</summary>
    public const double NearLimit = 0.95;

    /// <summary>A file not written for this long isn't what makes Outlook slow today. (Storage cleanup offers unused .ost files.)</summary>
    public static readonly TimeSpan InUseWithin = TimeSpan.FromDays(60);

    public static AreaReport Build(OfficeAddinReading r, OutlookDataFiles files, DateTimeOffset now)
    {
        if (r.Error is not null) return AreaReport.Unreadable("Couldn't read the Office settings on this PC.");
        if (r.Apps.Count == 0) return AreaReport.NoSuchHardware("Classic Outlook, Word, Excel and PowerPoint aren't installed");

        var cards = new List<AreaCard> { AddinsCard(r) };
        if (r.Apps.Contains(OfficeAddins.Outlook))
        {
            cards.Add(FilesCard(r, files, now));
            if (r.Cache is { } cache) cards.Add(CacheCard(cache, files, now));
        }
        var problems = cards.Where(c => c.Level >= AreaLevel.Warning).Select(c => c.Headline).ToList();
        var summary = problems.Count > 0 ? string.Join("; ", problems) : "No slow add-ins";
        return new(cards, summary, AreaReport.Worst(cards.Select(c => c.Level)));
    }

    private static AreaCard AddinsCard(OfficeAddinReading r)
    {
        const string title = "Add-ins";
        // The slowest first; those that don't load at all last.
        var addins = r.Addins.OrderByDescending(a => a.IsSlow).ThenBy(a => a.Load).ThenByDescending(a => a.MedianMs ?? -1)
            .ThenBy(a => a.App, StringComparer.Ordinal).ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList();
        var slow = addins.Where(a => a.IsSlow).ToList();
        var starting = addins.Count(a => a.Load == AddinLoad.AtStart);
        var meta = string.Join(", ", r.Apps);
        if (addins.Count == 0)
            return new("office-addins", title, AreaLevel.Ok, "No add-ins", meta, [], [], EmptyText: "No COM add-ins are installed in Office.");

        var headline = slow.Count switch
        {
            0 => $"{AreaModuleBase.Plural(starting, "add-in")} {(starting == 1 ? "loads" : "load")} at start, none slow",
            1 => $"{slow[0].Name} slows {slow[0].App} by {OfficeAddins.Seconds(slow[0].MedianMs!.Value)}",
            _ => $"{slow.Count} slow add-ins",
        };
        var outlookMs = addins.Where(a => a.App == OfficeAddins.Outlook && a.Load == AddinLoad.AtStart).Sum(a => a.MedianMs ?? 0);
        if (outlookMs > 0) meta = $"Outlook spends {(outlookMs < 100 ? "" : "about ")}{OfficeAddins.Seconds(outlookMs)} loading add-ins each time it opens";

        return new("office-addins", title, slow.Count > 0 ? AreaLevel.Warning : AreaLevel.Ok, headline, meta,
            ["Add-in", "App", "Loads", "Load time"], addins.Select(Row).ToList(),
            Note: slow.Count > 0 ? "Turning an add-in off removes its buttons and features from that app. The program it belongs to stays installed." : null,
            PreserveRowOrder: true);
    }

    private static AreaRow Row(OfficeAddin a)
    {
        var loads = a.Load switch { AddinLoad.AtStart => "Every time the app opens", AddinLoad.WhenNeeded => "When it's needed", _ => "Off" };
        if (a.Policy != AddinPolicy.None) loads += " (set by your organization)";
        var detail = new List<string> { $"Add-in ID: {a.ProgId}." };
        if (a.LoadTimesMs.Count > 0) detail.Add($"Last load times: {string.Join(", ", a.LoadTimesMs.Select(OfficeAddins.Seconds))}.");
        else if (a.Load == AddinLoad.AtStart) detail.Add($"{a.App} hasn't recorded a load time for it.");
        if (a.KeptOn) detail.Add($"Someone chose to always keep it on, so {a.App} won't turn it off by itself when it's slow.");
        return new(a.IsSlow ? AreaLevel.Warning : a.Load == AddinLoad.Off ? AreaLevel.Neutral : AreaLevel.Ok,
            [a.Name, a.App, loads, a.MedianMs is { } ms ? OfficeAddins.Seconds(ms) : "Not recorded"],
            SortKeys: [null, null, ((int)a.Load).ToString(CultureInfo.InvariantCulture), (a.MedianMs ?? -1).ToString("D8", CultureInfo.InvariantCulture)],
            Key: OfficeAddins.Target(a),
            Actions: a.IsSlow && a.CanTurnOff
                ? [new(RemediationKind.DisableOfficeAddin, "Turn off", OfficeAddins.Target(a), $"{a.Name} in {a.App}")]
                : null,
            Detail: string.Join(" ", detail));
    }

    private static bool InUse(OutlookDataFile f, DateTimeOffset now) => now - f.LastWrite <= InUseWithin;

    private static AreaCard FilesCard(OfficeAddinReading r, OutlookDataFiles files, DateTimeOffset now)
    {
        const string id = "outlook-files", title = "Outlook data files";
        if (files.Files.Count == 0)
            return files.Error is null
                ? new(id, title, AreaLevel.Ok, "None", "", [], [], EmptyText: "Outlook keeps no mail files in its usual folders on this PC.")
                : new(id, title, AreaLevel.Neutral, "Couldn't be listed", "", [], [], EmptyText: "Outlook's data files couldn't be listed.");

        var rows = new List<AreaRow>();
        string? worst = null;
        foreach (var f in files.Files.OrderByDescending(f => f.Bytes))
        {
            var size = HardwareInventory.FormatBytes(f.Bytes);
            string? problem = null;
            if (InUse(f, now))
            {
                var limit = HardwareInventory.FormatBytes(r.DataFileLimitBytes);
                if (f.Bytes >= r.DataFileLimitBytes * NearLimit) problem = $"Almost at Outlook's {limit} limit. When it's full, Outlook stops adding mail to it. Archive or delete old mail.";
                else if (f is { IsArchive: true, OnNetwork: true }) problem = "It's in a network folder. Microsoft doesn't support that: it is slow and can damage the file. Move it to this PC.";
                else if (f.Bytes >= LargeMailboxBytes) problem = f.IsArchive
                    ? "Very large. Outlook can pause while it works with it. Split it, or close it in Outlook when it isn't needed."
                    : "Very large. Outlook can pause while it works with it. Keeping fewer months of mail offline makes it smaller.";
            }
            if (problem is not null)
                worst ??= f is { IsArchive: true, OnNetwork: true } && f.Bytes < LargeMailboxBytes ? "Outlook archive in a network folder"
                    : $"{(f.IsArchive ? "Outlook archive" : "Outlook mailbox copy")} is {size}";
            rows.Add(new(problem is null ? AreaLevel.Ok : AreaLevel.Warning,
                [f.Name, f.IsArchive ? "Archive (.pst)" : "Mailbox copy (.ost)", size, f.LastWrite.ToLocalTime().ToString("d", CultureInfo.CurrentCulture)],
                SortKeys: [null, null, f.Bytes.ToString("D20", CultureInfo.InvariantCulture), f.LastWrite.UtcDateTime.ToString("s", CultureInfo.InvariantCulture)],
                Detail: problem));
        }
        var total = files.Files.Sum(f => f.Bytes);
        return new(id, title, worst is null ? AreaLevel.Ok : AreaLevel.Warning, worst ?? $"{HardwareInventory.FormatBytes(total)} in {AreaModuleBase.Plural(rows.Count, "file")}",
            "Archives kept in other folders aren't listed", ["File", "Kind", "Size", "Last changed"], rows, PreserveRowOrder: true);
    }

    private static AreaCard CacheCard(OutlookCache c, OutlookDataFiles files, DateTimeOffset now)
    {
        const string id = "outlook-cache", title = "Outlook offline settings";
        if (!c.Cached)
            return new(id, title, AreaLevel.Neutral, "Mail isn't kept on this PC", "Cached Exchange Mode is off", ["Setting", "Value"],
                [new(AreaLevel.Neutral, ["Cached Exchange Mode", "Off"], Detail: "Outlook asks the mail server for everything, so it is only as fast as the connection.")]);

        // Outlook downloads shared folders unless told not to, so the settings alone are normal. They matter once the mailbox copy is large.
        var large = files.Files.Any(f => !f.IsArchive && f.Bytes >= LargeMailboxBytes && InUse(f, now));
        var rows = new List<AreaRow>
        {
            new(AreaLevel.Ok, ["Cached Exchange Mode", "On"]),
            new(large && c.KeepsAllMail ? AreaLevel.Warning : AreaLevel.Ok, ["Mail kept offline", Window(c)],
                Detail: c.KeepsAllMail ? "The whole mailbox is copied to this PC. In Outlook: File > Account Settings > Account Settings > Change > Mail to keep offline." : null),
            new(large && c.SharedFolders == true ? AreaLevel.Warning : AreaLevel.Ok, ["Download shared folders", c.SharedFolders == true ? "On" : "Off"],
                Detail: c.SharedFolders == true ? "Other people's mailboxes this account can open are copied to this PC too. In Outlook: File > Account Settings > Account Settings > Change > More Settings > Advanced." : null),
        };
        if (c.HeadersOnly)
            rows.Add(new(AreaLevel.Warning, ["Download headers only", "On (set by your organization)"], Detail: "Outlook fetches each message when it's opened, which feels slow, and search misses the text of messages."));

        var heavy = new List<string>();
        if (large && c.KeepsAllMail) heavy.Add("the whole mailbox");
        if (large && c.SharedFolders == true) heavy.Add("shared folders");
        var headline = heavy.Count > 0 ? $"Outlook keeps {string.Join(" and ", heavy)} on this PC"
            : c.HeadersOnly ? "Outlook downloads headers only"
            : "Nothing that slows Outlook";
        return new(id, title, AreaReport.Worst(rows.Select(x => x.Level)) == DiagnosticStatus.Warning ? AreaLevel.Warning : AreaLevel.Ok, headline, "Default mail profile",
            ["Setting", "Value"], rows, PreserveRowOrder: true);
    }

    private static string Window(OutlookCache c) =>
        c.SyncDays is > 0 and var d ? AreaModuleBase.Plural(d, "day")
        : c.SyncMonths switch
        {
            null => "Outlook's default",
            0 => "All of it",
            >= 12 and var m when m % 12 == 0 => AreaModuleBase.Plural(m / 12, "year"),
            var m => AreaModuleBase.Plural(m.Value, "month"),
        };
}
