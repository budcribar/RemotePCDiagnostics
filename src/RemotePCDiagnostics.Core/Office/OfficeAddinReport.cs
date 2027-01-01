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
        if (r.Error is not null) return AreaReport.Unreadable(Localization.CoreText.L("Core.Office.SettingsUnreadable"));
        if (r.Apps.Count == 0) return AreaReport.NoSuchHardware(Localization.CoreText.L("Summary.OfficeNotInstalled"));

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
            return new("office-addins", title, AreaLevel.Ok, "No add-ins", meta, [], [], EmptyText: Localization.CoreText.L("Core.Office.NoComAddins"));

        var headline = slow.Count switch
        {
            0 => $"{AreaModuleBase.Plural(starting, "add-in")} {(starting == 1 ? "loads" : "load")} at start, none slow",
            1 => $"{slow[0].Name} slows {slow[0].App} by {OfficeAddins.Seconds(slow[0].MedianMs!.Value)}",
            _ => $"{slow.Count} slow add-ins",
        };
        var outlookMs = addins.Where(a => a.App == OfficeAddins.Outlook && a.Load == AddinLoad.AtStart).Sum(a => a.MedianMs ?? 0);
        if (outlookMs > 0) meta = Localization.CoreText.L(outlookMs < 100 ? "Core.Office.OutlookLoadTimeExact" : "Core.Office.OutlookLoadTimeApprox", OfficeAddins.Seconds(outlookMs));

        return new("office-addins", title, slow.Count > 0 ? AreaLevel.Warning : AreaLevel.Ok, headline, meta,
            ["Add-in", "App", "Loads", "Load time"], addins.Select(Row).ToList(),
            Note: slow.Count > 0 ? Localization.CoreText.L("Core.Office.DisableAddinNote") : null,
            PreserveRowOrder: true);
    }

    private static AreaRow Row(OfficeAddin a)
    {
        var loads = a.Load switch { AddinLoad.AtStart => "Every time the app opens", AddinLoad.WhenNeeded => "When it's needed", _ => "Off" };
        if (a.Policy != AddinPolicy.None) loads += " (set by your organization)";
        var detail = new List<string> { $"Add-in ID: {a.ProgId}." };
        if (a.LoadTimesMs.Count > 0) detail.Add($"Last load times: {string.Join(", ", a.LoadTimesMs.Select(OfficeAddins.Seconds))}.");
        else if (a.Load == AddinLoad.AtStart) detail.Add($"{a.App} hasn't recorded a load time for it.");
        if (a.KeptOn) detail.Add(Localization.CoreText.L("Core.Office.AddinKeptOn", a.App));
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
                : new(id, title, AreaLevel.Neutral, "Couldn't be listed", "", [], [], EmptyText: Localization.CoreText.L("Core.Office.FilesListFailed"));

        var rows = new List<AreaRow>();
        string? worst = null;
        foreach (var f in files.Files.OrderByDescending(f => f.Bytes))
        {
            var size = HardwareInventory.FormatBytes(f.Bytes);
            string? problem = null;
            if (InUse(f, now))
            {
                var limit = HardwareInventory.FormatBytes(r.DataFileLimitBytes);
                if (f.Bytes >= r.DataFileLimitBytes * NearLimit) problem = Localization.CoreText.L("Core.Office.FileNearLimit", limit);
                else if (f is { IsArchive: true, OnNetwork: true }) problem = Localization.CoreText.L("Core.Office.FileOnNetwork");
                else if (f.Bytes >= LargeMailboxBytes) problem = f.IsArchive
                    ? Localization.CoreText.L("Core.Office.ArchiveVeryLarge")
                    : Localization.CoreText.L("Core.Office.MailboxVeryLarge");
            }
            if (problem is not null)
                worst ??= f is { IsArchive: true, OnNetwork: true } && f.Bytes < LargeMailboxBytes ? Localization.CoreText.L("Core.Office.ArchiveOnNetworkHeadline")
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
            return new(id, title, AreaLevel.Neutral, Localization.CoreText.L("Core.Office.MailNotCached"), "Cached Exchange Mode is off", ["Setting", "Value"],
                [new(AreaLevel.Neutral, ["Cached Exchange Mode", "Off"], Detail: "Outlook asks the mail server for everything, so it is only as fast as the connection.")]);

        // Outlook downloads shared folders unless told not to, so the settings alone are normal. They matter once the mailbox copy is large.
        var large = files.Files.Any(f => !f.IsArchive && f.Bytes >= LargeMailboxBytes && InUse(f, now));
        var rows = new List<AreaRow>
        {
            new(AreaLevel.Ok, ["Cached Exchange Mode", "On"]),
            new(large && c.KeepsAllMail ? AreaLevel.Warning : AreaLevel.Ok, ["Mail kept offline", Window(c)],
                Detail: c.KeepsAllMail ? Localization.CoreText.L("Core.Office.WholeMailboxDetail") : null),
            new(large && c.SharedFolders == true ? AreaLevel.Warning : AreaLevel.Ok, ["Download shared folders", c.SharedFolders == true ? "On" : "Off"],
                Detail: c.SharedFolders == true ? Localization.CoreText.L("Core.Office.SharedFoldersDetail") : null),
        };
        if (c.HeadersOnly)
            rows.Add(new(AreaLevel.Warning, ["Download headers only", "On (set by your organization)"], Detail: Localization.CoreText.L("Core.Office.HeadersOnlyDetail")));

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
