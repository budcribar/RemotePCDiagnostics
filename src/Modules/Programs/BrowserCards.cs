using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.VideoPlayback;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>The browser cards of Programs &amp; updates: whether each browser uses the graphics chip, and Firefox's add-ons.</summary>
public static class BrowserCards
{
    public const string AccelerationId = "browser-acceleration";
    public const string AddOnsId = "firefox-addons";

    /// <summary>Adds the cards to <paramref name="report"/>. Acceleration someone turned off makes the check a warning; a policy's choice, and
    /// settings that couldn't be read, don't.</summary>
    public static AreaReport AddTo(AreaReport report, BrowserSnapshot browsers)
    {
        if (report.Cards.Count == 0) return report; // the whole check failed
        var cards = new List<AreaCard>(report.Cards);
        if (Acceleration(browsers) is { } acceleration) cards.Add(acceleration);
        if (AddOns(browsers) is { } addOns) cards.Add(addOns);
        var off = Names(browsers.Browsers.Where(TurnedOff));
        if (off.Length == 0) return report with { Cards = cards };
        return report with
        {
            Cards = cards,
            Status = (DiagnosticStatus)Math.Max((int)report.Status, (int)DiagnosticStatus.Warning),
            Summary = $"{report.Summary} · graphics acceleration off in {off}",
        };
    }

    private static string Name(BrowserState b) => MediaAppCatalog.Find(b.ExeName)?.DisplayName ?? b.ExeName;
    private static string Names(IEnumerable<BrowserState> browsers) => MediaAppCatalog.JoinAnd([.. browsers.Select(Name).Distinct()]);

    /// <summary>The person's own setting sends drawing or video to the processor, and they can change it back.</summary>
    private static bool TurnedOff(BrowserState b) => b.AccelerationPolicy is null && (b.AccelerationOn == false || b.VideoDecoding == false);

    public static AreaCard? Acceleration(BrowserSnapshot s)
    {
        const string title = "Browser graphics acceleration";
        if (s.Error is not null)
            return new(AccelerationId, title, AreaLevel.Neutral, "Not checked", "", ["Browser", "Setting"], [], EmptyText: "The browsers' settings couldn't be read.");
        if (s.Browsers.Count == 0) return null;
        var rows = s.Browsers.Select(b =>
        {
            var warn = TurnedOff(b);
            return new AreaRow(warn ? AreaLevel.Warning : AreaLevel.Neutral, [b.Profile is null ? Name(b) : $"{Name(b)} ({b.Profile})", Setting(b)],
                Detail: warn ? Advice(b) : null);
        }).ToList();
        var off = Names(s.Browsers.Where(b => b.AccelerationOn == false || b.VideoDecoding == false));
        var unknown = Names(s.Browsers.Where(b => b.AccelerationOn is null));
        var level = s.Browsers.Any(TurnedOff) ? AreaLevel.Warning : unknown.Length > 0 || off.Length > 0 ? AreaLevel.Neutral : AreaLevel.Ok;
        return new(AccelerationId, title, level,
            off.Length > 0 ? $"Off in {off}" : unknown.Length > 0 ? $"Not known for {unknown}" : "On",
            off.Length > 0 ? "Video plays on the processor there, which uses more battery and can stutter" : Names(s.Browsers),
            ["Browser", "Setting"], rows,
            Note: "This is each browser's setting. When it's on, a browser can still use the processor if the graphics driver has a problem or the chip can't decode a video's format. "
                + "Some people turn it off because of flicker or a black screen; updating the graphics driver often fixes that.");
    }

    private static string Setting(BrowserState b) => b switch
    {
        { AccelerationPolicy: false } => "Off (set by a policy on this PC)",
        { AccelerationOn: null } => "Couldn't be read",
        { AccelerationOn: false } => "Off",
        { VideoDecoding: false } => "On, but video decoding is off",
        { AccelerationPolicy: true } => "On (set by a policy on this PC)",
        _ => "On",
    };

    private static string Advice(BrowserState b) => b.AccelerationOn == false
        ? MediaAppCatalog.Find(b.ExeName)?.Advice ?? MediaAppCatalog.GenericAdvice
        : "In Firefox, open about:config, find media.hardware-video-decoding.enabled, set it to true, then restart Firefox.";

    public static AreaCard? AddOns(BrowserSnapshot s)
    {
        var firefox = s.Browsers.Where(b => b.IsFirefox).ToList();
        if (firefox.Count == 0) return null;
        const string title = "Firefox add-ons";
        var byProfile = firefox.Any(b => b.Profile is not null);
        string[] columns = byProfile ? ["Add-on", "Version", "Status", "Installed", "Profile"] : ["Add-on", "Version", "Status", "Installed"];
        // Firefox writes the list the first time it runs, so a profile without one couldn't be read (or was never opened).
        if (firefox.All(b => b.AddOns is null))
            return new(AddOnsId, title, AreaLevel.Neutral, "Not checked", "", columns, [], EmptyText: "Firefox's list of add-ons couldn't be read.");
        var all = firefox.SelectMany(b => (b.AddOns ?? []).Select(a => (b.Profile, AddOn: a))).ToList();
        var rows = all.Select(x => new AreaRow(AreaLevel.Neutral,
            byProfile ? [x.AddOn.Name, x.AddOn.Version, Status(x.AddOn), OsqueryDates.Format(x.AddOn.InstalledOn), x.Profile ?? ""]
                : [x.AddOn.Name, x.AddOn.Version, Status(x.AddOn), OsqueryDates.Format(x.AddOn.InstalledOn)],
            byProfile ? [null, null, null, OsqueryDates.SortKey(x.AddOn.InstalledOn), null] : [null, null, null, OsqueryDates.SortKey(x.AddOn.InstalledOn)],
            Detail: x.AddOn.FromAnotherProgram ? "Another program on this PC added this; it wasn't installed from inside Firefox." : null)).ToList();
        var off = all.Count(x => !x.AddOn.Active);
        var foreign = all.Count(x => x.AddOn.FromAnotherProgram);
        var meta = string.Join(" · ", new[] { off > 0 ? $"{off} turned off" : null, foreign > 0 ? $"{foreign} added by another program" : null }.Where(t => t is not null));
        return new(AddOnsId, title, AreaLevel.Ok, all.Count == 0 ? "None" : AreaModuleBase.Plural(all.Count, "add-on"), meta, columns, rows,
            EmptyText: all.Count == 0 ? "No add-ons are installed in Firefox." : null,
            Note: "To turn one off or remove it, open Add-ons and themes in Firefox's menu.");
    }

    private static string Status(BrowserAddOn a) =>
        a.BlockedByMozilla ? a.Active ? "On, but blocked by Mozilla" : "Blocked by Mozilla" : a.Active ? "On" : a.TurnedOffByFirefox ? "Turned off by Firefox" : "Off";
}
