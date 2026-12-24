namespace RemotePCDiagnostics.Core.Areas;

/// <summary>A Microsoft Defender scan that started and hasn't ended.</summary>
/// <param name="Kind">"Quick scan", "Full scan", "Custom scan", or "Scan" when Windows didn't say.</param>
public sealed record DefenderScan(string Kind, DateTimeOffset Started);

/// <param name="Read">Whether Defender's log could be read. False: nothing is known about scans.</param>
/// <param name="Running">The scan running now, or null.</param>
public sealed record DefenderScanRead(bool Read, DefenderScan? Running);

/// <summary>
/// Whether Microsoft Defender is scanning now, from its event log: a scan writes one event when it starts and one when it finishes, is
/// stopped or fails, with the same scan ID. (MSFT_MpComputerStatus has scan times, but nothing that says a scan is running, or how far it is.)
/// </summary>
public static class DefenderScans
{
    public const string Channel = "Microsoft-Windows-Windows Defender/Operational";
    public const int Started = 1000, Finished = 1001, Stopped = 1002, Failed = 1005;
    /// <summary>A scan that started longer ago and never ended was interrupted.</summary>
    public const int Days = 2;
    public const int MaxEvents = 200;
    public const string EngineProcess = "MsMpEng.exe";

    public static string Query { get; } =
        $"*[System[(EventID={Started} or EventID={Finished} or EventID={Stopped} or EventID={Failed}) and TimeCreated[timediff(@SystemTime) <= {Days * 86_400_000L}]]]";

    /// <summary>The newest scan with no end event, or null. A scan from before <paramref name="lastStart"/> (Windows' last start) isn't running any more.</summary>
    public static DefenderScan? Running(IEnumerable<WinEvent> events, DateTimeOffset? lastStart)
    {
        var all = events.ToList();
        var ends = all.Where(e => e.EventId is Finished or Stopped or Failed).ToList();
        var start = all.Where(e => e.EventId == Started && (lastStart is null || e.Time >= lastStart))
            .OrderByDescending(e => e.Time)
            .FirstOrDefault(s => !ends.Exists(e => e.Time >= s.Time && SameScan(s, e)));
        return start is null ? null : new(Kind(start), start.Time);
    }

    /// <summary>Without an ID on both, any later end counts as this scan's: better to miss a scan than to report one that is over.</summary>
    private static bool SameScan(WinEvent start, WinEvent end)
    {
        var (a, b) = (ScanId(start), ScanId(end));
        return a.Length == 0 || b.Length == 0 || string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
    }

    private static string ScanId(WinEvent e) => e.NamedData.GetValueOrDefault("Scan ID", "");

    /// <summary>The index has the numbers Defender uses for its scan types everywhere (MpCmdRun -ScanType); the text next to it is a message number.</summary>
    private static string Kind(WinEvent e) => e.NamedData.GetValueOrDefault("Scan Parameters Index", "") switch
    {
        "1" => "Quick scan",
        "2" => "Full scan",
        "3" => "Custom scan",
        _ => "Scan",
    };
}
