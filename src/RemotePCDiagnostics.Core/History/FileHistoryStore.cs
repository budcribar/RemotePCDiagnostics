using System.Text.Json;
using RemotePCDiagnostics.Core.Logging;

namespace RemotePCDiagnostics.Core.History;

/// <summary>
/// File-backed diagnostic &amp; remediation history for non-Windows hosts (Linux and macOS, where there is no Windows Event Log).
/// Writes one JSON object per line to <c>events.jsonl</c> in the state folder (the same wire format as <see cref="Simulation.SimulatedEventLog"/>)
/// and reads back Event 1100 (<see cref="LogEventIds.TestResult"/>) and 1200 (<see cref="LogEventIds.MemorySuggestion"/>) entries via
/// <see cref="HistoryEventParser"/>. Optionally merges read-only entries from additional folders (such as the Linux root Agent's state folder)
/// so scheduled Agent runs appear alongside interactive app runs.
/// </summary>
public sealed class FileHistoryStore : ILogSink, IHistoryStore
{
    public const string FileName = "events.jsonl";
    /// <summary>Oldest lines are dropped once the primary file exceeds this cap so history never fills the disk.</summary>
    public const int MaxLines = 20000;

    private sealed record Line(DateTimeOffset Time, int Id, string Level, string Message);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly object _gate = new();
    private readonly Func<DateTimeOffset> _now;
    private readonly IReadOnlyList<string> _additionalFiles;
    private int _linesSinceTrim;

    public FileHistoryStore(string stateFolder, IEnumerable<string>? additionalReadFolders = null, Func<DateTimeOffset>? now = null)
    {
        StateFolder = stateFolder;
        FilePath = Path.Combine(stateFolder, FileName);
        var primaryFull = Path.GetFullPath(FilePath);
        _additionalFiles = (additionalReadFolders ?? [])
            .Where(f => !string.IsNullOrWhiteSpace(f))
            .Select(f => Path.Combine(f, FileName))
            .Where(p => !string.Equals(Path.GetFullPath(p), primaryFull, StringComparison.Ordinal))
            .Distinct(StringComparer.Ordinal)
            .ToList();
        _now = now ?? (() => DateTimeOffset.Now);
        PurgeObsoleteRecords();
    }

    // Temporary pre-release cleanup: drop obsolete retired-module and interactive prompt records from events.jsonl on startup.
    // Safe to delete once test machines have launched once.
    private void PurgeObsoleteRecords()
    {
        try
        {
            lock (_gate)
            {
                if (!File.Exists(FilePath)) return;
                var lines = File.ReadAllLines(FilePath);
                var kept = lines.Where(l =>
                {
                    if (l.Contains("module=BsodHistory", StringComparison.OrdinalIgnoreCase) ||
                        l.Contains("module=WifiConfig", StringComparison.OrdinalIgnoreCase))
                        return false;
                    try
                    {
                        var line = JsonSerializer.Deserialize<Line>(l, Json);
                        if (line is not null && line.Id == LogEventIds.TestResult &&
                            HistoryEventParser.Parse(line.Message, line.Time) is { } entry &&
                            HistoryQuery.IsObsoleteInteractivePrompt(entry.Outcome, entry.Summary))
                            return false;
                    }
                    catch (JsonException) { }
                    return true;
                }).ToArray();
                if (kept.Length < lines.Length)
                    File.WriteAllLines(FilePath, kept);
            }
        }
        catch { }
    }

    public string StateFolder { get; }
    public string FilePath { get; }

    public void Write(LogEntry entry)
    {
        try
        {
            var text = JsonSerializer.Serialize(new Line(_now(), entry.EventId, entry.Level.ToString(), entry.Message), Json);
            lock (_gate)
            {
                Directory.CreateDirectory(StateFolder);
                File.AppendAllText(FilePath, text + "\n");
                if (++_linesSinceTrim >= 1000) { _linesSinceTrim = 0; Trim(); }
            }
        }
        catch { } // ILogSink never throws
    }

    public HistoryReadResult Read(TimeSpan? within)
    {
        try
        {
            var since = within is { } w ? _now() - w : DateTimeOffset.MinValue;
            var entries = new List<HistoryEntry>();
            ReadFileInto(FilePath, since, entries, locked: true, ignoreAccessErrors: false);
            foreach (var extra in _additionalFiles)
                ReadFileInto(extra, since, entries, locked: false, ignoreAccessErrors: true);
            return new(entries.OrderByDescending(e => e.TimeUtc).Take(EventLogHistoryStore.MaxEvents).ToList(), true);
        }
        catch (Exception ex)
        {
            return new([], false, $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    private void ReadFileInto(string path, DateTimeOffset since, List<HistoryEntry> entries, bool locked, bool ignoreAccessErrors)
    {
        string[] raw;
        try
        {
            if (locked)
            {
                lock (_gate)
                {
                    if (!File.Exists(path)) return;
                    raw = File.ReadAllLines(path);
                }
            }
            else
            {
                if (!File.Exists(path)) return;
                raw = File.ReadAllLines(path);
            }
        }
        catch (Exception ex) when (ignoreAccessErrors && ex is IOException or UnauthorizedAccessException)
        {
            return;
        }

        foreach (var r in raw)
        {
            if (string.IsNullOrWhiteSpace(r)) continue;
            Line? line;
            try { line = JsonSerializer.Deserialize<Line>(r, Json); }
            catch (JsonException) { continue; } // a line cut short by a crash or reboot
            if (line is null || line.Id is not (LogEventIds.TestResult or LogEventIds.MemorySuggestion) || line.Time < since) continue;
            if (HistoryEventParser.Parse(line.Message, line.Time) is { } e) entries.Add(e);
        }
    }

    private void Trim()
    {
        var lines = File.ReadAllLines(FilePath);
        if (lines.Length <= MaxLines) return;
        var tmp = FilePath + ".tmp";
        File.WriteAllLines(tmp, lines[^MaxLines..]);
        File.Move(tmp, FilePath, overwrite: true);
    }
}
