using System.Text.Json;
using RemotePCDiagnostics.Core.History;
using RemotePCDiagnostics.Core.Logging;

namespace RemotePCDiagnostics.Core.Simulation;

/// <summary>
/// The simulated PC's event log: the app's events go to <c>events.jsonl</c> in the simulation's state folder instead of the
/// Windows Event Log, and History reads its past results back from there. So the real PC's log and History stay untouched,
/// and the simulated PC's History survives a restart or reboot like a real one.
/// </summary>
public sealed class SimulatedEventLog : ILogSink, IHistoryStore
{
    public const string FileName = "events.jsonl";
    /// <summary>Oldest lines are dropped once the file holds this many, so a long-running demo can't fill the disk.</summary>
    public const int MaxLines = 20000;

    private sealed record Line(DateTimeOffset Time, int Id, string Level, string Message);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly object _gate = new();
    private readonly Func<DateTimeOffset> _now;
    private int _linesSinceTrim;

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, SimulatedEventLog> Shared = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The one log for a state folder, so the app's event writer and History share it (and its lock).</summary>
    public static SimulatedEventLog For(string stateFolder) =>
        Shared.GetOrAdd(Path.GetFullPath(stateFolder), f => new SimulatedEventLog(f));

    public SimulatedEventLog(string stateFolder, Func<DateTimeOffset>? now = null)
    {
        Directory.CreateDirectory(stateFolder);
        FilePath = Path.Combine(stateFolder, FileName);
        _now = now ?? (() => DateTimeOffset.Now);
    }

    public string FilePath { get; }

    public void Write(LogEntry entry)
    {
        try
        {
            var text = JsonSerializer.Serialize(new Line(_now(), entry.EventId, entry.Level.ToString(), entry.Message), Json);
            lock (_gate)
            {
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
            foreach (var line in ReadLines())
            {
                if (line.Id is not (LogEventIds.TestResult or LogEventIds.MemorySuggestion) || line.Time < since) continue;
                if (HistoryEventParser.Parse(line.Message, line.Time) is { } e) entries.Add(e);
            }
            return new(entries.OrderByDescending(e => e.TimeUtc).Take(EventLogHistoryStore.MaxEvents).ToList(), true);
        }
        catch (Exception ex)
        {
            return new([], false, $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    private List<Line> ReadLines()
    {
        string[] raw;
        lock (_gate)
        {
            if (!File.Exists(FilePath)) return [];
            raw = File.ReadAllLines(FilePath);
        }
        var list = new List<Line>(raw.Length);
        foreach (var r in raw)
        {
            if (string.IsNullOrWhiteSpace(r)) continue;
            try { if (JsonSerializer.Deserialize<Line>(r, Json) is { } l) list.Add(l); }
            catch (JsonException) { } // a line cut short by a crash or reboot
        }
        return list;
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
