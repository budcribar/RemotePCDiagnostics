using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Composition.Unix;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Logging;
using static RemotePCDiagnostics.Commands.DiagnosticQuerySupport;

namespace RemotePCDiagnostics.Commands;

/// <summary>Allowlisted RPCD log file locations (overridable in unit tests).</summary>
public sealed record RpcdLogPaths(
    string AppLog,
    string AgentLog,
    string AdminLog)
{
    public static RpcdLogPaths Default()
    {
        // The same places the app and the Agent write to: %LOCALAPPDATA% and %ProgramData% on Windows, the XDG state folder on Linux.
        var appLog = OperatingSystem.IsWindows() ? RollingFileLog.DefaultPath() : UnixFolders.Current().LogFile;
        return new RpcdLogPaths(
            AppLog: appLog,
            AgentLog: AgentLayout.AgentLogPath(),
            AdminLog: Path.Combine(Path.GetDirectoryName(appLog) ?? "", "RemotePCDiagnostics.Agent.Admin.log"));
    }
}

/// <summary>
/// Cross-platform, strictly read-only reader for RPCD's own diagnostic log files (<c>rpcd.logs@1</c>).
/// Reads only allowlisted filenames, filters by level/time/text, scrubs user paths, names and tokens,
/// and enforces the 64 KiB JSON budget (dropping oldest lines first so the newest diagnostics always survive).
/// </summary>
public static partial class RpcdLogReader
{
    private const int MaxTail = 500;
    private const int CompactMaxTail = 40;
    private const int MaxLineChars = 1000;
    private const int MaxSinceMinutes = 10080; // 7 days
    private const int MaxScanBytes = 2 * 1024 * 1024; // per log, across the current file and its rolled-over ones

    private static readonly string[] ValidLogs = ["app", "agent", "admin", "both"];
    private static readonly string[] ValidLevels = ["all", "warning", "error"];

    private sealed record LogEntry(
        string Source,
        DateTimeOffset? AtUtc,
        string Level,
        string Line,
        int Sequence);

    /// <param name="agentJournal">The Agent's own lines from the systemd journal, used when it has no log file (the real Linux Agent).</param>
    public static DiagnosticsQueryReply Read(RpcdLogsRequest request, RpcdLogPaths? paths = null, DateTimeOffset? nowUtc = null,
        IReadOnlyList<string>? agentJournal = null)
    {
        var logKind = string.IsNullOrWhiteSpace(request.Log) ? "app" : request.Log.Trim().ToLowerInvariant();
        if (!ValidLogs.Contains(logKind))
            return Invalid($"Invalid log '{request.Log}'. Expected one of: {string.Join(", ", ValidLogs)}.");

        var levelFilter = string.IsNullOrWhiteSpace(request.Level) ? "all" : request.Level.Trim().ToLowerInvariant();
        if (!ValidLevels.Contains(levelFilter))
            return Invalid($"Invalid level '{request.Level}'. Expected one of: {string.Join(", ", ValidLevels)}.");

        if (request.SinceMinutes is <= 0 or > MaxSinceMinutes)
            return Invalid($"sinceMinutes must be between 1 and {MaxSinceMinutes}.");

        var maxTail = request.Compact ? CompactMaxTail : MaxTail;
        var tail = Math.Clamp(request.Tail <= 0 ? 100 : request.Tail, 1, maxTail);
        var resolved = paths ?? RpcdLogPaths.Default();
        var now = nowUtc ?? DateTimeOffset.UtcNow;
        var cutoff = request.SinceMinutes is { } mins ? now - TimeSpan.FromMinutes(mins) : (DateTimeOffset?)null;

        var targets = logKind switch
        {
            "app" => [("app", resolved.AppLog)],
            "agent" => [("agent", resolved.AgentLog)],
            "admin" => [("admin", resolved.AdminLog)],
            _ => new[] { ("app", resolved.AppLog), ("agent", resolved.AgentLog) },
        };

        var filesMeta = new JsonArray();
        var matched = new List<LogEntry>();
        var warnings = new List<string>();
        var seq = 0;

        foreach (var (source, filePath) in targets)
        {
            try
            {
                var fromJournal = source == "agent" && agentJournal is not null && !File.Exists(filePath);
                var scan = fromJournal ? new LogScan(agentJournal!, 0, false) : ReadRolledTail(filePath, cutoff);
                if (scan is null)
                {
                    filesMeta.Add(new JsonObject
                    {
                        ["source"] = source,
                        ["fileName"] = Path.GetFileName(filePath),
                        ["exists"] = false,
                    });
                    continue;
                }
                if (fromJournal)
                    filesMeta.Add(new JsonObject { ["source"] = source, ["fileName"] = "systemd journal", ["exists"] = true });
                else
                {
                    var info = new FileInfo(filePath);
                    filesMeta.Add(new JsonObject
                    {
                        ["source"] = source,
                        ["fileName"] = info.Name,
                        ["exists"] = info.Exists,
                        ["sizeBytes"] = info.Exists ? info.Length : null,
                        ["lastWriteUtc"] = info.Exists ? info.LastWriteTimeUtc.ToString("O") : null,
                        ["olderFilesRead"] = scan.OlderFilesRead > 0 ? scan.OlderFilesRead : null,
                        ["scanTruncated"] = scan.Truncated ? true : null,
                    });
                }

                var people = PeopleIn(scan.Lines);
                DateTimeOffset? currentTs = null;
                var currentLevel = "info";
                foreach (var raw in scan.Lines)
                {
                    if (string.IsNullOrWhiteSpace(raw)) continue;
                    if (TryParseTimestamp(raw, out var ts, out var rest))
                    {
                        currentTs = ts;
                        currentLevel = ClassifyLevel(rest);
                    }
                    // The Agent writes some messages without a time. Those are entries of their own, not part of the one above.
                    else if (source == "agent" && !IsContinuation(raw))
                        currentLevel = ClassifyLevel(raw);

                    if (cutoff is { } minTs && (currentTs is not { } entryTs || entryTs < minTs))
                        continue; // lines before the first time in the scan are older than it
                    if (!MatchesLevel(currentLevel, levelFilter))
                        continue;
                    // Filter on the scrubbed text, so a search can't confirm a value that the reply hides.
                    var scrubbed = Scrub(raw, people);
                    if (!MatchesFilter(scrubbed, request.Contains))
                        continue;

                    matched.Add(new LogEntry(source, currentTs, currentLevel, CapText(scrubbed, MaxLineChars, out _) ?? "", seq++));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                warnings.Add($"Could not read {source} log: {ex.Message}");
                filesMeta.Add(new JsonObject
                {
                    ["source"] = source,
                    ["fileName"] = Path.GetFileName(filePath),
                    ["exists"] = true,
                    ["error"] = CapText(ex.Message, 200, out _),
                });
            }
        }

        if (targets.Length > 1 && matched.Count > 1)
            matched.Sort((a, b) =>
            {
                var cmp = Nullable.Compare(a.AtUtc, b.AtUtc);
                return cmp != 0 ? cmp : a.Sequence.CompareTo(b.Sequence);
            });

        var totalMatched = matched.Count;
        var warningCount = matched.Count(e => e.Level == "warning");
        var errorCount = matched.Count(e => e.Level == "error");
        var window = totalMatched > tail ? matched.GetRange(totalMatched - tail, tail) : matched;

        // Enforce 64 KiB budget by dropping oldest lines from the front so the newest diagnostics survive.
        var startIdx = 0;
        string json;
        while (true)
        {
            var slice = startIdx == 0 ? window : window.GetRange(startIdx, window.Count - startIdx);
            var droppedForBudget = startIdx;
            var root = BuildRoot(logKind, levelFilter, request.Contains, request.SinceMinutes, filesMeta, slice,
                totalMatched, warningCount, errorCount, droppedForBudget, warnings);
            json = root.ToJsonString(Json);
            if (Encoding.UTF8.GetByteCount(json) <= MaxReplyBytes || slice.Count == 0)
                break;
            var step = slice.Count > 8 ? Math.Max(1, slice.Count / 4) : 1;
            startIdx = Math.Min(window.Count, startIdx + step);
        }

        return warnings.Count > 0 ? Partial(json, string.Join(" ", warnings)) : Ok(json);
    }

    private static JsonObject BuildRoot(
        string logKind,
        string levelFilter,
        string? contains,
        int? sinceMinutes,
        JsonArray filesMeta,
        List<LogEntry> entries,
        int totalMatched,
        int warningCount,
        int errorCount,
        int droppedForBudget,
        List<string> warnings)
    {
        var linesArr = new JsonArray();
        foreach (var e in entries)
        {
            linesArr.Add(new JsonObject
            {
                ["source"] = e.Source,
                ["level"] = e.Level,
                ["atUtc"] = e.AtUtc?.ToUniversalTime().ToString("O"),
                ["text"] = e.Line,
            });
        }

        var root = new JsonObject
        {
            ["log"] = logKind,
            ["level"] = levelFilter,
            ["contains"] = string.IsNullOrWhiteSpace(contains) ? null : contains.Trim(),
            ["sinceMinutes"] = sinceMinutes,
            ["files"] = filesMeta.DeepClone(),
            ["totalMatched"] = totalMatched,
            ["returned"] = entries.Count,
            ["warningCount"] = warningCount,
            ["errorCount"] = errorCount,
            ["truncated"] = totalMatched > entries.Count || droppedForBudget > 0,
            ["droppedOldest"] = (totalMatched - entries.Count) > 0 ? totalMatched - entries.Count : null,
            ["lines"] = linesArr,
        };
        if (warnings.Count > 0)
        {
            var w = new JsonArray();
            foreach (var msg in warnings) w.Add(msg);
            root["warnings"] = w;
        }
        return root;
    }

    private sealed record LogScan(IReadOnlyList<string> Lines, int OlderFilesRead, bool Truncated);

    /// <summary>
    /// The newest lines of a log, oldest first: the current file and, while there is room, the files it rolled over to (name.1.log, …).
    /// Null when there is no such log. Files last written before <paramref name="cutoff"/> are not opened.
    /// </summary>
    private static LogScan? ReadRolledTail(string path, DateTimeOffset? cutoff)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var rolling = new RollingFileLog(path);
        var chunks = new List<IReadOnlyList<(int LineNo, string Text)>>();
        var budget = MaxScanBytes;
        var older = 0;
        var truncated = false;
        for (var n = 0; n <= RollingFileLog.DefaultKeep; n++)
        {
            var file = new FileInfo(n == 0 ? path : rolling.BackupPath(n));
            if (!file.Exists)
            {
                if (n == 0) continue; // just rolled over: the lines are in name.1.log
                break;
            }
            if (n > 0 && cutoff is { } from && file.LastWriteTimeUtc < from.UtcDateTime) break;
            if (budget <= 0) { truncated = true; break; }
            var (lines, cut) = ReadTailLines(file.FullName, budget);
            chunks.Add(lines);
            if (n > 0) older++;
            budget -= (int)Math.Min(budget, file.Length);
            if (cut) { truncated = true; break; }
        }
        if (chunks.Count == 0) return null;
        chunks.Reverse();
        return new LogScan(chunks.SelectMany(c => c.Select(l => l.Text)).ToList(), older, truncated);
    }

    /// <summary>
    /// Full names in the session audit, removed wherever else they appear. Single words are left out: an account called "Test" or "Admin"
    /// would take ordinary text with it.
    /// </summary>
    private static List<string> PeopleIn(IReadOnlyList<string> lines)
    {
        const string label = "| Name: ";
        var people = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines)
        {
            if (!line.Contains("[audit ", StringComparison.Ordinal) || line.IndexOf(label, StringComparison.Ordinal) is not (var at and >= 0)) continue;
            var name = line[(at + label.Length)..].Trim();
            if (name != "(not signed in)" && name.AsSpan().ContainsAny(' ', '@')) people.Add(name);
        }
        return [.. people];
    }

    private static string Scrub(string raw, IReadOnlyList<string> people)
    {
        var text = MaskUserPaths(raw) ?? "";
        text = RedactAuditName(text);
        text = RedactRequester(text);
        text = RedactPerson(text, "user='", "',");
        // Who started a fix or a run: "Actor: X | …", "Actor=X | …", "actor='X' …" and "[remediation] X requested …".
        text = RedactPerson(text, "Actor: ", " |");
        text = RedactPerson(text, "Actor=", " |");
        text = RedactPerson(text, "actor='", "' ");
        text = RedactPerson(text, "[remediation] ", " requested ", closeRequired: true);
        text = RedactPerson(text, "[services] ", " requested ", closeRequired: true);
        text = RedactPerson(text, "[memory] ", " clicked ", closeRequired: true);
        foreach (var person in people)
            text = text.Replace(person, "<redacted>", StringComparison.OrdinalIgnoreCase);
        foreach (var domain in (string[])[Environment.MachineName, "AzureAD", "MicrosoftAccount"])
            text = RedactAccount(text, domain);
        text = SecretValueRegex().Replace(text, "${key}<redacted>");
        return TokenRegex().Replace(text, "${prefix}<redacted>");
    }

    /// <summary>A session audit entry ends in the person's name ("[audit 2001] Remote user joined. | Name: …"). Other "Name:" text is kept.</summary>
    private static string RedactAuditName(string text)
    {
        const string label = "Name: ";
        int at;
        if (text.StartsWith(label, StringComparison.Ordinal)) at = 0; // an audit entry written over several lines
        else if (text.Contains("[audit ", StringComparison.Ordinal) && text.IndexOf("| " + label, StringComparison.Ordinal) is var bar and >= 0) at = bar + 2;
        else return text;
        var start = at + label.Length;
        return text.AsSpan(start).Trim().SequenceEqual("(not signed in)") ? text : text[..start] + "<redacted>";
    }

    /// <summary>Removes the value of <c>--requester=</c>. Logged arguments are not quoted, so a name with spaces runs to the next switch.</summary>
    private static string RedactRequester(string text)
    {
        const string arg = "--requester=";
        var at = text.IndexOf(arg, StringComparison.OrdinalIgnoreCase);
        if (at < 0) return text;
        var start = at + arg.Length;
        var end = text.Length;
        foreach (var stop in (string[])[" -", "\""])
            if (text.IndexOf(stop, start, StringComparison.Ordinal) is var i and >= 0 && i < end) end = i;
        return text[..start] + "<redacted>" + RedactRequester(text[end..]);
    }

    /// <summary>
    /// Removes each name between <paramref name="open"/> and <paramref name="close"/> (or the end of the line). "Remote user", "Local user"
    /// and the "(AI connector)" that follows a name stay: they say how it was started, not by whom.
    /// </summary>
    private static string RedactPerson(string text, string open, string close, bool closeRequired = false)
    {
        const string viaAi = " (AI connector)";
        var from = 0;
        while (text.IndexOf(open, from, StringComparison.Ordinal) is var at and >= 0)
        {
            var start = from = at + open.Length;
            var end = text.IndexOf(close, start, StringComparison.Ordinal);
            if (end < 0)
            {
                if (closeRequired) break;
                end = text.Length;
            }
            var name = text[start..end].Trim();
            if (name.Length == 0 || name is ServiceActor.Local or ServiceActor.Remote or "(not signed in)") continue;
            text = text[..start] + "<redacted>" + (name.EndsWith(viaAi, StringComparison.Ordinal) ? viaAi : "") + text[end..];
        }
        return text;
    }

    /// <summary>Removes the account name from <c>DOMAIN\name</c>. A share (<c>\\DOMAIN\share</c>) is kept.</summary>
    private static string RedactAccount(string text, string domain)
    {
        if (string.IsNullOrEmpty(domain)) return text;
        var marker = domain + "\\";
        var from = 0;
        while (text.IndexOf(marker, from, StringComparison.OrdinalIgnoreCase) is var at and >= 0)
        {
            var start = from = at + marker.Length;
            if (at > 0 && (char.IsLetterOrDigit(text[at - 1]) || text[at - 1] is '\\' or '-' or '_')) continue;
            while (start < text.Length && text[start] == '\\') start++; // "PC\\name" in escaped text
            var end = start;
            while (end < text.Length && !char.IsWhiteSpace(text[end]) && !"\\/\"'<>|,;:()[]".Contains(text[end])) end++;
            if (end > start) text = text[..start] + "<redacted>" + text[end..];
        }
        return text;
    }

    /// <summary>
    /// The time a line starts with: the app and Agent on Windows write a round-trip time, the Linux app "yyyy-MM-dd HH:mm:ss.fff".
    /// </summary>
    private static bool TryParseTimestamp(string line, out DateTimeOffset ts, out string rest)
    {
        const string unixFormat = "yyyy-MM-dd HH:mm:ss.fff";
        rest = line;
        ts = default;
        if (line.Length < 20 || !char.IsAsciiDigit(line[0]) || line[4] != '-') return false;
        var end = line[10] == ' ' ? unixFormat.Length : line.IndexOf(' ');
        if (end < 0 || end > line.Length) return false;
        var time = line.AsSpan(0, end);
        if (line[10] == ' '
            ? !DateTimeOffset.TryParseExact(time, unixFormat, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out ts)
            : !DateTimeOffset.TryParse(time, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out ts))
            return false;
        rest = line[end..].TrimStart();
        return true;
    }

    /// <summary>A further line of the entry above it, such as a stack frame.</summary>
    private static bool IsContinuation(string line) => char.IsWhiteSpace(line[0]) || line.StartsWith("---", StringComparison.Ordinal);

    /// <summary>
    /// The level of a message (the line without its time). Lines from an ILogger in the app say WARNING or ERROR after the tags, and the Linux
    /// app writes [Warning] or [Error]. Every other line, including crashes and everything the Agent writes, has no level: it is read from the
    /// wording, by the same rules that decide what goes to the Windows Event Log.
    /// </summary>
    private static string ClassifyLevel(string message)
    {
        while (message.StartsWith('[') && message.IndexOf(']') is var close and > 0)
        {
            switch (message[1..close])
            {
                case "Error": return "error";
                case "Warning": return "warning";
                case "Information": return "info";
            }
            message = message[(close + 1)..].TrimStart();
            if (message.StartsWith("ERROR ", StringComparison.Ordinal)) return "error";
            if (message.StartsWith("WARNING ", StringComparison.Ordinal)) return "warning";
        }
        var level = LogText.Route(message)?.Level ?? LogLevels.Classify(message);
        if (level == LogLevel.Error
            || message.Contains("unhandled exception", StringComparison.OrdinalIgnoreCase)
            || message.Contains("unexpected exception", StringComparison.OrdinalIgnoreCase))
            return "error";
        // ": Error …" is how a dropped relay connection reads: "AgentHub stream ended (Unavailable: Error reading next message…)".
        return level == LogLevel.Warning || message.Contains(": Error ", StringComparison.Ordinal) ? "warning" : "info";
    }

    private static bool MatchesLevel(string entryLevel, string filter) => filter switch
    {
        "error" => entryLevel == "error",
        "warning" => entryLevel is "warning" or "error",
        _ => true,
    };

    // A secret's name, then its value: name=value, name: value, "name":"value" (also escaped), or --name value. "token expired" is not a value.
    // An Authorization value keeps going after its scheme (Bearer, Basic, …).
    [GeneratedRegex("""
        (?<key>(?:
            (?:password|passwd|pwd|secret|token|api[_-]?key|(?:signing|access|account|private|enrollment)[_-]?key|relay[_-]?ticket|authorization|connection[_-]?string)
              \\?["']?\s*[:=]\s*
          | (?<![\w-])--?(?:password|passwd|pwd|secret|token|api-?key|enrollment-?key|relay-?ticket)\s+(?!-)
          | [?&](?:sig|signature|x-amz-signature)=
        ))
        (?:\\"(?:(?!\\").)*(?:\\"|$) | "(?:\\.|[^"\\])*(?:"|$) | '[^']*(?:'|$) | (?:(?:Bearer|Basic|Digest|Negotiate|NTLM)\s+)?\S+)
        """, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.IgnorePatternWhitespace)]
    private static partial Regex SecretValueRegex();

    // A bearer value (long, or with a digit, so "bearer token missing" stays), or a JWT anywhere.
    [GeneratedRegex(@"(?<prefix>\bBearer\s+)(?=\S*\d|\S{16})[A-Za-z0-9\-._~+/=]+|\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]*)?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex TokenRegex();
}
