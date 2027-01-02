using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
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
        var localLogs = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "RemotePCDiagnostics", "logs");
        var commonLogs = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "RemotePCDiagnostics", "logs");
        var agentLog = Path.Combine(commonLogs, "RemotePCDiagnostics.Agent.log");
        if (!OperatingSystem.IsWindows() && !File.Exists(agentLog) && File.Exists("/var/log/remotepcdiagnostics/RemotePCDiagnostics.Agent.log"))
            agentLog = "/var/log/remotepcdiagnostics/RemotePCDiagnostics.Agent.log";
        return new RpcdLogPaths(
            AppLog: Path.Combine(localLogs, "RemotePCDiagnostics.log"),
            AgentLog: agentLog,
            AdminLog: Path.Combine(localLogs, "RemotePCDiagnostics.Agent.Admin.log"));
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

    private static readonly string[] ValidLogs = ["app", "agent", "admin", "both"];
    private static readonly string[] ValidLevels = ["all", "warning", "error"];

    private sealed record LogEntry(
        string Source,
        DateTimeOffset? AtUtc,
        string Level,
        string Line,
        int Sequence);

    public static DiagnosticsQueryReply Read(RpcdLogsRequest request, RpcdLogPaths? paths = null, DateTimeOffset? nowUtc = null)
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
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            {
                filesMeta.Add(new JsonObject
                {
                    ["source"] = source,
                    ["fileName"] = Path.GetFileName(filePath ?? ""),
                    ["exists"] = false,
                });
                continue;
            }

            try
            {
                var info = new FileInfo(filePath);
                var (rawLines, scanTruncated) = ReadTailLines(filePath);
                filesMeta.Add(new JsonObject
                {
                    ["source"] = source,
                    ["fileName"] = info.Name,
                    ["exists"] = true,
                    ["sizeBytes"] = info.Length,
                    ["lastWriteUtc"] = info.LastWriteTimeUtc.ToString("O"),
                    ["scanTruncated"] = scanTruncated ? true : null,
                });

                DateTimeOffset? currentTs = null;
                var currentLevel = "info";
                foreach (var (_, raw) in rawLines)
                {
                    if (string.IsNullOrWhiteSpace(raw)) continue;
                    if (TryParseTimestamp(raw, out var ts))
                    {
                        currentTs = ts;
                        currentLevel = ClassifyLevel(raw);
                    }
                    if (cutoff is { } minTs && currentTs is { } entryTs && entryTs < minTs)
                        continue;
                    if (!MatchesLevel(currentLevel, levelFilter))
                        continue;
                    if (!string.IsNullOrWhiteSpace(request.Contains) && !MatchesFilter(raw, request.Contains))
                        continue;

                    var scrubbed = ScrubLogLine(raw);
                    matched.Add(new LogEntry(source, currentTs, currentLevel, scrubbed, seq++));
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

    internal static string ScrubLogLine(string raw)
    {
        var text = MaskUserPaths(raw) ?? "";
        text = AuditNameRegex().Replace(text, m =>
            m.Groups["name"].Value.Trim().Equals("(not signed in)", StringComparison.OrdinalIgnoreCase)
                ? m.Value
                : $"{m.Groups["prefix"].Value}<redacted>");
        text = RequesterArgRegex().Replace(text, "${prefix}<redacted>");
        text = SecretTokenRegex().Replace(text, "${key}${sep}<redacted>");
        text = BearerRegex().Replace(text, "${prefix}<redacted>");
        return CapText(text, MaxLineChars, out _) ?? "";
    }

    private static bool TryParseTimestamp(string line, out DateTimeOffset ts)
    {
        ts = default;
        var space = line.IndexOf(' ');
        if (space < 19 || space > 40) return false;
        return DateTimeOffset.TryParse(line.AsSpan(0, space), CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeLocal | DateTimeStyles.AllowWhiteSpaces, out ts);
    }

    private static string ClassifyLevel(string line)
    {
        if (line.Contains(" ERROR ", StringComparison.Ordinal)
            || line.Contains(" FATAL ", StringComparison.Ordinal)
            || line.Contains("[ERR]", StringComparison.OrdinalIgnoreCase)
            || line.Contains("Unhandled exception", StringComparison.OrdinalIgnoreCase))
            return "error";
        if (line.Contains(" WARNING ", StringComparison.Ordinal)
            || line.Contains(" WARN ", StringComparison.Ordinal)
            || line.Contains("[WRN]", StringComparison.OrdinalIgnoreCase))
            return "warning";
        return "info";
    }

    private static bool MatchesLevel(string entryLevel, string filter) => filter switch
    {
        "error" => entryLevel == "error",
        "warning" => entryLevel is "warning" or "error",
        _ => true,
    };

    [GeneratedRegex(@"(?<prefix>\bName:\s*)(?<name>[^|\r\n]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AuditNameRegex();

    [GeneratedRegex(@"(?<prefix>--requester=)\S+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RequesterArgRegex();

    [GeneratedRegex(@"(?<key>(?:--|-|/|)(?:password|passwd|pwd|secret|token|apikey|api_key|api-key|access_token|refresh_token|authorization|relay[_-]?ticket|enrollment[_-]?key))(?<sep>\s*[:=]\s*|\s+)(?:""[^""]*""|'[^']*'|\S+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SecretTokenRegex();

    [GeneratedRegex(@"(?<prefix>\bBearer\s+)[A-Za-z0-9\-._~+/]+=*", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BearerRegex();
}
