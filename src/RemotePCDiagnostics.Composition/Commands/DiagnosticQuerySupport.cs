using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace RemotePCDiagnostics.Commands;

/// <summary>
/// Shared Phase 0 helpers for AT-19 read-only diagnostic query commands:
/// 64 KiB whole-row JSON budget, user-path privacy masking, command-line secret redaction,
/// glob/substring filtering, and tail-bounded safe log reading.
/// </summary>
public static partial class DiagnosticQuerySupport
{
    public const int MaxReplyBytes = 64 * 1024;
    public const int DefaultShortTextChars = 200;
    public const int DefaultMessageChars = 500;
    public const int MaxMessageChars = 2000;

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>
    /// Serializes a paged query reply under <paramref name="maxBytes"/> (default 64 KiB) by dropping whole trailing rows
    /// from <paramref name="pageRows"/> when needed, setting <c>truncated</c>, <c>droppedRows</c>, and updating <c>nextOffset</c>
    /// to point to the first dropped row. Never cuts inside JSON.
    /// </summary>
    public static string SerializePaged<TRow>(
        IReadOnlyList<TRow> pageRows,
        int totalMatching,
        int offset,
        int limit,
        Func<IReadOnlyList<TRow>, int?, bool, int, JsonObject> buildRoot,
        int maxBytes = MaxReplyBytes)
    {
        var count = pageRows.Count;
        var baseNext = offset + count < totalMatching ? offset + count : (int?)null;

        while (true)
        {
            var slice = count == pageRows.Count ? pageRows : pageRows.Take(count).ToList();
            var dropped = pageRows.Count - count;
            var truncated = dropped > 0;
            var nextOffset = truncated ? offset + count : baseNext;
            var root = buildRoot(slice, nextOffset, truncated, dropped);
            var json = root.ToJsonString(Json);
            if (Encoding.UTF8.GetByteCount(json) <= maxBytes || count == 0)
                return json;
            // Shrink quickly when far over budget, then step cleanly by 1 near the boundary.
            var step = count > 8 ? Math.Max(1, count / 4) : 1;
            count = Math.Max(0, count - step);
        }
    }

    /// <summary>Caps text at <paramref name="maxChars"/> ending with "..." and reports whether it was truncated.</summary>
    public static string? CapText(string? value, int maxChars, out bool truncated)
    {
        truncated = false;
        if (string.IsNullOrEmpty(value))
            return value;
        var clean = value.Trim();
        if (clean.Length <= maxChars)
            return clean;
        truncated = true;
        return maxChars <= 3 ? clean[..maxChars] : clean[..(maxChars - 3)] + "...";
    }

    /// <summary>Replaces C:\Users\&lt;name&gt;\, /home/&lt;name&gt;/, /Users/&lt;name&gt;/, and Windows user SIDs (S-1-5-21-...) with stable short hashes.</summary>
    public static string? MaskUserPaths(string? text)
    {
        if (string.IsNullOrEmpty(text))
            return text;
        var masked = WinUserPathRegex().Replace(text, m =>
        {
            var user = m.Groups["user"].Value;
            if (user.Equals("Public", StringComparison.OrdinalIgnoreCase)
                || user.Equals("Default", StringComparison.OrdinalIgnoreCase)
                || user.Equals("All Users", StringComparison.OrdinalIgnoreCase))
                return m.Value;
            return $"{m.Groups["prefix"].Value}<user:{ShortHash(user)}>{m.Groups["sep"].Value}";
        });
        masked = UnixHomePathRegex().Replace(masked, m =>
            $"{m.Groups["prefix"].Value}<user:{ShortHash(m.Groups["user"].Value)}>{m.Groups["sep"].Value}");
        masked = MacUserPathRegex().Replace(masked, m =>
        {
            var user = m.Groups["user"].Value;
            if (user.Equals("Shared", StringComparison.OrdinalIgnoreCase))
                return m.Value;
            return $"{m.Groups["prefix"].Value}<user:{ShortHash(user)}>{m.Groups["sep"].Value}";
        });
        return WinUserSidRegex().Replace(masked, m => $"S-1-5-21-<sid:{ShortHash(m.Value)}>");
    }

    /// <summary>Masks user paths and redacts secret-looking argument values (--token, password=, key=, bearer, connection strings).</summary>
    public static string? RedactCommandLine(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
            return null;
        var masked = MaskUserPaths(commandLine) ?? "";
        masked = SecretArgValueRegex().Replace(masked, "${key}${sep}<redacted>");
        masked = BearerTokenRegex().Replace(masked, "${prefix}<redacted>");
        return CapText(masked, 500, out _);
    }

    /// <summary>Case-insensitive substring or wildcard (* / ?) glob matcher.</summary>
    public static bool MatchesFilter(string? value, string? filter, bool forceGlob = false)
    {
        if (string.IsNullOrWhiteSpace(filter))
            return true;
        if (string.IsNullOrEmpty(value))
            return false;
        var f = filter.Trim();
        if (!forceGlob && !f.Contains('*') && !f.Contains('?'))
            return value.Contains(f, StringComparison.OrdinalIgnoreCase);
        var pattern = "^" + Regex.Escape(f).Replace("\\*", ".*").Replace("\\?", ".") + "$";
        return Regex.IsMatch(value, pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    /// <summary>
    /// Reads the tail of a log file up to <paramref name="maxBytes"/> using <see cref="FileShare.ReadWrite"/> | <see cref="FileShare.Delete"/>
    /// so active Windows writers (TiWorker, SetupAPI) do not cause sharing violations.
    /// </summary>
    public static (IReadOnlyList<(int LineNo, string Text)> Lines, bool ScanTruncated) ReadTailLines(string path, int maxBytes = 2 * 1024 * 1024)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var scanTruncated = fs.Length > maxBytes;
        if (scanTruncated)
            fs.Seek(-maxBytes, SeekOrigin.End);

        using var reader = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        if (scanTruncated)
            reader.ReadLine(); // drop partial first line after mid-file seek

        var lines = new List<(int, string)>();
        var lineNo = 0;
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            lineNo++;
            lines.Add((lineNo, line));
        }
        return (lines, scanTruncated);
    }

    public static DiagnosticsQueryReply Ok(string json, string? message = null) =>
        new(DiagnosticsQueryOutcomes.Ok, json, message);

    public static DiagnosticsQueryReply Partial(string json, string? message = null) =>
        new(DiagnosticsQueryOutcomes.Partial, json, message);

    public static DiagnosticsQueryReply Invalid(string message) =>
        new(DiagnosticsQueryOutcomes.InvalidArgument, null, message);

    public static DiagnosticsQueryReply Failed(string message) =>
        new(DiagnosticsQueryOutcomes.CommandFailed, null, message);

    public static DiagnosticsQueryReply Unavailable(string message) =>
        new(DiagnosticsQueryOutcomes.Unavailable, null, message);

    public static DiagnosticsQueryReply AgentUnavailable(string message) =>
        new(DiagnosticsQueryOutcomes.AgentUnavailable, null, message);

    public static IEnumerable<JsonElement> AsArray(JsonElement root) =>
        root.ValueKind switch
        {
            JsonValueKind.Array => root.EnumerateArray(),
            JsonValueKind.Object => [root],
            _ => [],
        };

    public static string? Str(JsonElement obj, string prop) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;

    public static int? Int(JsonElement obj, string prop)
    {
        if (obj.ValueKind != JsonValueKind.Object || !obj.TryGetProperty(prop, out var el))
            return null;
        if (el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out var v))
            return v;
        if (el.ValueKind == JsonValueKind.String && int.TryParse(el.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed))
            return parsed;
        return null;
    }

    public static long? Long(JsonElement obj, string prop)
    {
        if (obj.ValueKind != JsonValueKind.Object || !obj.TryGetProperty(prop, out var el))
            return null;
        if (el.ValueKind == JsonValueKind.Number && el.TryGetInt64(out var v))
            return v;
        if (el.ValueKind == JsonValueKind.String && long.TryParse(el.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed))
            return parsed;
        return null;
    }

    public static double? Dbl(JsonElement obj, string prop)
    {
        if (obj.ValueKind != JsonValueKind.Object || !obj.TryGetProperty(prop, out var el))
            return null;
        if (el.ValueKind == JsonValueKind.Number && el.TryGetDouble(out var v))
            return v;
        if (el.ValueKind == JsonValueKind.String && double.TryParse(el.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed))
            return parsed;
        return null;
    }

    public static bool? Bool(JsonElement obj, string prop)
    {
        if (obj.ValueKind != JsonValueKind.Object || !obj.TryGetProperty(prop, out var el))
            return null;
        return el.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => null,
        };
    }

    public static string? FirstLine(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return null;
        var line = text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim();
        return string.IsNullOrEmpty(line) ? null : CapText(line, 240, out _);
    }

    public static JsonArray ToJsonArray(IEnumerable<string> values)
    {
        var arr = new JsonArray();
        foreach (var v in values) arr.Add(v);
        return arr;
    }

    /// <summary>Shared process memory snapshot record used by both Windows and Linux process memory queries.</summary>
    public sealed record ProcessMemorySample(
        int Pid,
        string Name,
        double PrivateMb,
        double WorkingSetMb,
        int Handles,
        int Threads,
        double CpuSec,
        DateTimeOffset? StartTimeUtc,
        string? Path,
        string? Version,
        string? Publisher,
        string? CommandLine);

    /// <summary>Shared aggregation, filtering, sorting, trend calculation, and 64 KiB paging for processes.memory@1.</summary>
    public static async Task<DiagnosticsQueryReply> ExecuteProcessMemoryAsync(
        ProcessesMemoryRequest request,
        Func<bool, bool, CancellationToken, Task<(DateTimeOffset AtUtc, JsonObject Totals, List<ProcessMemorySample> Procs)?>> captureSnapshot,
        CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(request.Name) && !string.IsNullOrWhiteSpace(request.NameGlob))
            return Invalid("Pass either name or nameGlob, not both.");

        var sortBy = (request.SortBy ?? "private").Trim().ToLowerInvariant();
        if (sortBy is not ("private" or "workingset" or "handles" or "cpu"))
            return Invalid("sortBy must be 'private', 'workingSet', 'handles', or 'cpu'.");

        var samples = Math.Clamp(request.Samples, 1, 4);
        var intervalSec = Math.Clamp(request.SampleIntervalSec, 2, 15);
        if (samples > 1 && (samples - 1) * intervalSec > 15)
            return Invalid("Inline memory trends are capped at 15 seconds total (e.g. samples=3, sampleIntervalSec=5). Use get_metrics for longer trends.");

        var topN = request.Compact ? Math.Min(5, Math.Clamp(request.TopN, 1, 50)) : Math.Clamp(request.TopN, 1, 50);
        var offset = Math.Max(0, request.Offset);
        var includeDetails = !request.Compact && request.IncludeDetails;
        var includeCmd = !request.Compact && request.IncludeCommandLine;

        var snapshots = new List<(DateTimeOffset AtUtc, JsonObject Totals, List<ProcessMemorySample> Procs)>();
        for (var s = 0; s < samples; s++)
        {
            if (s > 0)
                await Task.Delay(TimeSpan.FromSeconds(intervalSec), cancellationToken).ConfigureAwait(false);
            var snap = await captureSnapshot(includeDetails && s == samples - 1, includeCmd && s == samples - 1, cancellationToken).ConfigureAwait(false);
            if (snap is null)
                return Failed("Could not read process memory snapshot.");
            snapshots.Add(snap.Value);
        }

        var latest = snapshots[^1];
        var filterPattern = !string.IsNullOrWhiteSpace(request.NameGlob) ? request.NameGlob : request.Name;
        var forceGlob = !string.IsNullOrWhiteSpace(request.NameGlob);

        List<JsonObject> rows;
        var trendByKey = new Dictionary<string, List<(DateTimeOffset AtUtc, double PrivateMb)>>(StringComparer.OrdinalIgnoreCase);

        if (request.GroupByApp)
        {
            if (samples > 1)
            {
                foreach (var snap in snapshots)
                {
                    foreach (var g in snap.Procs.GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase))
                    {
                        if (!trendByKey.TryGetValue(g.Key, out var list))
                            trendByKey[g.Key] = list = [];
                        list.Add((snap.AtUtc, Math.Round(g.Sum(p => p.PrivateMb), 1)));
                    }
                }
            }

            var grouped = latest.Procs
                .GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
                .Select(g =>
                {
                    var items = g.ToList();
                    var priv = Math.Round(items.Sum(p => p.PrivateMb), 1);
                    var ws = Math.Round(items.Sum(p => p.WorkingSetMb), 1);
                    var handles = items.Sum(p => p.Handles);
                    var cpu = Math.Round(items.Sum(p => p.CpuSec), 1);
                    var oldest = items.Where(p => p.StartTimeUtc is not null).OrderBy(p => p.StartTimeUtc).FirstOrDefault()?.StartTimeUtc;
                    var rep = items.FirstOrDefault(p => !string.IsNullOrWhiteSpace(p.Version) || !string.IsNullOrWhiteSpace(p.Publisher)) ?? items[0];
                    return new { App = items[0].Name, Items = items, PrivateMb = priv, WorkingSetMb = ws, Handles = handles, CpuSec = cpu, Oldest = oldest, Rep = rep };
                })
                .Where(g => MatchesFilter(g.App, filterPattern, forceGlob)
                    && g.PrivateMb >= request.MinPrivateMb
                    && g.WorkingSetMb >= request.MinWorkingSetMb);

            var sorted = sortBy switch
            {
                "workingset" => grouped.OrderByDescending(g => g.WorkingSetMb),
                "handles" => grouped.OrderByDescending(g => g.Handles),
                "cpu" => grouped.OrderByDescending(g => g.CpuSec),
                _ => grouped.OrderByDescending(g => g.PrivateMb),
            };

            rows = sorted.Select(g =>
            {
                var obj = new JsonObject
                {
                    ["app"] = g.App,
                    ["pidCount"] = g.Items.Count,
                    ["privateMB"] = g.PrivateMb,
                    ["workingSetMB"] = g.WorkingSetMb,
                    ["handles"] = g.Handles,
                    ["cpuTimeSec"] = g.CpuSec,
                    ["startTimeUtc"] = g.Oldest?.ToString("O"),
                    ["version"] = g.Rep.Version,
                    ["publisher"] = g.Rep.Publisher,
                };
                if (includeDetails)
                {
                    var procsArr = new JsonArray();
                    foreach (var p in g.Items.OrderByDescending(x => x.PrivateMb).Take(10))
                    {
                        var po = new JsonObject
                        {
                            ["pid"] = p.Pid,
                            ["privateMB"] = Math.Round(p.PrivateMb, 1),
                            ["workingSetMB"] = Math.Round(p.WorkingSetMb, 1),
                            ["handles"] = p.Handles,
                            ["threads"] = p.Threads,
                            ["cpuTimeSec"] = Math.Round(p.CpuSec, 1),
                            ["startTimeUtc"] = p.StartTimeUtc?.ToString("O"),
                            ["path"] = MaskUserPaths(p.Path),
                        };
                        if (includeCmd && p.CommandLine is not null)
                            po["commandLine"] = RedactCommandLine(p.CommandLine);
                        procsArr.Add(po);
                    }
                    obj["processes"] = procsArr;
                }
                return obj;
            }).ToList();
        }
        else
        {
            var filtered = latest.Procs
                .Where(p => MatchesFilter(p.Name, filterPattern, forceGlob)
                    && p.PrivateMb >= request.MinPrivateMb
                    && p.WorkingSetMb >= request.MinWorkingSetMb);

            var sorted = sortBy switch
            {
                "workingset" => filtered.OrderByDescending(p => p.WorkingSetMb),
                "handles" => filtered.OrderByDescending(p => p.Handles),
                "cpu" => filtered.OrderByDescending(p => p.CpuSec),
                _ => filtered.OrderByDescending(p => p.PrivateMb),
            };

            rows = sorted.Select(p =>
            {
                var obj = new JsonObject
                {
                    ["app"] = p.Name,
                    ["pid"] = p.Pid,
                    ["pidCount"] = 1,
                    ["privateMB"] = Math.Round(p.PrivateMb, 1),
                    ["workingSetMB"] = Math.Round(p.WorkingSetMb, 1),
                    ["handles"] = p.Handles,
                    ["threads"] = p.Threads,
                    ["cpuTimeSec"] = Math.Round(p.CpuSec, 1),
                    ["startTimeUtc"] = p.StartTimeUtc?.ToString("O"),
                    ["version"] = p.Version,
                    ["publisher"] = p.Publisher,
                    ["path"] = includeDetails ? MaskUserPaths(p.Path) : null,
                };
                if (includeCmd && p.CommandLine is not null)
                    obj["commandLine"] = RedactCommandLine(p.CommandLine);
                return obj;
            }).ToList();
        }

        var page = rows.Skip(offset).Take(topN).ToList();
        var json = SerializePaged(page, rows.Count, offset, topN, (slice, nextOffset, truncated, dropped) =>
        {
            var appsArr = new JsonArray();
            foreach (var r in slice) appsArr.Add(r.DeepClone());

            var root = new JsonObject
            {
                ["totals"] = latest.Totals.DeepClone(),
                ["apps"] = appsArr,
                ["total"] = rows.Count,
                ["offset"] = offset,
                ["limit"] = topN,
                ["nextOffset"] = nextOffset,
                ["truncated"] = truncated,
                ["droppedRows"] = dropped,
            };

            if (samples > 1 && request.GroupByApp)
            {
                var trendObj = new JsonObject();
                foreach (var r in slice)
                {
                    var appName = r["app"]?.GetValue<string>() ?? "";
                    if (!trendByKey.TryGetValue(appName, out var pts) || pts.Count < 2) continue;
                    var delta = Math.Round(pts[^1].PrivateMb - pts[0].PrivateMb, 1);
                    var elapsedHours = Math.Max(1.0 / 3600.0, (pts[^1].AtUtc - pts[0].AtUtc).TotalHours);
                    var slope = Math.Round(delta / elapsedHours, 1);
                    var monotonic = true;
                    for (var i = 1; i < pts.Count; i++)
                    {
                        if (pts[i].PrivateMb < pts[i - 1].PrivateMb) { monotonic = false; break; }
                    }
                    var sampleArr = new JsonArray();
                    foreach (var pt in pts)
                        sampleArr.Add(new JsonObject { ["atUtc"] = pt.AtUtc.ToString("O"), ["privateMB"] = pt.PrivateMb });
                    trendObj[appName] = new JsonObject
                    {
                        ["samples"] = sampleArr,
                        ["deltaPrivateMB"] = delta,
                        ["slopeMBPerHour"] = slope,
                        ["leakSuspect"] = IsLeakSuspect(monotonic, pts.Count, delta),
                    };
                }
                root["trend"] = trendObj;
            }
            return root;
        });
        return Ok(json);
    }

    /// <summary>
    /// The samples cover at most 15 seconds, so an ordinary fluctuation of 0.1 MB already extrapolates to 90 MB an hour. Only steady growth
    /// over at least three samples that is large in itself points to a leak.
    /// </summary>
    public static bool IsLeakSuspect(bool neverShrank, int samples, double deltaMb) => neverShrank && samples >= 3 && deltaMb >= 10;

    private static string ShortHash(string value)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(value.Trim().ToLowerInvariant()));
        return Convert.ToHexString(hash[..3]).ToLowerInvariant();
    }

    [GeneratedRegex(@"(?<prefix>(?:[A-Za-z]:\\|\\Device\\HarddiskVolume\d+\\)Users\\)(?<user>[^\\/\s""':;]+)(?<sep>\\|/|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WinUserPathRegex();

    [GeneratedRegex(@"(?<prefix>/home/)(?<user>[^/\s""':;]+)(?<sep>/|$)", RegexOptions.CultureInvariant)]
    private static partial Regex UnixHomePathRegex();

    [GeneratedRegex(@"(?<prefix>/Users/)(?<user>[^/\s""':;]+)(?<sep>/|$)", RegexOptions.CultureInvariant)]
    private static partial Regex MacUserPathRegex();

    [GeneratedRegex(@"(?<![A-Za-z0-9-])S-1-5-21-\d+-\d+-\d+-\d+(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex WinUserSidRegex();

    [GeneratedRegex(@"(?<key>(?:--?|/)(?:password|passwd|pwd|secret|token|apikey|api-key|key|auth|bearer|connectionstring|connstr|sas)|(?:Password|Pwd|AccountKey|SharedAccessKey|Secret|Token))(?<sep>\s*[=:]\s*|\s+)(?:""[^""]*""|'[^']*'|\S+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SecretArgValueRegex();

    [GeneratedRegex(@"(?<prefix>Bearer\s+)[A-Za-z0-9._\-+/=]{8,}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BearerTokenRegex();
}
