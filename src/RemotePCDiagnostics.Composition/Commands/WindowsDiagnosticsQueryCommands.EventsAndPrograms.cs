using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using static RemotePCDiagnostics.Commands.DiagnosticQuerySupport;

namespace RemotePCDiagnostics.Commands;

public sealed partial class WindowsDiagnosticsQueryCommands
{
    private const int MaxEventsPerLog = 300;

    private static readonly Dictionary<string, string> AllowedEventLogs = new(StringComparer.OrdinalIgnoreCase)
    {
        ["System"] = "System",
        ["Application"] = "Application",
        ["Setup"] = "Setup",
        ["Microsoft-Windows-Kernel-PnP/Configuration"] = "Microsoft-Windows-Kernel-PnP/Configuration",
        ["Microsoft-Windows-WindowsUpdateClient/Operational"] = "Microsoft-Windows-WindowsUpdateClient/Operational",
        ["Microsoft-Windows-AppXDeploymentServer/Operational"] = "Microsoft-Windows-AppXDeploymentServer/Operational",
    };

    private static readonly Dictionary<string, int> LevelNameToCode = new(StringComparer.OrdinalIgnoreCase)
    {
        ["critical"] = 1,
        ["error"] = 2,
        ["warning"] = 3,
        ["information"] = 4,
    };

    private static readonly string[] ValidGroupBy = ["provider", "eventId", "faultingApp", "exceptionType", "channel"];

    public sealed record ParsedDotNetEvent(string? App, string? AppVersion, string? Framework, string? ExceptionType, string? ExceptionMessage, IReadOnlyList<string> TopFrames);

    private sealed record RawEventRow(
        string EntryId,
        DateTimeOffset AtUtc,
        string Log,
        string Provider,
        int EventId,
        string Level,
        string Message,
        string? FaultingApp,
        string? FaultingModule,
        ParsedDotNetEvent? DotNet);

    private static readonly TimeSpan EventBreakdownCacheTtl = TimeSpan.FromSeconds(15);
    private sealed record CachedEventScan(string Key, DateTimeOffset AtUtc, string RawJson);
    private readonly Lock _eventsCacheGate = new();
    private CachedEventScan? _cachedEventScan;

    private static readonly TimeSpan ProgramsCacheTtl = TimeSpan.FromSeconds(30);
    private sealed record CachedProgramsList(bool IncludeFrameworks, DateTimeOffset AtUtc, IReadOnlyList<ProgramRow> Items);
    private readonly Lock _programsCacheGate = new();
    private CachedProgramsList? _cachedPrograms;

    // ---- Phase 2A: events.breakdown@1 ----

    public async Task<DiagnosticsQueryReply> EventsBreakdownAsync(EventsBreakdownRequest request, CancellationToken cancellationToken)
    {
        var requestedLogs = request.Logs is { Count: > 0 } ? request.Logs : ["System", "Application"];
        var logs = new List<string>();
        foreach (var log in requestedLogs)
        {
            if (string.IsNullOrWhiteSpace(log) || !AllowedEventLogs.TryGetValue(log.Trim(), out var canonical))
                return Invalid($"Unknown or disallowed event log '{log}'. Allowed: {string.Join(", ", AllowedEventLogs.Keys)}.");
            if (!logs.Contains(canonical, StringComparer.OrdinalIgnoreCase))
                logs.Add(canonical);
        }

        var mode = string.IsNullOrWhiteSpace(request.Mode) ? "groups" : request.Mode.Trim().ToLowerInvariant();
        if (mode is not ("groups" or "entries"))
            return Invalid("mode must be 'groups' or 'entries'.");

        var levelNames = request.Levels is { Count: > 0 } ? request.Levels : ["critical", "error"];
        var levelCodes = new List<int>();
        foreach (var lv in levelNames)
        {
            if (string.IsNullOrWhiteSpace(lv) || !LevelNameToCode.TryGetValue(lv.Trim(), out var code))
                return Invalid($"Unknown level '{lv}'. Allowed: critical, error, warning, information.");
            if (!levelCodes.Contains(code))
                levelCodes.Add(code);
        }

        var groupBy = (request.GroupBy is { Count: > 0 } ? request.GroupBy : ["provider", "eventId"])
            .Select(g => g.Trim())
            .Where(g => g.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        foreach (var g in groupBy)
        {
            if (!ValidGroupBy.Contains(g, StringComparer.OrdinalIgnoreCase))
                return Invalid($"Unknown groupBy field '{g}'. Allowed: {string.Join(", ", ValidGroupBy)}.");
        }

        var windowHours = Math.Clamp(request.WindowHours ?? 168, 1, 30 * 24);
        var maxMsg = Math.Clamp(request.MaxMessageChars ?? DiagnosticQuerySupport.DefaultMessageChars, 80, DiagnosticQuerySupport.MaxMessageChars);
        var offset = Math.Max(0, request.Offset);
        var maxLimit = mode == "entries" ? 20 : 100;
        var limit = request.Compact ? Math.Min(5, Math.Clamp(request.Limit, 1, maxLimit)) : Math.Clamp(request.Limit, 1, maxLimit);

        // Build fast XPath query so Windows filters by time, level, provider, and event IDs before reading messages.
        var logArr = string.Join(",", logs.Select(PsQuote));
        var levelXPath = string.Join(" or ", levelCodes.Select(c => $"Level={c}"));
        var msWindow = (long)windowHours * 3600L * 1000L;
        var xpathParts = new List<string>
        {
            $"({levelXPath})",
            $"TimeCreated[timediff(@SystemTime) <= {msWindow}]",
        };
        if (!string.IsNullOrWhiteSpace(request.Provider))
            xpathParts.Add($"Provider[@Name={PsQuote(request.Provider.Trim())}]");
        if (request.EventIds is { Count: > 0 })
        {
            var idExpr = string.Join(" or ", request.EventIds.Distinct().Take(30).Select(id => $"EventID={id}"));
            xpathParts.Add($"({idExpr})");
        }
        var xpath = $"*[System[{string.Join(" and ", xpathParts)}]]";

        // In group mode without message filtering or exception/faultingApp parsing, only format $e.Message once per
        // (log, provider, eventId) group instead of calling Windows message-table formatting for all 600 events.
        var needAllMessages = mode == "entries"
            || request.ParseExceptions
            || !string.IsNullOrWhiteSpace(request.Text)
            || groupBy.Contains("faultingApp", StringComparer.OrdinalIgnoreCase)
            || groupBy.Contains("exceptionType", StringComparer.OrdinalIgnoreCase);

        var cacheKey = $"{string.Join(",", logs)}|{xpath}|full={needAllMessages}";
        JsonDocument? doc = null;
        var timedOut = false;
        string? error = null;
        if (!commands.IsScripted)
        {
            lock (_eventsCacheGate)
            {
                if (_cachedEventScan is { } cached
                    && cached.Key == cacheKey
                    && DateTimeOffset.UtcNow - cached.AtUtc < EventBreakdownCacheTtl)
                {
                    try { doc = JsonDocument.Parse(cached.RawJson); }
                    catch (JsonException) { _cachedEventScan = null; }
                }
            }
        }

        if (doc is null)
        {
            var msgExpr = needAllMessages
                ? "[string]$e.Message"
                : "$( $mk = \"$log|$($e.ProviderName)|$($e.Id)\"; if ($seenMsg.Add($mk)) { [string]$e.Message } else { '' } )";
            var script = $$"""
                $ErrorActionPreference = 'SilentlyContinue'
                $logs = @({{logArr}})
                $xpath = {{PsQuote(xpath)}}
                $out = New-Object System.Collections.Generic.List[object]
                $logStats = New-Object System.Collections.Generic.List[object]
                $seenMsg = New-Object System.Collections.Generic.HashSet[string]
                $truncated = $false
                foreach ($log in $logs) {
                    $logErr = $null
                    $evts = @(Get-WinEvent -LogName $log -FilterXPath $xpath -MaxEvents {{MaxEventsPerLog + 1}} -ErrorAction SilentlyContinue -ErrorVariable logErr)
                    $logTrunc = $false
                    if ($evts.Count -gt {{MaxEventsPerLog}}) { $truncated = $true; $logTrunc = $true; $evts = $evts[0..{{MaxEventsPerLog - 1}}] }
                    $errMsg = $null
                    if ($logErr) {
                        $firstErr = ($logErr | Select-Object -First 1)
                        if ($firstErr -and $firstErr.Exception -and $firstErr.Exception.Message -notmatch 'No events were found') {
                            $errMsg = $firstErr.Exception.Message
                        }
                    }
                    $logStats.Add([pscustomobject]@{ log = $log; scanned = $evts.Count; truncated = $logTrunc; error = $errMsg })
                    foreach ($e in $evts) {
                        $out.Add([pscustomobject]@{
                            id = "$log`:$($e.RecordId)"
                            atUtc = $e.TimeCreated.ToUniversalTime().ToString('O')
                            log = $log
                            provider = [string]$e.ProviderName
                            eventId = [int]$e.Id
                            level = [int]$e.Level
                            message = {{msgExpr}}
                        })
                    }
                }
                [pscustomobject]@{ scanTruncated = $truncated; logsScanned = $logStats; events = $out } | ConvertTo-Json -Depth 4 -Compress
                """;

            (doc, timedOut, error) = await RunPsJsonAsync(script, cancellationToken).ConfigureAwait(false);
            if (doc is not null && !commands.IsScripted)
            {
                var rawJson = doc.RootElement.GetRawText();
                lock (_eventsCacheGate)
                {
                    _cachedEventScan = new CachedEventScan(cacheKey, DateTimeOffset.UtcNow, rawJson);
                }
            }
        }
        if (doc is null)
            return timedOut ? Partial(new JsonObject
            {
                ["groups"] = new JsonArray(),
                ["truncated"] = true,
                ["scanTruncated"] = true,
                ["scanTruncatedReason"] = error ?? "Event log query timed out before finishing all requested logs.",
                ["logsRequested"] = ToJsonArray(logs),
            }.ToJsonString(DiagnosticQuerySupport.Json), error) : Failed(error ?? "Event log query failed.");

        using (doc)
        {
            var root = doc.RootElement;
            var scanTruncated = Bool(root, "scanTruncated") ?? false;
            var logsScannedArr = new JsonArray();
            var truncatedLogNames = new List<string>();
            var erroredLogNotes = new List<string>();
            if (root.TryGetProperty("logsScanned", out var lsEl))
            {
                foreach (var ls in AsArray(lsEl))
                {
                    var lName = Str(ls, "log") ?? "";
                    var lScanned = Int(ls, "scanned") ?? 0;
                    var lTrunc = Bool(ls, "truncated") ?? false;
                    var lErr = DiagnosticQuerySupport.MaskUserPaths(Str(ls, "error"));
                    if (lTrunc) truncatedLogNames.Add(lName);
                    if (!string.IsNullOrWhiteSpace(lErr)) erroredLogNotes.Add($"{lName}: {DiagnosticQuerySupport.CapText(lErr, 120, out _)}");
                    logsScannedArr.Add(new JsonObject
                    {
                        ["log"] = lName,
                        ["scanned"] = lScanned,
                        ["truncated"] = lTrunc,
                        ["error"] = string.IsNullOrWhiteSpace(lErr) ? null : DiagnosticQuerySupport.CapText(lErr, 160, out _),
                    });
                }
            }

            var rawScannedCount = 0;
            var rawEvents = new List<RawEventRow>();

            if (root.TryGetProperty("events", out var evEl))
            {
                foreach (var e in AsArray(evEl))
                {
                    rawScannedCount++;
                    var id = Str(e, "id") ?? "";
                    var log = Str(e, "log") ?? "";
                    var provider = Str(e, "provider") ?? "";
                    var eventId = Int(e, "eventId") ?? 0;
                    var levelCode = Int(e, "level") ?? 4;
                    var level = levelCode switch { 1 => "critical", 2 => "error", 3 => "warning", _ => "information" };
                    var atUtc = DateTimeOffset.TryParse(Str(e, "atUtc"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dt)
                        ? dt.ToUniversalTime()
                        : DateTimeOffset.UtcNow;
                    var maskedMsg = DiagnosticQuerySupport.MaskUserPaths(Str(e, "message")) ?? "";

                    if (!string.IsNullOrWhiteSpace(request.Text) && !maskedMsg.Contains(request.Text.Trim(), StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (request.EntryIds is { Count: > 0 } && !request.EntryIds.Contains(id, StringComparer.OrdinalIgnoreCase))
                        continue;

                    ParsedDotNetEvent? dotNet = null;
                    string? faultingApp = null;
                    string? faultingModule = null;
                    if (request.ParseExceptions && IsDotNetEvent(provider, eventId))
                    {
                        dotNet = ParseDotNetMessage(maskedMsg);
                        faultingApp = dotNet.App;
                    }
                    else if (IsAppCrashEvent(provider, eventId))
                    {
                        (faultingApp, faultingModule) = ParseAppCrashNames(maskedMsg);
                    }

                    rawEvents.Add(new RawEventRow(id, atUtc, log, provider, eventId, level, maskedMsg, faultingApp, faultingModule, dotNet));
                }
            }

            string? scanTruncatedReason = null;
            if (scanTruncated)
            {
                scanTruncatedReason = truncatedLogNames.Count > 0
                    ? $"Per-log cap ({MaxEventsPerLog} events) reached on: {string.Join(", ", truncatedLogNames)}. Narrow windowHours, provider, or eventIds for complete counts."
                    : $"Per-log cap ({MaxEventsPerLog} events) reached before applying post-scan text/entryId filters.";
            }
            if (erroredLogNotes.Count > 0)
            {
                var errNote = "Unreadable log(s): " + string.Join("; ", erroredLogNotes);
                scanTruncatedReason = scanTruncatedReason is null ? errNote : $"{scanTruncatedReason} {errNote}";
            }
            var isPartial = scanTruncated || erroredLogNotes.Count > 0;

            if (mode == "entries")
            {
                var ordered = rawEvents.OrderByDescending(r => r.AtUtc).ToList();
                var page = ordered.Skip(offset).Take(limit).ToList();
                var json = DiagnosticQuerySupport.SerializePaged(page, ordered.Count, offset, limit, (slice, nextOffset, truncated, dropped) =>
                {
                    var arr = new JsonArray();
                    foreach (var r in slice)
                    {
                        var capped = DiagnosticQuerySupport.CapText(r.Message, maxMsg, out var msgTrunc) ?? "";
                        var item = new JsonObject
                        {
                            ["entryId"] = r.EntryId,
                            ["atUtc"] = r.AtUtc.ToString("O"),
                            ["log"] = r.Log,
                            ["provider"] = r.Provider,
                            ["eventId"] = r.EventId,
                            ["level"] = r.Level,
                            ["message"] = capped,
                            ["messageTruncated"] = msgTrunc,
                        };
                        if (msgTrunc) item["truncatedFields"] = ToJsonArray(["message"]);
                        if (r.DotNet is { } dn)
                        {
                            item["dotNet"] = new JsonObject
                            {
                                ["app"] = dn.App,
                                ["appVersion"] = dn.AppVersion,
                                ["framework"] = dn.Framework,
                                ["exceptionType"] = dn.ExceptionType,
                                ["exceptionMessage"] = DiagnosticQuerySupport.CapText(dn.ExceptionMessage, 300, out _),
                                ["topFrames"] = ToJsonArray(dn.TopFrames),
                            };
                        }
                        arr.Add(item);
                    }
                    var rootObj = new JsonObject
                    {
                        ["mode"] = "entries",
                        ["entries"] = arr,
                        ["total"] = ordered.Count,
                        ["offset"] = offset,
                        ["limit"] = limit,
                        ["nextOffset"] = nextOffset,
                        ["scannedEvents"] = rawScannedCount,
                        ["matchedEvents"] = rawEvents.Count,
                        ["scanTruncated"] = scanTruncated,
                        ["scanTruncatedReason"] = scanTruncatedReason,
                        ["truncated"] = truncated,
                        ["droppedRows"] = dropped,
                    };
                    if (logsScannedArr.Count > 0) rootObj["logsScanned"] = logsScannedArr.DeepClone();
                    return rootObj;
                });
                return isPartial ? Partial(json, scanTruncatedReason) : Ok(json);
            }
            else
            {
                // mode = "groups"
                var hasProvider = groupBy.Contains("provider", StringComparer.OrdinalIgnoreCase);
                var hasEventId = groupBy.Contains("eventId", StringComparer.OrdinalIgnoreCase);
                var hasApp = groupBy.Contains("faultingApp", StringComparer.OrdinalIgnoreCase);
                var hasEx = groupBy.Contains("exceptionType", StringComparer.OrdinalIgnoreCase);
                var hasChannel = groupBy.Contains("channel", StringComparer.OrdinalIgnoreCase);

                var groups = rawEvents
                    .GroupBy(r =>
                    {
                        var splitDotNet = request.ParseExceptions && r.DotNet is not null;
                        var pKey = hasProvider ? r.Provider : "";
                        var idKey = hasEventId ? r.EventId.ToString(CultureInfo.InvariantCulture) : "";
                        var appKey = (hasApp || splitDotNet) ? (r.FaultingApp ?? "") : "";
                        var exKey = (hasEx || splitDotNet) ? (r.DotNet?.ExceptionType ?? "") : "";
                        var chKey = hasChannel ? r.Log : "";
                        return $"{pKey}\n{idKey}\n{appKey}\n{exKey}\n{chKey}";
                    }, StringComparer.OrdinalIgnoreCase)
                    .Select(g =>
                    {
                        var ordered = g.OrderByDescending(x => x.AtUtc).ToList();
                        var newest = ordered[0];
                        var oldest = ordered[^1];
                        return new
                        {
                            Logs = g.Select(x => x.Log).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList(),
                            Provider = newest.Provider,
                            EventId = newest.EventId,
                            Level = newest.Level,
                            FaultingApp = newest.FaultingApp,
                            FaultingModule = newest.FaultingModule,
                            ExceptionType = newest.DotNet?.ExceptionType,
                            Count = ordered.Count,
                            FirstUtc = oldest.AtUtc,
                            LastUtc = newest.AtUtc,
                            Sample = DiagnosticQuerySupport.CapText(newest.DotNet?.ExceptionMessage ?? newest.Message, DiagnosticQuerySupport.DefaultShortTextChars, out _),
                            SampleEntryId = newest.EntryId,
                        };
                    })
                    .OrderByDescending(g => g.Count)
                    .ThenByDescending(g => g.LastUtc)
                    .ToList();

                var levelCounts = new JsonObject
                {
                    ["critical"] = rawEvents.Count(r => r.Level == "critical"),
                    ["error"] = rawEvents.Count(r => r.Level == "error"),
                    ["warning"] = rawEvents.Count(r => r.Level == "warning"),
                    ["information"] = rawEvents.Count(r => r.Level == "information"),
                };

                var page = groups.Skip(offset).Take(limit).ToList();
                var json = DiagnosticQuerySupport.SerializePaged(page, groups.Count, offset, limit, (slice, nextOffset, truncated, dropped) =>
                {
                    var arr = new JsonArray();
                    foreach (var g in slice)
                    {
                        var item = new JsonObject
                        {
                            ["logs"] = ToJsonArray(g.Logs),
                            ["provider"] = g.Provider,
                            ["eventId"] = g.EventId,
                            ["level"] = g.Level,
                            ["faultingApp"] = g.FaultingApp,
                            ["faultingModule"] = g.FaultingModule,
                            ["exceptionType"] = g.ExceptionType,
                            ["count"] = g.Count,
                            ["firstUtc"] = g.FirstUtc.ToString("O"),
                            ["lastUtc"] = g.LastUtc.ToString("O"),
                            ["sample"] = g.Sample,
                            ["sampleEntryId"] = g.SampleEntryId,
                        };
                        arr.Add(item);
                    }
                    var rootObj = new JsonObject
                    {
                        ["mode"] = "groups",
                        ["countsByLevel"] = levelCounts.DeepClone(),
                        ["groups"] = arr,
                        ["totalGroups"] = groups.Count,
                        ["total"] = groups.Count,
                        ["offset"] = offset,
                        ["limit"] = limit,
                        ["nextOffset"] = nextOffset,
                        ["scannedEvents"] = rawScannedCount,
                        ["matchedEvents"] = rawEvents.Count,
                        ["scanTruncated"] = scanTruncated,
                        ["scanTruncatedReason"] = scanTruncatedReason,
                        ["truncated"] = truncated,
                        ["droppedRows"] = dropped,
                    };
                    if (logsScannedArr.Count > 0) rootObj["logsScanned"] = logsScannedArr.DeepClone();
                    return rootObj;
                });
                return isPartial ? Partial(json, scanTruncatedReason) : Ok(json);
            }
        }
    }

    internal static bool IsDotNetEvent(string provider, int eventId) =>
        provider.Equals(".NET Runtime", StringComparison.OrdinalIgnoreCase) && eventId is 1026 or 1025 or 1023;

    private static bool IsAppCrashEvent(string provider, int eventId) =>
        (provider.Equals("Application Error", StringComparison.OrdinalIgnoreCase) && eventId == 1000)
        || (provider.Equals("Application Hang", StringComparison.OrdinalIgnoreCase) && eventId == 1002);

    /// <summary>Parses a .NET Runtime 1026 message to extract application, framework, exception type/message, and top stack frames.</summary>
    public static ParsedDotNetEvent ParseDotNetMessage(string message)
    {
        string? app = null, version = null, framework = null, exType = null, exMsg = null;
        var frames = new List<string>();
        var lines = message.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (app is null && line.StartsWith("Application:", StringComparison.OrdinalIgnoreCase))
                app = line["Application:".Length..].Trim();
            else if (framework is null && line.StartsWith("Framework Version:", StringComparison.OrdinalIgnoreCase))
                framework = line["Framework Version:".Length..].Trim();
            else if (framework is null && line.StartsWith("CoreCLR Version:", StringComparison.OrdinalIgnoreCase))
                framework = "CoreCLR " + line["CoreCLR Version:".Length..].Trim();
            else if (exType is null && line.StartsWith("Exception Info:", StringComparison.OrdinalIgnoreCase))
            {
                var rest = line["Exception Info:".Length..].Trim();
                var colon = rest.IndexOf(':');
                if (colon > 0)
                {
                    exType = rest[..colon].Trim();
                    exMsg = rest[(colon + 1)..].Trim();
                }
                else
                {
                    exType = rest;
                }
            }
            else if (line.StartsWith("at ", StringComparison.Ordinal) && frames.Count < 5)
            {
                frames.Add(DiagnosticQuerySupport.CapText(line, 180, out _) ?? line);
            }
        }
        if (exType is null)
        {
            var m = DotNetExRegex().Match(message);
            if (m.Success)
            {
                exType = m.Groups["type"].Value.Trim();
                exMsg = m.Groups["msg"].Value.Trim();
            }
        }
        return new ParsedDotNetEvent(app, version, framework, exType, exMsg, frames);
    }

    private static (string? App, string? Module) ParseAppCrashNames(string message)
    {
        var app = AppNameRegex().Match(message) is { Success: true } am ? am.Groups[1].Value.Trim() : null;
        var mod = ModNameRegex().Match(message) is { Success: true } mm ? mm.Groups[1].Value.Trim() : null;
        return (app, mod);
    }

    // ---- Phase 2B: programs.list@1 ----

    /// <summary>This PC's processor type; tests set it.</summary>
    public System.Runtime.InteropServices.Architecture OsArchitecture { get; init; } = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture;

    /// <summary>
    /// The architecture of a program from the registry's uninstall lists. Its own name wins ("… Redistributable (x64)" is listed with the
    /// 32-bit programs because its installer is one). The 64-bit list is x64 on an x64 PC; on ARM64 it holds both, so the program's .exe
    /// (<paramref name="exeMachine"/>, the PE machine number) decides, and "64-bit" is all that can be said without one.
    /// </summary>
    public static string? ProgramArchitecture(string name, string? listedAs, int? exeMachine, bool osIsArm64)
    {
        if (name.Contains("arm64", StringComparison.OrdinalIgnoreCase)) return "arm64";
        if (name.Contains("(x64", StringComparison.OrdinalIgnoreCase) || name.EndsWith(" x64", StringComparison.OrdinalIgnoreCase)) return "x64";
        if (!osIsArm64) return listedAs;
        if (listedAs == "x86" && exeMachine is 0xAA64 or 0x8664) return exeMachine == 0xAA64 ? "arm64" : "x64"; // Edge: a 32-bit installer, an ARM64 program
        if (listedAs != "x64") return listedAs;
        return exeMachine switch { 0xAA64 => "arm64", 0x8664 => "x64", _ => "64-bit" };
    }

    private sealed record ProgramRow(string Name, string Version, string? Publisher, string? Installed, string Source, string? Architecture, bool IsFramework);

    public async Task<DiagnosticsQueryReply> ProgramsListAsync(ProgramsListRequest request, CancellationToken cancellationToken)
    {
        DateOnly? installedSince = null;
        if (!string.IsNullOrWhiteSpace(request.InstalledSince))
        {
            if (!DateOnly.TryParseExact(request.InstalledSince.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d))
                return Invalid("installedSince must be formatted as yyyy-MM-dd.");
            installedSince = d;
        }

        var sortBy = (request.SortBy ?? "name").Trim().ToLowerInvariant();
        if (sortBy is not ("name" or "installed" or "publisher"))
            return Invalid("sortBy must be 'name', 'installed', or 'publisher'.");
        var sortDir = (request.SortDir ?? "asc").Trim().ToLowerInvariant();
        if (sortDir is not ("asc" or "desc"))
            return Invalid("sortDir must be 'asc' or 'desc'.");

        var offset = Math.Max(0, request.Offset);
        var limit = request.Compact ? Math.Min(5, Math.Clamp(request.Limit, 1, 100)) : Math.Clamp(request.Limit, 1, 100);
        var includeFw = request.IncludeFrameworks ? "$true" : "$false";

        IReadOnlyList<ProgramRow>? all = null;
        if (!commands.IsScripted)
        {
            lock (_programsCacheGate)
            {
                if (_cachedPrograms is { } cached
                    && cached.IncludeFrameworks == request.IncludeFrameworks
                    && DateTimeOffset.UtcNow - cached.AtUtc < ProgramsCacheTtl)
                {
                    all = cached.Items;
                }
            }
        }

        if (all is null)
        {
            // On ARM64 Windows, x64 and ARM64 programs share one uninstall list: the program's own .exe says which it is.
            var osIsArm64 = OsArchitecture == System.Runtime.InteropServices.Architecture.Arm64;
            var script = $$"""
                $ErrorActionPreference = 'SilentlyContinue'
                $readExe = {{(osIsArm64 ? "$true" : "$false")}}
                function Get-ExeMachine([string]$icon) {
                    if (-not $readExe -or -not $icon) { return $null }
                    $p = [Environment]::ExpandEnvironmentVariables($icon).Trim()
                    $comma = $p.LastIndexOf(',')
                    if ($comma -gt 3) { $p = $p.Substring(0, $comma) }
                    $p = $p.Trim('"', ' ')
                    if (-not $p.EndsWith('.exe', [StringComparison]::OrdinalIgnoreCase) -or $p.StartsWith('\\')) { return $null }
                    try {
                        $fs = [IO.File]::Open($p, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
                        try {
                            $buf = New-Object byte[] 4096
                            $n = $fs.Read($buf, 0, $buf.Length)
                            $pe = [BitConverter]::ToInt32($buf, 60)
                            if ($pe -gt 0 -and $pe + 6 -le $n) { return [int][BitConverter]::ToUInt16($buf, $pe + 4) }
                        } finally { $fs.Dispose() }
                    } catch {}
                    return $null
                }
                $items = New-Object System.Collections.Generic.List[object]
                $regPaths = @(
                    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'; Arch = 'x64' },
                    @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; Arch = 'x86' },
                    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'; Arch = 'user' }
                )
                foreach ($rp in $regPaths) {
                    Get-ItemProperty $rp.Path -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object {
                        $d = [string]$_.InstallDate
                        $iso = if ($d -match '^(\d{4})(\d{2})(\d{2})$') { "$($Matches[1])-$($Matches[2])-$($Matches[3])" } else { $null }
                        $items.Add([pscustomobject]@{
                            name = [string]$_.DisplayName
                            version = [string]$_.DisplayVersion
                            publisher = [string]$_.Publisher
                            installed = $iso
                            source = 'registry'
                            architecture = $rp.Arch
                            exeMachine = Get-ExeMachine ([string]$_.DisplayIcon)
                            isFramework = $false
                        })
                    }
                }
                $includeFw = {{includeFw}}
                Get-AppxPackage -ErrorAction SilentlyContinue | ForEach-Object {
                    if (-not $includeFw -and $_.IsFramework) { return }
                    $items.Add([pscustomobject]@{
                        name = [string]$_.Name
                        version = [string]$_.Version
                        publisher = [string]$_.Publisher
                        installed = $null
                        source = if ($_.IsFramework) { 'appx-framework' } else { 'appx' }
                        architecture = [string]$_.Architecture
                        isFramework = [bool]$_.IsFramework
                    })
                }
                $items | ConvertTo-Json -Depth 3 -Compress
                """;

            var (doc, timedOut, error) = await RunPsJsonAsync(script, cancellationToken).ConfigureAwait(false);
            if (doc is null)
                return timedOut ? Partial("{\"programs\":[],\"truncated\":true}", error) : Failed(error ?? "Program listing failed.");

            var parsed = new List<ProgramRow>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (doc)
            {
                foreach (var el in AsArray(doc.RootElement))
                {
                    var name = (Str(el, "name") ?? "").Trim();
                    if (name.Length == 0) continue;
                    var version = (Str(el, "version") ?? "").Trim();
                    var source = (Str(el, "source") ?? "registry").Trim();
                    var isFw = Bool(el, "isFramework") ?? false;
                    if (!request.IncludeFrameworks && isFw) continue;

                    var dedupKey = $"{name}\n{version}\n{source}";
                    if (!seen.Add(dedupKey)) continue;

                    parsed.Add(new ProgramRow(
                        name,
                        version,
                        Str(el, "publisher")?.Trim(),
                        Str(el, "installed")?.Trim(),
                        source,
                        source == "registry"
                            ? ProgramArchitecture(name, Str(el, "architecture")?.Trim(), Int(el, "exeMachine"), osIsArm64)
                            : Str(el, "architecture")?.Trim(),
                        isFw));
                }
            }
            all = parsed;
            if (!commands.IsScripted && parsed.Count > 0)
            {
                lock (_programsCacheGate)
                {
                    _cachedPrograms = new CachedProgramsList(request.IncludeFrameworks, DateTimeOffset.UtcNow, parsed);
                }
            }
        }

        {
            var filtered = all.Where(p =>
            {
                if (!DiagnosticQuerySupport.MatchesFilter(p.Name, request.Name))
                    return false;
                if (!string.IsNullOrWhiteSpace(request.Publisher)
                    && (p.Publisher is null || !p.Publisher.Contains(request.Publisher.Trim(), StringComparison.OrdinalIgnoreCase)))
                    return false;
                if (installedSince is { } since)
                {
                    if (!DateOnly.TryParseExact(p.Installed, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var inst) || inst < since)
                        return false;
                }
                return true;
            });

            IEnumerable<ProgramRow> ordered = (sortBy, sortDir) switch
            {
                ("installed", "desc") => filtered.OrderByDescending(p => p.Installed ?? "", StringComparer.Ordinal).ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase),
                ("installed", _) => filtered.OrderBy(p => string.IsNullOrEmpty(p.Installed) ? "9999-99-99" : p.Installed, StringComparer.Ordinal).ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase),
                ("publisher", "desc") => filtered.OrderByDescending(p => p.Publisher ?? "", StringComparer.OrdinalIgnoreCase).ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase),
                ("publisher", _) => filtered.OrderBy(p => p.Publisher ?? "", StringComparer.OrdinalIgnoreCase).ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase),
                (_, "desc") => filtered.OrderByDescending(p => p.Name, StringComparer.OrdinalIgnoreCase),
                _ => filtered.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase),
            };

            var matchedList = ordered.ToList();
            var page = matchedList.Skip(offset).Take(limit).ToList();

            var json = DiagnosticQuerySupport.SerializePaged(page, matchedList.Count, offset, limit, (slice, nextOffset, truncated, dropped) =>
            {
                var arr = new JsonArray();
                foreach (var p in slice)
                {
                    arr.Add(new JsonObject
                    {
                        ["name"] = DiagnosticQuerySupport.CapText(p.Name, 200, out _),
                        ["version"] = DiagnosticQuerySupport.CapText(p.Version, 80, out _),
                        ["publisher"] = string.IsNullOrWhiteSpace(p.Publisher) ? null : DiagnosticQuerySupport.CapText(p.Publisher, 120, out _),
                        ["installed"] = string.IsNullOrWhiteSpace(p.Installed) ? null : p.Installed,
                        ["source"] = p.Source,
                        ["architecture"] = string.IsNullOrWhiteSpace(p.Architecture) ? null : p.Architecture,
                        ["isFramework"] = p.IsFramework ? true : null,
                    });
                }
                return new JsonObject
                {
                    ["programs"] = arr,
                    ["matched"] = matchedList.Count,
                    ["total"] = all.Count,
                    ["offset"] = offset,
                    ["limit"] = limit,
                    ["nextOffset"] = nextOffset,
                    ["truncated"] = truncated,
                    ["droppedRows"] = dropped,
                };
            });
            return Ok(json);
        }
    }

    [GeneratedRegex(@"^(?<type>[A-Za-z0-9_.]+Exception)\s*:\s*(?<msg>.+)$", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex DotNetExRegex();

    [GeneratedRegex(@"Faulting application name:\s*([^,\r\n]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AppNameRegex();

    [GeneratedRegex(@"Faulting module name:\s*([^,\r\n]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ModNameRegex();
}
