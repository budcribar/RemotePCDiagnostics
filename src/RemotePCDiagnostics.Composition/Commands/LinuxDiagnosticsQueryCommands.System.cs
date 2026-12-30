using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using static RemotePCDiagnostics.Commands.DiagnosticQuerySupport;

namespace RemotePCDiagnostics.Commands;

public sealed partial class LinuxDiagnosticsQueryCommands
{
    private static readonly Dictionary<int, string> SignalNames = new()
    {
        [4] = "SIGILL",
        [6] = "SIGABRT",
        [7] = "SIGBUS",
        [8] = "SIGFPE",
        [11] = "SIGSEGV",
        [15] = "SIGTERM",
    };

    // ---- Phase 4A: crashes.details@1 ----

    private sealed record LinuxCrashRecord(
        string CrashId,
        DateTimeOffset AtUtc,
        string App,
        string? AppPath,
        string FaultingModule,
        string ExceptionCode,
        string? ExceptionName,
        bool DumpAvailable,
        string DumpKind,
        double? DumpSizeMb);

    public async Task<DiagnosticsQueryReply> CrashesDetailsAsync(CrashesDetailsRequest request, CancellationToken cancellationToken)
    {
        var windowDays = Math.Clamp(request.WindowDays, 1, 30);
        var topN = request.Compact ? Math.Min(3, Math.Clamp(request.TopN, 1, 50)) : Math.Clamp(request.TopN, 1, 50);
        var offset = Math.Max(0, request.Offset);

        var records = new List<LinuxCrashRecord>();
        var coredump = await commands.RunAsync("coredumpctl", ["list", "--no-pager", "--json=short", "--since", $"-{windowDays} days"], QueryTimeout, cancellationToken).ConfigureAwait(false);
        if (coredump is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(coredump.StdOut))
        {
            try
            {
                using var doc = JsonDocument.Parse(coredump.StdOut);
                var idx = 0;
                foreach (var el in AsArray(doc.RootElement))
                {
                    idx++;
                    var pid = Int(el, "pid") ?? idx;
                    var usec = Long(el, "time") ?? 0;
                    var atUtc = usec > 0 ? DateTimeOffset.FromUnixTimeMilliseconds(usec / 1000) : DateTimeOffset.UtcNow;
                    var exe = MaskUserPaths(Str(el, "exe")) ?? "unknown";
                    var app = Path.GetFileName(exe);
                    var sigNum = Int(el, "sig") ?? 0;
                    var sigName = SignalNames.TryGetValue(sigNum, out var sn) ? sn : (sigNum > 0 ? $"SIG{sigNum}" : "unknown");
                    var corefile = Str(el, "corefile") ?? "none";
                    var sizeBytes = Long(el, "size");
                    var dumpAvailable = corefile.Equals("present", StringComparison.OrdinalIgnoreCase);
                    records.Add(new LinuxCrashRecord(
                        $"cd-{pid}-{usec}",
                        atUtc,
                        string.IsNullOrWhiteSpace(app) ? exe : app,
                        exe,
                        "unknown",
                        sigName,
                        sigName,
                        dumpAvailable,
                        dumpAvailable ? "coredump" : "none",
                        sizeBytes is > 0 ? Math.Round(sizeBytes.Value / (1024.0 * 1024.0), 2) : null));
                }
            }
            catch (JsonException) { }
        }
        else
        {
            // Fallback: kernel segfault lines in journalctl -k.
            var klog = await commands.RunAsync("journalctl", ["-k", "--no-pager", "-o", "json", "--since", $"-{windowDays} days", "-n", "200"], QueryTimeout, cancellationToken).ConfigureAwait(false);
            if (klog is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(klog.StdOut))
            {
                var idx = 0;
                foreach (var line in klog.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                {
                    idx++;
                    if (!line.TrimStart().StartsWith('{')) continue;
                    try
                    {
                        using var doc = JsonDocument.Parse(line);
                        var el = doc.RootElement;
                        var msg = MaskUserPaths(ExtractJournalMessage(el)) ?? "";
                        var m = LinuxSegfaultRegex().Match(msg);
                        if (!m.Success) continue;
                        records.Add(new LinuxCrashRecord(
                            $"kern-{idx}",
                            ParseJournalTimestamp(Str(el, "__REALTIME_TIMESTAMP")),
                            m.Groups["app"].Value.Trim(),
                            null,
                            m.Groups["mod"].Value.Trim(),
                            "SIGSEGV",
                            "SIGSEGV",
                            false,
                            "none",
                            null));
                    }
                    catch (JsonException) { }
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(request.CrashId) && !request.Compact)
        {
            var found = records.FirstOrDefault(r => r.CrashId.Equals(request.CrashId.Trim(), StringComparison.OrdinalIgnoreCase));
            if (found is null)
                return Ok(new JsonObject { ["crashId"] = request.CrashId.Trim(), ["found"] = false }.ToJsonString(Json));

            var detail = new JsonObject
            {
                ["crashId"] = found.CrashId,
                ["found"] = true,
                ["atUtc"] = found.AtUtc.ToString("O"),
                ["app"] = found.App,
                ["appPath"] = found.AppPath,
                ["faultingModule"] = found.FaultingModule,
                ["exceptionCode"] = found.ExceptionCode,
                ["exceptionName"] = found.ExceptionName,
                ["dumpAvailable"] = found.DumpAvailable,
                ["dumpKind"] = found.DumpKind,
                ["dumpSizeMB"] = found.DumpSizeMb,
            };
            return Ok(detail.ToJsonString(Json));
        }

        var filtered = records.Where(r =>
            (string.IsNullOrWhiteSpace(request.App) || r.App.Contains(request.App.Trim(), StringComparison.OrdinalIgnoreCase)) &&
            (string.IsNullOrWhiteSpace(request.Module) || r.FaultingModule.Contains(request.Module.Trim(), StringComparison.OrdinalIgnoreCase)) &&
            (string.IsNullOrWhiteSpace(request.ExceptionCode) || r.ExceptionCode.Equals(request.ExceptionCode.Trim(), StringComparison.OrdinalIgnoreCase)))
            .ToList();

        var groups = filtered
            .GroupBy(r => $"{r.App}\n{r.FaultingModule}\n{r.ExceptionCode}", StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var ordered = g.OrderByDescending(x => x.AtUtc).ToList();
                var newest = ordered[0];
                var oldest = ordered[^1];
                return new
                {
                    newest.App,
                    newest.FaultingModule,
                    newest.ExceptionCode,
                    newest.ExceptionName,
                    Count = ordered.Count,
                    FirstUtc = oldest.AtUtc,
                    LastUtc = newest.AtUtc,
                    CrashIds = ordered.Select(x => x.CrashId).Distinct(StringComparer.OrdinalIgnoreCase).Take(3).ToList(),
                };
            })
            .OrderByDescending(g => g.Count)
            .ThenByDescending(g => g.LastUtc)
            .ToList();

        var page = groups.Skip(offset).Take(topN).ToList();
        var json = SerializePaged(page, groups.Count, offset, topN, (slice, nextOffset, truncated, dropped) =>
        {
            var arr = new JsonArray();
            foreach (var g in slice)
            {
                arr.Add(new JsonObject
                {
                    ["app"] = g.App,
                    ["faultingModule"] = g.FaultingModule,
                    ["exceptionCode"] = g.ExceptionCode,
                    ["exceptionName"] = g.ExceptionName,
                    ["count"] = g.Count,
                    ["firstUtc"] = g.FirstUtc.ToString("O"),
                    ["lastUtc"] = g.LastUtc.ToString("O"),
                    ["crashIds"] = ToJsonArray(g.CrashIds),
                });
            }
            return new JsonObject
            {
                ["crashCount"] = filtered.Count,
                ["groups"] = arr,
                ["totalGroups"] = groups.Count,
                ["total"] = groups.Count,
                ["offset"] = offset,
                ["limit"] = topN,
                ["nextOffset"] = nextOffset,
                ["truncated"] = truncated,
                ["droppedRows"] = dropped,
            };
        });
        return Ok(json);
    }

    // ---- Phase 4B: packages.list@1 ----

    public async Task<DiagnosticsQueryReply> PackagesListAsync(PackagesListRequest request, CancellationToken cancellationToken)
    {
        var includes = (request.Include is { Count: > 0 } ? request.Include : ["packages"])
            .Select(s => s.Trim())
            .Where(s => s.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (request.Compact)
        {
            includes.Remove("deploymentLog");
            includes.Remove("inUse");
        }

        var windowDays = Math.Clamp(request.WindowDays, 1, 30);
        var offset = Math.Max(0, request.Offset);
        var limit = request.Compact ? Math.Min(5, Math.Clamp(request.Limit, 1, 100)) : Math.Clamp(request.Limit, 1, 100);

        var allPkgs = new List<JsonObject>();

        var flatpak = await commands.RunAsync("flatpak", ["list", "--columns=application,name,version,origin,ref,installation"], TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
        if (flatpak is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(flatpak.StdOut))
        {
            foreach (var line in flatpak.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                var cols = line.Split('\t');
                if (cols.Length < 1) continue;
                var appId = cols[0].Trim();
                var disp = cols.Length > 1 && !string.IsNullOrWhiteSpace(cols[1]) ? cols[1].Trim() : appId;
                var version = cols.Length > 2 ? cols[2].Trim() : "";
                var origin = cols.Length > 3 ? cols[3].Trim() : null;
                var refStr = cols.Length > 4 ? cols[4].Trim() : "";
                var installScope = cols.Length > 5 ? cols[5].Trim() : "system";
                var isFw = refStr.StartsWith("runtime/", StringComparison.OrdinalIgnoreCase);
                if (!request.IncludeFrameworks && isFw) continue;
                if (!MatchesFilter(appId, request.NameFilter) && !MatchesFilter(disp, request.NameFilter)) continue;

                allPkgs.Add(new JsonObject
                {
                    ["name"] = appId,
                    ["displayName"] = disp,
                    ["packageFullName"] = string.IsNullOrWhiteSpace(refStr) ? appId : refStr,
                    ["version"] = version,
                    ["publisher"] = origin,
                    ["source"] = "flatpak",
                    ["scope"] = installScope,
                    ["isFramework"] = isFw,
                });
            }
        }

        var snap = await commands.RunAsync("snap", ["list"], TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
        if (snap is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(snap.StdOut))
        {
            foreach (var line in snap.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).Skip(1))
            {
                var cols = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (cols.Length < 4) continue;
                var name = cols[0];
                var version = cols[1];
                var publisher = cols.Length > 4 ? cols[4] : null;
                var notes = cols.Length > 5 ? cols[5] : "";
                var isFw = notes.Contains("base", StringComparison.OrdinalIgnoreCase) || name.StartsWith("core", StringComparison.OrdinalIgnoreCase);
                if (!request.IncludeFrameworks && isFw) continue;
                if (!MatchesFilter(name, request.NameFilter)) continue;

                allPkgs.Add(new JsonObject
                {
                    ["name"] = name,
                    ["displayName"] = name,
                    ["packageFullName"] = $"{name}@{version}",
                    ["version"] = version,
                    ["publisher"] = publisher,
                    ["source"] = "snap",
                    ["isFramework"] = isFw,
                });
            }
        }

        var depArr = new JsonArray();
        if (includes.Contains("deploymentLog"))
        {
            var jlog = await commands.RunAsync("journalctl", ["--no-pager", "-u", "snapd", "-u", "flatpak-system-helper", "--since", $"-{windowDays} days", "-p", request.ErrorCodeOnly ? "0..3" : "0..6", "-n", limit.ToString(CultureInfo.InvariantCulture), "-o", "short-iso"], TimeSpan.FromSeconds(8), cancellationToken).ConfigureAwait(false);
            if (jlog is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(jlog.StdOut))
            {
                foreach (var line in jlog.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).Take(limit))
                {
                    depArr.Add(new JsonObject { ["resultText"] = CapText(MaskUserPaths(line), 300, out _) });
                }
            }
        }

        var ordered = allPkgs.OrderBy(p => p["name"]?.GetValue<string>() ?? "", StringComparer.OrdinalIgnoreCase).ToList();
        var page = ordered.Skip(offset).Take(limit).ToList();

        var json = SerializePaged(page, ordered.Count, offset, limit, (slice, nextOffset, truncated, dropped) =>
        {
            var arr = new JsonArray();
            foreach (var p in slice) arr.Add(p.DeepClone());
            var obj = new JsonObject
            {
                ["packages"] = arr,
                ["total"] = ordered.Count,
                ["offset"] = offset,
                ["limit"] = limit,
                ["nextOffset"] = nextOffset,
                ["truncated"] = truncated,
                ["droppedRows"] = dropped,
            };
            if (includes.Contains("deploymentLog")) obj["deploymentLog"] = depArr.DeepClone();
            if (includes.Contains("inUse")) obj["inUse"] = new JsonArray();
            return obj;
        });
        return Ok(json);
    }

    // ---- Phase 4C: updates.log@1 ----

    public async Task<DiagnosticsQueryReply> UpdatesLogAsync(UpdatesLogRequest request, CancellationToken cancellationToken)
    {
        var sources = (request.Sources is { Count: > 0 } ? request.Sources : ["apt", "dpkg"])
            .Select(s => s.Trim().ToLowerInvariant())
            .Where(s => s.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var src in sources)
        {
            if (src is not ("apt" or "dpkg" or "dnf" or "journal"))
                return Invalid($"Unknown update source '{src}'. Allowed: apt, dpkg, dnf, journal.");
        }

        var mode = (request.Mode ?? "summary").Trim().ToLowerInvariant();
        if (mode is not ("summary" or "entries"))
            return Invalid("mode must be 'summary' or 'entries'.");
        if (request.Compact) mode = "summary";

        var minLevel = (request.MinLevel ?? "error").Trim().ToLowerInvariant();
        if (minLevel is not ("error" or "warning" or "info"))
            return Invalid("minLevel must be 'error', 'warning', or 'info'.");

        var windowDays = Math.Clamp(request.WindowDays, 1, 30);
        var maxLines = Math.Clamp(request.MaxLines, 1, 100);
        var offset = Math.Max(0, request.Offset);
        var cutoff = DateTimeOffset.UtcNow.AddDays(-windowDays);
        var updateFilter = string.IsNullOrWhiteSpace(request.UpdateId) ? null : request.UpdateId.Trim();

        var pendingRestart = File.Exists(_paths.RebootRequiredFile);
        var pendingReasons = new List<string>();
        if (pendingRestart)
        {
            pendingReasons.Add("reboot-required");
            if (File.Exists(_paths.RebootRequiredPkgsFile))
            {
                try
                {
                    foreach (var pkg in File.ReadAllLines(_paths.RebootRequiredPkgsFile).Where(l => !string.IsNullOrWhiteSpace(l)).Take(10))
                        pendingReasons.Add(pkg.Trim());
                }
                catch { }
            }
        }

        var entries = new List<(DateTimeOffset AtUtc, string Source, string Level, string? UpdateId, string? Code, string Text)>();
        var scanTruncated = false;

        if (sources.Contains("apt") && File.Exists(_paths.AptHistoryLog))
            ReadAptHistoryLog(_paths.AptHistoryLog, cutoff, entries, ref scanTruncated);

        if (sources.Contains("dpkg") && File.Exists(_paths.DpkgLog))
            ReadDpkgLog(_paths.DpkgLog, cutoff, entries, ref scanTruncated);

        if (sources.Contains("journal"))
        {
            var jlog = await commands.RunAsync("journalctl", ["--no-pager", "-u", "unattended-upgrades", "-u", "packagekit", "--since", $"-{windowDays} days", "-p", "0..4", "-n", "100", "-o", "json"], TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
            if (jlog is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(jlog.StdOut))
            {
                foreach (var line in jlog.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                {
                    if (!line.TrimStart().StartsWith('{')) continue;
                    try
                    {
                        using var doc = JsonDocument.Parse(line);
                        var el = doc.RootElement;
                        var prio = Int(el, "PRIORITY") ?? 6;
                        var lv = prio <= 3 ? "error" : prio == 4 ? "warning" : "info";
                        var msg = MaskUserPaths(ExtractJournalMessage(el)) ?? "";
                        entries.Add((ParseJournalTimestamp(Str(el, "__REALTIME_TIMESTAMP")), "journal", lv, null, null, msg));
                    }
                    catch (JsonException) { }
                }
            }
        }

        static int LevelRank(string lv) => lv switch { "error" => 2, "warning" => 1, _ => 0 };
        var minRank = LevelRank(minLevel);
        var filtered = entries
            .Where(e => LevelRank(e.Level) >= minRank
                && (updateFilter is null || (e.UpdateId is not null && e.UpdateId.Contains(updateFilter, StringComparison.OrdinalIgnoreCase))
                    || e.Text.Contains(updateFilter, StringComparison.OrdinalIgnoreCase)))
            .OrderByDescending(e => e.AtUtc)
            .ToList();

        var failuresByUpdate = new JsonArray();
        foreach (var g in filtered.Where(e => !string.IsNullOrWhiteSpace(e.UpdateId)).GroupBy(e => e.UpdateId!, StringComparer.OrdinalIgnoreCase).OrderByDescending(g => g.Count()).Take(20))
        {
            var newest = g.First();
            failuresByUpdate.Add(new JsonObject
            {
                ["updateId"] = g.Key,
                ["count"] = g.Count(),
                ["lastUtc"] = newest.AtUtc.ToString("O"),
                ["lastError"] = newest.Code,
                ["lastErrorText"] = CapText(newest.Text, 200, out _),
            });
        }

        var summaryObj = new JsonObject
        {
            ["pendingRestart"] = pendingRestart,
            ["pendingRestartReasons"] = ToJsonArray(pendingReasons),
            ["failuresByUpdate"] = failuresByUpdate,
            ["failuresBySource"] = new JsonObject
            {
                ["apt"] = filtered.Count(e => e.Source == "apt"),
                ["dpkg"] = filtered.Count(e => e.Source == "dpkg"),
                ["dnf"] = filtered.Count(e => e.Source == "dnf"),
                ["journal"] = filtered.Count(e => e.Source == "journal"),
            },
            ["scanTruncated"] = scanTruncated,
        };

        if (mode == "summary")
        {
            return Ok(new JsonObject
            {
                ["mode"] = "summary",
                ["summary"] = summaryObj,
                ["total"] = filtered.Count,
                ["truncated"] = false,
                ["droppedRows"] = 0,
            }.ToJsonString(Json));
        }

        var page = filtered.Skip(offset).Take(maxLines).ToList();
        var json = SerializePaged(page, filtered.Count, offset, maxLines, (slice, nextOffset, truncated, dropped) =>
        {
            var arr = new JsonArray();
            foreach (var e in slice)
            {
                arr.Add(new JsonObject
                {
                    ["atUtc"] = e.AtUtc.ToString("O"),
                    ["source"] = e.Source,
                    ["level"] = e.Level,
                    ["updateId"] = e.UpdateId,
                    ["code"] = e.Code,
                    ["text"] = CapText(e.Text, 300, out _),
                });
            }
            return new JsonObject
            {
                ["mode"] = "entries",
                ["summary"] = summaryObj.DeepClone(),
                ["entries"] = arr,
                ["total"] = filtered.Count,
                ["offset"] = offset,
                ["limit"] = maxLines,
                ["nextOffset"] = nextOffset,
                ["truncated"] = truncated,
                ["droppedRows"] = dropped,
            };
        });
        return Ok(json);
    }

    private static void ReadAptHistoryLog(string path, DateTimeOffset cutoff,
        List<(DateTimeOffset AtUtc, string Source, string Level, string? UpdateId, string? Code, string Text)> target, ref bool scanTruncated)
    {
        try
        {
            var (lines, trunc) = ReadTailLines(path, 1500 * 1024);
            if (trunc) scanTruncated = true;
            var currentAt = DateTimeOffset.UtcNow;
            string? currentPkg = null;
            foreach (var (_, raw) in lines)
            {
                if (raw.StartsWith("Start-Date:", StringComparison.OrdinalIgnoreCase))
                {
                    var dtStr = raw["Start-Date:".Length..].Trim().Replace("  ", " ");
                    if (DateTime.TryParseExact(dtStr, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var dt))
                        currentAt = new DateTimeOffset(dt).ToUniversalTime();
                    currentPkg = null;
                }
                else if (raw.StartsWith("Upgrade:", StringComparison.OrdinalIgnoreCase) || raw.StartsWith("Install:", StringComparison.OrdinalIgnoreCase))
                {
                    var firstPkg = raw[(raw.IndexOf(':') + 1)..].Trim().Split(' ', ':')[0];
                    if (!string.IsNullOrWhiteSpace(firstPkg)) currentPkg = firstPkg;
                }
                else if (raw.StartsWith("Error:", StringComparison.OrdinalIgnoreCase))
                {
                    if (currentAt < cutoff) continue;
                    var masked = MaskUserPaths(raw) ?? raw;
                    target.Add((currentAt, "apt", "error", currentPkg, null, masked));
                }
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { }
    }

    private static void ReadDpkgLog(string path, DateTimeOffset cutoff,
        List<(DateTimeOffset AtUtc, string Source, string Level, string? UpdateId, string? Code, string Text)> target, ref bool scanTruncated)
    {
        try
        {
            var (lines, trunc) = ReadTailLines(path, 1500 * 1024);
            if (trunc) scanTruncated = true;
            foreach (var (_, raw) in lines)
            {
                var isErr = raw.Contains(" half-configured ", StringComparison.OrdinalIgnoreCase)
                    || raw.Contains(" half-installed ", StringComparison.OrdinalIgnoreCase)
                    || raw.Contains(" error ", StringComparison.OrdinalIgnoreCase);
                if (!isErr) continue;
                var atUtc = DateTimeOffset.UtcNow;
                if (raw.Length >= 19 && DateTime.TryParseExact(raw[..19], "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var dt))
                {
                    atUtc = new DateTimeOffset(dt).ToUniversalTime();
                    if (atUtc < cutoff) continue;
                }
                var parts = raw.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                var pkg = parts.Length >= 5 ? parts[4].Split(':')[0] : null;
                target.Add((atUtc, "dpkg", "error", pkg, null, MaskUserPaths(raw) ?? raw));
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { }
    }

    // ---- Phase 4D: reliability.history@1 ----

    public async Task<DiagnosticsQueryReply> ReliabilityHistoryAsync(ReliabilityHistoryRequest request, CancellationToken cancellationToken)
    {
        var days = Math.Clamp(request.Days, 1, 30);
        var mode = (request.Mode ?? "daily").Trim().ToLowerInvariant();
        if (mode is not ("daily" or "events"))
            return Invalid("mode must be 'daily' or 'events'.");
        if (request.Compact) mode = "daily";

        var offset = Math.Max(0, request.Offset);
        var limit = Math.Clamp(request.Limit, 1, 200);
        var typesFilter = request.Types is { Count: > 0 }
            ? request.Types.Select(t => t.Trim()).Where(t => t.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : null;

        var events = new List<(DateTimeOffset AtUtc, string Type, string Source, string Product, string Summary)>();

        var coredump = await commands.RunAsync("coredumpctl", ["list", "--no-pager", "--json=short", "--since", $"-{days} days"], TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
        var available = false;
        if (coredump is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(coredump.StdOut))
        {
            available = true;
            try
            {
                using var doc = JsonDocument.Parse(coredump.StdOut);
                foreach (var el in AsArray(doc.RootElement))
                {
                    var usec = Long(el, "time") ?? 0;
                    var atUtc = usec > 0 ? DateTimeOffset.FromUnixTimeMilliseconds(usec / 1000) : DateTimeOffset.UtcNow;
                    var exe = MaskUserPaths(Str(el, "exe")) ?? "unknown";
                    var app = Path.GetFileName(exe);
                    var sig = Int(el, "sig") ?? 0;
                    var sigName = SignalNames.TryGetValue(sig, out var sn) ? sn : $"SIG{sig}";
                    events.Add((atUtc, "appFailure", "systemd-coredump", app, $"{app} crashed with {sigName}"));
                }
            }
            catch (JsonException) { }
        }

        var jlog = await commands.RunAsync("journalctl", ["--no-pager", "-o", "json", "--since", $"-{days} days", "-p", "0..2", "-n", "150"], TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
        if (jlog is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(jlog.StdOut))
        {
            available = true;
            foreach (var line in jlog.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                if (!line.TrimStart().StartsWith('{')) continue;
                try
                {
                    using var doc = JsonDocument.Parse(line);
                    var el = doc.RootElement;
                    var unit = Str(el, "_SYSTEMD_UNIT") ?? Str(el, "SYSLOG_IDENTIFIER") ?? "kernel";
                    var msg = MaskUserPaths(ExtractJournalMessage(el)) ?? "";
                    events.Add((ParseJournalTimestamp(Str(el, "__REALTIME_TIMESTAMP")), "systemFailure", unit, unit, msg));
                }
                catch (JsonException) { }
            }
        }

        var filtered = events.Where(e =>
            (typesFilter is null || typesFilter.Contains(e.Type)) &&
            (string.IsNullOrWhiteSpace(request.App)
                || e.Product.Contains(request.App.Trim(), StringComparison.OrdinalIgnoreCase)
                || e.Summary.Contains(request.App.Trim(), StringComparison.OrdinalIgnoreCase)))
            .ToList();

        var daily = new JsonArray();
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        for (var d = days - 1; d >= 0; d--)
        {
            var dateKey = today.AddDays(-d).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            var dayEvents = filtered.Where(e => e.AtUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) == dateKey).ToList();
            daily.Add(new JsonObject
            {
                ["date"] = dateKey,
                ["stabilityIndex"] = null,
                ["appFailures"] = dayEvents.Count(e => e.Type == "appFailure"),
                ["systemFailures"] = dayEvents.Count(e => e.Type == "systemFailure"),
                ["miscFailures"] = dayEvents.Count(e => e.Type == "miscFailure"),
                ["installs"] = dayEvents.Count(e => e.Type is "appInstall" or "driverInstall" or "osUpdate"),
                ["warnings"] = dayEvents.Count(e => e.Type == "warning"),
            });
        }

        if (mode == "daily")
        {
            return Ok(new JsonObject
            {
                ["available"] = available,
                ["reason"] = available ? null : "Neither systemd-coredump nor journalctl critical logs were available.",
                ["mode"] = "daily",
                ["daily"] = daily,
                ["total"] = filtered.Count,
                ["truncated"] = false,
                ["droppedRows"] = 0,
            }.ToJsonString(Json));
        }

        var ordered = filtered.OrderByDescending(e => e.AtUtc).ToList();
        var page = ordered.Skip(offset).Take(limit).ToList();
        var json = SerializePaged(page, ordered.Count, offset, limit, (slice, nextOffset, truncated, dropped) =>
        {
            var arr = new JsonArray();
            foreach (var e in slice)
            {
                arr.Add(new JsonObject
                {
                    ["atUtc"] = e.AtUtc.ToString("O"),
                    ["type"] = e.Type,
                    ["source"] = e.Source,
                    ["product"] = e.Product,
                    ["summary"] = CapText(e.Summary, 200, out _),
                });
            }
            return new JsonObject
            {
                ["available"] = available,
                ["mode"] = "events",
                ["daily"] = daily.DeepClone(),
                ["events"] = arr,
                ["total"] = ordered.Count,
                ["offset"] = offset,
                ["limit"] = limit,
                ["nextOffset"] = nextOffset,
                ["truncated"] = truncated,
                ["droppedRows"] = dropped,
            };
        });
        return Ok(json);
    }

    // ---- Phase 4E: startup.list@1 ----

    public async Task<DiagnosticsQueryReply> StartupListAsync(StartupListRequest request, CancellationToken cancellationToken)
    {
        var validKinds = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "run", "startupFolder", "scheduledTask", "autoService", "packagedStartupTask" };
        var kinds = request.Kinds is { Count: > 0 }
            ? request.Kinds.Select(k => k.Trim()).Where(k => k.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : validKinds;
        foreach (var k in kinds)
        {
            if (!validKinds.Contains(k))
                return Invalid($"Unknown startup kind '{k}'. Allowed: {string.Join(", ", validKinds)}.");
        }

        var offset = Math.Max(0, request.Offset);
        var limit = request.Compact ? Math.Min(5, Math.Clamp(request.Limit, 1, 200)) : Math.Clamp(request.Limit, 1, 200);

        var matched = new List<JsonObject>();
        var countsByKind = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        void TryAdd(string name, string kind, bool enabled, string? command, string trigger)
        {
            if (!kinds.Contains(kind)) return;
            if (request.EnabledOnly && !enabled) return;
            if (!MatchesFilter(name, request.Name)) return;
            countsByKind[kind] = countsByKind.GetValueOrDefault(kind) + 1;
            matched.Add(new JsonObject
            {
                ["name"] = CapText(name, 200, out _),
                ["kind"] = kind,
                ["enabled"] = enabled,
                ["command"] = RedactCommandLine(command),
                ["trigger"] = trigger,
            });
        }

        if (kinds.Contains("autoService"))
        {
            var stateArg = request.EnabledOnly ? "--state=enabled" : "--all";
            var svcs = await commands.RunAsync("systemctl", ["list-unit-files", "--type=service", stateArg, "--no-pager", "--no-legend"], TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
            if (svcs is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(svcs.StdOut))
            {
                foreach (var line in svcs.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).Take(150))
                {
                    var cols = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (cols.Length < 2) continue;
                    var enabled = cols[1].Equals("enabled", StringComparison.OrdinalIgnoreCase)
                        || cols[1].Equals("static", StringComparison.OrdinalIgnoreCase);
                    TryAdd(cols[0], "autoService", enabled, null, "boot");
                }
            }
        }

        if (kinds.Contains("scheduledTask"))
        {
            var timers = await commands.RunAsync("systemctl", ["list-timers", "--all", "--no-pager", "--no-legend"], TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
            if (timers is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(timers.StdOut))
            {
                foreach (var line in timers.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).Take(120))
                {
                    var m = TimerUnitRegex().Match(line);
                    if (!m.Success) continue;
                    TryAdd(m.Groups["unit"].Value, "scheduledTask", true, m.Groups["activates"].Success ? m.Groups["activates"].Value : null, "timer");
                }
            }
        }

        if (kinds.Contains("startupFolder") && Directory.Exists(_paths.SystemAutostartDir))
        {
            try
            {
                foreach (var file in Directory.EnumerateFiles(_paths.SystemAutostartDir, "*.desktop").Take(100))
                {
                    var text = File.ReadAllText(file);
                    var hidden = text.Contains("Hidden=true", StringComparison.OrdinalIgnoreCase)
                        || text.Contains("X-GNOME-Autostart-enabled=false", StringComparison.OrdinalIgnoreCase);
                    var exec = DesktopExecRegex().Match(text) is { Success: true } em ? em.Groups[1].Value.Trim() : file;
                    TryAdd(Path.GetFileNameWithoutExtension(file), "startupFolder", !hidden, exec, "logon");
                }
            }
            catch { }
        }

        var page = matched.Skip(offset).Take(limit).ToList();
        var countsObj = new JsonObject();
        foreach (var kv in countsByKind) countsObj[kv.Key] = kv.Value;

        var json = SerializePaged(page, matched.Count, offset, limit, (slice, nextOffset, truncated, dropped) =>
        {
            var arr = new JsonArray();
            foreach (var item in slice) arr.Add(item.DeepClone());
            return new JsonObject
            {
                ["countsByKind"] = countsObj.DeepClone(),
                ["items"] = arr,
                ["total"] = matched.Count,
                ["offset"] = offset,
                ["limit"] = limit,
                ["nextOffset"] = nextOffset,
                ["truncated"] = truncated,
                ["droppedRows"] = dropped,
            };
        });
        return Ok(json);
    }

    // ---- Phase 4F: power.requests@1 ----

    public async Task<DiagnosticsQueryReply> PowerRequestsAsync(PowerRequestsRequest request, CancellationToken cancellationToken)
    {
        var validTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "display", "system", "awaymode", "execution" };
        var wantedTypes = request.Types is { Count: > 0 }
            ? request.Types.Select(t => t.Trim()).Where(t => t.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : validTypes;
        foreach (var t in wantedTypes)
        {
            if (!validTypes.Contains(t))
                return Invalid($"Unknown power request type '{t}'. Allowed: display, system, awaymode, execution.");
        }

        var res = await commands.RunAsync("systemd-inhibit", ["--list", "--json=short", "--no-pager"], TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
        if (res is null)
            return Failed("systemd-inhibit timed out.");
        if (res.ExitCode != 0 && string.IsNullOrWhiteSpace(res.StdOut))
            return Failed(FirstLine(res.StdErr) ?? $"systemd-inhibit exited with {res.ExitCode}.");

        var arr = new JsonArray();
        var stdout = (res.StdOut ?? "").Trim();
        if (stdout.StartsWith('[') || stdout.StartsWith('{'))
        {
            try
            {
                using var doc = JsonDocument.Parse(stdout);
                foreach (var el in AsArray(doc.RootElement))
                {
                    var what = Str(el, "what") ?? "";
                    var mappedType = MapInhibitorType(what);
                    if (!wantedTypes.Contains(mappedType)) continue;
                    var who = Str(el, "who") ?? Str(el, "comm") ?? "unknown";
                    var pid = Int(el, "pid");
                    var why = Str(el, "why");
                    var item = new JsonObject
                    {
                        ["type"] = mappedType,
                        ["process"] = MaskUserPaths(who),
                        ["pid"] = pid,
                        ["what"] = what,
                        ["reason"] = CapText(MaskUserPaths(why), 200, out _),
                    };
                    arr.Add(item);
                }
            }
            catch (JsonException) { }
        }

        return Ok(new JsonObject
        {
            ["requests"] = arr,
            ["total"] = arr.Count,
            ["truncated"] = false,
        }.ToJsonString(Json));
    }

    private static string MapInhibitorType(string what)
    {
        if (what.Contains("idle", StringComparison.OrdinalIgnoreCase)) return "display";
        if (what.Contains("sleep", StringComparison.OrdinalIgnoreCase) || what.Contains("lid", StringComparison.OrdinalIgnoreCase)) return "system";
        return "execution";
    }

    [GeneratedRegex(@"(?<unit>\S+\.timer)\s+(?<activates>\S+\.service)?", RegexOptions.CultureInvariant)]
    private static partial Regex TimerUnitRegex();

    [GeneratedRegex(@"^Exec=(.+)$", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex DesktopExecRegex();
}
