using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using RemotePCDiagnostics.Core.Areas;
using static RemotePCDiagnostics.Commands.DiagnosticQuerySupport;

namespace RemotePCDiagnostics.Commands;

/// <summary>Filesystem paths inspected by <see cref="LinuxDiagnosticsQueryCommands"/> (overridable in unit tests).</summary>
public sealed record LinuxDiagnosticPaths(
    string RebootRequiredFile = "/var/run/reboot-required",
    string RebootRequiredPkgsFile = "/var/run/reboot-required.pkgs",
    string AptHistoryLog = "/var/log/apt/history.log",
    string DpkgLog = "/var/log/dpkg.log",
    string SystemAutostartDir = "/etc/xdg/autostart");

/// <summary>
/// Linux implementation of AT-19 focused read-only diagnostic query commands (<see cref="IDiagnosticsQueryCommands"/>).
/// Uses read-only Linux utilities (<c>journalctl</c>, <c>dpkg-query</c>/<c>rpm</c>/<c>pacman</c>, <c>lspci</c>/<c>modinfo</c>,
/// <c>ps</c>/<c>free</c>, <c>coredumpctl</c>, <c>flatpak</c>/<c>snap</c>, <c>systemctl</c>, <c>systemd-inhibit</c>) via
/// <see cref="SystemCommandRunner"/> and tail-bounded log reads. Never mutates system state.
/// </summary>
public sealed partial class LinuxDiagnosticsQueryCommands(SystemCommandRunner commands, LinuxDiagnosticPaths? paths = null)
    : IDiagnosticsQueryCommands
{
    private static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(18);
    private readonly LinuxDiagnosticPaths _paths = paths ?? new LinuxDiagnosticPaths();

    private const int MaxJournalEntries = 300;

    private static readonly Dictionary<string, int> LevelNameToMaxPriority = new(StringComparer.OrdinalIgnoreCase)
    {
        ["critical"] = 2,
        ["error"] = 3,
        ["warning"] = 4,
        ["information"] = 6,
    };

    private static readonly string[] ValidGroupBy = ["provider", "eventId", "faultingApp", "exceptionType", "channel"];

    private static readonly HashSet<string> ValidDriverIncludes = new(StringComparer.OrdinalIgnoreCase)
    {
        "installed", "problem", "metadata", "events", "installLog", "catalog", "driverStore", "installRecords",
    };

    private sealed record LinuxEventRow(
        string EntryId,
        DateTimeOffset AtUtc,
        string Channel,
        string Provider,
        int EventId,
        string Level,
        string Message,
        string? FaultingApp,
        string? FaultingModule,
        string? ExceptionType);

    public async Task<DiagnosticsQueryReply> RpcdLogsAsync(RpcdLogsRequest request, CancellationToken cancellationToken)
    {
        var paths = RpcdLogPaths.Default();
        var wantsAgent = request.Log?.Trim().ToLowerInvariant() is "agent" or "both";
        // A simulated PC's Agent writes a log file. The real one is a systemd service and writes the same lines to the journal.
        if (!wantsAgent || File.Exists(paths.AgentLog)) return RpcdLogReader.Read(request, paths);
        List<string> args = ["--no-pager", "-q", "-u", RemotePCDiagnostics.Agent.Core.LinuxDesktop.ServiceName, "-n", "5000", "-o", "cat"];
        if (request.SinceMinutes is > 0 and var minutes) args.AddRange(["--since", $"-{minutes} min"]);
        var journal = await commands.RunAsync("journalctl", args, QueryTimeout, cancellationToken).ConfigureAwait(false);
        var lines = journal is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(journal.StdOut)
            ? journal.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            : null;
        return RpcdLogReader.Read(request, paths, agentJournal: lines);
    }

    // ---- Phase 2A: events.breakdown@1 ----

    public async Task<DiagnosticsQueryReply> EventsBreakdownAsync(EventsBreakdownRequest request, CancellationToken cancellationToken)
    {
        var requestedLogs = request.Logs is { Count: > 0 } ? request.Logs : ["system"];
        var channels = new List<string>();
        foreach (var log in requestedLogs)
        {
            var trimmed = log?.Trim() ?? "";
            if (trimmed.Length == 0 || !SafeUnitRegex().IsMatch(trimmed))
                return Invalid($"Unknown or disallowed event log/unit '{log}'. Allowed: system, kernel, user, or a valid systemd unit name.");
            if (!channels.Contains(trimmed, StringComparer.OrdinalIgnoreCase))
                channels.Add(trimmed);
        }

        var mode = string.IsNullOrWhiteSpace(request.Mode) ? "groups" : request.Mode.Trim().ToLowerInvariant();
        if (mode is not ("groups" or "entries"))
            return Invalid("mode must be 'groups' or 'entries'.");

        var levelNames = request.Levels is { Count: > 0 } ? request.Levels : ["critical", "error"];
        var wantedLevels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var maxPriority = 0;
        foreach (var lv in levelNames)
        {
            if (string.IsNullOrWhiteSpace(lv) || !LevelNameToMaxPriority.TryGetValue(lv.Trim(), out var prio))
                return Invalid($"Unknown level '{lv}'. Allowed: critical, error, warning, information.");
            wantedLevels.Add(lv.Trim().ToLowerInvariant());
            if (prio > maxPriority) maxPriority = prio;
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
        var maxMsg = Math.Clamp(request.MaxMessageChars ?? DefaultMessageChars, 80, MaxMessageChars);
        var offset = Math.Max(0, request.Offset);
        var maxLimit = mode == "entries" ? 20 : 100;
        var limit = request.Compact ? Math.Min(5, Math.Clamp(request.Limit, 1, maxLimit)) : Math.Clamp(request.Limit, 1, maxLimit);

        var rawEvents = new List<LinuxEventRow>();
        var scanTruncated = false;

        foreach (var channel in channels)
        {
            var args = new List<string>
            {
                "--no-pager",
                "-o", "json",
                "--since", $"-{windowHours} hours",
                "-p", $"0..{maxPriority}",
                "-n", (MaxJournalEntries + 1).ToString(CultureInfo.InvariantCulture),
            };
            if (channel.Equals("kernel", StringComparison.OrdinalIgnoreCase))
                args.Add("-k");
            else if (channel.Equals("user", StringComparison.OrdinalIgnoreCase))
                args.Add("--user");
            else if (!channel.Equals("system", StringComparison.OrdinalIgnoreCase) && !channel.Equals("application", StringComparison.OrdinalIgnoreCase))
            {
                args.Add("-u");
                args.Add(channel);
            }
            if (!string.IsNullOrWhiteSpace(request.Provider))
            {
                args.Add("-u");
                args.Add(request.Provider.Trim());
            }

            var res = await commands.RunAsync("journalctl", args, QueryTimeout, cancellationToken).ConfigureAwait(false);
            if (res is null)
                return Partial("{\"groups\":[],\"truncated\":true,\"scanTruncated\":true}", "journalctl did not finish within the query timeout.");
            if (res.ExitCode != 0 && string.IsNullOrWhiteSpace(res.StdOut))
                return Failed(FirstLine(res.StdErr) ?? $"journalctl exited with code {res.ExitCode}.");

            var lines = (res.StdOut ?? "").Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
            if (lines.Length > MaxJournalEntries)
            {
                scanTruncated = true;
                lines = lines[..MaxJournalEntries];
            }

            var idx = 0;
            foreach (var line in lines)
            {
                idx++;
                if (!line.TrimStart().StartsWith('{')) continue;
                try
                {
                    using var doc = JsonDocument.Parse(line);
                    var el = doc.RootElement;
                    var prio = Int(el, "PRIORITY") ?? 6;
                    var level = prio <= 2 ? "critical" : prio == 3 ? "error" : prio == 4 ? "warning" : "information";
                    if (!wantedLevels.Contains(level)) continue;

                    var provider = Str(el, "_SYSTEMD_UNIT") ?? Str(el, "SYSLOG_IDENTIFIER") ?? Str(el, "_COMM") ?? channel;
                    if (!string.IsNullOrWhiteSpace(request.Provider)
                        && !provider.Contains(request.Provider.Trim(), StringComparison.OrdinalIgnoreCase))
                        continue;

                    var msg = MaskUserPaths(ExtractJournalMessage(el)) ?? "";
                    if (!string.IsNullOrWhiteSpace(request.Text) && !msg.Contains(request.Text.Trim(), StringComparison.OrdinalIgnoreCase))
                        continue;

                    var entryId = Str(el, "__CURSOR") ?? $"{channel}:{idx}";
                    if (request.EntryIds is { Count: > 0 } && !request.EntryIds.Contains(entryId, StringComparer.OrdinalIgnoreCase))
                        continue;

                    var atUtc = ParseJournalTimestamp(Str(el, "__REALTIME_TIMESTAMP"));
                    var comm = Str(el, "_COMM");
                    string? faultingApp = null, faultingModule = null, exceptionType = null;
                    if (request.ParseExceptions)
                        (faultingApp, faultingModule, exceptionType) = ParseLinuxException(msg, comm);

                    rawEvents.Add(new LinuxEventRow(entryId, atUtc, channel, provider, 0, level, msg, faultingApp, faultingModule, exceptionType));
                }
                catch (JsonException) { }
            }
        }

        if (mode == "entries")
        {
            var ordered = rawEvents.OrderByDescending(r => r.AtUtc).ToList();
            var page = ordered.Skip(offset).Take(limit).ToList();
            var json = SerializePaged(page, ordered.Count, offset, limit, (slice, nextOffset, truncated, dropped) =>
            {
                var arr = new JsonArray();
                foreach (var r in slice)
                {
                    var capped = CapText(r.Message, maxMsg, out var msgTrunc) ?? "";
                    var item = new JsonObject
                    {
                        ["entryId"] = r.EntryId,
                        ["atUtc"] = r.AtUtc.ToString("O"),
                        ["log"] = r.Channel,
                        ["provider"] = r.Provider,
                        ["eventId"] = r.EventId,
                        ["level"] = r.Level,
                        ["message"] = capped,
                        ["messageTruncated"] = msgTrunc,
                    };
                    if (msgTrunc) item["truncatedFields"] = ToJsonArray(["message"]);
                    if (r.ExceptionType is not null || r.FaultingApp is not null)
                    {
                        item["exception"] = new JsonObject
                        {
                            ["app"] = r.FaultingApp,
                            ["module"] = r.FaultingModule,
                            ["exceptionType"] = r.ExceptionType,
                        };
                    }
                    arr.Add(item);
                }
                return new JsonObject
                {
                    ["mode"] = "entries",
                    ["entries"] = arr,
                    ["total"] = ordered.Count,
                    ["offset"] = offset,
                    ["limit"] = limit,
                    ["nextOffset"] = nextOffset,
                    ["scannedEvents"] = rawEvents.Count,
                    ["scanTruncated"] = scanTruncated,
                    ["truncated"] = truncated,
                    ["droppedRows"] = dropped,
                };
            });
            return scanTruncated ? Partial(json) : Ok(json);
        }

        var hasProvider = groupBy.Contains("provider", StringComparer.OrdinalIgnoreCase);
        var hasApp = groupBy.Contains("faultingApp", StringComparer.OrdinalIgnoreCase);
        var hasEx = groupBy.Contains("exceptionType", StringComparer.OrdinalIgnoreCase);
        var hasChannel = groupBy.Contains("channel", StringComparer.OrdinalIgnoreCase);

        var groups = rawEvents
            .GroupBy(r =>
            {
                var splitEx = request.ParseExceptions && r.ExceptionType is not null;
                var pKey = hasProvider ? r.Provider : "";
                var appKey = (hasApp || splitEx) ? (r.FaultingApp ?? "") : "";
                var exKey = (hasEx || splitEx) ? (r.ExceptionType ?? "") : "";
                var chKey = hasChannel ? r.Channel : "";
                return $"{pKey}\n{appKey}\n{exKey}\n{chKey}";
            }, StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var ordered = g.OrderByDescending(x => x.AtUtc).ToList();
                var newest = ordered[0];
                var oldest = ordered[^1];
                return new
                {
                    Logs = g.Select(x => x.Channel).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList(),
                    newest.Provider,
                    newest.EventId,
                    newest.Level,
                    newest.FaultingApp,
                    newest.FaultingModule,
                    newest.ExceptionType,
                    Count = ordered.Count,
                    FirstUtc = oldest.AtUtc,
                    LastUtc = newest.AtUtc,
                    Sample = CapText(newest.Message, DefaultShortTextChars, out _),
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

        var groupPage = groups.Skip(offset).Take(limit).ToList();
        var groupJson = SerializePaged(groupPage, groups.Count, offset, limit, (slice, nextOffset, truncated, dropped) =>
        {
            var arr = new JsonArray();
            foreach (var g in slice)
            {
                arr.Add(new JsonObject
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
                });
            }
            return new JsonObject
            {
                ["mode"] = "groups",
                ["countsByLevel"] = levelCounts.DeepClone(),
                ["groups"] = arr,
                ["totalGroups"] = groups.Count,
                ["total"] = groups.Count,
                ["offset"] = offset,
                ["limit"] = limit,
                ["nextOffset"] = nextOffset,
                ["scannedEvents"] = rawEvents.Count,
                ["scanTruncated"] = scanTruncated,
                ["truncated"] = truncated,
                ["droppedRows"] = dropped,
            };
        });
        return scanTruncated ? Partial(groupJson) : Ok(groupJson);
    }

    private static string? ExtractJournalMessage(JsonElement el)
    {
        if (!el.TryGetProperty("MESSAGE", out var msgEl)) return null;
        if (msgEl.ValueKind == JsonValueKind.String) return msgEl.GetString();
        if (msgEl.ValueKind == JsonValueKind.Array)
        {
            var bytes = new List<byte>();
            foreach (var b in msgEl.EnumerateArray())
                if (b.ValueKind == JsonValueKind.Number && b.TryGetByte(out var v)) bytes.Add(v);
            return System.Text.Encoding.UTF8.GetString(bytes.ToArray());
        }
        return null;
    }

    private static DateTimeOffset ParseJournalTimestamp(string? usecStr)
    {
        if (long.TryParse(usecStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out var usec) && usec > 0)
            return DateTimeOffset.FromUnixTimeMilliseconds(usec / 1000);
        return DateTimeOffset.UtcNow;
    }

    private static (string? App, string? Module, string? ExceptionType) ParseLinuxException(string msg, string? comm)
    {
        var seg = LinuxSegfaultRegex().Match(msg);
        if (seg.Success)
            return (seg.Groups["app"].Value.Trim(), seg.Groups["mod"].Value.Trim(), "SIGSEGV");
        var ex = GenericExceptionRegex().Match(msg);
        if (ex.Success)
            return (comm, null, ex.Groups["type"].Value.Trim());
        return (null, null, null);
    }

    // ---- Phase 2B: programs.list@1 ----

    private sealed record LinuxProgramRow(string Name, string Version, string? Publisher, string? Installed, string Source, string? Architecture, bool IsFramework);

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

        var all = new List<LinuxProgramRow>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddRow(LinuxProgramRow row)
        {
            if (!request.IncludeFrameworks && row.IsFramework) return;
            if (seen.Add($"{row.Name}\n{row.Version}\n{row.Source}"))
                all.Add(row);
        }

        // Primary native package database: dpkg (Debian/Ubuntu) -> rpm (Fedora/RHEL) -> pacman (Arch).
        var dpkg = await commands.RunAsync("dpkg-query", ["-W", "-f=${Package}\t${Version}\t${Architecture}\t${Maintainer}\t${Section}\n"], QueryTimeout, cancellationToken).ConfigureAwait(false);
        if (dpkg is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(dpkg.StdOut))
        {
            foreach (var line in dpkg.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                var parts = line.Split('\t');
                if (parts.Length < 2) continue;
                var name = parts[0].Trim();
                var version = parts[1].Trim();
                var arch = parts.Length > 2 ? parts[2].Trim() : null;
                var maint = parts.Length > 3 ? parts[3].Trim() : null;
                var section = parts.Length > 4 ? parts[4].Trim() : "";
                var isFw = section.StartsWith("libs", StringComparison.OrdinalIgnoreCase)
                    || section.StartsWith("oldlibs", StringComparison.OrdinalIgnoreCase)
                    || name.StartsWith("lib", StringComparison.OrdinalIgnoreCase);
                AddRow(new LinuxProgramRow(name, version, maint, null, "dpkg", arch, isFw));
            }
        }
        else
        {
            var rpm = await commands.RunAsync("rpm", ["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\t%{INSTALLTIME}\n"], QueryTimeout, cancellationToken).ConfigureAwait(false);
            if (rpm is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(rpm.StdOut))
            {
                foreach (var line in rpm.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                {
                    var parts = line.Split('\t');
                    if (parts.Length < 2) continue;
                    var name = parts[0].Trim();
                    string? instDate = parts.Length > 4 && long.TryParse(parts[4].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var epoch) && epoch > 0
                        ? DateTimeOffset.FromUnixTimeSeconds(epoch).UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
                        : null;
                    var isFw = name.StartsWith("lib", StringComparison.OrdinalIgnoreCase);
                    AddRow(new LinuxProgramRow(name, parts[1].Trim(), parts.Length > 3 ? parts[3].Trim() : null, instDate, "rpm", parts.Length > 2 ? parts[2].Trim() : null, isFw));
                }
            }
            else
            {
                var pacman = await commands.RunAsync("pacman", ["-Q"], QueryTimeout, cancellationToken).ConfigureAwait(false);
                if (pacman is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(pacman.StdOut))
                {
                    foreach (var line in pacman.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                    {
                        var parts = line.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries);
                        if (parts.Length < 2) continue;
                        AddRow(new LinuxProgramRow(parts[0], parts[1], null, null, "pacman", null, parts[0].StartsWith("lib", StringComparison.OrdinalIgnoreCase)));
                    }
                }
            }
        }

        // Also include Flatpak apps if installed.
        var flatpak = await commands.RunAsync("flatpak", ["list", "--columns=application,version,origin,ref"], TimeSpan.FromSeconds(8), cancellationToken).ConfigureAwait(false);
        if (flatpak is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(flatpak.StdOut))
        {
            foreach (var line in flatpak.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                var parts = line.Split('\t');
                if (parts.Length < 1) continue;
                var name = parts[0].Trim();
                var version = parts.Length > 1 ? parts[1].Trim() : "";
                var origin = parts.Length > 2 ? parts[2].Trim() : null;
                var refStr = parts.Length > 3 ? parts[3].Trim() : "";
                var isFw = refStr.StartsWith("runtime/", StringComparison.OrdinalIgnoreCase);
                AddRow(new LinuxProgramRow(name, version, origin, null, isFw ? "flatpak-runtime" : "flatpak", null, isFw));
            }
        }

        var filtered = all.Where(p =>
        {
            if (!MatchesFilter(p.Name, request.Name)) return false;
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

        IEnumerable<LinuxProgramRow> ordered = (sortBy, sortDir) switch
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

        var json = SerializePaged(page, matchedList.Count, offset, limit, (slice, nextOffset, truncated, dropped) =>
        {
            var arr = new JsonArray();
            foreach (var p in slice)
            {
                arr.Add(new JsonObject
                {
                    ["name"] = CapText(p.Name, 200, out _),
                    ["version"] = CapText(p.Version, 80, out _),
                    ["publisher"] = string.IsNullOrWhiteSpace(p.Publisher) ? null : CapText(p.Publisher, 120, out _),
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

    // ---- Phase 3A: drivers.lookup@1 ----

    private sealed record LinuxDeviceRow(string DeviceId, string Name, string? Class, string? HardwareId, string? Driver, string? Modules);

    public async Task<DiagnosticsQueryReply> DriversLookupAsync(DriversLookupRequest request, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.Name)
            && string.IsNullOrWhiteSpace(request.HardwareId)
            && string.IsNullOrWhiteSpace(request.DeviceId)
            && request.ProblemCode is null)
            return Invalid("Pass at least one of name, hardwareId, deviceId, or problemCode.");

        var includes = (request.Include is { Count: > 0 } ? request.Include : ["installed", "problem", "catalog"])
            .Select(s => s.Trim())
            .Where(s => s.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var inc in includes)
        {
            if (!ValidDriverIncludes.Contains(inc))
                return Invalid($"Unknown include value '{inc}'. Allowed: {string.Join(", ", ValidDriverIncludes)}.");
        }
        if (request.Compact)
        {
            includes.Remove("installLog");
            includes.Remove("events");
        }

        var windowDays = Math.Clamp(request.WindowDays, 1, 30);
        var maxLogLines = Math.Clamp(request.MaxLogLines, 1, 100);
        var offset = Math.Max(0, request.Offset);
        var limit = request.Compact ? Math.Min(5, Math.Clamp(request.Limit, 1, 50)) : Math.Clamp(request.Limit, 1, 50);

        var lspci = await commands.RunAsync("lspci", ["-nnk"], QueryTimeout, cancellationToken).ConfigureAwait(false);
        if (lspci is null)
            return Partial("{\"installed\":[],\"truncated\":true}", "lspci did not finish within the query timeout.");

        var devices = ParseLspciOutput(lspci.StdOut ?? "");
        var matched = new List<JsonObject>();
        var matchTokens = new List<string>();
        var modInfoCache = new Dictionary<string, (string? Version, string? Signer, string? Filename)>(StringComparer.OrdinalIgnoreCase);

        foreach (var d in devices)
        {
            var probCode = string.IsNullOrWhiteSpace(d.Driver) && !string.IsNullOrWhiteSpace(d.Modules) ? 28 : 0;
            if (!string.IsNullOrWhiteSpace(request.Name)
                && !MatchesFilter(d.Name, request.Name)
                && !MatchesFilter(d.Driver, request.Name))
                continue;
            if (!string.IsNullOrWhiteSpace(request.HardwareId)
                && (d.HardwareId is null || !d.HardwareId.Contains(request.HardwareId.Trim(), StringComparison.OrdinalIgnoreCase)))
                continue;
            if (!string.IsNullOrWhiteSpace(request.DeviceId)
                && !d.DeviceId.Equals(request.DeviceId.Trim(), StringComparison.OrdinalIgnoreCase))
                continue;
            if (request.ProblemCode is { } wantedCode && probCode != wantedCode)
                continue;

            string? version = null, signer = null, filename = null;
            if ((includes.Contains("metadata") || includes.Contains("installed")) && !string.IsNullOrWhiteSpace(d.Driver) && modInfoCache.Count < 8)
            {
                if (!modInfoCache.TryGetValue(d.Driver, out var cached))
                {
                    cached = await QueryModInfoAsync(d.Driver, cancellationToken).ConfigureAwait(false);
                    modInfoCache[d.Driver] = cached;
                }
                (version, signer, filename) = cached;
            }

            var row = new JsonObject
            {
                ["name"] = CapText(d.Name, 200, out _),
                ["deviceId"] = d.DeviceId,
                ["hardwareId"] = d.HardwareId,
                ["class"] = d.Class,
                ["provider"] = d.Driver,
                ["version"] = version,
                ["status"] = probCode == 0 ? "OK" : "NoDriver",
            };
            if (includes.Contains("problem") || probCode != 0)
            {
                row["problemCode"] = probCode;
                row["problemText"] = probCode == 0 ? "Working properly" : "No kernel driver is bound to this device.";
            }
            if (includes.Contains("metadata") || includes.Contains("installed"))
            {
                row["moduleFile"] = filename;
                row["signer"] = signer;
                row["availableModules"] = d.Modules;
            }
            matched.Add(row);
            matchTokens.Add(d.DeviceId);
            if (!string.IsNullOrWhiteSpace(d.Driver)) matchTokens.Add(d.Driver);
        }

        JsonArray? kernelEvents = null;
        if ((includes.Contains("events") || includes.Contains("installLog")) && matchTokens.Count > 0)
            kernelEvents = await QueryKernelDriverEventsAsync(matchTokens, windowDays, maxLogLines, cancellationToken).ConfigureAwait(false);

        var page = matched.Skip(offset).Take(limit).ToList();
        var json = SerializePaged(page, matched.Count, offset, limit, (slice, nextOffset, truncated, dropped) =>
        {
            var arr = new JsonArray();
            foreach (var r in slice) arr.Add(r.DeepClone());
            var root = new JsonObject
            {
                ["installed"] = arr,
                ["total"] = matched.Count,
                ["offset"] = offset,
                ["limit"] = limit,
                ["nextOffset"] = nextOffset,
                ["truncated"] = truncated,
                ["droppedRows"] = dropped,
            };
            if (includes.Contains("events") && kernelEvents is not null) root["events"] = kernelEvents.DeepClone();
            if (includes.Contains("installLog") && kernelEvents is not null)
            {
                root["installLog"] = new JsonObject
                {
                    ["source"] = "journalctl -k",
                    ["lines"] = kernelEvents.DeepClone(),
                    ["truncated"] = false,
                };
            }
            if (includes.Contains("catalog"))
            {
                root["catalog"] = new JsonObject
                {
                    ["status"] = "unavailable",
                    ["reason"] = "OEM Windows driver catalogs are not applicable on Linux.",
                };
            }
            return root;
        });
        return Ok(json);
    }

    private static List<LinuxDeviceRow> ParseLspciOutput(string output)
    {
        var list = new List<LinuxDeviceRow>();
        string? devId = null, devClass = null, name = null, hwId = null, driver = null, modules = null;

        void Flush()
        {
            if (devId is not null && name is not null)
                list.Add(new LinuxDeviceRow(devId, name, devClass, hwId, driver, modules));
            devId = devClass = name = hwId = driver = modules = null;
        }

        foreach (var raw in output.Split(['\r', '\n']))
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            if (!char.IsWhiteSpace(raw[0]))
            {
                Flush();
                var m = LspciHeaderRegex().Match(raw);
                if (m.Success)
                {
                    devId = m.Groups["slot"].Value.Trim();
                    devClass = m.Groups["cls"].Value.Trim();
                    name = m.Groups["desc"].Value.Trim();
                    hwId = m.Groups["hwid"].Success ? m.Groups["hwid"].Value.Trim() : null;
                }
            }
            else if (devId is not null)
            {
                var line = raw.Trim();
                if (line.StartsWith("Kernel driver in use:", StringComparison.OrdinalIgnoreCase))
                    driver = line["Kernel driver in use:".Length..].Trim();
                else if (line.StartsWith("Kernel modules:", StringComparison.OrdinalIgnoreCase))
                    modules = line["Kernel modules:".Length..].Trim();
            }
        }
        Flush();
        return list;
    }

    private async Task<(string? Version, string? Signer, string? Filename)> QueryModInfoAsync(string module, CancellationToken ct)
    {
        var res = await commands.RunAsync("modinfo", [module], TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        if (res is not { ExitCode: 0 } || string.IsNullOrWhiteSpace(res.StdOut))
            return (null, null, null);
        string? version = null, signer = null, filename = null;
        foreach (var line in res.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var colon = line.IndexOf(':');
            if (colon <= 0) continue;
            var key = line[..colon].Trim();
            var val = line[(colon + 1)..].Trim();
            if (key.Equals("version", StringComparison.OrdinalIgnoreCase) && version is null) version = val;
            else if (key.Equals("srcversion", StringComparison.OrdinalIgnoreCase) && version is null) version = val;
            else if (key.Equals("signer", StringComparison.OrdinalIgnoreCase)) signer = val;
            else if (key.Equals("filename", StringComparison.OrdinalIgnoreCase)) filename = val;
        }
        return (version, signer, filename);
    }

    private async Task<JsonArray> QueryKernelDriverEventsAsync(IReadOnlyList<string> tokens, int windowDays, int maxLines, CancellationToken ct)
    {
        var res = await commands.RunAsync("journalctl", ["-k", "--no-pager", "-o", "short-iso", "--since", $"-{windowDays} days", "-n", "200"], TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
        var arr = new JsonArray();
        if (res is not { ExitCode: 0 } || string.IsNullOrWhiteSpace(res.StdOut))
            return arr;
        foreach (var line in res.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var masked = MaskUserPaths(line) ?? line;
            if (!tokens.Any(t => masked.Contains(t, StringComparison.OrdinalIgnoreCase)))
                continue;
            arr.Add(new JsonObject { ["text"] = CapText(masked, 300, out _) });
            if (arr.Count >= maxLines) break;
        }
        return arr;
    }

    // ---- Phase 3B: processes.memory@1 ----

    public Task<DiagnosticsQueryReply> ProcessesMemoryAsync(ProcessesMemoryRequest request, CancellationToken cancellationToken) =>
        ExecuteProcessMemoryAsync(request, CaptureProcessSnapshotAsync, cancellationToken);

    private async Task<(DateTimeOffset AtUtc, JsonObject Totals, List<ProcessMemorySample> Procs)?> CaptureProcessSnapshotAsync(bool includePaths, bool includeCmdLine, CancellationToken ct)
    {
        var ps = await commands.RunAsync("ps", ["-eo", "pid=,comm=,rss=,vsz=,nlwp=,etimes=,cputimes=,args="], TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
        if (ps is not { ExitCode: 0 } || ps.StdOut is null)
            return null;

        var now = DateTimeOffset.UtcNow;
        var list = new List<ProcessMemorySample>();
        foreach (var raw in ps.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var m = PsRowRegex().Match(raw.TrimStart());
            if (!m.Success) continue;
            var pid = int.Parse(m.Groups["pid"].Value, CultureInfo.InvariantCulture);
            var comm = m.Groups["comm"].Value;
            var rssKb = double.Parse(m.Groups["rss"].Value, CultureInfo.InvariantCulture);
            var threads = int.Parse(m.Groups["nlwp"].Value, CultureInfo.InvariantCulture);
            var etimes = long.Parse(m.Groups["etimes"].Value, CultureInfo.InvariantCulture);
            var cpuSec = double.Parse(m.Groups["cpu"].Value, CultureInfo.InvariantCulture);
            var args = m.Groups["args"].Value.Trim();
            var exePath = includePaths ? args.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() : null;
            var rssMb = Math.Round(rssKb / 1024.0, 2);

            list.Add(new ProcessMemorySample(
                pid, comm, rssMb, rssMb, 0, threads, cpuSec,
                now.AddSeconds(-etimes), exePath, null, null,
                includeCmdLine ? args : null));
        }

        var totals = new JsonObject { ["processCount"] = list.Count };
        var freeRes = await commands.RunAsync("free", ["-b"], TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        if (freeRes is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(freeRes.StdOut))
        {
            foreach (var line in freeRes.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                if (!line.StartsWith("Mem:", StringComparison.OrdinalIgnoreCase)) continue;
                var cols = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (cols.Length >= 4
                    && double.TryParse(cols[1], NumberStyles.Float, CultureInfo.InvariantCulture, out var totalBytes)
                    && double.TryParse(cols[2], NumberStyles.Float, CultureInfo.InvariantCulture, out var usedBytes))
                {
                    var totalMb = Math.Round(totalBytes / (1024.0 * 1024.0), 1);
                    var usedMb = Math.Round(usedBytes / (1024.0 * 1024.0), 1);
                    var availBytes = cols.Length >= 7 && double.TryParse(cols[6], NumberStyles.Float, CultureInfo.InvariantCulture, out var a) ? a : Math.Max(0, totalBytes - usedBytes);
                    var freeMb = Math.Round(availBytes / (1024.0 * 1024.0), 1);
                    totals["usableMB"] = totalMb;
                    totals["usedMB"] = usedMb;
                    totals["freeMB"] = freeMb;
                    totals["ramUsedPct"] = totalMb > 0 ? Math.Round((usedMb / totalMb) * 100.0, 1) : 0;
                }
            }
        }
        return (now, totals, list);
    }

    [GeneratedRegex(@"^[A-Za-z0-9_.@-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeUnitRegex();

    [GeneratedRegex(@"(?<app>[^\s\[]+)\[\d+\]:\s*segfault at .+? in (?<mod>[^\s\[]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LinuxSegfaultRegex();

    [GeneratedRegex(@"\b(?<type>[A-Za-z0-9_.]+(?:Exception|Error))\s*:", RegexOptions.CultureInvariant)]
    private static partial Regex GenericExceptionRegex();

    [GeneratedRegex(@"^(?<slot>[0-9a-fA-F:.]+)\s+(?<cls>[^:\[]+?)(?:\s+\[[0-9a-fA-F]+\])?:\s+(?<desc>.+?)(?:\s+\[(?<hwid>[0-9a-fA-F]{4}:[0-9a-fA-F]{4})\])?(?:\s+\(rev [^)]+\))?$", RegexOptions.CultureInvariant)]
    private static partial Regex LspciHeaderRegex();

    [GeneratedRegex(@"^(?<pid>\d+)\s+(?<comm>\S+)\s+(?<rss>\d+)\s+(?<vsz>\d+)\s+(?<nlwp>\d+)\s+(?<etimes>\d+)\s+(?<cpu>\d+)\s*(?<args>.*)$", RegexOptions.CultureInvariant)]
    private static partial Regex PsRowRegex();
}
