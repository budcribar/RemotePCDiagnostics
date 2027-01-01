using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Session;
using static RemotePCDiagnostics.Commands.DiagnosticQuerySupport;

namespace RemotePCDiagnostics.Commands;

public sealed partial class WindowsDiagnosticsQueryCommands
{
    private static readonly Dictionary<string, string> ExceptionNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["0xc0000005"] = "ACCESS_VIOLATION",
        ["0xc000027b"] = "STOWED_EXCEPTION",
        ["0xc0000409"] = "STACK_BUFFER_OVERRUN",
        ["0xc00000fd"] = "STACK_OVERFLOW",
        ["0xe0434352"] = "CLR_EXCEPTION",
        ["0x80000003"] = "BREAKPOINT",
        ["0xc000001d"] = "ILLEGAL_INSTRUCTION",
        ["0xc0000374"] = "HEAP_CORRUPTION",
    };

    private static readonly Dictionary<string, string> AppxCodeHelp = new(StringComparer.OrdinalIgnoreCase)
    {
        ["0x80073D02"] = "Package resources are currently in use by a running process; close the holding app and retry.",
        ["0x80073CF9"] = "Package installation failed (typically a locked file, pending reboot, or corrupt staging folder).",
        ["0x80073D01"] = "The package deployment operation is blocked by policy or an active process.",
        ["0x80073CF3"] = "Package failed dependency or conflict validation (missing or older framework package).",
        ["0x80073CF6"] = "Package could not be registered; check AppXDeploymentServer log details.",
    };

    // ---- Phase 4A: crashes.details@1 ----

    private sealed record CrashRecord(
        string CrashId,
        DateTimeOffset AtUtc,
        int EventId,
        string App,
        string? AppVersion,
        string? AppPath,
        string FaultingModule,
        string? ModuleVersion,
        string? ModulePath,
        string ExceptionCode,
        string? FaultOffset,
        string? WerBucketId,
        string? WerBucketType,
        string? WerEventName,
        string? PackageFullName,
        bool DumpAvailable,
        string DumpKind,
        double? DumpSizeMb);

    public async Task<DiagnosticsQueryReply> CrashesDetailsAsync(CrashesDetailsRequest request, CancellationToken cancellationToken)
    {
        var windowDays = Math.Clamp(request.WindowDays, 1, 30);
        var topN = request.Compact ? Math.Min(3, Math.Clamp(request.TopN, 1, 50)) : Math.Clamp(request.TopN, 1, 50);
        var offset = Math.Max(0, request.Offset);
        var msWindow = (long)windowDays * 24L * 3600L * 1000L;
        var includeHangsPs = request.IncludeHangs ? "$true" : "$false";

        var script = $$"""
            $ErrorActionPreference = 'SilentlyContinue'
            $cond = if ({{includeHangsPs}}) {
                "((Provider[@Name='Application Error'] and EventID=1000) or (Provider[@Name='Application Hang'] and EventID=1002))"
            } else {
                "(Provider[@Name='Application Error'] and EventID=1000)"
            }
            $xpath = "*[System[$cond and TimeCreated[timediff(@SystemTime) <= {{msWindow}}]]]"
            $evts = @(Get-WinEvent -LogName Application -FilterXPath $xpath -MaxEvents 300 -ErrorAction SilentlyContinue)
            $out = New-Object System.Collections.Generic.List[object]
            foreach ($e in $evts) {
                $props = @()
                if ($e.Properties) { $props = @($e.Properties | ForEach-Object { [string]$_.Value }) }
                $out.Add([pscustomobject]@{
                    recordId = [string]$e.RecordId
                    atUtc = $e.TimeCreated.ToUniversalTime().ToString('O')
                    eventId = [int]$e.Id
                    provider = [string]$e.ProviderName
                    message = [string]$e.Message
                    props = $props
                })
            }
            $werDirs = @(Get-ChildItem "$env:ProgramData\Microsoft\Windows\WER\ReportArchive" -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 40)
            $wer = New-Object System.Collections.Generic.List[object]
            foreach ($d in $werDirs) {
                $f = Join-Path $d.FullName 'Report.wer'
                if (-not (Test-Path $f)) { continue }
                $dmp = Get-ChildItem $d.FullName -Filter '*.dmp' -ErrorAction SilentlyContinue | Select-Object -First 1
                $lines = @(Get-Content $f -TotalCount 90 -ErrorAction SilentlyContinue)
                $map = @{}
                foreach ($l in $lines) {
                    $eq = $l.IndexOf('=')
                    if ($eq -gt 0) { $map[$l.Substring(0, $eq)] = $l.Substring($eq + 1) }
                }
                $wer.Add([pscustomobject]@{
                    id = if ($map['ReportIdentifier']) { $map['ReportIdentifier'] } else { $d.Name }
                    atUtc = $d.LastWriteTimeUtc.ToString('O')
                    eventName = $map['EventType']
                    bucketId = $map['Bucket']
                    bucketType = $map['BucketType']
                    appName = $map['AppName']
                    appPath = $map['AppPath']
                    p1 = $map['Sig[0].Value']
                    p2 = $map['Sig[1].Value']
                    p4 = $map['Sig[3].Value']
                    p5 = $map['Sig[4].Value']
                    p7 = $map['Sig[6].Value']
                    p8 = $map['Sig[7].Value']
                    pkg = $map['PackageFullName']
                    dumpKind = if ($dmp) { if ($dmp.Length -gt 50MB) { 'full' } else { 'minidump' } } else { 'none' }
                    dumpSizeMB = if ($dmp) { [math]::Round($dmp.Length / 1MB, 2) } else { $null }
                })
            }
            [pscustomobject]@{ events = $out; wer = $wer } | ConvertTo-Json -Depth 4 -Compress
            """;

        var (doc, timedOut, error) = await RunPsJsonAsync(script, cancellationToken).ConfigureAwait(false);
        if (doc is null)
            return timedOut ? Partial("{\"groups\":[],\"truncated\":true}", error) : Failed(error ?? "Crash details query failed.");

        var records = new List<CrashRecord>();
        using (doc)
        {
            var root = doc.RootElement;
            var werByApp = new List<JsonElement>();
            if (root.TryGetProperty("wer", out var werEl))
            {
                foreach (var w in AsArray(werEl))
                    werByApp.Add(w.Clone());
            }

            if (root.TryGetProperty("events", out var evEl))
            {
                foreach (var e in AsArray(evEl))
                {
                    var eventId = Int(e, "eventId") ?? 0;
                    var provider = Str(e, "provider") ?? "";
                    if (eventId == 1000 && !string.IsNullOrEmpty(provider) && !provider.Equals("Application Error", StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (eventId == 1002 && !string.IsNullOrEmpty(provider) && !provider.Equals("Application Hang", StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (eventId is not (1000 or 1002)) continue;
                    var msg = DiagnosticQuerySupport.MaskUserPaths(Str(e, "message")) ?? "";
                    if (eventId == 1002 && !request.IncludeHangs) continue;
                    if (eventId == 1002 && msg.Contains("background suspend", StringComparison.OrdinalIgnoreCase)) continue;

                    var props = ExtractEventProps(e);
                    var parsed = ParseAppError1000(msg, props, eventId);
                    var atUtc = DateTimeOffset.TryParse(Str(e, "atUtc"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dt)
                        ? dt.ToUniversalTime()
                        : DateTimeOffset.UtcNow;
                    var recId = parsed.ReportId ?? $"app-{Str(e, "recordId")}";

                    // Enrich with matching WER archive metadata if available within 2 minutes for the same app.
                    string? bucketId = null, bucketType = null, werEventName = null, pkg = parsed.PackageFullName;
                    var dumpKind = "none";
                    double? dumpSizeMb = null;
                    foreach (var w in werByApp)
                    {
                        var wApp = Str(w, "appName") ?? Str(w, "p1") ?? "";
                        if (!wApp.Equals(parsed.App, StringComparison.OrdinalIgnoreCase)) continue;
                        if (DateTimeOffset.TryParse(Str(w, "atUtc"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var wDt)
                            && Math.Abs((wDt - atUtc).TotalMinutes) > 5)
                            continue;
                        bucketId = Str(w, "bucketId");
                        bucketType = Str(w, "bucketType");
                        werEventName = Str(w, "eventName");
                        pkg ??= Str(w, "pkg");
                        dumpKind = Str(w, "dumpKind") ?? "none";
                        dumpSizeMb = Dbl(w, "dumpSizeMB");
                        if (!string.IsNullOrWhiteSpace(Str(w, "id")))
                            recId = Str(w, "id")!;
                        break;
                    }

                    records.Add(new CrashRecord(
                        recId, atUtc, eventId,
                        parsed.App ?? "unknown", parsed.AppVersion, DiagnosticQuerySupport.MaskUserPaths(parsed.AppPath),
                        parsed.Module ?? "unknown", parsed.ModuleVersion, DiagnosticQuerySupport.MaskUserPaths(parsed.ModulePath),
                        NormalizeHex(parsed.ExceptionCode) ?? (eventId == 1002 ? "hang" : "unknown"),
                        parsed.FaultOffset, bucketId, bucketType, werEventName, pkg,
                        dumpKind != "none", dumpKind, dumpSizeMb));
                }
            }
        }

        // Single crash detail mode (crashId specified).
        if (!string.IsNullOrWhiteSpace(request.CrashId) && !request.Compact)
        {
            var found = records.FirstOrDefault(r => r.CrashId.Equals(request.CrashId.Trim(), StringComparison.OrdinalIgnoreCase));
            if (found is null)
                return Ok(new JsonObject { ["crashId"] = request.CrashId.Trim(), ["found"] = false }.ToJsonString(DiagnosticQuerySupport.Json));

            var detail = new JsonObject
            {
                ["crashId"] = found.CrashId,
                ["found"] = true,
                ["atUtc"] = found.AtUtc.ToString("O"),
                ["eventId"] = found.EventId,
                ["app"] = found.App,
                ["appVersion"] = found.AppVersion,
                ["appPath"] = found.AppPath,
                ["faultingModule"] = found.FaultingModule,
                ["moduleVersion"] = found.ModuleVersion,
                ["modulePath"] = found.ModulePath,
                ["exceptionCode"] = found.ExceptionCode,
                ["exceptionName"] = ExceptionNames.GetValueOrDefault(found.ExceptionCode),
                ["faultOffset"] = found.FaultOffset,
                ["werBucketId"] = found.WerBucketId,
                ["werBucketType"] = found.WerBucketType,
                ["werEventName"] = found.WerEventName,
                ["dumpAvailable"] = found.DumpAvailable,
                ["dumpKind"] = found.DumpKind,
                ["dumpSizeMB"] = found.DumpSizeMb,
            };
            if (!string.IsNullOrWhiteSpace(found.PackageFullName))
                detail["package"] = new JsonObject { ["packageFullName"] = found.PackageFullName };
            return Ok(detail.ToJsonString(DiagnosticQuerySupport.Json));
        }

        var filtered = records.Where(r =>
            (string.IsNullOrWhiteSpace(request.App) || r.App.Contains(request.App.Trim(), StringComparison.OrdinalIgnoreCase)) &&
            (string.IsNullOrWhiteSpace(request.Module) || r.FaultingModule.Contains(request.Module.Trim(), StringComparison.OrdinalIgnoreCase)) &&
            (string.IsNullOrWhiteSpace(request.ExceptionCode) || r.ExceptionCode.Equals(NormalizeHex(request.ExceptionCode), StringComparison.OrdinalIgnoreCase)))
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
                    newest.AppVersion,
                    newest.FaultingModule,
                    newest.ModuleVersion,
                    newest.ExceptionCode,
                    ExceptionName = ExceptionNames.GetValueOrDefault(newest.ExceptionCode),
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
        var json = DiagnosticQuerySupport.SerializePaged(page, groups.Count, offset, topN, (slice, nextOffset, truncated, dropped) =>
        {
            var arr = new JsonArray();
            foreach (var g in slice)
            {
                arr.Add(new JsonObject
                {
                    ["app"] = g.App,
                    ["appVersion"] = g.AppVersion,
                    ["faultingModule"] = g.FaultingModule,
                    ["moduleVersion"] = g.ModuleVersion,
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

    private sealed record Parsed1000(string? App, string? AppVersion, string? Module, string? ModuleVersion, string? ExceptionCode,
        string? FaultOffset, string? AppPath, string? ModulePath, string? ReportId, string? PackageFullName);

    private static IReadOnlyList<string> ExtractEventProps(JsonElement e)
    {
        if (!e.TryGetProperty("props", out var pEl) || pEl.ValueKind != JsonValueKind.Array)
            return [];
        var list = new List<string>();
        foreach (var item in pEl.EnumerateArray())
            list.Add(item.ValueKind == JsonValueKind.String ? (item.GetString() ?? "") : item.ToString());
        return list;
    }

    private static string? Prop(IReadOnlyList<string> props, int idx) =>
        idx < props.Count && !string.IsNullOrWhiteSpace(props[idx]) ? props[idx].Trim() : null;

    private static Parsed1000 ParseAppError1000(string msg, IReadOnlyList<string> props, int eventId)
    {
        static string? Match1(Regex r, string text) => r.Match(text) is { Success: true } m ? m.Groups[1].Value.Trim() : null;
        if (eventId == 1000 && props.Count >= 7)
        {
            return new Parsed1000(
                Prop(props, 0) ?? Match1(AppNameRegex(), msg),
                Prop(props, 1) ?? Match1(AppVerRegex(), msg),
                Prop(props, 3) ?? Match1(ModNameRegex(), msg),
                Prop(props, 4) ?? Match1(ModVerRegex(), msg),
                EnsureHexPrefix(Prop(props, 6)) ?? Match1(ExCodeRegex(), msg),
                EnsureHexPrefix(Prop(props, 7)) ?? Match1(FaultOffRegex(), msg),
                Prop(props, 10) ?? Match1(AppPathRegex(), msg),
                Prop(props, 11) ?? Match1(ModPathRegex(), msg),
                Prop(props, 12) ?? Match1(ReportIdRegex(), msg),
                Prop(props, 13) ?? Match1(PkgFullNameRegex(), msg));
        }
        if (eventId == 1002 && props.Count >= 2)
        {
            return new Parsed1000(
                Prop(props, 0) ?? Match1(AppNameRegex(), msg),
                Prop(props, 1) ?? Match1(AppVerRegex(), msg),
                "hang",
                null,
                "hang",
                null,
                Prop(props, 5) ?? Match1(AppPathRegex(), msg),
                null,
                Prop(props, 6) ?? Match1(ReportIdRegex(), msg),
                Prop(props, 7) ?? Match1(PkgFullNameRegex(), msg));
        }
        return new Parsed1000(
            Match1(AppNameRegex(), msg),
            Match1(AppVerRegex(), msg),
            Match1(ModNameRegex(), msg),
            Match1(ModVerRegex(), msg),
            Match1(ExCodeRegex(), msg),
            Match1(FaultOffRegex(), msg),
            Match1(AppPathRegex(), msg),
            Match1(ModPathRegex(), msg),
            Match1(ReportIdRegex(), msg),
            Match1(PkgFullNameRegex(), msg));
    }

    private static string? EnsureHexPrefix(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var v = value.Trim();
        if (v.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) return v;
        return v.All(c => char.IsAsciiHexDigit(c)) ? "0x" + v : v;
    }

    private static string? NormalizeHex(string? code)
    {
        if (string.IsNullOrWhiteSpace(code)) return null;
        var c = code.Trim();
        return c.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? "0x" + c[2..].ToLowerInvariant() : c.ToLowerInvariant();
    }

    // ---- Phase 4B: packages.list@1 ----

    private const int MaxDeploymentLogEntries = 60;

    public async Task<DiagnosticsQueryReply> PackagesListAsync(PackagesListRequest request, CancellationToken cancellationToken)
    {
        var includes = (request.Include is { Count: > 0 } ? request.Include : ["packages"])
            .Select(s => s.Trim())
            .Where(s => s.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var requestedInUse = includes.Contains("inUse");
        var requestedDepLog = includes.Contains("deploymentLog");
        if (request.Compact)
        {
            includes.Remove("deploymentLog");
            includes.Remove("inUse");
        }

        var userScope = (request.UserScope ?? "currentUser").Trim();
        var wantsAllUsers = userScope.Equals("allUsers", StringComparison.OrdinalIgnoreCase);
        var includeFwPs = request.IncludeFrameworks ? "$true" : "$false";
        var includeLogPs = includes.Contains("deploymentLog") || includes.Contains("inUse") ? "$true" : "$false";
        var includeInUsePs = includes.Contains("inUse") ? "$true" : "$false";
        var windowDays = Math.Clamp(request.WindowDays, 1, 30);
        var msWindow = (long)windowDays * 24L * 3600L * 1000L;
        var offset = Math.Max(0, request.Offset);
        var limit = request.Compact ? Math.Min(5, Math.Clamp(request.Limit, 1, 100)) : Math.Clamp(request.Limit, 1, 100);

        // Get-AppxPackage -AllUsers requires administrator rights: run the allowlisted read-only Agent script first.
        JsonDocument? agentAllUsersDoc = null;
        string? agentScopeWarning = null;
        if (wantsAllUsers)
        {
            var agentRes = await commands.RunAgentScriptAsync(
                AgentScripts.Of(AgentScripts.ListAllUsersPackages, request.IncludeFrameworks ? "true" : "false"),
                QueryTimeout, cancellationToken).ConfigureAwait(false);
            if (agentRes is { ExitCode: 0 } && !string.IsNullOrWhiteSpace(agentRes.StdOut))
            {
                var stdout = agentRes.StdOut.Trim();
                var start = stdout.IndexOf('{');
                if (start > 0) stdout = stdout[start..];
                try
                {
                    agentAllUsersDoc = JsonDocument.Parse(stdout);
                }
                catch (JsonException)
                {
                    agentScopeWarning = "userScope='allUsers' Agent script returned unparseable output; returned currentUser packages instead.";
                }
            }
            else
            {
                var why = agentRes is null
                    ? "Agent timed out."
                    : FirstLine(agentRes.StdErr) ?? FirstLine(agentRes.StdOut) ?? $"Agent exited with code {agentRes.ExitCode}.";
                agentScopeWarning = $"userScope='allUsers' requires the elevated Agent ({why}); returned currentUser packages instead.";
            }
        }

        // Skip the in-app Get-AppxPackage script when the Agent already returned allUsers packages and no logs/inUse are needed.
        JsonDocument? doc = null;
        var timedOut = false;
        string? error = null;
        var needLocalScript = agentAllUsersDoc is null || includes.Contains("deploymentLog") || includes.Contains("inUse");
        if (needLocalScript)
        {
            var skipLocalPkgsPs = agentAllUsersDoc is not null ? "$true" : "$false";
            var script = $$"""
                $ErrorActionPreference = 'SilentlyContinue'
                $pkgs = New-Object System.Collections.Generic.List[object]
                $includeFw = {{includeFwPs}}
                if (-not {{skipLocalPkgsPs}}) {
                    foreach ($p in @(Get-AppxPackage -ErrorAction SilentlyContinue)) {
                        if (-not $includeFw -and $p.IsFramework) { continue }
                        $pkgs.Add([pscustomobject]@{
                            name = [string]$p.Name
                            displayName = [string]$p.Name
                            packageFullName = [string]$p.PackageFullName
                            version = [string]$p.Version
                            publisher = [string]$p.Publisher
                            architecture = [string]$p.Architecture
                            isFramework = [bool]$p.IsFramework
                            installLocation = [string]$p.InstallLocation
                            installedForUsers = if ($p.PackageUserInformation) { @($p.PackageUserInformation).Count } else { 1 }
                        })
                    }
                }
                $depLog = New-Object System.Collections.Generic.List[object]
                if ({{includeLogPs}}) {
                    $lvlExpr = if ({{(request.ErrorCodeOnly ? "$true" : "$false")}}) { '(Level=1 or Level=2 or Level=3) and ' } else { '' }
                    $xpath = "*[System[$($lvlExpr)TimeCreated[timediff(@SystemTime) <= {{msWindow}}]]]"
                    foreach ($e in @(Get-WinEvent -LogName 'Microsoft-Windows-AppXDeploymentServer/Operational' -FilterXPath $xpath -MaxEvents 250 -ErrorAction SilentlyContinue)) {
                        $m = [string]$e.Message
                        $code = if ($m -match '(0x[8Cc][0-9A-Fa-f]{7})') { $Matches[1] } elseif ($m -match '(0x[0-9A-Fa-f]{8})') { $Matches[1] } else { $null }
                        if ({{(request.ErrorCodeOnly ? "$true" : "$false")}}) {
                            if ($e.Level -gt 3 -and (-not $code -or $code -notmatch '^0x[8Cc]')) { continue }
                            if ($code -and $code -notmatch '^0x[8Cc]' -and $e.Level -gt 2) { continue }
                        }
                        $depLog.Add([pscustomobject]@{
                            atUtc = $e.TimeCreated.ToUniversalTime().ToString('O')
                            eventId = [int]$e.Id
                            level = [int]$e.Level
                            errorCode = $code
                            message = $m
                        })
                    }
                }
                $inUse = New-Object System.Collections.Generic.List[object]
                if ({{includeInUsePs}}) {
                    # Match running processes whose executable lives inside a package folder with a 0x80073D02 / 0x80073CF9 / 0x80073D01 failure.
                    $procs = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
                        $fp = $null; try { $fp = $_.MainModule.FileName } catch {}
                        if ($fp) { [pscustomobject]@{ name = $_.ProcessName; pid = $_.Id; path = $fp } }
                    })
                    foreach ($entry in $depLog) {
                        if ($entry.errorCode -notin @('0x80073D02','0x80073CF9','0x80073D01','0x80073d02','0x80073cf9','0x80073d01')) { continue }
                        $pkgMatch = $pkgs | Where-Object { $_.installLocation -and ($entry.message -like "*$($_.name)*") } | Select-Object -First 1
                        $holders = @()
                        if ($pkgMatch -and $pkgMatch.installLocation) {
                            $loc = $pkgMatch.installLocation
                            $holders = @($procs | Where-Object { $_.path -and $_.path.StartsWith($loc, [System.StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 5)
                        }
                        $inUse.Add([pscustomobject]@{
                            atUtc = $entry.atUtc
                            packageFullName = if ($pkgMatch) { $pkgMatch.packageFullName } else { $null }
                            errorCode = $entry.errorCode
                            holdingProcesses = $holders
                            message = $entry.message
                            source = if ($holders.Count -gt 0) { 'processPath' } else { 'deploymentLog' }
                        })
                    }
                }
                [pscustomobject]@{ packages = $pkgs; deploymentLog = $depLog; inUse = $inUse } | ConvertTo-Json -Depth 5 -Compress
                """;

            (doc, timedOut, error) = await RunPsJsonAsync(script, cancellationToken).ConfigureAwait(false);
            if (doc is null && agentAllUsersDoc is null)
                return timedOut ? Partial("{\"packages\":[],\"truncated\":true}", error) : Failed(error ?? "AppX package query failed.");
        }

        using (agentAllUsersDoc)
        using (doc)
        {
            var pkgRoot = agentAllUsersDoc?.RootElement ?? doc!.RootElement;
            var root = doc?.RootElement ?? agentAllUsersDoc!.RootElement;
            var allPkgs = new List<JsonObject>();
            if (pkgRoot.TryGetProperty("packages", out var pEl))
            {
                foreach (var el in AsArray(pEl))
                {
                    var name = Str(el, "name") ?? "";
                    var disp = Str(el, "displayName") ?? name;
                    if (!DiagnosticQuerySupport.MatchesFilter(name, request.NameFilter)
                        && !DiagnosticQuerySupport.MatchesFilter(disp, request.NameFilter))
                        continue;
                    allPkgs.Add(new JsonObject
                    {
                        ["name"] = name,
                        ["displayName"] = disp,
                        ["packageFullName"] = Str(el, "packageFullName"),
                        ["version"] = Str(el, "version"),
                        ["publisher"] = DiagnosticQuerySupport.CapText(Str(el, "publisher"), 120, out _),
                        ["architecture"] = Str(el, "architecture"),
                        ["isFramework"] = Bool(el, "isFramework") ?? false,
                        ["installLocation"] = DiagnosticQuerySupport.MaskUserPaths(Str(el, "installLocation")),
                        ["installedForUsers"] = Int(el, "installedForUsers") ?? 1,
                    });
                }
            }

            var depArr = new JsonArray();
            var depMatched = 0;
            var codesSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (includes.Contains("deploymentLog") && root.TryGetProperty("deploymentLog", out var dEl))
            {
                foreach (var el in AsArray(dEl))
                {
                    var level = Int(el, "level") ?? 4;
                    var rawMsg = Str(el, "message") ?? "";
                    var code = Str(el, "errorCode");
                    if (request.ErrorCodeOnly)
                    {
                        var isFailureCode = !string.IsNullOrWhiteSpace(code) && (code.StartsWith("0x8", StringComparison.OrdinalIgnoreCase) || code.StartsWith("0xC", StringComparison.OrdinalIgnoreCase));
                        if (level >= 4 && !isFailureCode) continue;
                        if (!isFailureCode && rawMsg.Contains("Successfully ", StringComparison.OrdinalIgnoreCase)) continue;
                    }
                    var maskedMsg = DiagnosticQuerySupport.MaskUserPaths(rawMsg) ?? "";
                    if (!MatchesPackageLogFilter(maskedMsg, request.NameFilter)) continue;

                    // The newest `limit` entries (60 at most, so the packages still fit in the reply); the rest is only counted.
                    if (++depMatched > Math.Min(limit, MaxDeploymentLogEntries)) continue;
                    if (!string.IsNullOrWhiteSpace(code)) codesSeen.Add(code);
                    depArr.Add(new JsonObject
                    {
                        ["atUtc"] = Str(el, "atUtc"),
                        ["eventId"] = Int(el, "eventId") ?? 0,
                        ["level"] = level switch { 1 => "critical", 2 => "error", 3 => "warning", _ => "information" },
                        ["errorCode"] = code,
                        ["resultText"] = DiagnosticQuerySupport.CapText(maskedMsg, 300, out _),
                    });
                }
            }

            var actualUserScope = wantsAllUsers && agentAllUsersDoc is not null ? "allUsers" : "currentUser";
            var scopeWarning = DiagnosticQuerySupport.MaskUserPaths(agentScopeWarning ?? Str(root, "scopeWarning"));
            var inUseArr = new JsonArray();
            if (includes.Contains("inUse") && root.TryGetProperty("inUse", out var uEl))
            {
                var dedup = new Dictionary<string, (string? PkgFull, string? ErrorCode, string Source, List<JsonObject> Holders, int Count, DateTimeOffset? LastUtc)>(StringComparer.OrdinalIgnoreCase);
                foreach (var el in AsArray(uEl))
                {
                    var pkgFull = Str(el, "packageFullName");
                    var errCode = Str(el, "errorCode");
                    var rawMsg = DiagnosticQuerySupport.MaskUserPaths(Str(el, "message")) ?? "";
                    if (!string.IsNullOrWhiteSpace(request.NameFilter)
                        && !DiagnosticQuerySupport.MatchesFilter(pkgFull, request.NameFilter)
                        && !MatchesPackageLogFilter(rawMsg, request.NameFilter))
                        continue;

                    var holders = new List<JsonObject>();
                    if (el.TryGetProperty("holdingProcesses", out var hEl))
                    {
                        foreach (var h in AsArray(hEl).Take(5))
                        {
                            holders.Add(new JsonObject
                            {
                                ["name"] = Str(h, "name"),
                                ["pid"] = Int(h, "pid") ?? 0,
                                ["path"] = DiagnosticQuerySupport.MaskUserPaths(Str(h, "path")),
                            });
                        }
                    }
                    // Also extract apps named directly in 0x80073D02 deployment messages ("apps need to be closed: ...").
                    if (holders.Count == 0 && !string.IsNullOrWhiteSpace(rawMsg))
                    {
                        var closedMatch = AppsNeedClosedRegex().Match(rawMsg);
                        if (closedMatch.Success)
                        {
                            foreach (var appToken in closedMatch.Groups[1].Value.Split([' ', ',', ';', '.'], StringSplitOptions.RemoveEmptyEntries).Take(5))
                            {
                                if (appToken.Length >= 3)
                                    holders.Add(new JsonObject { ["name"] = appToken.Trim() });
                            }
                        }
                    }

                    DateTimeOffset? atUtc = DateTimeOffset.TryParse(Str(el, "atUtc"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsedDt)
                        ? parsedDt.ToUniversalTime() : null;
                    var holderKey = string.Join(",", holders.Select(h => $"{h["name"]?.GetValue<string>()}:{h["pid"]?.GetValue<int>()}").OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
                    var dedupKey = $"{pkgFull ?? ""}\n{errCode ?? ""}\n{holderKey}";
                    if (dedup.TryGetValue(dedupKey, out var existing))
                    {
                        var latest = (atUtc is not null && (existing.LastUtc is null || atUtc > existing.LastUtc)) ? atUtc : existing.LastUtc;
                        dedup[dedupKey] = (existing.PkgFull, existing.ErrorCode, existing.Source, existing.Holders, existing.Count + 1, latest);
                    }
                    else
                    {
                        dedup[dedupKey] = (pkgFull, errCode, Str(el, "source") ?? "deploymentLog", holders, 1, atUtc);
                    }
                }

                foreach (var entry in dedup.Values.OrderByDescending(v => v.Count).ThenByDescending(v => v.LastUtc).Take(15))
                {
                    var holdersArr = new JsonArray();
                    foreach (var h in entry.Holders) holdersArr.Add(h.DeepClone());
                    inUseArr.Add(new JsonObject
                    {
                        ["packageFullName"] = entry.PkgFull,
                        ["errorCode"] = entry.ErrorCode,
                        ["count"] = entry.Count,
                        ["lastUtc"] = entry.LastUtc?.ToString("O"),
                        ["holdingProcesses"] = holdersArr,
                        ["source"] = entry.Source,
                    });
                }
            }

            var helpObj = new JsonObject();
            foreach (var c in codesSeen)
            {
                if (AppxCodeHelp.TryGetValue(c, out var help))
                    helpObj[c] = help;
            }

            var ordered = allPkgs.OrderBy(p => p["name"]?.GetValue<string>() ?? "", StringComparer.OrdinalIgnoreCase).ToList();
            var page = ordered.Skip(offset).Take(limit).ToList();

            var json = DiagnosticQuerySupport.SerializePaged(page, ordered.Count, offset, limit, (slice, nextOffset, truncated, dropped) =>
            {
                var arr = new JsonArray();
                foreach (var p in slice) arr.Add(p.DeepClone());
                var obj = new JsonObject
                {
                    ["userScope"] = actualUserScope,
                    ["packages"] = arr,
                    ["total"] = ordered.Count,
                    ["offset"] = offset,
                    ["limit"] = limit,
                    ["nextOffset"] = nextOffset,
                    ["truncated"] = truncated,
                    ["droppedRows"] = dropped,
                };
                if (!string.IsNullOrWhiteSpace(scopeWarning))
                {
                    obj["requestedUserScope"] = userScope;
                    obj["warning"] = DiagnosticQuerySupport.CapText(scopeWarning, 260, out _);
                }
                if (includes.Contains("deploymentLog"))
                {
                    obj["deploymentLog"] = depArr.DeepClone();
                    obj["deploymentLogMatched"] = depMatched;
                }
                else if (requestedDepLog && request.Compact) obj["deploymentLogSkipped"] = "deploymentLog is only collected for single-computer queries.";
                if (includes.Contains("inUse")) obj["inUse"] = inUseArr.DeepClone();
                else if (requestedInUse && request.Compact) obj["inUseSkipped"] = "inUse is only collected for single-computer queries.";
                if (helpObj.Count > 0) obj["codeHelp"] = helpObj.DeepClone();
                return obj;
            });
            return Ok(json);
        }
    }

    private static bool MatchesPackageLogFilter(string text, string? filter)
    {
        if (string.IsNullOrWhiteSpace(filter)) return true;
        var clean = filter.Trim().Trim('*');
        if (clean.Length == 0) return true;
        return text.Contains(clean, StringComparison.OrdinalIgnoreCase)
            || DiagnosticQuerySupport.MatchesFilter(text, filter);
    }

    // ---- Phase 4C: updates.log@1 ----

    public async Task<DiagnosticsQueryReply> UpdatesLogAsync(UpdatesLogRequest request, CancellationToken cancellationToken)
    {
        var sources = (request.Sources is { Count: > 0 } ? request.Sources : ["cbs", "wu"])
            .Select(s => s.Trim().ToLowerInvariant())
            .Where(s => s.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var src in sources)
        {
            if (src is not ("cbs" or "dism" or "wu"))
                return Invalid($"Unknown servicing source '{src}'. Allowed: cbs, dism, wu.");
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
        var updateIdFilter = string.IsNullOrWhiteSpace(request.UpdateId) ? null : request.UpdateId.Trim();

        // Check pending restart keys + WindowsUpdateClient Operational errors (never runs DISM).
        var msWindow = (long)windowDays * 24L * 3600L * 1000L;
        var wuPs = sources.Contains("wu") ? "$true" : "$false";
        var script = $$"""
            $ErrorActionPreference = 'SilentlyContinue'
            $reasons = New-Object System.Collections.Generic.List[string]
            if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reasons.Add('CBS RebootPending') }
            if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $reasons.Add('WU RebootRequired') }
            $pfro = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
            if ($pfro -and @($pfro).Count -gt 0) { $reasons.Add('PendingFileRenameOperations') }
            $wu = New-Object System.Collections.Generic.List[object]
            if ({{wuPs}}) {
                $xpath = "*[System[(Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= {{msWindow}}]]]"
                foreach ($e in @(Get-WinEvent -LogName 'Microsoft-Windows-WindowsUpdateClient/Operational' -FilterXPath $xpath -MaxEvents 150 -ErrorAction SilentlyContinue)) {
                    $wu.Add([pscustomobject]@{
                        atUtc = $e.TimeCreated.ToUniversalTime().ToString('O')
                        level = [int]$e.Level
                        eventId = [int]$e.Id
                        message = [string]$e.Message
                    })
                }
            }
            [pscustomobject]@{ pendingRestart = ($reasons.Count -gt 0); reasons = $reasons; wu = $wu } | ConvertTo-Json -Depth 4 -Compress
            """;

        var (doc, timedOut, error) = await RunPsJsonAsync(script, cancellationToken).ConfigureAwait(false);
        var pendingRestart = false;
        var pendingReasons = new List<string>();
        var entries = new List<(DateTimeOffset AtUtc, string Source, string Level, string? Kb, string? Code, string Text)>();
        var scanTruncated = false;

        if (doc is not null)
        {
            using (doc)
            {
                var root = doc.RootElement;
                pendingRestart = Bool(root, "pendingRestart") ?? false;
                if (root.TryGetProperty("reasons", out var rEl))
                {
                    foreach (var r in AsArray(rEl))
                        if (r.ValueKind == JsonValueKind.String && r.GetString() is { Length: > 0 } s)
                            pendingReasons.Add(s);
                }
                if (root.TryGetProperty("wu", out var wuEl))
                {
                    foreach (var e in AsArray(wuEl))
                    {
                        var lv = (Int(e, "level") ?? 4) switch { 1 or 2 => "error", 3 => "warning", _ => "info" };
                        var msg = DiagnosticQuerySupport.MaskUserPaths(Str(e, "message")) ?? "";
                        var kb = KbRegex().Match(msg) is { Success: true } km ? km.Value.ToUpperInvariant() : null;
                        var code = HexCodeRegex().Match(msg) is { Success: true } cm ? cm.Value : null;
                        var atUtc = DateTimeOffset.TryParse(Str(e, "atUtc"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dt)
                            ? dt.ToUniversalTime() : DateTimeOffset.UtcNow;
                        entries.Add((atUtc, "wu", lv, kb, code, msg));
                    }
                }
            }
        }
        else if (timedOut)
        {
            return Partial("{\"summary\":{\"pendingRestart\":false},\"truncated\":true}", error);
        }

        // Tail-read CBS.log and dism.log if requested (fast, read-only, never starts DISM).
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (sources.Contains("cbs"))
        {
            var cbsPath = Path.Combine(winDir, "Logs", "CBS", "CBS.log");
            if (File.Exists(cbsPath))
                ReadServicingLogFile(cbsPath, "cbs", cutoff, entries, ref scanTruncated);
        }
        if (sources.Contains("dism"))
        {
            var dismPath = Path.Combine(winDir, "Logs", "DISM", "dism.log");
            if (File.Exists(dismPath))
                ReadServicingLogFile(dismPath, "dism", cutoff, entries, ref scanTruncated);
        }

        static int LevelRank(string lv) => lv switch { "error" => 2, "warning" => 1, _ => 0 };
        var minRank = LevelRank(minLevel);
        var filtered = entries
            .Where(e => LevelRank(e.Level) >= minRank
                && (updateIdFilter is null || (e.Kb is not null && e.Kb.Equals(updateIdFilter, StringComparison.OrdinalIgnoreCase))
                    || e.Text.Contains(updateIdFilter, StringComparison.OrdinalIgnoreCase)))
            .OrderByDescending(e => e.AtUtc)
            .ToList();

        var failuresByUpdate = new JsonArray();
        foreach (var g in filtered.Where(e => !string.IsNullOrWhiteSpace(e.Kb)).GroupBy(e => e.Kb!, StringComparer.OrdinalIgnoreCase).OrderByDescending(g => g.Count()).Take(20))
        {
            var newest = g.First();
            failuresByUpdate.Add(new JsonObject
            {
                ["updateId"] = g.Key,
                ["count"] = g.Count(),
                ["lastUtc"] = newest.AtUtc.ToString("O"),
                ["lastError"] = newest.Code,
                ["lastErrorText"] = DiagnosticQuerySupport.CapText(newest.Text, 200, out _),
            });
        }

        var summaryObj = new JsonObject
        {
            ["pendingRestart"] = pendingRestart,
            ["pendingRestartReasons"] = ToJsonArray(pendingReasons),
            ["failuresByUpdate"] = failuresByUpdate,
            ["failuresBySource"] = new JsonObject
            {
                ["cbs"] = filtered.Count(e => e.Source == "cbs"),
                ["dism"] = filtered.Count(e => e.Source == "dism"),
                ["wu"] = filtered.Count(e => e.Source == "wu"),
            },
            ["scanTruncated"] = scanTruncated,
        };

        if (mode == "summary")
        {
            var rootObj = new JsonObject
            {
                ["mode"] = "summary",
                ["summary"] = summaryObj,
                ["total"] = filtered.Count,
                ["truncated"] = false,
                ["droppedRows"] = 0,
            };
            return Ok(rootObj.ToJsonString(DiagnosticQuerySupport.Json));
        }

        var page = filtered.Skip(offset).Take(maxLines).ToList();
        var json = DiagnosticQuerySupport.SerializePaged(page, filtered.Count, offset, maxLines, (slice, nextOffset, truncated, dropped) =>
        {
            var arr = new JsonArray();
            foreach (var e in slice)
            {
                arr.Add(new JsonObject
                {
                    ["atUtc"] = e.AtUtc.ToString("O"),
                    ["source"] = e.Source,
                    ["level"] = e.Level,
                    ["updateId"] = e.Kb,
                    ["code"] = e.Code,
                    ["text"] = DiagnosticQuerySupport.CapText(e.Text, 300, out _),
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

    private static void ReadServicingLogFile(string path, string source, DateTimeOffset cutoff,
        List<(DateTimeOffset AtUtc, string Source, string Level, string? Kb, string? Code, string Text)> target, ref bool scanTruncated)
    {
        try
        {
            var (lines, trunc) = DiagnosticQuerySupport.ReadTailLines(path, 1500 * 1024);
            if (trunc) scanTruncated = true;
            foreach (var (_, raw) in lines)
            {
                var isErr = raw.Contains(", Error ", StringComparison.OrdinalIgnoreCase) || raw.Contains(" Error ", StringComparison.Ordinal);
                var isWarn = !isErr && raw.Contains(", Warning ", StringComparison.OrdinalIgnoreCase);
                if (!isErr && !isWarn) continue;

                var atUtc = DateTimeOffset.UtcNow;
                if (raw.Length >= 19 && DateTime.TryParseExact(raw[..19], "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var parsedDt))
                {
                    atUtc = new DateTimeOffset(parsedDt).ToUniversalTime();
                    if (atUtc < cutoff) continue;
                }
                var masked = DiagnosticQuerySupport.MaskUserPaths(raw) ?? raw;
                var kb = KbRegex().Match(masked) is { Success: true } km ? km.Value.ToUpperInvariant() : null;
                var code = HexCodeRegex().Match(masked) is { Success: true } cm ? cm.Value : null;
                target.Add((atUtc, source, isErr ? "error" : "warning", kb, code, masked));
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            // Ignore locked or inaccessible servicing log gracefully; WU log & pending restart keys still report.
        }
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

        var script = $$"""
            $ErrorActionPreference = 'SilentlyContinue'
            $cutoff = (Get-Date).ToUniversalTime().AddDays(-{{days}})
            $metrics = @(Get-CimInstance Win32_ReliabilityStabilityMetrics -ErrorAction SilentlyContinue | Where-Object { $_.TimeGenerated -and $_.TimeGenerated.ToUniversalTime() -ge $cutoff })
            $recs = @(Get-CimInstance Win32_ReliabilityRecords -ErrorAction SilentlyContinue | Where-Object { $_.TimeGenerated -and $_.TimeGenerated.ToUniversalTime() -ge $cutoff } | Select-Object -First 400)
            $mOut = $metrics | ForEach-Object { [pscustomobject]@{ atUtc = $_.TimeGenerated.ToUniversalTime().ToString('O'); idx = [double]$_.SystemStabilityIndex } }
            $rOut = $recs | ForEach-Object {
                [pscustomobject]@{
                    atUtc = $_.TimeGenerated.ToUniversalTime().ToString('O')
                    source = [string]$_.SourceName
                    product = [string]$_.ProductName
                    eventId = [int]$_.EventIdentifier
                    msg = [string]$_.Message
                }
            }
            [pscustomobject]@{ available = ($metrics.Count -gt 0 -or $recs.Count -gt 0); metrics = @($mOut); records = @($rOut) } | ConvertTo-Json -Depth 4 -Compress
            """;

        var (doc, timedOut, error) = await RunPsJsonAsync(script, cancellationToken).ConfigureAwait(false);
        if (doc is null)
            return timedOut ? Partial("{\"available\":false,\"daily\":[],\"truncated\":true}", error) : Failed(error ?? "Reliability history query failed.");

        using (doc)
        {
            var root = doc.RootElement;
            var available = Bool(root, "available") ?? false;
            var stabilityByDay = new Dictionary<string, List<double>>(StringComparer.Ordinal);
            if (root.TryGetProperty("metrics", out var mEl))
            {
                foreach (var m in AsArray(mEl))
                {
                    if (DateTimeOffset.TryParse(Str(m, "atUtc"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dt)
                        && Dbl(m, "idx") is { } idx)
                    {
                        var dayKey = dt.ToUniversalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                        if (!stabilityByDay.TryGetValue(dayKey, out var list))
                            stabilityByDay[dayKey] = list = [];
                        list.Add(idx);
                    }
                }
            }

            var events = new List<(DateTimeOffset AtUtc, string Type, string Source, string Product, string Summary)>();
            if (root.TryGetProperty("records", out var rEl))
            {
                foreach (var r in AsArray(rEl))
                {
                    var source = Str(r, "source") ?? "";
                    var product = Str(r, "product") ?? "";
                    var msg = DiagnosticQuerySupport.MaskUserPaths(Str(r, "msg")) ?? "";
                    var type = ClassifyReliabilityType(source, msg);
                    if (typesFilter is not null && !typesFilter.Contains(type)) continue;
                    if (!string.IsNullOrWhiteSpace(request.App)
                        && !product.Contains(request.App.Trim(), StringComparison.OrdinalIgnoreCase)
                        && !msg.Contains(request.App.Trim(), StringComparison.OrdinalIgnoreCase))
                        continue;
                    var atUtc = DateTimeOffset.TryParse(Str(r, "atUtc"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dt)
                        ? dt.ToUniversalTime() : DateTimeOffset.UtcNow;
                    events.Add((atUtc, type, source, product, msg));
                }
            }

            var daily = new JsonArray();
            var today = DateOnly.FromDateTime(DateTime.UtcNow);
            for (var d = days - 1; d >= 0; d--)
            {
                var dateKey = today.AddDays(-d).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                var dayEvents = events.Where(e => e.AtUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) == dateKey).ToList();
                var idx = stabilityByDay.TryGetValue(dateKey, out var scores) && scores.Count > 0 ? Math.Round(scores[^1], 2) : (double?)null;
                daily.Add(new JsonObject
                {
                    ["date"] = dateKey,
                    ["stabilityIndex"] = idx,
                    ["appFailures"] = dayEvents.Count(e => e.Type == "appFailure"),
                    ["systemFailures"] = dayEvents.Count(e => e.Type == "systemFailure"),
                    ["miscFailures"] = dayEvents.Count(e => e.Type == "miscFailure"),
                    ["installs"] = dayEvents.Count(e => e.Type is "appInstall" or "driverInstall" or "osUpdate"),
                    ["warnings"] = dayEvents.Count(e => e.Type == "warning"),
                });
            }

            if (mode == "daily")
            {
                var obj = new JsonObject
                {
                    ["available"] = available,
                    ["reason"] = available ? null : "Reliability Monitor data is empty or disabled by policy on this PC.",
                    ["mode"] = "daily",
                    ["daily"] = daily,
                    ["total"] = events.Count,
                    ["truncated"] = false,
                    ["droppedRows"] = 0,
                };
                return Ok(obj.ToJsonString(DiagnosticQuerySupport.Json));
            }

            var ordered = events.OrderByDescending(e => e.AtUtc).ToList();
            var page = ordered.Skip(offset).Take(limit).ToList();
            var json = DiagnosticQuerySupport.SerializePaged(page, ordered.Count, offset, limit, (slice, nextOffset, truncated, dropped) =>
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
                        ["summary"] = DiagnosticQuerySupport.CapText(e.Summary, 200, out _),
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
    }

    private static string ClassifyReliabilityType(string source, string msg)
    {
        if (source.Contains("Application Error", StringComparison.OrdinalIgnoreCase) || source.Contains("Application Hang", StringComparison.OrdinalIgnoreCase))
            return "appFailure";
        if (source.Contains("BugCheck", StringComparison.OrdinalIgnoreCase) || source.Contains("Kernel-Power", StringComparison.OrdinalIgnoreCase) || msg.Contains("unexpectedly", StringComparison.OrdinalIgnoreCase))
            return "systemFailure";
        if (source.Contains("WindowsUpdate", StringComparison.OrdinalIgnoreCase))
            return "osUpdate";
        if (source.Contains("MsiInstaller", StringComparison.OrdinalIgnoreCase) || source.Contains("AppX", StringComparison.OrdinalIgnoreCase))
            return "appInstall";
        if (source.Contains("Driver", StringComparison.OrdinalIgnoreCase) || source.Contains("PnP", StringComparison.OrdinalIgnoreCase))
            return "driverInstall";
        return "miscFailure";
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

        var script = """
            $ErrorActionPreference = 'SilentlyContinue'
            $items = New-Object System.Collections.Generic.List[object]
            foreach ($rk in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')) {
                $props = Get-ItemProperty $rk -ErrorAction SilentlyContinue
                if ($props) {
                    foreach ($p in $props.PSObject.Properties) {
                        if ($p.Name -like 'PS*') { continue }
                        $items.Add([pscustomobject]@{ name = $p.Name; kind = 'run'; enabled = $true; command = [string]$p.Value; trigger = 'logon' })
                    }
                }
            }
            foreach ($dir in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) {
                if ($dir -and (Test-Path $dir)) {
                    foreach ($f in @(Get-ChildItem $dir -File -ErrorAction SilentlyContinue)) {
                        $items.Add([pscustomobject]@{ name = $f.Name; kind = 'startupFolder'; enabled = $true; command = $f.FullName; trigger = 'logon' })
                    }
                }
            }
            foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\Windows\*' } | Select-Object -First 120)) {
                $act = ($t.Actions | Select-Object -First 1)
                $cmd = if ($act) { "$($act.Execute) $($act.Arguments)".Trim() } else { $null }
                $trig = ($t.Triggers | Select-Object -First 1)
                $items.Add([pscustomobject]@{
                    name = "$($t.TaskPath)$($t.TaskName)"
                    kind = 'scheduledTask'
                    enabled = ($t.State -ne 'Disabled')
                    command = $cmd
                    trigger = if ($trig) { $trig.CimClass.CimClassName } else { 'schedule' }
                })
            }
            foreach ($s in @(Get-CimInstance Win32_Service -Filter "StartMode='Auto'" -ErrorAction SilentlyContinue | Select-Object -First 150)) {
                $items.Add([pscustomobject]@{ name = [string]$s.Name; kind = 'autoService'; enabled = $true; command = [string]$s.PathName; trigger = 'boot' })
            }
            $items | ConvertTo-Json -Depth 3 -Compress
            """;

        var (doc, timedOut, error) = await RunPsJsonAsync(script, cancellationToken).ConfigureAwait(false);
        if (doc is null)
            return timedOut ? Partial("{\"items\":[],\"truncated\":true}", error) : Failed(error ?? "Startup items query failed.");

        using (doc)
        {
            var matched = new List<JsonObject>();
            var countsByKind = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (var el in AsArray(doc.RootElement))
            {
                var name = Str(el, "name") ?? "";
                var kind = Str(el, "kind") ?? "run";
                var enabled = Bool(el, "enabled") ?? true;
                if (!kinds.Contains(kind)) continue;
                if (request.EnabledOnly && !enabled) continue;
                if (!DiagnosticQuerySupport.MatchesFilter(name, request.Name)) continue;

                countsByKind[kind] = countsByKind.GetValueOrDefault(kind) + 1;
                matched.Add(new JsonObject
                {
                    ["name"] = DiagnosticQuerySupport.CapText(name, 200, out _),
                    ["kind"] = kind,
                    ["enabled"] = enabled,
                    ["command"] = DiagnosticQuerySupport.RedactCommandLine(Str(el, "command")),
                    ["trigger"] = Str(el, "trigger"),
                });
            }

            var page = matched.Skip(offset).Take(limit).ToList();
            var countsObj = new JsonObject();
            foreach (var kv in countsByKind) countsObj[kv.Key] = kv.Value;

            var json = DiagnosticQuerySupport.SerializePaged(page, matched.Count, offset, limit, (slice, nextOffset, truncated, dropped) =>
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

        var res = await commands.RunAdminToolAsync(SystemCommandRunner.SystemTool("powercfg.exe"), ["/requests"], cancellationToken).ConfigureAwait(false);
        if (res is null)
            return Failed("powercfg /requests timed out.");
        if (res.ExitCode != 0)
        {
            var err = FirstLine(res.StdErr) ?? FirstLine(res.StdOut) ?? $"powercfg exited with {res.ExitCode}.";
            var isAgentError = (!commands.HasAdminRights && !commands.IsScripted)
                || err.StartsWith("The Agent", StringComparison.OrdinalIgnoreCase)
                || global::RemotePCDiagnostics.Core.Localization.CoreText.SaysAny(err, "Area.CmdRunner.AgentRunError", "Area.CmdRunner.AgentNotRunning", "Area.CmdRunner.AgentChangeFailed");
            return isAgentError ? AgentUnavailable(err) : Failed(err);
        }

        var parsed = ParsePowerCfgRequests(res.StdOut ?? "", wantedTypes);
        var arr = new JsonArray();
        foreach (var r in parsed)
        {
            arr.Add(new JsonObject
            {
                ["type"] = r.Type,
                ["process"] = r.Process,
                ["reason"] = DiagnosticQuerySupport.CapText(DiagnosticQuerySupport.MaskUserPaths(r.Reason), 200, out _),
            });
        }
        var root = new JsonObject
        {
            ["requests"] = arr,
            ["total"] = arr.Count,
            ["truncated"] = false,
        };
        return Ok(root.ToJsonString(DiagnosticQuerySupport.Json));
    }

    public static IReadOnlyList<(string Type, string Process, string? Reason)> ParsePowerCfgRequests(string output, IReadOnlySet<string>? wantedTypes = null)
    {
        var list = new List<(string Type, string Process, string? Reason)>();
        string? section = null;
        string? currentProc = null;

        void Flush()
        {
            if (section is not null && currentProc is not null && (wantedTypes is null || wantedTypes.Contains(section)))
                list.Add((section, currentProc, null));
            currentProc = null;
        }

        foreach (var raw in output.Split(['\r', '\n']))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.Equals("None.", StringComparison.OrdinalIgnoreCase))
            {
                Flush();
                continue;
            }
            if (line.EndsWith(':'))
            {
                Flush();
                var header = line.TrimEnd(':').Trim().ToUpperInvariant();
                section = header switch
                {
                    "DISPLAY" => "display",
                    "SYSTEM" => "system",
                    "AWAYMODE" => "awaymode",
                    "EXECUTION" => "execution",
                    _ => null,
                };
                continue;
            }
            if (section is null) continue;
            if (line.StartsWith('['))
            {
                Flush();
                currentProc = DiagnosticQuerySupport.MaskUserPaths(line) ?? line;
            }
            else if (currentProc is not null)
            {
                if (wantedTypes is null || wantedTypes.Contains(section))
                    list.Add((section, currentProc, line));
                currentProc = null;
            }
        }
        Flush();
        return list;
    }

    [GeneratedRegex(@"Faulting application name:[^,\r\n]+,\s*version:\s*([^,\r\n]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AppVerRegex();

    [GeneratedRegex(@"Faulting module name:[^,\r\n]+,\s*version:\s*([^,\r\n]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ModVerRegex();

    [GeneratedRegex(@"Exception code:\s*(0x[0-9a-fA-F]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ExCodeRegex();

    [GeneratedRegex(@"Fault offset:\s*(0x[0-9a-fA-F]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FaultOffRegex();

    [GeneratedRegex(@"Faulting application path:\s*([^\r\n]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AppPathRegex();

    [GeneratedRegex(@"Faulting module path:\s*([^\r\n]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ModPathRegex();

    [GeneratedRegex(@"Report Id:\s*([0-9a-fA-F\-]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ReportIdRegex();

    [GeneratedRegex(@"Faulting package full name:\s*([^\r\n]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PkgFullNameRegex();

    [GeneratedRegex(@"\bKB\d{6,8}\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KbRegex();

    [GeneratedRegex(@"\b0x[0-9a-fA-F]{8}\b", RegexOptions.CultureInvariant)]
    private static partial Regex HexCodeRegex();

    [GeneratedRegex(@"following apps need to be closed[:\s]+([^\r\n]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AppsNeedClosedRegex();
}
