using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using static RemotePCDiagnostics.Commands.DiagnosticQuerySupport;

namespace RemotePCDiagnostics.Commands;

public sealed partial class WindowsDiagnosticsQueryCommands
{
    private static readonly HashSet<string> ValidDriverIncludes = new(StringComparer.OrdinalIgnoreCase)
    {
        "installed", "problem", "metadata", "events", "installLog", "catalog",
    };

    // ---- Phase 3A: drivers.lookup@1 ----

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

        var script = """
            $ErrorActionPreference = 'SilentlyContinue'
            $entities = @(Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue)
            $drivers = @{}
            foreach ($d in @(Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue)) {
                if ($d.DeviceID) { $drivers[$d.DeviceID] = $d }
            }
            $rows = New-Object System.Collections.Generic.List[object]
            foreach ($e in $entities) {
                $did = [string]$e.PNPDeviceID
                $drv = if ($did -and $drivers.ContainsKey($did)) { $drivers[$did] } else { $null }
                $hw = if ($e.HardwareID -and $e.HardwareID.Count -gt 0) { [string]$e.HardwareID[0] } else { $null }
                $dt = if ($drv -and $drv.DriverDate) { try { ([datetime]$drv.DriverDate).ToString('yyyy-MM-dd') } catch { $null } } else { $null }
                $rows.Add([pscustomobject]@{
                    name = [string]$e.Name
                    deviceId = $did
                    hardwareId = $hw
                    class = [string]$e.PNPClass
                    status = [string]$e.Status
                    problemCode = [int]$e.ConfigManagerErrorCode
                    provider = if ($drv) { [string]$drv.DriverProviderName } else { [string]$e.Manufacturer }
                    version = if ($drv) { [string]$drv.DriverVersion } else { $null }
                    date = $dt
                    infName = if ($drv) { [string]$drv.InfName } else { $null }
                    signer = if ($drv) { [string]$drv.Signer } else { $null }
                })
            }
            $rows | ConvertTo-Json -Depth 3 -Compress
            """;

        var (doc, timedOut, error) = await RunPsJsonAsync(script, cancellationToken).ConfigureAwait(false);
        if (doc is null)
            return timedOut ? Partial("{\"installed\":[],\"truncated\":true}", error) : Failed(error ?? "Driver query failed.");

        var matched = new List<JsonObject>();
        var matchTokens = new List<string>();
        using (doc)
        {
            foreach (var el in AsArray(doc.RootElement))
            {
                var name = Str(el, "name") ?? "";
                var devId = Str(el, "deviceId") ?? "";
                var hwId = Str(el, "hardwareId") ?? "";
                var probCode = Int(el, "problemCode") ?? 0;

                if (!string.IsNullOrWhiteSpace(request.Name) && !DiagnosticQuerySupport.MatchesFilter(name, request.Name))
                    continue;
                if (!string.IsNullOrWhiteSpace(request.HardwareId) && !hwId.Contains(request.HardwareId.Trim(), StringComparison.OrdinalIgnoreCase)
                    && !devId.Contains(request.HardwareId.Trim(), StringComparison.OrdinalIgnoreCase))
                    continue;
                if (!string.IsNullOrWhiteSpace(request.DeviceId) && !devId.Equals(request.DeviceId.Trim(), StringComparison.OrdinalIgnoreCase))
                    continue;
                if (request.ProblemCode is { } wantedCode && probCode != wantedCode)
                    continue;

                var row = new JsonObject
                {
                    ["name"] = DiagnosticQuerySupport.CapText(name, 200, out _),
                    ["deviceId"] = devId,
                    ["hardwareId"] = string.IsNullOrWhiteSpace(hwId) ? null : hwId,
                    ["class"] = Str(el, "class"),
                    ["provider"] = Str(el, "provider"),
                    ["version"] = Str(el, "version"),
                    ["date"] = Str(el, "date"),
                    ["status"] = Str(el, "status"),
                };
                if (includes.Contains("problem") || probCode != 0)
                {
                    row["problemCode"] = probCode;
                    row["problemText"] = ConfigManagerProblemText(probCode);
                }
                if (includes.Contains("metadata") || includes.Contains("installed"))
                {
                    row["infName"] = Str(el, "infName");
                    row["signer"] = Str(el, "signer");
                }
                matched.Add(row);
                if (!string.IsNullOrWhiteSpace(devId)) matchTokens.Add(devId);
                if (!string.IsNullOrWhiteSpace(hwId)) matchTokens.Add(hwId);
            }
        }

        // Optional Kernel-PnP / WUDFRd events for matched devices.
        JsonArray? driverEvents = null;
        if (includes.Contains("events") && matchTokens.Count > 0)
        {
            driverEvents = await QueryPnpEventsAsync(matchTokens, windowDays, maxLogLines, cancellationToken).ConfigureAwait(false);
        }

        // Optional setupapi.dev.log section extraction for matched devices.
        JsonObject? installLog = null;
        if (includes.Contains("installLog") && matchTokens.Count > 0)
        {
            installLog = ReadSetupApiSections(matchTokens, request.DeviceId, request.HardwareId, maxLogLines);
        }

        var page = matched.Skip(offset).Take(limit).ToList();
        var json = DiagnosticQuerySupport.SerializePaged(page, matched.Count, offset, limit, (slice, nextOffset, truncated, dropped) =>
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
            if (driverEvents is not null) root["events"] = driverEvents.DeepClone();
            if (installLog is not null) root["installLog"] = installLog.DeepClone();
            return root;
        });
        return Ok(json);
    }

    private async Task<JsonArray> QueryPnpEventsAsync(IReadOnlyList<string> tokens, int windowDays, int maxLines, CancellationToken ct)
    {
        var msWindow = (long)windowDays * 24L * 3600L * 1000L;
        var script = $$"""
            $ErrorActionPreference = 'SilentlyContinue'
            $out = New-Object System.Collections.Generic.List[object]
            foreach ($log in @('System','Microsoft-Windows-Kernel-PnP/Configuration')) {
                $xpath = if ($log -eq 'System') { "*[System[(EventID=219 or Provider[@Name='Microsoft-Windows-Kernel-PnP']) and TimeCreated[timediff(@SystemTime) <= {{msWindow}}]]]" }
                         else { "*[System[TimeCreated[timediff(@SystemTime) <= {{msWindow}}]]]" }
                Get-WinEvent -LogName $log -FilterXPath $xpath -MaxEvents 200 -ErrorAction SilentlyContinue | ForEach-Object {
                    $out.Add([pscustomobject]@{
                        atUtc = $_.TimeCreated.ToUniversalTime().ToString('O')
                        eventId = [int]$_.Id
                        text = [string]$_.Message
                    })
                }
            }
            $out | ConvertTo-Json -Depth 3 -Compress
            """;
        var (doc, _, _) = await RunPsJsonAsync(script, ct, TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        var arr = new JsonArray();
        if (doc is null) return arr;
        using (doc)
        {
            foreach (var el in AsArray(doc.RootElement))
            {
                var text = DiagnosticQuerySupport.MaskUserPaths(Str(el, "text")) ?? "";
                if (!tokens.Any(t => text.Contains(t, StringComparison.OrdinalIgnoreCase)))
                    continue;
                arr.Add(new JsonObject
                {
                    ["atUtc"] = Str(el, "atUtc"),
                    ["eventId"] = Int(el, "eventId") ?? 0,
                    ["text"] = DiagnosticQuerySupport.CapText(text, 300, out _),
                });
                if (arr.Count >= maxLines) break;
            }
        }
        return arr;
    }

    /// <summary>Extracts matching device sections (delimited by >>> / &lt;&lt;&lt;) from C:\Windows\INF\setupapi.dev.log.</summary>
    public static JsonObject ReadSetupApiSections(IReadOnlyList<string> matchTokens, string? requestedDeviceId, string? requestedHardwareId, int maxLines, string? logPathOverride = null)
    {
        var path = logPathOverride ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF", "setupapi.dev.log");
        var matchedBy = !string.IsNullOrWhiteSpace(requestedDeviceId) ? "deviceId" : !string.IsNullOrWhiteSpace(requestedHardwareId) ? "hardwareId" : "deviceId";
        if (!File.Exists(path))
            return new JsonObject { ["source"] = Path.GetFileName(path), ["lines"] = new JsonArray(), ["matchedBy"] = matchedBy, ["truncated"] = false };

        try
        {
            var (allLines, scanTruncated) = DiagnosticQuerySupport.ReadTailLines(path, 2 * 1024 * 1024);
            var matchedLines = new List<(int LineNo, string Text)>();
            var currentSection = new List<(int LineNo, string Text)>();
            var sectionMatches = false;

            void FlushSection()
            {
                if (sectionMatches && currentSection.Count > 0)
                    matchedLines.AddRange(currentSection);
                currentSection.Clear();
                sectionMatches = false;
            }

            foreach (var (lineNo, text) in allLines)
            {
                var trimmed = text.TrimStart();
                if (trimmed.StartsWith(">>>  [", StringComparison.Ordinal))
                    FlushSection();

                currentSection.Add((lineNo, text));
                if (!sectionMatches && matchTokens.Any(tok => text.Contains(tok, StringComparison.OrdinalIgnoreCase)))
                    sectionMatches = true;

                if (trimmed.StartsWith("<<<  [Exit status:", StringComparison.Ordinal))
                    FlushSection();
            }
            FlushSection();

            var truncated = scanTruncated || matchedLines.Count > maxLines;
            var kept = matchedLines.Count > maxLines ? matchedLines.Skip(matchedLines.Count - maxLines).ToList() : matchedLines;
            var arr = new JsonArray();
            foreach (var (lineNo, text) in kept)
            {
                arr.Add(new JsonObject
                {
                    ["lineNo"] = lineNo,
                    ["text"] = DiagnosticQuerySupport.CapText(DiagnosticQuerySupport.MaskUserPaths(text), 300, out _),
                });
            }
            return new JsonObject
            {
                ["source"] = Path.GetFileName(path),
                ["lines"] = arr,
                ["matchedBy"] = matchedBy,
                ["truncated"] = truncated,
                ["nextLine"] = matchedLines.Count > maxLines ? kept[^1].LineNo + 1 : null,
            };
        }
        catch (UnauthorizedAccessException)
        {
            return new JsonObject { ["source"] = Path.GetFileName(path), ["lines"] = new JsonArray(), ["matchedBy"] = matchedBy, ["truncated"] = false, ["error"] = "access_denied" };
        }
        catch (IOException ex)
        {
            return new JsonObject { ["source"] = Path.GetFileName(path), ["lines"] = new JsonArray(), ["matchedBy"] = matchedBy, ["truncated"] = false, ["error"] = ex.Message };
        }
    }

    internal static string ConfigManagerProblemText(int code) => code switch
    {
        0 => "Working properly",
        1 => "This device is not configured correctly (Code 1).",
        10 => "This device cannot start (Code 10).",
        12 => "This device cannot find enough free resources that it can use (Code 12).",
        14 => "This device cannot work properly until you restart your computer (Code 14).",
        18 => "Reinstall the drivers for this device (Code 18).",
        22 => "This device is disabled (Code 22).",
        28 => "The drivers for this device are not installed (Code 28).",
        31 => "This device is not working properly because Windows cannot load the drivers required (Code 31).",
        39 => "Windows cannot load the device driver for this hardware (Code 39).",
        43 => "Windows has stopped this device because it has reported problems (Code 43).",
        45 => "Currently, this hardware device is not connected to the computer (Code 45).",
        52 => "Windows cannot verify the digital signature for the drivers required for this device (Code 52).",
        _ => $"Device reported ConfigManager error code {code}.",
    };

    // ---- Phase 3B: processes.memory@1 ----

    public Task<DiagnosticsQueryReply> ProcessesMemoryAsync(ProcessesMemoryRequest request, CancellationToken cancellationToken) =>
        ExecuteProcessMemoryAsync(request, CaptureProcessSnapshotAsync, cancellationToken);

    private async Task<(DateTimeOffset AtUtc, JsonObject Totals, List<ProcessMemorySample> Procs)?> CaptureProcessSnapshotAsync(bool includePaths, bool includeCmdLine, CancellationToken ct)
    {
        var includeCmdPs = includeCmdLine ? "$true" : "$false";
        var includePathPs = includePaths ? "$true" : "$false";
        var script = $$"""
            $ErrorActionPreference = 'SilentlyContinue'
            $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
            $totalMB = if ($os) { [math]::Round($os.TotalVisibleMemorySize / 1024.0, 1) } else { 0 }
            $freeMB = if ($os) { [math]::Round($os.FreePhysicalMemory / 1024.0, 1) } else { 0 }
            $usedMB = [math]::Round($totalMB - $freeMB, 1)
            $usedPct = if ($totalMB -gt 0) { [math]::Round(($usedMB / $totalMB) * 100.0, 1) } else { 0 }
            $commitLimitMB = if ($os) { [math]::Round($os.TotalVirtualMemorySize / 1024.0, 1) } else { 0 }
            $commitFreeMB = if ($os) { [math]::Round($os.FreeVirtualMemory / 1024.0, 1) } else { 0 }
            $commitMB = [math]::Round($commitLimitMB - $commitFreeMB, 1)
            $uptimeSec = if ($os -and $os.LastBootUpTime) { [int][math]::Max(0, ((Get-Date) - $os.LastBootUpTime).TotalSeconds) } else { 0 }
            $cmdMap = @{}
            if ({{includeCmdPs}}) {
                foreach ($wp in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
                    $cmdMap[[int]$wp.ProcessId] = [string]$wp.CommandLine
                }
            }
            $procs = @(Get-Process -ErrorAction SilentlyContinue)
            $list = New-Object System.Collections.Generic.List[object]
            foreach ($p in $procs) {
                $st = $null; try { $st = $p.StartTime.ToUniversalTime().ToString('O') } catch {}
                $path = $null; $ver = $null; $pub = $null
                if ({{includePathPs}}) {
                    try { $path = $p.MainModule.FileName } catch {}
                }
                try { $vi = $p.MainModule.FileVersionInfo; $ver = $vi.FileVersion; $pub = $vi.CompanyName } catch {}
                $cmd = if ($cmdMap.ContainsKey($p.Id)) { $cmdMap[$p.Id] } else { $null }
                $list.Add([pscustomobject]@{
                    pid = $p.Id
                    name = $p.ProcessName
                    privateMB = [math]::Round($p.PrivateMemorySize64 / 1MB, 2)
                    workingSetMB = [math]::Round($p.WorkingSet64 / 1MB, 2)
                    handles = $p.HandleCount
                    threads = $p.Threads.Count
                    cpuSec = [math]::Round($p.TotalProcessorTime.TotalSeconds, 1)
                    startTimeUtc = $st
                    path = $path
                    version = $ver
                    publisher = $pub
                    commandLine = $cmd
                })
            }
            [pscustomobject]@{
                atUtc = (Get-Date).ToUniversalTime().ToString('O')
                totals = [pscustomobject]@{
                    ramUsedPct = $usedPct
                    usedMB = $usedMB
                    freeMB = $freeMB
                    usableMB = $totalMB
                    commitMB = $commitMB
                    commitLimitMB = $commitLimitMB
                    processCount = $procs.Count
                    uptimeSec = $uptimeSec
                }
                processes = $list
            } | ConvertTo-Json -Depth 4 -Compress
            """;

        var (doc, _, _) = await RunPsJsonAsync(script, ct, TimeSpan.FromSeconds(12)).ConfigureAwait(false);
        if (doc is null) return null;
        using (doc)
        {
            var root = doc.RootElement;
            var atUtc = DateTimeOffset.TryParse(Str(root, "atUtc"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dt)
                ? dt.ToUniversalTime()
                : DateTimeOffset.UtcNow;
            var totals = root.TryGetProperty("totals", out var tEl)
                ? JsonNode.Parse(tEl.GetRawText()) as JsonObject ?? new JsonObject()
                : new JsonObject();
            var list = new List<ProcessMemorySample>();
            if (root.TryGetProperty("processes", out var pEl))
            {
                foreach (var el in AsArray(pEl))
                {
                    DateTimeOffset? st = DateTimeOffset.TryParse(Str(el, "startTimeUtc"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var sdt)
                        ? sdt.ToUniversalTime()
                        : null;
                    list.Add(new ProcessMemorySample(
                        Int(el, "pid") ?? 0,
                        Str(el, "name") ?? "",
                        Dbl(el, "privateMB") ?? 0,
                        Dbl(el, "workingSetMB") ?? 0,
                        Int(el, "handles") ?? 0,
                        Int(el, "threads") ?? 0,
                        Dbl(el, "cpuSec") ?? 0,
                        st,
                        Str(el, "path"),
                        Str(el, "version"),
                        Str(el, "publisher"),
                        Str(el, "commandLine")));
                }
            }
            return (atUtc, totals, list);
        }
    }
}
