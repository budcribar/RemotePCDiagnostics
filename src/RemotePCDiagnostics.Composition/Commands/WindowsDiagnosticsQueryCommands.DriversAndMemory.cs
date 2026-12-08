using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using RemotePCDiagnostics.Core.Drivers;
using static RemotePCDiagnostics.Commands.DiagnosticQuerySupport;

namespace RemotePCDiagnostics.Commands;

public sealed partial class WindowsDiagnosticsQueryCommands
{
    private static readonly HashSet<string> ValidDriverIncludes = new(StringComparer.OrdinalIgnoreCase)
    {
        "installed", "problem", "metadata", "events", "installLog", "catalog",
    };

    private static readonly HashSet<string> CatalogStopWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "usb", "pci", "device", "driver", "controller", "generic", "standard", "microsoft", "windows", "system",
        "software", "composite", "root", "hub", "port", "bus", "host", "bridge", "interface", "unknown", "other",
        "corporation", "corp", "inc", "ltd", "technologies", "technology", "co", "for", "and", "the", "with", "series",
    };

    private readonly Lock _catalogGate = new();
    private bool _hasCatalogMemo;
    private VendorDriverScan? _cachedCatalog;
    private DateTimeOffset _cachedCatalogAtUtc;
    private Task<VendorDriverScan?>? _inFlightCatalogScan;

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

        // Optional OEM driver catalog (HP / Lenovo / Dell) with 12-hour memo and 8-second cold wait budget.
        JsonObject? catalog = null;
        if (includes.Contains("catalog"))
        {
            catalog = await QueryDriverCatalogAsync(matched, request, cancellationToken).ConfigureAwait(false);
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
            if (catalog is not null) root["catalog"] = catalog.DeepClone();
            return root;
        });
        return Ok(json);
    }

    private async Task<JsonObject> QueryDriverCatalogAsync(IReadOnlyList<JsonObject> matchedDevices, DriversLookupRequest request, CancellationToken ct)
    {
        if (_vendorDrivers is null)
            return new JsonObject { ["status"] = "unavailable", ["reason"] = "OEM driver catalog is not available on this host." };

        var now = DateTimeOffset.UtcNow;
        Task<VendorDriverScan?> scanTask;
        lock (_catalogGate)
        {
            if (_hasCatalogMemo)
            {
                var ttl = _cachedCatalog?.Problem is not null ? TimeSpan.FromMinutes(5) : _catalogCacheTtl;
                if (now - _cachedCatalogAtUtc < ttl)
                    return FormatCatalogResult(_cachedCatalog, _cachedCatalogAtUtc, matchedDevices, request);
            }

            if (_inFlightCatalogScan is null || _inFlightCatalogScan.IsCompleted)
            {
                // Run decoupled from the per-request cancellation token so a cold catalog download finishes populating the 12h memo.
                var service = _vendorDrivers;
                _inFlightCatalogScan = Task.Run(async () =>
                {
                    var result = await service.ScanAsync(CancellationToken.None).ConfigureAwait(false);
                    lock (_catalogGate)
                    {
                        _cachedCatalog = result;
                        _cachedCatalogAtUtc = DateTimeOffset.UtcNow;
                        _hasCatalogMemo = true;
                    }
                    return result;
                }, CancellationToken.None);
            }
            scanTask = _inFlightCatalogScan;
        }

        if (request.Compact)
        {
            if (!scanTask.IsCompletedSuccessfully)
            {
                return new JsonObject
                {
                    ["status"] = "pending",
                    ["reason"] = "OEM driver catalog scan is warming up in the background; retry once cached or query a single computer.",
                };
            }
            return FormatCatalogResult(scanTask.Result, _cachedCatalogAtUtc, matchedDevices, request);
        }

        if (!scanTask.IsCompleted)
        {
            var finished = await Task.WhenAny(scanTask, Task.Delay(_catalogColdWait, ct)).ConfigureAwait(false);
            if (finished != scanTask)
            {
                return new JsonObject
                {
                    ["status"] = "pending",
                    ["reason"] = "OEM driver catalog scan is still running in the background; call lookup_driver again in a few seconds for cached results.",
                };
            }
        }

        try
        {
            var scan = await scanTask.ConfigureAwait(false);
            DateTimeOffset cachedAt;
            lock (_catalogGate) cachedAt = _cachedCatalogAtUtc;
            return FormatCatalogResult(scan, cachedAt, matchedDevices, request);
        }
        catch (Exception ex)
        {
            return new JsonObject { ["status"] = "unavailable", ["reason"] = CapText(ex.Message, 200, out _) };
        }
    }

    private static JsonObject FormatCatalogResult(
        VendorDriverScan? scan,
        DateTimeOffset cachedAtUtc,
        IReadOnlyList<JsonObject> matchedDevices,
        DriversLookupRequest request)
    {
        if (scan is null)
            return new JsonObject { ["status"] = "unavailable", ["reason"] = "No OEM driver catalog covers this computer's manufacturer." };

        var allPackages = scan.AllPackages ?? scan.Updates;
        if (scan.Problem is not null && scan.Updates.Count == 0 && allPackages.Count == 0)
        {
            return new JsonObject
            {
                ["status"] = "unavailable",
                ["vendor"] = scan.Vendor,
                ["reason"] = scan.Problem,
            };
        }

        var (deviceTokens, hwTokens) = BuildCatalogMatchTokens(matchedDevices, request);
        var hasDeviceFilter = deviceTokens.Count > 0 || hwTokens.Count > 0;

        static JsonObject SerializePkg(VendorDriverUpdate u, string relation) => new()
        {
            ["title"] = CapText(u.Title, 200, out _),
            ["category"] = CapText(u.Category, 120, out _),
            ["relation"] = relation,
            ["installedVersion"] = string.IsNullOrWhiteSpace(u.InstalledVersion) ? null : u.InstalledVersion,
            ["availableVersion"] = string.IsNullOrWhiteSpace(u.AvailableVersion) ? null : u.AvailableVersion,
            ["released"] = u.Released?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            ["packageId"] = string.IsNullOrWhiteSpace(u.PackageId) ? null : u.PackageId,
            ["downloadUrl"] = u.DownloadUrl,
            ["detailsUrl"] = u.DetailsUrl,
            ["sizeBytes"] = u.SizeBytes > 0 ? u.SizeBytes : null,
        };

        var scoredNewer = scan.Updates
            .Select(u => (Pkg: u, Score: ScoreCatalogPackage(u, deviceTokens, hwTokens)))
            .ToList();
        var matchedNewer = hasDeviceFilter ? scoredNewer.Where(x => x.Score > 0).OrderByDescending(x => x.Score).ThenBy(x => x.Pkg.Title, StringComparer.OrdinalIgnoreCase).Take(10).ToList() : [];
        var chosenNewer = matchedNewer.Count > 0
            ? matchedNewer
            : scoredNewer.OrderBy(x => x.Pkg.Title, StringComparer.OrdinalIgnoreCase).Take(request.Compact ? 5 : 15).ToList();

        var newerArr = new JsonArray();
        foreach (var (pkg, _) in chosenNewer)
            newerArr.Add(SerializePkg(pkg, "newer"));

        var matchingArr = new JsonArray();
        if (hasDeviceFilter)
        {
            var matchedAll = allPackages
                .Select(u => (Pkg: u, Score: ScoreCatalogPackage(u, deviceTokens, hwTokens)))
                .Where(x => x.Score > 0)
                .OrderByDescending(x => x.Score)
                .ThenBy(x => x.Pkg.Title, StringComparer.OrdinalIgnoreCase)
                .Take(request.Compact ? 3 : 10);
            foreach (var (pkg, _) in matchedAll)
                matchingArr.Add(SerializePkg(pkg, ClassifyPackageRelation(pkg)));
        }

        var obj = new JsonObject
        {
            ["status"] = "compared",
            ["vendor"] = scan.Vendor,
            ["compared"] = scan.Compared,
            ["cachedAtUtc"] = cachedAtUtc.ToString("O"),
            ["newer"] = newerArr,
            ["matching"] = matchingArr,
            ["allNewerCount"] = scan.Updates.Count,
            ["allPackagesCount"] = allPackages.Count,
        };
        if (scan.Problem is not null) obj["problem"] = scan.Problem;
        return obj;
    }

    private static string ClassifyPackageRelation(VendorDriverUpdate pkg)
    {
        if (string.IsNullOrWhiteSpace(pkg.InstalledVersion))
            return "not_installed";
        var inst = DriverVersion.Parse(pkg.InstalledVersion);
        var avail = DriverVersion.Parse(pkg.AvailableVersion);
        if (inst is null || avail is null)
            return pkg.InstalledVersion.Equals(pkg.AvailableVersion, StringComparison.OrdinalIgnoreCase) ? "same_version" : "available";
        var nInst = DriverVersion.Normalize(inst);
        var nAvail = DriverVersion.Normalize(avail);
        if (nInst < nAvail) return "newer";
        if (nInst == nAvail) return "same_version";
        return "older";
    }

    private static (HashSet<string> Tokens, HashSet<string> HwTokens) BuildCatalogMatchTokens(
        IReadOnlyList<JsonObject> matchedDevices, DriversLookupRequest request)
    {
        var tokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var hwTokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddWords(string? text)
        {
            if (string.IsNullOrWhiteSpace(text)) return;
            foreach (var raw in text.Split([' ', '\t', '-', '_', '/', '\\', '(', ')', ',', '.', ':', ';', '*', '?'], StringSplitOptions.RemoveEmptyEntries))
            {
                if (raw.Length < 3 || CatalogStopWords.Contains(raw)) continue;
                tokens.Add(raw);
            }
        }

        void AddClassSynonyms(string? devClass)
        {
            if (string.IsNullOrWhiteSpace(devClass)) return;
            AddWords(devClass);
            if (devClass.Equals("Biometric", StringComparison.OrdinalIgnoreCase)) { tokens.Add("fingerprint"); tokens.Add("biometric"); }
            else if (devClass.Equals("Net", StringComparison.OrdinalIgnoreCase)) { tokens.Add("wireless"); tokens.Add("wlan"); tokens.Add("wifi"); tokens.Add("ethernet"); tokens.Add("lan"); }
            else if (devClass.Equals("Display", StringComparison.OrdinalIgnoreCase)) { tokens.Add("graphics"); tokens.Add("video"); }
            else if (devClass.Equals("MEDIA", StringComparison.OrdinalIgnoreCase) || devClass.Equals("AudioEndpoint", StringComparison.OrdinalIgnoreCase)) { tokens.Add("audio"); tokens.Add("sound"); }
            else if (devClass.Equals("Camera", StringComparison.OrdinalIgnoreCase) || devClass.Equals("Image", StringComparison.OrdinalIgnoreCase)) { tokens.Add("camera"); tokens.Add("webcam"); }
            else if (devClass.Equals("Mouse", StringComparison.OrdinalIgnoreCase) || devClass.Equals("HIDClass", StringComparison.OrdinalIgnoreCase)) { tokens.Add("touchpad"); }
        }

        void AddHwId(string? id)
        {
            if (string.IsNullOrWhiteSpace(id)) return;
            var clean = id.Trim();
            if (clean.Length >= 6) hwTokens.Add(clean);
            // Extract VEN_xxxx&DEV_xxxx or VID_xxxx&PID_xxxx substring if present.
            foreach (var part in clean.Split('\\', StringSplitOptions.RemoveEmptyEntries))
            {
                if (part.Contains("VEN_", StringComparison.OrdinalIgnoreCase) || part.Contains("VID_", StringComparison.OrdinalIgnoreCase))
                {
                    var segs = part.Split('&');
                    if (segs.Length >= 2) hwTokens.Add($"{segs[0]}&{segs[1]}");
                }
            }
        }

        AddWords(request.Name);
        AddHwId(request.HardwareId);
        AddHwId(request.DeviceId);

        foreach (var d in matchedDevices.Take(10))
        {
            AddWords(d["name"]?.GetValue<string>());
            AddWords(d["provider"]?.GetValue<string>());
            AddClassSynonyms(d["class"]?.GetValue<string>());
            AddHwId(d["hardwareId"]?.GetValue<string>());
            AddHwId(d["deviceId"]?.GetValue<string>());
        }
        return (tokens, hwTokens);
    }

    private static int ScoreCatalogPackage(VendorDriverUpdate pkg, HashSet<string> tokens, HashSet<string> hwTokens)
    {
        var score = 0;
        if (!string.IsNullOrWhiteSpace(pkg.HardwareIds) && hwTokens.Count > 0)
        {
            foreach (var hw in hwTokens)
            {
                if (pkg.HardwareIds.Contains(hw, StringComparison.OrdinalIgnoreCase))
                    score += 10;
            }
        }
        var title = pkg.Title ?? "";
        var category = pkg.Category ?? "";
        foreach (var tok in tokens)
        {
            if (title.Contains(tok, StringComparison.OrdinalIgnoreCase))
                score += 3;
            else if (category.Contains(tok, StringComparison.OrdinalIgnoreCase))
                score += 1;
        }
        return score;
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
