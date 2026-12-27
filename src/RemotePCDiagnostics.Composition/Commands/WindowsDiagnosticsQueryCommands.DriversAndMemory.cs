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
        "installed", "problem", "metadata", "events", "installLog", "catalog", "driverStore", "installRecords",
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

    private static readonly TimeSpan PnpSnapshotCacheTtl = TimeSpan.FromSeconds(45);
    private sealed record CachedPnpDevice(
        string Name, string DeviceId, string HardwareId, string? Class, string? Status,
        int ProblemCode, string? Provider, string? Version, string? Date, string? InfName, string? Signer);
    private readonly Lock _pnpGate = new();
    private IReadOnlyList<CachedPnpDevice>? _cachedPnpDevices;
    private DateTimeOffset _cachedPnpAtUtc;

    // ---- Phase 3A: drivers.lookup@1 ----

    public async Task<DiagnosticsQueryReply> DriversLookupAsync(DriversLookupRequest request, CancellationToken cancellationToken)
    {
        var includes = (request.Include is { Count: > 0 } ? request.Include : ["installed", "problem", "catalog"])
            .Select(s => s.Trim())
            .Where(s => s.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var inc in includes)
        {
            if (!ValidDriverIncludes.Contains(inc))
                return Invalid($"Unknown include value '{inc}'. Allowed: {string.Join(", ", ValidDriverIncludes)}.");
        }

        var hasDeviceQuery = !string.IsNullOrWhiteSpace(request.Name)
            || !string.IsNullOrWhiteSpace(request.HardwareId)
            || !string.IsNullOrWhiteSpace(request.DeviceId)
            || request.ProblemCode is not null;
        var hasLogFilter = !string.IsNullOrWhiteSpace(request.LogFilter);
        var hasStandaloneSection = includes.Contains("driverStore") || includes.Contains("installRecords");
        if (!hasDeviceQuery && !hasLogFilter && !hasStandaloneSection)
            return Invalid("Pass at least one of name, hardwareId, deviceId, problemCode, or logFilter (or include driverStore/installRecords).");

        if (request.Compact)
        {
            includes.Remove("installLog");
            includes.Remove("events");
            includes.Remove("driverStore");
            includes.Remove("installRecords");
        }

        var windowDays = Math.Clamp(request.WindowDays, 1, 30);
        var maxLogLines = Math.Clamp(request.MaxLogLines, 1, 100);
        var offset = Math.Max(0, request.Offset);
        var limit = request.Compact ? Math.Min(5, Math.Clamp(request.Limit, 1, 50)) : Math.Clamp(request.Limit, 1, 50);

        var allDevices = new List<JsonObject>();
        var matched = new List<JsonObject>();
        var matchTokens = new List<string>();
        var needPnpQuery = hasDeviceQuery || includes.Contains("installed") || includes.Contains("problem") || includes.Contains("driverStore");

        // Pre-warm a cold OEM driver catalog scan in parallel with the PnP query so they overlap instead of running back-to-back.
        if (includes.Contains("catalog"))
            PrewarmDriverCatalogScan();

        if (needPnpQuery)
        {
            IReadOnlyList<CachedPnpDevice>? pnpList = null;
            if (!commands.IsScripted)
            {
                lock (_pnpGate)
                {
                    if (_cachedPnpDevices is not null && DateTimeOffset.UtcNow - _cachedPnpAtUtc < PnpSnapshotCacheTtl)
                        pnpList = _cachedPnpDevices;
                }
            }

            if (pnpList is null)
            {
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
                if (doc is null && hasDeviceQuery)
                    return timedOut ? Partial("{\"installed\":[],\"truncated\":true}", error) : Failed(error ?? "Driver query failed.");

                if (doc is not null)
                {
                    var parsed = new List<CachedPnpDevice>();
                    using (doc)
                    {
                        foreach (var el in AsArray(doc.RootElement))
                        {
                            parsed.Add(new CachedPnpDevice(
                                Str(el, "name") ?? "",
                                Str(el, "deviceId") ?? "",
                                Str(el, "hardwareId") ?? "",
                                Str(el, "class"),
                                Str(el, "status"),
                                Int(el, "problemCode") ?? 0,
                                Str(el, "provider"),
                                Str(el, "version"),
                                Str(el, "date"),
                                Str(el, "infName"),
                                Str(el, "signer")));
                        }
                    }
                    pnpList = parsed;
                    if (!commands.IsScripted && parsed.Count > 0)
                    {
                        lock (_pnpGate)
                        {
                            _cachedPnpDevices = parsed;
                            _cachedPnpAtUtc = DateTimeOffset.UtcNow;
                        }
                    }
                }
            }

            if (pnpList is not null)
            {
                foreach (var d in pnpList)
                {
                    var row = new JsonObject
                    {
                        ["name"] = DiagnosticQuerySupport.CapText(d.Name, 200, out _),
                        ["deviceId"] = d.DeviceId,
                        ["hardwareId"] = string.IsNullOrWhiteSpace(d.HardwareId) ? null : d.HardwareId,
                        ["class"] = d.Class,
                        ["provider"] = d.Provider,
                        ["version"] = d.Version,
                        ["date"] = d.Date,
                        ["status"] = d.Status,
                    };
                    if (includes.Contains("problem") || d.ProblemCode != 0)
                    {
                        row["problemCode"] = d.ProblemCode;
                        row["problemText"] = ConfigManagerProblemText(d.ProblemCode);
                    }
                    if (includes.Contains("metadata") || includes.Contains("installed") || includes.Contains("driverStore"))
                    {
                        row["infName"] = d.InfName;
                        row["signer"] = d.Signer;
                    }
                    allDevices.Add(row);

                    if (!hasDeviceQuery)
                        continue;
                    if (!string.IsNullOrWhiteSpace(request.Name) && !DiagnosticQuerySupport.MatchesFilter(d.Name, request.Name))
                        continue;
                    if (!string.IsNullOrWhiteSpace(request.HardwareId) && !d.HardwareId.Contains(request.HardwareId.Trim(), StringComparison.OrdinalIgnoreCase)
                        && !d.DeviceId.Contains(request.HardwareId.Trim(), StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (!string.IsNullOrWhiteSpace(request.DeviceId) && !d.DeviceId.Equals(request.DeviceId.Trim(), StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (request.ProblemCode is { } wantedCode && d.ProblemCode != wantedCode)
                        continue;

                    matched.Add(row);
                    if (!string.IsNullOrWhiteSpace(d.DeviceId)) matchTokens.Add(d.DeviceId);
                    if (!string.IsNullOrWhiteSpace(d.HardwareId)) matchTokens.Add(d.HardwareId);
                }
            }
        }

        // Run optional follow-up sections in parallel instead of sequentially.
        Task<JsonArray>? driverEventsTask = includes.Contains("events") && matchTokens.Count > 0
            ? QueryPnpEventsAsync(matchTokens, windowDays, maxLogLines, cancellationToken)
            : null;

        JsonObject? installLog = null;
        if (includes.Contains("installLog"))
        {
            var logTokens = new List<string>();
            if (hasLogFilter) logTokens.Add(request.LogFilter!.Trim());
            logTokens.AddRange(matchTokens);
            if (logTokens.Count == 0)
            {
                if (!string.IsNullOrWhiteSpace(request.DeviceId)) logTokens.Add(request.DeviceId.Trim());
                else if (!string.IsNullOrWhiteSpace(request.HardwareId)) logTokens.Add(request.HardwareId.Trim());
                else if (!string.IsNullOrWhiteSpace(request.Name)) logTokens.Add(request.Name.Trim());
            }
            if (logTokens.Count > 0)
            {
                var startLine = request.LogOffset is { } lo ? Math.Max(0, lo) : offset;
                installLog = ReadSetupApiSections(logTokens, request.DeviceId, request.HardwareId, maxLogLines,
                    _setupApiLogPathOverride, startLine: startLine, requestedLogFilter: request.LogFilter);
            }
        }

        Task<JsonObject>? driverStoreTask = includes.Contains("driverStore")
            ? QueryDriverStoreAsync(allDevices, request.LogFilter ?? request.Name, offset, limit, cancellationToken)
            : null;

        // Optional RPCD per-SoftPaq install audit records (persisted across restarts).
        JsonArray? installRecords = null;
        if (includes.Contains("installRecords"))
        {
            installRecords = BuildInstallRecordsJson(request.LogFilter ?? request.Name, limit);
        }

        Task<JsonObject>? catalogTask = includes.Contains("catalog")
            ? QueryDriverCatalogAsync(matched, request, cancellationToken)
            : null;

        var pendingTasks = new List<Task>(3);
        if (driverEventsTask is not null) pendingTasks.Add(driverEventsTask);
        if (driverStoreTask is not null) pendingTasks.Add(driverStoreTask);
        if (catalogTask is not null) pendingTasks.Add(catalogTask);
        if (pendingTasks.Count > 0)
            await Task.WhenAll(pendingTasks).ConfigureAwait(false);
        var driverEvents = driverEventsTask is not null ? await driverEventsTask.ConfigureAwait(false) : null;
        var driverStore = driverStoreTask is not null ? await driverStoreTask.ConfigureAwait(false) : null;
        var catalog = catalogTask is not null ? await catalogTask.ConfigureAwait(false) : null;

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
            if (driverStore is not null) root["driverStore"] = driverStore.DeepClone();
            if (installRecords is not null) root["installRecords"] = installRecords.DeepClone();
            if (catalog is not null) root["catalog"] = catalog.DeepClone();
            return root;
        });
        return Ok(json);
    }

    private void PrewarmDriverCatalogScan()
    {
        if (_vendorDrivers is null) return;
        var now = DateTimeOffset.UtcNow;
        lock (_catalogGate)
        {
            if (_hasCatalogMemo)
            {
                var ttl = _cachedCatalog?.Problem is not null ? TimeSpan.FromMinutes(5) : _catalogCacheTtl;
                if (now - _cachedCatalogAtUtc < ttl)
                    return;
            }
            if (_inFlightCatalogScan is not null && !_inFlightCatalogScan.IsCompleted)
                return;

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
            });
        }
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
            ["packageVersion"] = string.IsNullOrWhiteSpace(u.PackageVersion) ? null : u.PackageVersion,
            ["boundDriverInf"] = string.IsNullOrWhiteSpace(u.BoundDriverInf) ? null : u.BoundDriverInf,
            ["boundDriverVersion"] = string.IsNullOrWhiteSpace(u.BoundDriverVersion) ? null : u.BoundDriverVersion,
            ["hardwarePresent"] = u.HardwarePresent,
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

    /// <summary>
    /// Extracts matching sections (delimited by <c>&gt;&gt;&gt;</c> / <c>&lt;&lt;&lt;</c>) from <c>C:\Windows\INF\setupapi.dev.log</c>,
    /// supporting device/hardware tokens or arbitrary text/path filters (e.g. <c>sp173984</c>, <c>C:\SWSetup\</c>) and forward line paging
    /// via <paramref name="startLine"/> (pass <c>nextLine</c> from the previous reply to advance).
    /// </summary>
    public static JsonObject ReadSetupApiSections(
        IReadOnlyList<string> matchTokens,
        string? requestedDeviceId,
        string? requestedHardwareId,
        int maxLines,
        string? logPathOverride = null,
        int startLine = 0,
        string? requestedLogFilter = null)
    {
        var path = logPathOverride ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF", "setupapi.dev.log");
        var matchedBy = !string.IsNullOrWhiteSpace(requestedLogFilter) ? "logFilter"
            : !string.IsNullOrWhiteSpace(requestedDeviceId) ? "deviceId"
            : !string.IsNullOrWhiteSpace(requestedHardwareId) ? "hardwareId"
            : "deviceId";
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
                if (trimmed.StartsWith(">>>  [", StringComparison.Ordinal) || trimmed.StartsWith(">>> [", StringComparison.Ordinal))
                    FlushSection();

                currentSection.Add((lineNo, text));
                if (!sectionMatches && matchTokens.Any(tok => text.Contains(tok, StringComparison.OrdinalIgnoreCase)))
                    sectionMatches = true;

                if (trimmed.StartsWith("<<<  [Exit status:", StringComparison.Ordinal) || trimmed.StartsWith("<<< [Exit status:", StringComparison.Ordinal))
                    FlushSection();
            }
            FlushSection();

            var effectiveStart = Math.Max(0, startLine);
            var filtered = effectiveStart > 0
                ? matchedLines.Where(l => l.LineNo >= effectiveStart).ToList()
                : matchedLines;
            var hasMore = filtered.Count > maxLines;
            var kept = hasMore ? filtered.Take(maxLines).ToList() : filtered;
            var truncated = scanTruncated || hasMore;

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
                ["totalMatchedLines"] = matchedLines.Count,
                ["startLine"] = effectiveStart,
                ["truncated"] = truncated,
                ["nextLine"] = hasMore && kept.Count > 0 ? kept[^1].LineNo + 1 : null,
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

    private async Task<JsonObject> QueryDriverStoreAsync(
        IReadOnlyList<JsonObject> allDevices,
        string? filter,
        int offset,
        int limit,
        CancellationToken ct)
    {
        var pr = await commands.RunAsync(Core.Areas.SystemCommandRunner.SystemTool("pnputil.exe"), ["/enum-drivers"], ct).ConfigureAwait(false);
        if (pr is null || pr.ExitCode != 0)
        {
            return new JsonObject
            {
                ["entries"] = new JsonArray(),
                ["total"] = 0,
                ["error"] = pr is null ? "pnputil /enum-drivers did not finish." : FirstLine(pr.StdErr) ?? $"pnputil exited with code {pr.ExitCode}.",
            };
        }

        var entries = ParsePnpUtilEnumDrivers(pr.StdOut, allDevices);
        if (!string.IsNullOrWhiteSpace(filter))
        {
            var f = filter.Trim();
            entries = entries.Where(e =>
                (e["publishedName"]?.GetValue<string>()?.Contains(f, StringComparison.OrdinalIgnoreCase) ?? false)
                || (e["originalName"]?.GetValue<string>()?.Contains(f, StringComparison.OrdinalIgnoreCase) ?? false)
                || (e["provider"]?.GetValue<string>()?.Contains(f, StringComparison.OrdinalIgnoreCase) ?? false)
                || (e["className"]?.GetValue<string>()?.Contains(f, StringComparison.OrdinalIgnoreCase) ?? false)
                || (e["driverVer"]?.GetValue<string>()?.Contains(f, StringComparison.OrdinalIgnoreCase) ?? false)
                || (e["devices"] is JsonArray devs && devs.Any(d =>
                    (d?["name"]?.GetValue<string>()?.Contains(f, StringComparison.OrdinalIgnoreCase) ?? false)
                    || (d?["deviceId"]?.GetValue<string>()?.Contains(f, StringComparison.OrdinalIgnoreCase) ?? false))))
                .ToList();
        }

        var slice = entries.Skip(offset).Take(limit).ToList();
        var arr = new JsonArray();
        foreach (var e in slice) arr.Add(e.DeepClone());
        var hasMore = offset + slice.Count < entries.Count;
        return new JsonObject
        {
            ["entries"] = arr,
            ["total"] = entries.Count,
            ["offset"] = offset,
            ["limit"] = limit,
            ["nextOffset"] = hasMore ? offset + slice.Count : null,
            ["truncated"] = hasMore,
        };
    }

    /// <summary>
    /// Parses <c>pnputil /enum-drivers</c> stdout into structured driver-store entries, cross-referencing each <c>oem*.inf</c>
    /// with the present PnP devices currently bound to it.
    /// </summary>
    public static List<JsonObject> ParsePnpUtilEnumDrivers(string? output, IReadOnlyList<JsonObject>? allDevices = null)
    {
        var result = new List<JsonObject>();
        if (string.IsNullOrWhiteSpace(output)) return result;

        var devicesByInf = new Dictionary<string, List<JsonObject>>(StringComparer.OrdinalIgnoreCase);
        if (allDevices is not null)
        {
            foreach (var d in allDevices)
            {
                var inf = d["infName"]?.GetValue<string>()?.Trim();
                if (string.IsNullOrWhiteSpace(inf)) continue;
                if (!devicesByInf.TryGetValue(inf, out var list))
                    devicesByInf[inf] = list = [];
                list.Add(new JsonObject
                {
                    ["deviceId"] = d["deviceId"]?.GetValue<string>(),
                    ["name"] = d["name"]?.GetValue<string>(),
                    ["version"] = d["version"]?.GetValue<string>(),
                });
            }
        }

        string? published = null, original = null, provider = null, className = null, driverVersionRaw = null, signer = null;

        void Flush()
        {
            if (string.IsNullOrWhiteSpace(published)) return;
            string? driverDate = null;
            string? driverVersion = null;
            string? driverVer = null;
            if (!string.IsNullOrWhiteSpace(driverVersionRaw))
            {
                var parts = driverVersionRaw.Trim().Split([' ', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                if (parts.Length >= 2)
                {
                    driverDate = parts[0];
                    driverVersion = parts[1];
                    driverVer = $"{driverDate}, {driverVersion}";
                }
                else
                {
                    driverVersion = driverVersionRaw.Trim();
                    driverVer = driverVersion;
                }
            }
            var devs = new JsonArray();
            if (devicesByInf.TryGetValue(published, out var bound))
            {
                foreach (var b in bound) devs.Add(b.DeepClone());
            }
            result.Add(new JsonObject
            {
                ["publishedName"] = published.ToLowerInvariant(),
                ["originalName"] = original,
                ["provider"] = provider,
                ["className"] = className,
                ["driverDate"] = driverDate,
                ["driverVersion"] = driverVersion,
                ["driverVer"] = driverVer,
                ["signer"] = signer,
                ["devices"] = devs,
            });
            published = original = provider = className = driverVersionRaw = signer = null;
        }

        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0)
            {
                Flush();
                continue;
            }
            var colon = line.IndexOf(':');
            if (colon <= 0) continue;
            var key = line[..colon].Trim();
            var val = line[(colon + 1)..].Trim();
            if (IsPnpPublishedKey(key) || (published is null && val.StartsWith("oem", StringComparison.OrdinalIgnoreCase) && val.EndsWith(".inf", StringComparison.OrdinalIgnoreCase)))
            {
                Flush();
                published = val;
            }
            else if (IsPnpOriginalKey(key))
                original = val;
            else if (IsPnpProviderKey(key))
                provider = val;
            else if (IsPnpClassKey(key))
                className = val;
            else if (IsPnpVersionKey(key))
                driverVersionRaw = val;
            else if (IsPnpSignerKey(key))
                signer = val;
        }
        Flush();
        return result;
    }

    private static bool MatchesAny(string key, params string[] names) =>
        names.Any(n => key.Equals(n, StringComparison.OrdinalIgnoreCase));

    private static bool IsPnpPublishedKey(string key) => MatchesAny(key,
        "Published Name", "Veröffentlichter Name", "Nombre publicado", "Nom publié", "Nome publicado", "公開名", "发布名称");
    private static bool IsPnpOriginalKey(string key) => MatchesAny(key,
        "Original Name", "Originalname", "Nombre original", "Nom d'origine", "Nome original", "元の名前", "原始名称");
    private static bool IsPnpProviderKey(string key) => MatchesAny(key,
        "Provider Name", "Anbietername", "Nombre del proveedor", "Nom du fournisseur", "Nome do provedor", "プロバイダー名", "提供程序名称");
    private static bool IsPnpClassKey(string key) => MatchesAny(key,
        "Class Name", "Klassenname", "Nombre de clase", "Nom de la classe", "Nome da classe", "クラス名", "类名");
    private static bool IsPnpVersionKey(string key) => MatchesAny(key,
        "Driver Version", "Treiberversion", "Versión del controlador", "Version du pilote", "Versão do driver", "ドライバーのバージョン", "驱动程序版本");
    private static bool IsPnpSignerKey(string key) => MatchesAny(key,
        "Signer Name", "Signaturgebername", "Nombre del firmante", "Nom du signataire", "Nome do signatário", "署名者名", "签名者名称");

    private JsonArray BuildInstallRecordsJson(string? filter, int limit)
    {
        var arr = new JsonArray();
        var records = _vendorInstalls?.Records ?? [];
        var filtered = string.IsNullOrWhiteSpace(filter)
            ? records
            : records.Where(r =>
                r.PackageId.Contains(filter.Trim(), StringComparison.OrdinalIgnoreCase)
                || r.Title.Contains(filter.Trim(), StringComparison.OrdinalIgnoreCase)
                || r.Vendor.Contains(filter.Trim(), StringComparison.OrdinalIgnoreCase)
                || r.Outcome.Contains(filter.Trim(), StringComparison.OrdinalIgnoreCase)
                || r.InfResults.Any(i => i.InfName.Contains(filter.Trim(), StringComparison.OrdinalIgnoreCase)
                    || (i.PublishedInf?.Contains(filter.Trim(), StringComparison.OrdinalIgnoreCase) ?? false)));

        foreach (var rec in filtered.Take(limit))
        {
            var pnpArr = new JsonArray();
            foreach (var c in rec.PnpUtilCalls)
                pnpArr.Add(new JsonObject { ["arguments"] = c.Arguments, ["exitCode"] = c.ExitCode });

            var infArr = new JsonArray();
            foreach (var inf in rec.InfResults)
            {
                infArr.Add(new JsonObject
                {
                    ["infName"] = inf.InfName,
                    ["publishedInf"] = inf.PublishedInf,
                    ["driverVersion"] = inf.DriverVersion,
                    ["importOutcome"] = inf.ImportOutcome,
                    ["exitCode"] = inf.ExitCode,
                    ["deviceUpdated"] = inf.DeviceUpdated,
                    ["noDevicesUpdated"] = inf.NoDevicesUpdated,
                    ["rebootRequired"] = inf.RebootRequired,
                    ["deviceId"] = inf.DeviceId,
                    ["componentLabel"] = inf.ComponentLabel,
                    ["previousInf"] = inf.PreviousInf,
                    ["newInf"] = inf.NewInf,
                    ["previousVersion"] = inf.PreviousVersion,
                    ["newVersion"] = inf.NewVersion,
                });
            }

            var rebootArr = new JsonArray();
            foreach (var rc in rec.RebootComponents) rebootArr.Add(rc);

            arr.Add(new JsonObject
            {
                ["timestampUtc"] = rec.TimestampUtc.ToString("O"),
                ["vendor"] = rec.Vendor,
                ["packageId"] = rec.PackageId,
                ["title"] = CapText(rec.Title, 200, out _),
                ["downloadUrl"] = rec.DownloadUrl,
                ["downloadOk"] = rec.DownloadOk,
                ["stagedBytes"] = rec.StagedBytes,
                ["signatureVerified"] = rec.SignatureVerified,
                ["sha256"] = rec.Sha256,
                ["hashVerified"] = rec.HashVerified,
                ["softPaqExitCode"] = rec.SoftPaqExitCode,
                ["method"] = rec.Method,
                ["outcome"] = rec.Outcome,
                ["outcomeReason"] = CapText(rec.OutcomeReason, 1000, out _),
                ["rebootRequired"] = rec.RebootRequired,
                ["rebootComponents"] = rebootArr,
                ["boundDriverInfBefore"] = rec.BoundDriverInfBefore,
                ["boundDriverVersionBefore"] = rec.BoundDriverVersionBefore,
                ["packageVersion"] = rec.PackageVersion,
                ["pnputilCalls"] = pnpArr,
                ["infResults"] = infArr,
            });
        }
        return arr;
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
