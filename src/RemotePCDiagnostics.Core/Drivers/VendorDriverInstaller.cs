using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Drivers;

/// <summary>
/// Shared target encoding, OEM host/signature validation, device-to-package matching, and elevated Agent
/// stage/install execution for <see cref="Areas.RemediationKind.ReinstallVendorDriver"/>.
/// </summary>
public static class VendorDriverInstaller
{
    public const long MaxPackageBytes = 512L * 1024 * 1024;
    private static readonly TimeSpan DownloadTimeout = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan InstallTimeout = TimeSpan.FromMinutes(10);
    internal static readonly TimeSpan StaleStagingAge = TimeSpan.FromHours(24);

    /// <summary>
    /// Dedicated redirect-safe download client with a 15-minute timeout (unlike <see cref="BiosProviderHttp.SharedClient"/>'s
    /// 30-second timeout, which aborts 50–512 MB driver downloads mid-stream).
    /// </summary>
    private static readonly HttpClient DownloadClient = CreateDownloadClient();

    private static HttpClient CreateDownloadClient()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
        };
        var client = new HttpClient(handler, disposeHandler: true)
        {
            Timeout = DownloadTimeout,
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(BiosProviderHttp.DefaultUserAgent);
        return client;
    }

    private static readonly char[] WordSeparators = [' ', '\t', '-', '_', '/', '\\', '(', ')', ',', '.', ':', ';', '[', ']'];

    private static readonly HashSet<string> StopWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "usb", "pci", "device", "driver", "drivers", "controller", "generic", "standard", "microsoft", "windows", "system",
        "software", "composite", "root", "hub", "port", "bus", "host", "bridge", "interface", "unknown", "other",
        "corporation", "corp", "inc", "ltd", "technologies", "technology", "co", "for", "and", "the", "with", "series",
        "family", "adapter", "module", "edition", "high", "definition", "integrated", "builtin", "internal", "external",
    };

    private static readonly string[] WirelessIndicators = ["wifi", "wireless", "wlan", "802.11", "80211", "ax200", "ax201", "ax210", "ax211", "be200", "be201", "be202", "ac9560", "ac9260"];
    private static readonly string[] WiredIndicators = ["ethernet", "gbe", "gigabit", "wired", "nic", "lan", "i219", "i225", "i226", "rtl8111", "rtl8125", "rtl8168"];

    public static string? NormalizeVendor(string? vendor) => (vendor ?? "").Trim().ToLowerInvariant() switch
    {
        "hp" => "HP",
        "dell" => "Dell",
        "lenovo" => "Lenovo",
        _ => null,
    };

    public static IReadOnlyList<string>? AllowedHostSuffixes(string? vendor) => NormalizeVendor(vendor) switch
    {
        "HP" => HpBiosUpdateProvider.AllowedHostSuffixes,
        "Dell" => DellBiosUpdateProvider.AllowedHostSuffixes,
        "Lenovo" => LenovoBiosUpdateProvider.AllowedHostSuffixes,
        _ => null,
    };

    public static IReadOnlyCollection<string> AllowedSignerOrganizations(string? vendor) => NormalizeVendor(vendor) switch
    {
        "HP" => BiosAgentInstallModes.AllowedSignerOrganizations(BiosAgentInstallModes.HpSoftPaq),
        "Dell" => BiosAgentInstallModes.AllowedSignerOrganizations(BiosAgentInstallModes.DellBiosExe),
        "Lenovo" => BiosAgentInstallModes.AllowedSignerOrganizations(BiosAgentInstallModes.LenovoPackageSilent),
        _ => [],
    };

    public static bool IsSafePackageId(string? packageId)
    {
        if (string.IsNullOrWhiteSpace(packageId)) return false;
        var trimmed = packageId.Trim();
        return trimmed.Length <= 64
            && trimmed is not ("." or "..")
            && !trimmed.Contains("..", StringComparison.Ordinal)
            && trimmed.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-');
    }

    public static bool IsValidDownloadUrl(string? vendor, string? url, out Uri? validated)
    {
        validated = null;
        var hosts = AllowedHostSuffixes(vendor);
        if (hosts is null || string.IsNullOrWhiteSpace(url)) return false;
        var trimmed = url.Trim();
        if (trimmed.Contains('\\') || BiosProviderHttp.HasUnsafePathSegments(trimmed, rejectAtSign: true))
            return false;
        if (!BiosProviderHttp.TryValidateHttpsUrl(trimmed, hosts, out var uri, out _)) return false;
        if (!uri.AbsolutePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return false;
        validated = uri;
        return true;
    }

    /// <summary>
    /// Encodes <c>"{vendor}|{packageId}|{downloadUrl}"</c>, or <c>"{vendor}|{packageId}|{deviceInstanceId}|{downloadUrl}"</c> when the
    /// fix is for one Device Manager device, for <see cref="Areas.AreaAction.Target"/>. The URL stays last; an absolute URI never holds '|'.
    /// </summary>
    public static string? FormatTarget(string vendor, string packageId, string downloadUrl, string? deviceInstanceId = null)
    {
        var normVendor = NormalizeVendor(vendor);
        if (normVendor is null || !IsSafePackageId(packageId) || !IsValidDownloadUrl(normVendor, downloadUrl, out var uri))
            return null;
        if (string.IsNullOrWhiteSpace(deviceInstanceId))
            return $"{normVendor}|{packageId.Trim()}|{uri!.AbsoluteUri}";
        return IsSafeDeviceInstanceId(deviceInstanceId)
            ? $"{normVendor}|{packageId.Trim()}|{deviceInstanceId.Trim()}|{uri!.AbsoluteUri}"
            : null;
    }

    public static bool TryParseTarget(string? target, out string vendor, out string packageId, out string downloadUrl) =>
        TryParseTarget(target, out vendor, out packageId, out downloadUrl, out _);

    public static bool TryParseTarget(string? target, out string vendor, out string packageId, out string downloadUrl, out string? deviceInstanceId)
    {
        vendor = packageId = downloadUrl = "";
        deviceInstanceId = null;
        if (string.IsNullOrWhiteSpace(target)) return false;
        var parts = target.Split('|', 4);
        if (parts.Length is not (3 or 4)) return false;
        var url = parts[^1];
        var normVendor = NormalizeVendor(parts[0]);
        if (normVendor is null || !IsSafePackageId(parts[1]) || !IsValidDownloadUrl(normVendor, url, out var uri))
            return false;
        if (parts.Length == 4)
        {
            if (!IsSafeDeviceInstanceId(parts[2])) return false;
            deviceInstanceId = parts[2].Trim();
        }
        vendor = normVendor;
        packageId = parts[1].Trim();
        downloadUrl = uri!.AbsoluteUri;
        return true;
    }

    /// <summary>
    /// Encodes <c>"{vendor}|{pkg1},{pkg2},..."</c> for <see cref="Areas.RemediationKind.InstallAllVendorDrivers"/>, preserving list
    /// order and fitting within <see cref="Areas.AreaReportExport.MaxValueLength"/> so exported targets match verbatim.
    /// </summary>
    public static string? FormatBatchTarget(string vendor, IEnumerable<string> packageIds)
    {
        var normVendor = NormalizeVendor(vendor);
        if (normVendor is null) return null;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sb = new StringBuilder(normVendor).Append('|');
        var count = 0;
        foreach (var raw in packageIds)
        {
            if (!IsSafePackageId(raw)) continue;
            var id = raw.Trim();
            if (!seen.Add(id)) continue;
            var sep = count > 0 ? 1 : 0;
            if (sb.Length + sep + id.Length > Areas.AreaReportExport.MaxValueLength)
                break;
            if (count > 0) sb.Append(',');
            sb.Append(id);
            count++;
        }
        return count > 0 ? sb.ToString() : null;
    }

    /// <summary>Parses a <c>"{vendor}|{pkg1},{pkg2},..."</c> batch target into a normalized vendor and distinct safe package IDs in order.</summary>
    public static bool TryParseBatchTarget(string? target, out string vendor, out IReadOnlyList<string> packageIds)
    {
        vendor = "";
        packageIds = [];
        if (string.IsNullOrWhiteSpace(target)) return false;
        var parts = target.Split('|');
        if (parts.Length != 2) return false;
        var normVendor = NormalizeVendor(parts[0]);
        if (normVendor is null) return false;
        var rawIds = parts[1].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (rawIds.Length == 0) return false;
        var list = new List<string>(rawIds.Length);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var id in rawIds)
        {
            if (!IsSafePackageId(id)) return false;
            if (seen.Add(id)) list.Add(id);
        }
        if (list.Count == 0) return false;
        vendor = normVendor;
        packageIds = list;
        return true;
    }

    /// <summary>
    /// A Device Manager instance ID such as <c>PCI\VEN_8086&amp;DEV_2723&amp;SUBSYS_00848086\3&amp;11583659&amp;0&amp;A3</c>: printable,
    /// at most 200 characters, and none of the characters the target or a command line treats specially (<c>|</c>, quotes, <c>%</c>).
    /// </summary>
    public static bool IsSafeDeviceInstanceId(string? id)
    {
        if (string.IsNullOrWhiteSpace(id)) return false;
        var trimmed = id.Trim();
        if (trimmed.Length > 200) return false;
        foreach (var c in trimmed)
        {
            if (char.IsAsciiLetterOrDigit(c)) continue;
            if (c is '\\' or '&' or '_' or '-' or '.' or '{' or '}' or '#' or ':' or '+' or ',' or '(' or ')' or ' ' or '~') continue;
            return false;
        }
        return true;
    }

    /// <summary>
    /// Finds the best matching OEM driver package for a faulting device. Excludes firmware/BIOS packages, uses
    /// whole-word matching, never cross-matches Wi-Fi vs Ethernet on <c>Net</c>, and requires either a hardware ID
    /// match or at least one concrete device-name token hit in the package title (score &gt;= 6).
    /// </summary>
    public static (VendorDriverUpdate Package, bool IsNewer)? FindBestMatch(
        VendorDriverScan? scan,
        string deviceName,
        string? deviceClass,
        string? deviceId)
    {
        if (scan is null) return null;
        var pool = scan.AllPackages is { Count: > 0 } ? scan.AllPackages : scan.Updates;
        if (pool.Count == 0) return null;

        var nameTokens = TokenizeWords(deviceName);
        var classHints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var hwTokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (string.Equals(deviceClass, "Biometric", StringComparison.OrdinalIgnoreCase))
        {
            classHints.Add("fingerprint");
            classHints.Add("biometric");
        }
        else if (string.Equals(deviceClass, "Net", StringComparison.OrdinalIgnoreCase))
        {
            var isWireless = HasAnyIndicator(deviceName, nameTokens, WirelessIndicators);
            var isWired = HasAnyIndicator(deviceName, nameTokens, WiredIndicators);
            if (isWireless && !isWired)
            {
                classHints.Add("wireless");
                classHints.Add("wlan");
                classHints.Add("wifi");
            }
            else if (isWired && !isWireless)
            {
                classHints.Add("ethernet");
                classHints.Add("lan");
                classHints.Add("gbe");
                classHints.Add("gigabit");
            }
        }
        else if (string.Equals(deviceClass, "Display", StringComparison.OrdinalIgnoreCase))
        {
            classHints.Add("graphics");
            classHints.Add("video");
            classHints.Add("display");
        }
        else if (string.Equals(deviceClass, "MEDIA", StringComparison.OrdinalIgnoreCase))
        {
            classHints.Add("audio");
            classHints.Add("sound");
        }
        else if (string.Equals(deviceClass, "Camera", StringComparison.OrdinalIgnoreCase)
                 || string.Equals(deviceClass, "Image", StringComparison.OrdinalIgnoreCase))
        {
            classHints.Add("camera");
            classHints.Add("webcam");
        }
        else if (string.Equals(deviceClass, "Bluetooth", StringComparison.OrdinalIgnoreCase))
        {
            classHints.Add("bluetooth");
        }

        if (!string.IsNullOrWhiteSpace(deviceId))
        {
            var parts = deviceId.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            foreach (var part in parts)
            {
                // "VEN_8086&DEV_51F0", "VID_06CB&PID_00F0", also when it isn't first ("FUNC_01&VEN_10EC&DEV_0236").
                var segs = part.Split('&');
                var at = Array.FindIndex(segs, s => s.StartsWith("VEN_", StringComparison.OrdinalIgnoreCase) || s.StartsWith("VID_", StringComparison.OrdinalIgnoreCase));
                if (at >= 0 && at + 1 < segs.Length) hwTokens.Add($"{segs[at]}&{segs[at + 1]}");
            }
            // ACPI devices have no vendor/device pair: "ACPI\INTC1055\0" is matched as "ACPI\INTC1055".
            if (parts.Length >= 2 && parts[0].Equals("ACPI", StringComparison.OrdinalIgnoreCase) && !parts[1].Contains('&'))
                hwTokens.Add($"ACPI\\{parts[1]}");
        }

        VendorDriverUpdate? best = null;
        var bestScore = 0;
        foreach (var pkg in pool)
        {
            if (string.IsNullOrWhiteSpace(pkg.PackageId)
                || IsFirmwareOrBiosPackage(pkg)
                || !IsValidDownloadUrl(scan.Vendor, pkg.DownloadUrl, out _))
                continue;

            var score = 0;
            var hwMatched = false;
            if (!string.IsNullOrWhiteSpace(pkg.HardwareIds))
            {
                foreach (var hw in hwTokens)
                {
                    if (ContainsHardwareId(pkg.HardwareIds, hw))
                    {
                        score += 10;
                        hwMatched = true;
                    }
                }
            }

            var titleWords = TokenizeAllWords(pkg.Title);
            var categoryWords = TokenizeAllWords(pkg.Category);
            var concreteTitleHits = 0;

            foreach (var tok in nameTokens)
            {
                if (titleWords.Contains(tok))
                {
                    score += 4;
                    concreteTitleHits++;
                }
                else if (categoryWords.Contains(tok))
                {
                    score += 1;
                }
            }

            foreach (var hint in classHints)
            {
                if (titleWords.Contains(hint)) score += 2;
                else if (categoryWords.Contains(hint)) score += 1;
            }

            if (!hwMatched && (concreteTitleHits == 0 || score < 6))
                continue;

            if (score > bestScore)
            {
                bestScore = score;
                best = pkg;
            }
        }

        if (best is null) return null;
        var isNewer = scan.Updates.Any(u => string.Equals(u.PackageId, best.PackageId, StringComparison.OrdinalIgnoreCase));
        return (best, isNewer);
    }

    /// <summary>
    /// Whether <paramref name="ids"/> holds <paramref name="token"/> as a whole part of an ID: "VEN_8086&amp;DEV_51F0" is in
    /// "PCI\VEN_8086&amp;DEV_51F0&amp;SUBSYS_00908086", but "ACPI\INTC105" isn't in "ACPI\INTC1055".
    /// </summary>
    internal static bool ContainsHardwareId(string ids, string token)
    {
        for (var at = ids.IndexOf(token, StringComparison.OrdinalIgnoreCase); at >= 0;
             at = ids.IndexOf(token, at + 1, StringComparison.OrdinalIgnoreCase))
        {
            var before = at == 0 ? ' ' : ids[at - 1];
            var after = at + token.Length >= ids.Length ? ' ' : ids[at + token.Length];
            if ((before is ' ' or '\\' or '&') && (after is ' ' or '\\' or '&' or '*')) return true;
        }
        return false;
    }

    public static bool IsFirmwareOrBiosPackage(VendorDriverUpdate pkg)
    {
        var catWords = TokenizeAllWords(pkg.Category);
        var titleWords = TokenizeAllWords(pkg.Title);
        return catWords.Contains("firmware")
            || catWords.Contains("bios")
            || catWords.Contains("uefi")
            || titleWords.Contains("firmware")
            || titleWords.Contains("bios")
            || titleWords.Contains("uefi");
    }

    private static bool HasAnyIndicator(string text, HashSet<string> tokens, string[] indicators)
    {
        var normalized = NormalizeDeviceText(text);
        foreach (var indicator in indicators)
        {
            if (tokens.Contains(indicator) || normalized.Contains(indicator, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static string NormalizeDeviceText(string? text) =>
        string.IsNullOrWhiteSpace(text) ? "" : text.Replace("Wi-Fi", "wifi", StringComparison.OrdinalIgnoreCase);

    private static HashSet<string> TokenizeWords(string? text)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var word in TokenizeAllWords(text))
        {
            if (word.Length >= 3 && !StopWords.Contains(word))
                result.Add(word);
        }
        return result;
    }

    private static HashSet<string> TokenizeAllWords(string? text)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var normalized = NormalizeDeviceText(text);
        if (normalized.Length == 0) return result;
        foreach (var raw in normalized.Split(WordSeparators, StringSplitOptions.RemoveEmptyEntries))
            result.Add(raw);
        return result;
    }

    public static IReadOnlyList<string> BuildSilentArguments(string vendor) => NormalizeVendor(vendor) switch
    {
        "HP" => ["-s"],
        // /f lets a Dell Update Package reinstall the version that is already installed (a "soft dependency" it otherwise refuses).
        "Dell" => ["/s", "/f"],
        "Lenovo" => ["/VERYSILENT", "/NORESTART", "/SUPPRESSMSGBOXES"],
        _ => [],
    };

    public static bool IsSuccessExitCode(string vendor, int exitCode, out bool rebootRequired)
    {
        rebootRequired = exitCode is 3010 or 1641 || (NormalizeVendor(vendor) == "Dell" && exitCode == 2);
        return exitCode == 0 || rebootRequired;
    }

    public static string StagingDirectory() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "RemotePCDiagnostics", "driver-staging");

    public static string StagedFilePath(string vendor, string packageId, string? stagingDir = null)
    {
        var dir = stagingDir ?? StagingDirectory();
        var normVendor = NormalizeVendor(vendor) ?? throw new ArgumentException("Unsupported vendor.", nameof(vendor));
        if (!IsSafePackageId(packageId)) throw new ArgumentException("Invalid package ID.", nameof(packageId));
        return Path.Combine(dir, $"{normVendor.ToLowerInvariant()}-{packageId.Trim()}.exe");
    }

    /// <summary>Phase 1 (runs in elevated Agent): downloads from allowlisted OEM HTTPS URL and verifies Authenticode signature.</summary>
    public static async Task<ProcessResult> StageAsync(
        string vendor,
        string packageId,
        string downloadUrl,
        CancellationToken ct,
        HttpClient? http = null,
        IBiosSignatureVerifier? verifier = null,
        string? stagingDir = null)
    {
        var normVendor = NormalizeVendor(vendor);
        var hosts = AllowedHostSuffixes(normVendor);
        if (normVendor is null || hosts is null || !IsSafePackageId(packageId) || !IsValidDownloadUrl(normVendor, downloadUrl, out var uri))
            return new ProcessResult(1, "", "Unsupported vendor, package ID, or download URL.");

        var isCustomDir = stagingDir is not null;
        var dir = stagingDir ?? StagingDirectory();
        if (!AgentBiosOperations.EnsureSecureAdminStagingDirectory(dir, isCustomDir, isNewUniqueDir: false, out var dirError))
            return new ProcessResult(1, "", dirError);

        SweepStaleStagingEntries(dir);

        var targetPath = StagedFilePath(normVendor, packageId, dir);
        var tempPath = $"{targetPath}.{Guid.NewGuid():N}.part";

        if (BiosProviderHttp.IsSymlinkOrReparsePath(targetPath) || Directory.Exists(targetPath) || BiosProviderHttp.IsSymlinkOrReparsePath(tempPath))
            return new ProcessResult(1, "", "Staged driver path is an unsafe symbolic link, reparse point, or directory.");

        try
        {
            var client = http ?? DownloadClient;
            using var response = await BiosProviderHttp.GetFollowingAllowedRedirectsAsync(
                client, uri!.AbsoluteUri, hosts, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return new ProcessResult(1, "", $"{normVendor} download server answered HTTP {(int)response.StatusCode}.");

            if (response.RequestMessage?.RequestUri is { } finalUri
                && !finalUri.AbsolutePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                return new ProcessResult(1, "", $"Redirected {normVendor} download target is not an executable (.exe).");

            if (response.Content.Headers.ContentLength is { } cl && cl > MaxPackageBytes)
                return new ProcessResult(1, "", $"Package exceeds maximum allowed size ({MaxPackageBytes / (1024 * 1024)} MB).");

            long totalRead = 0;
            using (var src = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false))
            using (var dst = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, useAsync: true))
            {
                var buffer = new byte[81920];
                int read;
                while ((read = await src.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
                {
                    totalRead += read;
                    if (totalRead > MaxPackageBytes)
                        return new ProcessResult(1, "", $"Package exceeded maximum allowed size ({MaxPackageBytes / (1024 * 1024)} MB).");
                    await dst.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                }
            }

            if (totalRead == 0)
                return new ProcessResult(1, "", $"Downloaded 0 bytes from {normVendor}.");

            var sigVerifier = verifier ?? WinVerifyTrustSignatureVerifier.Instance;
            var signers = AllowedSignerOrganizations(normVendor);
            if (!await sigVerifier.VerifyAuthenticodeAsync(tempPath, signers, ct).ConfigureAwait(false))
                return new ProcessResult(1, "", $"Authenticode signature verification failed for {normVendor} package {packageId}.");

            string sha256;
            await using (var hashStream = File.OpenRead(tempPath))
            {
                var hashBytes = await SHA256.HashDataAsync(hashStream, ct).ConfigureAwait(false);
                sha256 = Convert.ToHexString(hashBytes).ToLowerInvariant();
            }

            await BiosProviderHttp.MoveIntoPlaceOrReuseIdenticalAsync(tempPath, targetPath, ct).ConfigureAwait(false);
            var json = JsonSerializer.Serialize(new { vendor = normVendor, packageId = packageId.Trim(), stagedBytes = totalRead, sha256 });
            return new ProcessResult(0, json, "");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            return new ProcessResult(1, "", $"Couldn't download {normVendor} driver package: {ex.Message}");
        }
        finally
        {
            BiosProviderHttp.TryDeleteFile(tempPath);
        }
    }

    /// <summary>Phase 2 (runs in elevated Agent): re-verifies SHA-256 + Authenticode on the staged file, runs it silently, and deletes it.</summary>
    public static async Task<ProcessResult> InstallStagedAsync(
        string vendor,
        string packageId,
        string expectedSha256,
        CancellationToken ct,
        IBiosSignatureVerifier? verifier = null,
        IProcessLauncher? launcher = null,
        string? stagingDir = null,
        string? deviceInstanceId = null,
        IDeviceDriverForcer? forcer = null,
        TimeSpan? deviceSettleTime = null,
        string? setupApiLogPath = null,
        Func<IReadOnlyList<string>?>? readPendingRestartSignals = null)
    {
        var normVendor = NormalizeVendor(vendor);
        var device = string.IsNullOrWhiteSpace(deviceInstanceId) ? null : deviceInstanceId.Trim();
        var settle = deviceSettleTime ?? DeviceSettleTime;
        if (normVendor is null || !IsSafePackageId(packageId)
            || (device is not null && !IsSafeDeviceInstanceId(device))
            || string.IsNullOrWhiteSpace(expectedSha256)
            || expectedSha256.Trim().Length != 64
            || !expectedSha256.Trim().All(char.IsAsciiHexDigit))
            return new ProcessResult(1, "", "Invalid vendor, package ID, device, or SHA-256 hash.");

        var isCustomDir = stagingDir is not null;
        var dir = stagingDir ?? StagingDirectory();
        if (!AgentBiosOperations.EnsureSecureAdminStagingDirectory(dir, isCustomDir, isNewUniqueDir: false, out var dirError))
            return new ProcessResult(1, "", dirError);

        var stagedPath = StagedFilePath(normVendor, packageId, dir);
        if (BiosProviderHttp.IsSymlinkOrReparsePath(stagedPath) || Directory.Exists(stagedPath))
            return new ProcessResult(1, "", "Staged driver path is an unsafe symbolic link, reparse point, or directory.");
        if (!File.Exists(stagedPath))
            return new ProcessResult(1, "", $"Staged package '{packageId}' was not found.");

        var useSystemRestartProbes = launcher is null && OperatingSystem.IsWindows();
        var effectiveSetupApiPath = setupApiLogPath ?? (useSystemRestartProbes ? DefaultSetupApiLogPath() : null);
        var effectivePendingRestartReader = readPendingRestartSignals ?? (useSystemRestartProbes ? () => Alerts.PendingRestartSignals.Read() : null);
        var setupApiOffset = GetFileLengthOrZero(effectiveSetupApiPath);

        string? extractDir = null;
        try
        {
            string actualSha256;
            await using (var hashStream = File.OpenRead(stagedPath))
            {
                var hashBytes = await SHA256.HashDataAsync(hashStream, ct).ConfigureAwait(false);
                actualSha256 = Convert.ToHexString(hashBytes).ToLowerInvariant();
            }
            var expectedBytes = Encoding.ASCII.GetBytes(expectedSha256.Trim().ToLowerInvariant());
            var actualBytes = Encoding.ASCII.GetBytes(actualSha256);
            if (!CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes))
                return new ProcessResult(1, "", "Staged driver package hash mismatch; installation aborted.");

            var sigVerifier = verifier ?? WinVerifyTrustSignatureVerifier.Instance;
            if (!await sigVerifier.VerifyAuthenticodeAsync(stagedPath, AllowedSignerOrganizations(normVendor), ct).ConfigureAwait(false))
                return new ProcessResult(1, "", $"Authenticode signature verification failed before running {normVendor} package {packageId}.");

            var pnpCalls = new List<VendorPnpUtilCall>();
            var procLauncher = new RecordingPnpLauncher(launcher ?? new SystemProcessLauncher(), pnpCalls);

            if (normVendor == "Lenovo")
            {
                extractDir = Path.Combine(dir, $"lenovo-extract-{Guid.NewGuid():N}");
                if (!AgentBiosOperations.EnsureSecureAdminStagingDirectory(extractDir, isCustomDir, isNewUniqueDir: true, out var extractDirErr))
                    return new ProcessResult(1, "", extractDirErr);

                var extractArgs = AgentBiosOperations.BuildLenovoSfxExtractArguments(extractDir);
                var extractPr = await procLauncher.RunAsync(stagedPath, extractArgs, InstallTimeout, ct).ConfigureAwait(false);
                if (extractPr.TimedOut)
                    return new ProcessResult(1, "", $"Lenovo driver extractor timed out after {(int)InstallTimeout.TotalMinutes} minutes.");
                if (extractPr.ExitCode != 0)
                    return new ProcessResult(1, "", $"Lenovo driver extractor exited with code {extractPr.ExitCode}." + (string.IsNullOrWhiteSpace(extractPr.StdErr) ? "" : " " + extractPr.StdErr.Trim()));

                var infFiles = Directory.GetFiles(extractDir, "*.inf", SearchOption.AllDirectories);
                if (infFiles.Length == 0)
                    return new ProcessResult(1, "", $"Lenovo package {packageId} did not unpack installable .inf driver files. Install it via Lenovo Vantage or Lenovo System Update.");

                var lenovoForcer = forcer ?? DefaultForcer();
                var lenovo = await InstallLenovoInfsAsync(normVendor, packageId.Trim(), extractDir, infFiles, device,
                    lenovoForcer, procLauncher, effectiveSetupApiPath, ct).ConfigureAwait(false);
                if (lenovo.ExitCode == 0)
                {
                    lenovo = ApplyPostInstallVerification(lenovo, normVendor, packageId.Trim(), device, effectiveSetupApiPath, setupApiOffset, effectivePendingRestartReader, pnpCalls);
                    if (device is not null)
                    {
                        var lenovoMethod = ReadJsonString(lenovo.StdOut, "method");
                        var lenovoForced = lenovoMethod is "forced" or "reinstalledDevice";
                        return await CheckDeviceWorksAsync(lenovo, normVendor, packageId.Trim(), device, lenovoForcer, settle, ct,
                            forcedInstall: lenovoForced, forceReason: ReadJsonString(lenovo.StdOut, "forceDiagnostic")).ConfigureAwait(false);
                    }
                }
                return lenovo;
            }

            var deviceForcer = device is null ? null : forcer ?? DefaultForcer();
            string? forceError = null;
            if (normVendor == "HP" && device is not null && deviceForcer is not null)
            {
                // The SoftPaq's own script runs pnputil /add-driver /install, which leaves a device that already has this version alone
                // ("No devices were updated"), so a broken device kept its broken setup (IA8). Unpack it instead and force its INF onto the device.
                extractDir = Path.Combine(dir, $"hp-extract-{Guid.NewGuid():N}");
                if (!AgentBiosOperations.EnsureSecureAdminStagingDirectory(extractDir, isCustomDir, isNewUniqueDir: true, out var extractDirErr))
                    return new ProcessResult(1, "", extractDirErr);

                var (infFiles, extractDiag, timedOut) = await ExtractHpSoftPaqInfsAsync(stagedPath, extractDir, packageId.Trim(), procLauncher, ct).ConfigureAwait(false);
                if (timedOut)
                    return new ProcessResult(1, "", $"Unpacking {packageId} timed out after {(int)InstallTimeout.TotalMinutes} minutes.");

                if (infFiles.Length > 0)
                {
                    var (forced, err) = await ForceInstallFromInfsAsync(normVendor, packageId.Trim(), extractDir, infFiles, device, deviceForcer, procLauncher, effectiveSetupApiPath, ct).ConfigureAwait(false);
                    forceError = err;
                    if (forced is not null)
                    {
                        forced = ApplyPostInstallVerification(forced, normVendor, packageId.Trim(), device, effectiveSetupApiPath, setupApiOffset, effectivePendingRestartReader, pnpCalls);
                        return await CheckDeviceWorksAsync(forced, normVendor, packageId.Trim(), device, deviceForcer, settle, ct,
                            forcedInstall: true, forceReason: null).ConfigureAwait(false);
                    }
                }
                else
                {
                    forceError = extractDiag ?? $"No .inf files unpacked from {packageId}.";
                }
            }

            var args = BuildSilentArguments(normVendor);
            var pr = await procLauncher.RunAsync(stagedPath, args, InstallTimeout, ct).ConfigureAwait(false);
            if (pr.TimedOut)
                return new ProcessResult(1, "", $"{normVendor} installer timed out after {(int)InstallTimeout.TotalMinutes} minutes.");

            var ok = IsSuccessExitCode(normVendor, pr.ExitCode, out var rebootRequired);
            var diag = forceError;
            var setupApiInspected = !string.IsNullOrWhiteSpace(effectiveSetupApiPath);
            var setupApiDelta = ReadSetupApiAppendedText(effectiveSetupApiPath, setupApiOffset);
            var infResults = VendorDriverSetupApiAnalyzer.ParseSections(setupApiDelta);
            var pendingRegistryReboot = HasPendingRestartMarkers(effectivePendingRestartReader, out var pendingReason);
            var deviceSectionReboot = !string.IsNullOrWhiteSpace(device) && !string.IsNullOrWhiteSpace(effectiveSetupApiPath)
                && ReadSetupApiRebootRequired(device, logPathOverride: effectiveSetupApiPath);
            var rawDeltaReboot = VendorDriverSetupApiAnalyzer.ParseSections(setupApiDelta).Any(r => r.RebootRequired)
                || SetupApiTextIndicatesReboot(setupApiDelta);

            var summary = setupApiInspected
                ? VendorDriverSetupApiAnalyzer.Classify(
                    infResults, [], pr.ExitCode, rebootRequired || deviceSectionReboot || rawDeltaReboot, pendingRegistryReboot, ok)
                : null;

            if (ok && !rebootRequired && (rawDeltaReboot || deviceSectionReboot || pendingRegistryReboot))
            {
                rebootRequired = true;
                var notes = new List<string>();
                if (rawDeltaReboot || deviceSectionReboot) notes.Add("setupapi.dev.log reported reboot required");
                if (pendingRegistryReboot && pendingReason is not null) notes.Add(pendingReason);
                var note = string.Join("; ", notes);
                diag = string.IsNullOrWhiteSpace(diag) ? note : $"{diag}; {note}";
            }

            var json = JsonSerializer.Serialize(new
            {
                vendor = normVendor,
                packageId = packageId.Trim(),
                exitCode = pr.ExitCode,
                rebootRequired,
                method = "vendorInstaller",
                forceDiagnostic = diag,
                setupApiInspected,
                outcome = summary?.Outcome,
                outcomeReason = summary?.Reason,
                rebootComponents = summary?.RebootComponents ?? [],
                infResults,
                pnputilCalls = pnpCalls,
            });
            if (!ok)
                return new ProcessResult(1, json, $"{normVendor} installer exited with code {pr.ExitCode}." + (string.IsNullOrWhiteSpace(pr.StdErr) ? "" : " " + pr.StdErr.Trim())
                    + (forceError is null ? "" : " " + forceError));
            var result = new ProcessResult(0, json, "");
            return device is null ? result
                : await CheckDeviceWorksAsync(result, normVendor, packageId.Trim(), device, deviceForcer, settle, ct,
                    forcedInstall: false, forceReason: forceError).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            return new ProcessResult(1, "", $"Couldn't run {normVendor} driver installer: {ex.Message}");
        }
        finally
        {
            BiosProviderHttp.TryDeleteFile(stagedPath);
            if (extractDir is not null)
            {
                try { if (Directory.Exists(extractDir) && !BiosProviderHttp.IsSymlinkOrReparsePath(extractDir)) Directory.Delete(extractDir, recursive: true); }
                catch { }
            }
        }
    }

    /// <summary>
    /// Unpacks an HP SoftPaq into <paramref name="extractDir"/> without running its setup script: tries an embedded CAB first,
    /// then <c>-pdf -f&lt;dir&gt; -s -e</c>, and finally <c>-s -e -f&lt;dir&gt;</c> (some SoftPaqs reject <c>-pdf</c>).
    /// Always checks <paramref name="extractDir"/> for <c>.inf</c> files even if the extractor returned a non-zero exit code.
    /// </summary>
    private static async Task<(string[] InfFiles, string? Diagnostic, bool TimedOut)> ExtractHpSoftPaqInfsAsync(
        string stagedPath, string extractDir, string packageId, IProcessLauncher procLauncher, CancellationToken ct)
    {
        if (BiosArchiveAndXml.TryExtractEmbeddedCabToDirectory(stagedPath, extractDir))
        {
            var cabInfs = Directory.GetFiles(extractDir, "*.inf", SearchOption.AllDirectories);
            if (cabInfs.Length > 0)
                return (cabInfs, null, false);
        }

        var extractPr = await procLauncher.RunAsync(stagedPath, AgentBiosOperations.BuildHpSoftPaqExtractArguments(extractDir), InstallTimeout, ct).ConfigureAwait(false);
        if (extractPr.TimedOut)
            return ([], null, true);

        var infs = Directory.GetFiles(extractDir, "*.inf", SearchOption.AllDirectories);
        if (infs.Length > 0)
            return (infs, null, false);

        if (extractPr.ExitCode != 0)
        {
            // Some HP SoftPaq wrappers reject -pdf; retry with -s -e -f<dir>.
            var retryPr = await procLauncher.RunAsync(stagedPath, ["-s", "-e", $"-f{extractDir}"], InstallTimeout, ct).ConfigureAwait(false);
            if (retryPr.TimedOut)
                return ([], null, true);
            infs = Directory.GetFiles(extractDir, "*.inf", SearchOption.AllDirectories);
            if (infs.Length > 0)
                return (infs, null, false);
            return ([], $"Unpacking {packageId} yielded 0 .inf files (exit {extractPr.ExitCode}, retry exit {retryPr.ExitCode}).", false);
        }

        return ([], $"Unpacking {packageId} exited 0 but yielded 0 .inf files.", false);
    }

    /// <summary>Win32 ERROR_NO_MORE_ITEMS: pnputil added the driver to the store but no device took it (it already has that driver or a better one).</summary>
    internal const int PnpUtilNoDevicesUpdated = 259;

    private static IDeviceDriverForcer? DefaultForcer() =>
        OperatingSystem.IsWindows() ? WindowsDeviceDriverForcer.Instance : null;

    /// <summary>
    /// Installs an unpacked Lenovo package. For a named device it force-installs the INF that lists one of the device's hardware IDs
    /// (a same-version reinstall works, which pnputil alone refuses). Otherwise, or when that fails, pnputil adds and installs every INF;
    /// if pnputil reports that no device took the driver, the named device is removed and Windows rescans, so it installs afresh.
    /// </summary>
    private static async Task<ProcessResult> InstallLenovoInfsAsync(
        string vendor, string packageId, string extractDir, IReadOnlyList<string> infFiles, string? deviceInstanceId,
        IDeviceDriverForcer? forcer, IProcessLauncher launcher, string? setupApiLogPath, CancellationToken ct)
    {
        string? forceError = null;
        if (deviceInstanceId is not null && forcer is not null)
        {
            var (forced, err) = await ForceInstallFromInfsAsync(vendor, packageId, extractDir, infFiles, deviceInstanceId, forcer, launcher, setupApiLogPath, ct).ConfigureAwait(false);
            forceError = err;
            if (forced is not null) return forced;
        }

        var pnpPr = await launcher.RunAsync(
            "pnputil.exe",
            ["/add-driver", Path.Combine(extractDir, "*.inf"), "/subdirs", "/install"],
            InstallTimeout,
            ct).ConfigureAwait(false);
        if (pnpPr.TimedOut)
            return new ProcessResult(1, "", $"Windows driver install (pnputil) timed out after {(int)InstallTimeout.TotalMinutes} minutes.");

        if (IsSuccessExitCode(vendor, pnpPr.ExitCode, out var pnpReboot))
            return Installed(vendor, packageId, pnpPr.ExitCode, pnpReboot, "pnputil", forceError);

        if (pnpPr.ExitCode == PnpUtilNoDevicesUpdated)
        {
            if (deviceInstanceId is null)
                return Installed(vendor, packageId, pnpPr.ExitCode, false, "alreadyInstalled", forceError);

            // The driver is in the store now; removing the device makes Windows set it up from scratch on the rescan.
            var removePr = await launcher.RunAsync("pnputil.exe", ["/remove-device", deviceInstanceId], InstallTimeout, ct).ConfigureAwait(false);
            var scanPr = await launcher.RunAsync("pnputil.exe", ["/scan-devices"], InstallTimeout, ct).ConfigureAwait(false);
            if (removePr is { TimedOut: false, ExitCode: 0 or 3010 } && scanPr is { TimedOut: false, ExitCode: 0 or 3010 })
                return Installed(vendor, packageId, removePr.ExitCode, removePr.ExitCode == 3010 || scanPr.ExitCode == 3010, "reinstalledDevice", forceError);
            return new ProcessResult(1, "", $"The driver is installed, but Windows couldn't set up the device again (pnputil exit code {(removePr.ExitCode != 0 ? removePr.ExitCode : scanPr.ExitCode)})."
                + (forceError is null ? "" : " " + forceError));
        }

        var json = JsonSerializer.Serialize(new { vendor, packageId, exitCode = pnpPr.ExitCode, rebootRequired = false, method = "pnputil", forceDiagnostic = forceError });
        return new ProcessResult(1, json, $"Windows driver install (pnputil) exited with code {pnpPr.ExitCode}."
            + (string.IsNullOrWhiteSpace(pnpPr.StdErr) ? "" : " " + pnpPr.StdErr.Trim())
            + (forceError is null ? "" : " " + forceError));
    }

    /// <summary>
    /// Builds the ordered list of hardware IDs to match against INFs: the device's reported hardware/compatible IDs first,
    /// with `&amp;REV_...` stripped variants and the device instance ID's base prefix (e.g. <c>USB\VID_06CB&amp;PID_00F0</c>) as fallbacks.
    /// </summary>
    internal static IReadOnlyList<string> HardwareIdsForMatching(string deviceInstanceId, IDeviceDriverForcer forcer)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Add(string? id)
        {
            var trimmed = id?.Trim();
            if (!string.IsNullOrEmpty(trimmed) && seen.Add(trimmed))
                result.Add(trimmed);
        }

        foreach (var raw in forcer.HardwareIds(deviceInstanceId))
        {
            Add(raw);
            // e.g. USB\VID_06CB&PID_00F0&REV_0164 -> also try USB\VID_06CB&PID_00F0.
            var revAt = raw.IndexOf("&REV_", StringComparison.OrdinalIgnoreCase);
            if (revAt > 0)
            {
                var afterRev = raw.IndexOf('&', revAt + 5);
                var stripped = afterRev > 0 ? raw[..revAt] + raw[afterRev..] : raw[..revAt];
                Add(stripped);
            }
        }

        // Fallback from deviceInstanceId itself (everything before the final '\'): e.g. USB\VID_06CB&PID_00F0\C339B5BD8711 -> USB\VID_06CB&PID_00F0.
        var lastSlash = deviceInstanceId.LastIndexOf('\\');
        if (lastSlash > 0 && deviceInstanceId.IndexOf('\\') < lastSlash)
            Add(deviceInstanceId[..lastSlash]);

        return result;
    }

    /// <summary>Orders INF paths so the current OS architecture's folder (e.g. x64/amd64) is tried before other architectures (e.g. x86).</summary>
    private static IReadOnlyList<string> OrderInfsForCurrentArch(IReadOnlyList<string> infFiles)
    {
        if (infFiles.Count <= 1) return infFiles;
        var isArm64 = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture == System.Runtime.InteropServices.Architecture.Arm64;
        int Rank(string path)
        {
            var segments = path.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
            foreach (var seg in segments)
            {
                if (isArm64)
                {
                    if (seg.Equals("arm64", StringComparison.OrdinalIgnoreCase)) return 0;
                    if (seg.Equals("x64", StringComparison.OrdinalIgnoreCase) || seg.Equals("amd64", StringComparison.OrdinalIgnoreCase)
                        || seg.Equals("x86", StringComparison.OrdinalIgnoreCase) || seg.Equals("i386", StringComparison.OrdinalIgnoreCase)) return 2;
                }
                else
                {
                    if (seg.Equals("x64", StringComparison.OrdinalIgnoreCase) || seg.Equals("amd64", StringComparison.OrdinalIgnoreCase)) return 0;
                    if (seg.Equals("x86", StringComparison.OrdinalIgnoreCase) || seg.Equals("i386", StringComparison.OrdinalIgnoreCase)
                        || seg.Equals("arm64", StringComparison.OrdinalIgnoreCase)) return 2;
                }
            }
            return 1;
        }
        return infFiles.OrderBy(Rank).ThenBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>True when <paramref name="name"/> is a third-party published INF (<c>oem123.inf</c>); never true for inbox Windows INFs.</summary>
    internal static bool IsOemPublishedInf(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        var s = name.Trim();
        if (s.Length < 8 || !s.StartsWith("oem", StringComparison.OrdinalIgnoreCase) || !s.EndsWith(".inf", StringComparison.OrdinalIgnoreCase))
            return false;
        for (var i = 3; i < s.Length - 4; i++)
            if (!char.IsAsciiDigit(s[i])) return false;
        return true;
    }

    /// <summary>
    /// Force-installs the first INF from the package that lists one of the device's hardware IDs (most specific first).
    /// When the device currently uses a third-party published <c>oem*.inf</c> and no other device shares it, exports a backup copy
    /// (<c>pnputil /export-driver</c>) and purges it from the Driver Store (<c>pnputil /delete-driver /uninstall /force</c>) so Windows
    /// copies fresh files from the vendor package. If the new install fails after purging, restores the exported backup.
    /// </summary>
    private static async Task<(ProcessResult? Result, string? Error)> ForceInstallFromInfsAsync(
        string vendor, string packageId, string extractDir, IReadOnlyList<string> infFiles, string deviceInstanceId, IDeviceDriverForcer forcer,
        IProcessLauncher launcher, string? setupApiLogPath, CancellationToken ct)
    {
        if (infFiles.Count == 0)
            return (null, $"0 .inf files unpacked from {packageId}.");
        var hwids = HardwareIdsForMatching(deviceInstanceId, forcer);
        if (hwids.Count == 0)
            return (null, $"No hardware IDs found for {deviceInstanceId}.");

        var orderedInfs = OrderInfsForCurrentArch(infFiles);
        var matched = false;
        var purgedAttempted = false;
        var purgeRebootRequired = false;
        string? purgedOemInf = null;
        string? rollbackDir = null;
        string? firstMatchedHwid = null;
        string? purgeNote = null;
        string? error = null;
        const int ErrorNoSuchDevInst = unchecked((int)0xE000020B);

        foreach (var hwid in hwids)
        {
            foreach (var inf in orderedInfs)
            {
                ct.ThrowIfCancellationRequested();
                if (!InfListsHardwareId(inf, hwid)) continue;
                matched = true;
                firstMatchedHwid ??= hwid;

                // Only purge the existing oem*.inf AFTER we have a confirmed matching signed replacement INF on disk,
                // ONLY if no other present device shares that INF, and ONLY after exporting a rollback copy.
                if (!purgedAttempted)
                {
                    purgedAttempted = true;
                    var currentInf = forcer.CurrentDriverInf(deviceInstanceId)?.Trim();
                    if (IsOemPublishedInf(currentInf))
                    {
                        var users = forcer.DevicesUsingDriverInf(currentInf!);
                        if (users is null)
                        {
                            purgeNote = $"skipped purge of {currentInf} (couldn't list devices using it)";
                        }
                        else
                        {
                            var others = users.Where(u => !string.Equals(u, deviceInstanceId, StringComparison.OrdinalIgnoreCase)).ToList();
                            if (others.Count > 0)
                            {
                                purgeNote = $"skipped purge of {currentInf} (shared by {users.Count} devices: {string.Join(", ", others.Take(3))})";
                            }
                            else
                            {
                                var backup = Path.Combine(extractDir, "_rollback");
                                Directory.CreateDirectory(backup);
                                var exportPr = await launcher.RunAsync("pnputil.exe", ["/export-driver", currentInf!, backup], InstallTimeout, ct).ConfigureAwait(false);
                                var exportedInfs = Directory.GetFiles(backup, "*.inf", SearchOption.AllDirectories);
                                if (exportPr is { TimedOut: false, ExitCode: 0 } && exportedInfs.Length > 0)
                                {
                                    var delPr = await launcher.RunAsync("pnputil.exe", ["/delete-driver", currentInf!, "/uninstall", "/force"], InstallTimeout, ct).ConfigureAwait(false);
                                    if (delPr is { TimedOut: false, ExitCode: 0 or 3010 })
                                    {
                                        purgedOemInf = currentInf;
                                        rollbackDir = backup;
                                        purgeRebootRequired = delPr.ExitCode == 3010;
                                        var affected = users.Count > 0 ? string.Join(", ", users) : deviceInstanceId;
                                        purgeNote = purgeRebootRequired
                                            ? $"purged {currentInf} (reboot required, affected=[{affected}])"
                                            : $"purged {currentInf} (affected=[{affected}])";
                                    }
                                    else
                                    {
                                        purgeNote = $"purge {currentInf} exit {delPr.ExitCode}";
                                    }
                                }
                                else
                                {
                                    purgeNote = $"skipped purge of {currentInf} (export exit {exportPr.ExitCode}, {exportedInfs.Length} .inf)";
                                }
                            }
                        }
                    }
                }

                var err = forcer.ForceInstall(hwid, inf, out var reboot);
                if (err == ErrorNoSuchDevInst)
                {
                    await launcher.RunAsync("pnputil.exe", ["/scan-devices"], InstallTimeout, ct).ConfigureAwait(false);
                    err = forcer.ForceInstall(hwid, inf, out reboot);
                }
                if (err == 0)
                {
                    var setupApiReboot = setupApiLogPath is not null && ReadSetupApiRebootRequired(deviceInstanceId, Path.GetFileName(inf), setupApiLogPath);
                    var needsReboot = reboot || purgeRebootRequired || setupApiReboot;
                    var diag = purgeNote is null
                        ? $"Forced {Path.GetFileName(inf)} onto {hwid}"
                        : $"{purgeNote}; forced {Path.GetFileName(inf)} onto {hwid}";
                    if (setupApiReboot && !reboot && !purgeRebootRequired)
                        diag += " (setupapi.dev.log reported reboot required)";
                    return (Installed(vendor, packageId, 0, needsReboot, "forced", diag), null);
                }
                error ??= $"UpdateDriverForPlugAndPlayDevices({Path.GetFileName(inf)}, {hwid}) failed (Win32 error {err}).";
            }
        }

        if (!matched)
            error = $"0/{orderedInfs.Count} .inf files in {packageId} matched [{string.Join(", ", hwids.Take(3))}].";

        // If we purged the device's previous oem*.inf and every force-install failed, restore the exported backup
        // so the device is never left without a driver.
        if (purgedOemInf is not null && rollbackDir is not null)
        {
            var restorePr = await launcher.RunAsync(
                "pnputil.exe",
                ["/add-driver", Path.Combine(rollbackDir, "*.inf"), "/subdirs", "/install"],
                InstallTimeout,
                ct).ConfigureAwait(false);
            var restored = restorePr is { TimedOut: false, ExitCode: 0 or 3010 };
            if (!restored && firstMatchedHwid is not null)
            {
                foreach (var backupInf in Directory.GetFiles(rollbackDir, "*.inf", SearchOption.AllDirectories))
                {
                    if (forcer.ForceInstall(firstMatchedHwid, backupInf, out _) == 0)
                    {
                        restored = true;
                        break;
                    }
                }
            }
            error = (error ?? "") + (restored ? $" Rolled back {purgedOemInf}." : $" Rollback of {purgedOemInf} failed (pnputil exit {restorePr.ExitCode}).");
        }
        else if (purgeNote is not null && error is not null)
        {
            error = $"{purgeNote}; {error}";
        }

        return (null, error);
    }

    /// <summary>How long a reinstalled device gets to start before its problem code counts.</summary>
    internal static readonly TimeSpan DeviceSettleTime = TimeSpan.FromSeconds(20);

    /// <summary>
    /// How long a device must stay continuously healthy (problem code 0) before declaring success.
    /// Catches post-start failures like Code 43 (<c>CM_PROB_FAILED_POST_START</c>), where a UMDF/WUDF driver briefly
    /// reports <c>DN_STARTED</c> right after <c>UpdateDriverForPlugAndPlayDevices</c> returns and then fails seconds later.
    /// </summary>
    internal static readonly TimeSpan DeviceHealthyHoldTime = TimeSpan.FromSeconds(10);

    /// <summary>Device Manager <c>CM_PROB_NEED_RESTART</c>: the device won't work until Windows restarts.</summary>
    private const int CmProbNeedRestart = 14;

    /// <summary>
    /// <paramref name="installed"/>, or a failure when the device still has a problem once Windows has set it up again.
    /// A reboot that is pending (from the installer, pnputil, or <c>CM_PROB_NEED_RESTART</c>), or a device that can't be read, isn't judged.
    /// </summary>
    internal static async Task<ProcessResult> CheckDeviceWorksAsync(
        ProcessResult installed, string vendor, string packageId, string deviceInstanceId, IDeviceDriverForcer? forcer, TimeSpan settle,
        CancellationToken ct, bool forcedInstall, string? forceReason, TimeSpan? pollInterval = null)
    {
        if (forcer is null) return installed;
        try { if (JsonDocument.Parse(installed.StdOut).RootElement.GetProperty("rebootRequired").GetBoolean()) return installed; }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException) { }

        var hold = settle <= TimeSpan.Zero ? TimeSpan.Zero : TimeSpan.FromTicks(Math.Min(settle.Ticks, DeviceHealthyHoldTime.Ticks));
        var delay = pollInterval ?? TimeSpan.FromMilliseconds(500);
        var until = DateTime.UtcNow + settle;
        DateTime? healthySince = null;
        int? problem;
        while (true)
        {
            var now = DateTime.UtcNow;
            problem = forcer.ProblemCode(deviceInstanceId);
            if (problem == CmProbNeedRestart)
            {
                return Installed(vendor, packageId, 0, rebootRequired: true,
                    ReadJsonString(installed.StdOut, "method") ?? (forcedInstall ? "forced" : "vendorInstaller"),
                    ReadJsonString(installed.StdOut, "forceDiagnostic"));
            }
            if (problem is 0)
            {
                healthySince ??= now;
                if (now - healthySince.Value >= hold || now >= until) break;
            }
            else
            {
                healthySince = null;
                if (now >= until) break;
            }
            await Task.Delay(delay, ct).ConfigureAwait(false);
        }
        if (problem is null or 0) return installed;
        if (forcedInstall)
        {
            return new ProcessResult(1, installed.StdOut,
                $"Force-reinstalled the {vendor} driver ({packageId}), but the device still reports a problem (Code {problem}). Restart Windows to finish applying it; if Code {problem} remains after a restart, it may point to a hardware, firmware, or Windows device-state issue.");
        }
        var why = string.IsNullOrWhiteSpace(forceReason) ? "vendor installer ran instead" : forceReason;
        return new ProcessResult(1, installed.StdOut,
            $"Ran the {vendor} installer ({packageId}), but the device still reports a problem (Code {problem}). Forced INF reinstall did not run ({why}).");
    }

    private static string? DefaultSetupApiLogPath()
    {
        if (!OperatingSystem.IsWindows()) return null;
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        return string.IsNullOrWhiteSpace(winDir) ? null : Path.Combine(winDir, "INF", "setupapi.dev.log");
    }

    private static long GetFileLengthOrZero(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return 0;
        try { return File.Exists(path) ? new FileInfo(path).Length : 0; }
        catch { return 0; }
    }

    private sealed class RecordingPnpLauncher(IProcessLauncher inner, List<VendorPnpUtilCall> calls) : IProcessLauncher
    {
        public async Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct)
        {
            var pr = await inner.RunAsync(fileName, arguments, timeout, ct).ConfigureAwait(false);
            if (fileName.Contains("pnputil", StringComparison.OrdinalIgnoreCase))
                calls.Add(new(string.Join(" ", arguments), pr.ExitCode));
            return pr;
        }

        public async Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? onOutputLine)
        {
            var pr = await inner.RunAsync(fileName, arguments, timeout, ct, onOutputLine).ConfigureAwait(false);
            if (fileName.Contains("pnputil", StringComparison.OrdinalIgnoreCase))
                calls.Add(new(string.Join(" ", arguments), pr.ExitCode));
            return pr;
        }
    }

    private static ProcessResult ApplyPostInstallVerification(
        ProcessResult installed,
        string vendor,
        string packageId,
        string? deviceInstanceId,
        string? setupApiLogPath,
        long setupApiOffset,
        Func<IReadOnlyList<string>?>? readPendingRestartSignals,
        List<VendorPnpUtilCall> pnpCalls)
    {
        try
        {
            using var doc = JsonDocument.Parse(installed.StdOut);
            var root = doc.RootElement;
            var exitCode = root.TryGetProperty("exitCode", out var eEl) && eEl.TryGetInt32(out var ec) ? ec : 0;
            var method = root.TryGetProperty("method", out var mEl) && mEl.ValueKind == JsonValueKind.String ? mEl.GetString() ?? "vendorInstaller" : "vendorInstaller";
            var prevDiag = root.TryGetProperty("forceDiagnostic", out var dEl) && dEl.ValueKind == JsonValueKind.String ? dEl.GetString() : null;
            var rebootRequired = root.TryGetProperty("rebootRequired", out var rEl) && rEl.ValueKind == JsonValueKind.True;

            var setupApiInspected = !string.IsNullOrWhiteSpace(setupApiLogPath);
            var setupApiDelta = ReadSetupApiAppendedText(setupApiLogPath, setupApiOffset);
            var infResults = VendorDriverSetupApiAnalyzer.ParseSections(setupApiDelta);
            var pendingRegistryReboot = HasPendingRestartMarkers(readPendingRestartSignals, out var pendingReason);
            var deviceSectionReboot = !string.IsNullOrWhiteSpace(deviceInstanceId) && !string.IsNullOrWhiteSpace(setupApiLogPath)
                && ReadSetupApiRebootRequired(deviceInstanceId, logPathOverride: setupApiLogPath);
            var rawDeltaReboot = infResults.Any(r => r.RebootRequired) || SetupApiTextIndicatesReboot(setupApiDelta);

            var diag = prevDiag;
            if (!rebootRequired && (rawDeltaReboot || deviceSectionReboot || pendingRegistryReboot))
            {
                rebootRequired = true;
                var notes = new List<string>();
                if (rawDeltaReboot || deviceSectionReboot) notes.Add("setupapi.dev.log reported reboot required");
                if (pendingRegistryReboot && pendingReason is not null) notes.Add(pendingReason);
                var note = string.Join("; ", notes);
                diag = string.IsNullOrWhiteSpace(diag) ? note : $"{diag}; {note}";
            }

            VendorDriverVerificationSummary? summary = null;
            if (setupApiInspected)
            {
                summary = VendorDriverSetupApiAnalyzer.Classify(
                    infResults, [], exitCode, rebootRequired || rawDeltaReboot || deviceSectionReboot, pendingRegistryReboot, installed.ExitCode == 0);
            }
            else if (method == "alreadyInstalled")
            {
                summary = new(VendorDriverOutcomes.AlreadyCurrent, "pnputil reported no devices were updated (exit 259)", rebootRequired, [], infResults, []);
            }

            var json = JsonSerializer.Serialize(new
            {
                vendor,
                packageId,
                exitCode,
                rebootRequired,
                method,
                forceDiagnostic = diag,
                setupApiInspected,
                outcome = summary?.Outcome,
                outcomeReason = summary?.Reason,
                rebootComponents = summary?.RebootComponents ?? [],
                infResults,
                pnputilCalls = pnpCalls,
            });
            return new ProcessResult(installed.ExitCode, json, installed.StdErr);
        }
        catch
        {
            return installed;
        }
    }

    private static bool HasPendingRestartMarkers(Func<IReadOnlyList<string>?>? readPendingRestartSignals, out string? diagnostic)
    {
        diagnostic = null;
        if (readPendingRestartSignals is null) return false;
        try
        {
            var pending = readPendingRestartSignals();
            if (pending is { Count: > 0 })
            {
                diagnostic = $"Windows pending restart ({string.Join(", ", pending)})";
                return true;
            }
        }
        catch { }
        return false;
    }

    /// <summary>Reads only the bytes appended to <paramref name="logPath"/> after <paramref name="startOffset"/> (up to 512 KB).</summary>
    internal static string? ReadSetupApiAppendedText(string? logPath, long startOffset)
    {
        if (string.IsNullOrWhiteSpace(logPath)) return null;
        try
        {
            if (!File.Exists(logPath)) return null;
            using var fs = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length == 0 || fs.Length == startOffset) return null;
            const long maxDeltaBytes = 512 * 1024;
            var effectiveStart = fs.Length < startOffset ? 0 : startOffset;
            var seekTo = Math.Max(effectiveStart, fs.Length - maxDeltaBytes);
            if (seekTo > 0) fs.Seek(seekTo, SeekOrigin.Begin);
            using var sr = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            return sr.ReadToEnd();
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Reads only the bytes appended to <paramref name="logPath"/> after <paramref name="startOffset"/> (e.g., during an installer run)
    /// and returns true if any appended line contains a Windows reboot/restart marker (<c>0xbc2</c>, <c>0xbc3</c>, <c>DI_NEEDREBOOT</c>, etc.).
    /// </summary>
    internal static bool ReadSetupApiAppendedRebootRequired(string? logPath, long startOffset) =>
        SetupApiTextIndicatesReboot(ReadSetupApiAppendedText(logPath, startOffset));

    /// <summary>True when any line in <paramref name="logText"/> contains a Windows setupapi reboot/restart marker.</summary>
    internal static bool SetupApiTextIndicatesReboot(string? logText)
    {
        if (string.IsNullOrWhiteSpace(logText)) return false;
        foreach (var raw in logText.Split('\n'))
        {
            if (ContainsSetupApiRebootMarker(raw))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Reads <c>%SystemRoot%\INF\setupapi.dev.log</c> (or <paramref name="logPathOverride"/>) and returns true when the most
    /// recent install section for <paramref name="deviceInstanceId"/> (or <paramref name="infFileName"/>) logged a reboot or
    /// restart requirement (<c>0xbc2</c>, <c>0xbc3</c>, <c>ERROR_SUCCESS_REBOOT_REQUIRED</c>, <c>DI_NEEDREBOOT</c>, <c>DI_NEEDRESTART</c>).
    /// </summary>
    internal static bool ReadSetupApiRebootRequired(string deviceInstanceId, string? infFileName = null, string? logPathOverride = null)
    {
        try
        {
            var path = string.IsNullOrWhiteSpace(logPathOverride) ? DefaultSetupApiLogPath() : logPathOverride;
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return false;

            // Read up to the last 256 KB so large logs stay fast.
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            const long tailBytes = 256 * 1024;
            if (fs.Length > tailBytes)
                fs.Seek(-tailBytes, SeekOrigin.End);
            using var sr = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            return SetupApiSectionIndicatesReboot(sr.ReadToEnd(), deviceInstanceId, infFileName);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Inspects the most recent <c>&gt;&gt;&gt; [Device Install ...]</c> section in <paramref name="logText"/> matching
    /// <paramref name="deviceInstanceId"/> (or <paramref name="infFileName"/>) for Windows reboot/restart status codes.
    /// </summary>
    internal static bool SetupApiSectionIndicatesReboot(string? logText, string deviceInstanceId, string? infFileName = null)
    {
        if (string.IsNullOrWhiteSpace(logText))
            return false;

        var hwPrefix = deviceInstanceId.Split('\\', StringSplitOptions.RemoveEmptyEntries) is { Length: >= 2 } parts
            ? $"{parts[0]}\\{parts[1]}"
            : deviceInstanceId;

        var lines = logText.Split('\n');
        var current = new List<string>();
        List<string>? lastMatching = null;

        void Flush()
        {
            if (current.Count == 0) return;
            var joined = string.Join('\n', current);
            var matchesDevice = !string.IsNullOrWhiteSpace(deviceInstanceId) && joined.Contains(deviceInstanceId, StringComparison.OrdinalIgnoreCase)
                || (!string.IsNullOrWhiteSpace(hwPrefix) && joined.Contains(hwPrefix, StringComparison.OrdinalIgnoreCase));
            var matchesInf = !string.IsNullOrWhiteSpace(infFileName) && joined.Contains(infFileName, StringComparison.OrdinalIgnoreCase);
            if (matchesDevice || matchesInf)
                lastMatching = [.. current];
            current.Clear();
        }

        foreach (var raw in lines)
        {
            var line = raw.TrimEnd('\r');
            if (line.StartsWith(">>>  [", StringComparison.Ordinal) || line.StartsWith(">>> [", StringComparison.Ordinal))
                Flush();
            current.Add(line);
        }
        Flush();

        if (lastMatching is null)
            return false;

        foreach (var line in lastMatching)
        {
            if (ContainsSetupApiRebootMarker(line))
                return true;
        }
        return false;
    }

    internal static bool ContainsSetupApiRebootMarker(string line) =>
        line.Contains("0x00000bc2", StringComparison.OrdinalIgnoreCase)
        || line.Contains("0x00000bc3", StringComparison.OrdinalIgnoreCase)
        || line.Contains("0xbc2", StringComparison.OrdinalIgnoreCase)
        || line.Contains("0xbc3", StringComparison.OrdinalIgnoreCase)
        || line.Contains("ERROR_SUCCESS_REBOOT_REQUIRED", StringComparison.OrdinalIgnoreCase)
        || line.Contains("ERROR_SUCCESS_RESTART_REQUIRED", StringComparison.OrdinalIgnoreCase)
        || line.Contains("DI_NEEDREBOOT", StringComparison.OrdinalIgnoreCase)
        || line.Contains("DI_NEEDRESTART", StringComparison.OrdinalIgnoreCase)
        || line.Contains("reboot required", StringComparison.OrdinalIgnoreCase)
        || line.Contains("restart required", StringComparison.OrdinalIgnoreCase);

    private static string? ReadJsonString(string? json, string property)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.TryGetProperty(property, out var el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;
        }
        catch { return null; }
    }

    private static ProcessResult Installed(string vendor, string packageId, int exitCode, bool rebootRequired, string method, string? forceDiagnostic = null) =>
        new(0, JsonSerializer.Serialize(new { vendor, packageId, exitCode, rebootRequired, method, forceDiagnostic }), "");

    /// <summary>
    /// True when the INF lists <paramref name="hardwareId"/> as a whole ID (outside `;` comments): neither the preceding nor the
    /// following character may continue the ID (so <c>PCI\VEN_8086&amp;DEV_2723</c> doesn't match <c>PCI\VEN_8086&amp;DEV_27231</c>).
    /// Reads UTF-8 as well as UTF-16 LE/BE INFs with or without a byte-order mark.
    /// </summary>
    internal static bool InfListsHardwareId(string infPath, string hardwareId)
    {
        if (string.IsNullOrWhiteSpace(hardwareId)) return false;
        string text;
        try
        {
            if (new FileInfo(infPath).Length > 8 * 1024 * 1024) return false;
            text = ReadInfText(File.ReadAllBytes(infPath));
        }
        catch { return false; }

        using var reader = new StringReader(text);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var commentAt = line.IndexOf(';');
            var span = commentAt >= 0 ? line.AsSpan(0, commentAt) : line.AsSpan();
            var at = 0;
            while (at < span.Length)
            {
                var found = span[at..].IndexOf(hardwareId, StringComparison.OrdinalIgnoreCase);
                if (found < 0) break;
                var start = at + found;
                var end = start + hardwareId.Length;
                var leftOk = start == 0 || !(char.IsAsciiLetterOrDigit(span[start - 1]) || span[start - 1] is '\\' or '&' or '_');
                var rightOk = end >= span.Length || !(char.IsAsciiLetterOrDigit(span[end]) || span[end] is '&' or '_');
                if (leftOk && rightOk) return true;
                at = end;
            }
        }
        return false;
    }

    private static string ReadInfText(byte[] bytes)
    {
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
            return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
            return Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            return Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);

        // Detect BOM-less UTF-16 LE / BE by counting NUL bytes in the first 256 bytes.
        var sample = Math.Min(bytes.Length, 256);
        int evenNuls = 0, oddNuls = 0;
        for (var i = 0; i < sample; i++)
        {
            if (bytes[i] == 0)
            {
                if ((i & 1) == 0) evenNuls++;
                else oddNuls++;
            }
        }
        if (oddNuls > sample / 8 && oddNuls > evenNuls * 4)
            return Encoding.Unicode.GetString(bytes);
        if (evenNuls > sample / 8 && evenNuls > oddNuls * 4)
            return Encoding.BigEndianUnicode.GetString(bytes);
        return Encoding.UTF8.GetString(bytes);
    }

    /// <summary>Best-effort cleanup of abandoned staged packages or extract directories older than <see cref="StaleStagingAge"/>.</summary>
    internal static void SweepStaleStagingEntries(string dir, DateTimeOffset? utcNow = null)
    {
        try
        {
            var cutoff = (utcNow ?? DateTimeOffset.UtcNow) - StaleStagingAge;
            foreach (var file in Directory.EnumerateFiles(dir))
            {
                if (BiosProviderHttp.IsSymlinkOrReparsePath(file)) continue;
                if (File.GetLastWriteTimeUtc(file) < cutoff.UtcDateTime)
                    BiosProviderHttp.TryDeleteFile(file);
            }
            foreach (var sub in Directory.EnumerateDirectories(dir))
            {
                if (BiosProviderHttp.IsSymlinkOrReparsePath(sub)) continue;
                if (Directory.GetLastWriteTimeUtc(sub) < cutoff.UtcDateTime)
                    try { Directory.Delete(sub, recursive: true); } catch { }
            }
        }
        catch { }
    }
}
