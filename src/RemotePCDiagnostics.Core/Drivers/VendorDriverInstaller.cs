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

    internal static bool IsFirmwareOrBiosPackage(VendorDriverUpdate pkg)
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
        IDeviceDriverForcer? forcer = null)
    {
        var normVendor = NormalizeVendor(vendor);
        if (normVendor is null || !IsSafePackageId(packageId)
            || (deviceInstanceId is not null && !IsSafeDeviceInstanceId(deviceInstanceId))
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

            var procLauncher = launcher ?? new SystemProcessLauncher();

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
                var lenovo = await InstallLenovoInfsAsync(normVendor, packageId.Trim(), extractDir, infFiles, deviceInstanceId?.Trim(),
                    lenovoForcer, procLauncher, ct).ConfigureAwait(false);
                return lenovo.ExitCode == 0 && deviceInstanceId is not null
                    ? await CheckDeviceWorksAsync(lenovo, normVendor, packageId.Trim(), deviceInstanceId.Trim(), lenovoForcer, ct).ConfigureAwait(false)
                    : lenovo;
            }

            var deviceForcer = deviceInstanceId is null ? null : forcer ?? DefaultForcer();
            string? forceError = null;
            if (normVendor == "HP" && deviceInstanceId is not null && deviceForcer is not null)
            {
                // The SoftPaq's own script runs pnputil /add-driver /install, which leaves a device that already has this version alone
                // ("No devices were updated"), so a broken device kept its broken setup (IA8). Unpack it instead and force its INF onto the device.
                extractDir = Path.Combine(dir, $"hp-extract-{Guid.NewGuid():N}");
                if (!AgentBiosOperations.EnsureSecureAdminStagingDirectory(extractDir, isCustomDir, isNewUniqueDir: true, out var extractDirErr))
                    return new ProcessResult(1, "", extractDirErr);
                var extractPr = await procLauncher.RunAsync(stagedPath, AgentBiosOperations.BuildHpSoftPaqExtractArguments(extractDir), InstallTimeout, ct).ConfigureAwait(false);
                if (extractPr is { TimedOut: false, ExitCode: 0 })
                {
                    var device = deviceInstanceId.Trim();
                    var forced = ForceInstallFromInfs(normVendor, packageId.Trim(), Directory.GetFiles(extractDir, "*.inf", SearchOption.AllDirectories),
                        device, deviceForcer, ct, out forceError);
                    if (forced is not null)
                        return await CheckDeviceWorksAsync(forced, normVendor, packageId.Trim(), device, deviceForcer, ct).ConfigureAwait(false);
                }
                else forceError = $"Couldn't unpack {packageId} (exit code {extractPr.ExitCode}).";
            }

            var args = BuildSilentArguments(normVendor);
            var pr = await procLauncher.RunAsync(stagedPath, args, InstallTimeout, ct).ConfigureAwait(false);
            if (pr.TimedOut)
                return new ProcessResult(1, "", $"{normVendor} installer timed out after {(int)InstallTimeout.TotalMinutes} minutes.");

            var ok = IsSuccessExitCode(normVendor, pr.ExitCode, out var rebootRequired);
            var json = JsonSerializer.Serialize(new { vendor = normVendor, packageId = packageId.Trim(), exitCode = pr.ExitCode, rebootRequired });
            if (!ok)
                return new ProcessResult(1, json, $"{normVendor} installer exited with code {pr.ExitCode}." + (string.IsNullOrWhiteSpace(pr.StdErr) ? "" : " " + pr.StdErr.Trim())
                    + (forceError is null ? "" : " " + forceError));
            var result = new ProcessResult(0, json, "");
            return deviceInstanceId is null ? result
                : await CheckDeviceWorksAsync(result, normVendor, packageId.Trim(), deviceInstanceId.Trim(), deviceForcer, ct).ConfigureAwait(false);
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
        IDeviceDriverForcer? forcer, IProcessLauncher launcher, CancellationToken ct)
    {
        string? forceError = null;
        if (deviceInstanceId is not null && forcer is not null)
        {
            var hardwareIds = forcer.HardwareIds(deviceInstanceId);
            foreach (var hwid in hardwareIds)
            {
                foreach (var inf in infFiles)
                {
                    ct.ThrowIfCancellationRequested();
                    if (!InfListsHardwareId(inf, hwid)) continue;
                    var err = forcer.ForceInstall(hwid, inf, out var reboot);
                    if (err == 0)
                        return Installed(vendor, packageId, 0, reboot, "forced");
                    forceError ??= $"Forced install of {Path.GetFileName(inf)} failed (Windows error {err}).";
                }
            }
        }

        var pnpPr = await launcher.RunAsync(
            "pnputil.exe",
            ["/add-driver", Path.Combine(extractDir, "*.inf"), "/subdirs", "/install"],
            InstallTimeout,
            ct).ConfigureAwait(false);
        if (pnpPr.TimedOut)
            return new ProcessResult(1, "", $"Windows driver install (pnputil) timed out after {(int)InstallTimeout.TotalMinutes} minutes.");

        if (IsSuccessExitCode(vendor, pnpPr.ExitCode, out var pnpReboot))
            return Installed(vendor, packageId, pnpPr.ExitCode, pnpReboot, "pnputil");

        if (pnpPr.ExitCode == PnpUtilNoDevicesUpdated)
        {
            if (deviceInstanceId is null)
                return Installed(vendor, packageId, pnpPr.ExitCode, false, "alreadyInstalled");

            // The driver is in the store now; removing the device makes Windows set it up from scratch on the rescan.
            var removePr = await launcher.RunAsync("pnputil.exe", ["/remove-device", deviceInstanceId], InstallTimeout, ct).ConfigureAwait(false);
            var scanPr = await launcher.RunAsync("pnputil.exe", ["/scan-devices"], InstallTimeout, ct).ConfigureAwait(false);
            if (removePr is { TimedOut: false, ExitCode: 0 or 3010 } && scanPr is { TimedOut: false, ExitCode: 0 or 3010 })
                return Installed(vendor, packageId, removePr.ExitCode, removePr.ExitCode == 3010 || scanPr.ExitCode == 3010, "reinstalledDevice");
            return new ProcessResult(1, "", $"The driver is installed, but Windows couldn't set up the device again (pnputil exit code {(removePr.ExitCode != 0 ? removePr.ExitCode : scanPr.ExitCode)})."
                + (forceError is null ? "" : " " + forceError));
        }

        var json = JsonSerializer.Serialize(new { vendor, packageId, exitCode = pnpPr.ExitCode, rebootRequired = false, method = "pnputil" });
        return new ProcessResult(1, json, $"Windows driver install (pnputil) exited with code {pnpPr.ExitCode}."
            + (string.IsNullOrWhiteSpace(pnpPr.StdErr) ? "" : " " + pnpPr.StdErr.Trim())
            + (forceError is null ? "" : " " + forceError));
    }

    /// <summary>
    /// Force-installs the first INF from the package that lists one of the device's hardware IDs (most specific first), even when it is the
    /// version the device already has. The result when one installed, otherwise null with why in <paramref name="error"/>.
    /// </summary>
    private static ProcessResult? ForceInstallFromInfs(
        string vendor, string packageId, IReadOnlyList<string> infFiles, string deviceInstanceId, IDeviceDriverForcer forcer, CancellationToken ct, out string? error)
    {
        error = null;
        var matched = false;
        foreach (var hwid in forcer.HardwareIds(deviceInstanceId))
        {
            foreach (var inf in infFiles)
            {
                ct.ThrowIfCancellationRequested();
                if (!InfListsHardwareId(inf, hwid)) continue;
                matched = true;
                var err = forcer.ForceInstall(hwid, inf, out var reboot);
                if (err == 0) return Installed(vendor, packageId, 0, reboot, "forced");
                error ??= $"Forced install of {Path.GetFileName(inf)} failed (Windows error {err}).";
            }
        }
        if (!matched) error = $"No driver in {packageId} lists this device's hardware IDs.";
        return null;
    }

    /// <summary>How long a reinstalled device gets to start before its problem code counts.</summary>
    internal static TimeSpan DeviceSettleTime = TimeSpan.FromSeconds(20);

    /// <summary>
    /// <paramref name="installed"/>, or a failure when the device still has a problem once Windows has set it up again (the same driver
    /// failing again means the fault isn't the driver's files). A reboot that is pending, or a device that can't be read, isn't judged.
    /// </summary>
    private static async Task<ProcessResult> CheckDeviceWorksAsync(
        ProcessResult installed, string vendor, string packageId, string deviceInstanceId, IDeviceDriverForcer? forcer, CancellationToken ct)
    {
        if (forcer is null) return installed;
        try { if (JsonDocument.Parse(installed.StdOut).RootElement.GetProperty("rebootRequired").GetBoolean()) return installed; }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException) { }

        var until = DateTime.UtcNow + DeviceSettleTime;
        int? problem;
        while (true)
        {
            problem = forcer.ProblemCode(deviceInstanceId);
            if (problem is 0 || DateTime.UtcNow >= until) break;
            await Task.Delay(TimeSpan.FromMilliseconds(500), ct).ConfigureAwait(false);
        }
        if (problem is null or 0) return installed;
        return new ProcessResult(1, installed.StdOut,
            $"Reinstalled the {vendor} driver ({packageId}), but the device still reports a problem (Code {problem}). The same driver failing again points to the device itself or its firmware.");
    }

    private static ProcessResult Installed(string vendor, string packageId, int exitCode, bool rebootRequired, string method) =>
        new(0, JsonSerializer.Serialize(new { vendor, packageId, exitCode, rebootRequired, method }), "");

    /// <summary>
    /// True when the INF lists <paramref name="hardwareId"/> as a whole ID: the next character must not continue it
    /// (so <c>PCI\VEN_8086&amp;DEV_2723</c> doesn't match an INF that only lists <c>PCI\VEN_8086&amp;DEV_27231</c>).
    /// Reads UTF-16 and UTF-8 INFs (the byte-order mark decides).
    /// </summary>
    internal static bool InfListsHardwareId(string infPath, string hardwareId)
    {
        if (string.IsNullOrWhiteSpace(hardwareId)) return false;
        string text;
        try
        {
            if (new FileInfo(infPath).Length > 8 * 1024 * 1024) return false;
            text = File.ReadAllText(infPath);
        }
        catch { return false; }
        var at = 0;
        while ((at = text.IndexOf(hardwareId, at, StringComparison.OrdinalIgnoreCase)) >= 0)
        {
            var next = at + hardwareId.Length;
            if (next >= text.Length || !(char.IsAsciiLetterOrDigit(text[next]) || text[next] is '&' or '_')) return true;
            at = next;
        }
        return false;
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
