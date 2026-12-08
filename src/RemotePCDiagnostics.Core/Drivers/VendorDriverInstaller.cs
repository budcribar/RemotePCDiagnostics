using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Drivers;

/// <summary>
/// Shared target encoding, OEM host/signature validation, device-to-package matching, and elevated Agent
/// stage/install execution for <see cref="Areas.RemediationKind.ReinstallVendorDriver"/>.
/// </summary>
public static partial class VendorDriverInstaller
{
    public const long MaxPackageBytes = 512L * 1024 * 1024;
    private static readonly TimeSpan InstallTimeout = TimeSpan.FromMinutes(10);

    private static readonly HashSet<string> StopWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "usb", "pci", "device", "driver", "controller", "generic", "standard", "microsoft", "windows", "system",
        "software", "composite", "root", "hub", "port", "bus", "host", "bridge", "interface", "unknown", "other",
        "corporation", "corp", "inc", "ltd", "technologies", "technology", "co", "for", "and", "the", "with", "series",
    };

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

    public static bool IsSafePackageId(string? packageId) =>
        !string.IsNullOrWhiteSpace(packageId) && packageId.Length <= 64 && SafePackageIdRegex().IsMatch(packageId.Trim());

    public static bool IsValidDownloadUrl(string? vendor, string? url, out Uri? validated)
    {
        validated = null;
        var hosts = AllowedHostSuffixes(vendor);
        if (hosts is null || string.IsNullOrWhiteSpace(url)) return false;
        if (!BiosProviderHttp.TryValidateHttpsUrl(url.Trim(), hosts, out var uri, out _)) return false;
        if (!uri.AbsolutePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return false;
        validated = uri;
        return true;
    }

    /// <summary>Encodes <c>"{vendor}|{packageId}|{downloadUrl}"</c> for <see cref="Areas.AreaAction.Target"/>.</summary>
    public static string? FormatTarget(string vendor, string packageId, string downloadUrl)
    {
        var normVendor = NormalizeVendor(vendor);
        if (normVendor is null || !IsSafePackageId(packageId) || !IsValidDownloadUrl(normVendor, downloadUrl, out var uri))
            return null;
        return $"{normVendor}|{packageId.Trim()}|{uri!.AbsoluteUri}";
    }

    public static bool TryParseTarget(string? target, out string vendor, out string packageId, out string downloadUrl)
    {
        vendor = packageId = downloadUrl = "";
        if (string.IsNullOrWhiteSpace(target)) return false;
        var parts = target.Split('|', 3);
        if (parts.Length != 3) return false;
        var normVendor = NormalizeVendor(parts[0]);
        if (normVendor is null || !IsSafePackageId(parts[1]) || !IsValidDownloadUrl(normVendor, parts[2], out var uri))
            return false;
        vendor = normVendor;
        packageId = parts[1].Trim();
        downloadUrl = uri!.AbsoluteUri;
        return true;
    }

    /// <summary>Finds the best matching OEM catalog package for a faulting device (score &gt;= 3, or null when no confident match).</summary>
    public static (VendorDriverUpdate Package, bool IsNewer)? FindBestMatch(
        VendorDriverScan? scan,
        string deviceName,
        string? deviceClass,
        string? deviceId)
    {
        if (scan is null) return null;
        var pool = scan.AllPackages is { Count: > 0 } ? scan.AllPackages : scan.Updates;
        if (pool.Count == 0) return null;

        var tokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var hwTokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddWords(string? text)
        {
            if (string.IsNullOrWhiteSpace(text)) return;
            foreach (var raw in text.Split([' ', '\t', '-', '_', '/', '\\', '(', ')', ',', '.', ':', ';'], StringSplitOptions.RemoveEmptyEntries))
            {
                if (raw.Length < 3 || StopWords.Contains(raw)) continue;
                tokens.Add(raw);
            }
        }

        AddWords(deviceName);
        AddWords(deviceClass);
        if (string.Equals(deviceClass, "Biometric", StringComparison.OrdinalIgnoreCase)) { tokens.Add("fingerprint"); tokens.Add("biometric"); }
        else if (string.Equals(deviceClass, "Net", StringComparison.OrdinalIgnoreCase)) { tokens.Add("wireless"); tokens.Add("wlan"); tokens.Add("wifi"); tokens.Add("ethernet"); tokens.Add("lan"); }
        else if (string.Equals(deviceClass, "Display", StringComparison.OrdinalIgnoreCase)) { tokens.Add("graphics"); tokens.Add("video"); }
        else if (string.Equals(deviceClass, "MEDIA", StringComparison.OrdinalIgnoreCase)) { tokens.Add("audio"); tokens.Add("sound"); }
        else if (string.Equals(deviceClass, "Camera", StringComparison.OrdinalIgnoreCase) || string.Equals(deviceClass, "Image", StringComparison.OrdinalIgnoreCase)) { tokens.Add("camera"); tokens.Add("webcam"); }

        if (!string.IsNullOrWhiteSpace(deviceId))
        {
            foreach (var part in deviceId.Split('\\', StringSplitOptions.RemoveEmptyEntries))
            {
                if (part.Contains("VEN_", StringComparison.OrdinalIgnoreCase) || part.Contains("VID_", StringComparison.OrdinalIgnoreCase))
                {
                    var segs = part.Split('&');
                    if (segs.Length >= 2) hwTokens.Add($"{segs[0]}&{segs[1]}");
                }
            }
        }

        VendorDriverUpdate? best = null;
        var bestScore = 0;
        foreach (var pkg in pool)
        {
            if (string.IsNullOrWhiteSpace(pkg.PackageId) || !IsValidDownloadUrl(scan.Vendor, pkg.DownloadUrl, out _))
                continue;
            var score = 0;
            if (!string.IsNullOrWhiteSpace(pkg.HardwareIds))
            {
                foreach (var hw in hwTokens)
                    if (pkg.HardwareIds.Contains(hw, StringComparison.OrdinalIgnoreCase)) score += 10;
            }
            foreach (var tok in tokens)
            {
                if (pkg.Title.Contains(tok, StringComparison.OrdinalIgnoreCase)) score += 3;
                else if (pkg.Category.Contains(tok, StringComparison.OrdinalIgnoreCase)) score += 1;
            }
            if (score > bestScore)
            {
                bestScore = score;
                best = pkg;
            }
        }

        if (best is null || bestScore < 3) return null;
        var isNewer = scan.Updates.Any(u => string.Equals(u.PackageId, best.PackageId, StringComparison.OrdinalIgnoreCase));
        return (best, isNewer);
    }

    public static IReadOnlyList<string> BuildSilentArguments(string vendor) => NormalizeVendor(vendor) switch
    {
        "HP" => ["-s"],
        "Dell" => ["/s"],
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

        var dir = stagingDir ?? StagingDirectory();
        Directory.CreateDirectory(dir);
        var targetPath = StagedFilePath(normVendor, packageId, dir);
        var tempPath = targetPath + ".part";

        try
        {
            var client = http ?? BiosProviderHttp.SharedClient;
            using var response = await BiosProviderHttp.GetFollowingAllowedRedirectsAsync(
                client, uri!.AbsoluteUri, hosts, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return new ProcessResult(1, "", $"{normVendor} download server answered HTTP {(int)response.StatusCode}.");

            if (response.Content.Headers.ContentLength is { } cl && cl > MaxPackageBytes)
                return new ProcessResult(1, "", $"Package exceeds maximum allowed size ({MaxPackageBytes / (1024 * 1024)} MB).");

            long totalRead = 0;
            using (var src = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false))
            using (var dst = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true))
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

            File.Move(tempPath, targetPath, overwrite: true);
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
            try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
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
        string? stagingDir = null)
    {
        var normVendor = NormalizeVendor(vendor);
        if (normVendor is null || !IsSafePackageId(packageId) || string.IsNullOrWhiteSpace(expectedSha256) || expectedSha256.Length != 64)
            return new ProcessResult(1, "", "Invalid vendor, package ID, or SHA-256 hash.");

        var stagedPath = StagedFilePath(normVendor, packageId, stagingDir);
        if (!File.Exists(stagedPath))
            return new ProcessResult(1, "", $"Staged package '{packageId}' was not found.");

        try
        {
            string actualSha256;
            await using (var hashStream = File.OpenRead(stagedPath))
            {
                var hashBytes = await SHA256.HashDataAsync(hashStream, ct).ConfigureAwait(false);
                actualSha256 = Convert.ToHexString(hashBytes).ToLowerInvariant();
            }
            if (!string.Equals(actualSha256, expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase))
                return new ProcessResult(1, "", "Staged driver package hash mismatch; installation aborted.");

            var sigVerifier = verifier ?? WinVerifyTrustSignatureVerifier.Instance;
            if (!await sigVerifier.VerifyAuthenticodeAsync(stagedPath, AllowedSignerOrganizations(normVendor), ct).ConfigureAwait(false))
                return new ProcessResult(1, "", $"Authenticode signature verification failed before running {normVendor} package {packageId}.");

            var args = BuildSilentArguments(normVendor);
            var procLauncher = launcher ?? new SystemProcessLauncher();
            var pr = await procLauncher.RunAsync(stagedPath, args, InstallTimeout, ct).ConfigureAwait(false);
            if (pr.TimedOut)
                return new ProcessResult(1, "", $"{normVendor} installer timed out after {(int)InstallTimeout.TotalMinutes} minutes.");

            var ok = IsSuccessExitCode(normVendor, pr.ExitCode, out var rebootRequired);
            var json = JsonSerializer.Serialize(new { vendor = normVendor, packageId = packageId.Trim(), exitCode = pr.ExitCode, rebootRequired });
            return ok
                ? new ProcessResult(0, json, "")
                : new ProcessResult(1, json, $"{normVendor} installer exited with code {pr.ExitCode}." + (string.IsNullOrWhiteSpace(pr.StdErr) ? "" : " " + pr.StdErr.Trim()));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            return new ProcessResult(1, "", $"Couldn't run {normVendor} driver installer: {ex.Message}");
        }
        finally
        {
            try { if (File.Exists(stagedPath)) File.Delete(stagedPath); } catch { }
        }
    }

    [GeneratedRegex(@"^[A-Za-z0-9._-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex SafePackageIdRegex();
}
