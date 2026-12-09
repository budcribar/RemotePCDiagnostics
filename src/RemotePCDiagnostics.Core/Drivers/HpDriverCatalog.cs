using System.Globalization;
using System.Net;
using System.Xml.Linq;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;

namespace RemotePCDiagnostics.Core.Drivers;

/// <summary>
/// HP's per-model reference catalog (the one HP Image Assistant reads, at
/// <c>hpia.hpcloud.hp.com/ref/{id}/{id}_64_11.0.{release}.cab</c>). Its entries carry no hardware IDs, so each driver or firmware
/// SoftPaq is matched by the files it installs: the catalog names each file with its folder and version for every Windows release,
/// and a file on this PC with a lower version means HP has a newer package. A SoftPaq none of whose files is on the PC doesn't apply.
/// BIOS (the BIOS check covers it), docks, software and driver packs are left out.
/// </summary>
public sealed class HpDriverCatalog(HttpClient? http = null, SystemCommandRunner? commands = null, string? catalogUrlTemplate = null) : IVendorDriverCatalog
{
    public const string DefaultCatalogUrlTemplate = "https://hpia.hpcloud.hp.com/ref/{id}/{id}_{arch}_{os}.cab";
    private const long MaxCatalogBytes = 64L * 1024 * 1024;

    private readonly HttpClient _http = http ?? BiosProviderHttp.SharedClient;
    private readonly string _template = string.IsNullOrWhiteSpace(catalogUrlTemplate) ? DefaultCatalogUrlTemplate : catalogUrlTemplate;

    public string Vendor => "HP";

    public bool CanHandle(BiosSystemIdentity system) => BiosVendorIdentity.IsHp(system) && HpBiosUpdateProvider.TryExtractSystemId(system, out _);

    public async Task<VendorDriverScan> ScanAsync(BiosSystemIdentity system, IDriverInventory pc, CancellationToken ct)
    {
        if (!HpBiosUpdateProvider.TryExtractSystemId(system, out var systemId))
            return VendorDriverScan.Failed(Vendor, "This HP PC doesn't report its 4-character system ID.");
        var release = (await pc.ReadDisplayVersionAsync(ct).ConfigureAwait(false)).Trim().ToUpperInvariant();
        var arm64 = system.Architecture.Contains("arm64", StringComparison.OrdinalIgnoreCase);
        var win11 = BiosVendorIdentity.IsWindows11(system.OsVersion);

        string? xml = null;
        var usedRelease = "";
        try
        {
            foreach (var (url, rel) in CatalogCandidates(_template, systemId, release, arm64, win11))
            {
                using var response = await BiosProviderHttp.GetFollowingAllowedRedirectsAsync(_http, url, HpBiosUpdateProvider.AllowedHostSuffixes,
                    HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Forbidden) continue;
                if (!response.IsSuccessStatusCode) return VendorDriverScan.Failed(Vendor, $"HP's catalog answered {(int)response.StatusCode}.");
                var payload = await BiosProviderHttp.ReadBoundedBytesAsync(response.Content, MaxCatalogBytes, "HP driver catalog", ct).ConfigureAwait(false);
                xml = await BiosArchiveAndXml.ExtractXmlFromCabOrPlainAsync(payload, $"hp-drivers-{systemId}", commands, ct, MaxCatalogBytes).ConfigureAwait(false);
                usedRelease = rel;
                break;
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { return VendorDriverScan.Failed(Vendor, "Couldn't reach HP's driver catalog."); }

        if (usedRelease.Length == 0) return VendorDriverScan.Failed(Vendor, $"HP has no driver catalog for this model (system ID {systemId}).");
        if (string.IsNullOrWhiteSpace(xml)) return VendorDriverScan.Failed(Vendor, "HP's driver catalog couldn't be read.");

        var doc = BiosArchiveAndXml.ParseXmlSafe(xml);
        var drivers = await pc.ReadDriversAsync(ct).ConfigureAwait(false);
        var (updates, allPackages, compared) = EvaluateCatalog(doc, OsTags(release, usedRelease, arm64, win11), pc.ReadFileVersion, DriverVersions(drivers), drivers);
        return new(Vendor, updates, compared, AllPackages: allPackages);
    }

    /// <summary>
    /// The catalogs to try, this PC's Windows release first, then newer, then older ones (HP's folders are lower case, and a model that
    /// shipped later has no catalogs for older releases).
    /// </summary>
    public static IReadOnlyList<(string Url, string Release)> CatalogCandidates(string template, string systemId, string release, bool arm64, bool win11)
    {
        string[] known = win11 ? ["26H2", "25H2", "24H2", "23H2", "22H2", "21H2"] : ["22H2", "21H2"];
        var order = new List<string>();
        var at = Array.IndexOf(known, release);
        if (at >= 0)
        {
            order.Add(known[at]);
            for (var i = at - 1; i >= 0; i--) order.Add(known[i]); // newer
            for (var i = at + 1; i < known.Length; i++) order.Add(known[i]); // older
        }
        else order.AddRange(known);

        var os = win11 ? "11.0" : "10.0";
        var id = systemId.ToLowerInvariant();
        return order.Select(r => (template.Replace("{id}", id, StringComparison.Ordinal).Replace("{arch}", arm64 ? "arm64" : "64", StringComparison.Ordinal)
            .Replace("{os}", $"{os}.{r.ToLowerInvariant()}", StringComparison.Ordinal), r)).ToList();
    }

    /// <summary>The OS names of the catalog's file lists to use, best first: this PC's release, then the catalog's ("W11_23H2", "W11A_24H2").</summary>
    public static IReadOnlyList<string> OsTags(string release, string catalogRelease, bool arm64, bool win11)
    {
        var prefix = win11 ? arm64 ? "W11A_" : "W11_" : "WT64_";
        return new[] { release, catalogRelease }.Where(r => r.Length > 0).Select(r => prefix + r.ToUpperInvariant()).Distinct().ToList();
    }

    /// <summary>Compares each current driver or firmware SoftPaq with the PC's files: the newer ones, and how many applied to this PC.</summary>
    public static (IReadOnlyList<VendorDriverUpdate> Updates, int Compared) Evaluate(
        XDocument doc, IReadOnlyList<string> osTags, Func<string, Version?> fileVersion, IReadOnlySet<Version>? driverVersions = null,
        IReadOnlyList<InstalledDriver>? installedDrivers = null)
    {
        var (updates, _, compared) = EvaluateCatalog(doc, osTags, fileVersion, driverVersions, installedDrivers);
        return (updates, compared);
    }

    /// <summary>
    /// Evaluates every driver/firmware SoftPaq for this model and OS, returning strictly newer <c>Updates</c>,
    /// all model-applicable <c>AllPackages</c> (including same-version and not-installed packages for clean reinstall), and how many compared.
    /// When <paramref name="installedDrivers"/> is provided, SoftPaqs whose <c>&lt;Devices&gt;</c> hardware IDs match no present device
    /// are marked <see cref="VendorDriverUpdate.HardwarePresent"/> = <c>false</c> and excluded from <c>Updates</c>, and present devices
    /// are compared against their bound driver INF/version separately from HP's package version.
    /// </summary>
    public static (IReadOnlyList<VendorDriverUpdate> Updates, IReadOnlyList<VendorDriverUpdate> AllPackages, int Compared) EvaluateCatalog(
        XDocument doc, IReadOnlyList<string> osTags, Func<string, Version?> fileVersion, IReadOnlySet<Version>? driverVersions = null,
        IReadOnlyList<InstalledDriver>? installedDrivers = null)
    {
        var root = doc.Root;
        var solutions = root?.Elements().FirstOrDefault(e => e.Name.LocalName == "Solutions");
        if (root is null || solutions is null) return ([], [], 0);

        // A current entry can be a reference to an entry written elsewhere in the catalog.
        var byId = root.Descendants().Where(e => e.Name.LocalName == "UpdateInfo" && Child(e, "Id") is { Length: > 0 })
            .GroupBy(e => Child(e, "Id")!, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var hardwareIds = HardwareIdsBySoftPaq(root);
        var updates = new List<VendorDriverUpdate>();
        var allPackages = new List<VendorDriverUpdate>();
        var compared = 0;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in solutions.Elements().Where(e => e.Name.LocalName == "UpdateInfo"))
        {
            var entry = raw.Attribute("IdRef")?.Value is { Length: > 0 } idRef && byId.TryGetValue(idRef, out var target) ? target : raw;
            var id = Child(entry, "Id") ?? "";
            if (id.Length == 0 || !seen.Add(id)) continue;
            var category = Child(entry, "Category") ?? "";
            if (!IsDriverCategory(category)) continue;
            var url = HttpsUrl(Child(entry, "Url"));
            if (url is null) continue;

            var packageVersion = Child(entry, "Version");
            var hasCatalogHwIds = hardwareIds.TryGetValue(id, out var pkgHwIds) && pkgHwIds.Count > 0;
            bool? hardwarePresent = null;
            InstalledDriver? boundDriver = null;
            if (installedDrivers is not null && hasCatalogHwIds)
            {
                var matched = FindMatchingInstalledDrivers(pkgHwIds!, installedDrivers);
                hardwarePresent = matched.Count > 0;
                boundDriver = SelectPrimaryBoundDriver(matched);
            }

            var files = FilesFor(entry, osTags);
            // The first of its files found on the PC decides: a SoftPaq's files are the same driver, and a file it doesn't update isn't listed.
            Version? installedVersion = null;
            Version? availableVersion = files.Count > 0 ? files[0].Version : DriverVersion.Parse(packageVersion);
            var matchedFile = false;
            foreach (var (path, version) in files)
            {
                if (fileVersion(path) is not { } found) continue;
                // Drivers that run from the driver store leave the copy an older version put in System32\drivers behind, never updated:
                // the newest copy of the file, there or in the driver store, is the one Windows uses.
                if (DriverStorePath(path) is { } storePath && fileVersion(storePath) is { } stored && stored > found) found = stored;
                compared++;
                matchedFile = true;
                installedVersion = DriverVersion.Normalize(found);
                availableVersion = version;
                break;
            }

            // When we have the device's actual bound PnP driver, compare against the bound driver's DriverVer rather than
            // a stale file version left behind on disk.
            var boundVersion = boundDriver is not null && DriverVersion.Parse(boundDriver.Version) is { } parsedBound
                ? DriverVersion.Normalize(parsedBound)
                : null;
            if (boundVersion is not null)
            {
                if (!matchedFile) compared++;
                installedVersion = boundVersion;
            }

            // A file the SoftPaq leaves behind (IntelWLANdriver.dll) keeps the version HP's package wrote, even after Windows Update
            // installs a newer driver. A device whose driver is exactly this package's version has it already.
            if (installedVersion is not null && availableVersion is not null && installedVersion < availableVersion && driverVersions is not null
                && (driverVersions.Contains(DriverVersion.Normalize(availableVersion))
                    || DriverVersion.Parse(packageVersion) is { } parsedPkgVer && driverVersions.Contains(parsedPkgVer)))
                installedVersion = availableVersion;

            var availText = availableVersion is not null ? DriverVersion.Format(availableVersion) : (packageVersion ?? "");
            var pkg = new VendorDriverUpdate(
                Title: Child(entry, "Name") ?? id,
                Category: category,
                InstalledVersion: installedVersion is not null ? DriverVersion.Format(installedVersion) : "",
                // Both file/INF versions when matched, so they compare like for like (the SoftPaq's own package version can count differently).
                AvailableVersion: availText,
                Released: DateOnly.TryParse(Child(entry, "DateReleased"), CultureInfo.InvariantCulture, out var d) ? d : null,
                DownloadUrl: url,
                DetailsUrl: HttpsUrl(Child(entry, "ReleaseNotesUrl")),
                SizeBytes: long.TryParse(Child(entry, "Size"), NumberStyles.None, CultureInfo.InvariantCulture, out var size) ? size : 0,
                PackageId: id,
                HardwareIds: hasCatalogHwIds ? string.Join(' ', pkgHwIds!) : null,
                PackageVersion: packageVersion,
                BoundDriverInf: string.IsNullOrWhiteSpace(boundDriver?.InfName) ? null : boundDriver!.InfName!.Trim(),
                BoundDriverVersion: string.IsNullOrWhiteSpace(boundDriver?.Version) ? null : boundDriver!.Version.Trim(),
                HardwarePresent: hardwarePresent);
            allPackages.Add(pkg);

            // Never offer a SoftPaq whose hardware isn't present on this PC.
            if (hardwarePresent != false && installedVersion is not null && availableVersion is not null && installedVersion < availableVersion)
                updates.Add(pkg);
        }
        return (updates, allPackages, compared);
    }

    private static List<InstalledDriver> FindMatchingInstalledDrivers(HashSet<string> pkgHwIds, IReadOnlyList<InstalledDriver> installedDrivers)
    {
        var tokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in pkgHwIds)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var trimmed = raw.Trim();
            tokens.Add(trimmed);
            var parts = trimmed.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            foreach (var part in parts)
            {
                var segs = part.Split('&');
                var at = Array.FindIndex(segs, s => s.StartsWith("VEN_", StringComparison.OrdinalIgnoreCase) || s.StartsWith("VID_", StringComparison.OrdinalIgnoreCase));
                if (at >= 0 && at + 1 < segs.Length)
                    tokens.Add($"{segs[at]}&{segs[at + 1]}");
            }
            if (parts.Length >= 2 && parts[0].Equals("ACPI", StringComparison.OrdinalIgnoreCase) && !parts[1].Contains('&'))
                tokens.Add($"ACPI\\{parts[1]}");
        }

        var matched = new List<InstalledDriver>();
        foreach (var drv in installedDrivers)
        {
            if (tokens.Any(tok =>
                (!string.IsNullOrWhiteSpace(drv.DeviceId) && VendorDriverInstaller.ContainsHardwareId(drv.DeviceId, tok))
                || (!string.IsNullOrWhiteSpace(drv.HardwareId) && VendorDriverInstaller.ContainsHardwareId(drv.HardwareId, tok))))
            {
                matched.Add(drv);
            }
        }
        return matched;
    }

    private static InstalledDriver? SelectPrimaryBoundDriver(List<InstalledDriver> matched)
    {
        if (matched.Count == 0) return null;
        return matched
            .OrderByDescending(d => VendorDriverInstaller.IsOemPublishedInf(d.InfName))
            .ThenByDescending(d => DriverVersion.Parse(d.Version) is { } v ? DriverVersion.Normalize(v) : new Version(0, 0, 0, 0))
            .First();
    }

    /// <summary>
    /// The devices HP's catalog lists (&lt;Devices&gt;: each device's ID and hardware ID, with the SoftPaqs that drive it), as the
    /// hardware IDs of each SoftPaq. They let a device with no driver (Code 28, often only "Unknown device") find its package.
    /// </summary>
    public static Dictionary<string, HashSet<string>> HardwareIdsBySoftPaq(XElement root)
    {
        var result = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        var devices = root.Elements().FirstOrDefault(e => e.Name.LocalName == "Devices");
        if (devices is null) return result;
        foreach (var device in devices.Elements().Where(e => e.Name.LocalName == "Device"))
        {
            var ids = new[] { Child(device, "DeviceId"), Child(device, "HardwareId") }
                .Where(i => i is { Length: > 0 } && i.Contains('\\') && !i.Any(char.IsWhiteSpace)).Select(i => i!).ToList();
            if (ids.Count == 0) continue;
            var solutions = device.Elements().FirstOrDefault(e => e.Name.LocalName == "Solutions");
            if (solutions is null) continue;
            foreach (var idRef in solutions.Elements().Select(u => u.Attribute("IdRef")?.Value).OfType<string>().Where(r => r.Length > 0))
            {
                if (!result.TryGetValue(idRef, out var set)) result[idRef] = set = new(StringComparer.OrdinalIgnoreCase);
                set.UnionWith(ids);
            }
        }
        return result;
    }

    /// <summary>The installed device drivers' versions, as full four-part versions (a driver version like "10.0" is too common to tell anything).</summary>
    public static IReadOnlySet<Version>? DriverVersions(IReadOnlyList<InstalledDriver>? drivers) =>
        drivers?.Select(d => DriverVersion.Parse(d.Version)).OfType<Version>().Where(v => v.Major > 0 && v.Revision > 0).ToHashSet();

    private const string DriverStoreFolder = @"%SystemRoot%\System32\DriverStore\FileRepository";

    /// <summary>
    /// The same file in any driver store package ("%SystemRoot%\System32\DriverStore\FileRepository\*\netwtw16.sys") for a file the
    /// catalog lists in System32 or System32\drivers; null for any other folder.
    /// </summary>
    public static string? DriverStorePath(string path)
    {
        var cut = path.LastIndexOf('\\');
        if (cut <= 0) return null;
        var dir = path[..cut];
        if (!dir.Equals(@"%SystemRoot%\System32\drivers", StringComparison.OrdinalIgnoreCase)
            && !dir.Equals(@"%SystemRoot%\System32", StringComparison.OrdinalIgnoreCase)) return null;
        return DriverStoreFolder + "\\*" + path[cut..];
    }

    /// <summary>Drivers and firmware; BIOS has its own check, docks report their own firmware, and driver packs repeat the drivers.</summary>
    public static bool IsDriverCategory(string category) =>
        category.StartsWith("Driver", StringComparison.OrdinalIgnoreCase) || category.Equals("Firmware", StringComparison.OrdinalIgnoreCase);

    /// <summary>The SoftPaq's files for the first of <paramref name="osTags"/> it lists, as Windows paths with their catalog versions.</summary>
    private static List<(string Path, Version Version)> FilesFor(XElement entry, IReadOnlyList<string> osTags)
    {
        var details = entry.Elements().FirstOrDefault(e => e.Name.LocalName == "DetailFileInformation")?.Elements()
            .Where(e => e.Name.LocalName == "FileDetail").ToList() ?? [];
        foreach (var tag in osTags)
        {
            var files = new List<(string, Version)>();
            foreach (var f in details.Where(f => string.Equals(Child(f, "OS"), tag, StringComparison.OrdinalIgnoreCase)))
            {
                var name = Child(f, "FileName");
                var version = DriverVersion.Parse(Child(f, "Version"));
                var dir = WindowsDirectory(Child(f, "Directory"));
                if (name is null || version is null || dir is null || name.IndexOfAny(['\\', '/', '*']) >= 0) continue;
                files.Add((dir.TrimEnd('\\') + "\\" + name, version));
            }
            if (files.Count > 0) return files;
        }
        return [];
    }

    private static readonly (string Token, string Folder)[] Tokens =
    [
        ("<DRIVERS>", @"%SystemRoot%\System32\drivers"),
        ("<WINSYSDIR>", @"%SystemRoot%\System32"),
        ("<WINDIR>", "%SystemRoot%"),
        ("<PROGRAMFILESDIRX86>", "%ProgramFiles(x86)%"),
        ("<PROGRAMFILESDIR>", "%ProgramFiles%"),
        ("<PROGRAMFILES>", "%ProgramFiles%"),
        ("<WINSYSDISK>", "%SystemDrive%"),
    ];

    /// <summary>
    /// The catalog's folder ("&lt;WINSYSDIR&gt;\DriverStore\FileRepository\ish.inf_amd64_e0c5…") as a Windows path, with the driver store's
    /// per-build hash as a wildcard (it differs on every PC). Null for a folder token this doesn't know.
    /// </summary>
    public static string? WindowsDirectory(string? catalogDir)
    {
        if (string.IsNullOrWhiteSpace(catalogDir)) return null;
        var dir = catalogDir.Trim().Replace('/', '\\');
        if (!dir.StartsWith('<')) return null;
        var close = dir.IndexOf('>');
        if (close < 0) return null;
        var token = dir[..(close + 1)];
        var folder = Tokens.FirstOrDefault(t => t.Token.Equals(token, StringComparison.OrdinalIgnoreCase)).Folder;
        if (folder is null) return null;
        var segments = dir[(close + 1)..].Split('\\', StringSplitOptions.RemoveEmptyEntries).ToList();
        if (segments.Any(s => s is "." or ".." || s.Contains('%') || s.Contains('*'))) return null;
        var repo = segments.FindIndex(s => s.Equals("FileRepository", StringComparison.OrdinalIgnoreCase));
        if (repo >= 0 && repo + 1 < segments.Count)
        {
            // "ish.inf_amd64_e0c5ebcbfde15d36" → "ish.inf_amd64_*"
            var s = segments[repo + 1];
            var cut = s.LastIndexOf('_');
            if (cut > 0) segments[repo + 1] = s[..(cut + 1)] + "*";
        }
        return segments.Count == 0 ? folder : folder + "\\" + string.Join('\\', segments);
    }

    /// <summary>HP writes "ftp.hp.com/pub/softpaq/…": an https URL on hp.com, or null.</summary>
    public static string? HttpsUrl(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var s = raw.Trim();
        if (!s.Contains("://", StringComparison.Ordinal)) s = "https://" + s;
        if (s.Contains('\\') || BiosProviderHttp.HasUnsafePathSegments(s, rejectAtSign: true)) return null;
        return BiosProviderHttp.TryValidateHttpsUrl(s, HpBiosUpdateProvider.AllowedHostSuffixes, out var uri, out _) ? uri.AbsoluteUri : null;
    }

    private static string? Child(XElement e, string name) =>
        e.Elements().FirstOrDefault(c => c.Name.LocalName.Equals(name, StringComparison.OrdinalIgnoreCase))?.Value.Trim() is { Length: > 0 } v ? v : null;
}
