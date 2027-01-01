using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using RemotePCDiagnostics.Core.Bios;

namespace RemotePCDiagnostics.Core.Drivers;

/// <summary>
/// Lenovo's per-model catalog (the one Lenovo System Update and Vantage read, at <c>download.lenovo.com/catalog/{MTM}_Win11.xml</c>).
/// It lists one descriptor per package, and a driver's descriptor says how to tell it's installed: a hardware ID and the lowest driver
/// version that counts (<c>&lt;_Driver&gt;&lt;HardwareID&gt;PCI\VEN_10EC&amp;DEV_8168&lt;/HardwareID&gt;&lt;Version&gt;10.50^&lt;/Version&gt;</c>).
/// A device with that hardware ID and a lower driver version means Lenovo has a newer package. BIOS is left to the BIOS check.
/// </summary>
public sealed class LenovoDriverCatalog(HttpClient? http = null, string? catalogBaseUrl = null, VendorDriverCatalogCache? cache = null) : IVendorDriverCatalog
{
    public const string DefaultCatalogBaseUrl = "https://download.lenovo.com/catalog";
    private const long MaxXmlBytes = 16L * 1024 * 1024;
    private const int MaxDescriptors = 120;
    private const int ParallelFetches = 4;

    private readonly HttpClient _http = http ?? BiosProviderHttp.SharedClient;
    private readonly string _base = (string.IsNullOrWhiteSpace(catalogBaseUrl) ? DefaultCatalogBaseUrl : catalogBaseUrl).TrimEnd('/');
    private readonly VendorDriverCatalogCache? _cache = cache ?? (http is null && string.IsNullOrWhiteSpace(catalogBaseUrl) ? VendorDriverCatalogCache.Default : null);

    private sealed record CachedDescriptor(string Url, string Category, string RawXml)
    {
        [System.Text.Json.Serialization.JsonIgnore]
        public XDocument? Parsed { get; init; }
    }

    private sealed record CachedCatalog(IReadOnlyList<CachedDescriptor> Descriptors, int UnreadCount);

    public string Vendor => "Lenovo";

    public bool CanHandle(BiosSystemIdentity system) => BiosVendorIdentity.IsLenovo(system) && BiosVendorIdentity.TryExtractLenovoMtm(system, out _);

    public async Task<VendorDriverScan> ScanAsync(BiosSystemIdentity system, IDriverInventory pc, CancellationToken ct)
    {
        if (!BiosVendorIdentity.TryExtractLenovoMtm(system, out var mtm))
            return VendorDriverScan.Failed(Vendor, Localization.CoreText.L("Driver.LenovoNoMachineType"));
        var drivers = await pc.ReadDriversAsync(ct).ConfigureAwait(false);
        if (drivers is null) return VendorDriverScan.Failed(Vendor, Localization.CoreText.L("Driver.CantReadPcDrivers", "Lenovo"));

        var os = BiosVendorIdentity.IsWindows11(system.OsVersion) ? "Win11" : "Win10";
        string? failureReason = null;
        var cacheKey = $"lenovo|{_base}|{mtm.ToUpperInvariant()}|{os}";
        CachedCatalog? catalog;
        try
        {
            catalog = _cache is not null
                ? await _cache.GetOrFetchAsync(
                    cacheKey,
                    token => FetchCatalogAsync(mtm, os, reason => failureReason = reason, token),
                    serialize: static c => JsonSerializer.Serialize(c.Descriptors),
                    deserialize: DeserializeCatalog,
                    // A list with descriptions that couldn't be read serves this scan only: kept, it would hide those packages for hours.
                    keep: static c => c.UnreadCount == 0,
                    ct: ct).ConfigureAwait(false)
                : await FetchCatalogAsync(mtm, os, reason => failureReason = reason, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { return VendorDriverScan.Failed(Vendor, Localization.CoreText.L("Driver.CantReachCatalog", "Lenovo")); }

        if (catalog is null)
            return VendorDriverScan.Failed(Vendor, failureReason ?? Localization.CoreText.L("Driver.LenovoNoCatalogForModel", mtm));

        var results = catalog.Descriptors
            .Select(d => EvaluateCatalog(d.Parsed ?? BiosArchiveAndXml.ParseXmlSafe(d.RawXml), new Uri(d.Url), d.Category, drivers))
            .ToArray();

        var compared = results.Count(r => r is not null && r.Value.Compared);
        var updates = results.Where(r => r?.Update is not null).Select(r => r!.Value.Update!).ToList();
        var allPackages = results.Where(r => r?.Package is not null).Select(r => r!.Value.Package!).ToList();
        return new(Vendor, updates, compared, catalog.UnreadCount > 0 && compared == 0 ? Localization.CoreText.L("Driver.LenovoCantReadDescriptions") : null, AllPackages: allPackages);
    }

    private async Task<CachedCatalog?> FetchCatalogAsync(string mtm, string os, Action<string> onError, CancellationToken ct)
    {
        IReadOnlyList<(string Url, string Category)> packages;
        try
        {
            var index = await GetXmlAsync($"{_base}/{mtm}_{os}.xml", ct).ConfigureAwait(false);
            if (index is null)
            {
                onError(Localization.CoreText.L("Driver.LenovoNoCatalogForModel", mtm));
                return null;
            }
            packages = ParseIndex(index.Value.Doc);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception)
        {
            onError(Localization.CoreText.L("Driver.CantReachCatalog", "Lenovo"));
            return null;
        }

        using var gate = new SemaphoreSlim(ParallelFetches);
        var unread = 0;
        var fetched = await Task.WhenAll(packages.Take(MaxDescriptors).Select(async p =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var descriptor = await GetXmlAsync(p.Url, ct).ConfigureAwait(false);
                return descriptor is null ? null : new CachedDescriptor(p.Url, p.Category, descriptor.Value.RawXml) { Parsed = descriptor.Value.Doc };
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception)
            {
                Interlocked.Increment(ref unread);
                return null;
            }
            finally { gate.Release(); }
        })).ConfigureAwait(false);

        var descriptors = fetched.Where(d => d is not null).Select(d => d!).ToList();
        // Don't cache a total descriptor fetch outage so the next scan retries.
        if (descriptors.Count == 0 && unread > 0)
        {
            onError(Localization.CoreText.L("Driver.LenovoCantReadDescriptions"));
            return null;
        }
        return new CachedCatalog(descriptors, unread);
    }

    private static CachedCatalog? DeserializeCatalog(string json)
    {
        var list = JsonSerializer.Deserialize<List<CachedDescriptor>>(json);
        if (list is null) return null;
        var parsed = list.Select(d => d with { Parsed = BiosArchiveAndXml.ParseXmlSafe(d.RawXml) }).ToList();
        return new CachedCatalog(parsed, UnreadCount: 0);
    }

    private async Task<(XDocument Doc, string RawXml)?> GetXmlAsync(string url, CancellationToken ct)
    {
        using var response = await BiosProviderHttp.GetFollowingAllowedRedirectsAsync(_http, url, LenovoBiosUpdateProvider.AllowedHostSuffixes,
            HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        response.EnsureSuccessStatusCode();
        var bytes = await BiosProviderHttp.ReadBoundedBytesAsync(response.Content, MaxXmlBytes, "Lenovo driver catalog", ct).ConfigureAwait(false);
        var rawXml = Encoding.UTF8.GetString(bytes);
        return (BiosArchiveAndXml.ParseXmlSafe(rawXml), rawXml);
    }

    /// <summary>The descriptor URLs and categories in the model's index, without BIOS (the BIOS check covers it).</summary>
    public static IReadOnlyList<(string Url, string Category)> ParseIndex(XDocument index)
    {
        var list = new List<(string, string)>();
        foreach (var p in index.Descendants().Where(e => e.Name.LocalName.Equals("package", StringComparison.OrdinalIgnoreCase)))
        {
            var category = Child(p, "category") ?? "";
            if (category.Contains("BIOS", StringComparison.OrdinalIgnoreCase) || category.Contains("UEFI", StringComparison.OrdinalIgnoreCase)) continue;
            if (SafeUrl(Child(p, "location")) is { } url) list.Add((url, category));
        }
        return list;
    }

    /// <summary>
    /// One descriptor against the PC's drivers: <c>Compared</c> when one of its devices is on the PC, and the update when that device's
    /// driver is older than the version the descriptor counts as installed. Null when the descriptor has no driver rule.
    /// </summary>
    public static (bool Compared, VendorDriverUpdate? Update)? Evaluate(XDocument descriptor, Uri descriptorUri, string category, IReadOnlyList<InstalledDriver> drivers) =>
        EvaluateCatalog(descriptor, descriptorUri, category, drivers) is { } r ? (r.Compared, r.Update) : null;

    /// <summary>Same as <see cref="Evaluate"/>, also returning the descriptor's package metadata even when already up to date or not installed.</summary>
    public static (bool Compared, VendorDriverUpdate? Update, VendorDriverUpdate? Package)? EvaluateCatalog(
        XDocument descriptor, Uri descriptorUri, string category, IReadOnlyList<InstalledDriver> drivers)
    {
        var root = descriptor.Root;
        if (root is null) return null;
        var detect = root.Elements().FirstOrDefault(e => e.Name.LocalName == "DetectInstall");
        if (detect is null) return null;

        var rules = detect.Descendants().Where(e => e.Name.LocalName == "_Driver" && !e.Ancestors().Any(a => a.Name.LocalName == "Not")).ToList();
        if (rules.Count == 0) return null;

        var compared = false;
        (InstalledDriver Driver, Version Installed, Version Wanted)? older = null;
        (InstalledDriver Driver, Version Installed, Version Wanted)? anyMatched = null;
        Version? firstWanted = null;
        var allIds = new List<string>();
        foreach (var rule in rules)
        {
            var versionText = Child(rule, "Version") ?? "";
            // "10.50^" is "10.50 or newer"; a rule with only an upper bound ("^10.50") or an exact version says nothing about newer.
            if (!versionText.EndsWith('^') || versionText.StartsWith('^')) continue;
            if (DriverVersion.Parse(versionText.TrimEnd('^')) is not { } wanted) continue;
            firstWanted ??= wanted;
            var ids = rule.Elements().Where(e => e.Name.LocalName == "HardwareID")
                .SelectMany(e => e.Value.Split([' ', '\r', '\n', '\t', ','], StringSplitOptions.RemoveEmptyEntries)).ToList();
            allIds.AddRange(ids);
            foreach (var d in drivers.Where(d => ids.Any(id => Matches(d, id))))
            {
                if (DriverVersion.Parse(d.Version) is not { } installed) continue;
                compared = true;
                anyMatched ??= (d, installed, wanted);
                if (installed < wanted && (older is null || installed < older.Value.Installed)) older = (d, installed, wanted);
            }
        }
        if (firstWanted is null) return (compared, null, null);

        var installer = FileName(root, "Installer");
        if (installer is null || !LenovoBiosUpdateProvider.TryResolveDescriptorRelativeUrl(descriptorUri, installer.Value.Name,
                LenovoBiosUpdateProvider.AllowedHostSuffixes, out var download))
            return (compared, null, null);
        string? readme = null;
        if (FileName(root, "Readme") is { } r
            && LenovoBiosUpdateProvider.TryResolveDescriptorRelativeUrl(descriptorUri, r.Name, LenovoBiosUpdateProvider.AllowedHostSuffixes, out var readmeUrl))
            readme = readmeUrl;

        var title = root.Elements().FirstOrDefault(e => e.Name.LocalName == "Title")?.Elements().FirstOrDefault()?.Value.Trim();
        var chosen = older ?? anyMatched;
        var pkg = new VendorDriverUpdate(
            Title: string.IsNullOrEmpty(title) ? root.Attribute("name")?.Value ?? "Lenovo driver" : title,
            Category: category.Length > 0 ? category : (chosen?.Driver.DeviceName ?? "Driver"),
            InstalledVersion: chosen is { } c ? DriverVersion.Format(c.Installed) : "",
            AvailableVersion: DriverVersion.Format(chosen?.Wanted ?? firstWanted),
            Released: DateOnly.TryParse(Child(root, "ReleaseDate"), CultureInfo.InvariantCulture, out var date) ? date : null,
            DownloadUrl: download,
            DetailsUrl: readme,
            SizeBytes: installer.Value.Size,
            PackageId: root.Attribute("id")?.Value ?? root.Attribute("name")?.Value ?? "",
            HardwareIds: allIds.Count > 0 ? string.Join(" ", allIds.Distinct(StringComparer.OrdinalIgnoreCase)) : null);
        return (compared, older is not null ? pkg : null, pkg);
    }

    /// <summary>
    /// A Lenovo hardware ID ("PCI\VEN_10EC&amp;DEV_8168") matches a device whose hardware or instance ID starts with it, up to a whole
    /// part ("…&amp;DEV_8168&amp;SUBSYS_…" yes, "…&amp;DEV_81681" no).
    /// </summary>
    public static bool Matches(InstalledDriver d, string lenovoId) => StartsWithPart(d.HardwareId, lenovoId) || StartsWithPart(d.DeviceId, lenovoId);

    private static bool StartsWithPart(string id, string prefix) =>
        prefix.Length > 0 && id.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && (id.Length == prefix.Length || id[prefix.Length] is '&' or '\\');

    private static (string Name, long Size)? FileName(XElement root, string section)
    {
        var file = root.Elements().FirstOrDefault(e => e.Name.LocalName == "Files")?.Elements().FirstOrDefault(e => e.Name.LocalName == section)?
            .Elements().FirstOrDefault(e => e.Name.LocalName == "File");
        var name = file is null ? null : Child(file, "Name");
        if (name is null) return null;
        return (name, long.TryParse(Child(file!, "Size"), NumberStyles.None, CultureInfo.InvariantCulture, out var size) ? size : 0);
    }

    private static string? SafeUrl(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var s = raw.Trim();
        if (s.Contains('\\') || BiosProviderHttp.HasUnsafePathSegments(s, rejectAtSign: true)) return null;
        return BiosProviderHttp.TryValidateHttpsUrl(s, LenovoBiosUpdateProvider.AllowedHostSuffixes, out var uri, out _) ? uri.AbsoluteUri : null;
    }

    private static string? Child(XElement e, string name) =>
        e.Elements().FirstOrDefault(c => c.Name.LocalName.Equals(name, StringComparison.OrdinalIgnoreCase))?.Value.Trim() is { Length: > 0 } v ? v : null;
}
