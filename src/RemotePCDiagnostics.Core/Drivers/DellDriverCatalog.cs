using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;

namespace RemotePCDiagnostics.Core.Drivers;

/// <summary>
/// Dell's catalog of every model (<c>downloads.dell.com/catalog/CatalogPC.cab</c>, the one Dell Command | Update reads). Each driver or
/// firmware package names the models it's for (<c>&lt;Model systemID="0A2E"&gt;</c>), the devices it drives by PCI vendor and device ID, and
/// its driver version (<c>vendorVersion</c>). A device with a lower driver version means Dell has a newer package. Not yet tried on a
/// Dell PC: written from Dell's published catalog format.
/// </summary>
public sealed class DellDriverCatalog(HttpClient? http = null, SystemCommandRunner? commands = null, string? catalogUrl = null, VendorDriverCatalogCache? cache = null) : IVendorDriverCatalog
{
    private const long MaxCatalogBytes = 128L * 1024 * 1024;

    private readonly HttpClient _http = http ?? BiosProviderHttp.SharedClient;
    private readonly string _url = string.IsNullOrWhiteSpace(catalogUrl) ? DellBiosUpdateProvider.DefaultCatalogUrl : catalogUrl;
    private readonly VendorDriverCatalogCache? _cache = cache ?? (http is null && string.IsNullOrWhiteSpace(catalogUrl) ? VendorDriverCatalogCache.Default : null);

    public string Vendor => "Dell";

    public bool CanHandle(BiosSystemIdentity system) => BiosVendorIdentity.IsDell(system) && BiosVendorIdentity.TryExtractFourHex(system.SystemSku, out _);

    public async Task<VendorDriverScan> ScanAsync(BiosSystemIdentity system, IDriverInventory pc, CancellationToken ct)
    {
        if (!BiosVendorIdentity.TryExtractFourHex(system.SystemSku, out var sku))
            return VendorDriverScan.Failed(Vendor, Localization.CoreText.L("Driver.DellNoSystemId"));
        var drivers = await pc.ReadDriversAsync(ct).ConfigureAwait(false);
        if (drivers is null) return VendorDriverScan.Failed(Vendor, Localization.CoreText.L("Driver.CantReadPcDrivers", "Dell"));

        var arm64 = system.Architecture.Contains("arm64", StringComparison.OrdinalIgnoreCase);
        var win11 = BiosVendorIdentity.IsWindows11(system.OsVersion);
        string? failureReason = null;
        var cacheKey = $"dell|{_url}|{sku.ToUpperInvariant()}|{win11}|{arm64}";

        string? modelXml;
        try
        {
            modelXml = _cache is not null
                ? await _cache.GetOrFetchAsync(
                    cacheKey,
                    token => FetchModelCatalogXmlAsync(sku, win11, arm64, reason => failureReason = reason, token),
                    serialize: static xml => xml,
                    deserialize: static xml => string.IsNullOrWhiteSpace(xml) ? null : xml,
                    ct: ct).ConfigureAwait(false)
                : await FetchModelCatalogXmlAsync(sku, win11, arm64, reason => failureReason = reason, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { return VendorDriverScan.Failed(Vendor, Localization.CoreText.L("Driver.CantReachCatalog", "Dell")); }

        if (string.IsNullOrWhiteSpace(modelXml))
            return VendorDriverScan.Failed(Vendor, failureReason ?? Localization.CoreText.L("Driver.CatalogUnreadable", "Dell"));

        using var reader = new StringReader(modelXml);
        var (updates, allPackages, compared) = EvaluateCatalog(reader, sku, drivers, win11, arm64);
        return new(Vendor, updates, compared, AllPackages: allPackages);
    }

    private async Task<string?> FetchModelCatalogXmlAsync(string sku, bool win11, bool arm64, Action<string> onError, CancellationToken ct)
    {
        string? xml;
        try
        {
            using var response = await BiosProviderHttp.GetFollowingAllowedRedirectsAsync(_http, _url, DellBiosUpdateProvider.AllowedHostSuffixes,
                HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                onError(Localization.CoreText.L("Driver.CatalogHttpStatus", "Dell", (int)response.StatusCode));
                return null;
            }
            var payload = await BiosProviderHttp.ReadBoundedBytesAsync(response.Content, MaxCatalogBytes, "Dell driver catalog", ct).ConfigureAwait(false);
            xml = await BiosArchiveAndXml.ExtractXmlFromCabOrPlainAsync(payload, "dell-drivers", commands, ct, MaxCatalogBytes).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception)
        {
            onError(Localization.CoreText.L("Driver.CantReachCatalog", "Dell"));
            return null;
        }
        if (string.IsNullOrWhiteSpace(xml))
        {
            onError(Localization.CoreText.L("Driver.CatalogUnreadable", "Dell"));
            return null;
        }
        return FilterCatalogForModel(xml, sku, win11, arm64);
    }

    /// <summary>Keeps only the <c>SoftwareComponent</c> elements matching this Dell model and OS so the cached slice is tens of KB instead of tens of MB.</summary>
    private static string FilterCatalogForModel(string fullXml, string sku, bool win11, bool arm64)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, IgnoreComments = true, IgnoreWhitespace = true };
        using var sr = new StringReader(fullXml);
        using var reader = XmlReader.Create(sr, settings);
        var baseLocation = "downloads.dell.com";
        var root = new XElement("Manifest");
        reader.MoveToContent();
        if (reader.GetAttribute("baseLocation") is { Length: > 0 } b) baseLocation = b;
        root.SetAttributeValue("baseLocation", baseLocation);
        while (!reader.EOF)
        {
            if (reader.NodeType != XmlNodeType.Element || reader.LocalName != "SoftwareComponent")
            {
                reader.Read();
                continue;
            }
            if (XNode.ReadFrom(reader) is not XElement comp) continue;
            var type = comp.Elements().FirstOrDefault(e => e.Name.LocalName == "ComponentType")?.Attribute("value")?.Value;
            if (type is ("DRVR" or "FRMW") && ForModel(comp, sku) && ForWindows(comp, win11, arm64))
                root.Add(comp);
        }
        return root.ToString(SaveOptions.DisableFormatting);
    }

    /// <summary>
    /// Reads the catalog one package at a time (it's tens of megabytes) and compares the packages for <paramref name="sku"/> with the PC's
    /// drivers: the newer ones, and how many matched a device on this PC.
    /// </summary>
    public static (IReadOnlyList<VendorDriverUpdate> Updates, int Compared) Evaluate(TextReader catalog, string sku, IReadOnlyList<InstalledDriver> drivers, bool win11, bool arm64)
    {
        var (updates, _, compared) = EvaluateCatalog(catalog, sku, drivers, win11, arm64);
        return (updates, compared);
    }

    /// <summary>
    /// Evaluates Dell's catalog for <paramref name="sku"/>, returning strictly newer <c>Updates</c>,
    /// all model-applicable <c>AllPackages</c> (including same-version and not-installed drivers for reinstall), and how many compared.
    /// </summary>
    public static (IReadOnlyList<VendorDriverUpdate> Updates, IReadOnlyList<VendorDriverUpdate> AllPackages, int Compared) EvaluateCatalog(
        TextReader catalog, string sku, IReadOnlyList<InstalledDriver> drivers, bool win11, bool arm64)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, IgnoreComments = true, IgnoreWhitespace = true };
        using var reader = XmlReader.Create(catalog, settings);
        var baseLocation = "downloads.dell.com";
        var best = new Dictionary<string, VendorDriverUpdate>(StringComparer.OrdinalIgnoreCase);
        var allBest = new Dictionary<string, VendorDriverUpdate>(StringComparer.OrdinalIgnoreCase);
        var comparedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        reader.MoveToContent();
        if (reader.GetAttribute("baseLocation") is { Length: > 0 } b) baseLocation = b;
        while (!reader.EOF)
        {
            if (reader.NodeType != XmlNodeType.Element || reader.LocalName != "SoftwareComponent")
            {
                reader.Read();
                continue;
            }
            if (XNode.ReadFrom(reader) is not XElement comp) continue;
            if (Evaluate(comp, baseLocation, sku, drivers, win11, arm64) is not { } result) continue;
            if (result.Compared) comparedNames.Add(result.Name);
            if (result.Package is { } p && (!allBest.TryGetValue(result.Name, out var hadAll)
                    || DriverVersion.Parse(p.AvailableVersion) > DriverVersion.Parse(hadAll.AvailableVersion)))
                allBest[result.Name] = p;
            if (result.Update is { } u && (!best.TryGetValue(result.Name, out var had)
                    || DriverVersion.Parse(u.AvailableVersion) > DriverVersion.Parse(had.AvailableVersion)))
                best[result.Name] = u;
        }
        // A newer package for the same driver supersedes an older one that's also still listed.
        return ([.. best.Values.OrderBy(u => u.Title, StringComparer.CurrentCultureIgnoreCase)],
            [.. allBest.Values.OrderBy(u => u.Title, StringComparer.CurrentCultureIgnoreCase)],
            comparedNames.Count);
    }

    /// <summary>One package: null when it isn't a Windows driver or firmware for this model.</summary>
    private static (string Name, bool Compared, VendorDriverUpdate? Update, VendorDriverUpdate? Package)? Evaluate(
        XElement comp, string baseLocation, string sku, IReadOnlyList<InstalledDriver> drivers, bool win11, bool arm64)
    {
        var type = comp.Elements().FirstOrDefault(e => e.Name.LocalName == "ComponentType")?.Attribute("value")?.Value;
        if (type is not ("DRVR" or "FRMW")) return null;
        if (!ForModel(comp, sku) || !ForWindows(comp, win11, arm64)) return null;
        if (DriverVersion.Parse(comp.Attribute("vendorVersion")?.Value) is not { } available) return null;

        var devices = comp.Elements().FirstOrDefault(e => e.Name.LocalName == "SupportedDevices")?.Elements().Where(e => e.Name.LocalName == "Device").ToList() ?? [];
        Version? oldest = null;
        var found = false;
        var pciKeys = new List<string>();
        foreach (var pci in devices.SelectMany(d => d.Elements().Where(e => e.Name.LocalName == "PCIInfo")))
        {
            var ven = pci.Attribute("vendorID")?.Value;
            var dev = pci.Attribute("deviceID")?.Value;
            if (string.IsNullOrWhiteSpace(ven) || string.IsNullOrWhiteSpace(dev)) continue;
            var key = $"VEN_{ven.Trim()}&DEV_{dev.Trim()}";
            pciKeys.Add(key);
            foreach (var d in drivers.Where(d => d.DeviceId.StartsWith("PCI\\", StringComparison.OrdinalIgnoreCase)
                         && d.DeviceId.Contains(key, StringComparison.OrdinalIgnoreCase)))
            {
                if (DriverVersion.Parse(d.Version) is not { } installed) continue;
                found = true;
                if (oldest is null || installed < oldest) oldest = installed;
            }
        }

        var name = Display(comp, "Name") ?? comp.Attribute("packageID")?.Value ?? "Dell driver";
        if (!DellBiosUpdateProvider.TryBuildDellPackageUrl(baseLocation, comp.Attribute("path")?.Value, out var url)
            || !new Uri(url).AbsolutePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            return found ? (name, true, null, null) : null;

        var notes = comp.Elements().FirstOrDefault(e => e.Name.LocalName == "ImportantInfo")?.Attribute("URL")?.Value;
        string? details = notes is not null && BiosProviderHttp.TryValidateHttpsUrl(notes, DellBiosUpdateProvider.AllowedHostSuffixes, out var n, out _) ? n.AbsoluteUri : null;
        var released = DateTimeOffset.TryParse(comp.Attribute("dateTime")?.Value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dt)
            ? DateOnly.FromDateTime(dt.UtcDateTime) : (DateOnly?)null;
        var pkg = new VendorDriverUpdate(
            Title: name,
            Category: Display(comp, "Category") ?? (type == "FRMW" ? "Firmware" : "Driver"),
            InstalledVersion: oldest is not null ? DriverVersion.Format(oldest) : "",
            AvailableVersion: DriverVersion.Format(available),
            Released: released,
            DownloadUrl: url,
            DetailsUrl: details,
            SizeBytes: long.TryParse(comp.Attribute("size")?.Value, NumberStyles.None, CultureInfo.InvariantCulture, out var size) ? size : 0,
            PackageId: comp.Attribute("releaseID")?.Value ?? comp.Attribute("packageID")?.Value ?? "",
            HardwareIds: pciKeys.Count > 0 ? string.Join(" ", pciKeys.Distinct(StringComparer.OrdinalIgnoreCase)) : null);
        var update = found && oldest is not null && oldest < available ? pkg : null;
        return (name, found, update, pkg);
    }

    private static bool ForModel(XElement comp, string sku) =>
        comp.Elements().FirstOrDefault(e => e.Name.LocalName == "SupportedSystems")?.Descendants().Any(m => m.Name.LocalName == "Model"
            && BiosVendorIdentity.TryExtractFourHex(m.Attribute("systemID")?.Value, out var id) && id.Equals(sku, StringComparison.OrdinalIgnoreCase)) == true;

    /// <summary>Windows 11 packages are "W11…" (Windows 10 "W10…"/"WT64…"); a package that lists no Windows version isn't trusted either way.</summary>
    private static bool ForWindows(XElement comp, bool win11, bool arm64)
    {
        var oses = comp.Elements().FirstOrDefault(e => e.Name.LocalName == "SupportedOperatingSystems")?.Elements()
            .Where(e => e.Name.LocalName == "OperatingSystem").ToList() ?? [];
        return oses.Any(o =>
        {
            var code = o.Attribute("osCode")?.Value ?? "";
            var arch = o.Attribute("osArch")?.Value ?? "";
            var codeOk = win11 ? code.StartsWith("W11", StringComparison.OrdinalIgnoreCase)
                : code.StartsWith("W10", StringComparison.OrdinalIgnoreCase) || code.StartsWith("WT64", StringComparison.OrdinalIgnoreCase);
            var archOk = arm64 ? arch.Contains("arm", StringComparison.OrdinalIgnoreCase) : arch.Equals("x64", StringComparison.OrdinalIgnoreCase);
            return codeOk && archOk;
        });
    }

    private static string? Display(XElement comp, string child)
    {
        var holder = comp.Elements().FirstOrDefault(e => e.Name.LocalName == child);
        var displays = holder?.Elements().Where(e => e.Name.LocalName == "Display").ToList() ?? [];
        var text = (displays.FirstOrDefault(d => d.Attribute("lang")?.Value == "en") ?? displays.FirstOrDefault())?.Value.Trim();
        return string.IsNullOrEmpty(text) ? null : text;
    }
}
