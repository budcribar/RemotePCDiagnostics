using System.Net;
using System.Text;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Drivers;

namespace RemotePCDiagnostics.Tests.Drivers;

public sealed class VendorDriverCatalogCacheTests
{
    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        public int Calls => _calls;
        private int _calls;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _calls);
            return Task.FromResult(handler(request));
        }
    }

    private sealed class MutableDriverInventory(IReadOnlyList<InstalledDriver>? drivers, Func<string, Version?>? fileVersion = null) : IDriverInventory
    {
        public IReadOnlyList<InstalledDriver>? Drivers { get; set; } = drivers;
        public Func<string, Version?> FileVersion { get; set; } = fileVersion ?? (_ => null);

        public Task<string> ReadDisplayVersionAsync(CancellationToken ct) => Task.FromResult("24H2");
        public Version? ReadFileVersion(string relativeOrFullPath) => FileVersion(relativeOrFullPath);
        public Task<IReadOnlyList<InstalledDriver>?> ReadDriversAsync(CancellationToken ct) => Task.FromResult(Drivers);
    }

    private static string NewTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "rpcd-driver-cache-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    [Fact]
    public async Task HpCatalog_CachesOnDiskAcrossInstances_AndReEvaluatesAgainstLiveInstalledDrivers()
    {
        var dir = NewTempDir();
        try
        {
            const string hpXml = """
                <ImagePal>
                  <Solutions>
                    <UpdateInfo>
                      <Id>sp173984</Id>
                      <Name>Intel Bluetooth Driver</Name>
                      <Category>Driver - Network</Category>
                      <Version>24.60.0.4</Version>
                      <Url>https://ftp.hp.com/pub/softpaq/sp173501-174000/sp173984.exe</Url>
                      <ReleaseType>Routine</ReleaseType>
                      <DetailFileInformation>
                        <FileDetail>
                          <OS>W11_24H2</OS>
                          <FileName>ibtusb.sys</FileName>
                          <Directory>&lt;DRIVERS&gt;\</Directory>
                          <Version>24.60.0.4</Version>
                        </FileDetail>
                      </DetailFileInformation>
                    </UpdateInfo>
                  </Solutions>
                </ImagePal>
                """;

            var handler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(hpXml, Encoding.UTF8, "application/xml"),
            });
            using var http = new HttpClient(handler);
            var system = BiosSystemIdentity.Empty with { Manufacturer = "HP", Model = "HP ZBook", SystemSku = "896D", BoardProduct = "896D", OsVersion = "10.0.26100", Architecture = "x64" };
            var pc = new MutableDriverInventory([], _ => new Version(24, 40, 11, 1));

            var cache1 = new VendorDriverCatalogCache(dir);
            var catalog1 = new HpDriverCatalog(http, catalogUrlTemplate: "https://hpia.hpcloud.hp.com/ref/{id}/{id}_{arch}_{os}.xml", cache: cache1);
            var first = await catalog1.ScanAsync(system, pc, CancellationToken.None);
            Assert.Null(first.Problem);
            Assert.Single(first.Updates);
            Assert.Equal(1, handler.Calls);

            // Second scan on a brand-new cache + catalog instance (simulating a fresh MCP session) reads from disk with 0 HTTP calls,
            // and immediately sees the newly installed live driver version.
            pc.FileVersion = _ => new Version(24, 60, 0, 4);
            var cache2 = new VendorDriverCatalogCache(dir);
            var catalog2 = new HpDriverCatalog(http, catalogUrlTemplate: "https://hpia.hpcloud.hp.com/ref/{id}/{id}_{arch}_{os}.xml", cache: cache2);
            var second = await catalog2.ScanAsync(system, pc, CancellationToken.None);
            Assert.Null(second.Problem);
            Assert.Empty(second.Updates);
            Assert.Equal(1, handler.Calls);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task HpCatalog_OffersNothing_WhenTheInstalledDriversCannotBeRead()
    {
        const string hpXml = """
            <ImagePal>
              <Solutions>
                <UpdateInfo>
                  <Id>sp173903</Id>
                  <Name>Intel WLAN Driver</Name>
                  <Category>Driver - Network</Category>
                  <Version>24.60.0.3</Version>
                  <Url>https://ftp.hp.com/pub/softpaq/sp173501-174000/sp173903.exe</Url>
                  <DetailFileInformation>
                    <FileDetail>
                      <OS>W11_24H2</OS>
                      <FileName>IntelWLANdriver.dll</FileName>
                      <Directory>&lt;DRIVERS&gt;\</Directory>
                      <Version>24.60.0.3</Version>
                    </FileDetail>
                  </DetailFileInformation>
                </UpdateInfo>
              </Solutions>
            </ImagePal>
            """;
        using var http = new HttpClient(new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(hpXml, Encoding.UTF8, "application/xml"),
        }));
        var system = BiosSystemIdentity.Empty with { Manufacturer = "HP", Model = "HP ZBook", SystemSku = "896D", BoardProduct = "896D", OsVersion = "10.0.26100", Architecture = "x64" };
        // An older package left IntelWLANdriver.dll behind; Windows Update has since installed 24.60.0.3.
        var pc = new MutableDriverInventory(null, _ => new Version(22, 250, 1, 2));
        var catalog = new HpDriverCatalog(http, catalogUrlTemplate: "https://hpia.hpcloud.hp.com/ref/{id}/{id}_{arch}_{os}.xml");

        var unread = await catalog.ScanAsync(system, pc, CancellationToken.None);
        Assert.Empty(unread.Updates);
        Assert.Equal("Couldn't read this PC's drivers to compare with HP's catalog.", unread.Problem);

        pc.Drivers = [new InstalledDriver(@"PCI\VEN_8086&DEV_51F0\3&1", @"PCI\VEN_8086&DEV_51F0", "Intel(R) Wi-Fi 6E AX211 160MHz", "24.60.0.3")];
        var current = await catalog.ScanAsync(system, pc, CancellationToken.None);
        Assert.Null(current.Problem);
        Assert.Empty(current.Updates);

        // A driver that really is older is still offered.
        pc.Drivers = [new InstalledDriver(@"PCI\VEN_8086&DEV_51F0\3&1", @"PCI\VEN_8086&DEV_51F0", "Intel(R) Wi-Fi 6E AX211 160MHz", "22.250.1.2")];
        var older = await catalog.ScanAsync(system, pc, CancellationToken.None);
        Assert.Equal("sp173903", Assert.Single(older.Updates).PackageId);
    }

    [Fact]
    public async Task DellCatalog_CachesModelSliceOnDisk_AndReEvaluatesLive()
    {
        var dir = NewTempDir();
        try
        {
            const string dellXml = """
                <Manifest baseLocation="downloads.dell.com">
                  <SoftwareComponent packageID="PKG1" vendorVersion="31.0.101.5594" path="FOLDER/gfx.exe" dateTime="2026-10-01T00:00:00Z">
                    <ComponentType value="DRVR" />
                    <Name><Display>Intel Graphics</Display></Name>
                    <SupportedSystems><Brand><Model systemID="0A2E" /></Brand></SupportedSystems>
                    <SupportedOperatingSystems><OperatingSystem osCode="W11P4" osArch="x64"/></SupportedOperatingSystems>
                    <SupportedDevices><Device><PCIInfo vendorID="8086" deviceID="46A6" /></Device></SupportedDevices>
                  </SoftwareComponent>
                  <SoftwareComponent packageID="OTHER" vendorVersion="9.0.0.1" path="FOLDER/other.exe">
                    <ComponentType value="DRVR" />
                    <Name><Display>Other Model Driver</Display></Name>
                    <SupportedSystems><Brand><Model systemID="FFFF" /></Brand></SupportedSystems>
                  </SoftwareComponent>
                </Manifest>
                """;

            var handler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(dellXml, Encoding.UTF8, "application/xml"),
            });
            using var http = new HttpClient(handler);
            var system = BiosSystemIdentity.Empty with { Manufacturer = "Dell Inc.", Model = "XPS 15", SystemSku = "0A2E", BoardProduct = "0A2E", OsVersion = "10.0.26100", Architecture = "x64" };
            var pc = new MutableDriverInventory([new InstalledDriver("PCI\\VEN_8086&DEV_46A6&SUBSYS_1", "PCI\\VEN_8086&DEV_46A6", "Intel Graphics", "31.0.101.4000")]);

            var catalog1 = new DellDriverCatalog(http, catalogUrl: "https://downloads.dell.com/catalog/CatalogPC.xml", cache: new VendorDriverCatalogCache(dir));
            var first = await catalog1.ScanAsync(system, pc, CancellationToken.None);
            Assert.Null(first.Problem);
            Assert.Single(first.Updates);
            Assert.Equal(1, handler.Calls);

            // Fresh instance hits disk cache (0 HTTP calls) and sees updated live driver.
            pc.Drivers = [new InstalledDriver("PCI\\VEN_8086&DEV_46A6&SUBSYS_1", "PCI\\VEN_8086&DEV_46A6", "Intel Graphics", "31.0.101.5594")];
            var catalog2 = new DellDriverCatalog(http, catalogUrl: "https://downloads.dell.com/catalog/CatalogPC.xml", cache: new VendorDriverCatalogCache(dir));
            var second = await catalog2.ScanAsync(system, pc, CancellationToken.None);
            Assert.Null(second.Problem);
            Assert.Empty(second.Updates);
            Assert.Equal(1, handler.Calls);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task LenovoCatalog_CachesDescriptorsOnDisk_AndSkipsHttpOnRepeat()
    {
        var dir = NewTempDir();
        try
        {
            const string indexXml = """
                <packages>
                  <package>
                    <category>Networking</category>
                    <location>https://download.lenovo.com/pccbbs/mobiles/n1_2_.xml</location>
                  </package>
                </packages>
                """;
            const string descXml = """
                <Package id="n1" name="Realtek LAN" version="10.60.0.0">
                  <Title><Desc>Realtek LAN Driver</Desc></Title>
                  <Files><Installer><File><Name>n1.exe</Name></File></Installer></Files>
                  <DetectInstall>
                    <_Driver>
                      <HardwareID>PCI\VEN_10EC&amp;DEV_8168</HardwareID>
                      <Version>10.60.0.0^</Version>
                    </_Driver>
                  </DetectInstall>
                </Package>
                """;

            var handler = new StubHttpHandler(req => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(req.RequestUri!.AbsolutePath.EndsWith("_Win11.xml", StringComparison.Ordinal) ? indexXml : descXml, Encoding.UTF8, "application/xml"),
            });
            using var http = new HttpClient(handler);
            var system = BiosSystemIdentity.Empty with { Manufacturer = "LENOVO", Model = "21HM0001US", SystemSku = "21HM", BoardProduct = "21HM", OsVersion = "10.0.26100", Architecture = "x64" };
            var pc = new MutableDriverInventory([new InstalledDriver("PCI\\VEN_10EC&DEV_8168&SUBSYS_1", "PCI\\VEN_10EC&DEV_8168", "Realtek LAN", "10.50.0.0")]);

            var catalog1 = new LenovoDriverCatalog(http, catalogBaseUrl: "https://download.lenovo.com/catalog", cache: new VendorDriverCatalogCache(dir));
            var first = await catalog1.ScanAsync(system, pc, CancellationToken.None);
            Assert.Null(first.Problem);
            Assert.Single(first.Updates);
            Assert.Equal(2, handler.Calls); // index + 1 descriptor

            // Fresh instance hits disk cache -> 0 additional HTTP calls.
            pc.Drivers = [new InstalledDriver("PCI\\VEN_10EC&DEV_8168&SUBSYS_1", "PCI\\VEN_10EC&DEV_8168", "Realtek LAN", "10.60.0.0")];
            var catalog2 = new LenovoDriverCatalog(http, catalogBaseUrl: "https://download.lenovo.com/catalog", cache: new VendorDriverCatalogCache(dir));
            var second = await catalog2.ScanAsync(system, pc, CancellationToken.None);
            Assert.Null(second.Problem);
            Assert.Empty(second.Updates);
            Assert.Equal(2, handler.Calls);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task LenovoCatalog_WithUnreadDescriptions_IsUsedButNotKept()
    {
        static string Description(string device) => $"""
            <Package id="n{device}" name="LAN {device}" version="10.60.0.0">
              <Title><Desc>LAN {device}</Desc></Title>
              <Files><Installer><File><Name>n{device}.exe</Name></File></Installer></Files>
              <DetectInstall><_Driver><HardwareID>PCI\VEN_10EC&amp;DEV_{device}</HardwareID><Version>10.60.0.0^</Version></_Driver></DetectInstall>
            </Package>
            """;
        const string index = """
            <packages>
              <package><category>Networking</category><location>https://download.lenovo.com/pccbbs/8168.xml</location></package>
              <package><category>Networking</category><location>https://download.lenovo.com/pccbbs/8169.xml</location></package>
            </packages>
            """;
        var failing = true;
        var handler = new StubHttpHandler(req =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (failing && path.EndsWith("/8169.xml", StringComparison.Ordinal)) return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            var body = path.EndsWith("_Win11.xml", StringComparison.Ordinal) ? index : Description(Path.GetFileNameWithoutExtension(path));
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/xml") };
        });
        using var http = new HttpClient(handler);
        var system = BiosSystemIdentity.Empty with { Manufacturer = "LENOVO", Model = "21HM0001US", SystemSku = "21HM", BoardProduct = "21HM", OsVersion = "10.0.26100", Architecture = "x64" };
        var pc = new MutableDriverInventory([.. new[] { "8168", "8169" }.Select(d => new InstalledDriver($"PCI\\VEN_10EC&DEV_{d}&SUBSYS_1", $"PCI\\VEN_10EC&DEV_{d}", "LAN", "10.50.0.0"))]);
        var catalog = new LenovoDriverCatalog(http, catalogBaseUrl: "https://download.lenovo.com/catalog", cache: new VendorDriverCatalogCache());

        Assert.Single((await catalog.ScanAsync(system, pc, CancellationToken.None)).Updates);
        failing = false;
        Assert.Equal(2, (await catalog.ScanAsync(system, pc, CancellationToken.None)).Updates.Count);
        var calls = handler.Calls;
        Assert.Equal(2, (await catalog.ScanAsync(system, pc, CancellationToken.None)).Updates.Count);
        Assert.Equal(calls, handler.Calls); // the complete list is kept
    }

    [Fact]
    public async Task Cache_CoalescesConcurrentFetches_AndNeverCachesNull()
    {
        var cache = new VendorDriverCatalogCache();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = 0;

        async Task<string?> Fetch(CancellationToken ct)
        {
            Interlocked.Increment(ref calls);
            started.TrySetResult();
            await release.Task.WaitAsync(ct);
            return "payload";
        }

        var t1 = cache.GetOrFetchAsync("k1", Fetch);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var t2 = cache.GetOrFetchAsync("k1", Fetch);
        release.SetResult();

        Assert.Equal("payload", await t1);
        Assert.Equal("payload", await t2);
        Assert.Equal(1, calls);

        // Null result is never cached.
        var nullCalls = 0;
        Assert.Null(await cache.GetOrFetchAsync<string>("missing", _ => { nullCalls++; return Task.FromResult<string?>(null); }));
        Assert.Null(await cache.GetOrFetchAsync<string>("missing", _ => { nullCalls++; return Task.FromResult<string?>(null); }));
        Assert.Equal(2, nullCalls);
    }
}
