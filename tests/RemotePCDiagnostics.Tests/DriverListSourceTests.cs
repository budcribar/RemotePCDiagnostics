using System.Diagnostics;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.DataSources;

namespace RemotePCDiagnostics.Tests;

/// <summary>The driver list read straight from Windows matches WMI's, and WMI still answers when the direct read can't.</summary>
public sealed class DriverListSourceTests(ITestOutputHelper output)
{
    private const string Sql = "SELECT DeviceName, Description, DeviceID, HardWareID, DeviceClass, InfName, Manufacturer, DriverProviderName, DriverVersion, DriverDate, IsSigned FROM Win32_PnPSignedDriver";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Wmi : IWmiSource
    {
        public int Queries { get; private set; }

        public Task<WmiQueryResult> QueryAsync(string wmiNamespace, string wql, CancellationToken ct = default)
        {
            Queries++;
            return Task.FromResult(new WmiQueryResult(wmiNamespace, wql, [WmiRow.From([new("DeviceName", "from WMI")])]));
        }
    }

    private static InstalledDriver Driver(string id, string? inf) =>
        new(id, "Audio", "Audio device", @"PCI\VEN_1", "MEDIA", inf, "Maker", "Provider", "1.2.3.4", new DateOnly(2026, 3, 9));

    [Fact]
    public async Task A_direct_read_that_works_never_asks_WMI()
    {
        var wmi = new Wmi();
        var source = new DriverListSource(_ => InstalledDriver.ToRows([Driver("A", "oem1.inf")], _ => true), wmi);

        var row = Assert.Single((await source.QueryAsync("", Sql, Ct)).Rows!);

        Assert.Equal(0, wmi.Queries);
        Assert.Equal("1.2.3.4", row.Str("DriverVersion"));
        Assert.Equal(new DateOnly(2026, 3, 9), CimDates.Parse(row.Str("DriverDate")));
        Assert.True(row.Bool("IsSigned"));
    }

    [Theory]
    [InlineData("throws")]
    [InlineData("empty")]
    [InlineData("hangs")]
    [InlineData("signature unknown")]
    public async Task WMI_answers_when_the_direct_read_cannot(string problem)
    {
        var wmi = new Wmi();
        var source = new DriverListSource(ct =>
        {
            switch (problem)
            {
                case "throws": throw new InvalidOperationException("no access");
                case "hangs": ct.WaitHandle.WaitOne(); return [];
                case "signature unknown": return InstalledDriver.ToRows([Driver("A", "oem1.inf")], _ => null, ct);
                default: return [];
            }
        }, wmi, limit: problem == "hangs" ? TimeSpan.FromMilliseconds(50) : null);

        Assert.Equal("from WMI", Assert.Single((await source.QueryAsync("", Sql, Ct)).Rows!).Str("DeviceName"));
        Assert.Equal(1, wmi.Queries);
    }

    [Fact]
    public void Each_driver_file_is_checked_once_and_an_unsigned_one_is_reported()
    {
        var asked = 0;
        var rows = InstalledDriver.ToRows([Driver("A", "oem1.inf"), Driver("B", "OEM1.inf"), Driver("C", "oem2.inf"), Driver("D", null)], inf =>
        {
            Interlocked.Increment(ref asked);
            return inf != "oem2.inf";
        }, Ct);

        Assert.Equal(2, asked);
        Assert.Equal([true, true, false, null], rows.Select(r => r.Bool("IsSigned")));
    }

    [Fact]
    public async Task On_Windows_both_ways_list_the_same_drivers()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Reads this PC's drivers.");
        var sw = Stopwatch.StartNew();
        var direct = InstalledDriverReader.Read(null, Ct);
        var directMs = sw.ElapsedMilliseconds;
        sw.Restart();
        var wmi = await new SystemWmiSource(timeout: SystemWmiSource.DriverListTimeout).QueryAsync(WmiHardwareInventorySource.Cimv2, Sql, Ct);
        output.WriteLine($"direct: {direct.Count} rows in {directMs} ms; WMI: {wmi.Rows?.Count} rows in {sw.ElapsedMilliseconds} ms");
        Assert.Null(wmi.Error);

        // Compare every real PnP driver (rows with an INF name; WMI also emits print-spooler pseudo-rows with no INF/class).
        // Windows PnP DeviceID / HardWareID casing can differ between WMI (Win32_PnPSignedDriver) and CfgMgr32 (e.g. AUTHENTICAMD vs AuthenticAMD),
        // and WMI occasionally reports "Microsoft" as Manufacturer for inbox-class devices where DEVPKEY_Device_Manufacturer holds the OEM name.
        var byIdDirect = ByDeviceId(direct);
        var byIdWmi = ByDeviceId(wmi.Rows!);
        Assert.NotEmpty(byIdWmi);

        foreach (var (id, wmiLine) in byIdWmi)
        {
            Assert.True(byIdDirect.TryGetValue(id, out var directLine), $"Missing PnP driver in direct read: {id} ({wmiLine})");
            Assert.Equal(wmiLine, directLine, StringComparer.OrdinalIgnoreCase);
        }

        static Dictionary<string, string> ByDeviceId(IEnumerable<WmiRow> rows) => rows
            .Where(r => r.Str("DriverVersion").Length > 0 && r.Str("InfName").Length > 0 && r.Str("DeviceID").Length > 0)
            .GroupBy(r => r.Str("DeviceID"), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(
                g => g.Key,
                g =>
                {
                    var r = g.First();
                    var name = r.Str("DeviceName") is { Length: > 0 } dn ? dn : r.Str("Description");
                    return string.Join(" | ", new[] { r.Str("DeviceID"), name, r.Str("HardWareID"), r.Str("DeviceClass"), r.Str("InfName"), r.Str("DriverProviderName"), r.Str("DriverVersion"), r.Str("IsSigned"), CimDates.Parse(r.Str("DriverDate"))?.ToString("O") ?? "" });
                },
                StringComparer.OrdinalIgnoreCase);
    }
}
