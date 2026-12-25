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

    private sealed class Lines(ITestOutputHelper output) : Microsoft.Extensions.Logging.ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel level) => true;
        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel level, Microsoft.Extensions.Logging.EventId id, TState state, Exception? error,
            Func<TState, Exception?, string> text) => Say(text(state, error));

        // To the console too, so a passing CI run shows the times.
        public void Say(string line)
        {
            output.WriteLine(line);
            Console.WriteLine(line);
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
    public void A_signed_file_is_checked_again_only_after_it_changes()
    {
        var path = Path.GetTempFileName();
        try
        {
            var files = new SignedFiles();
            var checks = 0;
            bool? answer = false;
            bool? Ask() => files.Ask(path, _ => { checks++; return answer; });

            Assert.False(Ask());
            answer = true;
            Assert.True(Ask());
            Assert.True(Ask());
            Assert.Equal(2, checks);

            File.WriteAllText(path, "changed");
            answer = false;
            Assert.False(Ask());
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task On_Windows_both_ways_list_the_same_drivers()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Reads this PC's drivers.");
        var log = new Lines(output);
        var source = new SystemWmiSource(timeout: SystemWmiSource.DriverListTimeout);
        IReadOnlyList<WmiRow> direct = [];
        WmiQueryResult? wmi = null;
        // Twice each: Windows answers the first signature checks slower than the next ones.
        for (var pass = 1; pass <= 2; pass++)
        {
            var sw = Stopwatch.StartNew();
            direct = InstalledDriverReader.Read(log, Ct);
            var directMs = sw.ElapsedMilliseconds;
            sw.Restart();
            wmi = await source.QueryAsync(WmiHardwareInventorySource.Cimv2, Sql, Ct);
            log.Say($"driver list pass {pass}: direct {direct.Count} rows in {directMs} ms; WMI {wmi.Rows?.Count} rows in {sw.ElapsedMilliseconds} ms");
        }
        Assert.Null(wmi!.Error);

        var expected = Rows(wmi.Rows!);
        var actual = Rows(direct);
        Assert.NotEmpty(expected);
        var differences = expected.Except(actual).Select(l => "WMI:    " + l).Concat(actual.Except(expected).Select(l => "direct: " + l)).ToList();
        Assert.True(differences.Count == 0, string.Join('\n', differences));

        // Devices without a driver aren't reported, so only the ones with a version count. WMI also lists printers, without a
        // driver file or device name; the Drivers check never showed those.
        // Manufacturer can differ (WMI: "(Standard system devices)", the device: "Microsoft") and only shows when there is no provider.
        static string[] Rows(IEnumerable<WmiRow> rows) => [.. rows.Where(r => r.Str("InfName").Length > 0 && r.Str("DriverVersion").Length > 0)
            .Select(r => string.Join(" | ", new[] { "DeviceID", "DeviceName", "Description", "HardWareID", "DeviceClass", "InfName", "DriverProviderName", "DriverVersion", "IsSigned" }
                .Select(r.Str).Append(CimDates.Parse(r.Str("DriverDate"))?.ToString("O"))))];
    }
}
