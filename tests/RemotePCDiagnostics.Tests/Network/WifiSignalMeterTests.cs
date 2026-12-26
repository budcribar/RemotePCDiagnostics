using Bunit;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Shared;

namespace RemotePCDiagnostics.Tests.Network;

public sealed class WifiSignalMeterTests : BunitContext
{
    public WifiSignalMeterTests()
    {
        var store = new ResultStore();
        Services.AddSingleton(store);
        Services.AddSingleton(new DiagnosticsService(store, []));
        Services.AddSingleton(new AppServices());
    }

    private sealed class FakeWifiRadioSource(params WifiRadioReading[] readings) : IWifiRadioSource
    {
        private int _index;
        public int ReadCount => _index;
        public bool LastScanArg { get; private set; }

        public Task<WifiRadioReading> ReadAsync(bool scan, CancellationToken ct)
        {
            LastScanArg = scan;
            var i = Math.Min(Interlocked.Increment(ref _index) - 1, readings.Length - 1);
            return Task.FromResult(readings[i]);
        }
    }

    private static WifiRadioReading ConnectedReading(int rssi, string bssid = "aa:bb:cc:dd:ee:01", int freqMhz = 5745, double speedMbps = 866) =>
        new([
            new WifiRadioInterface(
                Id: "{1}",
                Description: "Wi-Fi 7",
                State: "Connected",
                SoftwareOn: true,
                HardwareOn: true,
                ConnectedSsid: "HomeMesh",
                ConnectedProfile: "HomeMesh",
                Rssi: rssi,
                Networks: [],
                ConnectedFrequencyMhz: freqMhz,
                ConnectedBssid: bssid,
                LinkSpeedMbps: speedMbps),
        ]);

    [Theory]
    [InlineData(-45, "good")]
    [InlineData(-60, "good")]
    [InlineData(-61, "fair")]
    [InlineData(-72, "fair")]
    [InlineData(-73, "weak")]
    [InlineData(-85, "weak")]
    public void QualityFor_classifies_dbm_thresholds(int rssi, string expected)
    {
        Assert.Equal(expected, NetworkDetails.QualityFor(rssi));
    }

    [Theory]
    [InlineData(-50, 100)]
    [InlineData(-60, 80)]
    [InlineData(-75, 50)]
    [InlineData(-100, 0)]
    public void RssiToPercent_converts_dbm_cleanly(int rssi, int expected)
    {
        Assert.Equal(expected, NetworkDetails.RssiToPercent(rssi));
    }

    [Fact]
    public void BuildSparklinePoints_maps_samples_across_viewbox()
    {
        var pts = NetworkDetails.BuildSparklinePoints([-90, -60, -30]);
        Assert.Equal("0,66 150,36 300,6", pts);
    }

    [Fact]
    public void Hides_signal_meter_when_pc_has_no_wifi_adapter()
    {
        Services.AddSingleton<IWifiRadioSource>(new FakeWifiRadioSource(new WifiRadioReading([])));

        var cut = Render<NetworkDetails>();

        Assert.Empty(cut.FindAll("[data-testid='wifi-signal-meter']"));
    }

    [Fact]
    public void Shows_live_readout_and_never_triggers_active_scan()
    {
        var fake = new FakeWifiRadioSource(
            ConnectedReading(-54, "aa:bb:cc:dd:ee:01", 5745, 866),
            ConnectedReading(-76, "aa:bb:cc:dd:ee:02", 2437, 144));
        Services.AddSingleton<IWifiRadioSource>(fake);

        var cut = Render<NetworkDetails>();

        cut.WaitForAssertion(() => Assert.NotEmpty(cut.FindAll("[data-testid='wifi-signal-meter']")));
        Assert.Equal("-54 dBm", cut.Find("[data-testid='wifi-meter-dbm']").TextContent);
        Assert.Equal("92%", cut.Find("[data-testid='wifi-meter-pct']").TextContent);
        Assert.Equal("HomeMesh", cut.Find("[data-testid='wifi-meter-ssid']").TextContent);
        Assert.Contains("5 GHz", cut.Find("[data-testid='wifi-meter-band']").TextContent);
        Assert.Contains("866 Mbps", cut.Find("[data-testid='wifi-meter-speed']").TextContent);
        Assert.False(fake.LastScanArg);

        cut.Find("[data-testid='wifi-meter-toggle']").Click();
        cut.WaitForAssertion(() =>
        {
            Assert.NotEmpty(cut.FindAll("[data-testid='wifi-meter-live']"));
            Assert.Equal("-76 dBm", cut.Find("[data-testid='wifi-meter-dbm']").TextContent);
        });
        Assert.False(fake.LastScanArg);

        // Stop cleans up cleanly.
        cut.Find("[data-testid='wifi-meter-toggle']").Click();
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='wifi-meter-live']")));
    }

    [Fact]
    public void Network_module_is_registered_in_BuiltInModuleUi()
    {
        Assert.True(BuiltInModuleUi.Components.TryGetValue(ModuleIds.Network, out var type));
        Assert.Equal(typeof(NetworkDetails), type);
    }
}
