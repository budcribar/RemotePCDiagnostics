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
    [InlineData(-66, "good")]
    [InlineData(-67, "fair")]
    [InlineData(-75, "fair")]
    [InlineData(-76, "weak")]
    [InlineData(-85, "weak")]
    public void QualityFor_classifies_dbm_thresholds(int rssi, string expected)
    {
        Assert.Equal(expected, NetworkDetails.QualityFor(rssi));
    }

    [Fact]
    public void Chart_maps_samples_across_the_viewbox() =>
        Assert.Equal(["0,66 150,36 300,6"], NetworkDetails.BuildSparklineSegments([-90, -60, -30]));

    [Fact]
    public void Chart_breaks_the_line_where_wifi_was_lost() =>
        Assert.Equal(["0,36 75,36", "225,36 300,36"], NetworkDetails.BuildSparklineSegments([-60, -60, null, -60, -60]));

    [Fact]
    public void Chart_draws_a_lone_reading_as_a_dot() =>
        Assert.Equal(["150,36 150,36"], NetworkDetails.BuildSparklineSegments([null, -60, null]));

    /// <summary>Answers each read from <paramref name="read"/>, given the read's number.</summary>
    private sealed class ScriptedSource(Func<int, CancellationToken, Task<WifiRadioReading>> read) : IWifiRadioSource
    {
        private int _reads;
        public Task<WifiRadioReading> ReadAsync(bool scan, CancellationToken ct) => read(Interlocked.Increment(ref _reads) - 1, ct);
    }

    private IRenderedComponent<NetworkDetails> RenderWith(Func<int, CancellationToken, Task<WifiRadioReading>> read)
    {
        Services.AddSingleton<IWifiRadioSource>(new ScriptedSource(read));
        return Render<NetworkDetails>();
    }

    private static WifiRadioReading With(Func<WifiRadioInterface, WifiRadioInterface> change) => new([change(ConnectedReading(-60).Interfaces[0])]);

    [Fact]
    public void Hint_shows_until_the_meter_has_readings()
    {
        var cut = RenderWith((_, _) => Task.FromResult(ConnectedReading(-54)));
        Assert.NotEmpty(cut.FindAll("[data-testid='wifi-meter-hint']"));

        cut.Find("[data-testid='wifi-meter-toggle']").Click();
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='wifi-meter-hint']")));
    }

    [Fact]
    public void Percent_follows_the_live_signal_not_the_network_list()
    {
        var listed = new WifiNetworkSeen("HomeMesh", "WPA2-Personal", -45, 99, 5745, true, true);
        var cut = RenderWith((_, _) => Task.FromResult(With(i => i with { Rssi = -85, Networks = [listed] })));

        Assert.Equal("30%", cut.Find("[data-testid='wifi-meter-pct']").TextContent);
    }

    [Fact]
    public void Connected_without_a_signal_value_is_not_called_disconnected()
    {
        var cut = RenderWith((_, _) => Task.FromResult(With(i => i with { Rssi = null })));

        Assert.NotEmpty(cut.FindAll("[data-testid='wifi-meter-no-reading']"));
        Assert.Empty(cut.FindAll("[data-testid='wifi-meter-disconnected']"));
    }

    [Fact]
    public async Task Meter_appears_however_long_the_first_read_takes()
    {
        var first = new TaskCompletionSource<WifiRadioReading>();
        CancellationToken readToken = default;
        var cut = RenderWith((_, ct) => { readToken = ct; return first.Task.WaitAsync(ct); });
        Assert.Empty(cut.FindAll("[data-testid='wifi-signal-meter']"));

        // Longer than the 3 seconds the first read was once given.
        await Task.Delay(3300, Xunit.TestContext.Current.CancellationToken);
        Assert.False(readToken.IsCancellationRequested);
        first.SetResult(ConnectedReading(-54));
        cut.WaitForAssertion(() => Assert.NotEmpty(cut.FindAll("[data-testid='wifi-signal-meter']")));
    }

    [Fact]
    public void Meter_can_be_started_when_windows_did_not_answer_the_first_read()
    {
        var cut = RenderWith((n, _) => Task.FromResult(n == 0 ? WifiRadioReading.NoAnswer() : ConnectedReading(-54)));

        cut.Find("[data-testid='wifi-meter-toggle']").Click();
        cut.WaitForAssertion(() => Assert.Equal("-54 dBm", cut.Find("[data-testid='wifi-meter-dbm']").TextContent));
    }

    [Fact]
    public void Lost_wifi_leaves_a_gap_and_a_new_access_point_counts_as_a_roam()
    {
        // 0 = page opens, then two readings, one second without Wi-Fi, and back on another access point.
        var cut = RenderWith((n, _) => Task.FromResult(n switch
        {
            < 3 => ConnectedReading(-60),
            3 => With(i => i with { State = "Disconnected", Rssi = null, ConnectedBssid = null }),
            _ => ConnectedReading(-60, "aa:bb:cc:dd:ee:02"),
        }));
        cut.Find("[data-testid='wifi-meter-toggle']").Click();

        cut.WaitForAssertion(() => Assert.Equal(2, cut.FindAll("polyline").Count), TimeSpan.FromSeconds(10));
        Assert.Contains("1", cut.Find("[data-testid='wifi-meter-roams']").TextContent);
    }

    [Fact]
    public async Task Stop_during_a_read_ends_the_meter_without_an_error()
    {
        var pending = new TaskCompletionSource<WifiRadioReading>();
        var cut = RenderWith((n, _) => n == 0 ? Task.FromResult(ConnectedReading(-54)) : pending.Task);
        var start = cut.InvokeAsync(() => cut.Find("[data-testid='wifi-meter-toggle']").Click());
        cut.WaitForAssertion(() => Assert.NotEmpty(cut.FindAll("[data-testid='wifi-meter-live']")));
        cut.Find("[data-testid='wifi-meter-toggle']").Click();
        pending.SetResult(ConnectedReading(-80));
        await start;

        Assert.Empty(cut.FindAll("[data-testid='wifi-meter-live']"));
        Assert.Equal("-54 dBm", cut.Find("[data-testid='wifi-meter-dbm']").TextContent);
    }

    [Fact]
    public void Band_comes_from_the_connected_access_point_not_the_strongest()
    {
        WifiAccessPointSeen[] aps = [new("Home", "aa:bb:cc:dd:ee:24", -40, 2437), new("Home", "aa:bb:cc:dd:ee:50", -62, 5745)];
        var home = new WifiNetworkSeen("Home", "WPA2-Personal", -40, 80, 2437, true, true, AccessPoints: 2);

        Assert.Equal(5745, WlanRadioSource.ConnectedAccessPoint("AA:BB:CC:DD:EE:50", home, aps)?.Mhz);
        // Not in Windows' list yet (just roamed): unknown, not a guess.
        Assert.Null(WlanRadioSource.ConnectedAccessPoint("aa:bb:cc:dd:ee:51", home, aps));
        // No address, but only one access point it can be.
        Assert.Equal(2437, WlanRadioSource.ConnectedAccessPoint(null, home with { AccessPoints = 1 }, [aps[0]])?.Mhz);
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
