using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Metrics;
using Xunit;

namespace RemotePCDiagnostics.Tests;

public sealed class LinuxWifiConnectionReaderTests
{
    [Fact]
    public void ParseIwLink_ExtractsSignalLinkSpeedAndScrubbedHashes()
    {
        const string iwOut = """
            Connected to aa:bb:cc:dd:ee:ff (on wlp2s0)
            	SSID: HomeWifi5G
            	freq: 5180
            	RX: 123456 bytes (1000 packets)
            	TX: 654321 bytes (900 packets)
            	signal: -58 dBm
            	rx bitrate: 780.0 MBit/s VHT-MCS 8 80MHz short GI VHT-NSS 2
            	tx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2
            """;

        var conn = LinuxWifiConnectionReader.ParseIwLink(iwOut);
        Assert.NotNull(conn);
        Assert.True(conn.Connected);
        Assert.Equal(-58, conn.SignalDbm);
        Assert.Equal(866.7, conn.LinkSpeedMbps);
        Assert.Equal(WifiNetworkHash.ComputeNetworkHash("HomeWifi5G", "aa:bb:cc:dd:ee:ff"), conn.NetworkHash);
        Assert.Equal(WifiNetworkHash.ComputeApBssidHash("aa:bb:cc:dd:ee:ff"), conn.ApBssidHash);
        Assert.DoesNotContain("HomeWifi5G", conn.NetworkHash!, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("aa:bb:cc", conn.ApBssidHash!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ParseIwLink_NotConnectedReturnsNull()
    {
        Assert.Null(LinuxWifiConnectionReader.ParseIwLink("Not connected.\n"));
        Assert.Null(LinuxWifiConnectionReader.ParseIwLink(""));
    }

    [Fact]
    public void ParseIwLink_HiddenSsidFallsBackToBssidHashAndFallbackSignal()
    {
        const string iwOut = """
            Connected to 11:22:33:44:55:66 (on wlan0)
            	freq: 2437
            	rx bitrate: 144.4 MBit/s
            """;

        var conn = LinuxWifiConnectionReader.ParseIwLink(iwOut, fallbackSignalDbm: -71);
        Assert.NotNull(conn);
        Assert.Equal(-71, conn.SignalDbm);
        Assert.Equal(144.4, conn.LinkSpeedMbps);
        Assert.Equal(WifiNetworkHash.ComputeNetworkHash(null, "11:22:33:44:55:66"), conn.NetworkHash);
        Assert.Equal(WifiNetworkHash.ComputeApBssidHash("11:22:33:44:55:66"), conn.ApBssidHash);
    }

    [Fact]
    public void ParseNmcliActiveConnection_ExtractsScrubbedHashesAndConvertsSignal()
    {
        const string nmcliOut = """
            no:OtherNet:00\:11\:22\:33\:44\:55:40
            yes:HomeWifi5G:AA\:BB\:CC\:DD\:EE\:FF:80
            """;

        var conn = LinuxWifiConnectionReader.ParseNmcliActiveConnection(nmcliOut);
        Assert.NotNull(conn);
        Assert.True(conn.Connected);
        Assert.Equal(-60, conn.SignalDbm); // (80 / 2) - 100
        Assert.Null(conn.LinkSpeedMbps);
        Assert.Equal(WifiNetworkHash.ComputeNetworkHash("HomeWifi5G", "aa:bb:cc:dd:ee:ff"), conn.NetworkHash);
        Assert.Equal(WifiNetworkHash.ComputeApBssidHash("aa:bb:cc:dd:ee:ff"), conn.ApBssidHash);
    }

    [Theory]
    [InlineData("CAPABILITIES.SPEED:270 Mb/s\n", 270.0)]
    [InlineData("CAPABILITIES.SPEED:unknown\n", null)]
    [InlineData("", null)]
    [InlineData(null, null)]
    public void ParseNmcliDeviceSpeed_reads_the_adapters_current_speed(string? stdout, double? expected) =>
        Assert.Equal(expected, LinuxWifiConnectionReader.ParseNmcliDeviceSpeed(stdout));

    [Fact]
    public async Task NetworkMetricsProbe_EmitsWifiMetricsAndHashedInstanceKeyForLinuxConnection()
    {
        const string iwOut = """
            Connected to aa:bb:cc:dd:ee:ff (on wlp2s0)
            	SSID: OfficeNet
            	signal: -62 dBm
            	tx bitrate: 433.3 MBit/s
            """;

        var probe = new NetworkMetricsProbe(
            getGateway: () => new DefaultGateway("192.168.1.1", Wired: false),
            isMetered: () => false,
            pingBurst: (_, _, _, _) => Task.FromResult<PingBurstResult?>(new PingBurstResult(4, 4, 2.5)),
            readWifi: () => LinuxWifiConnectionReader.ParseIwLink(iwOut));

        var results = await probe.MeasureAsync(CancellationToken.None);
        var r = Assert.Single(results);
        Assert.Equal(WifiNetworkHash.ComputeNetworkHash("OfficeNet", "aa:bb:cc:dd:ee:ff"), r.InstanceKey);
        var report = Assert.IsType<AreaReport>(r.Payload);
        Assert.Contains(report.KeyMetrics!, m => m.Id == NetworkMetricsProbe.WifiSignalDbmId && m.Value == -62);
        Assert.Contains(report.KeyMetrics!, m => m.Id == NetworkMetricsProbe.WifiLinkMbpsId && m.Value == 433.3);
    }
}
