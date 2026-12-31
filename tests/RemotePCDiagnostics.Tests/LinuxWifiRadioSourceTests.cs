using RemotePCDiagnostics.Composition.Linux;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Tests;

public class LinuxWifiRadioSourceTests
{
    [Fact]
    public void ParseIwLink_scales_gbit_and_kbit_rates_and_extracts_bssid()
    {
        var gbit = """
            Connected to AA:BB:CC:DD:EE:FF (on wlp2s0)
                SSID: LabWifi
                freq: 5180
                signal: -56 dBm
                rx bitrate: 1.2 GBit/s 80MHz HE-MCS 11
                tx bitrate: 1.2 GBit/s 80MHz HE-MCS 11
            """;
        var link = LinuxWifiRadioSource.ParseIwLink(gbit);
        Assert.True(link.Connected);
        Assert.Equal("LabWifi", link.Ssid);
        Assert.Equal(5180, link.FrequencyMhz);
        Assert.Equal(-56, link.RssiDbm);
        Assert.Equal("aa:bb:cc:dd:ee:ff", link.Bssid);
        Assert.Equal("1200", link.TxRateMbps);

        var kbit = """
            Connected to 11:22:33:44:55:66 (on wlp2s0)
                SSID: SlowWifi
                tx bitrate: 500 kBit/s
            """;
        var slow = LinuxWifiRadioSource.ParseIwLink(kbit);
        Assert.Equal("0.5", slow.TxRateMbps);
    }

    [Fact]
    public async Task ReadAsync_populates_bssid_and_link_speed_from_nmcli_when_iw_unavailable()
    {
        var root = Path.Combine(Path.GetTempPath(), "rpcd-linux-wifi-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "sys", "class", "net", "wlp2s0", "wireless"));
            File.WriteAllText(Path.Combine(root, "sys", "class", "net", "wlp2s0", "operstate"), "up\n");

            var nmcliOut = "yes:OfficeWifi:WPA2:5180 MHz:82:AA\\:BB\\:CC\\:DD\\:EE\\:01\n"
                         + "no:Neighbor:WPA2:2437 MHz:50:11\\:22\\:33\\:44\\:55\\:66\n";

            var launcher = new ScriptedLauncher((exe, args) =>
                exe == "nmcli" && args.Contains("CAPABILITIES.SPEED") ? ScriptedLauncher.Ok(args.Contains("wlp2s0") ? "CAPABILITIES.SPEED:270 Mb/s\n" : "")
                : exe == "nmcli" ? ScriptedLauncher.Ok(nmcliOut) : ScriptedLauncher.Fail("iw not found"));
            var source = new LinuxWifiRadioSource(new LinuxSystemFiles(root), new SystemCommandRunner(launcher));

            var reading = await source.ReadAsync(scan: false, CancellationToken.None);
            var iface = Assert.Single(reading.Interfaces);
            Assert.Equal("Connected", iface.State);
            Assert.Equal("OfficeWifi", iface.ConnectedSsid);
            Assert.Equal("aa:bb:cc:dd:ee:01", iface.ConnectedBssid);
            Assert.Equal(270.0, iface.LinkSpeedMbps);
            Assert.Equal(5180, iface.ConnectedFrequencyMhz);
        }
        finally
        {
            try { if (Directory.Exists(root)) Directory.Delete(root, true); } catch { }
        }
    }
}
