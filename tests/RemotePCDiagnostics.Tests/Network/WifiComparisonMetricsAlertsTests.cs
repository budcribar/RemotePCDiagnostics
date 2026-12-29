using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RemotePCDiagnostics.Agent;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Alerts;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Metrics;

namespace RemotePCDiagnostics.Tests.Network;

/// <summary>
/// Unit tests for GitHub issue #399 (Household Wi-Fi comparison): scrubbed network/AP hashes, channel crowding analysis and
/// card facts, scheduled router/internet/Wi-Fi metrics, and the three Wi-Fi alert rules (<c>wifi-drops</c>, <c>wifi-weak</c>,
/// <c>router-unreachable</c>).
/// </summary>
public sealed class WifiComparisonMetricsAlertsTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "rpcd-wifi-399-" + Guid.NewGuid().ToString("N"));
    private static readonly DateTimeOffset T0 = new(2026, 12, 25, 10, 0, 0, TimeSpan.Zero);

    public void Dispose() { try { if (Directory.Exists(_dir)) Directory.Delete(_dir, true); } catch { } }

    // ------------------------------------------------------------------ 1. Scrubbed network_hash & ap_bssid_hash

    [Fact]
    public void NetworkHash_MatchesSharedSha256Contract_IsDeterministic_AndNormalizesSsid()
    {
        var expected = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("rpcd-wifi-v1:my home wifi")).AsSpan(0, 16)).ToLowerInvariant();

        var h1 = WifiNetworkHash.ComputeNetworkHash("My Home WiFi");
        var h2 = WifiNetworkHash.ComputeNetworkHash("  my home wifi  ");
        var h3 = WifiNetworkHash.ComputeNetworkHash("MY HOME WIFI", "AA:BB:CC:DD:EE:FF");

        Assert.Equal(32, h1!.Length);
        Assert.Equal(expected, h1);
        Assert.Equal(h1, h2);
        Assert.Equal(h1, h3);
        Assert.DoesNotContain("home", h1, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void NetworkHash_FallsBackToBssid_WhenSsidIsHiddenOrEmpty()
    {
        var expected = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("rpcd-bssid-v1:aa:bb:cc:dd:ee:ff")).AsSpan(0, 16)).ToLowerInvariant();

        Assert.Equal(expected, WifiNetworkHash.ComputeNetworkHash("", "AA-BB-CC-DD-EE-FF"));
        Assert.Equal(expected, WifiNetworkHash.ComputeNetworkHash("   ", "aa:bb:cc:dd:ee:ff"));
        Assert.Null(WifiNetworkHash.ComputeNetworkHash("", null));
        Assert.Null(WifiNetworkHash.ComputeNetworkHash("", "00:00:00:00:00:00"));
    }

    [Fact]
    public void ApBssidHash_MatchesSharedSha256Contract_AndNormalizesMacFormats()
    {
        var expected = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("rpcd-ap-v1:12:34:56:78:9a:bc")).AsSpan(0, 16)).ToLowerInvariant();

        Assert.Equal(expected, WifiNetworkHash.ComputeApBssidHash("12:34:56:78:9A:BC"));
        Assert.Equal(expected, WifiNetworkHash.ComputeApBssidHash("12-34-56-78-9a-bc"));
        Assert.Equal(expected, WifiNetworkHash.ComputeApBssidHash("123456789abc"));
        Assert.Equal("12:34:56:78:9a:bc", WifiNetworkHash.FormatBssid([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]));
        Assert.Null(WifiNetworkHash.FormatBssid([0, 0, 0, 0, 0, 0]));
        Assert.Null(WifiNetworkHash.ComputeApBssidHash("not-a-mac"));
    }

    // ------------------------------------------------------------------ 2. Channel crowding & structured card facts

    private static WifiNetworkSeen Seen(string ssid, int rssi, int mhz, bool connected = false, IReadOnlyList<string>? bands = null) =>
        new(ssid, "WPA2-Personal", rssi, WifiRadio.QualityOf(rssi), mhz, connected, connected, connected ? ssid : null, 1, bands ?? [WifiRadio.BandOf(mhz)]);

    private static WifiRadioInterface ConnectedAdapter(
        IReadOnlyList<WifiNetworkSeen> networks,
        int connectedMhz,
        int rssi = -58,
        bool? supports5Ghz = true,
        string bssid = "AA:BB:CC:DD:EE:01",
        double? linkSpeedMbps = 433.3) =>
        new("{1}", "Intel Wi-Fi 6E AX211", "Connected", true, true,
            networks.First(n => n.Connected).Ssid, networks.First(n => n.Connected).Ssid,
            rssi, networks, supports5Ghz, false, connectedMhz, bssid, linkSpeedMbps);

    [Fact]
    public void Crowding_24Ghz_CountsSameAndOverlappingWithinPlusMinus4_AndIgnoresNonOverlapping()
    {
        // Connected on 2.4 GHz channel 6 (2437 MHz).
        // Channel 6 -> same; channels 2 (2417) and 10 (2457) -> within ±4 (overlapping);
        // channels 1 (2412) and 11 (2462) -> distance 5 (non-overlapping).
        var nets = new[]
        {
            Seen("SecretHomeSSID", -58, 2437, connected: true, bands: ["2.4 GHz", "5 GHz"]),
            Seen("N-Same1", -65, 2437),
            Seen("N-Same2", -70, 2437),
            Seen("N-OverlapLow", -68, 2417),  // ch 2 (|2-6|=4)
            Seen("N-OverlapHigh", -72, 2457), // ch 10 (|10-6|=4)
            Seen("N-Ch1", -60, 2412),         // ch 1 (|1-6|=5 -> not overlapping)
            Seen("N-Ch11", -62, 2462),        // ch 11 (|11-6|=5 -> not overlapping)
            Seen("N-5G", -55, 5180),          // 5 GHz (different band)
        };
        var iface = ConnectedAdapter(nets, 2437, rssi: -58, supports5Ghz: true, linkSpeedMbps: 144.4);

        var analysis = WifiCrowding.Analyze(iface);

        Assert.NotNull(analysis);
        Assert.Equal("2.4 GHz", analysis.Band);
        Assert.Equal(6, analysis.Channel);
        Assert.Equal(2, analysis.SameChannelNeighbors);
        Assert.Equal(2, analysis.OverlappingChannelNeighbors);
        Assert.True(analysis.IsCrowded);
        Assert.Contains("Switch to 5 GHz", analysis.Suggestion, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("channel 1 or 11", analysis.Suggestion, StringComparison.OrdinalIgnoreCase);

        // Verify structured facts on both wifi-radio and wifi-scan cards, with NO raw SSID or BSSID leaked.
        var cards = WifiRadio.BuildCards(new WifiRadioReading([iface], AirplaneMode: false));
        var radio = cards.Single(c => c.Id == WifiRadio.RadioCardId);
        var scan = cards.Single(c => c.Id == WifiRadio.ScanCardId);

        foreach (var card in new[] { radio, scan })
        {
            Assert.NotNull(card.Facts);
            Assert.Equal(WifiNetworkHash.ComputeNetworkHash("SecretHomeSSID"), card.Facts["network_hash"]);
            Assert.Equal(WifiNetworkHash.ComputeApBssidHash("AA:BB:CC:DD:EE:01"), card.Facts["ap_bssid_hash"]);
            Assert.Equal("2.4 GHz", card.Facts["band"]);
            Assert.Equal("6", card.Facts["channel"]);
            Assert.Equal("-58", card.Facts["signal_dbm"]);
            Assert.Equal("144.4", card.Facts["link_speed_mbps"]);
            Assert.Equal("2", card.Facts["same_channel_neighbors"]);
            Assert.Equal("2", card.Facts["overlapping_channel_neighbors"]);
            Assert.Equal(analysis.Suggestion, card.Facts["crowding_suggestion"]);

            var factsJson = JsonSerializer.Serialize(card.Facts);
            Assert.DoesNotContain("SecretHomeSSID", factsJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("AA:BB:CC:DD:EE:01", factsJson, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Equal(AreaLevel.Warning, scan.Level);
        Assert.Contains(radio.Rows, r => r.Values[0] == "Channel crowding");
    }

    [Fact]
    public void Crowding_24GhzNonOrthogonalChannel_SuggestsChannel16Or11_Without5GhzWhenAdapterIs24Only()
    {
        // Connected on channel 3 (2422 MHz) with 1 overlapping neighbor on channel 6, 2.4 GHz-only adapter.
        var nets = new[]
        {
            Seen("Home24", -60, 2422, connected: true),
            Seen("Neighbor", -65, 2437),
        };
        var iface = ConnectedAdapter(nets, 2422, supports5Ghz: false);

        var analysis = WifiCrowding.Analyze(iface)!;

        Assert.Equal(0, analysis.SameChannelNeighbors);
        Assert.Equal(1, analysis.OverlappingChannelNeighbors);
        Assert.Equal("Move the 2.4 GHz network to channel 1, 6, or 11", analysis.Suggestion);
    }

    [Fact]
    public void Crowding_5Ghz_CountsOnlySameChannelNeighbors()
    {
        // Connected on 5 GHz channel 36 (5180 MHz); channel 40 (5200) is NOT overlapping on 5 GHz.
        var nets = new[]
        {
            Seen("Office5", -52, 5180, connected: true),
            Seen("A", -60, 5180),
            Seen("B", -64, 5180),
            Seen("C", -68, 5180),
            Seen("AdjacentCh40", -55, 5200),
        };
        var iface = ConnectedAdapter(nets, 5180);

        var analysis = WifiCrowding.Analyze(iface)!;

        Assert.Equal("5 GHz", analysis.Band);
        Assert.Equal(36, analysis.Channel);
        Assert.Equal(3, analysis.SameChannelNeighbors);
        Assert.Equal(0, analysis.OverlappingChannelNeighbors);
        Assert.True(analysis.IsCrowded);
        Assert.Contains("5 GHz", analysis.Suggestion, StringComparison.OrdinalIgnoreCase);
    }

    // ------------------------------------------------------------------ 3. Scheduled network & Wi-Fi metrics

    [Fact]
    public async Task NetworkMetricsProbe_CollectsRouterInternetAndWifiMetrics_WithExactKeys()
    {
        var pingedTargets = new List<IPAddress>();
        var probe = new NetworkMetricsProbe(
            internetTarget: "1.1.1.1",
            pingCount: 4,
            getGateway: () => new DefaultGateway("192.168.1.1", Wired: false),
            isMetered: () => false,
            pingBurst: (ip, count, _, _) =>
            {
                pingedTargets.Add(ip);
                return Task.FromResult<PingBurstResult?>(ip.ToString() == "192.168.1.1"
                    ? new PingBurstResult(count, count, 2.5)
                    : new PingBurstResult(count, 3, 14.2));
            },
            readWifi: () => new WifiCurrentConnection(true, -62, 866.7,
                WifiNetworkHash.ComputeNetworkHash("PrivateSsid"),
                WifiNetworkHash.ComputeApBssidHash("aa:bb:cc:dd:ee:ff")));

        var results = await probe.MeasureAsync(CancellationToken.None);

        var res = Assert.Single(results);
        Assert.Equal(ModuleSlugs.Network, res.ModuleName);
        Assert.Equal(DiagnosticStatus.Ok, res.Status);
        Assert.DoesNotContain("PrivateSsid", res.Message, StringComparison.OrdinalIgnoreCase);
        // Admin groups PCs by this hash; without it every comparison ends in "insufficient data".
        Assert.Equal(WifiNetworkHash.ComputeNetworkHash("PrivateSsid"), res.InstanceKey);
        Assert.Equal("Wi-Fi network", res.InstanceLabel);

        var metrics = ((IKeyMetrics)res.Payload!).KeyMetrics!.ToDictionary(m => m.Id, m => m.Value);
        Assert.Equal(2.5, metrics["gateway_ping_ms"]);
        Assert.Equal(0.0, metrics["gateway_loss_pct"]);
        Assert.Equal(14.2, metrics["internet_ping_ms"]);
        Assert.Equal(25.0, metrics["internet_loss_pct"]);
        Assert.Equal(-62.0, metrics["wifi_signal_dbm"]);
        Assert.Equal(866.7, metrics["wifi_link_mbps"]);
        Assert.Equal([IPAddress.Parse("192.168.1.1"), IPAddress.Parse("1.1.1.1")], pingedTargets);
    }

    [Fact]
    public async Task NetworkMetricsProbe_PingsOverACable_AreNotFiledUnderTheWifiNetwork()
    {
        var probe = new NetworkMetricsProbe(
            getGateway: () => new DefaultGateway("192.168.1.1", Wired: true),
            isMetered: () => false,
            pingBurst: (_, count, _, _) => Task.FromResult<PingBurstResult?>(new PingBurstResult(count, count, 1)),
            readWifi: () => new WifiCurrentConnection(true, -62, 866.7, WifiNetworkHash.ComputeNetworkHash("PrivateSsid"), null));

        Assert.Null(Assert.Single(await probe.MeasureAsync(CancellationToken.None)).InstanceKey);
    }

    /// <summary>Hyper-V's virtual router never answers pings: each scheduled run of a VM warned of 100% router loss while the internet was fine.</summary>
    [Theory]
    [InlineData(true, false, false)]
    [InlineData(false, false, true)]
    [InlineData(true, true, true)] // metered: the internet isn't asked, so nothing says the router works
    public async Task NetworkMetricsProbe_ARouterThatIgnoresPings_IsOnlyLossWhenTheInternetIsGoneToo(bool internetAnswers, bool metered, bool loss)
    {
        var probe = new NetworkMetricsProbe(
            getGateway: () => new DefaultGateway("172.22.192.1", Wired: true),
            isMetered: () => metered,
            pingBurst: (target, count, _, _) => Task.FromResult<PingBurstResult?>(
                internetAnswers && target.ToString() != "172.22.192.1" ? new PingBurstResult(count, count, 8) : new PingBurstResult(count, 0, null)),
            readWifi: () => null);

        var res = Assert.Single(await probe.MeasureAsync(CancellationToken.None));

        Assert.Equal(loss ? DiagnosticStatus.Warning : DiagnosticStatus.Ok, res.Status);
        Assert.Equal(loss, res.Message.StartsWith("Router 100% loss", StringComparison.Ordinal));
        Assert.Equal(loss, ((IKeyMetrics)res.Payload!).KeyMetrics!.Any(m => m.Id == "gateway_loss_pct"));
    }

    /// <summary>Windows 11 24H2+ with location off: the signal and link speed are still read, the network isn't named (seen on a real PC, Dec 26).</summary>
    [Fact]
    public async Task NetworkMetricsProbe_WithLocationOff_KeepsSignalAndLinkSpeed_WithoutANetwork()
    {
        var probe = new NetworkMetricsProbe(
            getGateway: () => new DefaultGateway("192.168.1.1", Wired: false),
            isMetered: () => false,
            pingBurst: (_, count, _, _) => Task.FromResult<PingBurstResult?>(new PingBurstResult(count, count, 2)),
            readWifi: () => new WifiCurrentConnection(true, -60, 2401.9, null, null));

        var res = Assert.Single(await probe.MeasureAsync(CancellationToken.None));

        Assert.Null(res.InstanceKey);
        var metrics = ((IKeyMetrics)res.Payload!).KeyMetrics!.ToDictionary(m => m.Id, m => m.Value);
        Assert.Equal(-60.0, metrics["wifi_signal_dbm"]);
        Assert.Equal(2401.9, metrics["wifi_link_mbps"]);
    }

    [Fact]
    public void WeakSignal_WithoutANetworkHash_StillRaisesAndClears()
    {
        var tracker = new WifiLevelTracker();
        var settings = AlertSettings.Default with { WifiConsecutiveReads = 1, WifiWeakSignalDbm = -75 };

        var (raised, signal, id) = tracker.EvaluateWeakSignal(new WifiLevelReading(true, null, null, -80, true), settings, open: false);
        Assert.Equal(LevelDecision.Raise, raised);
        Assert.DoesNotContain(signal!.Facts!, f => f.Name == "network_hash");
        Assert.Equal(LevelDecision.Clear, tracker.EvaluateWeakSignal(new WifiLevelReading(true, null, null, -60, true), settings, open: true, id).Decision);
    }

    [Fact]
    public void LocationOff_IsNamedOnTheWifiCard_InsteadOfAReadError()
    {
        const string netsh = "Network shell commands need location permission to access WLAN information.\nms-settings:privacy-location";
        Assert.True(WifiConfigModule.IsLocationRefusal(new(1, netsh, "")));
        Assert.True(WifiConfigModule.IsLocationRefusal(new(1, "", netsh)));
        Assert.False(WifiConfigModule.IsLocationRefusal(new(1, "The Wireless AutoConfig Service (wlansvc) is not running.", "")));
        Assert.False(WifiConfigModule.IsLocationRefusal(new(0, netsh, "")));
        Assert.False(WifiConfigModule.IsLocationRefusal(null));

        var ip = new IpConfigSnapshot([new("Wi-Fi", "", "192.168.1.20", "192.168.1.1", "1.1.1.1")], false, "");
        var off = WifiConfigModule.Build(null, wlanOk: false, ip, locationOff: true).Cards.Single(c => c.Id == "wifi");
        Assert.Null(off.ErrorText);
        Assert.Equal(AreaLevel.Warning, off.Level);
        Assert.Equal("Windows location is off", off.Headline);
        Assert.NotNull(WifiConfigModule.Build(null, wlanOk: false, ip).Cards.Single(c => c.Id == "wifi").ErrorText);
    }

    [Theory]
    [InlineData("The Wireless AutoConfig Service (wlansvc) is not running.")]
    [InlineData("Der Dienst für die automatische WLAN-Konfiguration (wlansvc) wird nicht ausgeführt.")]
    public void A_stopped_wireless_service_means_no_wifi_not_a_failed_read(string netsh)
    {
        Assert.True(WifiConfigModule.WlanAnswered(new(1, netsh, "")));
        Assert.Null(WifiConfigModule.ParseNetshWlan(netsh));
        Assert.True(WifiConfigModule.WlanAnswered(new(0, "", "")));
        Assert.False(WifiConfigModule.WlanAnswered(new(1, "Access is denied.", "")));
        Assert.False(WifiConfigModule.WlanAnswered(null));
    }

    [Fact]
    public void Exported_report_carries_the_Wifi_cards_facts()
    {
        var hash = WifiNetworkHash.ComputeNetworkHash("PrivateSsid")!;
        var card = new AreaCard("wifi-radio", "Wi-Fi", AreaLevel.Ok, "", "", [], []) { Facts = new Dictionary<string, string> { ["network_hash"] = hash, ["signal_dbm"] = "-62" } };
        var plain = new AreaCard("adapters", "Adapters", AreaLevel.Ok, "", "", [], []);

        using var doc = System.Text.Json.JsonDocument.Parse(AreaReportExport.ToJson(new AreaReport([card, plain], "", DiagnosticStatus.Ok)));
        var cards = doc.RootElement.GetProperty("cards");

        Assert.Equal(hash, cards[0].GetProperty("facts").GetProperty("network_hash").GetString());
        Assert.Equal("-62", cards[0].GetProperty("facts").GetProperty("signal_dbm").GetString());
        Assert.False(cards[1].TryGetProperty("facts", out _));
    }

    [Fact]
    public async Task NetworkMetricsProbe_SkipsInternetPingOnMeteredConnections()
    {
        var pingedTargets = new List<string>();
        var probe = new NetworkMetricsProbe(
            internetTarget: "8.8.8.8",
            getGateway: () => new DefaultGateway("192.168.43.1", Wired: false),
            isMetered: () => true,
            pingBurst: (ip, count, _, _) =>
            {
                pingedTargets.Add(ip.ToString());
                return Task.FromResult<PingBurstResult?>(new PingBurstResult(count, count, 4.0));
            },
            readWifi: () => new WifiCurrentConnection(true, -55, 300, "abc", null));

        var results = await probe.MeasureAsync(CancellationToken.None);

        var metrics = ((IKeyMetrics)Assert.Single(results).Payload!).KeyMetrics!.ToDictionary(m => m.Id, m => m.Value);
        Assert.Equal(["192.168.43.1"], pingedTargets);
        Assert.Contains("gateway_ping_ms", metrics.Keys);
        Assert.Contains("gateway_loss_pct", metrics.Keys);
        Assert.Contains("wifi_signal_dbm", metrics.Keys);
        Assert.Contains("wifi_link_mbps", metrics.Keys);
        Assert.DoesNotContain("internet_ping_ms", metrics.Keys);
        Assert.DoesNotContain("internet_loss_pct", metrics.Keys);
    }

    [Fact]
    public async Task NetworkMetricsProbe_GracefullyOmitsWifiMetrics_WhenNotOnWifiOrApiFails()
    {
        var probe = new NetworkMetricsProbe(
            getGateway: () => new DefaultGateway("10.0.0.1", Wired: true),
            isMetered: () => false,
            pingBurst: (_, count, _, _) => Task.FromResult<PingBurstResult?>(new PingBurstResult(count, count, 1.2)),
            readWifi: () => throw new InvalidOperationException("wlanapi unavailable"));

        var coreProbes = new CoreMetricsProbes(null, null, networkProbe: probe);
        var results = await coreProbes.MeasureAsync(ModuleSlugs.Network, CancellationToken.None);

        var metrics = ((IKeyMetrics)Assert.Single(results).Payload!).KeyMetrics!.ToDictionary(m => m.Id, m => m.Value);
        Assert.Contains("gateway_ping_ms", metrics.Keys);
        Assert.Contains("internet_ping_ms", metrics.Keys);
        Assert.DoesNotContain("wifi_signal_dbm", metrics.Keys);
        Assert.DoesNotContain("wifi_link_mbps", metrics.Keys);
    }

    // ------------------------------------------------------------------ 4. Alert settings & all 3 Wi-Fi alert rules

    [Fact]
    public void AlertSettings_HasWifiDefaults_ClampsCustomValues_AndSurvivesRoundTrip()
    {
        Assert.Equal(3, AlertSettings.Default.WifiDropsThreshold);
        Assert.Equal(60, AlertSettings.Default.WifiDropsWindowMinutes);
        Assert.Equal(-75, AlertSettings.Default.WifiWeakSignalDbm);
        Assert.Equal(3, AlertSettings.Default.WifiConsecutiveReads);

        var clamped = AlertSettings.From(5, true, [], 0, 0, 0, 0, 0, 0,
            wifiDropsThreshold: 1, wifiDropsWindowMinutes: 5, wifiWeakSignalDbm: -120, wifiConsecutiveReads: 99);
        Assert.Equal(2, clamped.WifiDropsThreshold);
        Assert.Equal(10, clamped.WifiDropsWindowMinutes);
        Assert.Equal(-95, clamped.WifiWeakSignalDbm);
        Assert.Equal(20, clamped.WifiConsecutiveReads);

        var path = Path.Combine(_dir, AlertSettingsFile.FileName);
        var custom = AlertSettings.From(6, true, [], 0, 0, 0, 0, 0, 0,
            wifiDropsThreshold: 4, wifiDropsWindowMinutes: 30, wifiWeakSignalDbm: -78, wifiConsecutiveReads: 5);
        AlertSettingsFile.Save(path, custom);
        var loaded = AlertSettingsFile.Load(path);
        Assert.Equal((4, 30, -78, 5), (loaded.WifiDropsThreshold, loaded.WifiDropsWindowMinutes, loaded.WifiWeakSignalDbm, loaded.WifiConsecutiveReads));
    }

    /// <summary>An event with its data in the order Windows 11 writes it (Get-WinEvent -ListProvider Microsoft-Windows-WLAN-AutoConfig).</summary>
    private static AlertEvent WlanEvent(int id, DateTimeOffset time, string ssid, string reason = "The network is disconnected by the driver.")
    {
        const string adapter = "Intel(R) Wi-Fi 6E AX211 160MHz", guid = "{11111111-2222-3333-4444-555555555555}", mode = "Automatic connection with a profile";
        IReadOnlyList<string> data = id switch
        {
            8001 => [guid, adapter, mode, ssid, ssid, "Infrastructure", "802.11ax", "WPA2-Personal", "AES-CCMP", "No", "0x1"],
            8002 => [guid, adapter, mode, ssid, ssid, "Infrastructure", reason, "229378", "0x1", "-80"],
            8003 => [guid, adapter, mode, ssid, ssid, "Infrastructure", reason, "0x1", "0"],
            12013 => [adapter, guid, "aa:bb:cc:dd:ee:01", ssid, "Infrastructure", "peer", "id", "user", "0x50005", reason],
            _ => [adapter, guid, "aa:bb:cc:dd:ee:01", ssid, "Infrastructure", "0x1"],
        };
        return new(WifiDropTracker.WlanChannel, "Microsoft-Windows-WLAN-AutoConfig", id, id * 100L + time.Minute, time, data, null);
    }

    [Fact]
    public void WifiDrops_TurningWifiOffTwice_IsNotADrop()
    {
        var tracker = new WifiDropTracker();
        for (var round = 0; round < 4; round++)
        {
            var at = T0 + TimeSpan.FromMinutes(round * 6);
            Assert.Null(tracker.Record(WlanEvent(11004, at, "Home"), AlertSettings.Default));
            Assert.Null(tracker.Record(WlanEvent(8003, at, "Home", "The network is disconnected by the user."), AlertSettings.Default));
            Assert.Null(tracker.Record(WlanEvent(11005, at + TimeSpan.FromMinutes(5), "Home"), AlertSettings.Default));
            Assert.Null(tracker.Record(WlanEvent(8001, at + TimeSpan.FromMinutes(5), "Home"), AlertSettings.Default));
        }
        Assert.DoesNotContain(11004, WifiDropTracker.WlanEventIds);
        Assert.DoesNotContain(11005, WifiDropTracker.WlanEventIds);
    }

    [Fact]
    public void WifiDrops_FailedRetriesOfOneOutage_CountAsOneDrop()
    {
        var tracker = new WifiDropTracker();
        Assert.Null(tracker.Record(WlanEvent(8003, T0, "Home"), AlertSettings.Default));
        for (var minute = 1; minute < 10; minute++)
            Assert.Null(tracker.Record(WlanEvent(minute % 2 == 0 ? 8002 : 11006, T0 + TimeSpan.FromMinutes(minute), "Home", "The specific network is not available."), AlertSettings.Default));
    }

    [Fact]
    public void WifiDrops_NetworkNamedLikeAReason_StillCounts()
    {
        var tracker = new WifiDropTracker();
        AlertSignal? signal = null;
        for (var i = 0; i < 3; i++) signal = tracker.Record(WlanEvent(8003, T0 + TimeSpan.FromMinutes(i * 10), "Sleepy Hollow"), AlertSettings.Default);
        Assert.Equal(WifiNetworkHash.ComputeNetworkHash("Sleepy Hollow"), signal?.InstanceId);
    }

    [Fact]
    public void RouterUnreachable_RouterThatNeverAnswersPings_IsNotAFault()
    {
        var tracker = new WifiLevelTracker();
        var silent = new WifiLevelReading(true, "abc", null, -60, false);
        for (var i = 0; i < 6; i++)
            Assert.Equal(LevelDecision.None, tracker.EvaluateRouterUnreachable(silent, AlertSettings.Default, open: false).Decision);
    }

    [Fact]
    public void WifiDrops_IgnoresSingleAndDoubleDrops_FiresOnThirdWithinOneHour_AndNeverExposesRawSsid()
    {
        var tracker = new WifiDropTracker();
        var settings = AlertSettings.Default;
        var expectedHash = WifiNetworkHash.ComputeNetworkHash("FamilySecretWifi")!;

        Assert.Null(tracker.Record(WlanEvent(8003, T0, "FamilySecretWifi"), settings));
        Assert.Null(tracker.Record(WlanEvent(8001, T0 + TimeSpan.FromMinutes(1), "FamilySecretWifi"), settings));
        Assert.Null(tracker.Record(WlanEvent(8002, T0 + TimeSpan.FromMinutes(15), "FamilySecretWifi"), settings));
        Assert.Null(tracker.Record(WlanEvent(8001, T0 + TimeSpan.FromMinutes(16), "FamilySecretWifi"), settings));

        var signal = tracker.Record(WlanEvent(8003, T0 + TimeSpan.FromMinutes(30), "FamilySecretWifi"), settings);

        Assert.NotNull(signal);
        Assert.Equal(AlertKinds.WifiDrops, signal.Kind);
        Assert.Equal(AlertLevel.Warning, signal.Level);
        Assert.Equal(expectedHash, signal.InstanceId);
        Assert.Contains(signal.Facts!, f => f.Name == "network_hash" && f.Value == expectedHash);
        Assert.DoesNotContain("FamilySecretWifi", signal.Summary, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("FamilySecretWifi", signal.InstanceLabel, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(signal.Facts!, f => f.Value.Contains("FamilySecretWifi", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void WifiDrops_FiltersSleepUserDisconnectAndIntentionalNetworkSwitch()
    {
        var tracker = new WifiDropTracker();
        var settings = AlertSettings.Default;

        // 1. Sleep / standby transitions (both via NotifySleep/NotifyWake and reason text) are ignored.
        tracker.NotifySleep(T0);
        Assert.Null(tracker.Record(WlanEvent(8003, T0 + TimeSpan.FromSeconds(5), "Home"), settings));
        tracker.NotifyWake(T0 + TimeSpan.FromMinutes(10));
        Assert.Null(tracker.Record(WlanEvent(8003, T0 + TimeSpan.FromMinutes(10) + TimeSpan.FromSeconds(30), "Home"), settings));
        Assert.Null(tracker.Record(WlanEvent(8003, T0 + TimeSpan.FromMinutes(20), "Home", "Disconnected due to system standby"), settings));

        // 2. User-initiated disconnects are ignored.
        Assert.Null(tracker.Record(WlanEvent(8003, T0 + TimeSpan.FromMinutes(25), "Home", "The user disconnected from the network."), settings));
        Assert.Null(tracker.Record(WlanEvent(8003, T0 + TimeSpan.FromMinutes(26), "Home", "Manual disconnect requested"), settings));

        // 3. Intentional network switch (8003 on Home followed immediately by 8001 on CoffeeShop) removes that drop.
        Assert.Null(tracker.Record(WlanEvent(8003, T0 + TimeSpan.FromMinutes(30), "Home"), settings));
        Assert.Null(tracker.Record(WlanEvent(8001, T0 + TimeSpan.FromMinutes(30) + TimeSpan.FromSeconds(5), "CoffeeShop"), settings));

        // After all the filtered events, two real drops on Home still do not reach threshold 3.
        Assert.Null(tracker.Record(WlanEvent(8003, T0 + TimeSpan.FromMinutes(40), "Home"), settings));
        Assert.Null(tracker.Record(WlanEvent(8001, T0 + TimeSpan.FromMinutes(41), "Home"), settings));
        Assert.Null(tracker.Record(WlanEvent(8003, T0 + TimeSpan.FromMinutes(45), "Home"), settings));
        Assert.Null(tracker.Record(WlanEvent(8001, T0 + TimeSpan.FromMinutes(46), "Home"), settings));

        // Third real drop fires.
        var fired = tracker.Record(WlanEvent(12013, T0 + TimeSpan.FromMinutes(50), "Home"), settings);
        Assert.NotNull(fired);
        Assert.Equal(AlertKinds.WifiDrops, fired.Kind);
    }

    [Fact]
    public void WifiWeak_RequiresThreeConsecutiveReads_AndResetsAndClearsOnRecovery()
    {
        var tracker = new WifiLevelTracker();
        var settings = AlertSettings.Default;
        var hash = WifiNetworkHash.ComputeNetworkHash("HomeNet")!;
        var weak = new WifiLevelReading(true, hash, null, -80, true);
        var strong = new WifiLevelReading(true, hash, null, -62, true);

        Assert.Equal(LevelDecision.None, tracker.EvaluateWeakSignal(weak, settings, open: false).Decision);
        Assert.Equal(LevelDecision.None, tracker.EvaluateWeakSignal(weak, settings, open: false).Decision);

        // Recovery before 3rd read resets streak.
        Assert.Equal(LevelDecision.None, tracker.EvaluateWeakSignal(strong, settings, open: false).Decision);
        Assert.Equal(0, tracker.WeakConsecutiveReads);

        // 3 consecutive weak reads raise wifi-weak.
        Assert.Equal(LevelDecision.None, tracker.EvaluateWeakSignal(weak, settings, open: false).Decision);
        Assert.Equal(LevelDecision.None, tracker.EvaluateWeakSignal(weak, settings, open: false).Decision);
        var raised = tracker.EvaluateWeakSignal(weak, settings, open: false);
        Assert.Equal(LevelDecision.Raise, raised.Decision);
        Assert.Equal(AlertKinds.WifiWeak, raised.Signal!.Kind);
        Assert.Contains(raised.Signal.Facts!, f => f.Name == "network_hash" && f.Value == hash);

        // Recovery clears the open alert.
        var cleared = tracker.EvaluateWeakSignal(strong, settings, open: true, openInstanceId: hash);
        Assert.Equal(LevelDecision.Clear, cleared.Decision);
    }

    [Fact]
    public void RouterUnreachable_OnlyFiresWhenWifiConnected_ForThreeConsecutiveReads_AndClearsOnRecovery()
    {
        var tracker = new WifiLevelTracker();
        var settings = AlertSettings.Default;
        var hash = WifiNetworkHash.ComputeNetworkHash("HomeNet")!;
        var disconnected = new WifiLevelReading(false, null, null, null, false);
        var unreachable = new WifiLevelReading(true, hash, null, -60, false);
        var reachable = new WifiLevelReading(true, hash, null, -60, true);

        // Not connected -> never fires.
        for (var i = 0; i < 4; i++)
            Assert.Equal(LevelDecision.None, tracker.EvaluateRouterUnreachable(disconnected, settings, open: false).Decision);

        // The router answers once, so its later silence means something.
        Assert.Equal(LevelDecision.None, tracker.EvaluateRouterUnreachable(reachable, settings, open: false).Decision);

        // Connected + gateway unreachable: fires on 3rd consecutive read.
        Assert.Equal(LevelDecision.None, tracker.EvaluateRouterUnreachable(unreachable, settings, open: false).Decision);
        Assert.Equal(LevelDecision.None, tracker.EvaluateRouterUnreachable(unreachable, settings, open: false).Decision);
        var raised = tracker.EvaluateRouterUnreachable(unreachable, settings, open: false);
        Assert.Equal(LevelDecision.Raise, raised.Decision);
        Assert.Equal(AlertKinds.RouterUnreachable, raised.Signal!.Kind);
        Assert.Contains(raised.Signal.Facts!, f => f.Name == "network_hash" && f.Value == hash);

        // Recovery clears open alert.
        var cleared = tracker.EvaluateRouterUnreachable(reachable, settings, open: true, openInstanceId: hash);
        Assert.Equal(LevelDecision.Clear, cleared.Decision);
    }

    [Fact]
    public async Task AgentAlerts_RaisesAndClearsWifiLevelAlerts_WithNetworkHashInProto()
    {
        Directory.CreateDirectory(_dir);
        var hash = WifiNetworkHash.ComputeNetworkHash("HouseholdNet")!;
        var readings = new Queue<WifiLevelReading>([
            new(true, hash, null, -60, true),
            new(true, hash, null, -82, false),
            new(true, hash, null, -81, false),
            new(true, hash, null, -83, false),
            new(true, hash, null, -58, true),
        ]);
        var now = T0;
        using var alerts = new AgentAlerts(_dir, () => "1.2.3", () => now,
            readings: new EmptyReadings(),
            pendingRestart: () => [],
            wifiLevel: _ => Task.FromResult<WifiLevelReading?>(readings.Dequeue()));

        // The healthy read, then bad reads 1 & 2: nothing open yet.
        await alerts.ScanAsync(CancellationToken.None);
        await alerts.ScanAsync(CancellationToken.None);
        await alerts.ScanAsync(CancellationToken.None);
        Assert.Empty(alerts.Book.Open);

        // Read 3: both wifi-weak and router-unreachable open.
        await alerts.ScanAsync(CancellationToken.None);
        Assert.Equal(2, alerts.Book.Open.Count);
        Assert.Contains(alerts.Book.Open, a => a.Kind == AlertKinds.WifiWeak && a.Facts.Any(f => f.Name == "network_hash" && f.Value == hash));
        Assert.Contains(alerts.Book.Open, a => a.Kind == AlertKinds.RouterUnreachable && a.Facts.Any(f => f.Name == "network_hash" && f.Value == hash));

        var proto = AgentAlerts.ToProto(alerts.Book.Open);
        Assert.All(proto.Alerts, a => Assert.Contains(a.Facts, f => f.Name == "network_hash" && f.Value == hash));

        // Read 4: recovery clears both.
        await alerts.ScanAsync(CancellationToken.None);
        Assert.Empty(alerts.Book.Open);
    }

    private sealed class EmptyReadings : IAlertReadings
    {
        public Task<WmiQueryResult> ReadAsync(string reading, long afterRecordId, TimeSpan lookBack, CancellationToken ct) =>
            Task.FromResult(AlertReadings.Result(reading, []));
    }
}
