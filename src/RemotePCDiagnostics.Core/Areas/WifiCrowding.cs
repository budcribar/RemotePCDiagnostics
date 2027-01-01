using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>
/// Scrubbed identifiers for Wi-Fi networks and access points so fleet metrics, alerts, and Network check facts can group PCs on the
/// same Wi-Fi network without ever exposing, storing, or transmitting raw SSIDs or BSSIDs.
/// </summary>
public static class WifiNetworkHash
{
    private const string SsidPrefix = "rpcd-wifi-v1:";
    private const string BssidFallbackPrefix = "rpcd-bssid-v1:";
    private const string ApBssidPrefix = "rpcd-ap-v1:";

    /// <summary>
    /// Lowercase hex of the first 16 bytes (32 hex chars) of <c>SHA256("rpcd-wifi-v1:" + normalizedSsid)</c>,
    /// or <c>SHA256("rpcd-bssid-v1:" + normalizedBssid)</c> when SSID is hidden/empty. Returns null when neither is available.
    /// </summary>
    public static string? ComputeNetworkHash(string? ssid, string? bssid = null)
    {
        if (!string.IsNullOrWhiteSpace(ssid))
            return HashPrefix16(SsidPrefix + ssid.Trim().ToLowerInvariant());

        if (NormalizeBssid(bssid) is { } normalizedBssid)
            return HashPrefix16(BssidFallbackPrefix + normalizedBssid);

        return null;
    }

    /// <summary>
    /// Lowercase hex of the first 16 bytes (32 hex chars) of <c>SHA256("rpcd-ap-v1:" + normalizedBssid)</c>.
    /// Returns null when BSSID is missing or all-zero.
    /// </summary>
    public static string? ComputeApBssidHash(string? bssid)
    {
        if (NormalizeBssid(bssid) is { } normalizedBssid)
            return HashPrefix16(ApBssidPrefix + normalizedBssid);

        return null;
    }

    /// <summary>Normalizes a MAC/BSSID string to lowercase colon-separated form (<c>aa:bb:cc:dd:ee:ff</c>); null if empty or all zeros.</summary>
    public static string? NormalizeBssid(string? bssid)
    {
        if (string.IsNullOrWhiteSpace(bssid)) return null;
        var trimmed = bssid.Trim().ToLowerInvariant();
        var hex = new StringBuilder(12);
        foreach (var ch in trimmed)
        {
            if (ch is ':' or '-' or '.') continue;
            if (!Uri.IsHexDigit(ch)) return null;
            hex.Append(ch);
        }
        if (hex.Length != 12) return null;
        var raw = hex.ToString();
        if (raw == "000000000000") return null;
        return $"{raw[0..2]}:{raw[2..4]}:{raw[4..6]}:{raw[6..8]}:{raw[8..10]}:{raw[10..12]}";
    }

    /// <summary>Formats 6 BSSID bytes as lowercase colon-separated hex, or null if invalid or all zeros.</summary>
    public static string? FormatBssid(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != 6) return null;
        var allZero = true;
        for (var i = 0; i < 6; i++)
        {
            if (bytes[i] != 0) { allZero = false; break; }
        }
        if (allZero) return null;
        return string.Create(17, bytes.ToArray(), static (span, b) =>
        {
            for (var i = 0; i < 6; i++)
            {
                b[i].TryFormat(span[(i * 3)..], out _, "x2", CultureInfo.InvariantCulture);
                if (i < 5) span[i * 3 + 2] = ':';
            }
        });
    }

    private static string HashPrefix16(string input)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(bytes.AsSpan(0, 16)).ToLowerInvariant();
    }
}

/// <summary>
/// Scrubbed snapshot of the active Wi-Fi connection queried via <c>WlanQueryInterface(wlan_intf_opcode_current_connection)</c>
/// without scanning nearby BSSIDs (never exposes raw SSID or BSSID).
/// </summary>
public sealed record WifiCurrentConnection(
    bool Connected,
    int? SignalDbm,
    double? LinkSpeedMbps,
    string? NetworkHash,
    string? ApBssidHash);

/// <summary>Channel crowding analysis for the currently connected Wi-Fi network.</summary>
public sealed record WifiCrowdingAnalysis(
    string Band,
    int Channel,
    int SameChannelNeighbors,
    int OverlappingChannelNeighbors,
    string? Suggestion)
{
    public int TotalInterferingNeighbors => SameChannelNeighbors + OverlappingChannelNeighbors;
    public bool IsCrowded => Suggestion is not null;
}

/// <summary>
/// Evaluates Wi-Fi channel crowding from a scan: counts neighbouring networks on the same channel and on overlapping channels
/// (2.4 GHz: within ±4 channels; 5 GHz / 6 GHz: same channel) and produces an actionable recommendation when crowded.
/// </summary>
public static class WifiCrowding
{
    /// <summary>Minimum interfering neighbours on an orthogonal channel before crowding is flagged.</summary>
    public const int CrowdedNeighborThreshold = 3;

    public static WifiCrowdingAnalysis? Analyze(WifiRadioInterface iface, IReadOnlyList<WifiNetworkSeen>? allNetworks = null)
    {
        if (!iface.IsConnected) return null;
        var networks = allNetworks ?? iface.Networks;
        var connectedNet = networks.FirstOrDefault(n => n.Connected);
        var freqMhz = iface.ConnectedFrequencyMhz ?? connectedNet?.FrequencyMhz;
        var band = WifiRadio.BandOf(freqMhz);
        var channel = WifiRadio.ChannelOf(freqMhz);
        if (string.IsNullOrEmpty(band) || channel is not { } ch) return null;

        var sameChannel = 0;
        var overlapping = 0;
        var neighborsOn5Ghz = 0;
        var is24 = band == "2.4 GHz";

        foreach (var net in networks)
        {
            if (net.Connected) continue;
            if (!string.IsNullOrEmpty(iface.ConnectedSsid) && string.Equals(net.Ssid, iface.ConnectedSsid, StringComparison.Ordinal))
                continue;
            var netBand = net.Band;
            if (netBand == "5 GHz") neighborsOn5Ghz++;
            if (!string.Equals(netBand, band, StringComparison.Ordinal)) continue;
            if (net.Channel is not { } nch) continue;

            if (nch == ch)
                sameChannel++;
            else if (is24 && Math.Abs(nch - ch) <= 4)
                overlapping++;
        }

        var totalInterfering = sameChannel + overlapping;
        string? suggestion = null;

        if (is24)
        {
            var isNonOrthogonal = ch is not (1 or 6 or 11);
            var crowded = totalInterfering >= CrowdedNeighborThreshold || (isNonOrthogonal && totalInterfering >= 1);
            if (crowded)
            {
                var fiveGhzAvailable = iface.Supports5Ghz != false
                    && ((connectedNet?.Bands?.Contains("5 GHz", StringComparer.Ordinal) == true)
                        || neighborsOn5Ghz < totalInterfering);

                var otherChannels = ch switch
                {
                    1 => "6 or 11",
                    6 => "1 or 11",
                    11 => "1 or 6",
                    _ => "1, 6, or 11",
                };
                suggestion = (isNonOrthogonal, fiveGhzAvailable) switch
                {
                    (true, true) => Localization.CoreText.L("Area.WifiCrowding.Move24Or5"),
                    (true, false) => Localization.CoreText.L("Area.WifiCrowding.Move24"),
                    (false, true) => Localization.CoreText.L("Area.WifiCrowding.Switch5OrMove24", otherChannels),
                    (false, false) => Localization.CoreText.L("Area.WifiCrowding.Move24Channel", otherChannels),
                };
            }
        }
        else if (sameChannel >= CrowdedNeighborThreshold)
        {
            suggestion = Localization.CoreText.L("Area.WifiCrowding.MoveBandLessCrowded", band);
        }

        return new WifiCrowdingAnalysis(band, ch, sameChannel, overlapping, suggestion);
    }

    /// <summary>Builds the structured, SSID-free facts dictionary attached to <c>wifi-radio</c> and <c>wifi-scan</c> cards.</summary>
    public static IReadOnlyDictionary<string, string>? BuildCardFacts(WifiRadioReading reading, WifiCrowdingAnalysis? crowding = null)
    {
        var connected = reading.Interfaces.FirstOrDefault(i => i.IsConnected);
        if (connected is null) return null;

        var facts = new Dictionary<string, string>(StringComparer.Ordinal);
        if (WifiNetworkHash.ComputeNetworkHash(connected.ConnectedSsid, connected.ConnectedBssid) is { } netHash)
            facts["network_hash"] = netHash;
        if (WifiNetworkHash.ComputeApBssidHash(connected.ConnectedBssid) is { } apHash)
            facts["ap_bssid_hash"] = apHash;

        var connectedNet = connected.Networks.FirstOrDefault(n => n.Connected);
        var freqMhz = connected.ConnectedFrequencyMhz ?? connectedNet?.FrequencyMhz;
        var band = crowding?.Band ?? WifiRadio.BandOf(freqMhz);
        var channel = crowding?.Channel ?? WifiRadio.ChannelOf(freqMhz);

        if (!string.IsNullOrEmpty(band))
            facts["band"] = band;
        if (channel is { } ch)
            facts["channel"] = ch.ToString(CultureInfo.InvariantCulture);
        if ((connected.Rssi ?? connectedNet?.Rssi) is { } dbm)
            facts["signal_dbm"] = dbm.ToString(CultureInfo.InvariantCulture);
        if (connected.LinkSpeedMbps is { } mbps and > 0)
            facts["link_speed_mbps"] = Math.Round(mbps, 1).ToString("0.#", CultureInfo.InvariantCulture);

        if (crowding is not null)
        {
            facts["same_channel_neighbors"] = crowding.SameChannelNeighbors.ToString(CultureInfo.InvariantCulture);
            facts["overlapping_channel_neighbors"] = crowding.OverlappingChannelNeighbors.ToString(CultureInfo.InvariantCulture);
            if (!string.IsNullOrWhiteSpace(crowding.Suggestion))
                facts["crowding_suggestion"] = crowding.Suggestion;
        }

        return facts.Count > 0 ? facts : null;
    }
}
