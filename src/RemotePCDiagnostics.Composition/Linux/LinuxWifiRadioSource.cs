using System.Globalization;
using System.Text.RegularExpressions;
using RemotePCDiagnostics.Core.Metrics;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Wi-Fi radio and scan source on Linux (<see cref="IWifiRadioSource"/>): reads wireless interfaces from
/// <c>/sys/class/net/*/wireless</c>, radio kill switches from <c>/sys/class/rfkill</c>, link details from
/// <c>iw dev &lt;iface&gt; link</c> (or <c>/proc/net/wireless</c>), and nearby networks from <c>nmcli</c>.
/// </summary>
public sealed partial class LinuxWifiRadioSource(LinuxSystemFiles files, SystemCommandRunner? commands = null) : IWifiRadioSource
{
    public async Task<WifiRadioReading> ReadAsync(bool scan, CancellationToken ct)
    {
        var netRoot = "/sys/class/net";
        if (!files.Exists(netRoot))
            return new WifiRadioReading([]);

        var wifiIfaces = files.Names(netRoot)
            .Where(name => files.Exists($"{netRoot}/{name}/wireless") || files.Exists($"{netRoot}/{name}/phy80211"))
            .OrderBy(n => n, StringComparer.Ordinal)
            .ToList();

        if (wifiIfaces.Count == 0)
            return new WifiRadioReading([]);

        var (softOn, hardOn) = ReadRfkillWlan(files);
        var procSignals = ParseProcNetWireless(files.Text("/proc/net/wireless"));

        IReadOnlyList<WifiNetworkSeen>? nmcliNetworks = null;
        NmcliActiveLink? nmcliActive = null;
        if (commands is not null && softOn != false && hardOn != false)
        {
            var args = scan
                ? new[] { "-t", "-f", "ACTIVE,SSID,SECURITY,FREQ,SIGNAL,BSSID", "dev", "wifi", "list", "--rescan", "auto" }
                : new[] { "-t", "-f", "ACTIVE,SSID,SECURITY,FREQ,SIGNAL,BSSID", "dev", "wifi", "list", "--rescan", "no" };
            var res = await commands.RunAsync("nmcli", args, TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
            if (res is { ExitCode: 0 })
            {
                nmcliNetworks = ParseNmcliWifiList(res.StdOut);
                nmcliActive = ParseNmcliActiveLink(res.StdOut);
            }
        }

        var list = new List<WifiRadioInterface>();
        foreach (var iface in wifiIfaces)
        {
            var operState = files.Text($"{netRoot}/{iface}/operstate")?.Trim();
            var up = string.Equals(operState, "up", StringComparison.OrdinalIgnoreCase);

            string? ssid = null;
            int? freqMhz = null;
            string? bssid = null;
            double? linkMbps = null;
            int? rssi = procSignals.TryGetValue(iface, out var sig) ? sig : null;

            if (commands is not null)
            {
                var iw = await commands.RunAsync("iw", ["dev", iface, "link"], TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
                if (iw is { ExitCode: 0 })
                {
                    var link = ParseIwLink(iw.StdOut);
                    if (link.Connected)
                    {
                        up = true;
                        ssid ??= link.Ssid;
                        freqMhz ??= link.FrequencyMhz;
                        rssi ??= link.RssiDbm;
                        bssid = link.Bssid;
                        if (double.TryParse(link.TxRateMbps ?? link.RxRateMbps, NumberStyles.Float, CultureInfo.InvariantCulture, out var mbps) && mbps > 0)
                            linkMbps = mbps;
                    }
                }
            }

            if (up && nmcliNetworks is not null)
            {
                var active = nmcliNetworks.FirstOrDefault(n => n.Connected);
                if (active is not null)
                {
                    if (string.IsNullOrEmpty(ssid)) ssid = active.Ssid;
                    freqMhz ??= active.FrequencyMhz;
                    rssi ??= active.Rssi;
                }
            }
            if (up && nmcliActive is not null)
            {
                if (string.IsNullOrEmpty(ssid)) ssid = nmcliActive.Ssid;
                freqMhz ??= nmcliActive.FrequencyMhz;
                rssi ??= nmcliActive.Rssi;
                bssid ??= nmcliActive.Bssid;
            }
            if (up && linkMbps is null && nmcliActive is not null && commands is not null)
            {
                var speed = await commands.RunAsync("nmcli", LinuxWifiConnectionReader.NmcliDeviceSpeedArguments(iface), TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
                if (speed is { ExitCode: 0 }) linkMbps = LinuxWifiConnectionReader.ParseNmcliDeviceSpeed(speed.StdOut);
            }

            var state = softOn == false || hardOn == false
                ? "Disconnected"
                : up || !string.IsNullOrEmpty(ssid)
                    ? "Connected"
                    : "Disconnected";

            var desc = files.LinkName($"{netRoot}/{iface}/device/driver") is { Length: > 0 } drv
                ? $"{iface} ({drv})"
                : iface;

            list.Add(new WifiRadioInterface(
                Id: iface,
                Description: desc,
                State: state,
                SoftwareOn: softOn,
                HardwareOn: hardOn,
                ConnectedSsid: state == "Connected" ? ssid : null,
                ConnectedProfile: state == "Connected" ? ssid : null,
                Rssi: rssi,
                Networks: nmcliNetworks ?? [],
                Supports5Ghz: null,
                ScanRefused: false,
                ConnectedFrequencyMhz: freqMhz,
                ConnectedBssid: state == "Connected" ? bssid : null,
                LinkSpeedMbps: state == "Connected" ? linkMbps : null));
        }

        return new WifiRadioReading(list, ServiceRunning: true, AirplaneMode: softOn == false ? true : null);
    }

    public static (bool? SoftwareOn, bool? HardwareOn) ReadRfkillWlan(LinuxSystemFiles files)
    {
        const string root = "/sys/class/rfkill";
        if (!files.Exists(root)) return (null, null);
        bool? softOn = null, hardOn = null;
        foreach (var name in files.Names(root))
        {
            var type = files.Text($"{root}/{name}/type")?.Trim();
            if (!string.Equals(type, "wlan", StringComparison.OrdinalIgnoreCase)) continue;
            if (int.TryParse(files.Text($"{root}/{name}/soft")?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var s))
                softOn = softOn == false ? false : s == 0;
            if (int.TryParse(files.Text($"{root}/{name}/hard")?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var h))
                hardOn = hardOn == false ? false : h == 0;
        }
        return (softOn, hardOn);
    }

    public static Dictionary<string, int> ParseProcNetWireless(string? content)
    {
        var map = new Dictionary<string, int>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(content)) return map;
        foreach (var raw in content.Split('\n'))
        {
            var colon = raw.IndexOf(':');
            if (colon <= 0) continue;
            var iface = raw[..colon].Trim();
            if (iface.Length == 0 || iface.Contains(' ')) continue;
            var cols = raw[(colon + 1)..].Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            // Columns: status, link quality, signal level (dBm when negative), noise
            if (cols.Length < 3) continue;
            var levelText = cols[2].TrimEnd('.');
            if (double.TryParse(levelText, NumberStyles.Float, CultureInfo.InvariantCulture, out var lvl) && lvl < 0 && lvl >= -120)
                map[iface] = (int)Math.Round(lvl);
        }
        return map;
    }

    public sealed record IwLinkInfo(bool Connected, string? Ssid, int? FrequencyMhz, int? RssiDbm, string? RxRateMbps, string? TxRateMbps, string? Bssid = null);

    public static IwLinkInfo ParseIwLink(string? stdout)
    {
        if (string.IsNullOrWhiteSpace(stdout) || stdout.Contains("Not connected", StringComparison.OrdinalIgnoreCase))
            return new IwLinkInfo(false, null, null, null, null, null);

        string? ssid = null, rx = null, tx = null, bssid = null;
        int? freq = null, rssi = null;
        var connected = stdout.Contains("Connected to ", StringComparison.OrdinalIgnoreCase);

        foreach (var raw in stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            const string connectedTo = "Connected to ";
            if (line.StartsWith(connectedTo, StringComparison.OrdinalIgnoreCase))
                bssid = WifiNetworkHash.NormalizeBssid(line[connectedTo.Length..].Split(' ', 2)[0]);
            else if (line.StartsWith("SSID:", StringComparison.OrdinalIgnoreCase))
                ssid = line[5..].Trim();
            else if (line.StartsWith("freq:", StringComparison.OrdinalIgnoreCase))
            {
                var m = NumberRegex().Match(line[5..]);
                if (m.Success && double.TryParse(m.Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var f))
                    freq = (int)Math.Round(f);
            }
            else if (line.StartsWith("signal:", StringComparison.OrdinalIgnoreCase))
            {
                var m = SignedNumberRegex().Match(line[7..]);
                if (m.Success && int.TryParse(m.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var dbm))
                    rssi = dbm;
            }
            else if (line.StartsWith("rx bitrate:", StringComparison.OrdinalIgnoreCase))
            {
                rx = FormatIwRateMbps(line[11..]);
            }
            else if (line.StartsWith("tx bitrate:", StringComparison.OrdinalIgnoreCase))
            {
                tx = FormatIwRateMbps(line[11..]);
            }
        }
        return new IwLinkInfo(connected || !string.IsNullOrEmpty(ssid), ssid, freq, rssi, rx, tx, bssid);
    }

    public static IReadOnlyList<WifiNetworkSeen> ParseNmcliWifiList(string? stdout)
    {
        if (string.IsNullOrWhiteSpace(stdout)) return [];
        var bySsid = new Dictionary<string, WifiNetworkSeen>(StringComparer.Ordinal);
        foreach (var raw in stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            // Escaped colons in nmcli -t are "\:"
            var parts = SplitNmcliTerse(raw);
            if (parts.Count < 5) continue;
            var connected = string.Equals(parts[0], "yes", StringComparison.OrdinalIgnoreCase);
            var ssid = parts[1];
            var security = NormalizeSecurity(parts[2]);
            var freqMatch = NumberRegex().Match(parts[3]);
            int? freqMhz = freqMatch.Success && int.TryParse(freqMatch.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var fm) ? fm : null;
            int? signal = int.TryParse(parts[4].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var sp) ? Math.Clamp(sp, 0, 100) : null;
            int? rssi = signal is { } s ? (int)Math.Round((s / 2.0) - 100.0) : null;

            if (bySsid.TryGetValue(ssid, out var prev))
            {
                var bands = new HashSet<string>(prev.Bands ?? (prev.Band.Length > 0 ? [prev.Band] : []), StringComparer.Ordinal);
                var band = WifiRadio.BandOf(freqMhz);
                if (band.Length > 0) bands.Add(band);
                var keepNew = connected || (!prev.Connected && (signal ?? -1) > (prev.SignalPercent ?? -1));
                bySsid[ssid] = prev with
                {
                    Connected = prev.Connected || connected,
                    SignalPercent = keepNew ? signal ?? prev.SignalPercent : prev.SignalPercent,
                    Rssi = keepNew ? rssi ?? prev.Rssi : prev.Rssi,
                    FrequencyMhz = keepNew ? freqMhz ?? prev.FrequencyMhz : prev.FrequencyMhz,
                    AccessPoints = prev.AccessPoints + 1,
                    Bands = bands.OrderBy(b => b, StringComparer.Ordinal).ToList(),
                };
            }
            else
            {
                var band = WifiRadio.BandOf(freqMhz);
                bySsid[ssid] = new WifiNetworkSeen(ssid, security, rssi, signal, freqMhz, HasProfile: connected, Connected: connected,
                    ProfileName: connected ? ssid : null, AccessPoints: 1, Bands: band.Length > 0 ? [band] : null);
            }
        }
        return bySsid.Values.OrderByDescending(n => n.Connected).ThenByDescending(n => n.SignalPercent ?? -1).ToList();
    }

    /// <summary>Active Wi-Fi connection details parsed from <c>nmcli -t -f ACTIVE,SSID,SECURITY,FREQ,SIGNAL,BSSID dev wifi list</c>.</summary>
    public sealed record NmcliActiveLink(string? Ssid, int? FrequencyMhz, int? Rssi, string? Bssid);

    /// <summary>Extracts the active row's BSSID (plus SSID/frequency/RSSI) from <c>nmcli</c> terse output when available.</summary>
    public static NmcliActiveLink? ParseNmcliActiveLink(string? stdout)
    {
        if (string.IsNullOrWhiteSpace(stdout)) return null;
        foreach (var raw in stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = SplitNmcliTerse(raw);
            if (parts.Count < 5 || !string.Equals(parts[0], "yes", StringComparison.OrdinalIgnoreCase))
                continue;
            var ssid = string.IsNullOrWhiteSpace(parts[1]) ? null : parts[1];
            var freqMatch = NumberRegex().Match(parts[3]);
            int? freqMhz = freqMatch.Success && int.TryParse(freqMatch.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var fm) ? fm : null;
            int? signal = int.TryParse(parts[4].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var sp) ? Math.Clamp(sp, 0, 100) : null;
            int? rssi = signal is { } s ? (int)Math.Round((s / 2.0) - 100.0) : null;
            var bssid = parts.Count >= 6 ? WifiNetworkHash.NormalizeBssid(parts[5]) : null;
            return new NmcliActiveLink(ssid, freqMhz, rssi, bssid);
        }
        return null;
    }

    private static string? FormatIwRateMbps(string text)
    {
        var m = NumberRegex().Match(text);
        if (!m.Success) return null;
        if (text.Contains("GBit/s", StringComparison.OrdinalIgnoreCase) || text.Contains("Gbps", StringComparison.OrdinalIgnoreCase)
            || text.Contains("kBit/s", StringComparison.OrdinalIgnoreCase) || text.Contains("kbps", StringComparison.OrdinalIgnoreCase))
            return ParseRateMbps(text) is { } scaled ? Math.Round(scaled, 1).ToString("0.#", CultureInfo.InvariantCulture) : null;
        return m.Value;
    }

    private static double? ParseRateMbps(string text)
    {
        var m = NumberRegex().Match(text);
        if (!m.Success || !double.TryParse(m.Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var val) || val <= 0)
            return null;
        if (text.Contains("GBit/s", StringComparison.OrdinalIgnoreCase) || text.Contains("Gbps", StringComparison.OrdinalIgnoreCase))
            val *= 1000.0;
        else if (text.Contains("kBit/s", StringComparison.OrdinalIgnoreCase) || text.Contains("kbps", StringComparison.OrdinalIgnoreCase))
            val /= 1000.0;
        return val;
    }

    private static List<string> SplitNmcliTerse(string line)
    {
        var list = new List<string>();
        var sb = new System.Text.StringBuilder();
        for (var i = 0; i < line.Length; i++)
        {
            if (line[i] == '\\' && i + 1 < line.Length && line[i + 1] == ':') { sb.Append(':'); i++; continue; }
            if (line[i] == ':') { list.Add(sb.ToString()); sb.Clear(); continue; }
            sb.Append(line[i]);
        }
        list.Add(sb.ToString());
        return list;
    }

    private static string NormalizeSecurity(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw == "--") return WifiRadio.Open;
        if (raw.Contains("802.1X", StringComparison.OrdinalIgnoreCase)) return "WPA2-Enterprise";
        if (raw.Contains("WPA3", StringComparison.OrdinalIgnoreCase)) return "WPA3-Personal";
        if (raw.Contains("WPA2", StringComparison.OrdinalIgnoreCase)) return "WPA2-Personal";
        if (raw.Contains("WPA", StringComparison.OrdinalIgnoreCase)) return "WPA-Personal";
        return raw.Trim();
    }

    [GeneratedRegex(@"\d+(?:\.\d+)?")]
    private static partial Regex NumberRegex();

    [GeneratedRegex(@"-?\d+")]
    private static partial Regex SignedNumberRegex();
}
