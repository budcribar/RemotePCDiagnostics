using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Core.Metrics;

/// <summary>
/// Reads the active Linux Wi-Fi connection's signal (dBm), link speed (Mbps), and scrubbed network/AP hashes
/// without triggering a scan and without ever returning raw SSIDs or BSSIDs.
/// Uses <c>iw dev &lt;iface&gt; link</c> (with <c>/proc/net/wireless</c> signal fallback) and falls back to
/// <c>nmcli ... --rescan no</c> when <c>iw</c> is unavailable.
/// </summary>
[Simulation.SimulationAllowed("Read-only Linux iw/nmcli Wi-Fi status query for Agent metrics/alerts; simulated PCs inject a custom reader.")]
public static partial class LinuxWifiConnectionReader
{
    private static readonly TimeSpan ToolTimeout = TimeSpan.FromSeconds(5);

    /// <summary>True when <paramref name="ifaceName"/> has a Linux wireless sysfs marker (<c>wireless</c> or <c>phy80211</c>).</summary>
    public static bool IsLinuxWirelessInterface(string? ifaceName, string? sysRoot = null)
    {
        if (string.IsNullOrWhiteSpace(ifaceName)) return false;
        var root = string.IsNullOrEmpty(sysRoot) ? "" : sysRoot.TrimEnd('/', '\\');
        var baseDir = $"{root}/sys/class/net/{ifaceName.Trim()}";
        try
        {
            return Directory.Exists($"{baseDir}/wireless") || Directory.Exists($"{baseDir}/phy80211");
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Reads the active Wi-Fi connection on Linux; returns null when not on Linux or no wireless interface is connected.</summary>
    public static WifiCurrentConnection? ReadCurrentConnection() =>
        OperatingSystem.IsLinux() ? ReadCurrentConnection(sysRoot: null, runTool: null) : null;

    /// <summary>Testable entry point accepting a fake sysfs root and command runner.</summary>
    internal static WifiCurrentConnection? ReadCurrentConnection(
        string? sysRoot,
        Func<string, IReadOnlyList<string>, string?>? runTool)
    {
        var root = string.IsNullOrEmpty(sysRoot) ? "" : sysRoot.TrimEnd('/', '\\');
        var exec = runTool ?? RunCommand;
        var netRoot = $"{root}/sys/class/net";

        List<string> wifiIfaces = [];
        try
        {
            if (Directory.Exists(netRoot))
            {
                wifiIfaces = Directory.EnumerateDirectories(netRoot)
                    .Select(Path.GetFileName)
                    .Where(n => !string.IsNullOrWhiteSpace(n) && IsLinuxWirelessInterface(n, root))
                    .Select(n => n!)
                    .OrderBy(n => n, StringComparer.Ordinal)
                    .ToList();
            }
        }
        catch { }

        var procSignals = ParseProcNetWireless(TryReadText($"{root}/proc/net/wireless"));

        foreach (var iface in wifiIfaces)
        {
            var iwOut = exec("iw", ["dev", iface, "link"]);
            if (ParseIwLink(iwOut, procSignals.TryGetValue(iface, out var procDbm) ? procDbm : null) is { } conn)
                return conn;
        }

        // Fallback when `iw` is not installed or returned nothing: ask NetworkManager without scanning.
        var nmOut = exec("nmcli", ["-t", "-f", "ACTIVE,SSID,BSSID,SIGNAL", "dev", "wifi", "list", "--rescan", "no"]);
        if (ParseNmcliActiveConnection(nmOut) is { } nmConn)
            return nmConn with { LinkSpeedMbps = wifiIfaces.Select(i => ParseNmcliDeviceSpeed(exec("nmcli", NmcliDeviceSpeedArguments(i)))).FirstOrDefault(s => s is not null) };

        // Last resort: if a wireless interface is operstate=up and /proc/net/wireless has a valid dBm reading.
        foreach (var iface in wifiIfaces)
        {
            var oper = TryReadText($"{netRoot}/{iface}/operstate")?.Trim();
            if (string.Equals(oper, "up", StringComparison.OrdinalIgnoreCase) && procSignals.TryGetValue(iface, out var dbm))
                return new WifiCurrentConnection(Connected: true, SignalDbm: dbm, LinkSpeedMbps: null, NetworkHash: null, ApBssidHash: null);
        }

        return null;
    }

    /// <summary>Parses <c>iw dev &lt;iface&gt; link</c> output into a scrubbed <see cref="WifiCurrentConnection"/> (never exposes raw SSID/BSSID).</summary>
    public static WifiCurrentConnection? ParseIwLink(string? stdout, int? fallbackSignalDbm = null)
    {
        if (string.IsNullOrWhiteSpace(stdout) || stdout.Contains("Not connected", StringComparison.OrdinalIgnoreCase))
            return null;

        var connected = stdout.Contains("Connected to ", StringComparison.OrdinalIgnoreCase);
        string? ssid = null, bssid = null;
        int? signalDbm = null;
        double? txMbps = null, rxMbps = null;

        foreach (var raw in stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            const string connectedTo = "Connected to ";
            if (line.StartsWith(connectedTo, StringComparison.OrdinalIgnoreCase))
            {
                bssid = WifiNetworkHash.NormalizeBssid(line[connectedTo.Length..].Split(' ', 2)[0]);
            }
            else if (line.StartsWith("SSID:", StringComparison.OrdinalIgnoreCase))
            {
                ssid = line[5..].Trim();
            }
            else if (line.StartsWith("signal:", StringComparison.OrdinalIgnoreCase))
            {
                var m = SignedIntRegex().Match(line[7..]);
                if (m.Success && int.TryParse(m.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var dbm))
                    signalDbm = dbm;
            }
            else if (line.StartsWith("tx bitrate:", StringComparison.OrdinalIgnoreCase))
            {
                txMbps = ParseRateMbps(line[11..]);
            }
            else if (line.StartsWith("rx bitrate:", StringComparison.OrdinalIgnoreCase))
            {
                rxMbps = ParseRateMbps(line[11..]);
            }
        }

        if (!connected && string.IsNullOrEmpty(ssid))
            return null;

        var linkMbps = txMbps ?? rxMbps;
        return new WifiCurrentConnection(
            Connected: true,
            SignalDbm: signalDbm ?? fallbackSignalDbm,
            LinkSpeedMbps: linkMbps is > 0 ? Math.Round(linkMbps.Value, 1) : null,
            NetworkHash: WifiNetworkHash.ComputeNetworkHash(ssid, bssid),
            ApBssidHash: WifiNetworkHash.ComputeApBssidHash(bssid));
    }

    /// <summary>Parses the active row of <c>nmcli -t -f ACTIVE,SSID,BSSID,SIGNAL dev wifi list --rescan no</c> into a scrubbed connection.
    /// Without a link speed: the list's RATE is the most the access point can do (<see cref="ParseNmcliDeviceSpeed"/> has the real one).</summary>
    public static WifiCurrentConnection? ParseNmcliActiveConnection(string? stdout)
    {
        if (string.IsNullOrWhiteSpace(stdout)) return null;
        foreach (var raw in stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = SplitNmcliTerse(raw);
            if (parts.Count < 4 || !string.Equals(parts[0], "yes", StringComparison.OrdinalIgnoreCase))
                continue;
            var ssid = parts[1];
            var bssid = WifiNetworkHash.NormalizeBssid(parts[2]);
            int? signalDbm = int.TryParse(parts[3].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var pct)
                ? (Math.Clamp(pct, 0, 100) / 2) - 100
                : null;
            return new WifiCurrentConnection(
                Connected: true,
                SignalDbm: signalDbm,
                LinkSpeedMbps: null,
                NetworkHash: WifiNetworkHash.ComputeNetworkHash(ssid, bssid),
                ApBssidHash: WifiNetworkHash.ComputeApBssidHash(bssid));
        }
        return null;
    }

    /// <summary><c>nmcli</c>'s arguments for the speed one adapter is connected at now.</summary>
    public static string[] NmcliDeviceSpeedArguments(string iface) => ["-t", "-f", "CAPABILITIES.SPEED", "dev", "show", iface];

    /// <summary>Parses <c>CAPABILITIES.SPEED:270 Mb/s</c>, the adapter's current speed. Null when NetworkManager says "unknown".</summary>
    public static double? ParseNmcliDeviceSpeed(string? stdout)
    {
        foreach (var raw in (stdout ?? "").Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            const string field = "CAPABILITIES.SPEED:";
            if (!raw.StartsWith(field, StringComparison.Ordinal)) continue;
            var number = raw[field.Length..].Trim().Split(' ', 2)[0];
            return double.TryParse(number, NumberStyles.Float, CultureInfo.InvariantCulture, out var mbps) && mbps > 0 ? mbps : null;
        }
        return null;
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
            if (cols.Length < 3) continue;
            var levelText = cols[2].TrimEnd('.');
            if (double.TryParse(levelText, NumberStyles.Float, CultureInfo.InvariantCulture, out var lvl) && lvl < 0 && lvl >= -120)
                map[iface] = (int)Math.Round(lvl);
        }
        return map;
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

    private static string? TryReadText(string path)
    {
        try { return File.Exists(path) ? File.ReadAllText(path) : null; }
        catch { return null; }
    }

    private static string? RunCommand(string fileName, IReadOnlyList<string> args)
    {
        try
        {
            var psi = new ProcessStartInfo(fileName)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            psi.Environment["LC_ALL"] = "C";
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi);
            if (p is null) return null;
            var stdout = p.StandardOutput.ReadToEndAsync();
            _ = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(ToolTimeout))
            {
                try { p.Kill(entireProcessTree: true); } catch { }
                return null;
            }
            return p.ExitCode == 0 ? stdout.GetAwaiter().GetResult() : null;
        }
        catch { return null; }
    }

    [GeneratedRegex(@"\d+(?:\.\d+)?")]
    private static partial Regex NumberRegex();

    [GeneratedRegex(@"-?\d+")]
    private static partial Regex SignedIntRegex();
}
