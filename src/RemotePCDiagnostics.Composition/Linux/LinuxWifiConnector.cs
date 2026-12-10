using System.Globalization;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Xml.Linq;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Linux Wi-Fi connect/disconnect implementation backed by NetworkManager (<c>nmcli</c>).
/// </summary>
public sealed class LinuxWifiConnector(SystemCommandRunner? commands = null) : IWifiConnector
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(25);

    public WifiLinkState? Read(string interfaceId)
    {
        if (commands is null || string.IsNullOrWhiteSpace(interfaceId)) return null;
        var res = commands.RunAsync("nmcli", ["-t", "-f", "GENERAL.STATE,GENERAL.CONNECTION", "dev", "show", interfaceId], Timeout, CancellationToken.None)
            .GetAwaiter().GetResult();
        if (res is not { TimedOut: false, ExitCode: 0 }) return null;
        return ParseDeviceShow(res.StdOut);
    }

    public static WifiLinkState? ParseDeviceShow(string output)
    {
        if (string.IsNullOrWhiteSpace(output)) return null;
        string? stateRaw = null, connection = null;
        foreach (var raw in output.Split('\n'))
        {
            var idx = raw.IndexOf(':');
            if (idx <= 0) continue;
            var key = raw[..idx].Trim();
            var val = raw[(idx + 1)..].Trim();
            if (key.Equals("GENERAL.STATE", StringComparison.OrdinalIgnoreCase)) stateRaw = val;
            else if (key.Equals("GENERAL.CONNECTION", StringComparison.OrdinalIgnoreCase)) connection = val;
        }
        if (stateRaw is null) return null;
        var connected = stateRaw.Contains("(connected)", StringComparison.OrdinalIgnoreCase)
            || stateRaw.StartsWith("100", StringComparison.Ordinal);
        var state = connected ? "Connected"
            : stateRaw.Contains("connecting", StringComparison.OrdinalIgnoreCase) ? "Associating"
            : "Disconnected";
        var profile = connected && !string.IsNullOrWhiteSpace(connection) && connection != "--" ? connection : null;
        return new WifiLinkState(state, profile, profile, null);
    }

    public uint ConnectProfile(string interfaceId, string profileName)
    {
        if (commands is null || string.IsNullOrWhiteSpace(interfaceId) || string.IsNullOrWhiteSpace(profileName)) return 87;
        var res = commands.RunAsync("nmcli", ["con", "up", "id", profileName, "ifname", interfaceId], Timeout, CancellationToken.None)
            .GetAwaiter().GetResult();
        return res is { TimedOut: false, ExitCode: 0 } ? 0u : 1u;
    }

    public uint ConnectTemporary(string interfaceId, string profileXml)
    {
        if (commands is null || string.IsNullOrWhiteSpace(interfaceId)) return 87;
        var (ssid, password) = ParseWlanProfileXml(profileXml);
        if (string.IsNullOrWhiteSpace(ssid)) return 87;

        var args = new List<string> { "dev", "wifi", "connect", ssid, "ifname", interfaceId };
        if (!string.IsNullOrEmpty(password))
            args.AddRange(["password", password]);
        var res = commands.RunAsync("nmcli", args, Timeout, CancellationToken.None).GetAwaiter().GetResult();
        return res is { TimedOut: false, ExitCode: 0 } ? 0u : 1u;
    }

    public uint Disconnect(string interfaceId)
    {
        if (commands is null || string.IsNullOrWhiteSpace(interfaceId)) return 87;
        var res = commands.RunAsync("nmcli", ["dev", "disconnect", interfaceId], Timeout, CancellationToken.None)
            .GetAwaiter().GetResult();
        return res is { TimedOut: false, ExitCode: 0 } ? 0u : 1u;
    }

    public string? Gateway(string interfaceId)
    {
        if (string.IsNullOrWhiteSpace(interfaceId)) return null;
        try
        {
            var nic = NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(n => string.Equals(n.Name, interfaceId, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(n.Id, interfaceId, StringComparison.OrdinalIgnoreCase));
            if (nic is not { OperationalStatus: OperationalStatus.Up }) return null;
            var props = nic.GetIPProperties();
            if (!props.UnicastAddresses.Any(u => u.Address.AddressFamily == AddressFamily.InterNetwork
                && !u.Address.ToString().StartsWith("169.254.", StringComparison.Ordinal)))
                return null;
            return props.GatewayAddresses
                .Select(a => a.Address)
                .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(System.Net.IPAddress.Any))
                ?.ToString();
        }
        catch (NetworkInformationException) { return null; }
    }

    public static (string? Ssid, string? Password) ParseWlanProfileXml(string xml)
    {
        if (string.IsNullOrWhiteSpace(xml)) return (null, null);
        try
        {
            var doc = XDocument.Parse(xml);
            var ssid = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "SSID")?.Elements()
                .FirstOrDefault(e => e.Name.LocalName == "name")?.Value
                ?? doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "name")?.Value;
            var key = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "keyMaterial")?.Value;
            return (ssid, key);
        }
        catch { return (null, null); }
    }
}
