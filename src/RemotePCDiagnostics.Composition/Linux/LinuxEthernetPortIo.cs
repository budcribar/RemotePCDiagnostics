using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// The Ethernet port test's view of a wired port on Linux (the Windows app's is <see cref="SystemEthernetPortIo"/>). The link, speed and
/// the card's own frame counters come from <c>/sys/class/net</c>; the addresses and router from the interface table. Linux counts no
/// broadcast frames sent, so the loopback test compares all frames out and in (on a loopback plug nothing else crosses the port).
/// Linux gives a port on a loopback plug no 169.254 address, so the frames then go to the IPv6 all-nodes group from the port's own
/// fe80 address, which every port has; no administrator rights either way.
/// </summary>
public sealed class LinuxEthernetPortIo(LinuxSystemFiles files, Func<string, PortAddresses?>? addresses = null) : IEthernetPortIo
{
    private const string Net = "/sys/class/net/";
    private readonly SystemEthernetPortIo _system = new();
    private readonly Func<string, PortAddresses?> _addresses = addresses ?? ReadAddresses;

    /// <summary>Long enough for a DHCP server to answer (so a port on a network is told apart from a loopback plug); Linux won't pick a
    /// 169.254 address on a plug, so there is nothing more to wait for.</summary>
    public TimeSpan? LoopbackAddressWait => TimeSpan.FromSeconds(15);

    public EthernetLink? Read(string adapter)
    {
        var dir = Net + adapter + "/";
        if (!files.Exists(dir)) return null;
        var up = files.Long(dir + "carrier") == 1 && files.Text(dir + "operstate") is "up" or "unknown";
        long speed = up && files.Long(dir + "speed") is { } mbps && mbps is > 0 and < 10_000_000 ? mbps * 1_000_000 : 0;
        var a = _addresses(adapter);
        var auto = a?.Ipv4 is { } v4 && v4.GetAddressBytes() is [169, 254, ..];
        return new EthernetLink(up, speed, a?.Ipv4, a?.Mask, auto, a?.HasGateway ?? false, HasDhcpLease(adapter),
            files.Long(dir + "statistics/rx_packets") ?? 0, files.Long(dir + "statistics/tx_packets") ?? 0);
    }

    public int SendBroadcasts(IPAddress from, IPAddress mask, int count) => _system.SendBroadcasts(from, mask, count);

    public bool IsOnlyRoute(string adapter) => _system.IsOnlyRoute(adapter);

    /// <summary>Sends <paramref name="count"/> small UDP frames to the IPv6 all-nodes group (ff02::1) out of this port, from its fe80
    /// address; they never leave the cable's other end. Returns how many were sent (0 when the port has no fe80 address).</summary>
    public int SendLinkLocal(string adapter, int count)
    {
        try
        {
            var nic = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n => n.Name.Equals(adapter, StringComparison.Ordinal));
            var local = nic?.GetIPProperties().UnicastAddresses.Select(u => u.Address).FirstOrDefault(a => a.IsIPv6LinkLocal);
            if (local is null) return 0;
            using var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp);
            socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastInterface, (int)local.ScopeId);
            socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastLoopback, false);
            socket.Bind(new IPEndPoint(local, 0));
            var target = new IPEndPoint(new IPAddress(IPAddress.Parse("ff02::1").GetAddressBytes(), local.ScopeId), SystemEthernetPortIo.DiscardPort);
            var payload = "RPCD loopback test frame"u8.ToArray();
            var sent = 0;
            for (var i = 0; i < count; i++)
            {
                try { socket.SendTo(payload, target); sent++; }
                catch (SocketException) { }
            }
            return sent;
        }
        catch (Exception e) when (e is SocketException or NetworkInformationException) { return 0; }
    }

    /// <summary>Whether a DHCP server gave this port its address: a lease file from NetworkManager, systemd-networkd or dhclient.</summary>
    internal bool HasDhcpLease(string adapter)
    {
        if (files.Long(Net + adapter + "/ifindex") is { } index && files.Exists("/run/systemd/netif/leases/" + index)) return true;
        foreach (var dir in new[] { "/var/lib/NetworkManager/", "/var/lib/dhcp/", "/var/lib/dhclient/" })
            if (files.Names(dir).Any(n => n.EndsWith("-" + adapter + ".lease", StringComparison.Ordinal) || n.EndsWith("-" + adapter + ".leases", StringComparison.Ordinal)))
                return true;
        return false;
    }

    private static PortAddresses? ReadAddresses(string adapter)
    {
        try
        {
            var nic = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n => n.Name.Equals(adapter, StringComparison.Ordinal));
            if (nic is null) return null;
            var p = nic.GetIPProperties();
            var v4 = p.UnicastAddresses.FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork);
            return new PortAddresses(v4?.Address, v4?.IPv4Mask,
                p.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any)));
        }
        catch (NetworkInformationException) { return null; }
    }
}

/// <summary>A port's IPv4 address and mask (null while it has none) and whether it has a router.</summary>
public sealed record PortAddresses(IPAddress? Ipv4, IPAddress? Mask, bool HasGateway);
