using System.Text.Json;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Network adapters and IP settings on Linux (the Windows app's is <see cref="WmiNetworkSource"/>): the adapters and their counters from
/// <c>/sys/class/net</c>, addresses and the default route from <c>ip -j</c> (iproute2), DNS servers from systemd-resolved's list of the
/// real servers (<c>/run/systemd/resolve/resolv.conf</c>), else <c>/etc/resolv.conf</c>.
/// </summary>
public sealed class LinuxNetworkSource(LinuxSystemFiles files, SystemCommandRunner? commands = null) : INetworkSource
{
    public Task<IReadOnlyList<NetworkAdapter>?> ReadAdaptersAsync(CancellationToken ct)
    {
        if (!files.Exists("/sys/class/net")) return Task.FromResult<IReadOnlyList<NetworkAdapter>?>(null);
        var list = LinuxNetworkInterfaces.Read(files).Select(n => new NetworkAdapter(n.Name, n.Description, n.Vendor, n.Mac,
            // Win32_NetworkAdapter.NetConnectionStatus codes, which the check reads: 2 connected, 7 media disconnected, 0 disconnected.
            n.Connected ? "2" : n.Physical ? "7" : "0", n.Up, n.Physical, n.Connected ? n.SpeedBps : null,
            n.PacketsIn, n.PacketsOut, n.ErrorsIn, n.ErrorsOut, n.DropsIn, n.DropsOut)).ToList();
        return Task.FromResult<IReadOnlyList<NetworkAdapter>?>(list);
    }

    public async Task<IpConfigSnapshot?> ReadIpConfigAsync(CancellationToken ct)
    {
        if (commands is null) return null;
        var addr = await commands.RunAsync("ip", ["-j", "-4", "addr", "show"], TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        if (addr is not { ExitCode: 0 }) return null;
        var route = await commands.RunAsync("ip", ["-j", "-4", "route", "show", "default"], TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        var gateways = route is { ExitCode: 0 } ? Gateways(route.StdOut) : new Dictionary<string, string>();
        var dns = string.Join(", ", DnsServers());
        var interfaces = LinuxNetworkInterfaces.Read(files).ToDictionary(n => n.Name, StringComparer.Ordinal);
        var list = new List<ActiveAdapterIp>();
        foreach (var (name, ipv4) in Addresses(addr.StdOut))
        {
            // As the Windows reader: adapters that are up, not the loopback.
            if (!interfaces.TryGetValue(name, out var nic) || !nic.Connected) continue;
            list.Add(new ActiveAdapterIp(name, nic.Description, ipv4, gateways.GetValueOrDefault(name, ""), dns));
        }
        return new IpConfigSnapshot(list, false, "");
    }

    /// <summary>Each interface's first IPv4 address, from <c>ip -j -4 addr show</c>.</summary>
    public static IReadOnlyList<(string Name, string Ipv4)> Addresses(string json)
    {
        var list = new List<(string, string)>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            foreach (var link in doc.RootElement.EnumerateArray())
            {
                var name = link.TryGetProperty("ifname", out var n) ? n.GetString() ?? "" : "";
                if (name.Length == 0 || !link.TryGetProperty("addr_info", out var infos)) continue;
                var ip = infos.EnumerateArray().Select(i => i.TryGetProperty("local", out var l) ? l.GetString() : null).FirstOrDefault(s => !string.IsNullOrEmpty(s));
                if (ip is not null) list.Add((name, ip));
            }
        }
        catch (JsonException) { }
        return list;
    }

    /// <summary>The default gateway per interface, from <c>ip -j -4 route show default</c>.</summary>
    public static Dictionary<string, string> Gateways(string json)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        try
        {
            using var doc = JsonDocument.Parse(json);
            foreach (var r in doc.RootElement.EnumerateArray())
                if (r.TryGetProperty("dev", out var dev) && r.TryGetProperty("gateway", out var gw) && dev.GetString() is { } d && gw.GetString() is { } g)
                    map.TryAdd(d, g);
        }
        catch (JsonException) { }
        return map;
    }

    /// <summary>The DNS servers: the real ones systemd-resolved uses (its stub at 127.0.0.53 says nothing), else resolv.conf's.</summary>
    public IReadOnlyList<string> DnsServers()
    {
        foreach (var path in new[] { "/run/systemd/resolve/resolv.conf", "/etc/resolv.conf" })
        {
            var servers = files.Lines(path).Select(l => l.Trim()).Where(l => l.StartsWith("nameserver", StringComparison.Ordinal))
                .Select(l => l["nameserver".Length..].Trim()).Where(s => s.Length > 0 && !s.StartsWith("127.0.0.53", StringComparison.Ordinal)).ToList();
            if (servers.Count > 0) return servers;
        }
        return [];
    }
}
