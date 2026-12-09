namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>One network interface under <c>/sys/class/net</c>.</summary>
/// <param name="Physical">Backed by a device (a card or USB adapter), not a bridge, VPN, container or loopback interface.</param>
/// <param name="OperState">The kernel's operstate: up, down, dormant (Wi-Fi not yet associated), unknown.</param>
public sealed record LinuxNetworkInterface(string Name, string Description, string Vendor, string Mac, bool Physical, bool Wireless,
    string OperState, bool Up, long? SpeedBps, long? PacketsIn, long? PacketsOut, long? ErrorsIn, long? ErrorsOut, long? DropsIn, long? DropsOut)
{
    /// <summary>The link is up: a cable plugged in, or Wi-Fi associated.</summary>
    public bool Connected => OperState == "up";
}

/// <summary>Reads the network interfaces from sysfs (and their names from udev's database): no tools, no administrator rights.</summary>
public static class LinuxNetworkInterfaces
{
    public static IReadOnlyList<LinuxNetworkInterface> Read(LinuxSystemFiles files)
    {
        var list = new List<LinuxNetworkInterface>();
        foreach (var name in files.Names("/sys/class/net"))
        {
            var dir = "/sys/class/net/" + name;
            if (name == "lo" || files.Long(dir + "/type") == 772) continue; // 772 = loopback
            var physical = files.Exists(dir + "/device");
            var udev = files.Long(dir + "/ifindex") is { } index ? files.KeyValues("/run/udev/data/n" + index, "E:") : new Dictionary<string, string>();
            var model = udev.GetValueOrDefault("ID_MODEL_FROM_DATABASE") ?? "";
            var vendor = udev.GetValueOrDefault("ID_VENDOR_FROM_DATABASE") ?? "";
            var flags = files.Text(dir + "/flags") is { } f && f.StartsWith("0x", StringComparison.Ordinal)
                && long.TryParse(f[2..], System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out var v) ? v : 0;
            // speed is in Mb/s, and -1 (or unreadable) when the link is down or the driver doesn't say.
            var speed = files.Long(dir + "/speed") is > 0 and < 10_000_000 and var mbps ? mbps * 1_000_000 : (long?)null;
            long? Stat(string counter) => files.Long($"{dir}/statistics/{counter}");
            list.Add(new(name, model.Length > 0 ? model : physical ? name : "Virtual interface", vendor, files.Text(dir + "/address") ?? "",
                physical, files.Exists(dir + "/wireless") || files.Exists(dir + "/phy80211"), files.Text(dir + "/operstate") ?? "unknown",
                (flags & 1) != 0, speed, Stat("rx_packets"), Stat("tx_packets"), Stat("rx_errors"), Stat("tx_errors"), Stat("rx_dropped"), Stat("tx_dropped")));
        }
        return list;
    }
}
