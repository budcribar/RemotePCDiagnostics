using System.Globalization;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// The network cards' hardware on Linux (the Windows app's is <see cref="WmiNicHardwareSource"/>), for the Network check's adapter
/// hardware card and the Ethernet port test: the interfaces under <c>/sys/class/net</c> that are backed by a device, their link state,
/// speed and duplex, the device's interrupts, and the burned-in address from <c>ethtool -P</c> (no administrator rights needed). An
/// interface exists only while a driver runs the card, so a card the kernel has no driver for doesn't show here at all.
/// </summary>
public sealed class LinuxNicHardwareSource(LinuxSystemFiles files, SystemCommandRunner? commands = null) : INicHardwareSource
{
    private const string Net = "/sys/class/net/";

    public async Task<NicHardwareSnapshot?> ReadAsync(CancellationToken ct)
    {
        if (!files.Exists(Net)) return null;
        var adapters = new List<NicAdapter>();
        var devices = new List<NicDevice>();
        foreach (var name in files.Names(Net))
        {
            var dir = Net + name + "/";
            if (!files.Exists(dir + "device")) continue; // bridges, VPNs, containers and the loopback have no device behind them
            var wireless = files.Exists(dir + "wireless") || files.Exists(dir + "phy80211") || files.KeyValues(dir + "uevent").GetValueOrDefault("DEVTYPE") == "wlan";
            var medium = wireless ? NicMedium.WiFi : files.Long(dir + "type") == 1 ? NicMedium.Ethernet : NicMedium.Other;
            var current = files.Text(dir + "address") ?? "";
            var permanent = await PermanentAddressAsync(name, ct).ConfigureAwait(false)
                            ?? (files.Long(dir + "addr_assign_type") == 0 ? current : ""); // 0 = the card's own address
            var connected = files.Long(dir + "carrier") is { } carrier ? carrier == 1 : (bool?)null;
            bool? fullDuplex = connected == true ? files.Text(dir + "duplex") switch { "full" => true, "half" => false, _ => null } : null;
            long? speed = connected == true && files.Long(dir + "speed") is { } mbps && mbps is > 0 and < 10_000_000 ? mbps * 1_000_000 : null;
            var deviceId = DeviceId(dir + "device");
            var description = Description(dir, name);
            adapters.Add(new NicAdapter(name, description, deviceId, medium, permanent, current, connected, fullDuplex, speed, speed));
            devices.Add(new NicDevice(deviceId, description, 0, Interrupts(dir + "device/")));
        }
        return new NicHardwareSnapshot(adapters, null, devices, InterruptsRead: true);
    }

    /// <summary>"PCI\0000:00:1f.6" for a PCI card (so the card's interrupt rules apply), "USB\2-1:1.0" for a USB adapter, else the device's name.</summary>
    internal string DeviceId(string deviceLink)
    {
        var target = (files.LinkTarget(deviceLink) ?? "").Replace('\\', '/').TrimEnd('/');
        var leaf = target[(target.LastIndexOf('/') + 1)..];
        if (PciAddress.IsMatch(leaf)) return @"PCI\" + leaf.Replace('_', ':'); // test trees on Windows spell : as _
        return target.Contains("/usb", StringComparison.Ordinal) ? @"USB\" + leaf : leaf;
    }

    private static readonly System.Text.RegularExpressions.Regex PciAddress = new(@"^[0-9a-f]{4}[:_][0-9a-f]{2}[:_][0-9a-f]{2}\.[0-7]$",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>The card's name from udev's hardware database ("Ethernet Connection (17) I219-LM"), else its driver's name.</summary>
    private string Description(string dir, string name)
    {
        var udev = files.Long(dir + "ifindex") is { } index ? files.KeyValues("/run/udev/data/n" + index, "E:") : new Dictionary<string, string>();
        if (udev.GetValueOrDefault("ID_MODEL_FROM_DATABASE") is { Length: > 0 } model) return model;
        return files.LinkName(dir + "device/driver") is { } driver ? $"{name} ({driver})" : name;
    }

    /// <summary>The legacy interrupt line (0 when the card uses message-signalled ones) and each MSI/MSI-X vector the kernel gave it.</summary>
    private List<long> Interrupts(string device)
    {
        var list = new List<long>();
        if (files.Long(device + "irq") is { } irq && irq > 0) list.Add(irq);
        foreach (var vector in files.Names(device + "msi_irqs"))
            if (long.TryParse(vector, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) && !list.Contains(n)) list.Add(n);
        return list;
    }

    /// <summary>The address burned into the card, from <c>ethtool -P</c>; null when ethtool isn't there or can't say.</summary>
    private async Task<string?> PermanentAddressAsync(string name, CancellationToken ct)
    {
        if (commands is null) return null;
        var res = await commands.RunAsync("ethtool", ["-P", name], TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        return res is { ExitCode: 0 } ? ParsePermanentAddress(res.StdOut) : null;
    }

    /// <summary>"Permanent address: 3c:7c:3f:01:02:03" to its address; null when there's none (or it is all zeros, which a virtual card says).</summary>
    public static string? ParsePermanentAddress(string output)
    {
        var line = output.Split('\n').FirstOrDefault(l => l.TrimStart().StartsWith("Permanent address:", StringComparison.OrdinalIgnoreCase));
        var value = line?[(line.IndexOf(':') + 1)..].Trim();
        return string.IsNullOrEmpty(value) || NicAddress.Normalize(value) is "" or "000000000000" ? null : value;
    }
}
