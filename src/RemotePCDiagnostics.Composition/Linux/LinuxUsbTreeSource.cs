using System.Globalization;
using RemotePCDiagnostics.Core.Usb;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Reads the Linux USB device tree from <c>/sys/bus/usb/devices/*</c>. Produces the same <see cref="UsbSnapshot"/> model
/// used by <see cref="RemotePCDiagnostics.Core.Usb.UsbPortCheck"/> and USB port reporting.
/// </summary>
public sealed class LinuxUsbTreeSource(LinuxSystemFiles? files = null) : IUsbTreeSource
{
    private readonly LinuxSystemFiles _files = files ?? LinuxSystemFiles.Live;

    public Task<UsbSnapshot> ReadAsync(CancellationToken ct = default) => Task.Run(() => Read(_files, ct), ct);

    public static UsbSnapshot Read(LinuxSystemFiles files, CancellationToken ct = default)
    {
        var entries = files.Names("/sys/bus/usb/devices");
        if (entries.Count == 0)
            return UsbSnapshot.Unavailable(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Usb.NoControllers"));

        var rawDevices = new Dictionary<string, RawUsbDevice>(StringComparer.Ordinal);
        foreach (var entry in entries)
        {
            ct.ThrowIfCancellationRequested();
            // Skip USB interface entries like "1-1:1.0"
            if (entry.Contains(':')) continue;
            var dir = "/sys/bus/usb/devices/" + entry;
            var isRootHub = entry.StartsWith("usb", StringComparison.Ordinal);
            if (!isRootHub && !entry.Contains('-')) continue;

            var vid = NormalizeHex(files.Text(dir + "/idVendor"));
            var pid = NormalizeHex(files.Text(dir + "/idProduct"));
            var manufacturer = files.Text(dir + "/manufacturer");
            var product = files.Text(dir + "/product");
            var devClass = files.Text(dir + "/bDeviceClass");
            var speedText = files.Text(dir + "/speed");
            var speed = ParseSpeed(speedText);
            var version = ParseBcdVersion(files.Text(dir + "/version"));
            var maxChild = (int)(files.Long(dir + "/maxchild") ?? 0);
            var authorized = files.Text(dir + "/authorized");
            var problemCode = authorized == "0" ? 22 : 0;

            var isHub = isRootHub || string.Equals(devClass, "09", StringComparison.OrdinalIgnoreCase) || maxChild > 0;
            var (parentId, portNumber) = ParseParentAndPort(entry);
            var name = BuildName(manufacturer, product, isRootHub, isHub, entry);

            rawDevices[entry] = new RawUsbDevice(
                entry, parentId, portNumber, isRootHub, isHub, name,
                vid, pid, devClass, speed, version, maxChild, problemCode);
        }

        if (rawDevices.Count == 0)
            return UsbSnapshot.Unavailable(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Usb.NoDevices"));

        var childrenByParent = rawDevices.Values
            .Where(d => d.ParentId is not null)
            .GroupBy(d => d.ParentId!, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);

        var nodes = new List<UsbNode>(rawDevices.Count);
        foreach (var dev in rawDevices.Values.OrderBy(d => d.Entry, StringComparer.Ordinal))
        {
            IReadOnlyList<UsbPortInfo>? ports = null;
            int? hubType = null;
            if (dev.IsHub)
            {
                hubType = dev.IsRootHub ? 1 : (dev.Speed is UsbSpeed.Super or UsbSpeed.SuperPlus ? 3 : 2);
                childrenByParent.TryGetValue(dev.Entry, out var kids);
                var maxPort = Math.Max(dev.MaxChild, kids?.Where(k => k.Port.HasValue).Select(k => k.Port!.Value).DefaultIfEmpty(0).Max() ?? 0);
                if (maxPort > 0)
                {
                    var portList = new List<UsbPortInfo>(maxPort);
                    for (var p = 1; p <= maxPort; p++)
                    {
                        var child = kids?.FirstOrDefault(k => k.Port == p);
                        if (child is null)
                        {
                            portList.Add(new UsbPortInfo(p, UsbPortStatus.NoDevice, UserConnectable: true));
                        }
                        else
                        {
                            var superCapable = child.BcdUsb is >= 0x0300;
                            var atSuper = child.Speed is UsbSpeed.Super or UsbSpeed.SuperPlus;
                            var atSuperPlus = child.Speed is UsbSpeed.SuperPlus;
                            portList.Add(new UsbPortInfo(
                                p,
                                child.ProblemCode != 0 ? UsbPortStatus.GeneralFailure : UsbPortStatus.Connected,
                                Speed: child.Speed,
                                DeviceIsHub: child.IsHub,
                                SuperSpeedCapable: superCapable,
                                AtSuperSpeed: atSuper,
                                SuperSpeedPlusCapable: child.BcdUsb is >= 0x0310,
                                AtSuperSpeedPlus: atSuperPlus,
                                UserConnectable: true,
                                BcdUsb: child.BcdUsb,
                                Vid: child.Vid,
                                Pid: child.Pid));
                        }
                    }
                    ports = portList;
                }
            }

            var kind = dev.IsRootHub ? UsbNodeKind.RootHub
                : dev.IsHub ? UsbNodeKind.Hub
                : UsbNodeKind.Device;

            nodes.Add(new UsbNode(
                Id: "USB\\" + dev.Entry,
                ParentId: dev.ParentId is null ? null : "USB\\" + dev.ParentId,
                Kind: kind,
                Name: dev.Name,
                Class: dev.DeviceClass,
                Vid: dev.Vid,
                Pid: dev.Pid,
                ProblemCode: dev.ProblemCode,
                Port: dev.Port,
                Ports: ports,
                HubType: hubType));
        }

        return new UsbSnapshot(nodes);
    }

    private sealed record RawUsbDevice(
        string Entry, string? ParentId, int? Port, bool IsRootHub, bool IsHub, string Name,
        string? Vid, string? Pid, string? DeviceClass, UsbSpeed Speed, int? BcdUsb, int MaxChild, int ProblemCode);

    public static UsbSpeed ParseSpeed(string? speedText)
    {
        if (string.IsNullOrWhiteSpace(speedText)) return UsbSpeed.Unknown;
        if (!double.TryParse(speedText.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out var mbps))
            return UsbSpeed.Unknown;
        return mbps switch
        {
            <= 2.0 => UsbSpeed.Low,
            <= 15.0 => UsbSpeed.Full,
            <= 500.0 => UsbSpeed.High,
            <= 6000.0 => UsbSpeed.Super,
            _ => UsbSpeed.SuperPlus,
        };
    }

    private static int? ParseBcdVersion(string? versionText)
    {
        if (string.IsNullOrWhiteSpace(versionText)) return null;
        var parts = versionText.Trim().Split('.');
        if (parts.Length < 2) return null;
        if (!int.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var major)) return null;
        if (!int.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var minor)) return null;
        return (major << 8) | ((minor / 10) << 4) | (minor % 10);
    }

    private static (string? ParentId, int? Port) ParseParentAndPort(string entry)
    {
        if (entry.StartsWith("usb", StringComparison.Ordinal)) return (null, null);
        var lastDot = entry.LastIndexOf('.');
        if (lastDot > 0)
        {
            var parent = entry[..lastDot];
            var port = int.TryParse(entry[(lastDot + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out var p) ? p : (int?)null;
            return (parent, port);
        }
        var dash = entry.IndexOf('-');
        if (dash > 0)
        {
            var bus = entry[..dash];
            var port = int.TryParse(entry[(dash + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out var p) ? p : (int?)null;
            return ("usb" + bus, port);
        }
        return (null, null);
    }

    private static string? NormalizeHex(string? hex) =>
        string.IsNullOrWhiteSpace(hex) ? null : hex.Trim().ToUpperInvariant();

    private static string BuildName(string? manufacturer, string? product, bool isRootHub, bool isHub, string entry)
    {
        if (!string.IsNullOrWhiteSpace(product))
        {
            var p = product.Trim();
            if (!string.IsNullOrWhiteSpace(manufacturer) && !p.Contains(manufacturer.Trim(), StringComparison.OrdinalIgnoreCase))
                return $"{manufacturer.Trim()} {p}";
            return p;
        }
        if (isRootHub) return $"USB Root Hub ({entry})";
        if (isHub) return $"USB Hub ({entry})";
        return $"USB Device ({entry})";
    }
}
