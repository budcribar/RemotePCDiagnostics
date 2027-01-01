using System.Globalization;
using RemotePCDiagnostics.Core.Display;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Reads Linux video outputs and attached monitors from DRM sysfs (<c>/sys/class/drm/card*-*</c>),
/// parsing connector type, connection status, modes, and raw EDID blocks.
/// </summary>
public sealed class LinuxDisplaySource(LinuxSystemFiles? files = null) : IDisplaySource
{
    private readonly LinuxSystemFiles _files = files ?? LinuxSystemFiles.Live;

    public Task<DisplaySnapshot> ReadAsync(CancellationToken ct = default) => Task.Run(() => Read(_files, ct), ct);

    public static DisplaySnapshot Read(LinuxSystemFiles files, CancellationToken ct = default)
    {
        var entries = files.Names("/sys/class/drm");
        if (entries.Count == 0)
            return DisplaySnapshot.Unavailable(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Display.NoDrmOutputs"));

        var outputs = new List<DisplayOutput>();
        uint targetId = 1;
        var primaryAssigned = false;

        foreach (var entry in entries)
        {
            ct.ThrowIfCancellationRequested();
            var dash = entry.IndexOf('-');
            if (dash <= 4 || !entry.StartsWith("card", StringComparison.Ordinal)) continue;

            var adapterId = entry[..dash];
            var connectorPart = entry[(dash + 1)..];
            var dir = "/sys/class/drm/" + entry;
            var status = files.Text(dir + "/status");
            if (status is null) continue;

            var available = string.Equals(status, "connected", StringComparison.OrdinalIgnoreCase);
            var enabled = string.Equals(files.Text(dir + "/enabled"), "enabled", StringComparison.OrdinalIgnoreCase);
            var (tech, instance) = ParseConnector(connectorPart);

            var edidBytes = available ? files.Bytes(dir + "/edid") : null;
            var edid = edidBytes is { Length: > 0 } ? Edid.Parse(edidBytes) : null;

            var modes = available ? ParseModes(files.Lines(dir + "/modes")) : [];
            var preferred = modes.FirstOrDefault();
            var maxMode = modes.OrderByDescending(m => (long)m.W * m.H).FirstOrDefault();

            var width = enabled ? (preferred?.W ?? edid?.PreferredWidth) : null;
            var height = enabled ? (preferred?.H ?? edid?.PreferredHeight) : null;
            var refresh = enabled ? edid?.PreferredRefreshHz : null;
            var isPrimary = enabled && !primaryAssigned;
            if (isPrimary) primaryAssigned = true;

            var adapterDriver = files.LinkName($"/sys/class/drm/{adapterId}/device/driver");

            outputs.Add(new DisplayOutput(
                AdapterId: adapterId,
                TargetId: targetId++,
                OutputTechnology: tech,
                Available: available,
                Active: enabled,
                AdapterName: adapterDriver ?? adapterId,
                ConnectorInstance: instance,
                MonitorName: edid?.Name,
                MonitorInstanceId: available ? $"DRM\\{entry}" : null,
                EdidManufacturer: edid?.Manufacturer,
                EdidProductCode: edid?.ProductCode > 0 ? edid.ProductCode : null,
                Edid: edid,
                Width: width,
                Height: height,
                RefreshHz: refresh,
                PreferredWidth: preferred?.W ?? edid?.PreferredWidth,
                PreferredHeight: preferred?.H ?? edid?.PreferredHeight,
                PreferredRefreshHz: edid?.PreferredRefreshHz,
                MaxWidth: maxMode?.W ?? edid?.PreferredWidth,
                MaxHeight: maxMode?.H ?? edid?.PreferredHeight,
                MaxRefreshHz: edid?.PreferredRefreshHz,
                Primary: isPrimary,
                GdiName: entry));
        }

        return outputs.Count == 0
            ? DisplaySnapshot.Unavailable(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Display.NoVideoOutputs"))
            : new DisplaySnapshot(outputs);
    }

    public static (int OutputTechnology, int Instance) ParseConnector(string connectorName)
    {
        var lastDash = connectorName.LastIndexOf('-');
        var instance = 1;
        var kind = connectorName;
        if (lastDash > 0 && int.TryParse(connectorName[(lastDash + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out var n))
        {
            instance = n;
            kind = connectorName[..lastDash];
        }

        var tech = kind.ToUpperInvariant() switch
        {
            "EDP" or "LVDS" or "DSI" or "DPI" => 11, // Internal
            "HDMI" or "HDMI-A" or "HDMI-B" => 5,      // Hdmi
            "DP" or "DISPLAYPORT" => 10,              // DisplayPort
            "VGA" => 0,                               // Vga
            "DVI" or "DVI-I" or "DVI-D" or "DVI-A" => 4, // Dvi
            "VIRTUAL" => 17,                          // Virtual
            "WRITEBACK" => 17,                        // Virtual
            _ => -1,                                  // Other
        };
        return (tech, instance);
    }

    private sealed record ModeSize(int W, int H);

    private static List<ModeSize> ParseModes(IReadOnlyList<string> lines)
    {
        var list = new List<ModeSize>();
        foreach (var raw in lines)
        {
            var s = raw.Trim();
            var x = s.IndexOf('x');
            if (x <= 0) continue;
            var wPart = s[..x];
            var hEnd = x + 1;
            while (hEnd < s.Length && char.IsAsciiDigit(s[hEnd])) hEnd++;
            var hPart = s[(x + 1)..hEnd];
            if (int.TryParse(wPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out var w) &&
                int.TryParse(hPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out var h) &&
                w > 0 && h > 0)
            {
                list.Add(new ModeSize(w, h));
            }
        }
        return list;
    }
}
