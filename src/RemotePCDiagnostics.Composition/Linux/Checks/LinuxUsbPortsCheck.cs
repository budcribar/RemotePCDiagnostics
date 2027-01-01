using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Usb;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// Linux USB ports &amp; devices check: reads the USB topology via <see cref="LinuxUsbTreeSource"/> and reports
/// root hubs, connected devices, link speeds, and any speed-downgraded or unauthorized devices.
/// </summary>
public sealed class LinuxUsbPortsCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log = null)
    : LinuxCheck(files, commands, log)
{
    public override string Name => ModuleSlugs.UsbPorts;
    public override Guid Id => ModuleIds.UsbPorts;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "USB ports & devices");
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Usb.Failed");

    protected override Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress?.ReportStep(1, 1, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.Usb"));
        var snap = LinuxUsbTreeSource.Read(Files, ct);
        if (snap.Error is not null)
        {
            var card = new AreaCard("usb-devices", "USB devices", AreaLevel.Neutral, "Unavailable", snap.Error, ["Device", "Status"], []);
            return Task.FromResult(new AreaReport([card], snap.Error, DiagnosticStatus.Ok));
        }

        var rootHubs = snap.Nodes.Where(n => n.Kind == UsbNodeKind.RootHub).ToList();
        var devices = snap.Nodes.Where(n => n.Kind is UsbNodeKind.Device or UsbNodeKind.Hub).ToList();
        var downgraded = snap.Nodes.Where(n => n.Ports is not null).SelectMany(n => n.Ports!).Where(p => p.SpeedDowngraded).ToList();
        var problemDevices = devices.Where(d => d.ProblemCode != 0).ToList();

        var hubRows = rootHubs.Select(h =>
        {
            var connected = h.Ports?.Count(p => p.HasDevice) ?? 0;
            var total = h.Ports?.Count ?? 0;
            return new AreaRow(AreaLevel.Neutral, [h.Name, total > 0 ? $"{connected} of {total} port(s) in use" : "Root hub"],
                Detail: h.Vid is not null ? $"VID:{h.Vid} PID:{h.Pid}" : null);
        }).ToList();

        var devRows = devices.Select(d =>
        {
            var parentPorts = snap.Nodes.FirstOrDefault(n => n.Id == d.ParentId)?.Ports;
            var portInfo = d.Port.HasValue ? parentPorts?.FirstOrDefault(p => p.Number == d.Port.Value) : null;
            var speedLabel = portInfo?.Speed switch
            {
                UsbSpeed.Low => "USB 1.0 (1.5 Mbps)",
                UsbSpeed.Full => "USB 1.1 (12 Mbps)",
                UsbSpeed.High => "USB 2.0 (480 Mbps)",
                UsbSpeed.Super => "USB 3.0 (5 Gbps)",
                UsbSpeed.SuperPlus => "USB 3.1+ (10+ Gbps)",
                _ => "Connected",
            };
            var level = d.ProblemCode != 0 || portInfo?.SpeedDowngraded == true ? AreaLevel.Warning : AreaLevel.Ok;
            var detail = d.ProblemCode != 0 ? "Device is unauthorized/disabled"
                : portInfo?.SpeedDowngraded == true ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Usb.SpeedDowngraded")
                : (d.Vid is not null ? $"VID:{d.Vid} PID:{d.Pid}" : null);
            return new AreaRow(level, [d.Name, speedLabel], Detail: detail);
        }).ToList();

        var devLevel = problemDevices.Count > 0 || downgraded.Count > 0 ? AreaLevel.Warning : AreaLevel.Ok;
        var cards = new[]
        {
            new AreaCard("usb-devices", "Connected USB devices", devLevel,
                AreaModuleBase.Plural(devices.Count, "device"),
                $"Across {AreaModuleBase.Plural(rootHubs.Count, "root hub")}",
                ["Device", "Speed"],
                devRows,
                EmptyText: "No external USB devices connected."),
            new AreaCard("usb-hubs", "USB root hubs", AreaLevel.Neutral,
                AreaModuleBase.Plural(rootHubs.Count, "root hub"),
                "/sys/bus/usb/devices",
                ["Root hub", "Ports"],
                hubRows),
        };

        var summary = problemDevices.Count > 0
            ? $"{problemDevices.Count} USB device(s) disabled or reporting an issue"
            : downgraded.Count > 0
                ? $"{downgraded.Count} USB 3 device(s) running below SuperSpeed"
                : $"{AreaModuleBase.Plural(devices.Count, "USB device")} across {AreaModuleBase.Plural(rootHubs.Count, "root hub")}";

        return Task.FromResult(new AreaReport(cards, summary, AreaReport.Worst(cards.Select(c => c.Level))));
    }
}
