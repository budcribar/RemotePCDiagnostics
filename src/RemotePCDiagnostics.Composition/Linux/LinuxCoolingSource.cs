using System.Globalization;
using RemotePCDiagnostics.Core.Cooling;
using RemotePCDiagnostics.Core.Sensors;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>CPU busy percent from <c>/proc/stat</c>, matching <see cref="WindowsCpuLoadSource"/>.</summary>
public sealed class LinuxCpuLoadSource(LinuxSystemFiles? files = null) : ICpuLoadSource
{
    private readonly LinuxSystemFiles _files = files ?? LinuxSystemFiles.Live;
    private readonly object _gate = new();
    private (ulong Idle, ulong Total)? _last;

    public double? Sample()
    {
        if (ReadStat(_files) is not { } now) return null;
        lock (_gate)
        {
            var last = _last;
            _last = now;
            return last is { } l ? WindowsCpuLoadSource.Busy(l.Idle, l.Total, now.Idle, now.Total) : null;
        }
    }

    public static (ulong Idle, ulong Total)? ReadStat(LinuxSystemFiles files)
    {
        foreach (var line in files.Lines("/proc/stat"))
        {
            if (!line.StartsWith("cpu ", StringComparison.Ordinal)) continue;
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 5) return null;
            ulong total = 0, idle = 0;
            for (var i = 1; i < parts.Length; i++)
            {
                if (!ulong.TryParse(parts[i], NumberStyles.Integer, CultureInfo.InvariantCulture, out var v)) break;
                total += v;
                if (i is 4 or 5) idle += v; // idle + iowait
            }
            return total > 0 ? (idle, total) : null;
        }
        return null;
    }
}

/// <summary>
/// Linux source for the cooling test: reads CPU temperature and fans from <see cref="ISensorProvider"/>, CPU busy from
/// <c>/proc/stat</c>, and ACPI platform thermal profiles from <c>/sys/firmware/acpi/platform_profile*</c> when present.
/// </summary>
public sealed class LinuxCoolingSource(
    ISensorProvider sensors,
    LinuxSystemFiles? files = null,
    ICpuLoadSource? load = null) : ICoolingSource
{
    private readonly LinuxSystemFiles _files = files ?? LinuxSystemFiles.Live;
    private readonly ICpuLoadSource _load = load ?? new LinuxCpuLoadSource(files ?? LinuxSystemFiles.Live);

    public Task<CoolingReading> SampleAsync(CancellationToken ct) => Task.Run(() =>
    {
        ct.ThrowIfCancellationRequested();
        SensorSnapshot snap;
        try { snap = sensors.Read(); }
        catch { snap = new([], false, "Sensors couldn't be read."); }
        return CoolingReading.From(snap, _load.Sample());
    }, ct);

    public Task<CoolingModesReply> ModesAsync(IReadOnlyList<string> args, CancellationToken ct)
    {
        var choices = _files.Text("/sys/firmware/acpi/platform_profile_choices")
            ?.Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .Select(c => new CoolingModeOption(c, FormatProfileName(c)))
            .ToList() ?? [];
        var current = _files.Text("/sys/firmware/acpi/platform_profile");

        if (args.Count > 0 && args[0] == CoolingModesAction.List)
        {
            var groups = new List<CoolingModeGroup>
            {
                choices.Count > 0
                    ? new CoolingModeGroup(CoolingModes.MakerKind, "Platform thermal profile", current, choices,
                        global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Cooling.ReadOnlyNote"))
                    : new CoolingModeGroup(CoolingModes.MakerKind, "Platform thermal profile", null, [],
                        global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Cooling.NotExposed"))
            };
            return Task.FromResult(new CoolingModesReply(new CoolingModesAnswer(groups), null));
        }

        return Task.FromResult(CoolingModesReply.Failed(
            global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Cooling.UnprivilegedFailed"), noAgent: true));
    }

    private static string FormatProfileName(string id) => id.ToLowerInvariant() switch
    {
        "low-power" => "Low power",
        "quiet" => "Quiet",
        "cool" => "Cool",
        "balanced" => "Balanced",
        "balanced-performance" => "Balanced performance",
        "performance" => "Performance",
        _ => id,
    };
}
