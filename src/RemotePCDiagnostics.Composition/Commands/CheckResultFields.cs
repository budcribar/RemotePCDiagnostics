using System.Globalization;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Sensors;

namespace RemotePCDiagnostics.Commands;

/// <summary>
/// The figures a check's page gives browser agents as data-field values (docs/agent-guides/browser-contract.md), taken from the same
/// result, for checks.result: DriveHealth's drive counts and storage bytes (AreaPage), Sensors' hottest reading per group and fan counts
/// (Sensors page), Crashes' 30- and 7-day counts (AreaPage card headlines) and Osquery's three summary figures (Osquery page). Every value
/// is invariant text, as on the page; a figure the page leaves out (no reading, a failed section) is null.
/// </summary>
public static class CheckResultFields
{
    /// <summary>The fields for <paramref name="checkId"/>, or null for a check whose page has none. <paramref name="report"/> is the area
    /// report as the page shows it (fixes this PC can't run left out); <paramref name="payload"/> the result's own payload.</summary>
    public static IReadOnlyDictionary<string, string?>? For(string checkId, object? payload, AreaReport? report) => checkId switch
    {
        ModuleSlugs.DriveHealth when report is not null => DriveHealth(report),
        ModuleSlugs.Crashes when report is not null => Crashes(report),
        ModuleSlugs.Sensors when payload is SensorReport sensors => Sensors(sensors),
        ModuleSlugs.Osquery when payload is HardwareInventory inventory => Osquery(inventory),
        _ => null,
    };

    private static Dictionary<string, string?> DriveHealth(AreaReport report)
    {
        var drives = report.Cards.Where(c => c.Id != DriveHealthModule.CapacityCardId).ToList();
        var fields = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["reported-drive-count"] = Text(drives.Count),
            ["healthy-drive-count"] = Text(drives.Count(c => c.Level == AreaLevel.Ok)),
            ["warning-drive-count"] = Text(drives.Count(c => c.Level == AreaLevel.Warning)),
            ["critical-drive-count"] = Text(drives.Count(c => c.Level == AreaLevel.Error)),
            ["unknown-drive-count"] = Text(drives.Count(c => c.Level == AreaLevel.Neutral)),
        };
        // As StorageByteFields: all three or none.
        var capacity = report.Cards.FirstOrDefault(c => c.Id == DriveHealthModule.CapacityCardId);
        var complete = capacity is { TotalBytes: not null, FreeBytes: not null, UsedBytes: not null };
        fields["total-storage-bytes"] = complete ? Text(capacity!.TotalBytes) : null;
        fields["free-storage-bytes"] = complete ? Text(capacity!.FreeBytes) : null;
        fields["used-storage-bytes"] = complete ? Text(capacity!.UsedBytes) : null;
        return fields;
    }

    private static Dictionary<string, string?> Crashes(AreaReport report)
    {
        var fields = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var id in new[] { "crashes", CrashesModule.HangsCardId })
        {
            var card = report.Cards.FirstOrDefault(c => c.Id == id);
            fields[id + "-30-days"] = Text(card?.EventCount);
            fields[id + "-7-days"] = Text(card?.RecentEventCount);
        }
        return fields;
    }

    private static Dictionary<string, string?> Sensors(SensorReport report)
    {
        // The page draws only the groups that have readings: a group with none gives no figure.
        var visible = report.VisibleGroups;
        var fields = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var group in new[] { "cpu", "gpu", "storage", "board" })
            fields[group + "-temperature-celsius"] = visible.FirstOrDefault(g => g.Id == group)?.Hottest?.ToString(CultureInfo.InvariantCulture);
        var fans = visible.FirstOrDefault(g => g.Id == "fans");
        fields["reported-fan-count"] = Text(fans?.Readings.Count);
        fields["spinning-fan-count"] = Text(fans?.Readings.Count(r => r.Reading.Value is > 0));
        return fields;
    }

    private static Dictionary<string, string?> Osquery(HardwareInventory inventory)
    {
        var system = inventory.System.Items.FirstOrDefault();
        var cpu = inventory.Cpus.Items.FirstOrDefault();
        return new(StringComparer.Ordinal)
        {
            ["logical-processor-count"] = Text(cpu?.LogicalProcessors ?? system?.CpuLogicalCores),
            ["installed-memory"] = HardwareInventory.FormatBytes(inventory.TotalMemoryBytes),
            ["physical-drive-count"] = inventory.Disks.Success ? Text(inventory.Disks.Items.Count) : null,
        };
    }

    private static string? Text(long? value) => value?.ToString(CultureInfo.InvariantCulture);
}
