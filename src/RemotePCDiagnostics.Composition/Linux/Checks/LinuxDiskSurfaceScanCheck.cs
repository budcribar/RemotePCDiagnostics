using System.Diagnostics;
using System.Globalization;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// Linux disk surface scan check: performs a bounded, read-only sampled read across start, middle, and end
/// regions of each physical block device discovered via <see cref="LinuxBlockDevices"/>.
/// </summary>
public sealed class LinuxDiskSurfaceScanCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log = null)
    : LinuxCheck(files, commands, log)
{
    public override string Name => ModuleSlugs.DiskSurfaceScan;
    public override Guid Id => ModuleIds.DiskSurfaceScan;
    public override string DisplayName => "Disk surface scan";
    protected override string FailedMessage => "Disk surface scan couldn't run.";

    private const int SampleBlockBytes = 1024 * 1024;
    private static readonly double[] SampleFractions = [0.0, 0.25, 0.50, 0.75, 0.99];

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress?.ReportStep(1, 2, "Listing physical disks…");
        var drives = LinuxBlockDevices.Read(Files);
        if (drives.Count == 0)
        {
            var empty = new AreaCard("surface", "Disk surface scan", AreaLevel.Neutral, "No disks found", "/sys/block", ["Disk", "Status"], []);
            return new AreaReport([empty], "No physical disks found", DiagnosticStatus.Ok);
        }

        progress?.ReportStep(2, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DiskSurface.Running", drives.Count));
        var cards = new List<AreaCard>();
        var anyPermissionDenied = false;

        foreach (var drive in drives)
        {
            ct.ThrowIfCancellationRequested();
            var label = string.IsNullOrWhiteSpace(drive.Model) ? drive.DevicePath : $"{drive.Model} ({drive.DevicePath})";
            var sizeBytes = drive.SizeBytes ?? 0;

            var result = await Task.Run(() => SampleDisk(drive.DevicePath, sizeBytes, ct), ct).ConfigureAwait(false);
            if (result.PermissionDenied && Commands is not null)
                result = await SampleDiskViaAgentAsync(Commands, drive.DevicePath, sizeBytes, ct).ConfigureAwait(false);

            if (result.PermissionDenied)
            {
                anyPermissionDenied = true;
                cards.Add(new AreaCard("surface-" + drive.Name, label, AreaLevel.Warning, "Needs root / disk group",
                    global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DiskSurface.PermissionMeta"), ["Item", "Value"],
                    [new AreaRow(AreaLevel.Warning, ["Surface scan", "Needs root Agent or 'disk' group permission"], Detail: result.Error)]));
                continue;
            }

            var level = result.ReadErrors > 0 ? AreaLevel.Error
                : result.SlowRegions > 0 ? AreaLevel.Warning
                : AreaLevel.Ok;

            var rows = new List<AreaRow>
            {
                new(level, ["Regions sampled", $"{result.RegionsRead} of {SampleFractions.Length}"]),
                new(result.ReadErrors > 0 ? AreaLevel.Error : AreaLevel.Ok, ["Read errors", result.ReadErrors.ToString(CultureInfo.InvariantCulture)]),
                new(result.SlowRegions > 0 ? AreaLevel.Warning : AreaLevel.Ok, ["Slow regions (>500 ms)", result.SlowRegions.ToString(CultureInfo.InvariantCulture)]),
                new(AreaLevel.Neutral, ["Average read speed", result.AvgMbPerSec > 0 ? $"{result.AvgMbPerSec:0.#} MB/s" : "N/A"]),
            };
            if (!string.IsNullOrWhiteSpace(result.Error))
                rows.Add(new(level, ["Details", result.Error]));

            cards.Add(new AreaCard("surface-" + drive.Name, label, level,
                result.ReadErrors > 0 ? $"{result.ReadErrors} read error(s)" : result.SlowRegions > 0 ? $"{result.SlowRegions} slow region(s)" : "No read errors",
                $"{drive.Bus} {drive.MediaType} sampled read-only scan", ["Metric", "Value"], rows, PreserveRowOrder: true));
        }

        var status = AreaReport.Worst(cards.Select(c => c.Level));
        var summary = status == DiagnosticStatus.Error
            ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DiskSurface.UnreadableSectors")
            : status == DiagnosticStatus.Warning && !anyPermissionDenied
                ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DiskSurface.SlowRegions")
                : anyPermissionDenied
                    ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DiskSurface.NeedsPermission")
                    : $"{AreaModuleBase.Plural(drives.Count, "disk")} passed sampled surface scan";

        return new AreaReport(cards, summary, status) { CouldNotRunReason = anyPermissionDenied ? summary : null };
    }

    private sealed record DiskSampleResult(int RegionsRead, int ReadErrors, int SlowRegions, double AvgMbPerSec, bool PermissionDenied, string? Error);

    private static DiskSampleResult SampleDisk(string devicePath, long sizeBytes, CancellationToken ct)
    {
        try
        {
            using var fs = new FileStream(devicePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var effectiveSize = sizeBytes > 0 ? sizeBytes : fs.Length;
            var buffer = new byte[SampleBlockBytes];
            var readCount = 0;
            var errors = 0;
            var slow = 0;
            double totalBytes = 0;
            double totalSecs = 0;
            string? firstError = null;

            foreach (var frac in SampleFractions)
            {
                ct.ThrowIfCancellationRequested();
                var offset = effectiveSize > SampleBlockBytes
                    ? ((long)((effectiveSize - SampleBlockBytes) * frac) / 4096) * 4096
                    : 0L;
                try
                {
                    fs.Seek(offset, SeekOrigin.Begin);
                    var sw = Stopwatch.StartNew();
                    var n = fs.Read(buffer, 0, buffer.Length);
                    sw.Stop();
                    if (n > 0)
                    {
                        readCount++;
                        totalBytes += n;
                        totalSecs += Math.Max(0.0001, sw.Elapsed.TotalSeconds);
                        if (sw.ElapsedMilliseconds > 500) slow++;
                    }
                }
                catch (IOException ex)
                {
                    errors++;
                    firstError ??= global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DiskSurface.ReadErrorOffset", offset, ex.Message);
                }
            }

            var mbps = totalSecs > 0 ? (totalBytes / (1024.0 * 1024.0)) / totalSecs : 0;
            return new(readCount, errors, slow, mbps, false, firstError);
        }
        catch (UnauthorizedAccessException ex)
        {
            return new(0, 0, 0, 0, true, ex.Message);
        }
        catch (IOException ex)
        {
            return new(0, 1, 0, 0, false, ex.Message);
        }
    }

    private static async Task<DiskSampleResult> SampleDiskViaAgentAsync(
        SystemCommandRunner commands, string devicePath, long sizeBytes, CancellationToken ct)
    {
        var totalBlocks = sizeBytes > SampleBlockBytes ? sizeBytes / SampleBlockBytes : 1L;
        var readCount = 0;
        var errors = 0;
        var slow = 0;
        double totalBytes = 0;
        double totalSecs = 0;
        string? firstError = null;

        foreach (var frac in SampleFractions)
        {
            ct.ThrowIfCancellationRequested();
            var skip = Math.Max(0L, (long)((totalBlocks - 1) * frac));
            var sw = Stopwatch.StartNew();
            var pr = await commands.RunAdminToolAsync(
                "dd",
                [$"if={devicePath}", "of=/dev/null", "bs=1048576", "count=1", $"skip={skip.ToString(CultureInfo.InvariantCulture)}"],
                ct).ConfigureAwait(false);
            sw.Stop();

            if (pr is null || SystemCommandRunner.AgentFailure(pr) is not null)
                return new(0, 0, 0, 0, true, SystemCommandRunner.AgentFailure(pr) ?? "Root Agent is not connected.");

            if (pr.ExitCode != 0)
            {
                if (pr.StdErr.Contains("Permission denied", StringComparison.OrdinalIgnoreCase))
                    return new(0, 0, 0, 0, true, pr.StdErr.Trim());
                errors++;
                firstError ??= global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DiskSurface.ReadErrorBlock", skip, pr.StdErr.Trim());
                continue;
            }

            readCount++;
            totalBytes += SampleBlockBytes;
            totalSecs += Math.Max(0.0001, sw.Elapsed.TotalSeconds);
            if (sw.ElapsedMilliseconds > 500) slow++;
        }

        var mbps = totalSecs > 0 ? (totalBytes / (1024.0 * 1024.0)) / totalSecs : 0;
        return new(readCount, errors, slow, mbps, false, firstError);
    }
}
