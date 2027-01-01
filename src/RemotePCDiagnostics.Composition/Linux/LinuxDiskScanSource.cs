using System.Globalization;
using System.IO;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Simulation;
using RemotePCDiagnostics.Core.Storage;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Linux backend for <see cref="DiskSurfaceScanModule"/>: discovers physical block devices via <see cref="LinuxBlockDevices"/>
/// and runs the exact same <see cref="AgentDiskScans"/> / <see cref="DiskSurfaceScanner"/> engine (Quick/Full mode, SSD
/// populated-partition focus, 100-bin live surface map, slow/retried/unreadable tracking, time limit, and Cancel) as Windows.
/// Reads raw blocks directly when permitted (root or <c>disk</c> group) and falls back to read-only <c>dd</c> through the root Agent.
/// </summary>
[HardwareAccess]
public sealed class LinuxDiskScanSource : IDiskScanSource
{
    private readonly LinuxSystemFiles _files;
    private readonly SystemCommandRunner? _commands;
    private readonly AgentDiskScans _scans;
    private readonly object _gate = new();
    private List<LinuxBlockDevice> _cachedDisks = [];

    public LinuxDiskScanSource(LinuxSystemFiles files, SystemCommandRunner? commands = null, Func<int, IDiskBlockDevice>? openOverride = null)
    {
        _files = files;
        _commands = commands;
        _scans = new AgentDiskScans(openOverride ?? OpenDevice);
    }

    public Task<IReadOnlyList<DiskSurfaceScanModule.ScanDisk>?> ReadDisksAsync(CancellationToken ct)
    {
        var devices = LinuxBlockDevices.Read(_files);
        lock (_gate) _cachedDisks = [.. devices];

        if (devices.Count == 0)
            return Task.FromResult<IReadOnlyList<DiskSurfaceScanModule.ScanDisk>?>([]);

        var drives = devices.Select(ToDriveHealth).ToList();
        var instances = DriveHealthModule.Instances(drives);
        var result = new List<DiskSurfaceScanModule.ScanDisk>(devices.Count);
        for (var i = 0; i < devices.Count; i++)
        {
            var number = i <= DiskReadScanAction.MaxDisk ? i : (int?)null;
            var inst = number is null
                ? instances[i].Instance with { NotApplicableReason = "Disk index exceeds supported range." }
                : instances[i].Instance with { Details = $"Disk {number} ({devices[i].DevicePath})" };
            result.Add(new DiskSurfaceScanModule.ScanDisk(number, drives[i], inst));
        }
        return Task.FromResult<IReadOnlyList<DiskSurfaceScanModule.ScanDisk>?>(result);
    }

    public Task<DiskScanAnswer> SendAsync(DiskScanRequest request, CancellationToken ct)
    {
        var action = DiskReadScanAction.Parse([.. request.Args()]);
        if (action is null)
            return Task.FromResult(new DiskScanAnswer(null, "Invalid disk scan request."));

        var pr = _scans.Run(action);
        if (pr.ExitCode != 0)
        {
            var err = pr.StdErr.Trim();
            var needsAgent = err.Contains("Permission denied", StringComparison.OrdinalIgnoreCase)
                || err.Contains("root Agent", StringComparison.OrdinalIgnoreCase)
                || err.Contains("disk group", StringComparison.OrdinalIgnoreCase)
                || global::RemotePCDiagnostics.Core.Localization.CoreText.Says(err, "Linux.DiskSurface.NeedsPermission");
            return Task.FromResult(new DiskScanAnswer(null, err.Length > 0 ? err : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DiskScan.FailedExitCode", pr.ExitCode), NeedsAgent: needsAgent));
        }
        return Task.FromResult(DiskScanStatus.Parse(pr.StdOut) is { } status
            ? DiskScanAnswer.Of(status)
            : new DiskScanAnswer(null, "Couldn't read surface scan status."));
    }

    private IDiskBlockDevice OpenDevice(int diskNumber)
    {
        List<LinuxBlockDevice> disks;
        lock (_gate)
        {
            if (_cachedDisks.Count == 0)
                _cachedDisks = [.. LinuxBlockDevices.Read(_files)];
            disks = _cachedDisks;
        }
        if (diskNumber < 0 || diskNumber >= disks.Count)
            throw new IOException($"Disk {diskNumber} is no longer connected.");

        var dev = disks[diskNumber];
        var sectorBytes = (int)Math.Clamp(_files.Long($"/sys/block/{dev.Name}/queue/logical_block_size") ?? 512, 512, 65536);
        var partitions = ReadPartitions(_files, dev.Name);
        var sizeBytes = dev.SizeBytes ?? 0;
        bool? seekPenalty = dev.MediaType switch
        {
            "HDD" => true,
            "SSD" or "NVMe" => false,
            _ => null,
        };

        try
        {
            var fs = new FileStream(dev.DevicePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, bufferSize: 1, FileOptions.None);
            try
            {
                var effectiveSize = sizeBytes > 0 ? sizeBytes : fs.Length;
                return new DirectLinuxBlockDevice(fs, effectiveSize, sectorBytes, seekPenalty, partitions);
            }
            catch
            {
                fs.Dispose();
                throw;
            }
        }
        catch (UnauthorizedAccessException)
        {
            if (_commands is not null && _commands.HasAdminRights)
                return new AgentDdBlockDevice(_commands, dev.DevicePath, sizeBytes, sectorBytes, seekPenalty, partitions);
            throw new UnauthorizedAccessException($"Raw disk reads on {dev.DevicePath} require the root Agent or 'disk' group membership.");
        }
    }

    internal static IReadOnlyList<DiskPartitionInfo> ReadPartitions(LinuxSystemFiles files, string diskName)
    {
        var list = new List<DiskPartitionInfo>();
        var num = 1;
        foreach (var entry in files.Names($"/sys/block/{diskName}"))
        {
            if (!entry.StartsWith(diskName, StringComparison.Ordinal) || entry.Length == diskName.Length)
                continue;
            var startSectors = files.Long($"/sys/block/{diskName}/{entry}/start");
            var sizeSectors = files.Long($"/sys/block/{diskName}/{entry}/size");
            if (startSectors is >= 0 and var st && sizeSectors is > 0 and var sz)
                list.Add(new DiskPartitionInfo(num++, st * 512L, sz * 512L, "/dev/" + entry));
        }
        return list;
    }

    private static DriveHealth ToDriveHealth(LinuxBlockDevice d) => new(
        string.IsNullOrWhiteSpace(d.Model) ? d.DevicePath : d.Model,
        d.Serial,
        d.MediaType,
        d.Bus,
        "",
        "",
        d.SizeBytes,
        null,
        null,
        null,
        null,
        null,
        UniqueId: d.DevicePath);

    private sealed class DirectLinuxBlockDevice(
        FileStream stream, long sizeBytes, int sectorBytes, bool? seekPenalty, IReadOnlyList<DiskPartitionInfo> partitions) : IDiskBlockDevice
    {
        private byte[] _buf = [];
        public long SizeBytes => sizeBytes;
        public int SectorBytes => sectorBytes;
        public bool? IncursSeekPenalty => seekPenalty;
        public IReadOnlyList<DiskPartitionInfo> Partitions => partitions;

        public int Read(long offset, int length)
        {
            if (_buf.Length < length) _buf = new byte[length];
            try
            {
                stream.Seek(offset, SeekOrigin.Begin);
                var remaining = length;
                var total = 0;
                while (remaining > 0)
                {
                    var n = stream.Read(_buf, total, remaining);
                    if (n <= 0) break;
                    total += n;
                    remaining -= n;
                }
                return total > 0 ? 0 : 23; // 23 = CRC/data error
            }
            catch (IOException) { return 23; }
            catch (UnauthorizedAccessException) { return 5; }
        }

        public void Dispose() => stream.Dispose();
    }

    private sealed class AgentDdBlockDevice(
        SystemCommandRunner commands, string devicePath, long sizeBytes, int sectorBytes, bool? seekPenalty, IReadOnlyList<DiskPartitionInfo> partitions) : IDiskBlockDevice
    {
        public long SizeBytes => sizeBytes;
        public int SectorBytes => sectorBytes;
        public bool? IncursSeekPenalty => seekPenalty;
        public IReadOnlyList<DiskPartitionInfo> Partitions => partitions;

        public int Read(long offset, int length)
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                var pr = commands.RunAdminToolAsync(
                    "dd",
                    [
                        $"if={devicePath}",
                        "of=/dev/null",
                        $"bs={length.ToString(CultureInfo.InvariantCulture)}",
                        "count=1",
                        $"skip={offset.ToString(CultureInfo.InvariantCulture)}",
                        "iflag=skip_bytes",
                    ],
                    cts.Token).GetAwaiter().GetResult();
                if (pr is null || SystemCommandRunner.AgentFailure(pr) is not null)
                    return 5;
                if (pr.ExitCode != 0)
                    return pr.StdErr.Contains("Permission denied", StringComparison.OrdinalIgnoreCase) ? 5 : 23;
                return 0;
            }
            catch
            {
                return 23;
            }
        }

        public void Dispose() { }
    }
}
