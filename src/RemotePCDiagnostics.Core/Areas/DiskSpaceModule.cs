using System.Globalization;
using System.Runtime.InteropServices;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Storage;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>Capacity (total, used, free) of one storage volume. <see cref="Removable"/> is a USB stick or memory card.</summary>
public sealed record DriveCapacityInfo(
    string DriveName,
    string VolumeLabel,
    string DriveFormat,
    long TotalBytes,
    long FreeBytes,
    bool Removable = false)
{
    /// <summary>A volume is low on space when it has less than this share of its capacity free and less than <see cref="LowFreeBytes"/>.</summary>
    public const double LowFreePercent = 10.0;
    /// <summary>Both limits must be passed: 5% free of a 4 TB drive is still 200 GB, which is no problem.</summary>
    public const long LowFreeBytes = 20L * 1024 * 1024 * 1024;

    public long UsedBytes => Math.Max(0, TotalBytes - FreeBytes);
    public double UsedPercent => TotalBytes > 0 ? (double)UsedBytes / TotalBytes * 100.0 : 0.0;
    public double FreePercent => TotalBytes > 0 ? (double)FreeBytes / TotalBytes * 100.0 : 0.0;

    /// <summary>The volume as people say it: "C:".</summary>
    public string Letter => DriveName.Length > 1 ? DriveName.TrimEnd('\\', '/') : DriveName; // C:\ is C:, and Linux's root stays /

    /// <summary>Nearly full. Never a removable volume: a full USB stick or camera card is normal.</summary>
    public bool IsLowOnSpace => !Removable && TotalBytes > 0 && FreePercent < LowFreePercent && FreeBytes < LowFreeBytes;

    /// <summary>"C: is nearly full (12 GB free of 238 GB)".</summary>
    public string NearlyFullText => $"{Letter} is nearly full ({HardwareInventory.FormatBytes(FreeBytes)} free of {HardwareInventory.FormatBytes(TotalBytes)})";
}

/// <summary>Reads volume capacity from Windows (<see cref="DriveInfo"/>): quick, no scan and no administrator rights.</summary>
public static class DriveVolumes
{
    private static readonly HashSet<string> NonLocalLinuxFormats = new(StringComparer.OrdinalIgnoreCase)
    {
        "squashfs", "tmpfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2", "overlay", "autofs",
        "devpts", "mqueue", "hugetlbfs", "pstore", "securityfs", "debugfs", "tracefs", "fusectl",
        "configfs", "efivarfs", "ramfs", "nsfs", "rpc_pipefs", "binfmt_misc", "bpf", "bpf_fs",
    };

    private static readonly string[] SkippedLinuxMountPrefixes =
    [
        "/snap", "/boot", "/proc", "/sys", "/dev", "/run", "/var/snap", "/var/lib/docker", "/var/lib/containers", "/etc", "/usr"
    ];

    /// <summary>
    /// True when a Linux mount point represents a real user-facing local or removable volume rather than a snap,
    /// kernel pseudo-filesystem, or container overlay.
    /// </summary>
    public static bool IsRealLinuxMount(string root, string format)
    {
        if (string.IsNullOrWhiteSpace(root)) return false;
        if (NonLocalLinuxFormats.Contains(format)) return false;
        if (root == "/") return true;
        if (root.StartsWith("/run/media/", StringComparison.Ordinal)) return true;
        foreach (var skip in SkippedLinuxMountPrefixes)
        {
            if (root.Equals(skip, StringComparison.Ordinal) || root.StartsWith(skip + "/", StringComparison.Ordinal))
                return false;
        }
        return true;
    }

    /// <summary>One volume's capacity, or null when it isn't ready or can't be read. Never throws.</summary>
    public static DriveCapacityInfo? TryRead(DriveInfo drive, ILogger? log = null)
    {
        try
        {
            if (!drive.IsReady) return null;
            if (!OperatingSystem.IsWindows() && (!IsRealLinuxMount(drive.Name, drive.DriveFormat) || drive.TotalSize <= 0))
                return null;
            return new DriveCapacityInfo(
                drive.Name,
                string.IsNullOrWhiteSpace(drive.VolumeLabel) ? drive.Name : drive.VolumeLabel,
                drive.DriveFormat,
                drive.TotalSize,
                drive.TotalFreeSpace,
                Removable: drive.DriveType == DriveType.Removable);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            log.Warn($"Volume {drive.Name}: capacity not read: {ex.Message}");
            return null;
        }
    }

    /// <summary>Every fixed and removable volume that is ready. Network and optical drives are never touched: asking a
    /// disconnected network drive whether it is ready can take many seconds. One unreadable volume doesn't hide the others.</summary>
    public static IReadOnlyList<DriveCapacityInfo> ReadLocal(ILogger? log = null)
    {
        DriveInfo[] all;
        try { all = DriveInfo.GetDrives(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            log.Warn($"Volume list not read: {ex.Message}");
            return [];
        }
        var list = new List<DriveCapacityInfo>();
        foreach (var d in all)
        {
            if (d.DriveType is not (DriveType.Fixed or DriveType.Removable)) continue;
            if (TryRead(d, log) is { } volume) list.Add(volume);
        }
        return list;
    }
}

/// <summary>One large file found during disk space analysis.</summary>
public sealed record LargeFileInfo(
    string Name,
    string FullPath,
    long SizeBytes,
    DateTime LastModifiedUtc,
    string Category,
    bool IsCloudOnly = false,
    long DiskSizeBytes = -1)
{
    public long ActualDiskBytes => DiskSizeBytes >= 0 ? DiskSizeBytes : (IsCloudOnly ? 0L : SizeBytes);
    public string StorageState => IsCloudOnly ? "Cloud-only" : "Local";

    public static string Classify(string extension) => extension.ToLowerInvariant() switch
    {
        ".mp4" or ".mkv" or ".avi" or ".mov" or ".wmv" or ".flv" or ".webm" => "Video",
        ".iso" or ".img" or ".vhd" or ".vhdx" or ".vmdk" or ".qcow2" => "Disc / VM Image",
        ".zip" or ".7z" or ".rar" or ".tar" or ".gz" or ".bz2" or ".xz" or ".bak" => "Archive / Backup",
        ".dmp" or ".sys" => "Crash dump / System",
        ".exe" or ".msi" or ".cab" or ".msix" or ".appx" => "Installer",
        ".pst" or ".ost" or ".db" or ".sqlite" or ".mdf" or ".ldf" => "Database / Mail",
        _ => "Other file",
    };
}

/// <summary>One folder ranked by its total size on disk.</summary>
public sealed record FolderSpaceInfo(
    string Name,
    string FullPath,
    long TotalSizeBytes,
    int FileCount,
    long LogicalSizeBytes = -1)
{
    public long TotalLogicalBytes => LogicalSizeBytes >= 0 ? LogicalSizeBytes : TotalSizeBytes;
}

/// <summary>
/// Scans storage drives to show where disk space went: surfaces the top largest files (>= 100 MB by default)
/// and largest top-level / user folders.
/// </summary>
public sealed class DiskSpaceModule(
    ILogger? log = null,
    string? targetRoot = null,
    long minFileSizeBytes = 100L * 1024 * 1024,
    LargeFileIgnoreStore? ignoreStore = null,
    ILargeFileScanSource? source = null,
    Func<IReadOnlyList<DriveCapacityInfo>>? volumes = null)
    : CancellableAreaModuleBase(log), ISelectableInstanceModule
{
    public const string ModuleName = ModuleSlugs.DiskSpace;
    public const int MaxLargeFiles = 50;
    public const int MaxFolders = 20;

    private readonly LargeFileIgnoreStore _ignoreStore = ignoreStore ?? LargeFileIgnoreStore.Default;
    private readonly ILargeFileScanSource _source = source ?? new LocalLargeFileScanSource(log);
    private readonly object _resultsGate = new();
    private readonly Dictionary<string, DiagnosticResult> _resultsByRoot = new(StringComparer.OrdinalIgnoreCase);
    private string? _selectedRoot;
    private string? _lastScannedRoot;

    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.DiskSpace;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Large files & folders");
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Failure.DiskSpace");

    public long MinFileSizeBytes => minFileSizeBytes;
    /// <summary>The volume the next scan walks. The system drive, unless a test or the drive picker chose another.</summary>
    public string RootPath => _selectedRoot ?? targetRoot ?? SystemRoot;

    /// <summary>Chooses the volume the next large-files scan walks. Null or blank returns to the default (the system drive, or the root a test set).</summary>
    public void SelectRoot(string? root) => _selectedRoot = string.IsNullOrWhiteSpace(root) ? null : root;

    /// <summary>Fixed volumes the picker can offer. Removable volumes are left out: a full USB stick is not what this scan is for.</summary>
    public IReadOnlyList<DriveCapacityInfo> VolumeChoices() => (volumes ?? (() => FixedVolumes(Logger)))();

    /// <summary>Every fixed volume that is ready, in drive-letter order.</summary>
    public static IReadOnlyList<DriveCapacityInfo> FixedVolumes(ILogger? log = null) =>
        DriveVolumes.ReadLocal(log).Where(v => !v.Removable).OrderBy(v => v.DriveName, StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>The latest cached scan result for <paramref name="root"/>, or null if that volume hasn't been scanned in this session.</summary>
    public DiagnosticResult? ResultForRoot(string root)
    {
        var key = NormalizeRoot(root);
        lock (_resultsGate) return _resultsByRoot.GetValueOrDefault(key);
    }

    int ISelectableInstanceModule.SelectableInstanceCount => VolumeChoices().Count;

    DiagnosticResult ISelectableInstanceModule.ResultForSelectedInstance(string? selectedKey, DiagnosticResult storeResult)
    {
        var root = string.IsNullOrWhiteSpace(selectedKey) ? RootPath : selectedKey;
        if (ResultForRoot(root) is { } cached) return cached;
        if (storeResult.Status != DiagnosticStatus.NotRun
            && _lastScannedRoot is not null
            && string.Equals(NormalizeRoot(root), NormalizeRoot(_lastScannedRoot), StringComparison.OrdinalIgnoreCase))
            return storeResult;
        return DiagnosticResult.NotRun(Name);
    }

    private static string NormalizeRoot(string root)
    {
        var trimmed = root.Trim();
        return trimmed.Length > 1 ? trimmed.TrimEnd('\\', '/') : trimmed;
    }

    protected override async Task<AreaReport> CollectCancellableAsync(IProgress<string>? progress, CancellationToken scanCt, CancellationToken callerCt)
    {
        var root = RootPath;
        try
        {
            var report = await BackgroundIoWork.RunAsync("RPCD large-files scan", () => Scan(root, minFileSizeBytes, progress, scanCt), scanCt).ConfigureAwait(false);
            var result = new DiagnosticResult<AreaReport>(Name, report.Status, report.Summary, DateTimeOffset.Now, report) { Cancelled = report.Cancelled };
            lock (_resultsGate)
            {
                _lastScannedRoot = root;
                _resultsByRoot[NormalizeRoot(root)] = result;
            }
            return report;
        }
        // Cancel() stops only this scan's token, so the base class would log the exception as a failed collection (Critical).
        catch (OperationCanceledException) when (scanCt.IsCancellationRequested && !callerCt.IsCancellationRequested)
        {
            return AreaReport.ScanCancelled();
        }
    }

    public AreaReport Scan(string root, long minSizeBytes, IProgress<string>? progress, CancellationToken ct)
    {
        var scan = _source.Scan(root, minSizeBytes, _ignoreStore.GetIgnoredPaths(), progress, ct);
        if (scan.Error is not null)
            return AreaReport.Failed(scan.Error);
        progress.ReportStep(3, 3, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Disk.Compile"));
        return BuildReport(scan.Root, minSizeBytes, scan.Files, scan.Folders, scan.Drives);
    }

    /// <summary>
    /// Walks <paramref name="root"/> on this computer: the largest files (at least <paramref name="minSizeBytes"/>, not ignored, not system
    /// files) and the largest folders, plus the volume it is on. <see cref="LocalLargeFileScanSource"/> is the only caller.
    /// </summary>
    internal static LargeFileScan ScanFileSystem(string root, long minSizeBytes, IReadOnlySet<string> ignoredPaths, IProgress<string>? progress,
        ILogger? logger, CancellationToken ct)
    {
        if (!Directory.Exists(root))
            return LargeFileScan.Failed(root, $"Target drive or folder '{root}' does not exist.");

        progress.ReportStep(1, 3, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Disk.Folders", root));

        var largeFiles = new List<LargeFileInfo>();
        var folderSizes = new Dictionary<string, (long DiskBytes, int Files, long LogicalBytes)>(StringComparer.OrdinalIgnoreCase);
        var windowsDir = GetWindowsDirectory();
        var drives = GetDrivesForScan(root, logger);
        var branchRoots = CollectBranchRoots(root, ct);

        TraverseDirectories(root, minSizeBytes, windowsDir, ignoredPaths, branchRoots, largeFiles, folderSizes, progress, ct);

        // Sort and pick top large files (primary: space on disk, secondary: logical size)
        var topFiles = largeFiles
            .OrderByDescending(f => f.ActualDiskBytes)
            .ThenByDescending(f => f.SizeBytes)
            .Take(MaxLargeFiles)
            .ToList();

        // Sort and pick top folders by actual disk space
        var topFolders = folderSizes
            .Select(kv => new FolderSpaceInfo(
                Path.GetFileName(kv.Key) is { Length: > 0 } n ? n : kv.Key,
                kv.Key,
                kv.Value.DiskBytes,
                kv.Value.Files,
                kv.Value.LogicalBytes))
            .OrderByDescending(f => f.TotalSizeBytes)
            .Take(MaxFolders)
            .ToList();

        return new LargeFileScan(root, topFiles, topFolders, drives);
    }

    private static HashSet<string> CollectBranchRoots(string root, CancellationToken ct)
    {
        // Gather candidate top-level branches to measure (e.g. C:\Users, C:\Program Files, C:\Windows, C:\Users\<user>\*)
        var branchRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var dir in Directory.EnumerateDirectories(root))
            {
                ct.ThrowIfCancellationRequested();
                if (StorageCleanupEngine.IsReparsePoint(dir) || IsSystemDirectory(dir)) continue;
                branchRoots.Add(dir);

                if (string.Equals(Path.GetFileName(dir), "Users", StringComparison.OrdinalIgnoreCase))
                    AddUserBranchRoots(dir, branchRoots, ct);
            }
        }
        catch { /* root enumeration error */ }
        return branchRoots;
    }

    private static void AddUserBranchRoots(string usersDir, HashSet<string> branchRoots, CancellationToken ct)
    {
        string[] userSubFolders = ["Downloads", "Documents", "Videos", "Music", "Pictures", "Desktop", "OneDrive"];
        try
        {
            foreach (var userDir in Directory.EnumerateDirectories(usersDir))
            {
                ct.ThrowIfCancellationRequested();
                if (StorageCleanupEngine.IsReparsePoint(userDir)) continue;
                branchRoots.Add(userDir);
                foreach (var sub in userSubFolders)
                {
                    var subPath = Path.Combine(userDir, sub);
                    if (Directory.Exists(subPath) && !StorageCleanupEngine.IsReparsePoint(subPath))
                        branchRoots.Add(subPath);
                }
            }
        }
        catch { /* skip inaccessible user folders */ }
    }

    private static void TraverseDirectories(
        string root,
        long minSizeBytes,
        string? windowsDir,
        IReadOnlySet<string> ignoredPaths,
        HashSet<string> branchRoots,
        List<LargeFileInfo> largeFiles,
        Dictionary<string, (long DiskBytes, int Files, long LogicalBytes)> folderSizes,
        IProgress<string>? progress,
        CancellationToken ct)
    {
        var pendingDirs = new Stack<string>();
        pendingDirs.Push(root);

        int scannedFolders = 0;
        long lastReportTicks = Environment.TickCount64;

        while (pendingDirs.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var currentDir = pendingDirs.Pop();

            scannedFolders++;
            if ((scannedFolders & 63) == 0) Thread.Yield();
            ReportScanProgress(currentDir, largeFiles.Count, ref lastReportTicks, progress);

            var matchingBranches = FindMatchingBranches(currentDir, branchRoots);
            if (!ScanDirectoryFiles(currentDir, minSizeBytes, windowsDir, ignoredPaths, matchingBranches, largeFiles, folderSizes, ct))
                continue;

            EnqueueSubdirectories(currentDir, pendingDirs, ct);
        }
    }

    private static void ReportScanProgress(string currentDir, int largeFileCount, ref long lastReportTicks, IProgress<string>? progress)
    {
        var now = Environment.TickCount64;
        // Throttle progress updates to at most once per 500ms to prevent flooding the Blazor UI dispatcher
        if (now - lastReportTicks >= 500)
        {
            lastReportTicks = now;
            progress?.ReportStep(2, 3, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Disk.Files", Path.GetFileName(currentDir), largeFileCount));
        }
    }

    private static List<string>? FindMatchingBranches(string currentDir, HashSet<string> branchRoots)
    {
        List<string>? matching = null;
        foreach (var branch in branchRoots)
        {
            if (currentDir.StartsWith(branch, StringComparison.OrdinalIgnoreCase))
            {
                matching ??= [];
                matching.Add(branch);
            }
        }
        return matching;
    }

    private static bool ScanDirectoryFiles(
        string currentDir,
        long minSizeBytes,
        string? windowsDir,
        IReadOnlySet<string> ignoredPaths,
        List<string>? matchingBranches,
        List<LargeFileInfo> largeFiles,
        Dictionary<string, (long DiskBytes, int Files, long LogicalBytes)> folderSizes,
        CancellationToken ct)
    {
        try
        {
            var dirInfo = new DirectoryInfo(currentDir);
            foreach (var file in dirInfo.EnumerateFiles())
            {
                ct.ThrowIfCancellationRequested();
                ProcessScannedFile(file, minSizeBytes, windowsDir, ignoredPaths, matchingBranches, largeFiles, folderSizes);
            }
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PathTooLongException)
        {
            // Inaccessible folder; continue with remaining folders
            return false;
        }
    }

    private static void ProcessScannedFile(
        FileInfo file,
        long minSizeBytes,
        string? windowsDir,
        IReadOnlySet<string> ignoredPaths,
        List<string>? matchingBranches,
        List<LargeFileInfo> largeFiles,
        Dictionary<string, (long DiskBytes, int Files, long LogicalBytes)> folderSizes)
    {
        try
        {
            long len = file.Length;
            bool isCloud = IsCloudOnlyFile(file);
            long diskBytes = GetDiskSpaceUsed(file, isCloud);

            if (matchingBranches is not null)
            {
                foreach (var branch in matchingBranches)
                {
                    var current = folderSizes.GetValueOrDefault(branch);
                    folderSizes[branch] = (current.DiskBytes + diskBytes, current.Files + 1, current.LogicalBytes + len);
                }
            }

            if (QualifiesAsLargeFile(file, isCloud, diskBytes, minSizeBytes, windowsDir, ignoredPaths))
            {
                largeFiles.Add(new LargeFileInfo(
                    file.Name,
                    file.FullName,
                    len,
                    file.LastWriteTimeUtc,
                    LargeFileInfo.Classify(file.Extension),
                    IsCloudOnly: isCloud,
                    DiskSizeBytes: diskBytes));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private static bool QualifiesAsLargeFile(
        FileInfo file, bool isCloud, long diskBytes, long minSizeBytes, string? windowsDir, IReadOnlySet<string> ignoredPaths) =>
        !isCloud
        && diskBytes >= minSizeBytes
        && !IsSystemFile(file, windowsDir)
        && !IsIgnoredLargeFileExtension(file.Extension)
        && !ignoredPaths.Contains(file.FullName);

    private static void EnqueueSubdirectories(string currentDir, Stack<string> pendingDirs, CancellationToken ct)
    {
        try
        {
            foreach (var subDir in Directory.EnumerateDirectories(currentDir))
            {
                ct.ThrowIfCancellationRequested();
                if (StorageCleanupEngine.IsReparsePoint(subDir) || IsSystemDirectory(subDir)) continue;
                pendingDirs.Push(subDir);
            }
        }
        catch { }
    }

    public static string? GetWindowsDirectory()
    {
        var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(win))
        {
            var sys = Environment.SystemDirectory;
            if (!string.IsNullOrWhiteSpace(sys))
            {
                win = Path.GetDirectoryName(sys);
            }
        }
        return string.IsNullOrWhiteSpace(win) ? null : win;
    }

    public static bool IsSystemDirectory(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        if (!OperatingSystem.IsWindows())
        {
            var trimmed = path.TrimEnd('/');
            if (trimmed is "/proc" or "/sys" or "/dev" or "/run" or "/snap")
                return true;
        }
        var lastSlash = Math.Max(path.LastIndexOf('\\'), path.LastIndexOf('/'));
        var name = lastSlash >= 0 ? path[(lastSlash + 1)..] : path;
        return string.Equals(name, "System Volume Information", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(name, "$Recycle.Bin", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(name, "$Windows.~BT", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(name, "$WinREAgent", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsSystemFile(FileInfo file, string? windowsDir = null)
    {
        try
        {
            if ((file.Attributes & FileAttributes.System) != 0)
                return true;
        }
        catch { }

        return IsSystemFilePath(file.FullName, file.Extension, windowsDir);
    }

    /// <summary>
    /// A file that belongs to an installed program (Program Files) or to Windows' own data (ProgramData\Microsoft, such as Defender's
    /// definitions). It is listed, because it takes the space, but never offered for deletion: the program is uninstalled instead.
    /// </summary>
    public static bool IsProgramFilePath(string fullPath)
    {
        var path = fullPath.Replace('/', '\\');
        if (path.Length < 4 || path[1] != ':' || path[2] != '\\') return false;
        var belowDrive = path[3..];
        return belowDrive.StartsWith("Program Files\\", StringComparison.OrdinalIgnoreCase)
            || belowDrive.StartsWith("Program Files (x86)\\", StringComparison.OrdinalIgnoreCase)
            || belowDrive.StartsWith("ProgramData\\Microsoft\\", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsSystemFilePath(string fullPath, string? extension = null, string? windowsDir = null)
    {
        if (string.IsNullOrWhiteSpace(fullPath)) return false;

        extension ??= Path.GetExtension(fullPath);
        if (string.Equals(extension, ".sys", StringComparison.OrdinalIgnoreCase))
            return true;

        if (!string.IsNullOrEmpty(windowsDir))
        {
            var normalizedWin = windowsDir.Replace('/', '\\').TrimEnd('\\');
            var normalizedPath = fullPath.Replace('/', '\\');
            if (normalizedPath.StartsWith(normalizedWin + "\\", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(normalizedPath, normalizedWin, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        // A previous Windows installation is removed only as a whole, by Windows' own Disk Cleanup (Storage.PreviousWindowsCleanup).
        if (IsInPreviousWindows(fullPath))
            return true;

        if (fullPath.Contains("System Volume Information", StringComparison.OrdinalIgnoreCase) ||
            fullPath.Contains("$Recycle.Bin", StringComparison.OrdinalIgnoreCase) ||
            fullPath.Contains("$Windows.~BT", StringComparison.OrdinalIgnoreCase) ||
            fullPath.Contains("$WinREAgent", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var lastSlash = Math.Max(fullPath.LastIndexOf('\\'), fullPath.LastIndexOf('/'));
        var fileName = lastSlash >= 0 ? fullPath[(lastSlash + 1)..] : fullPath;
        return string.Equals(fileName, "pagefile.sys", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(fileName, "hiberfil.sys", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(fileName, "swapfile.sys", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(fileName, "dumpstack.log.tmp", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(fileName, "dumpstack.log", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(fileName, "bootmgr", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Extensions excluded from Top Large Files by default (e.g. <c>.vhdx</c> virtual disks used by Dev Drives,
    /// WSL2, Docker Desktop, and Hyper-V). They still count toward folder totals.
    /// </summary>
    public static bool IsIgnoredLargeFileExtension(string? extension) =>
        string.Equals(extension, ".vhdx", StringComparison.OrdinalIgnoreCase);

    public const long AttributeOffline = 0x1000L;
    public const long AttributeRecallOnOpen = 0x00040000L;
    public const long AttributeRecallOnDataAccess = 0x00400000L;

    public static bool IsCloudOnlyFile(FileInfo file)
    {
        try
        {
            var attrs = (long)file.Attributes;
            if (IsCloudOnlyAttributes(attrs))
                return true;
        }
        catch { }

        return IsCloudOnlyPath(file.FullName);
    }

    public static bool IsCloudOnlyAttributes(long attributes)
    {
        const long mask = AttributeOffline | AttributeRecallOnOpen | AttributeRecallOnDataAccess;
        return (attributes & mask) != 0;
    }

    public static bool IsCloudOnlyPath(string fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath)) return false;
        return fullPath.Contains("Phone Link", StringComparison.OrdinalIgnoreCase) ||
               fullPath.Contains("Your Phone", StringComparison.OrdinalIgnoreCase) ||
               fullPath.Contains("CrossDevice", StringComparison.OrdinalIgnoreCase);
    }

    public static long GetDiskSpaceUsed(FileInfo file, bool isCloudOnly)
    {
        if (isCloudOnly) return 0L;

        if (OperatingSystem.IsWindows())
        {
            try
            {
                var attrs = file.Attributes;
                if ((attrs & (FileAttributes.Compressed | FileAttributes.SparseFile)) != 0)
                {
                    uint high;
                    uint low = GetCompressedFileSizeW(file.FullName, out high);
                    if (low != 0xFFFFFFFF || Marshal.GetLastWin32Error() == 0)
                    {
                        return ((long)high << 32) | low;
                    }
                }
            }
            catch { }
        }

        return file.Length;
    }

    [DllImport("kernel32.dll", EntryPoint = "GetCompressedFileSizeW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetCompressedFileSizeW(string lpFileName, out uint lpFileSizeHigh);

    /// <summary>The system drive's root ("C:\\" on Windows, "/" on Unix): what a scan covers unless told otherwise.</summary>
    public static string SystemRoot =>
        OperatingSystem.IsWindows()
            ? (Path.GetPathRoot(Environment.SystemDirectory) is { Length: > 0 } root ? root : "C:\\")
            : "/";

    /// <summary>The volume <paramref name="root"/> is on; when that can't be read, every fixed volume.</summary>
    public static IReadOnlyList<DriveCapacityInfo> GetDrivesForScan(string root, ILogger? log = null)
    {
        try
        {
            var pathRoot = Path.GetPathRoot(root);
            if (!string.IsNullOrEmpty(pathRoot) && DriveVolumes.TryRead(new DriveInfo(pathRoot), log) is { } volume)
                return [volume];
        }
        catch (ArgumentException ex) { log.Warn($"Volume of '{root}' not read: {ex.Message}"); }

        return DriveVolumes.ReadLocal(log).Where(v => !v.Removable).ToList();
    }

    /// <summary>Where a Windows upgrade keeps the previous installation: <c>Windows.old</c> at the root of a drive.</summary>
    public const string PreviousWindowsFolder = "Windows.old";

    /// <summary>The previous Windows installation's folder itself (<c>C:\Windows.old</c>).</summary>
    public static bool IsPreviousWindowsFolder(string? path) =>
        TopFolderOnDrive(path, out var rest) is { } top && top.Length == rest.TrimEnd('\\').Length
        && string.Equals(top, PreviousWindowsFolder, StringComparison.OrdinalIgnoreCase);

    /// <summary>That folder or anything inside it.</summary>
    public static bool IsInPreviousWindows(string? path) =>
        string.Equals(TopFolderOnDrive(path, out _), PreviousWindowsFolder, StringComparison.OrdinalIgnoreCase);

    /// <summary>The first folder after the drive root ("Windows.old" for <c>C:\Windows.old\Users</c>); null without a drive letter.</summary>
    private static string? TopFolderOnDrive(string? path, out string rest)
    {
        rest = "";
        if (path is not { Length: > 3 } || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] is not ('\\' or '/')) return null;
        rest = path[3..].Replace('/', '\\');
        var slash = rest.IndexOf('\\');
        return slash < 0 ? rest : rest[..slash];
    }

    /// <summary>What the Largest Folders row of Windows.old says about removing it.</summary>
    public const string PreviousWindowsNote =
        "This is the previous Windows installation, kept after a Windows upgrade so you can go back. Remove it with \"Previous Windows installation (Windows.old)\" "
        + "under \"Caches and leftovers you can delete\" on the Drive health & free space page: that runs Windows' own Disk Cleanup through the Agent. "
        + "Don't delete its files by hand. Windows also removes it by itself about 10 days after the upgrade.";

    /// <summary>Id of the "Drive Capacity" card in this module's report.</summary>
    public const string CapacityCardId = "drives";

    /// <summary>The "Drive Capacity" card: one row per volume, a warning on each that is nearly full
    /// (<see cref="DriveCapacityInfo.IsLowOnSpace"/>), and the byte totals as numbers on the card.</summary>
    public static AreaCard BuildDriveCapacityCard(IReadOnlyList<DriveCapacityInfo> drives, string cardId = CapacityCardId)
    {
        string[] driveCols = ["Drive", "Total", "Used", "Free", "% Used", "Format"];
        var driveRows = drives.Select(d => new AreaRow(
            d.IsLowOnSpace ? AreaLevel.Warning : AreaLevel.Neutral,
            [d.DriveName, HardwareInventory.FormatBytes(d.TotalBytes), HardwareInventory.FormatBytes(d.UsedBytes), HardwareInventory.FormatBytes(d.FreeBytes), $"{d.UsedPercent:0.#}%", d.DriveFormat],
            SortKeys: [d.DriveName, d.TotalBytes.ToString("D19"), d.UsedBytes.ToString("D19"), d.FreeBytes.ToString("D19"), d.UsedPercent.ToString("F2"), d.DriveFormat],
            Detail: $"{d.DriveName} ({d.VolumeLabel})\nTotal capacity: {HardwareInventory.FormatBytes(d.TotalBytes)} ({d.TotalBytes:N0} bytes)\nUsed space: {HardwareInventory.FormatBytes(d.UsedBytes)} ({d.UsedBytes:N0} bytes, {d.UsedPercent:0.#}%)\nFree space: {HardwareInventory.FormatBytes(d.FreeBytes)} ({d.FreeBytes:N0} bytes)\nFile system: {d.DriveFormat}",
            FilePath: d.DriveName)).ToList();

        var low = drives.Where(d => d.IsLowOnSpace).ToList();
        long total = drives.Sum(d => d.TotalBytes), free = drives.Sum(d => d.FreeBytes), used = drives.Sum(d => d.UsedBytes);
        var headline = drives.Count == 1
            ? $"{drives[0].DriveName} {HardwareInventory.FormatBytes(free)} free of {HardwareInventory.FormatBytes(total)}"
            : $"{HardwareInventory.FormatBytes(free)} free across {drives.Count} drives";
        var meta = string.Join(" · ", new[]
        {
            low.Count > 0 ? "Nearly full: " + string.Join(", ", low.Select(d => d.Letter)) : null,
            drives.Count == 1 ? $"{drives[0].UsedPercent:0.#}% used" : $"{HardwareInventory.FormatBytes(total)} total capacity",
            drives.Count == 1 ? $"{drives[0].DriveFormat} file system" : null,
        }.Where(x => x is not null));

        return new AreaCard(
            cardId,
            "Drive Capacity",
            low.Count > 0 ? AreaLevel.Warning : AreaLevel.Neutral,
            headline,
            meta,
            driveCols,
            driveRows,
            EmptyText: "No drive capacity information available.")
        {
            TotalBytes = total, FreeBytes = free, UsedBytes = used,
        };
    }

    public static AreaReport BuildReport(
        string root,
        long minSizeBytes,
        IReadOnlyList<LargeFileInfo> files,
        IReadOnlyList<FolderSpaceInfo> folders,
        IReadOnlyList<DriveCapacityInfo>? drives = null)
    {
        drives ??= GetDrivesForScan(root);
        var cards = new List<AreaCard>();

        // Card 1: Drive Capacity
        if (drives.Count > 0)
        {
            cards.Add(BuildDriveCapacityCard(drives));
        }

        // Card 2: Largest Folders
        string[] folderCols = ["Folder", "Size", "Items", "Path"];
        var folderRows = folders.Select(f =>
        {
            var previousWindows = IsPreviousWindowsFolder(f.FullPath);
            var detail = f.TotalLogicalBytes > f.TotalSizeBytes
                ? $"{f.FullPath}: {HardwareInventory.FormatBytes(f.TotalSizeBytes)} on disk ({HardwareInventory.FormatBytes(f.TotalLogicalBytes)} total including cloud-only) across {f.FileCount:N0} files"
                : $"{f.FullPath}: {HardwareInventory.FormatBytes(f.TotalSizeBytes)} across {f.FileCount:N0} files";
            return new AreaRow(
                previousWindows ? AreaLevel.Warning : AreaLevel.Neutral,
                [f.Name, HardwareInventory.FormatBytes(f.TotalSizeBytes), f.FileCount.ToString("N0", CultureInfo.InvariantCulture), f.FullPath],
                SortKeys: [f.Name, f.TotalSizeBytes.ToString("D19"), f.FileCount.ToString("D10"), f.FullPath],
                Detail: previousWindows ? detail + "\n" + PreviousWindowsNote : detail,
                FilePath: f.FullPath);
        }).ToList();
        var oldWindows = folders.FirstOrDefault(f => IsPreviousWindowsFolder(f.FullPath));
        var folderMeta = folders.Count > 0 ? $"Top folder: {folders[0].Name} ({HardwareInventory.FormatBytes(folders[0].TotalSizeBytes)} on disk)" : "";
        if (oldWindows is not null)
            folderMeta += $" · Previous Windows installation: {HardwareInventory.FormatBytes(oldWindows.TotalSizeBytes)} you can remove with Windows' own cleanup";

        cards.Add(new AreaCard(
            "folders",
            "Largest Folders",
            oldWindows is not null ? AreaLevel.Warning : AreaLevel.Neutral,
            folders.Count > 0 ? $"{folders.Count} largest directories on {root}" : "No large folders found",
            folderMeta,
            folderCols,
            folderRows,
            EmptyText: "No folder details available."));

        // Card 3: Top Large Files (local files occupying space on disk)
        var localFiles = files.Where(f => !f.IsCloudOnly).ToList();
        var totalLargeFilesDiskBytes = localFiles.Sum(f => f.ActualDiskBytes);
        string[] fileCols = ["File", "Size", "Type", "Modified", "Folder"];
        var fileRows = localFiles.Select(f => new AreaRow(
            AreaLevel.Neutral,
            [
                f.Name,
                HardwareInventory.FormatBytes(f.ActualDiskBytes),
                f.Category,
                f.LastModifiedUtc.ToString("yyyy-MM-dd"),
                Path.GetDirectoryName(f.FullPath) ?? ""
            ],
            SortKeys: [f.Name, f.ActualDiskBytes.ToString("D19"), f.Category, f.LastModifiedUtc.ToString("s"), f.FullPath],
            Detail: $"{f.FullPath}\nSize on disk: {HardwareInventory.FormatBytes(f.ActualDiskBytes)} ({f.ActualDiskBytes:N0} bytes)\nApparent size: {HardwareInventory.FormatBytes(f.SizeBytes)} ({f.SizeBytes:N0} bytes)\nType: {f.Category}\nModified: {f.LastModifiedUtc:yyyy-MM-dd HH:mm:ss} UTC",
            Actions: IsProgramFilePath(f.FullPath) ? [] : [new AreaAction(RemediationKind.DeleteLargeFile, "Delete", f.FullPath, f.Name)],
            FilePath: f.FullPath)).ToList();

        cards.Add(new AreaCard(
            "files",
            "Top Large Files",
            AreaLevel.Neutral,
            localFiles.Count > 0 ? $"{localFiles.Count} files >= {HardwareInventory.FormatBytes(minSizeBytes)} (total {HardwareInventory.FormatBytes(totalLargeFilesDiskBytes)} on disk)" : $"No files >= {HardwareInventory.FormatBytes(minSizeBytes)} found",
            localFiles.Count > 0 ? $"Largest: {localFiles[0].Name} ({HardwareInventory.FormatBytes(localFiles[0].ActualDiskBytes)})" : "",
            fileCols,
            fileRows,
            EmptyText: $"No files larger than {HardwareInventory.FormatBytes(minSizeBytes)} were found."));

        string drivePart = drives.Count > 0
            ? $"{drives[0].DriveName} ({HardwareInventory.FormatBytes(drives[0].UsedBytes)} used of {HardwareInventory.FormatBytes(drives[0].TotalBytes)}, {HardwareInventory.FormatBytes(drives[0].FreeBytes)} free) · "
            : "";

        string summary = localFiles.Count > 0
            ? $"{drivePart}Found {localFiles.Count} large files on {root} totaling {HardwareInventory.FormatBytes(totalLargeFilesDiskBytes)}"
            : $"{drivePart}Scan complete on {root} · No files >= {HardwareInventory.FormatBytes(minSizeBytes)}";

        var metrics = new List<KeyMetric>();
        foreach (var d in drives.Where(d => d.TotalBytes > 0 && double.IsFinite(d.FreePercent) && d.FreePercent >= 0))
        {
            var id = drives.Count == 1 ? "disk.free" : InstanceKeys.From(d.DriveName) + ".disk.free";
            var label = drives.Count == 1 ? "Free space" : $"{d.Letter} free space";
            metrics.Add(new(id, label, Math.Round(d.FreePercent, 1), "%", MetricTrend.HigherIsBetter));
        }
        return new AreaReport(cards, summary, DiagnosticStatus.Ok) { KeyMetrics = metrics.Count > 0 ? metrics : null };
    }
}
