using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using RemotePCDiagnostics.Core.Storage;

namespace RemotePCDiagnostics.Core.Stress;

/// <summary>A local drive that can be tested. Batch runs restrict to internal drives (<see cref="IsExternal"/> false);
/// individual runs on the Stress tests page can select external drives too.</summary>
public sealed record TestDrive(string Root, string Label, long FreeBytes, long TotalBytes, bool IsSystem, bool IsExternal = false)
{
    public string DisplayName
    {
        get
        {
            var trimmed = Root.TrimEnd('\\', '/');
            var rootText = trimmed.Length > 0 ? trimmed : Root;
            var baseName = string.IsNullOrWhiteSpace(Label) ? rootText : $"{Label} ({rootText})";
            return IsExternal ? $"{baseName} [External]" : baseName;
        }
    }
}

/// <summary>
/// File-system access for the disk speed test. Implementations must only ever touch files inside the dedicated
/// test folder whose names match <see cref="DiskSpeedTest.TempFilePattern"/>; no other file is opened, read or deleted.
/// </summary>
public interface IDiskTestFileSystem
{
    IReadOnlyList<TestDrive> GetFixedDrives();
    IReadOnlyList<TestDrive> GetTestableDrives(bool includeExternal = false) => GetFixedDrives();
    /// <summary>The dedicated folder (used only by this test) that holds the temporary test file on <paramref name="drive"/>.</summary>
    string GetTestFolder(TestDrive drive);
    long GetFreeBytes(string driveRoot);
    void CreateDirectory(string path);
    IEnumerable<string> FindFiles(string directory, string searchPattern);
    bool FileExists(string path);
    void DeleteFile(string path);
    void DeleteDirectoryIfEmpty(string path);
    /// <summary>Opens (creating) the test file for unbuffered, write-through random access.</summary>
    Stream OpenTestFile(string path, long length);
}

/// <summary>Real file system: <see cref="FileOptions.WriteThrough"/> plus Windows FILE_FLAG_NO_BUFFERING with sector-aligned buffers.</summary>
[Simulation.SimulationAllowed("read-only storage bus type query (IOCTL_STORAGE_QUERY_PROPERTY) to detect external drives; a simulated PC replaces IDiskTestFileSystem")]
public sealed class PhysicalDiskTestFileSystem(ILogger? log = null) : IDiskTestFileSystem
{
    private const FileOptions NoBuffering = (FileOptions)0x20000000;

    private static readonly HashSet<string> NonLocalLinuxFormats = new(StringComparer.OrdinalIgnoreCase)
    {
        "squashfs", "tmpfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2", "overlay", "autofs",
        "devpts", "mqueue", "hugetlbfs", "pstore", "securityfs", "debugfs", "tracefs", "fusectl",
        "configfs", "efivarfs", "ramfs", "nsfs", "rpc_pipefs", "binfmt_misc", "bpf", "bpf_fs",
    };

    private static bool IsTestableLinuxMount(string root, string format)
    {
        if (NonLocalLinuxFormats.Contains(format)) return false;
        if (root == "/") return true;
        if (root.StartsWith("/run/media/", StringComparison.Ordinal)) return true;
        foreach (var skip in new[] { "/snap", "/boot", "/proc", "/sys", "/dev", "/run", "/var/snap", "/var/lib/docker", "/var/lib/containers", "/etc", "/usr" })
            if (root.Equals(skip, StringComparison.Ordinal) || root.StartsWith(skip + "/", StringComparison.Ordinal))
                return false;
        return true;
    }

    public IReadOnlyList<TestDrive> GetFixedDrives() => GetTestableDrives(includeExternal: false);

    public IReadOnlyList<TestDrive> GetTestableDrives(bool includeExternal = false)
    {
        var sys = OperatingSystem.IsWindows() ? (Path.GetPathRoot(Environment.SystemDirectory) ?? "") : "/";
        var linuxExternalMounts = OperatingSystem.IsLinux() ? ReadLinuxExternalMounts() : null;
        var list = new List<TestDrive>();
        foreach (var d in DriveInfo.GetDrives())
        {
            try
            {
                if (!d.IsReady) continue;
                if (d.DriveType != DriveType.Fixed && !(includeExternal && d.DriveType == DriveType.Removable)) continue;
                var root = d.RootDirectory.FullName;
                if (!OperatingSystem.IsWindows() && !IsTestableLinuxMount(root, d.DriveFormat)) continue;
                if (d.TotalSize <= 0) continue;
                var isSystem = string.Equals(root, sys, StringComparison.OrdinalIgnoreCase);
                var isExternal = !isSystem && (d.DriveType == DriveType.Removable
                    || (OperatingSystem.IsWindows() && IsWindowsVolumeExternal(root))
                    || (linuxExternalMounts is not null && linuxExternalMounts.Contains(root)));
                if (isExternal && !includeExternal) continue;
                var label = OperatingSystem.IsWindows() ? d.VolumeLabel : (root == "/" ? "System" : Path.GetFileName(root.TrimEnd('/')));
                list.Add(new TestDrive(root, label, d.AvailableFreeSpace, d.TotalSize, isSystem, isExternal));
            }
            catch (Exception ex) { log.Info($"Disk speed: skipping drive {d.Name}: {ex.Message}"); }
        }
        return list.OrderByDescending(d => d.IsSystem).ThenBy(d => d.IsExternal).ThenBy(d => d.Root).ToList();
    }

    private static readonly string[] WinBusNames =
    [
        "Unknown", "Scsi", "Atapi", "Ata", "1394", "Ssa", "Fibre", "Usb", "Raid", "iScsi", "Sas", "Sata", "Sd", "Mmc", "Virtual",
        "FileBackedVirtual", "Spaces", "Nvme", "Scm", "Ufs",
    ];

    private static bool IsWindowsVolumeExternal(string root)
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            var vol = @"\\.\" + root.TrimEnd('\\');
            using var h = CreateFileW(vol, 0 /* metadata query needs no read/write access */, 3 /* FILE_SHARE_READ|WRITE */, IntPtr.Zero, 3 /* OPEN_EXISTING */, 0, IntPtr.Zero);
            if (h.IsInvalid) return false;
            var buf = new byte[512];
            if (!DeviceIoControl(h, 0x002D1400 /* IOCTL_STORAGE_QUERY_PROPERTY */, buf, 12, buf, buf.Length, out var got, IntPtr.Zero) || got < 32)
                return false;
            var busCode = BinaryPrimitives.ReadInt32LittleEndian(buf.AsSpan(28));
            var bus = busCode >= 0 && busCode < WinBusNames.Length ? WinBusNames[busCode] : null;
            return StorageBus.IsExternal(bus);
        }
        catch { return false; }
    }

    private static HashSet<string> ReadLinuxExternalMounts()
    {
        var ext = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            if (!File.Exists("/proc/mounts")) return ext;
            foreach (var line in File.ReadLines("/proc/mounts"))
            {
                var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2 || !parts[0].StartsWith("/dev/", StringComparison.Ordinal)) continue;
                var devName = Path.GetFileName(parts[0]);
                var mount = parts[1].Replace("\\040", " ", StringComparison.Ordinal);
                var baseDev = TrimLinuxPartitionSuffix(devName);
                var sysBlock = Path.Combine("/sys/block", baseDev);
                if (!Directory.Exists(sysBlock)) continue;
                var remPath = Path.Combine(sysBlock, "removable");
                var isRem = File.Exists(remPath) && File.ReadAllText(remPath).Trim() == "1";
                var linkTarget = Directory.ResolveLinkTarget(sysBlock, returnFinalTarget: true)?.FullName ?? "";
                var isUsbOrMmc = linkTarget.Contains("/usb", StringComparison.OrdinalIgnoreCase)
                    || linkTarget.Contains("/mmc", StringComparison.OrdinalIgnoreCase)
                    || baseDev.StartsWith("mmcblk", StringComparison.Ordinal);
                if (isRem || isUsbOrMmc) ext.Add(mount);
            }
        }
        catch { }
        return ext;
    }

    private static string TrimLinuxPartitionSuffix(string dev)
    {
        if ((dev.StartsWith("nvme", StringComparison.Ordinal) || dev.StartsWith("mmcblk", StringComparison.Ordinal))
            && dev.LastIndexOf('p') is var p and > 4 && dev[(p + 1)..].All(char.IsAsciiDigit))
            return dev[..p];
        var end = dev.Length;
        while (end > 1 && char.IsAsciiDigit(dev[end - 1])) end--;
        return dev[..end];
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle hDevice, uint dwIoControlCode, byte[] lpInBuffer, int nInBufferSize, byte[] lpOutBuffer, int nOutBufferSize, out int lpBytesReturned, IntPtr lpOverlapped);

    public const string FolderName = "RemotePCDiagnostics.SpeedTest";

    /// <summary>System drive: under the user's LocalApplicationData folder; other drives: a dedicated folder at the drive root.</summary>
    public string GetTestFolder(TestDrive drive)
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (OperatingSystem.IsLinux())
            return LinuxTestFolder(drive.Root, localAppData, DriveInfo.GetDrives().Select(d => d.RootDirectory.FullName).ToList());
        if (!string.IsNullOrWhiteSpace(localAppData)
            && (drive.IsSystem || string.Equals(Path.GetPathRoot(localAppData), drive.Root, StringComparison.OrdinalIgnoreCase)))
            return Path.Combine(localAppData, "RemotePCDiagnostics", FolderName);
        if (!OperatingSystem.IsWindows() && drive.Root == "/")
            return Path.Combine(Path.GetTempPath(), FolderName);
        return Path.Combine(drive.Root, FolderName);
    }

    /// <summary>
    /// The test folder on a Linux mount: under the user's data folder (<c>~/.local/share</c>) when that folder is on this mount (Linux puts
    /// /home on its own partition as often as not, so "the system drive" isn't enough); else <c>/var/tmp</c> for the root mount (on the
    /// disk, unlike <c>/tmp</c>, which is often in memory, and every user may write there); else a folder at the mount's root.
    /// </summary>
    public static string LinuxTestFolder(string mountRoot, string localAppData, IReadOnlyList<string> mountRoots)
    {
        if (!string.IsNullOrWhiteSpace(localAppData) && MountOf(localAppData, mountRoots) == mountRoot)
            return Path.Combine(localAppData, "RemotePCDiagnostics", FolderName);
        return mountRoot == "/" ? Path.Combine("/var/tmp", FolderName) : Path.Combine(mountRoot, FolderName);
    }

    /// <summary>The mount a path is on: the longest mount root it starts with ("/" when no other fits).</summary>
    public static string MountOf(string path, IEnumerable<string> mountRoots) =>
        mountRoots.Where(r => r == "/" || path == r.TrimEnd('/') || path.StartsWith(r.TrimEnd('/') + "/", StringComparison.Ordinal))
            .OrderByDescending(r => r.Length).FirstOrDefault() ?? "/";

    public long GetFreeBytes(string driveRoot) => new DriveInfo(driveRoot).AvailableFreeSpace;
    public void CreateDirectory(string path) => Directory.CreateDirectory(path);
    public IEnumerable<string> FindFiles(string directory, string searchPattern) =>
        Directory.Exists(directory) ? Directory.EnumerateFiles(directory, searchPattern, SearchOption.TopDirectoryOnly).ToList() : [];
    public bool FileExists(string path) => File.Exists(path);
    public void DeleteFile(string path) => File.Delete(path);
    public void DeleteDirectoryIfEmpty(string path)
    {
        if (Directory.Exists(path) && !Directory.EnumerateFileSystemEntries(path).Any()) Directory.Delete(path);
    }

    public Stream OpenTestFile(string path, long length)
    {
        FileStream Open(FileOptions o) => new(path, new FileStreamOptions
        {
            Mode = FileMode.Create, Access = FileAccess.ReadWrite, Share = FileShare.None, BufferSize = 0, Options = o, PreallocationSize = length,
        });
        if (OperatingSystem.IsWindows())
        {
            try { return Open(FileOptions.WriteThrough | NoBuffering); }
            catch (Exception ex) { log.Warn($"Disk speed: unbuffered open failed ({ex.Message}); using write-through only"); }
        }
        else if (OperatingSystem.IsLinux())
        {
            // Without O_DIRECT, reads come back from the page cache at memory speed rather than from the disk.
            try { return LinuxDirectIo.Open(path, length); }
            catch (Exception ex) { log.Warn($"Disk speed: unbuffered (O_DIRECT) open failed ({ex.Message}); using write-through only, so reads may come from memory"); }
        }
        return Open(FileOptions.WriteThrough);
    }
}

/// <summary>Pinned buffer whose start is aligned to <paramref name="alignment"/> (required for unbuffered I/O).</summary>
public sealed class AlignedBuffer
{
    private readonly byte[] _array;
    private readonly int _offset;
    public int Length { get; }

    public AlignedBuffer(int length, int alignment = 4096)
    {
        Length = length;
        _array = GC.AllocateArray<byte>(length + alignment, pinned: true);
        var addr = (long)Marshal.UnsafeAddrOfPinnedArrayElement(_array, 0);
        _offset = (int)((alignment - addr % alignment) % alignment);
    }

    public Span<byte> Span => _array.AsSpan(_offset, Length);
    public Span<byte> Slice(int length) => _array.AsSpan(_offset, length);
}

/// <summary>
/// Opens a file with Linux's O_DIRECT, the counterpart of Windows' FILE_FLAG_NO_BUFFERING, which .NET's FileOptions can't ask for:
/// reads and writes go to the disk, not the page cache, so they need sector-aligned buffers and offsets (the test's are). O_DIRECT's
/// value differs by CPU, so only x64 and Arm64 are supported; elsewhere the open throws and the caller falls back.
/// </summary>
[Simulation.SimulationAllowed("opens only the disk speed test's own file for unbuffered reads and writes; a simulated PC replaces the disk test file system, so it never runs there")]
internal static class LinuxDirectIo
{
    private const int ReadWrite = 0x2, Create = 0x40, Truncate = 0x200, Sync = 0x101000, CloseOnExec = 0x80000, OwnerReadWrite = 0x180;

    public static FileStream Open(string path, long length)
    {
        var direct = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 => 0x4000,
            Architecture.Arm64 => 0x10000,
            var other => throw new PlatformNotSupportedException($"O_DIRECT isn't known on {other}"),
        };
        var fd = open(path, ReadWrite | Create | Truncate | Sync | CloseOnExec | direct, OwnerReadWrite);
        if (fd < 0) throw new IOException($"open failed (errno {Marshal.GetLastPInvokeError()})");
        var handle = new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, ownsHandle: true);
        try
        {
            var stream = new FileStream(handle, FileAccess.ReadWrite, bufferSize: 0);
            // Reserve the blocks now, as Windows' preallocation does, so reads hit real blocks rather than holes.
            if (length > 0 && posix_fallocate(fd, 0, length) != 0) stream.SetLength(length);
            return stream;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int open([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags, int mode);

    [DllImport("libc")]
    private static extern int posix_fallocate(int fd, long offset, long length);
}
