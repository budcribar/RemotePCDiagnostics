namespace RemotePCDiagnostics.Core.Areas;

/// <summary>
/// What Large files &amp; folders found under <see cref="Root"/>: the largest files and folders (already ranked and cut to the report's
/// size) and the volume. <see cref="Error"/> says why there is nothing (no such folder, or not in a recording).
/// </summary>
public sealed record LargeFileScan(
    string Root,
    IReadOnlyList<LargeFileInfo> Files,
    IReadOnlyList<FolderSpaceInfo> Folders,
    IReadOnlyList<DriveCapacityInfo> Drives,
    string? Error = null)
{
    public static LargeFileScan Failed(string root, string error) => new(root, [], [], [], error);
}

/// <summary>
/// Where Large files &amp; folders gets its scan (docs/record-replay.md): this computer's file system (<see cref="LocalLargeFileScanSource"/>),
/// or a recording of a real PC's scan (replay, and a simulated PC).
/// </summary>
public interface ILargeFileScanSource
{
    LargeFileScan Scan(string root, long minSizeBytes, IReadOnlySet<string> ignoredPaths, IProgress<string>? progress, CancellationToken ct);
}

/// <summary>Walks this computer's folders (<see cref="DiskSpaceModule.ScanFileSystem"/>).</summary>
public sealed class LocalLargeFileScanSource(ILogger? log = null) : ILargeFileScanSource
{
    public LargeFileScan Scan(string root, long minSizeBytes, IReadOnlySet<string> ignoredPaths, IProgress<string>? progress, CancellationToken ct) =>
        DiskSpaceModule.ScanFileSystem(root, minSizeBytes, ignoredPaths, progress, log, ct);
}

/// <summary>
/// The files Large files &amp; folders offers to delete: whether one is still there, its size on disk, and sending it to the Recycle Bin.
/// This computer's files (<see cref="LocalLargeFileStore"/>), or a simulated PC's recorded ones (<c>SimulatedLargeFiles</c>).
/// </summary>
public interface ILargeFileStore
{
    bool Exists(string path);
    /// <summary>Space the file takes on disk; 0 when it can't be read.</summary>
    long DiskBytes(string path);
    bool SendToRecycleBin(string path, out string? error);
}

/// <summary>This computer's files; deletes go to the Windows Recycle Bin (<see cref="WindowsRecycleBinDeleter"/> unless told otherwise).</summary>
public sealed class LocalLargeFileStore(IRecycleBinDeleter? recycleBin = null) : ILargeFileStore
{
    public bool Exists(string path) => File.Exists(path);

    public long DiskBytes(string path)
    {
        try { return DiskSpaceModule.GetDiskSpaceUsed(new FileInfo(path), isCloudOnly: false); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return 0; }
    }

    public bool SendToRecycleBin(string path, out string? error) =>
        (recycleBin ?? new WindowsRecycleBinDeleter()).SendToRecycleBin(path, out error);
}
