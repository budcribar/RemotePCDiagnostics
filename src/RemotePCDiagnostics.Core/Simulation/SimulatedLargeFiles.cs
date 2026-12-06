using System.Text.Json;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Core.Simulation;

/// <summary>
/// Large files &amp; folders on a simulated PC: the recorded scan of the real PC (<see cref="Recording.RecordingReplay.LargeFiles"/>), and
/// deletes that only take the file off that list. What was deleted is kept in the simulated PC's folder, so it stays gone after a restart:
/// its size leaves the folders that held it and is added to the drive's free space. Nothing is read from or deleted on this computer.
/// </summary>
public sealed class SimulatedLargeFiles(ILargeFileScanSource recorded, string stateFolder) : ILargeFileScanSource, ILargeFileStore
{
    public const string DeletedFile = "deleted-large-files.json";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly object _gate = new();

    private string DeletedPath => Path.Combine(stateFolder, DeletedFile);

    public LargeFileScan Scan(string root, long minSizeBytes, IReadOnlySet<string> ignoredPaths, IProgress<string>? progress, CancellationToken ct)
    {
        var scan = recorded.Scan(root, minSizeBytes, ignoredPaths, progress, ct);
        if (scan.Error is not null) return scan;
        var deleted = Deleted();
        if (deleted.Count == 0) return scan;

        var drive = DriveOf(scan.Root);
        var freed = deleted.Sum(d => d.Bytes);
        return scan with
        {
            Files = [.. scan.Files.Where(f => !deleted.Any(d => SamePath(d.Path, f.FullPath)))],
            Folders = [.. scan.Folders
                .Select(f => deleted.Where(d => IsUnder(d.Path, f.FullPath)).ToList() is { Count: > 0 } inside
                    ? f with
                    {
                        TotalSizeBytes = Math.Max(0, f.TotalSizeBytes - inside.Sum(d => d.Bytes)),
                        FileCount = Math.Max(0, f.FileCount - inside.Count),
                        LogicalSizeBytes = f.LogicalSizeBytes < 0 ? f.LogicalSizeBytes : Math.Max(0, f.LogicalSizeBytes - inside.Sum(d => d.LogicalBytes)),
                    }
                    : f)
                .OrderByDescending(f => f.TotalSizeBytes)],
            Drives = [.. scan.Drives.Select(d => SamePath(DriveOf(d.DriveName), drive)
                ? d with { FreeBytes = Math.Min(d.TotalBytes, d.FreeBytes + freed) }
                : d)],
        };
    }

    public bool Exists(string path) => Find(path) is not null;

    public long DiskBytes(string path) => Find(path)?.ActualDiskBytes ?? 0;

    public bool SendToRecycleBin(string path, out string? error)
    {
        if (Find(path) is not { } file)
        {
            error = "The file isn't on this simulated PC.";
            return false;
        }
        lock (_gate)
        {
            var deleted = Deleted();
            deleted.Add(new DeletedLargeFile(file.FullPath, file.ActualDiskBytes, file.SizeBytes));
            Directory.CreateDirectory(stateFolder);
            File.WriteAllText(DeletedPath, JsonSerializer.Serialize(deleted, Json));
        }
        error = null;
        return true;
    }

    /// <summary>A recorded file (every size, nothing ignored) that hasn't been deleted yet.</summary>
    private LargeFileInfo? Find(string path)
    {
        var scan = recorded.Scan("", 0, new HashSet<string>(), null, CancellationToken.None);
        if (scan.Error is not null) return null;
        var deleted = Deleted();
        return scan.Files.FirstOrDefault(f => SamePath(f.FullPath, path) && !deleted.Any(d => SamePath(d.Path, f.FullPath)));
    }

    private List<DeletedLargeFile> Deleted()
    {
        lock (_gate)
        {
            try
            {
                return File.Exists(DeletedPath) ? JsonSerializer.Deserialize<List<DeletedLargeFile>>(File.ReadAllText(DeletedPath), Json) ?? [] : [];
            }
            catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException) { return []; }
        }
    }

    // The recording holds Windows paths, whatever this computer is: compare them the Windows way.
    private static string Normal(string path) => path.Replace('/', '\\').TrimEnd('\\');
    private static bool SamePath(string a, string b) => string.Equals(Normal(a), Normal(b), StringComparison.OrdinalIgnoreCase);
    private static bool IsUnder(string file, string folder) =>
        Normal(file).StartsWith(Normal(folder) + "\\", StringComparison.OrdinalIgnoreCase);
    private static string DriveOf(string path) => path.Length >= 2 && path[1] == ':' ? path[..2] : Normal(path);

    private sealed record DeletedLargeFile(string Path, long Bytes, long LogicalBytes);
}
