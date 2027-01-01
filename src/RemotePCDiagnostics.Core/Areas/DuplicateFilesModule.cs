using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Storage;

namespace RemotePCDiagnostics.Core.Areas;

public interface IRecycleBinDeleter
{
    bool SendToRecycleBin(string path, out string? error);
}

/// <summary>
/// Requests sending files to the Windows Recycle Bin using the Shell32 SHFileOperation API with FOF_ALLOWUNDO.
/// Note that Recycle Bin storage is requested where supported by the volume; unbuffered drives, network shares,
/// or volumes configured to bypass the Recycle Bin may delete files permanently.
/// </summary>
public sealed class WindowsRecycleBinDeleter : IRecycleBinDeleter
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SHFILEOPSTRUCT
    {
        public IntPtr hwnd;
        public uint wFunc;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pFrom;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string? pTo;
        public ushort fFlags;
        [MarshalAs(UnmanagedType.Bool)]
        public bool fAnyOperationsAborted;
        public IntPtr hNameMappings;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string? lpszProgressTitle;
    }

    private const uint FO_DELETE = 0x0003;
    private const ushort FOF_ALLOWUNDO = 0x0040;
    private const ushort FOF_NOCONFIRMATION = 0x0010;
    private const ushort FOF_SILENT = 0x0004;

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int SHFileOperation(ref SHFILEOPSTRUCT fileOp);

    public bool SendToRecycleBin(string path, out string? error)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            error = Localization.CoreText.L("Area.Duplicates.WindowsOnlyRecycleBin");
            return false;
        }

        try
        {
            if (!File.Exists(path))
            {
                error = "File does not exist.";
                return false;
            }

            // pFrom must be double-null terminated
            var op = new SHFILEOPSTRUCT
            {
                wFunc = FO_DELETE,
                pFrom = path + "\0\0",
                fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT,
            };

            int ret = SHFileOperation(ref op);
            if (ret != 0 || op.fAnyOperationsAborted)
            {
                error = $"SHFileOperation failed with code {ret}";
                return false;
            }

            error = null;
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }
}

/// <summary>A set of confirmed duplicate files sharing identical content.</summary>
public sealed record DuplicateGroup(string HashHex, long SizeBytes, IReadOnlyList<string> FilePaths)
{
    public long WastedBytes => SizeBytes * (FilePaths.Count - 1);
}

/// <summary>
/// Scans folders for duplicate files by matching exact file size, confirming with a cryptographic hash,
/// and allowing deletions that request moving files to the Recycle Bin where supported.
/// </summary>
public sealed class DuplicateFilesModule(
    ILogger? log = null,
    IRecycleBinDeleter? recycleBin = null,
    IReadOnlyList<string>? searchRoots = null,
    long minFileSizeBytes = 1024L * 1024)
    : CancellableAreaModuleBase(log)
{
    public const string ModuleName = ModuleSlugs.DuplicateFiles;
    public const int PrefixBytesToRead = 4096;

    private readonly IRecycleBinDeleter _recycleBin = recycleBin ?? new WindowsRecycleBinDeleter();

    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.DuplicateFiles;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Duplicate files");
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Failure.DuplicateFiles");

    public long MinFileSizeBytes => minFileSizeBytes;

    public IReadOnlyList<string> SearchRoots => searchRoots ?? DefaultRoots();

    public static IReadOnlyList<string> DefaultRoots()
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrWhiteSpace(userProfile) || !Directory.Exists(userProfile))
            return [Directory.GetCurrentDirectory()];

        var list = new List<string>();
        foreach (var sub in new[] { "Downloads", "Documents", "Pictures", "Videos", "Music", "Desktop" })
        {
            var p = Path.Combine(userProfile, sub);
            if (Directory.Exists(p)) list.Add(p);
        }
        return list.Count > 0 ? list : [userProfile];
    }

    protected override async Task<AreaReport> CollectCancellableAsync(IProgress<string>? progress, CancellationToken scanCt, CancellationToken callerCt)
    {
        try
        {
            return await BackgroundIoWork.RunAsync("RPCD duplicate-files scan", () => Scan(SearchRoots, minFileSizeBytes, progress, scanCt), scanCt).ConfigureAwait(false);
        }
        // Cancel() stops only this scan's token, so the base class would log the exception as a failed collection (Critical).
        catch (OperationCanceledException) when (scanCt.IsCancellationRequested && !callerCt.IsCancellationRequested)
        {
            return AreaReport.ScanCancelled();
        }
    }

    public AreaReport Scan(IReadOnlyList<string> roots, long minSizeBytes, IProgress<string>? progress, CancellationToken ct)
    {
        progress.ReportStep(1, 4, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Duplicate.Gather"));
        var sizeCandidates = GroupFilesBySize(roots, minSizeBytes, ct);

        progress.ReportStep(2, 4, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Duplicate.Headers", sizeCandidates.Sum(kv => kv.Value.Count)));
        var prefixCandidates = GroupByPrefixHash(sizeCandidates, ct);

        progress.ReportStep(3, 4, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Duplicate.Hashes", prefixCandidates.Sum(kv => kv.Value.Count)));
        var confirmedDuplicates = ConfirmFullHashDuplicates(prefixCandidates, ct);

        progress.ReportStep(4, 4, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Duplicate.Finish"));
        return BuildReport(confirmedDuplicates.OrderByDescending(g => g.WastedBytes).ToList(), minSizeBytes);
    }

    private static List<KeyValuePair<long, List<string>>> GroupFilesBySize(IReadOnlyList<string> roots, long minSizeBytes, CancellationToken ct)
    {
        var bySize = new Dictionary<long, List<string>>();
        foreach (var root in roots)
        {
            ct.ThrowIfCancellationRequested();
            if (Directory.Exists(root))
                CollectSizeCandidatesForRoot(root, minSizeBytes, bySize, ct);
        }
        return bySize.Where(kv => kv.Value.Count >= 2).ToList();
    }

    private static void CollectSizeCandidatesForRoot(string root, long minSizeBytes, Dictionary<long, List<string>> bySize, CancellationToken ct)
    {
        var pendingDirs = new Stack<string>();
        pendingDirs.Push(root);
        while (pendingDirs.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var currentDir = pendingDirs.Pop();
            if (!AddDirectoryFilesBySize(currentDir, minSizeBytes, bySize, ct))
                continue;
            EnqueueSubdirectories(currentDir, pendingDirs, ct);
        }
    }

    private static bool AddDirectoryFilesBySize(string currentDir, long minSizeBytes, Dictionary<long, List<string>> bySize, CancellationToken ct)
    {
        try
        {
            foreach (var file in new DirectoryInfo(currentDir).EnumerateFiles())
            {
                ct.ThrowIfCancellationRequested();
                TryAddFileBySize(file, minSizeBytes, bySize);
            }
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PathTooLongException)
        {
            return false;
        }
    }

    private static void TryAddFileBySize(FileInfo file, long minSizeBytes, Dictionary<long, List<string>> bySize)
    {
        try
        {
            long len = file.Length;
            if (len < minSizeBytes) return;
            if (!bySize.TryGetValue(len, out var list))
                bySize[len] = list = [];
            list.Add(file.FullName);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private static void EnqueueSubdirectories(string currentDir, Stack<string> pendingDirs, CancellationToken ct)
    {
        try
        {
            foreach (var subDir in Directory.EnumerateDirectories(currentDir))
            {
                ct.ThrowIfCancellationRequested();
                if (!StorageCleanupEngine.IsReparsePoint(subDir))
                    pendingDirs.Push(subDir);
            }
        }
        catch { }
    }

    private static List<KeyValuePair<string, List<string>>> GroupByPrefixHash(
        List<KeyValuePair<long, List<string>>> sizeCandidates, CancellationToken ct)
    {
        var byPrefix = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (size, fileList) in sizeCandidates)
        {
            ct.ThrowIfCancellationRequested();
            AddPrefixHashes(size, fileList, byPrefix, ct);
        }
        return byPrefix.Where(kv => kv.Value.Count >= 2).ToList();
    }

    private static void AddPrefixHashes(long size, List<string> fileList, Dictionary<string, List<string>> byPrefix, CancellationToken ct)
    {
        foreach (var filePath in fileList)
        {
            ct.ThrowIfCancellationRequested();
            string? prefixHash = ComputePrefixHash(filePath, ct);
            if (prefixHash is null) continue;

            string key = $"{size}:{prefixHash}";
            if (!byPrefix.TryGetValue(key, out var list))
                byPrefix[key] = list = [];
            list.Add(filePath);
        }
    }

    private static List<DuplicateGroup> ConfirmFullHashDuplicates(
        List<KeyValuePair<string, List<string>>> prefixCandidates, CancellationToken ct)
    {
        var confirmedDuplicates = new List<DuplicateGroup>();
        var byFullHash = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

        foreach (var (prefixKey, fileList) in prefixCandidates)
        {
            ct.ThrowIfCancellationRequested();
            long size = long.Parse(prefixKey.Split(':')[0], CultureInfo.InvariantCulture);
            byFullHash.Clear();
            AddFullHashes(fileList, byFullHash, ct);
            foreach (var (hash, matchingFiles) in byFullHash)
            {
                if (matchingFiles.Count >= 2)
                    confirmedDuplicates.Add(new DuplicateGroup(hash, size, matchingFiles));
            }
        }
        return confirmedDuplicates;
    }

    private static void AddFullHashes(List<string> fileList, Dictionary<string, List<string>> byFullHash, CancellationToken ct)
    {
        foreach (var filePath in fileList)
        {
            ct.ThrowIfCancellationRequested();
            string? fullHash = ComputeFullHash(filePath, ct);
            if (fullHash is null) continue;
            if (!byFullHash.TryGetValue(fullHash, out var list))
                byFullHash[fullHash] = list = [];
            list.Add(filePath);
        }
    }

    public sealed record DuplicateDeletionSet(string Keep, IReadOnlyList<string> Delete);

    private static readonly JsonSerializerOptions DeletionJson = new(JsonSerializerDefaults.Web);
    private static readonly object ScanMemoryGate = new();
    private static readonly Dictionary<string, Dictionary<string, DuplicateDeletionSet>> ScanMemory = new(StringComparer.OrdinalIgnoreCase);
    private static readonly Queue<string> ScanMemoryOrder = new();
    private const int MaxRememberedScans = 32;

    public static string SerializeDeletionSets(IReadOnlyList<DuplicateDeletionSet> sets) =>
        JsonSerializer.Serialize(sets, DeletionJson);

    /// <summary>
    /// The sets named by an action target. A full JSON document still works. A scan id, or scan id plus hash, names sets
    /// remembered by <see cref="BuildReport"/> so the exported target stays a short id instead of a path list that gets cut off.
    /// </summary>
    public static bool TryParseDeletionSets(string? target, out IReadOnlyList<DuplicateDeletionSet> sets)
    {
        sets = [];
        if (string.IsNullOrWhiteSpace(target)) return false;
        if (TryResolveRemembered(target.Trim(), out sets))
            return true;
        try
        {
            var parsed = JsonSerializer.Deserialize<List<DuplicateDeletionSet>>(target, DeletionJson);
            if (parsed is null || parsed.Count == 0) return false;
            var valid = parsed
                .Where(s => !string.IsNullOrWhiteSpace(s.Keep) && s.Delete is { Count: > 0 })
                .Select(s => new DuplicateDeletionSet(s.Keep, s.Delete.Where(p => !string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.OrdinalIgnoreCase).ToList()))
                .Where(s => s.Delete.Count > 0)
                .ToList();
            if (valid.Count == 0) return false;
            sets = valid;
            return true;
        }
        catch (JsonException) { return false; }
    }

    private static bool TryResolveRemembered(string target, out IReadOnlyList<DuplicateDeletionSet> sets)
    {
        sets = [];
        var colon = target.IndexOf(':');
        var scanId = colon < 0 ? target : target[..colon];
        var hash = colon < 0 ? null : target[(colon + 1)..];
        if (scanId.Length != 32 || !scanId.All(Uri.IsHexDigit)) return false;
        if (hash is { Length: > 0 } && (hash.Length != 64 || !hash.All(Uri.IsHexDigit))) return false;
        lock (ScanMemoryGate)
        {
            if (!ScanMemory.TryGetValue(scanId, out var found)) return false;
            if (hash is null)
            {
                sets = found.Values.ToList();
                return sets.Count > 0;
            }
            if (!found.TryGetValue(hash, out var one)) return false;
            sets = [one];
            return true;
        }
    }

    private static void RememberScan(string scanId, IReadOnlyList<(string Hash, DuplicateDeletionSet Set)> sets)
    {
        lock (ScanMemoryGate)
        {
            ScanMemory[scanId] = sets.ToDictionary(s => s.Hash, s => s.Set, StringComparer.OrdinalIgnoreCase);
            ScanMemoryOrder.Enqueue(scanId);
            while (ScanMemoryOrder.Count > MaxRememberedScans && ScanMemoryOrder.TryDequeue(out var old))
                ScanMemory.Remove(old);
        }
    }

    public static AreaReport BuildReport(IReadOnlyList<DuplicateGroup> groups, long minSizeBytes)
    {
        var cards = new List<AreaCard>();
        long totalWastedBytes = groups.Sum(g => g.WastedBytes);
        int totalDuplicateFiles = groups.Sum(g => g.FilePaths.Count - 1);

        string[] cols = ["File Name", "Size", "Copies", "Wasted Space", "Locations"];
        var scanId = Guid.NewGuid().ToString("N");
        var remembered = new List<(string Hash, DuplicateDeletionSet Set)>();
        var rows = groups.Select(g =>
        {
            var ordered = g.FilePaths
                .OrderBy(FileLastWriteUtcSafe)
                .ThenBy(p => p.Length)
                .ThenBy(p => p, StringComparer.OrdinalIgnoreCase)
                .ToList();
            string fileName = Path.GetFileName(ordered[0]);
            var dirs = ordered.Select(p => Path.GetDirectoryName(p) ?? p).ToList();
            string filePathsSummary = dirs.Distinct(StringComparer.OrdinalIgnoreCase).Count() < ordered.Count
                ? string.Join("; ", ordered)
                : string.Join("; ", dirs);
            string detail = $"Duplicate set for '{fileName}' ({HardwareInventory.FormatBytes(g.SizeBytes)}):\n" +
                            string.Join("\n", ordered.Select((p, idx) => $"  [{(idx == 0 ? "1 · keep" : (idx + 1).ToString(CultureInfo.InvariantCulture))}] {p} (Last modified: {FileLastWriteSafe(p)})"));

            var deletionSet = new DuplicateDeletionSet(ordered[0], ordered.Skip(1).ToList());
            remembered.Add((g.HashHex, deletionSet));
            int extraCount = ordered.Count - 1;
            string buttonText = extraCount == 1 ? "Delete extra copy" : $"Delete {extraCount} extra copies";
            // The hash is the row key. The target is the scan id plus that hash, not the path JSON, so export
            // cannot cut a path list in half.
            AreaAction deleteAction = new(
                RemediationKind.DeleteDuplicateFiles,
                buttonText,
                scanId + ":" + g.HashHex,
                $"{fileName} ({HardwareInventory.FormatBytes(g.WastedBytes)})");

            return new AreaRow(
                AreaLevel.Neutral,
                [fileName, HardwareInventory.FormatBytes(g.SizeBytes), ordered.Count.ToString(CultureInfo.InvariantCulture), HardwareInventory.FormatBytes(g.WastedBytes), filePathsSummary],
                SortKeys: [fileName, g.SizeBytes.ToString("D19"), ordered.Count.ToString("D5"), g.WastedBytes.ToString("D19"), filePathsSummary],
                Key: g.HashHex,
                Actions: [deleteAction],
                Detail: detail);
        }).ToList();

        if (remembered.Count > 0)
            RememberScan(scanId, remembered);

        string headline = groups.Count > 0
            ? $"{groups.Count} sets of identical files found ({HardwareInventory.FormatBytes(totalWastedBytes)} reclaimable)"
            : "No duplicate files found";

        IReadOnlyList<AreaAction>? cardActions = groups.Count > 1
            ? [new(RemediationKind.DeleteDuplicateFiles,
                $"Delete all {totalDuplicateFiles} extra copies",
                scanId,
                $"{totalDuplicateFiles} extra copies ({HardwareInventory.FormatBytes(totalWastedBytes)})")]
            : null;

        cards.Add(new AreaCard(
            "duplicates",
            "Duplicate File Sets",
            groups.Count > 0 ? AreaLevel.Neutral : AreaLevel.Ok,
            headline,
            groups.Count > 0 ? Localization.CoreText.L("Area.Duplicates.RecycleBinMeta") : $"Files >= {HardwareInventory.FormatBytes(minSizeBytes)} checked.",
            cols,
            rows,
            EmptyText: Localization.CoreText.L("Area.Duplicates.NoneFoundLargerThan", HardwareInventory.FormatBytes(minSizeBytes)),
            Actions: cardActions));

        string summary = groups.Count > 0
            ? Localization.CoreText.L("Area.Duplicates.FoundSummary", groups.Count, totalDuplicateFiles, HardwareInventory.FormatBytes(totalWastedBytes))
            : "No duplicate files found";

        return new AreaReport(cards, summary, DiagnosticStatus.Ok);
    }

    /// <summary>Moves each extra copy in <paramref name="sets"/> to the Recycle Bin after re-verifying SHA-256 against its kept copy.</summary>
    public (bool Success, string Message, long FreedBytes, int RemovedFiles) DeleteDuplicates(IReadOnlyList<DuplicateDeletionSet> sets, CancellationToken ct = default)
    {
        int removed = 0, failed = 0;
        long freedBytes = 0;
        string? firstError = null;
        foreach (var set in sets)
        {
            foreach (var target in set.Delete)
            {
                ct.ThrowIfCancellationRequested();
                long size = TryGetFileLength(target);
                if (DeleteToRecycleBin(target, set.Keep, out var err))
                {
                    removed++;
                    freedBytes += size;
                }
                else
                {
                    failed++;
                    firstError ??= err ?? $"Couldn't delete {Path.GetFileName(target)}.";
                }
            }
        }
        return FormatDeletionResult(removed, failed, freedBytes, firstError);
    }

    private static long TryGetFileLength(string path)
    {
        try { return File.Exists(path) ? new FileInfo(path).Length : 0; }
        catch { return 0; }
    }

    private static (bool Success, string Message, long FreedBytes, int RemovedFiles) FormatDeletionResult(
        int removed, int failed, long freedBytes, string? firstError)
    {
        if (removed == 0)
            return (false, firstError ?? "No duplicate files were deleted.", 0, 0);
        var freed = HardwareInventory.FormatBytes(freedBytes);
        if (failed > 0)
            return (true, removed == 1
                ? Localization.CoreText.L("Area.Duplicates.MovedOnePartial", freed, failed, firstError)
                : Localization.CoreText.L("Area.Duplicates.MovedManyPartial", removed, freed, failed, firstError), freedBytes, removed);
        return (true, removed == 1
            ? Localization.CoreText.L("Area.Duplicates.MovedOne", freed)
            : Localization.CoreText.L("Area.Duplicates.MovedMany", removed, freed), freedBytes, removed);
    }

    /// <summary>
    /// Revalidates that the target duplicate and a surviving duplicate still exist, are different files,
    /// have matching sizes, and share identical cryptographic hashes before requesting deletion to the Recycle Bin.
    /// </summary>
    public bool DeleteToRecycleBin(string targetPath, string survivingPath, out string? error)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
        {
            error = "Target file path is required.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(survivingPath))
        {
            error = Localization.CoreText.L("Area.Duplicates.SurvivingRequired");
            return false;
        }

        try
        {
            string fullTarget = Path.GetFullPath(targetPath);
            string fullSurviving = Path.GetFullPath(survivingPath);

            if (string.Equals(fullTarget, fullSurviving, StringComparison.OrdinalIgnoreCase))
            {
                error = Localization.CoreText.L("Area.Duplicates.SameFileError");
                return false;
            }

            if (!File.Exists(fullTarget))
            {
                error = Localization.CoreText.L("Area.Duplicates.TargetMissing");
                return false;
            }

            if (!File.Exists(fullSurviving))
            {
                error = Localization.CoreText.L("Area.Duplicates.SurvivingMissing");
                return false;
            }

            var targetInfo = new FileInfo(fullTarget);
            var survivingInfo = new FileInfo(fullSurviving);

            if (targetInfo.Length != survivingInfo.Length)
            {
                error = Localization.CoreText.L("Area.Duplicates.SizeMismatch");
                return false;
            }

            string? targetHash = ComputeFullHash(fullTarget, CancellationToken.None);
            string? survivingHash = ComputeFullHash(fullSurviving, CancellationToken.None);

            if (targetHash is null || survivingHash is null)
            {
                error = Localization.CoreText.L("Area.Duplicates.HashFailed");
                return false;
            }

            if (!string.Equals(targetHash, survivingHash, StringComparison.OrdinalIgnoreCase))
            {
                error = Localization.CoreText.L("Area.Duplicates.ContentMismatch");
                return false;
            }

            return _recycleBin.SendToRecycleBin(fullTarget, out error);
        }
        catch (Exception ex)
        {
            error = $"Validation error before deletion: {ex.Message}";
            return false;
        }
    }

    private static string? ComputePrefixHash(string filePath, CancellationToken ct = default)
    {
        try
        {
            ct.ThrowIfCancellationRequested();
            using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            byte[] buffer = new byte[PrefixBytesToRead];
            int read = stream.Read(buffer, 0, buffer.Length);
            if (read == 0) return "";
            byte[] hash = SHA256.HashData(buffer.AsSpan(0, read));
            return Convert.ToHexString(hash);
        }
        catch (OperationCanceledException) { throw; }
        catch { return null; }
    }

    private static string? ComputeFullHash(string filePath, CancellationToken ct = default)
    {
        try
        {
            using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 64 * 1024);
            using var incremental = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = new byte[64 * 1024];
            int read;
            while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
            {
                ct.ThrowIfCancellationRequested();
                incremental.AppendData(buffer, 0, read);
            }
            return Convert.ToHexString(incremental.GetHashAndReset());
        }
        catch (OperationCanceledException) { throw; }
        catch { return null; }
    }

    private static DateTime FileLastWriteUtcSafe(string path)
    {
        try { return File.GetLastWriteTimeUtc(path); }
        catch { return DateTime.MaxValue; }
    }

    private static string FileLastWriteSafe(string path)
    {
        try { return File.GetLastWriteTime(path).ToString("yyyy-MM-dd HH:mm:ss"); }
        catch { return "unknown"; }
    }
}
