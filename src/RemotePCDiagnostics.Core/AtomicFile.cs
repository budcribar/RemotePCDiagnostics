using System.Collections.Concurrent;
using System.Text;

namespace RemotePCDiagnostics.Core;

/// <summary>
/// Resilient atomic file writes and moves that survive transient Windows Defender / filter-driver scans
/// and concurrent readers. Always cleans up temporary <c>.tmp</c> files in <c>finally</c>, and falls back
/// to a direct in-place write if atomic rename remains blocked after retries.
/// </summary>
public static class AtomicFile
{
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> FileLocks = new(StringComparer.OrdinalIgnoreCase);

    // Keep sync backoff short (~270 ms max worst-case, 0 ms on the happy path) because some callers
    // (preferences, event reviews, workflow/benchmark ticks) run on UI event handlers.
    private static readonly int[] SyncBackoffMs = [15, 30, 50, 75, 100];
    private static readonly int[] AsyncBackoffMs = [25, 50, 100, 150, 250];

    public static SemaphoreSlim LockFor(string path) =>
        FileLocks.GetOrAdd(Path.GetFullPath(path), static _ => new SemaphoreSlim(1, 1));

    /// <summary>Moves <paramref name="sourcePath"/> to <paramref name="destPath"/> with retry on transient AV/Defender locks.</summary>
    public static void MoveWithRetry(
        string sourcePath,
        string destPath,
        bool overwrite = true,
        Action<string, string>? moveFile = null)
    {
        var mover = moveFile ?? ((src, dst) => File.Move(src, dst, overwrite));
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                mover(sourcePath, destPath);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && attempt < SyncBackoffMs.Length)
            {
                Thread.Sleep(SyncBackoffMs[attempt]);
            }
        }
    }

    /// <summary>Async variant of <see cref="MoveWithRetry"/>.</summary>
    public static async Task MoveWithRetryAsync(
        string sourcePath,
        string destPath,
        CancellationToken ct = default,
        bool overwrite = true,
        Action<string, string>? moveFile = null)
    {
        var mover = moveFile ?? ((src, dst) => File.Move(src, dst, overwrite));
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                mover(sourcePath, destPath);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && attempt < AsyncBackoffMs.Length)
            {
                await Task.Delay(AsyncBackoffMs[attempt], ct).ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Atomically writes <paramref name="contents"/> to <paramref name="path"/> via a unique sibling <c>.tmp</c> file,
    /// retrying transient <see cref="File.Move(string, string, bool)"/> failures, falling back to an in-place write if
    /// atomic rename remains blocked, and always deleting any leftover <c>.tmp</c> file.
    /// </summary>
    public static void WriteAllText(
        string path,
        string contents,
        Encoding? encoding = null,
        bool createDirectory = false,
        Action<string>? beforeMove = null,
        Action<string, string>? moveFile = null)
    {
        if (createDirectory && Path.GetDirectoryName(path) is { Length: > 0 } dir)
            Directory.CreateDirectory(dir);

        var enc = encoding ?? new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        var mover = moveFile ?? (static (src, dst) => File.Move(src, dst, overwrite: true));
        var gate = LockFor(path);
        gate.Wait();
        var tempPath = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(tempPath, contents, enc);
            beforeMove?.Invoke(tempPath);

            for (var attempt = 0; attempt <= SyncBackoffMs.Length; attempt++)
            {
                try
                {
                    if (!File.Exists(tempPath))
                    {
                        File.WriteAllText(tempPath, contents, enc);
                        beforeMove?.Invoke(tempPath);
                    }
                    mover(tempPath, path);
                    return;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    if (attempt < SyncBackoffMs.Length)
                        Thread.Sleep(SyncBackoffMs[attempt]);
                }
            }

            // Fallback: write directly in-place so a filter-driver rename quirk never drops state.
            using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read);
            using var writer = new StreamWriter(fs, enc);
            writer.Write(contents);
            writer.Flush();
        }
        finally
        {
            TryDeleteTemp(tempPath);
            gate.Release();
        }
    }

    /// <summary>Async variant of <see cref="WriteAllText"/>.</summary>
    public static async Task WriteAllTextAsync(
        string path,
        string contents,
        CancellationToken ct = default,
        Encoding? encoding = null,
        bool createDirectory = false,
        Action<string, string>? moveFile = null)
    {
        if (createDirectory && Path.GetDirectoryName(path) is { Length: > 0 } dir)
            Directory.CreateDirectory(dir);

        var enc = encoding ?? new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        var mover = moveFile ?? (static (src, dst) => File.Move(src, dst, overwrite: true));
        var gate = LockFor(path);
        await gate.WaitAsync(ct).ConfigureAwait(false);
        var tempPath = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            await File.WriteAllTextAsync(tempPath, contents, enc, ct).ConfigureAwait(false);

            for (var attempt = 0; attempt <= AsyncBackoffMs.Length; attempt++)
            {
                try
                {
                    if (!File.Exists(tempPath))
                        await File.WriteAllTextAsync(tempPath, contents, enc, ct).ConfigureAwait(false);
                    mover(tempPath, path);
                    return;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    if (attempt < AsyncBackoffMs.Length)
                        await Task.Delay(AsyncBackoffMs[attempt], ct).ConfigureAwait(false);
                }
            }

            // Fallback: write directly in-place so a filter-driver rename quirk never drops state.
            await using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read, 4096, useAsync: true);
            await using var writer = new StreamWriter(fs, enc);
            await writer.WriteAsync(contents.AsMemory(), ct).ConfigureAwait(false);
            await writer.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            TryDeleteTemp(tempPath);
            gate.Release();
        }
    }

    /// <summary>Reads <paramref name="path"/> under the same per-path lock with <see cref="FileShare.ReadWrite"/> | <see cref="FileShare.Delete"/>.</summary>
    public static async Task<string?> ReadAllTextOrNullAsync(string path, CancellationToken ct = default)
    {
        var gate = LockFor(path);
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!File.Exists(path))
                return null;

            await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, useAsync: true);
            using var reader = new StreamReader(fs);
            return await reader.ReadToEndAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            gate.Release();
        }
    }

    private static void TryDeleteTemp(string tempPath)
    {
        try
        {
            if (File.Exists(tempPath))
                File.Delete(tempPath);
        }
        catch
        {
            // Best-effort cleanup of orphaned temp file.
        }
    }
}
