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
    /// <param name="flushToDisk">Waits until Windows has the new text on the disk before it replaces the old file, so a crash or power
    /// loss right after can't leave an empty file. For records that can't be made again; it costs a disk write, so not on every save.</param>
    /// <param name="directWrite">False for a file that must never be half written (another app's settings): the save throws instead of
    /// falling back to the in-place write.</param>
    public static void WriteAllText(
        string path,
        string contents,
        Encoding? encoding = null,
        bool createDirectory = false,
        Action<string>? beforeMove = null,
        Action<string, string>? moveFile = null,
        bool flushToDisk = false,
        bool directWrite = true)
    {
        if (createDirectory && Path.GetDirectoryName(path) is { Length: > 0 } dir)
            Directory.CreateDirectory(dir);

        var gate = LockFor(path);
        gate.Wait();
        try { WriteAllTextNoLock(path, contents, encoding, beforeMove, moveFile, flushToDisk, directWrite); }
        finally { gate.Release(); }
    }

    /// <summary>
    /// Reads <paramref name="path"/>, changes it and saves it as one step: no other save of the file in this process can land in between
    /// and be lost. <paramref name="change"/> gets null when there is no file, and returns null to leave the file as it is. Throws, with
    /// nothing saved, when the file couldn't be read.
    /// </summary>
    public static void Update(string path, Func<string?, string?> change)
    {
        if (Path.GetDirectoryName(path) is { Length: > 0 } dir)
            Directory.CreateDirectory(dir);
        var gate = LockFor(path);
        gate.Wait();
        try
        {
            if (change(ReadAllTextOrNullNoLock(path, ReadShared)) is { } next)
                WriteAllTextNoLock(path, next, null, null, null, flushToDisk: false, directWrite: true);
        }
        finally { gate.Release(); }
    }

    private static void WriteAllTextNoLock(string path, string contents, Encoding? encoding, Action<string>? beforeMove,
        Action<string, string>? moveFile, bool flushToDisk, bool directWrite)
    {
        var enc = encoding ?? new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        var mover = moveFile ?? (static (src, dst) => File.Move(src, dst, overwrite: true));
        var tempPath = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            WriteText(tempPath, contents, enc, flushToDisk);
            beforeMove?.Invoke(tempPath);

            for (var attempt = 0; attempt <= SyncBackoffMs.Length; attempt++)
            {
                try
                {
                    if (!File.Exists(tempPath))
                    {
                        WriteText(tempPath, contents, enc, flushToDisk);
                        beforeMove?.Invoke(tempPath);
                    }
                    mover(tempPath, path);
                    return;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    if (attempt < SyncBackoffMs.Length)
                        Thread.Sleep(SyncBackoffMs[attempt]);
                    else if (!directWrite)
                        throw;
                }
            }

            // Fallback: write directly in-place so a filter-driver rename quirk never drops state.
            WriteText(path, contents, enc, flushToDisk);
        }
        finally
        {
            TryDeleteTemp(tempPath);
        }
    }

    /// <summary>Async variant of <see cref="WriteAllText"/>.</summary>
    public static async Task WriteAllTextAsync(
        string path,
        string contents,
        CancellationToken ct = default,
        Encoding? encoding = null,
        bool createDirectory = false,
        Action<string, string>? moveFile = null,
        Action<Exception>? onDirectWrite = null)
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

            Exception? lastError = null;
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
                    lastError = ex;
                    if (attempt < AsyncBackoffMs.Length)
                        await Task.Delay(AsyncBackoffMs[attempt], ct).ConfigureAwait(false);
                }
            }

            // Fallback: write directly in-place so a filter-driver rename quirk never drops state. Opening the file empties it, so from
            // here a cancelled caller no longer stops the write: that would leave half a file.
            ct.ThrowIfCancellationRequested();
            onDirectWrite?.Invoke(lastError!);
            await using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read, 4096, useAsync: true);
            await using var writer = new StreamWriter(fs, enc);
            await writer.WriteAsync(contents.AsMemory(), CancellationToken.None).ConfigureAwait(false);
            await writer.FlushAsync(CancellationToken.None).ConfigureAwait(false);
        }
        finally
        {
            TryDeleteTemp(tempPath);
            gate.Release();
        }
    }

    /// <summary>
    /// The text of <paramref name="path"/>, or null when there is no such file. A file another program has open (a virus scan) is tried
    /// again for a moment; one that stays locked throws, so the caller can tell "couldn't read it" from "nothing saved".
    /// </summary>
    public static string? ReadAllTextOrNull(string path, Func<string, string>? readFile = null)
    {
        var gate = LockFor(path);
        gate.Wait();
        try { return ReadAllTextOrNullNoLock(path, readFile ?? ReadShared); }
        finally { gate.Release(); }
    }

    private static string? ReadAllTextOrNullNoLock(string path, Func<string, string> read)
    {
        for (var attempt = 0; ; attempt++)
        {
            try { return read(path); }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { return null; }
            catch (IOException) when (attempt < SyncBackoffMs.Length) { Thread.Sleep(SyncBackoffMs[attempt]); }
        }
    }

    /// <summary>Renames a file whose text can't be used to <c>.bad</c>, so it can be looked at and the next save doesn't replace it.
    /// False when it couldn't be renamed: it's still in place, so don't save over it.</summary>
    public static bool SetAside(string path)
    {
        try { MoveWithRetry(path, path + ".bad"); return true; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    private static string ReadShared(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(fs);
        return reader.ReadToEnd();
    }

    private static void WriteText(string path, string contents, Encoding encoding, bool flushToDisk)
    {
        using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read);
        using var writer = new StreamWriter(fs, encoding);
        writer.Write(contents);
        writer.Flush();
        if (flushToDisk) fs.Flush(flushToDisk: true);
    }

    /// <summary>Async variant of <see cref="ReadAllTextOrNull"/>.</summary>
    public static async Task<string?> ReadAllTextOrNullAsync(string path, CancellationToken ct = default)
    {
        var gate = LockFor(path);
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, useAsync: true);
                    using var reader = new StreamReader(fs);
                    return await reader.ReadToEndAsync(ct).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { return null; }
                catch (IOException) when (attempt < AsyncBackoffMs.Length) { await Task.Delay(AsyncBackoffMs[attempt], ct).ConfigureAwait(false); }
            }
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
