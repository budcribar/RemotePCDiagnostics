using System.Security.Cryptography;
using System.Text;

namespace RemotePCDiagnostics.Core.Drivers;

/// <summary>
/// Thread-safe in-memory + optional on-disk TTL cache with single-flight coalescing for OEM driver catalog payloads.
/// Caches only the static vendor catalog data (never the comparison against installed drivers), so checks always evaluate
/// against live installed drivers while avoiding repeated multi-MB CAB downloads or 100+ descriptor fetches across runs
/// and freshly auto-started MCP sessions.
/// </summary>
public sealed class VendorDriverCatalogCache
{
    public static readonly TimeSpan DefaultTtl = TimeSpan.FromHours(12);
    private static readonly TimeSpan FetchTimeout = TimeSpan.FromSeconds(85);

    /// <summary>Process-wide cache backed by <c>%LocalAppData%\RemotePCDiagnostics\driver-catalog-cache</c>.</summary>
    public static VendorDriverCatalogCache Default { get; } = new(DefaultDiskDirectory(), DefaultTtl);

    private readonly string? _diskDirectory;
    private readonly TimeSpan _ttl;
    private readonly TimeProvider _clock;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, MemoryEntry> _memory = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Task<object?>> _inFlight = new(StringComparer.Ordinal);

    private sealed record MemoryEntry(object Value, DateTimeOffset ExpiresAtUtc);

    public VendorDriverCatalogCache(string? diskDirectory = null, TimeSpan? ttl = null, TimeProvider? clock = null)
    {
        _diskDirectory = string.IsNullOrWhiteSpace(diskDirectory) ? null : diskDirectory;
        _ttl = ttl is { } t && t > TimeSpan.Zero ? t : DefaultTtl;
        _clock = clock ?? TimeProvider.System;
    }

    public static string? DefaultDiskDirectory()
    {
        try
        {
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            return string.IsNullOrWhiteSpace(localAppData)
                ? null
                : Path.Combine(localAppData, "RemotePCDiagnostics", "driver-catalog-cache");
        }
        catch
        {
            return null;
        }
    }

    /// <summary>Clears in-memory cached entries (and optionally disk entries).</summary>
    public void Clear(bool includeDisk = false)
    {
        lock (_gate)
            _memory.Clear();
        if (includeDisk && _diskDirectory is not null && Directory.Exists(_diskDirectory))
        {
            try { Directory.Delete(_diskDirectory, recursive: true); }
            catch { }
        }
    }

    /// <summary>
    /// Returns a cached value for <paramref name="key"/> (checking memory, then disk), or runs <paramref name="fetch"/>
    /// once across concurrent callers; a caller that cancels stops waiting, and the others still get the answer. Null results, exceptions and
    /// values <paramref name="keep"/> refuses (an incomplete catalog) are never cached.
    /// </summary>
    public async Task<T?> GetOrFetchAsync<T>(
        string key,
        Func<CancellationToken, Task<T?>> fetch,
        Func<T, string>? serialize = null,
        Func<string, T?>? deserialize = null,
        Func<T, bool>? keep = null,
        CancellationToken ct = default) where T : class
    {
        var now = _clock.GetUtcNow();
        Task<object?> shared;
        TaskCompletionSource<object?>? ownerTcs = null;

        lock (_gate)
        {
            if (_memory.TryGetValue(key, out var existing) && now < existing.ExpiresAtUtc && existing.Value is T hit)
                return hit;

            if (_inFlight.TryGetValue(key, out var running))
            {
                shared = running;
            }
            else
            {
                ownerTcs = new TaskCompletionSource<object?>(TaskCreationOptions.RunContinuationsAsynchronously);
                shared = ownerTcs.Task;
                _inFlight[key] = shared;
            }
        }

        if (ownerTcs is not null)
            _ = RunSharedAsync(key, now, ownerTcs, fetch, serialize, deserialize, keep);
        return await shared.WaitAsync(ct).ConfigureAwait(false) as T;
    }

    /// <summary>The one read behind every caller waiting for <paramref name="key"/>. It has its own time limit and no caller's cancellation.</summary>
    private async Task RunSharedAsync<T>(
        string key,
        DateTimeOffset now,
        TaskCompletionSource<object?> owner,
        Func<CancellationToken, Task<T?>> fetch,
        Func<T, string>? serialize,
        Func<string, T?>? deserialize,
        Func<T, bool>? keep) where T : class
    {
        object? answer = null;
        Exception? failure = null;
        try
        {
            // Check disk cache inside the single-flight owner so concurrent cold callers don't duplicate disk I/O either.
            if (deserialize is not null && TryReadDisk(key, now, deserialize) is { } fromDisk)
            {
                lock (_gate)
                    _memory[key] = new MemoryEntry(fromDisk.Value, fromDisk.WrittenUtc + _ttl);
                answer = fromDisk.Value;
            }
            else
            {
                using var fetchCts = new CancellationTokenSource(FetchTimeout);
                var fetched = await fetch(fetchCts.Token).ConfigureAwait(false);
                if (fetched is not null && keep?.Invoke(fetched) != false)
                {
                    var expiresAt = _clock.GetUtcNow() + _ttl;
                    lock (_gate)
                        _memory[key] = new MemoryEntry(fetched, expiresAt);
                    if (serialize is not null)
                        TryWriteDisk(key, serialize(fetched));
                }
                answer = fetched;
            }
        }
        catch (Exception ex) { failure = ex; }

        lock (_gate)
            _inFlight.Remove(key);
        if (failure is null)
        {
            owner.TrySetResult(answer);
            return;
        }
        owner.TrySetException(failure);
        _ = owner.Task.Exception; // seen, also when every caller has stopped waiting
    }

    private (T Value, DateTimeOffset WrittenUtc)? TryReadDisk<T>(string key, DateTimeOffset now, Func<string, T?> deserialize) where T : class
    {
        if (_diskDirectory is null) return null;
        var path = DiskPath(key);
        try
        {
            if (!File.Exists(path)) return null;
            var writtenUtc = new DateTimeOffset(File.GetLastWriteTimeUtc(path), TimeSpan.Zero);
            if (now - writtenUtc >= _ttl || writtenUtc - now > TimeSpan.FromMinutes(5))
                return null;
            var text = File.ReadAllText(path, Encoding.UTF8);
            return !string.IsNullOrWhiteSpace(text) && deserialize(text) is { } value ? (value, writtenUtc) : null;
        }
        catch
        {
            return null;
        }
    }

    private void TryWriteDisk(string key, string content)
    {
        if (_diskDirectory is null || string.IsNullOrWhiteSpace(content)) return;
        try
        {
            Directory.CreateDirectory(_diskDirectory);
            var path = DiskPath(key);
            var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            File.WriteAllText(temp, content, Encoding.UTF8);
            File.Move(temp, path, overwrite: true);
        }
        catch
        {
            // Best-effort disk cache: never fail a driver scan if %LocalAppData% is read-only or unavailable.
        }
    }

    private string DiskPath(string key)
    {
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key))).ToLowerInvariant();
        return Path.Combine(_diskDirectory!, $"{hash}.cache");
    }
}
