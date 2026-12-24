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
    /// once across concurrent callers. Null results and exceptions are never cached.
    /// </summary>
    public async Task<T?> GetOrFetchAsync<T>(
        string key,
        Func<CancellationToken, Task<T?>> fetch,
        Func<T, string>? serialize = null,
        Func<string, T?>? deserialize = null,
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

        if (ownerTcs is null)
        {
            var joined = await shared.WaitAsync(ct).ConfigureAwait(false);
            return joined as T;
        }

        try
        {
            // Check disk cache inside the single-flight owner so concurrent cold callers don't duplicate disk I/O either.
            if (deserialize is not null && TryReadDisk(key, now, deserialize) is { } fromDisk)
            {
                lock (_gate)
                    _memory[key] = new MemoryEntry(fromDisk, _clock.GetUtcNow() + _ttl);
                ownerTcs.TrySetResult(fromDisk);
                return fromDisk;
            }

            // Isolate the shared fetch from any single caller's cancellation token so cancelling caller 1 doesn't abort caller 2.
            using var fetchCts = new CancellationTokenSource(FetchTimeout);
            var fetchTask = fetch(fetchCts.Token);
            var fetched = await fetchTask.WaitAsync(ct).ConfigureAwait(false);

            if (fetched is not null)
            {
                var expiresAt = _clock.GetUtcNow() + _ttl;
                lock (_gate)
                    _memory[key] = new MemoryEntry(fetched, expiresAt);
                if (serialize is not null)
                    TryWriteDisk(key, serialize(fetched));
            }

            ownerTcs.TrySetResult(fetched);
            return fetched;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            ownerTcs.TrySetResult(null);
            throw;
        }
        catch (Exception ex)
        {
            ownerTcs.TrySetException(ex);
            throw;
        }
        finally
        {
            lock (_gate)
            {
                if (_inFlight.TryGetValue(key, out var current) && ReferenceEquals(current, shared))
                    _inFlight.Remove(key);
            }
        }
    }

    private T? TryReadDisk<T>(string key, DateTimeOffset now, Func<string, T?> deserialize) where T : class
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
            return string.IsNullOrWhiteSpace(text) ? null : deserialize(text);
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
