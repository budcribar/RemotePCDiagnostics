using RemotePCDiagnostics.Core;
using Xunit;

namespace RemotePCDiagnostics.Tests;

public sealed class AtomicFileTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"rpd-atomic-{Guid.NewGuid():N}");

    public AtomicFileTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    [Fact]
    public void WriteAllText_retries_transient_move_failure_and_cleans_up_tmp()
    {
        var path = Path.Combine(_dir, "state.json");
        var attempts = 0;

        AtomicFile.WriteAllText(path, "{\"ok\":true}", moveFile: (src, dst) =>
        {
            attempts++;
            if (attempts < 3)
                throw new FileNotFoundException("Transient Defender lock", src);
            File.Move(src, dst, overwrite: true);
        });

        Assert.Equal(3, attempts);
        Assert.Equal("{\"ok\":true}", File.ReadAllText(path));
        Assert.Empty(Directory.GetFiles(_dir, "*.tmp"));
    }

    [Fact]
    public void WriteAllText_falls_back_to_direct_write_and_cleans_up_tmp_when_move_always_fails()
    {
        var path = Path.Combine(_dir, "state.json");
        var attempts = 0;

        AtomicFile.WriteAllText(path, "{\"fallback\":1}", moveFile: (src, _) =>
        {
            attempts++;
            throw new IOException("Persistent rename failure");
        });

        Assert.Equal(6, attempts);
        Assert.Equal("{\"fallback\":1}", File.ReadAllText(path));
        Assert.Empty(Directory.GetFiles(_dir, "*.tmp"));
    }

    [Fact]
    public async Task WriteAllTextAsync_handles_concurrent_writers_without_leaving_tmp_files()
    {
        var path = Path.Combine(_dir, "concurrent.json");
        var tasks = Enumerable.Range(0, 20).Select(i =>
            AtomicFile.WriteAllTextAsync(path, $"{{\"n\":{i}}}"));
        await Task.WhenAll(tasks);

        var content = await AtomicFile.ReadAllTextOrNullAsync(path);
        Assert.NotNull(content);
        Assert.StartsWith("{\"n\":", content);
        Assert.Empty(Directory.GetFiles(_dir, "*.tmp"));
    }
}
