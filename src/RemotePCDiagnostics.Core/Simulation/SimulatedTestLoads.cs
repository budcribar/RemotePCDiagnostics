using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using RemotePCDiagnostics.Core.Battery;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Core.Simulation;

/// <summary>
/// The memory test helper on a simulated PC: no process and no memory is touched. It reports the allocation, then walks the
/// patterns over the test's time with pauses, and finishes clean (no bad words), the way a healthy PC's helper would.
/// </summary>
public sealed class SimulatedMemTestHelperLauncher(TimeSpan? step = null) : IMemTestHelperLauncher
{
    public IMemTestHelperProcess Start(long bytes, TimeSpan duration) => new Helper(bytes, duration, step ?? TimeSpan.FromSeconds(1));

    private sealed class Helper : IMemTestHelperProcess
    {
        private readonly Channel<string> _lines = Channel.CreateUnbounded<string>();
        private readonly CancellationTokenSource _kill = new();

        public Helper(long bytes, TimeSpan duration, TimeSpan step) => _ = RunAsync(bytes, duration, step);

        public int? ExitCode { get; private set; }

        private async Task RunAsync(long bytes, TimeSpan duration, TimeSpan step)
        {
            try
            {
                _lines.Writer.TryWrite(new MemTestMessage.Allocated(bytes).Format());
                var patterns = MemoryPatterns.All;
                var steps = Math.Max(1, (int)(duration / step));
                var passes = 0;
                for (var i = 1; i <= steps; i++)
                {
                    await Task.Delay(step, _kill.Token).ConfigureAwait(false);
                    var done = (double)i / steps * patterns.Length; // all patterns once over the test time
                    var p = Math.Min(patterns.Length - 1, (int)done);
                    passes = i == steps ? 1 : 0;
                    _lines.Writer.TryWrite(new MemTestMessage.Progress(passes, patterns[p].ToString(), Math.Min(1, done - p), 0).Format());
                }
                _lines.Writer.TryWrite(new MemTestMessage.Done(bytes, passes, 0).Format());
                ExitCode = 0;
            }
            catch (OperationCanceledException) { ExitCode = -1; }
            finally { _lines.Writer.TryComplete(); }
        }

        public async Task<string?> ReadLineAsync(CancellationToken cancellationToken)
        {
            try { return await _lines.Reader.ReadAsync(cancellationToken).ConfigureAwait(false); }
            catch (ChannelClosedException) { return null; }
        }

        public void Kill() => _kill.Cancel();

        public void Dispose() { _kill.Cancel(); _kill.Dispose(); }
    }
}

/// <summary>Windows Memory Diagnostic restarts the PC to test memory: never started on a simulated PC.</summary>
public sealed class SimulatedMemoryDiagnosticLauncher(SimulationGaps gaps) : IWindowsMemoryDiagnosticLauncher
{
    public bool Launch()
    {
        gaps.Add("start Windows Memory Diagnostic (mdsched.exe), which restarts the PC");
        return false;
    }
}

/// <summary>The battery drain test's load on a simulated PC: nothing runs.</summary>
public sealed class SimulatedBatteryDrainLoad : IBatteryDrainLoad
{
    public void Start(BatteryDrainMode mode) { }
    public void Stop() { }
}

/// <summary>
/// The disk speed test's drive on a simulated PC: no file is written. The test file lives in memory, compactly: a page in the
/// test's own pattern (<see cref="DiskSpeedTest.FillPage"/>) is kept as its 3 header words and rebuilt on read, any other page
/// is kept whole. I/O is paced to <see cref="Speeds"/> with sleeps, so the test shows believable numbers with the CPU and the
/// disk idle.
/// </summary>
public sealed class SimulatedDiskTestFileSystem(SimulatedDiskTestFileSystem.Speeds? speeds = null) : IDiskTestFileSystem
{
    /// <summary>MB/s for sequential I/O, and I/O per second for 4 KB random I/O (a mid-range NVMe SSD by default).</summary>
    public sealed record Speeds(double SequentialWriteMBps = 1200, double SequentialReadMBps = 1800, double RandomWriteIops = 15000, double RandomReadIops = 20000);

    public const string Root = @"C:\";
    private const long GB = 1L << 30;
    private readonly Speeds _speeds = speeds ?? new Speeds();
    private readonly HashSet<string> _folders = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, PageStore> _files = new(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<TestDrive> GetFixedDrives() => [new TestDrive(Root, "Simulated disk", GetFreeBytes(Root), 512 * GB, IsSystem: true)];
    public string GetTestFolder(TestDrive drive) => Path.Combine(drive.Root, "ProgramData", "RemotePCDiagnostics", "DiskSpeed");
    public long GetFreeBytes(string driveRoot) => 200 * GB;
    public void CreateDirectory(string path) { lock (_files) _folders.Add(path); }
    public IEnumerable<string> FindFiles(string directory, string searchPattern) { lock (_files) return [.. _files.Keys.Where(f => string.Equals(Path.GetDirectoryName(f), directory, StringComparison.OrdinalIgnoreCase))]; }
    public bool FileExists(string path) { lock (_files) return _files.ContainsKey(path); }
    public void DeleteFile(string path) { lock (_files) _files.Remove(path); }
    public void DeleteDirectoryIfEmpty(string path) { lock (_files) if (!FindFiles(path, "*").Any()) _folders.Remove(path); }

    public Stream OpenTestFile(string path, long length)
    {
        PageStore store;
        lock (_files)
        {
            if (!_files.TryGetValue(path, out store!)) _files[path] = store = new PageStore();
        }
        return new PacedStream(store, length, _speeds);
    }

    private sealed class PageStore
    {
        public readonly Dictionary<long, (ulong W0, ulong W1, ulong W2)> Pattern = [];
        public readonly Dictionary<long, byte[]> Raw = [];
    }

    private sealed class PacedStream(PageStore store, long length, Speeds speeds) : Stream
    {
        private const int Page = DiskSpeedTest.PageBytes;
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private double _owedSeconds;
        private long _position;

        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => true;
        public override long Length => length;
        public override long Position { get => _position; set => _position = value; }
        public override long Seek(long offset, SeekOrigin origin) => _position = origin switch
        {
            SeekOrigin.Begin => offset, SeekOrigin.Current => _position + offset, _ => length + offset,
        };
        public override void SetLength(long value) { }
        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            var count = (int)Math.Max(0, Math.Min(buffer.Length, length - _position));
            for (var done = 0; done < count; done += Page)
            {
                var page = buffer.Slice(done, Math.Min(Page, count - done));
                var index = (_position + done) / Page;
                lock (store)
                {
                    if (store.Pattern.TryGetValue(index, out var h) && page.Length == Page) Rebuild(page, h);
                    else if (store.Raw.TryGetValue(index, out var raw)) raw.AsSpan(0, page.Length).CopyTo(page);
                    else page.Clear();
                }
            }
            Pace(count, count >= DiskSpeedOptions.MB / 2 ? speeds.SequentialReadMBps : null, speeds.RandomReadIops);
            _position += count;
            return count;
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            for (var done = 0; done < buffer.Length; done += Page)
            {
                var page = buffer.Slice(done, Math.Min(Page, buffer.Length - done));
                var index = (_position + done) / Page;
                lock (store)
                {
                    if (IsPattern(page) is { } h) { store.Pattern[index] = h; store.Raw.Remove(index); }
                    else { store.Raw[index] = page.ToArray(); store.Pattern.Remove(index); }
                }
            }
            Pace(buffer.Length, buffer.Length >= DiskSpeedOptions.MB / 2 ? speeds.SequentialWriteMBps : null, speeds.RandomWriteIops);
            _position += buffer.Length;
        }

        // FillPage: words[0] = page index, words[1] = generation, then an xorshift run, so words[2] alone rebuilds the rest.
        private static ulong Next(ulong x) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; }

        private static (ulong, ulong, ulong)? IsPattern(ReadOnlySpan<byte> page)
        {
            if (page.Length != Page) return null;
            var w = MemoryMarshal.Cast<byte, ulong>(page);
            for (var i = 3; i < w.Length; i++) if (w[i] != Next(w[i - 1])) return null;
            return (w[0], w[1], w[2]);
        }

        private static void Rebuild(Span<byte> page, (ulong W0, ulong W1, ulong W2) h)
        {
            var w = MemoryMarshal.Cast<byte, ulong>(page);
            w[0] = h.W0; w[1] = h.W1; w[2] = h.W2;
            for (var i = 3; i < w.Length; i++) w[i] = Next(w[i - 1]);
        }

        /// <summary>Sleeps until the I/O so far would have taken that long on the simulated drive.</summary>
        private void Pace(int bytes, double? mbps, double iops)
        {
            _owedSeconds += mbps is { } m ? bytes / 1e6 / m : Math.Max(1, bytes / Page) / iops;
            var ahead = _owedSeconds - _clock.Elapsed.TotalSeconds;
            if (ahead >= 0.002) Thread.Sleep(TimeSpan.FromSeconds(ahead));
        }
    }
}

/// <summary>The browser benchmark on a simulated PC: real CPU work (a paid cloud VM), so it never runs and says so.</summary>
public sealed class SimulatedSpeedometerRunner : Benchmarks.ISpeedometerRunner
{
    public const string Note = "Not simulated on this PC: the browser benchmark doesn't run on a simulated PC.";

    public void CleanupOrphanedProfiles() { } // no benchmark browser ever ran here
    public Task<Benchmarks.SpeedometerResult> RunAsync(Benchmarks.SpeedometerBrowser browser, string assetsRootDir, TimeSpan timeout,
        Microsoft.Extensions.Logging.ILogger? log, CancellationToken ct) =>
        Task.FromResult(new Benchmarks.SpeedometerResult(null, browser.Engine, browser.DisplayName, browser.Version, Note: Note));
}

/// <summary>The AI tokens/sec benchmarks on a simulated PC: they would use this computer's own GPU and NPU, so they are not offered and never run.</summary>
public sealed class SimulatedAiTokensRunner : Benchmarks.IAiTokensBenchmarkRunner
{
    public const string Note = "Not simulated on this PC: the AI benchmarks don't run on a simulated PC.";

    public Task<IReadOnlyList<Benchmarks.AiAcceleratorKind>> DetectAsync(CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<Benchmarks.AiAcceleratorKind>>([]);
    public Task<Benchmarks.AiTokensBenchmarkResult?> RunAsync(Benchmarks.AiAcceleratorKind target, TimeSpan phaseBudget, CancellationToken ct) =>
        Task.FromResult<Benchmarks.AiTokensBenchmarkResult?>(new(target, Succeeded: false, Note: Note));
}

/// <summary>The fingerprint reader on a simulated PC: this computer's own reader is never opened, so the touch test is not offered.</summary>
public sealed class SimulatedFingerprintSensorSource : Areas.IFingerprintSensorSource
{
    public const string Note = "Not simulated on this PC: the fingerprint reader test doesn't run on a simulated PC.";

    public IReadOnlyList<Areas.FingerprintSensorInfo> ListSensors() => [];
    public Areas.BiometricServiceState ReadServiceState() => new("Not simulated");
    public Task<Areas.FingerprintTouchAttempt> WaitForTouchAsync(Areas.IFingerprintTouchWindow window, TimeSpan timeout, CancellationToken ct) =>
        Task.FromResult(new Areas.FingerprintTouchAttempt(false, null, 0, Note));
    public Task<Areas.IFingerprintTouchWindow?> OpenWindowAsync() => Task.FromResult<Areas.IFingerprintTouchWindow?>(null);
}
