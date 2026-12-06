using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Recording;
using RemotePCDiagnostics.Core.Simulation;

namespace RemotePCDiagnostics.Tests.Simulation;

/// <summary>Large files &amp; folders on a simulated PC: the recorded scan replays, and deletes only take files off it (nothing on this disk).</summary>
public sealed class SimulatedLargeFilesTests : IDisposable
{
    private const long Gb = 1L << 30;
    private readonly string _state = Directory.CreateTempSubdirectory("rpcd-sim-largefiles-").FullName;

    public void Dispose() { try { Directory.Delete(_state, true); } catch { } }

    private static LargeFileScan Recorded() => new(@"C:\",
        [
            new LargeFileInfo("movie.mp4", @"C:\Users\<user:1a2b3c>\Videos\movie.mp4", 4 * Gb, DateTime.UtcNow, "Video"),
            new LargeFileInfo("backup.zip", @"C:\Users\<user:1a2b3c>\Downloads\backup.zip", 2 * Gb, DateTime.UtcNow, "Archive / Backup"),
            new LargeFileInfo("small.iso", @"C:\Temp\small.iso", 150L << 20, DateTime.UtcNow, "Disk image"),
        ],
        [
            new FolderSpaceInfo("Users", @"C:\Users", 50 * Gb, 1000),
            new FolderSpaceInfo("Temp", @"C:\Temp", 5 * Gb, 10),
        ],
        [new DriveCapacityInfo(@"C:\", "Windows", "NTFS", 500 * Gb, 20 * Gb)]);

    private static RecordingReplay Replay() => new(new MachineRecording { Calls = [RecordedCall.FromLargeFileScan(Recorded())] });

    private sealed class FixedScan(LargeFileScan scan) : ILargeFileScanSource
    {
        public int Calls;
        public LargeFileScan Scan(string root, long minSizeBytes, IReadOnlySet<string> ignoredPaths, IProgress<string>? progress, CancellationToken ct)
        {
            Calls++;
            return scan;
        }
    }

    [Fact]
    public void A_scan_is_recorded_and_replays_with_the_size_and_ignore_filters()
    {
        var recorder = new CallRecorder();
        var live = new FixedScan(Recorded());
        var scanned = new RecordingLargeFileScanSource(live, recorder).Scan(@"C:\", 0, new HashSet<string>(), null, CancellationToken.None);
        Assert.Equal(3, scanned.Files.Count);
        var call = Assert.Single(recorder.Snapshot());
        Assert.Equal(RecordedCall.LargeFilesKind, call.Kind);

        var replay = new RecordingReplay(new MachineRecording { Calls = [call] });
        Assert.True(replay.HasLargeFileScan);
        // The simulated PC asks for its own system drive (on Linux "/"): the recorded PC's root answers.
        var replayed = replay.LargeFiles.Scan("/", 1 * Gb, new HashSet<string> { @"C:\Users\<user:1a2b3c>\Downloads\backup.zip" }, null, CancellationToken.None);
        Assert.Null(replayed.Error);
        Assert.Equal(@"C:\", replayed.Root);
        Assert.Equal(["movie.mp4"], replayed.Files.Select(f => f.Name));
        Assert.Equal(2, replayed.Folders.Count);
        Assert.Equal(20 * Gb, Assert.Single(replayed.Drives).FreeBytes);

        var empty = new RecordingReplay(new MachineRecording { Calls = [] });
        Assert.False(empty.HasLargeFileScan);
        Assert.Equal("Not in the recording.", empty.LargeFiles.Scan("/", 0, new HashSet<string>(), null, CancellationToken.None).Error);
    }

    [Fact]
    public void The_module_reports_the_recorded_files()
    {
        var report = new DiskSpaceModule(source: Replay().LargeFiles).Scan("/", 100L << 20, null, CancellationToken.None);
        Assert.Contains(report.Cards.SelectMany(c => c.Rows), r => r.Values[0] == "movie.mp4" && r.Actions is [{ Kind: RemediationKind.DeleteLargeFile }]);
    }

    [Fact]
    public async Task A_delete_takes_the_file_off_the_list_frees_its_space_and_survives_a_restart()
    {
        var sim = new SimulatedLargeFiles(Replay().LargeFiles, _state);
        var movie = @"C:\Users\<user:1a2b3c>\Videos\movie.mp4";
        var rem = new RemediationService(new SystemCommandRunner(new NoLauncher()), largeFiles: sim);

        var action = new AreaAction(RemediationKind.DeleteLargeFile, "Delete", movie, "movie.mp4");
        var plan = rem.Plan(action);
        Assert.True(plan.Allowed, plan.WhatItIs); // a Windows path, on any host
        Assert.Contains("4", plan.WhatItIs);
        var result = await rem.ExecuteAsync(action);
        Assert.True(result.Success, result.Message);
        Assert.Equal(4 * Gb, result.FreedDiskBytes);
        Assert.Contains("movie.mp4", result.Message);

        // A new copy (the app restarted) still has it gone.
        var again = new SimulatedLargeFiles(Replay().LargeFiles, _state);
        Assert.False(again.Exists(movie));
        Assert.False(again.Exists(movie.ToLowerInvariant().Replace('\\', '/')));
        var scan = again.Scan("/", 0, new HashSet<string>(), null, CancellationToken.None);
        Assert.DoesNotContain(scan.Files, f => f.Name == "movie.mp4");
        Assert.Equal(46 * Gb, scan.Folders.Single(f => f.Name == "Users").TotalSizeBytes);
        Assert.Equal(999, scan.Folders.Single(f => f.Name == "Users").FileCount);
        Assert.Equal(5 * Gb, scan.Folders.Single(f => f.Name == "Temp").TotalSizeBytes);
        Assert.Equal(24 * Gb, Assert.Single(scan.Drives).FreeBytes);

        Assert.False((await rem.ExecuteAsync(action)).Success); // already gone
        Assert.False(rem.Plan(new AreaAction(RemediationKind.DeleteLargeFile, "Delete", @"C:\not\recorded.bin", "recorded.bin")).Allowed);
        Assert.False(sim.SendToRecycleBin(@"C:\not\recorded.bin", out var error));
        Assert.NotNull(error);
    }

    private sealed class NoLauncher : IProcessLauncher
    {
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct = default) =>
            throw new InvalidOperationException("Nothing runs.");
    }
}
