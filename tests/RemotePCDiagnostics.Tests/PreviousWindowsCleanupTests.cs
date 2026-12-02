using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Storage;
using Xunit;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// Windows.old is removed by Windows' own "Previous Windows installation(s)" Disk Cleanup in the Agent: tick that one handler for this
/// app's set, run cleanmgr /sagerun on it, untick it again. Never a file delete.
/// </summary>
public sealed class PreviousWindowsCleanupTests : IDisposable
{
    private const string Id = StorageCleanupCatalog.WindowsOldId;
    private readonly string _tmp = Path.Combine(Path.GetTempPath(), "rpcd-winold-" + Guid.NewGuid().ToString("N"));
    private readonly string _folder;

    public PreviousWindowsCleanupTests()
    {
        _folder = Path.Combine(_tmp, "Windows.old");
        Directory.CreateDirectory(_folder);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tmp, true); } catch { }
    }

    [Fact]
    public async Task Ticks_the_handler_runs_Disk_Cleanup_in_the_Agent_and_unticks_it()
    {
        var tweaks = new Tweaks();
        long free = 10L << 30;
        var agent = new Agent(onRun: () => { Directory.Delete(_folder, true); free += 53L << 30; });

        var r = await PreviousWindowsCleanup.RunAsync(Id, _folder, tweaks, agent, () => true, () => free, null, CancellationToken.None);

        Assert.True(r.Ran);
        Assert.Equal(53L << 30, r.BytesFreed);
        Assert.Equal(0, r.FilesSkipped);
        Assert.Contains("removed the previous Windows installation", r.Message);
        var flag = RegistryAllowlist.PreviousInstallationsCleanup.Target;
        Assert.Equal([$"write {flag}=2", $"delete {flag}"], tweaks.Calls);
        var run = Assert.Single(agent.Runs);
        Assert.Equal("cleanmgr.exe", run.File);
        Assert.Equal(["/sagerun:4317"], run.Args);
        Assert.Equal(PreviousWindowsCleanup.Timeout, run.Timeout);
    }

    [Fact]
    public async Task The_tick_is_removed_even_when_the_run_is_cancelled()
    {
        var tweaks = new Tweaks();
        var agent = new Agent(onRun: () => throw new OperationCanceledException());

        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            PreviousWindowsCleanup.RunAsync(Id, _folder, tweaks, agent, () => true, () => 0, null, CancellationToken.None));

        Assert.Equal("delete " + RegistryAllowlist.PreviousInstallationsCleanup.Target, tweaks.Calls[^1]);
    }

    [Fact]
    public async Task Without_the_Agent_nothing_is_changed()
    {
        var tweaks = new Tweaks();
        var agent = new Agent { IsConnected = false };

        var r = await PreviousWindowsCleanup.RunAsync(Id, _folder, tweaks, agent, () => true, () => 0, null, CancellationToken.None);

        Assert.False(r.Ran);
        Assert.Contains("needs the Agent", r.Message);
        Assert.Empty(tweaks.Calls);
        Assert.Empty(agent.Runs);
        Assert.True(Directory.Exists(_folder));
    }

    [Fact]
    public async Task Without_Windows_handler_nothing_is_changed()
    {
        var tweaks = new Tweaks();
        var agent = new Agent();

        var r = await PreviousWindowsCleanup.RunAsync(Id, _folder, tweaks, agent, () => false, () => 0, null, CancellationToken.None);

        Assert.False(r.Ran);
        Assert.Contains("Temporary files", r.Message);
        Assert.Empty(tweaks.Calls);
        Assert.Empty(agent.Runs);
    }

    [Fact]
    public async Task A_folder_Windows_left_is_reported_not_counted_as_done()
    {
        var agent = new Agent();
        var r = await PreviousWindowsCleanup.RunAsync(Id, _folder, new Tweaks(), agent, () => true, () => 5L << 30, null, CancellationToken.None);

        Assert.True(r.Ran);
        Assert.Equal(0, r.BytesFreed);
        Assert.Equal(1, r.FilesSkipped);
        Assert.Contains("didn't remove Windows.old", r.Message);
    }

    [Fact]
    public async Task An_Agent_that_refuses_cleanmgr_says_to_update()
    {
        var agent = new Agent(refuse: true);
        var r = await PreviousWindowsCleanup.RunAsync(Id, _folder, new Tweaks(), agent, () => true, () => 0, null, CancellationToken.None);

        Assert.False(r.Ran);
        Assert.Contains("update RPCD", r.Message);
    }

    [Fact]
    public async Task No_Windows_old_is_nothing_to_do()
    {
        var agent = new Agent();
        var r = await PreviousWindowsCleanup.RunAsync(Id, Path.Combine(_tmp, "missing"), new Tweaks(), agent, () => true, () => 0, null, CancellationToken.None);

        Assert.False(r.Ran);
        Assert.Empty(agent.Runs);
    }

    [Fact]
    public void The_Agent_runs_cleanmgr_only_on_this_apps_set()
    {
        Assert.True(AdminCommandAllowlist.TryResolveSystemTool("cleanmgr.exe", out _));
        Assert.True(AdminCommandAllowlist.TryValidateArguments("cleanmgr.exe", PreviousWindowsCleanup.CleanmgrArgs, out var error), error);
        Assert.True(AdminCommandAllowlist.TryValidateArguments("cleanmgr.exe", ["/SAGERUN:4317"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments("cleanmgr.exe", ["/sagerun:1"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments("cleanmgr.exe", ["/sageset:4317"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments("cleanmgr.exe", ["/autoclean"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments("cleanmgr.exe", ["/verylowdisk", "/d", "C"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments("cleanmgr.exe", [], out _));
    }

    [Fact]
    public void The_Agent_may_tick_and_untick_the_handler()
    {
        var target = RegistryAllowlist.PreviousInstallationsCleanup.Target;
        Assert.StartsWith(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches\Previous Installations|StateFlags", target);
        Assert.Null(MachineTweakRules.Refusal(new(AdminPipeTweak.RegistryWrite, Target: target, Number: PreviousWindowsCleanup.Selected)));
        Assert.Null(MachineTweakRules.Refusal(new(AdminPipeTweak.RegistryDelete, Target: target)));
        // Other handlers stay out of reach.
        var other = @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches\Recycle Bin|StateFlags4317";
        Assert.NotNull(MachineTweakRules.Refusal(new(AdminPipeTweak.RegistryWrite, Target: other, Number: 2)));
    }

    [Fact]
    public void Large_files_never_offers_to_delete_files_inside_Windows_old()
    {
        Assert.True(DiskSpaceModule.IsSystemFilePath(@"C:\Windows.old\Users\bud\Videos\big.mp4"));
        Assert.True(DiskSpaceModule.IsSystemFilePath(@"D:\windows.old\Windows\System32\x.dll"));
        Assert.False(DiskSpaceModule.IsSystemFilePath(@"C:\Users\bud\Windows.old\big.mp4"));
        Assert.False(DiskSpaceModule.IsSystemFilePath(@"C:\Windows.older\big.mp4"));
        Assert.True(DiskSpaceModule.IsPreviousWindowsFolder(@"C:\Windows.old"));
        Assert.True(DiskSpaceModule.IsPreviousWindowsFolder(@"C:\Windows.old\"));
        Assert.False(DiskSpaceModule.IsPreviousWindowsFolder(@"C:\Windows.old\Users"));
    }

    [Fact]
    public void Largest_folders_flags_Windows_old_and_points_to_Windows_cleanup()
    {
        FolderSpaceInfo[] folders =
        [
            new("Windows.old", @"C:\Windows.old", TotalSizeBytes: 53L << 30, FileCount: 200_000),
            new("Users", @"C:\Users", TotalSizeBytes: 40L << 30, FileCount: 90_000),
        ];

        var report = DiskSpaceModule.BuildReport(@"C:\", 1_000_000, [], folders, []);

        var card = Assert.Single(report.Cards, c => c.Id == "folders");
        Assert.Equal(AreaLevel.Warning, card.Level);
        Assert.Contains("Previous Windows installation", card.Meta);
        Assert.Equal(AreaLevel.Warning, card.Rows[0].Level);
        Assert.Contains("Disk Cleanup", card.Rows[0].Detail);
        Assert.Equal(AreaLevel.Neutral, card.Rows[1].Level);
    }

    [Fact]
    public void The_cleanup_says_it_uses_Windows_own_Disk_Cleanup()
    {
        var cat = StorageCleanupCatalog.Find(Id)!;
        Assert.False(cat.AutoChecked);
        Assert.Contains("Disk Cleanup", cat.Description);
    }

    private sealed class Tweaks : IMachineTweaks
    {
        public List<string> Calls { get; } = [];
        public void WriteDword(RegistrySetting setting, int value) => Calls.Add($"write {setting.Target}={value}");
        public void DeleteDword(RegistrySetting setting) => Calls.Add("delete " + setting.Target);
        public bool DeleteKeyIfEmpty(string key) => false;
        public void AddExtensionBlock(BrowserKind browser, string valueName, string extensionId) { }
        public void RemoveExtensionBlock(BrowserKind browser, string valueName, string extensionId) { }
        public Task<ActionOutcome> EnableAutoPageFileAsync(CancellationToken ct) => Task.FromResult(new ActionOutcome(true, "ok"));
        public Task<ActionOutcome> RestorePageFileAsync(string settings, CancellationToken ct) => Task.FromResult(new ActionOutcome(true, "ok"));
        public Task<string?> ReadDefenderAsync(CancellationToken ct) => Task.FromResult<string?>(null);
        public Task<bool> RemoveDefenderExclusionsAsync(IReadOnlyList<string> folders, IReadOnlyList<string> processes, CancellationToken ct) => Task.FromResult(true);
    }

    /// <param name="refuse">Answer like an Agent whose allowlist doesn't have cleanmgr yet (null result).</param>
    private sealed class Agent(Action? onRun = null, bool refuse = false) : IElevatedCommandBridge
    {
        private readonly ProcessResult? _result = refuse ? null : new ProcessResult(0, "", "");

        public bool IsConnected { get; set; } = true;
        public List<(string File, string[] Args, TimeSpan Timeout)> Runs { get; } = [];

        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null)
        {
            Runs.Add((fileName, arguments.ToArray(), timeout));
            onRun?.Invoke();
            return Task.FromResult(_result);
        }

        public Task<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) =>
            Task.FromResult<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?>(null);
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DriveHealth>?>(null);
    }
}
