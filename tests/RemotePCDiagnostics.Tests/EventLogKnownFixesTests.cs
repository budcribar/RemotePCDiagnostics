using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Storage;
using RemotePCDiagnostics.Core.Workflow;
using Xunit;

namespace RemotePCDiagnostics.Tests;

/// <summary>Known Windows errors from a real HP OmniBook (Dec 2026): Secure Boot certificate update errors, restore points thrown away
/// (Volsnap), and BitLocker's restart key message.</summary>
public sealed class EventLogKnownFixesTests
{
    private static WinEvent E(string provider, int id, string message, int minutes = 0) =>
        new(new DateTimeOffset(2026, 12, 11, 14, 0, 0, TimeSpan.Zero).AddMinutes(-minutes), "System", provider, id, 2, message, [], new Dictionary<string, string>());

    private static readonly WinEvent Sbat = E("Microsoft-Windows-TPM-WMI", 1796,
        "The Secure Boot update failed to update SBAT with error Unknown HResult Error code: 0x800700c1. For more information, please see https://go.microsoft.com/fwlink/?linkid=2169931");
    private static readonly WinEvent Blocked = E("Microsoft-Windows-TPM-WMI", 1802,
        "The Secure Boot update Option ROM CA 2023 (DB) was blocked due to a known firmware issue on the device. Check with your device vendor for a firmware update that addresses the issue.");
    private static readonly WinEvent NotApplied = E("Microsoft-Windows-TPM-WMI", 1801,
        "Updated Secure Boot certificates are available on this device but have not yet been applied to the firmware.");
    private static readonly WinEvent Deleted = E("Volsnap", 25,
        "The shadow copies of volume C: were deleted because the shadow copy storage could not grow in time.  Consider reducing the IO load on the system or choose a shadow copy storage volume that is not being shadow copied.");
    private static readonly WinEvent Aborted = E("Volsnap", 36,
        "The shadow copies of volume C: were aborted because the shadow copy storage could not grow due to a user imposed limit.");
    private static readonly WinEvent BitLocker = E("Microsoft-Windows-BitLocker-Driver", 24641,
        "An unexpected error was encountered attempting to retrieve the BitLocker volume master key during restart.");

    [Fact]
    public void SecureBootErrors_ExplainAndLinkTheBiosCheck()
    {
        foreach (var e in new[] { Sbat, Blocked, NotApplied })
        {
            var advice = KnownEventAdvice.For(e);
            Assert.NotNull(advice);
            Assert.True(advice.NeedsBiosCheck);
            Assert.Null(advice.Fix);
            Assert.Contains("BIOS", advice.Text);
        }
        Assert.Contains("SBAT", KnownEventAdvice.For(Sbat)!.Text);
        Assert.Contains("known problem", KnownEventAdvice.For(Blocked)!.Text);
        // TPM-WMI 1808 is success (information): no advice.
        Assert.Null(KnownEventAdvice.For(E("Microsoft-Windows-TPM-WMI", 1808, "This device has updated Secure Boot CA/keys.")));

        var system = AreaCard(EventLogModule.Build([Sbat, Blocked, NotApplied], []), "system");
        Assert.Equal(ModuleSlugs.BiosFirmware, system.RunCheck?.CheckId);
        Assert.Equal(KnownEventAdvice.BiosCheckButton, system.RunCheck?.ButtonText);
        Assert.All(system.Rows, r => Assert.StartsWith("What it means:", r.Detail));
    }

    [Fact]
    public void VolsnapErrors_OfferMoreRoomForRestorePoints_OnTheirDrive()
    {
        var failedToGrow = E("Microsoft-Windows-Volsnap", 35,
            "The shadow copies of volume C: were aborted because the shadow copy storage failed to grow.");
        var built = EventLogModule.Build([Deleted, Aborted, failedToGrow], []);
        var system = AreaCard(built, "system");
        Assert.Null(system.RunCheck);
        Assert.Equal(3, system.Rows.Count);
        foreach (var row in system.Rows)
        {
            var fix = Assert.Single(row.Actions!);
            Assert.Equal(RemediationKind.EnlargeRestorePointStorage, fix.Kind);
            Assert.Equal("C:", fix.Target);
            Assert.True(FixAccess.NeedsAgent(fix.Kind));
        }

        // The "Most frequent" (sources) card also offers the deduplicated fix directly on the Volsnap source row.
        var sources = AreaCard(built, "sources");
        var volsnapSourceRow = Assert.Single(sources.Rows, r => r.Values[0].Contains("Volsnap", StringComparison.OrdinalIgnoreCase) && r.Values[0] == "Volsnap");
        var sourceFix = Assert.Single(volsnapSourceRow.Actions!);
        Assert.Equal(RemediationKind.EnlargeRestorePointStorage, sourceFix.Kind);
        Assert.Equal("C:", sourceFix.Target);
        Assert.Contains("What it means:", volsnapSourceRow.Detail);

        // Without the Agent the fix isn't offered (the app never runs as admin).
        var noAgent = FixAccess.Offerable(EventLogModule.Build([Aborted], []), agent: false);
        Assert.Null(AreaCard(noAgent!, "system").Rows[0].Actions);
        Assert.Null(AreaCard(noAgent!, "sources").Rows[0].Actions);
    }

    [Theory]
    [InlineData("The shadow copies of volume D: were aborted", "D:")]
    [InlineData("The shadow copies of volume c: were deleted", "C:")]
    [InlineData("The shadow copies of volume \\\\?\\Volume{1} were deleted", null)]
    [InlineData("no drive here", null)]
    public void DriveIn_ReadsTheDriveLetter(string message, string? drive) => Assert.Equal(drive, KnownEventAdvice.DriveIn(message));

    [Fact]
    public void BitLockerRestartKeyError_IsLikelyBenign()
    {
        Assert.Contains("recovery key", EventLogModule.BenignReason(BitLocker));
        var report = EventLogModule.Build([BitLocker, BitLocker with { Time = BitLocker.Time.AddDays(-1) }], []);
        Assert.Empty(AreaCard(report, "system").Rows);
        Assert.Single(AreaCard(report, "benign").Rows);
        // Other BitLocker errors stay real.
        Assert.Null(EventLogModule.BenignReason(E("Microsoft-Windows-BitLocker-Driver", 24620, "BitLocker Drive Encryption recovery was triggered.")));
    }

    private static AreaCard AreaCard(AreaReport r, string id) => r.Cards.Single(c => c.Id == id);

    // ---- Agent side ----

    private sealed class FakeHost(ShadowStorageInfo? info) : AgentShadowStorage.IHost
    {
        public List<ulong> Sets { get; } = [];
        public ShadowStorageInfo? Read(string driveLetter) => info;
        public string? SetMax(string driveLetter, ulong maxBytes)
        {
            Sets.Add(maxBytes);
            info = info! with { MaxBytes = maxBytes };
            return null;
        }
    }

    private const ulong Gb = 1024UL * 1024 * 1024;

    [Fact]
    public void Agent_Grow_RaisesTheLimitTo10Percent_NeverLowersIt()
    {
        var host = new FakeHost(new(5 * Gb, 4 * Gb, 500 * Gb));
        var r = AgentShadowStorage.Run(new ShadowStorageAction("grow", "C"), host);
        Assert.Equal(0, r.ExitCode);
        Assert.Equal([50 * Gb], host.Sets);
        var a = RemediationService.ReadShadowStorageAnswer(r.StdOut)!;
        Assert.True(a.Changed);
        Assert.Equal(5 * Gb, a.BeforeBytes);
        Assert.Equal(50 * Gb, a.AfterBytes);

        var big = new FakeHost(new(80 * Gb, 4 * Gb, 500 * Gb));
        Assert.False(RemediationService.ReadShadowStorageAnswer(AgentShadowStorage.Run(new ShadowStorageAction("grow", "C"), big).StdOut)!.Changed);
        Assert.Empty(big.Sets);
        var unbounded = new FakeHost(new(ShadowStorageSize.Unbounded, 4 * Gb, 500 * Gb));
        AgentShadowStorage.Run(new ShadowStorageAction("grow", "C"), unbounded);
        Assert.Empty(unbounded.Sets);
    }

    [Fact]
    public void Agent_Grow_WithSystemProtectionOff_Fails_AndSetRefusesTinySizes()
    {
        var off = AgentShadowStorage.Run(new ShadowStorageAction("grow", "C"), new FakeHost(null));
        Assert.NotEqual(0, off.ExitCode);
        Assert.Contains("System Protection is off", off.StdErr);
        Assert.False(RemediationService.ReadShadowStorageAnswer(AgentShadowStorage.Run(new ShadowStorageAction("read", "C"), new FakeHost(null)).StdOut)!.Found);

        Assert.NotNull(AgentScripts.Plan(AgentScripts.Of(AgentScripts.ShadowStorage, "grow", "C"), null, out _));
        Assert.NotNull(AgentScripts.Plan(AgentScripts.Of(AgentScripts.ShadowStorage, "set", "C", (5 * Gb).ToString()), null, out _));
        Assert.NotNull(AgentScripts.Plan(AgentScripts.Of(AgentScripts.ShadowStorage, "set", "C", ulong.MaxValue.ToString()), null, out _));
        Assert.Null(AgentScripts.Plan(AgentScripts.Of(AgentScripts.ShadowStorage, "set", "C", "1000"), null, out _));
        Assert.Null(AgentScripts.Plan(AgentScripts.Of(AgentScripts.ShadowStorage, "set", "C", "-5"), null, out _));
        Assert.Null(AgentScripts.Plan(AgentScripts.Of(AgentScripts.ShadowStorage, "grow", "C", "5"), null, out _));
        Assert.Null(AgentScripts.Plan(AgentScripts.Of(AgentScripts.ShadowStorage, "delete", "C"), null, out _));
        Assert.Null(AgentScripts.Plan(AgentScripts.Of(AgentScripts.ShadowStorage, "grow", "CD"), null, out _));
    }

    // ---- App side: fix, journal, undo ----

    [Fact]
    public async Task EnlargeRestorePointStorage_RunsThroughTheAgent_JournalsTheOldLimit_AndUndoSetsItBack()
    {
        var ct = TestContext.Current.CancellationToken;
        var host = new FakeHost(new(5 * Gb, 4 * Gb, 500 * Gb));
        var bridge = new AgentBridge(script =>
        {
            var plan = AgentScripts.Plan(script, null, out var refusal);
            return plan?.Native is ShadowStorageAction a ? AgentShadowStorage.Run(a, host) : new ProcessResult(1, "", refusal ?? "no");
        });
        var runner = new SystemCommandRunner(new NoLauncher(), elevatedBridge: bridge, isProcessElevated: () => false, scripted: false);
        var journal = new MemoryChangeJournal();
        var service = new RemediationService(runner, journal: journal);

        var action = new AreaAction(RemediationKind.EnlargeRestorePointStorage, "Give restore points more room", "C:", "Restore point storage on C:");
        Assert.True(service.Plan(action).Allowed);
        var result = await service.ExecuteAsync(action, ct);
        Assert.True(result.Success, result.Message);
        Assert.Contains("can now use up to 50 GB", result.Message);
        Assert.Equal(["read", "grow"], bridge.Scripts.Select(s => s.Args![0]));

        var change = Assert.Single(journal.All);
        Assert.Equal(ChangeKind.ShadowStorage, change.Kind);
        Assert.Equal("C", change.Target);
        Assert.Equal((5 * Gb).ToString(), change.Previous);
        Assert.Equal(UndoSupport.Full, Undoability.Of(RemediationKind.EnlargeRestorePointStorage));
        Assert.Equal("enlargerestorepointstorage", FixKeys.Of(RemediationKind.EnlargeRestorePointStorage));

        var undo = await new UndoService(journal, runner).UndoAllAsync("test", ct);
        Assert.True(Assert.Single(undo.Items).Success);
        Assert.Equal("set", bridge.Scripts[^1].Args![0]);
        Assert.Equal(5 * Gb, host.Sets[^1]);
    }

    [Fact]
    public async Task EnlargeRestorePointStorage_AlreadyLarge_ChangesNothing_AndJournalsNothing()
    {
        var ct = TestContext.Current.CancellationToken;
        var host = new FakeHost(new(60 * Gb, 4 * Gb, 500 * Gb));
        var bridge = new AgentBridge(script => AgentScripts.Plan(script, null, out _)?.Native is ShadowStorageAction a
            ? AgentShadowStorage.Run(a, host) : new ProcessResult(1, "", "no"));
        var runner = new SystemCommandRunner(new NoLauncher(), elevatedBridge: bridge, isProcessElevated: () => false, scripted: false);
        var journal = new MemoryChangeJournal();
        var result = await new RemediationService(runner, journal: journal).ExecuteAsync(
            new AreaAction(RemediationKind.EnlargeRestorePointStorage, "Give restore points more room", "C:", "Restore point storage on C:"), ct);
        Assert.True(result.Success);
        Assert.Contains("nothing changed", result.Message);
        Assert.Empty(journal.All);
        Assert.Empty(host.Sets);
    }

    [Theory]
    [InlineData(RemotePCDiagnostics.Core.Security.SecurityFixes.Hvci, true)]
    [InlineData(RemotePCDiagnostics.Core.Security.SecurityFixes.Vbs, true)]
    [InlineData(RemotePCDiagnostics.Core.Security.SecurityFixes.SmbV1, true)]
    [InlineData(RemotePCDiagnostics.Core.Security.SecurityFixes.Llmnr, false)]
    public async Task A_security_setting_that_needs_a_restart_says_so_in_its_undo_record(string key, bool restart)
    {
        var ct = TestContext.Current.CancellationToken;
        var bridge = new AgentBridge(_ => new ProcessResult(0, "1", ""));
        var runner = new SystemCommandRunner(new NoLauncher(), elevatedBridge: bridge, isProcessElevated: () => false, scripted: false);
        var journal = new MemoryChangeJournal();
        await new RemediationService(runner, journal: journal).ExecuteAsync(
            new AreaAction(RemediationKind.ApplySecuritySetting, "Fix", key, key), ct);
        Assert.Equal(restart, Assert.Single(journal.All).NeedsRestart);
    }

    private sealed class NoLauncher : IProcessLauncher
    {
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct) =>
            Task.FromResult(new ProcessResult(0, "", ""));
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? onOutputLine) =>
            RunAsync(fileName, arguments, timeout, ct);
    }

    private sealed class AgentBridge(Func<AdminPipeScript, ProcessResult> handler) : IElevatedCommandBridge
    {
        public List<AdminPipeScript> Scripts { get; } = [];
        public bool IsConnected => true;
        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null) =>
            Task.FromResult<ProcessResult?>(new ProcessResult(0, "", ""));
        public Task<ProcessResult> RunAgentScriptAsync(AdminPipeScript script, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null)
        {
            Scripts.Add(script);
            return Task.FromResult(handler(script));
        }
        public Task<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) =>
            Task.FromResult<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?>(null);
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DriveHealth>?>(null);
    }
}
