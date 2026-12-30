using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Storage;
using RemotePCDiagnostics.Modules.WindowsMaintenance;
using Xunit;

namespace RemotePCDiagnostics.Tests;

public sealed class Batch4WindowsMaintenanceTests
{
    private static readonly Uri AdminUri = new("https://mcp.peakswc.com");
    private static readonly DateTimeOffset Now = new(2026, 11, 25, 18, 0, 0, TimeSpan.Zero);

    // -------------------------------------------------------------------------
    // Pending restart on existing PendingUpdates card
    // -------------------------------------------------------------------------

    [Fact]
    public void PendingUpdates_ReadRegistryRebootReasons_DetectsCbsWuAndPendingFileRename()
    {
        var reasons = PendingUpdates.ReadRegistryRebootReasons(
            hklmKeyExists: path => path == PendingUpdates.CbsRebootPendingKey || path == PendingUpdates.WuRebootRequiredKey,
            hklmNonEmptyMultiString: (path, val) => path == PendingUpdates.SessionManagerKey && val == PendingUpdates.PendingFileRenameValue);

        Assert.Equal(3, reasons.Count);
        Assert.Contains(reasons, r => r.Contains("CBS", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(reasons, r => r.Contains("Windows Update", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(reasons, r => r.Contains("file rename", StringComparison.OrdinalIgnoreCase));

        var list = new PendingUpdateList([], RebootRequired: true, RebootReasons: reasons);
        var card = PendingUpdates.Card(list, drivers: false);
        Assert.Equal(PendingUpdates.SoftwareCardId, card.Id);
        Assert.Contains("CBS", card.Meta, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(card.Actions ?? [], a => a.Kind == RemediationKind.ScheduleCleanRestart);
    }

    // -------------------------------------------------------------------------
    // Clock card tests (all v8 Batch 4 requirements)
    // -------------------------------------------------------------------------

    [Fact]
    public async Task Clock_Corroborated90sOffset_WarnsAndExposesNoResyncAction()
    {
        // PC clock is 90s ahead of HTTPS server Date across two fresh, low-latency responses.
        var prober = new SequenceClockProber(
            new ClockHttpsSample(ClockProbeStatus.Ok, Now, Now.AddMilliseconds(120), Now.AddSeconds(-90)),
            new ClockHttpsSample(ClockProbeStatus.Ok, Now.AddSeconds(1), Now.AddSeconds(1).AddMilliseconds(140), Now.AddSeconds(-89)));

        var w32tm = new W32tmStatus("time.windows.com", Now.AddHours(-2), null, false);
        var clock = await WindowsMaintenanceModule.AssessClockAsync(prober, AdminUri, () => true, () => Now, w32tm, CancellationToken.None);

        Assert.True(clock.OffsetWarning);
        Assert.False(clock.Offline);
        Assert.False(clock.CertificateTimeInvalid);
        Assert.NotNull(clock.CorroboratedOffsetSeconds);
        Assert.InRange(clock.CorroboratedOffsetSeconds!.Value, 88, 92);

        var report = WindowsMaintenanceModule.Build(clock, new(true, 0, []), new(true, [], false), new(1, "Windows", "LAN"));
        var card = Assert.Single(report.Cards, c => c.Id == "clock");
        Assert.Equal(AreaLevel.Warning, card.Level);
        Assert.Null(card.Actions); // Batch 4 exposes no resync action.
    }

    [Fact]
    public async Task Clock_ExpiredServerOrIntermediateCert_ShowsExactCertTimeMessageWithoutBlamingClockAlone()
    {
        var prober = new SequenceClockProber(
            new ClockHttpsSample(ClockProbeStatus.CertificateTimeInvalid, Now, Now.AddMilliseconds(80), null, Error: "NotTimeValid"));

        var clock = await WindowsMaintenanceModule.AssessClockAsync(prober, AdminUri, () => true, () => Now, null, CancellationToken.None);

        Assert.True(clock.CertificateTimeInvalid);
        Assert.False(clock.OffsetWarning);
        Assert.Equal(WindowsMaintenanceModule.CertTimeFailedMessage, clock.OffsetSummary);

        var report = WindowsMaintenanceModule.Build(clock, new(true, 0, []), new(true, [], false), new(1, "Windows", "LAN"));
        var card = Assert.Single(report.Cards, c => c.Id == "clock");
        Assert.Equal(AreaLevel.Warning, card.Level);
        Assert.Equal(WindowsMaintenanceModule.CertTimeFailedMessage, card.Headline);
        Assert.Null(card.Actions);
    }

    [Fact]
    public async Task Clock_PossibleSkewWithoutCorroboration_TreatsAsUnavailableAndDoesNotWarn()
    {
        // Sample 1 shows +90s, Sample 2 shows +10s -> conflicting samples -> unavailable.
        var conflicting = new SequenceClockProber(
            new ClockHttpsSample(ClockProbeStatus.Ok, Now, Now.AddMilliseconds(100), Now.AddSeconds(-90)),
            new ClockHttpsSample(ClockProbeStatus.Ok, Now.AddSeconds(1), Now.AddSeconds(1).AddMilliseconds(100), Now.AddSeconds(-9)));

        var c1 = await WindowsMaintenanceModule.AssessClockAsync(conflicting, AdminUri, () => true, () => Now, null, CancellationToken.None);
        Assert.False(c1.OffsetWarning);
        Assert.Null(c1.CorroboratedOffsetSeconds);
        Assert.Equal(WindowsMaintenanceModule.ClockUnavailableMessage, c1.OffsetSummary);

        // Only one valid sample, second fails -> uncorroborated -> unavailable.
        var singleOnly = new SequenceClockProber(
            new ClockHttpsSample(ClockProbeStatus.Ok, Now, Now.AddMilliseconds(100), Now.AddSeconds(-90)),
            new ClockHttpsSample(ClockProbeStatus.NetworkOrTlsError, Now.AddSeconds(1), Now.AddSeconds(2), null, Error: "timeout"));

        var c2 = await WindowsMaintenanceModule.AssessClockAsync(singleOnly, AdminUri, () => true, () => Now, null, CancellationToken.None);
        Assert.False(c2.OffsetWarning);
        Assert.False(c2.Offline); // Network is available, so must NOT say offline!
        Assert.Equal(WindowsMaintenanceModule.ClockUnavailableMessage, c2.OffsetSummary);
    }

    [Fact]
    public async Task Clock_StaleLocalSync_WarnsAndShowsSyncAgeAndSourceSeparately()
    {
        var w32tmOut = """
            Leap Indicator: 0(no warning)
            Stratum: 3 (secondary reference - syncd by (S)NTP)
            Last Successful Sync Time: 2026-11-10 12:00:00
            Source: time.windows.com,0x9
            """;
        var parsed = WindowsMaintenanceModule.ParseW32tmOutput(w32tmOut);
        Assert.NotNull(parsed);
        Assert.Equal("time.windows.com,0x9", parsed!.Source);
        Assert.NotNull(parsed.LastSuccessfulSyncUtc);

        var healthyHttps = new SequenceClockProber(
            new ClockHttpsSample(ClockProbeStatus.Ok, Now, Now.AddMilliseconds(80), Now),
            new ClockHttpsSample(ClockProbeStatus.Ok, Now.AddSeconds(1), Now.AddSeconds(1).AddMilliseconds(90), Now.AddSeconds(1)));

        var clock = await WindowsMaintenanceModule.AssessClockAsync(healthyHttps, AdminUri, () => true, () => Now, parsed, CancellationToken.None);
        Assert.False(clock.OffsetWarning);
        Assert.True(clock.StaleSyncWarning);

        var report = WindowsMaintenanceModule.Build(clock, new(true, 0, []), new(true, [], false), new(1, "Windows", "LAN"));
        var card = Assert.Single(report.Cards, c => c.Id == "clock");
        Assert.Equal(AreaLevel.Warning, card.Level);
        Assert.Contains(card.Rows, r => r.Values[0] == "Last time sync" && r.Values[1].Contains("days ago"));
        Assert.Contains(card.Rows, r => r.Values[0] == "Time source" && r.Values[1] == "time.windows.com");
        Assert.Null(card.Actions);
    }

    [Fact]
    public async Task Clock_MissingOrStaleDateHeaderOrHighRtt_IsUnavailable()
    {
        // Missing Date header
        var missingDate = new SequenceClockProber(
            new ClockHttpsSample(ClockProbeStatus.Ok, Now, Now.AddMilliseconds(100), null),
            new ClockHttpsSample(ClockProbeStatus.Ok, Now, Now.AddMilliseconds(100), null));
        var c1 = await WindowsMaintenanceModule.AssessClockAsync(missingDate, AdminUri, () => true, () => Now, null, CancellationToken.None);
        Assert.Equal(WindowsMaintenanceModule.ClockUnavailableMessage, c1.OffsetSummary);
        Assert.False(c1.OffsetWarning);

        // Stale cached response (Age > 5s)
        var staleAge = new SequenceClockProber(
            new ClockHttpsSample(ClockProbeStatus.Ok, Now, Now.AddMilliseconds(100), Now.AddSeconds(-120), AgeHeader: TimeSpan.FromSeconds(30)),
            new ClockHttpsSample(ClockProbeStatus.Ok, Now, Now.AddMilliseconds(100), Now.AddSeconds(-120), AgeHeader: TimeSpan.FromSeconds(30)));
        var c2 = await WindowsMaintenanceModule.AssessClockAsync(staleAge, AdminUri, () => true, () => Now, null, CancellationToken.None);
        Assert.Equal(WindowsMaintenanceModule.ClockUnavailableMessage, c2.OffsetSummary);
        Assert.False(c2.OffsetWarning);

        // Excessive RTT (> 2.5s timing uncertainty)
        var slowRtt = new SequenceClockProber(
            new ClockHttpsSample(ClockProbeStatus.Ok, Now, Now.AddSeconds(4), Now.AddSeconds(-120)),
            new ClockHttpsSample(ClockProbeStatus.Ok, Now, Now.AddSeconds(4), Now.AddSeconds(-120)));
        var c3 = await WindowsMaintenanceModule.AssessClockAsync(slowRtt, AdminUri, () => true, () => Now, null, CancellationToken.None);
        Assert.Equal(WindowsMaintenanceModule.ClockUnavailableMessage, c3.OffsetSummary);
        Assert.False(c3.OffsetWarning);
    }

    [Fact]
    public async Task Clock_TrueOfflineOperation_ReportsOfflineWithoutProbing()
    {
        var prober = new SequenceClockProber();
        var clock = await WindowsMaintenanceModule.AssessClockAsync(prober, AdminUri, () => false, () => Now, null, CancellationToken.None);

        Assert.True(clock.Offline);
        Assert.False(clock.OffsetWarning);
        Assert.Equal(0, prober.Calls);
        Assert.Contains("Offline", clock.OffsetSummary, StringComparison.OrdinalIgnoreCase);
    }

    // -------------------------------------------------------------------------
    // hosts file, Restore points, Delivery Optimization
    // -------------------------------------------------------------------------

    [Fact]
    public void HostsFile_CountsNonCommentLinesAndListsNonLocalhostEntries()
    {
        var content = """
            # Copyright Microsoft Corp.
            127.0.0.1       localhost
            ::1             localhost
            10.0.0.5        intranet.local  app.local # custom
            0.0.0.0         ads.example.test
            """;

        var parsed = WindowsMaintenanceModule.ParseHostsContent(content);
        Assert.True(parsed.Readable);
        Assert.Equal(4, parsed.NonCommentLineCount);
        Assert.Equal(3, parsed.NonLocalhostEntries.Count);
        Assert.Contains(parsed.NonLocalhostEntries, e => e.Ip == "10.0.0.5" && e.Hostname == "intranet.local");
        Assert.Contains(parsed.NonLocalhostEntries, e => e.Ip == "10.0.0.5" && e.Hostname == "app.local");
        Assert.Contains(parsed.NonLocalhostEntries, e => e.Ip == "0.0.0.0" && e.Hostname == "ads.example.test");
    }

    [Fact]
    public void WmiQueryPolicy_AllowsRootDefaultSystemRestore_AndDeliveryOptimizationDescriptions()
    {
        Assert.Null(WmiQueryPolicy.Problem(@"root\default", "SELECT SequenceNumber, Description, CreationTime FROM SystemRestore"));
        Assert.Contains("no peering", WindowsMaintenanceModule.DescribeDeliveryOptimizationMode(0), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("local network", WindowsMaintenanceModule.DescribeDeliveryOptimizationMode(1), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("internet", WindowsMaintenanceModule.DescribeDeliveryOptimizationMode(3), StringComparison.OrdinalIgnoreCase);
        Assert.Equal("time.windows.com", WindowsMaintenanceModule.CleanTimeSource("time.windows.com,0x9"));
        Assert.Equal("Local CMOS Clock", WindowsMaintenanceModule.CleanTimeSource("Local CMOS Clock"));
    }

    [Fact]
    public void RestorePointsCard_OffersEnableSystemProtectionWhenOff_CreateRestorePointWhenOn_AndNothingWithoutAgent()
    {
        var healthyClock = new ClockAssessment(false, false, 0, false, "Within a few seconds of HTTPS server time",
            new W32tmStatus("time.windows.com", Now, null, false), TimeSpan.Zero, false);
        var hosts = new HostsFileStatus(true, 0, []);
        var dopt = new DeliveryOptimizationStatus(1, "Windows", "LAN");

        // System Protection off with Agent -> offers EnableSystemProtection
        var offReport = WindowsMaintenanceModule.Build(healthyClock, hosts, new(false, [], AgentRequired: false), dopt);
        var offCard = Assert.Single(offReport.Cards, c => c.Id == "restore-points");
        Assert.Equal(AreaLevel.Warning, offCard.Level);
        var enableAction = Assert.Single(offCard.Actions!);
        Assert.Equal(RemediationKind.EnableSystemProtection, enableAction.Kind);
        Assert.Equal("Turn on System Protection", enableAction.ButtonText);
        Assert.True(FixAccess.NeedsAgent(RemediationKind.EnableSystemProtection));

        // System Protection on with Agent -> offers CreateRestorePoint
        var onReport = WindowsMaintenanceModule.Build(healthyClock, hosts, new(true, [], AgentRequired: false), dopt);
        var onCard = Assert.Single(onReport.Cards, c => c.Id == "restore-points");
        var checkpointAction = Assert.Single(onCard.Actions!);
        Assert.Equal(RemediationKind.CreateRestorePoint, checkpointAction.Kind);
        Assert.Equal("Create restore point", checkpointAction.ButtonText);
        Assert.True(FixAccess.NeedsAgent(RemediationKind.CreateRestorePoint));

        // System Protection on with tight shadow storage (below Windows' 2% default) and no restore point -> warns and offers both
        const ulong gb = 1024UL * 1024 * 1024;
        var tightReport = WindowsMaintenanceModule.Build(
            healthyClock, hosts, new(true, [], AgentRequired: false, ShadowStorage: new ShadowStorageInfo(5 * gb, 4 * gb, 500 * gb)), dopt, Now);
        var tightCard = Assert.Single(tightReport.Cards, c => c.Id == "restore-points");
        Assert.Equal(AreaLevel.Warning, tightCard.Level);
        Assert.Contains("storage limit is small", tightCard.Headline);
        Assert.Contains("storage limit is small", tightReport.Summary);
        Assert.Contains(tightCard.Rows, r => r.Values[0] == "Restore point storage" && r.Values[1].Contains("1% of the drive"));
        Assert.Equal(
            [RemediationKind.EnlargeRestorePointStorage, RemediationKind.CreateRestorePoint],
            tightCard.Actions!.Select(a => a.Kind).ToArray());

        // Tight shadow storage WITH an existing recent restore point (< 24h) -> headline still explains why it warns, and omits CreateRestorePoint
        var tightWithRecentReport = WindowsMaintenanceModule.Build(
            healthyClock, hosts,
            new(true, [new(2, "Windows Update", Now.AddHours(-3))], AgentRequired: false, ShadowStorage: new ShadowStorageInfo(5 * gb, 4 * gb, 500 * gb)),
            dopt, Now);
        var tightWithRecentCard = Assert.Single(tightWithRecentReport.Cards, c => c.Id == "restore-points");
        Assert.Equal(AreaLevel.Warning, tightWithRecentCard.Level);
        Assert.Contains("storage limit is small", tightWithRecentCard.Headline);
        Assert.Contains("Windows Update", tightWithRecentCard.Headline);
        Assert.Contains("Last restore point 3 hours ago", tightWithRecentCard.Meta);
        Assert.Equal([RemediationKind.EnlargeRestorePointStorage], tightWithRecentCard.Actions!.Select(a => a.Kind).ToArray());

        // Windows' ~2% default (~19.1 GiB) on a 1 TB drive -> Ok, no false warning, and skips CreateRestorePoint when < 24h old
        var largeDriveRecentReport = WindowsMaintenanceModule.Build(
            healthyClock, hosts,
            new(true, [new(3, "Windows Update", Now.AddHours(-6))], AgentRequired: false, ShadowStorage: new ShadowStorageInfo(19 * gb, 6 * gb, 954 * gb)),
            dopt, Now);
        var largeDriveRecentCard = Assert.Single(largeDriveRecentReport.Cards, c => c.Id == "restore-points");
        Assert.Equal(AreaLevel.Ok, largeDriveRecentCard.Level);
        Assert.Equal("Last restore point: Windows Update", largeDriveRecentCard.Headline);
        Assert.Null(largeDriveRecentCard.Actions);

        // Windows' 2% default never warns, whatever the drive size; a limit someone set below it does
        foreach (var capacity in new[] { 119 * gb, 238 * gb, 476 * gb, 954 * gb })
        {
            Assert.False(ShadowStorageSize.IsTight(new(capacity / 100 * 2, gb, capacity)));
            Assert.True(ShadowStorageSize.IsTight(new(capacity / 100, gb, capacity)));
        }
        // Windows caps its default at 50 GB, about 1.3% of a 4 TB drive; no limit is never tight
        Assert.False(ShadowStorageSize.IsTight(new(50_000_000_000, gb, 3725 * gb)));
        Assert.False(ShadowStorageSize.IsTight(new(ShadowStorageSize.Unbounded, gb, 476 * gb)));

        // System Protection on with ample shadow storage and an older restore point (>= 24h) -> Ok, offers CreateRestorePoint only
        var ampleReport = WindowsMaintenanceModule.Build(
            healthyClock, hosts,
            new(true, [new(1, "Auto", Now.AddHours(-30))], AgentRequired: false, ShadowStorage: new ShadowStorageInfo(50 * gb, 8 * gb, 500 * gb)),
            dopt, Now);
        var ampleCard = Assert.Single(ampleReport.Cards, c => c.Id == "restore-points");
        Assert.Equal(AreaLevel.Ok, ampleCard.Level);
        Assert.Equal([RemediationKind.CreateRestorePoint], ampleCard.Actions!.Select(a => a.Kind).ToArray());

        // Without Agent -> no actions offered
        var noAgentReport = WindowsMaintenanceModule.Build(healthyClock, hosts, new(false, null, AgentRequired: true), dopt);
        var noAgentCard = Assert.Single(noAgentReport.Cards, c => c.Id == "restore-points");
        Assert.Null(noAgentCard.Actions);
    }

    [Fact]
    public void AgentScripts_SystemProtection_ValidatesVerbAndDriveLetter()
    {
        var enablePlan = AgentScripts.Plan(AgentScripts.Of(AgentScripts.SystemProtection, "enable", "C:"), null, out var err1);
        Assert.Null(err1);
        var enableAction = Assert.IsType<SystemProtectionAction>(enablePlan?.Native);
        Assert.Equal("enable", enableAction.Verb);
        Assert.Equal("C", enableAction.DriveLetter);

        var disablePlan = AgentScripts.Plan(AgentScripts.Of(AgentScripts.SystemProtection, "disable", "D"), null, out var err2);
        Assert.Null(err2);
        Assert.Equal("disable", Assert.IsType<SystemProtectionAction>(disablePlan?.Native).Verb);

        var cpPlan = AgentScripts.Plan(AgentScripts.Of(AgentScripts.SystemProtection, "checkpoint", "C"), null, out var err3);
        Assert.Null(err3);
        Assert.Equal("checkpoint", Assert.IsType<SystemProtectionAction>(cpPlan?.Native).Verb);

        // Rejects invalid verbs, multiple drives, and shell injection
        Assert.Null(AgentScripts.Plan(AgentScripts.Of(AgentScripts.SystemProtection, "delete", "C"), null, out _));
        Assert.Null(AgentScripts.Plan(AgentScripts.Of(AgentScripts.SystemProtection, "enable", "CD"), null, out _));
        Assert.Null(AgentScripts.Plan(AgentScripts.Of(AgentScripts.SystemProtection, "enable", "123"), null, out _));
    }

    [Fact]
    public async Task EnableSystemProtection_ExecutesJournalsAndUndoes_AndCreateRestorePointHandlesThrottle()
    {
        var ct = TestContext.Current.CancellationToken;
        var checkpointCreated = true;
        var bridge = new FakeSystemProtectionBridge(script => script.Args![0] switch
        {
            "enable" => new ProcessResult(0, """{"Drive":"C:","Enabled":true}""", ""),
            "disable" => new ProcessResult(0, """{"Drive":"C:","Enabled":false}""", ""),
            "checkpoint" => new ProcessResult(0, checkpointCreated ? """{"Created":true,"Count":1}""" : """{"Created":false,"Count":1}""", ""),
            _ => new ProcessResult(1, "", "unexpected"),
        });
        var runner = new SystemCommandRunner(new FakeLauncher(), elevatedBridge: bridge, isProcessElevated: () => false, scripted: false);
        var journal = new MemoryChangeJournal();
        var service = new RemediationService(runner, journal: journal);

        // 1. Enable System Protection
        var enableAction = new AreaAction(RemediationKind.EnableSystemProtection, "Turn on System Protection", "C:", "System Protection on C:");
        Assert.True(service.Plan(enableAction).Allowed);
        var enableResult = await service.ExecuteAsync(enableAction, ct);
        Assert.True(enableResult.Success);
        Assert.Contains("Turned on System Protection on C:", enableResult.Message);
        Assert.Single(bridge.Scripts);
        Assert.Equal("enable", bridge.Scripts[0].Args![0]);
        Assert.Equal("C", bridge.Scripts[0].Args![1]);

        // Journaled for Undo
        var change = Assert.Single(journal.All);
        Assert.Equal(ChangeKind.SystemProtection, change.Kind);
        Assert.Equal("C", change.Target);
        Assert.Equal("off", change.Previous);
        Assert.Equal(UndoSupport.Full, Undoability.Of(RemediationKind.EnableSystemProtection));

        // 2. Undo turns System Protection back off through Agent
        var undo = new UndoService(journal, runner);
        var undoResults = await undo.UndoAllAsync("test", ct);
        Assert.True(Assert.Single(undoResults.Items).Success);
        Assert.Equal(2, bridge.Scripts.Count);
        Assert.Equal("disable", bridge.Scripts[1].Args![0]);
        Assert.Equal("C", bridge.Scripts[1].Args![1]);

        // 3. CreateRestorePoint (created vs 24h throttled)
        var cpAction = new AreaAction(RemediationKind.CreateRestorePoint, "Create restore point", "C:", "Restore point on C:");
        Assert.True(service.Plan(cpAction).Allowed);
        var cp1 = await service.ExecuteAsync(cpAction, ct);
        Assert.True(cp1.Success);
        Assert.False(cp1.Skipped);
        Assert.Contains("Created a System Restore point", cp1.Message);

        checkpointCreated = false;
        var cp2 = await service.ExecuteAsync(cpAction, ct);
        Assert.True(cp2.Success);
        Assert.True(cp2.Skipped);
        Assert.Contains("24 hours", cp2.Message);
    }

    [Fact]
    public void AgentSystemProtection_Run_HandlesEnableDisableCheckpointAndErrors()
    {
        var host = new FakeSystemProtectionHost();

        var enable = AgentSystemProtection.Run(new SystemProtectionAction("enable", "C"), host);
        Assert.Equal(0, enable.ExitCode);
        Assert.Equal(@"C:\", host.LastEnabledDrive);
        Assert.Contains("\"Enabled\":true", enable.StdOut);

        var disable = AgentSystemProtection.Run(new SystemProtectionAction("disable", "C"), host);
        Assert.Equal(0, disable.ExitCode);
        Assert.Equal(@"C:\", host.LastDisabledDrive);
        Assert.Contains("\"Enabled\":false", disable.StdOut);

        var cpCreated = AgentSystemProtection.Run(new SystemProtectionAction("checkpoint", "C"), host);
        Assert.Equal(0, cpCreated.ExitCode);
        Assert.Contains("\"Created\":true", cpCreated.StdOut);

        // Storage cap eviction: count stays the same, but SequenceNumber advances -> still Created=true.
        host.EvictOldestOnCheckpoint = true;
        var cpEvicted = AgentSystemProtection.Run(new SystemProtectionAction("checkpoint", "C"), host);
        Assert.Equal(0, cpEvicted.ExitCode);
        Assert.Contains("\"Created\":true", cpEvicted.StdOut);

        host.EvictOldestOnCheckpoint = false;
        host.IncrementOnCheckpoint = false;
        var cpThrottled = AgentSystemProtection.Run(new SystemProtectionAction("checkpoint", "C"), host);
        Assert.Equal(0, cpThrottled.ExitCode);
        Assert.Contains("\"Created\":false", cpThrottled.StdOut);

        host.ReturnCode = 1260;
        var blocked = AgentSystemProtection.Run(new SystemProtectionAction("enable", "C"), host);
        Assert.Equal(1, blocked.ExitCode);
        Assert.Contains("policy", blocked.StdErr, StringComparison.OrdinalIgnoreCase);

        Assert.True(typeof(AgentSystemProtection.WindowsHost).IsDefined(typeof(RemotePCDiagnostics.Core.Simulation.HardwareAccessAttribute), inherit: false));
    }

    [Fact]
    public void Build_SummaryLeadsWithRestoreWarningAheadOfClockChecked()
    {
        var okClock = new ClockAssessment(false, false, 0.5, false, "Within a few seconds of HTTPS server time", null, null, false);
        var cleanHosts = new HostsFileStatus(true, 0, []);
        var dopt = new DeliveryOptimizationStatus(null, "Default", "Default (Windows managed)");

        var tight = new RestorePointsStatus(
            true,
            [new RestorePointInfo(1, "Windows Update", DateTimeOffset.UtcNow.AddHours(-2))],
            AgentRequired: false,
            ShadowStorage: new ShadowStorageInfo(MaxBytes: 2UL << 30, UsedBytes: 1UL << 30, CapacityBytes: 500UL << 30));

        var report = WindowsMaintenanceModule.Build(okClock, cleanHosts, tight, dopt);

        Assert.Equal(DiagnosticStatus.Warning, report.Status);
        Assert.StartsWith("Restore point storage limit is small", report.Summary, StringComparison.Ordinal);
        Assert.Contains("Clock checked", report.Summary, StringComparison.Ordinal);
    }

    private sealed class FakeSystemProtectionHost : AgentSystemProtection.IHost
    {
        public string? LastEnabledDrive { get; private set; }
        public string? LastDisabledDrive { get; private set; }
        public bool IncrementOnCheckpoint { get; set; } = true;
        public bool EvictOldestOnCheckpoint { get; set; }
        public uint ReturnCode { get; set; }
        private int _count;
        private uint _seq;

        public uint Enable(string driveRoot) { LastEnabledDrive = driveRoot; return ReturnCode; }
        public uint Disable(string driveRoot) { LastDisabledDrive = driveRoot; return ReturnCode; }
        public uint CreateRestorePoint(string description, uint restorePointType, uint eventType)
        {
            if (ReturnCode == 0 && IncrementOnCheckpoint)
            {
                _seq++;
                if (!EvictOldestOnCheckpoint) _count++;
            }
            return ReturnCode;
        }
        public AgentSystemProtection.RestorePointSummary ReadRestorePoints() => new(_count, _seq);
    }

    private sealed class FakeLauncher : IProcessLauncher
    {
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct) =>
            Task.FromResult(new ProcessResult(0, "", ""));
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? onOutputLine) =>
            RunAsync(fileName, arguments, timeout, ct);
    }

    private sealed class FakeSystemProtectionBridge(Func<AdminPipeScript, ProcessResult> handler) : IElevatedCommandBridge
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

    private sealed class SequenceClockProber(params ClockHttpsSample[] samples) : IClockHttpsProber
    {
        private int _i;
        public int Calls => _i;
        public Task<ClockHttpsSample> ProbeOnceAsync(Uri uri, CancellationToken ct)
        {
            var idx = _i++;
            return Task.FromResult(idx < samples.Length
                ? samples[idx]
                : new ClockHttpsSample(ClockProbeStatus.NetworkOrTlsError, Now, Now.AddMilliseconds(50), null, Error: "exhausted"));
        }
    }
}
