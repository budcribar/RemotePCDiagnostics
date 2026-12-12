using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Tests;

public class EventLogTests
{
    internal static string Ev(string provider, int id, int level, string time, string message, string channel = "System", string data = "") => $"""
    <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{provider}'/><EventID Qualifiers='0'>{id}</EventID><Level>{level}</Level>
    <TimeCreated SystemTime='{time}'/><Channel>{channel}</Channel><Computer>PC</Computer></System><EventData>{data}</EventData>
    <RenderingInfo Culture='en-US'><Message>{message}</Message><Level>x</Level><Provider>{provider}</Provider></RenderingInfo></Event>
    """;

    private static readonly string SystemXml =
        Ev("Microsoft-Windows-Kernel-Power", 41, 1, "2026-10-28T10:00:00.0000000Z", "The system has rebooted without cleanly shutting down first.&#xD;\nMore text") +
        Ev("Service Control Manager", 7000, 2, "2026-10-28T11:00:00.0000000Z", "The Foo service failed to start.") +
        Ev("Service Control Manager", 7000, 2, "2026-10-29T11:00:00.0000000Z", "The Foo service failed to start.");

    [Fact]
    public void Parse_ReadsSystemFieldsAndMessage()
    {
        var events = WindowsEventLog.Parse(SystemXml, "System");
        Assert.Equal(3, events.Count);
        Assert.Equal(7000, events[0].EventId); // newest first
        var kp = events.Single(e => e.EventId == 41);
        Assert.Equal("Kernel-Power", kp.Source);
        Assert.Equal(1, kp.Level);
        Assert.Equal("The system has rebooted without cleanly shutting down first.", kp.ShortMessage);
        Assert.Equal(new DateTimeOffset(2026, 10, 28, 10, 0, 0, TimeSpan.Zero), kp.Time);
    }

    [Fact]
    public void Parse_EmptyOutput_IsNoEvents() => Assert.Empty(WindowsEventLog.Parse("  \r\n"));

    [Fact]
    public void LevelQuery_And_Arguments()
    {
        Assert.Equal("*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= 604800000]]]", WindowsEventLog.LevelQuery(7, 1, 2));
        Assert.Equal(["qe", "System", "/q:X", "/c:5", "/rd:true", "/f:RenderedXml"], WindowsEventLog.Arguments("System", "X", 5));
    }

    [Fact]
    public async Task Module_CriticalWarns_FriendlySummary()
    {
        var log = new List<string>();
        var l = new ScriptedLauncher((f, a) => ScriptedLauncher.Ok(a[1] == "System" ? SystemXml : ""));
        var r = await new EventLogModule(new SystemCommandRunner(l, new LineLogger(log.Add))).RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Warning, r.Status);
        Assert.Equal("Last 7 days: 1 critical problem, 2 Windows errors, 0 app errors", r.Message);
        var rep = Assert.IsType<AreaReport>(r.Payload);
        Assert.Equal(AreaLevel.Error, rep.Cards.Single(c => c.Id == "critical").Level);
        var src = rep.Cards.Single(c => c.Id == "sources");
        Assert.Equal("Service Control Manager", src.Headline);
        Assert.Equal("2", src.Rows[0].Values[2]);
        Assert.Equal("No errors", rep.Cards.Single(c => c.Id == "apps").Headline);
        Assert.StartsWith("wevtutil", Path.GetFileName(l.Calls[0].File));
        Assert.Contains(log, s => s.Contains("source=wevtutil"));
    }

    [Fact]
    public async Task Module_OneLogFails_CardErrorOthersShown()
    {
        var l = new ScriptedLauncher((f, a) => a[1] == "System" ? ScriptedLauncher.Ok(SystemXml) : ScriptedLauncher.Fail("Access is denied."));
        var r = await new EventLogModule(new SystemCommandRunner(l)).RefreshAsync(null);
        var rep = Assert.IsType<AreaReport>(r.Payload);
        Assert.NotNull(rep.Cards.Single(c => c.Id == "apps").ErrorText);
        Assert.DoesNotContain("denied", r.Message);
        Assert.Contains("couldn't read app errors", r.Message);
    }

    [Fact]
    public void OneLogNull_OtherEmpty_DoesNotSayNoErrors()
    {
        var rep = EventLogModule.Build(null, []);
        Assert.Equal(DiagnosticStatus.Warning, rep.Status);
        Assert.DoesNotContain("No errors in the last", rep.Summary);
        Assert.Equal("Last 7 days: couldn't read Windows errors, 0 app errors", rep.Summary);
    }

    [Fact]
    public async Task Module_AllFail_FriendlyError()
    {
        var r = await new EventLogModule(new SystemCommandRunner(new ScriptedLauncher((f, a) => ScriptedLauncher.Fail()))).RefreshAsync(null);
        Assert.Equal(DiagnosticStatus.Error, r.Status);
        Assert.Equal("Couldn't read the Windows error log on this PC.", r.Message);
    }

    [Fact]
    public void Quiet_IsOk() => Assert.Equal("No errors in the last 7 days", EventLogModule.Build([], []).Summary);

    private static List<WinEvent> Errs(string source, int n, int level = 2) =>
        WindowsEventLog.Parse(string.Concat(Enumerable.Range(0, n).Select(k => Ev(source, 7000 + k, level, $"2026-10-2{k % 8 + 1}T09:00:00Z", "Something failed"))), "System").ToList();

    [Fact]
    public void IsolatedErrors_StayGreen_ButListed()
    {
        var rep = EventLogModule.Build([.. Errs("A", 4), .. Errs("B", 2)], []);
        Assert.Equal(DiagnosticStatus.Ok, rep.Status);
        Assert.Equal(AreaLevel.Ok, rep.Cards.Single(c => c.Id == "system").Level);
        // Identical errors are grouped: one row per source/message, with the count in "Times".
        var sys = rep.Cards.Single(c => c.Id == "system");
        Assert.Equal(2, sys.Rows.Count);
        Assert.Equal(["4", "2"], sys.Rows.Select(r => r.Values[3]).OrderByDescending(x => x));
        Assert.Equal("6 errors", sys.Headline);
    }

    [Fact]
    public void FiveFromSameSource_Warns()
    {
        var rep = EventLogModule.Build(Errs("Disk", 5), []);
        Assert.Equal(DiagnosticStatus.Warning, rep.Status);
        Assert.Equal(AreaLevel.Warning, rep.Cards.Single(c => c.Id == "system").Level);
    }

    [Fact]
    public void Critical_Warns_IncludingLogCard()
    {
        var rep = EventLogModule.Build(Errs("Kernel-Power", 1, level: 1), []);
        Assert.Equal(DiagnosticStatus.Warning, rep.Status);
        Assert.Equal(AreaLevel.Warning, rep.Cards.Single(c => c.Id == "system").Level);
    }

    [Fact]
    public void MostFrequent_EventCopyText_IncludesEventIdsAndFullMultilineMessages()
    {
        var longMultiline =
            "The Secure Boot update Option ROM CA 2023 (DB) was blocked due to a known firmware issue on the device. " +
            "Check with your device vendor for a firmware update that addresses the issue. This device signature information is included here.\n" +
            "BucketId: abc123\n" +
            "DeviceAttributes: BaseBoardProduct:8CBE;FirmwareVersion:F.34";

        var xml = Ev("Microsoft-Windows-TPM-WMI", 1796, 2, "2026-11-23T16:28:00Z", longMultiline)
            + Ev("Microsoft-Windows-TPM-WMI", 1796, 2, "2026-11-23T15:28:00Z", longMultiline);
        var events = WindowsEventLog.Parse(xml, "System").ToList();
        var rep = EventLogModule.Build(events, []);
        var row = rep.Cards.Single(c => c.Id == "sources").Rows.Single();

        Assert.NotNull(row.EventCopyText);
        Assert.Contains("Event ID: 1796", row.EventCopyText);
        Assert.Contains("2×", row.EventCopyText);
        Assert.Contains("BucketId: abc123", row.EventCopyText);
        Assert.Contains("BaseBoardProduct:8CBE;FirmwareVersion:F.34", row.EventCopyText);
    }

    [Fact]
    public void AppErrors_DifferentProcessIds_GroupTogether_LikeWindowsErrors()
    {
        const string template = "Worker crashed unexpectedly.  Process ID (decimal): {0}.  Exit code: 0xC0000005.";

        var xml =
            Ev("CustomApp", 1001, 2, "2026-11-27T00:57:06.4287192Z", string.Format(template, 4148), channel: "Application") +
            Ev("CustomApp", 1001, 2, "2026-11-26T22:10:00.0000000Z", string.Format(template, 9120), channel: "Application") +
            Ev("CustomApp", 1001, 2, "2026-11-25T18:05:00.0000000Z", string.Format(template, 14208), channel: "Application");

        var appEvents = WindowsEventLog.Parse(xml, "Application").ToList();
        var rep = EventLogModule.Build([], appEvents);

        var apps = rep.Cards.Single(c => c.Id == "apps");
        Assert.Equal("3 errors", apps.Headline);
        var row = Assert.Single(apps.Rows);
        Assert.Equal("CustomApp", row.Values[1]);
        Assert.Equal("3", row.Values[3]);
        Assert.Contains("Happened 3 times", row.Detail);
        Assert.Equal(3, row.ReviewKeys!.Count);

        var src = Assert.Single(rep.Cards.Single(c => c.Id == "sources").Rows);
        Assert.StartsWith("3× ", src.Detail);
        Assert.DoesNotContain("1× ", src.Detail);
        Assert.Contains("3× | Event ID: 1001", src.EventCopyText);
    }

    [Fact]
    public void BenignEvents_GroupedInOwnCard_DoNotWarn_AndHaveExplanation()
    {
        const string clrTemplate =
            ".NET Runtime version 4.0.30319.0 - There was a failure initializing profiling API attach infrastructure.  " +
            "This process will not allow a profiler to attach.  HRESULT: 0x80004005.  Process ID (decimal): {0}.  Message ID: [0x2509].";

        var appXml = string.Concat(Enumerable.Range(0, 6).Select(i =>
            Ev(".NET Runtime", 1022, 2, $"2026-11-2{i + 1}T00:57:06.4287192Z", string.Format(clrTemplate, 4100 + i), channel: "Application")));
        var sysXml =
            Ev("Microsoft-Windows-DistributedCOM", 10016, 2, "2026-11-27T01:00:00Z", "The application-specific permission settings do not grant Local Activation permission.") +
            Ev("Microsoft-Windows-DeviceSetupManager", 131, 2, "2026-11-27T02:00:00Z", "Metadata staging failed, result=0x80070490 for container '{00000000-0000-0000-FFFF-FFFFFFFFFFFF}'") +
            Ev("Microsoft-Windows-Kernel-EventTracing", 2, 2, "2026-11-27T03:00:00Z", "Session \"PerfDiag Logger\" failed to start with the following error: 0xC0000035") +
            Ev("Microsoft-Windows-Perflib", 1008, 2, "2026-11-27T04:00:00Z", "The Open Procedure for service \"BITS\" in DLL \"C:\\Windows\\System32\\bitsperf.dll\" failed.");

        var rep = EventLogModule.Build(
            WindowsEventLog.Parse(sysXml, "System").ToList(),
            WindowsEventLog.Parse(appXml, "Application").ToList());

        // Even 6 repeated benign events do not trigger a warning.
        Assert.Equal(DiagnosticStatus.Ok, rep.Status);
        Assert.Empty(rep.Cards.Single(c => c.Id == "system").Rows);
        Assert.Empty(rep.Cards.Single(c => c.Id == "apps").Rows);
        Assert.Empty(rep.Cards.Single(c => c.Id == "sources").Rows);
        Assert.Contains("10 likely benign", rep.Summary);

        var benign = rep.Cards.Single(c => c.Id == "benign");
        Assert.Equal(AreaLevel.Ok, benign.Level);
        Assert.Equal("10 events", benign.Headline);
        Assert.Equal(5, benign.Rows.Count); // 6 .NET Runtime 1022 collapsed into 1 row + 4 distinct system benign rows

        var clrRow = benign.Rows.Single(r => r.Values[1] == ".NET Runtime");
        Assert.Equal(AreaLevel.Neutral, clrRow.Level);
        Assert.Equal("Benign", clrRow.Values[2]);
        Assert.Equal("6", clrRow.Values[3]);
        Assert.Contains("Why it's likely benign:", clrRow.Detail);
        Assert.Contains("Happened 6 times", clrRow.Detail);
        Assert.Equal(6, clrRow.ReviewKeys!.Count);
    }

    [Fact]
    public void GroupMessageKey_NormalizesProcessAndThreadIds_LeavesHardwareIdsUntouched()
    {
        Assert.Equal(
            EventLogModule.GroupMessageKey("Error in Process ID (decimal): 4148. Thread ID: 12."),
            EventLogModule.GroupMessageKey("Error in Process ID (decimal): 9999. Thread ID: 88."));
        Assert.Equal(
            EventLogModule.GroupMessageKey("Worker failed (PID 1234)"),
            EventLogModule.GroupMessageKey("Worker failed (PID: 5678)"));
        Assert.NotEqual(
            EventLogModule.GroupMessageKey("USB device VID_045E&PID_07A5 failed"),
            EventLogModule.GroupMessageKey("USB device VID_045E&PID_07A6 failed"));
    }

    [Fact]
    public void BenignEvents_ClassifiesDcomTimeout_StoreInUse_FirewallConfigRead_AndMapsBroker()
    {
        var sysXml =
            Ev("Microsoft-Windows-DistributedCOM", 10010, 2, "2026-12-11T06:00:00Z", "The server {383EDD52-69B2-473D-8EB6-2C0B4C81FD73} did not register with DCOM within the required timeout.") +
            Ev("Microsoft-Windows-WindowsUpdateClient", 20, 2, "2026-12-11T06:01:00Z", "Installation Failure: Windows failed to install the following update with error 0x80073D02: 9P6H58TH5811-AnthropicPBC.Claude.") +
            Ev("Microsoft-Windows-WindowsUpdateClient", 20, 2, "2026-12-11T06:02:00Z", "Installation Failure: Windows failed to install the following update with error 0x80240016: 9NR2T3Q9R1DL-Microsoft.WindowsAppRuntime.2.") +
            Ev("Microsoft-Windows-Windows Firewall With Advanced Security", 2082, 2, "2026-12-11T06:03:00Z", "Config Read Failed") +
            Ev("Service Control Manager", 7023, 2, "2026-12-11T06:04:00Z", "The Downloaded Maps Manager service terminated with the following error:");

        var rep = EventLogModule.Build(WindowsEventLog.Parse(sysXml, "System").ToList(), []);
        Assert.Equal(DiagnosticStatus.Ok, rep.Status);
        Assert.Empty(rep.Cards.Single(c => c.Id == "system").Rows);
        var benign = rep.Cards.Single(c => c.Id == "benign");
        Assert.Equal("5 events", benign.Headline);
        Assert.Equal(5, benign.Rows.Count);
    }

    [Fact]
    public void BenignEventCatalog_LoadsBuiltInJson_AndAppliesLiveShopCustomRulesSafely()
    {
        // Embedded JSON baseline covers both Windows and Linux rules.
        Assert.Contains(BenignEventCatalog.BuiltInRules, r => r.Os == "windows" && r.Id == "win.dcom.10010");
        Assert.Contains(BenignEventCatalog.BuiltInRules, r => r.Os == "linux" && r.Id == "linux.polkit.cancelled");
        Assert.All(BenignEventCatalog.BuiltInRules, r => Assert.True(r.IsValid));

        var tmpFile = Path.Combine(Path.GetTempPath(), $"rpcd-benign-{Guid.NewGuid():N}.json");
        var prevEnv = Environment.GetEnvironmentVariable(BenignEventCatalog.CustomFileEnvVar);
        try
        {
            Environment.SetEnvironmentVariable(BenignEventCatalog.CustomFileEnvVar, tmpFile);
            Assert.Empty(BenignEventCatalog.ReadCustomRules());

            // Save custom Windows & Linux shop rules, including one attempting AllowCritical=true.
            var saved = BenignEventCatalog.SaveCustomRules([
                new BenignEventRule
                {
                    Os = "windows",
                    Source = "Service Control Manager",
                    EventIds = [7000],
                    MessageContainsAll = ["HPIEPerformanceAssist"],
                    AllowCritical = true, // must be stripped for safety
                    Reason = "Known noisy HP OEM service on this shop's fleet.",
                },
                new BenignEventRule
                {
                    Os = "linux",
                    Source = "my-shop-daemon",
                    MessageContainsAny = ["harmless startup probe"],
                    Reason = "Expected first-boot probe.",
                },
                // Invalid rule (no match predicate) should be ignored.
                new BenignEventRule { Os = "any", Reason = "Empty matcher should never match everything" },
            ]);
            Assert.Equal(2, saved.Count);
            Assert.All(saved, r => Assert.False(r.AllowCritical));

            // Matches normal Windows error live without rebuild/restart.
            Assert.Equal("Known noisy HP OEM service on this shop's fleet.",
                BenignEventCatalog.MatchWindows("Service Control Manager", 7000, level: 2, "The HPIEPerformanceAssist service failed to start."));
            // Never suppresses Level 1 (Critical).
            Assert.Null(BenignEventCatalog.MatchWindows("Service Control Manager", 7000, level: 1, "The HPIEPerformanceAssist service failed to start."));

            // Matches Linux non-critical entry, never suppresses Priority <= 2 (Critical).
            Assert.Equal("Expected first-boot probe.",
                BenignEventCatalog.MatchLinux("my-shop-daemon", priority: 3, kernel: false, "harmless startup probe timed out"));
            Assert.Null(BenignEventCatalog.MatchLinux("my-shop-daemon", priority: 2, kernel: false, "harmless startup probe timed out"));

            // Shop-synced overlay also applies immediately.
            BenignEventCatalog.SetShopSyncedRules([
                new BenignEventRule { Os = "windows", Source = "CustomApp", MessageContainsAll = ["BenignSync"], Reason = "Synced from shop." },
            ]);
            Assert.Equal("Synced from shop.", BenignEventCatalog.MatchWindows("CustomApp", 1, 2, "BenignSync ok"));
        }
        finally
        {
            BenignEventCatalog.SetShopSyncedRules(null);
            Environment.SetEnvironmentVariable(BenignEventCatalog.CustomFileEnvVar, prevEnv);
            try { if (File.Exists(tmpFile)) File.Delete(tmpFile); } catch { }
        }
    }
}
