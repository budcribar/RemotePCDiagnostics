using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.History;
using RemotePCDiagnostics.Core.Session;
using System.Xml.Linq;

namespace RemotePCDiagnostics.Tests;

public class RemediationTests
{
    private static readonly XNamespace TaskNs = "http://schemas.microsoft.com/windows/2004/02/mit/task";
    private static XElement? Element(XDocument task, string name) => task.Descendants(TaskNs + name).FirstOrDefault();
    private static string? Text(XDocument task, string name) => Element(task, name)?.Value;

    [Fact]
    public async Task Group1_DriverAndWindowsUpdates_And_PnpUtil()
    {
        const string driverUpdateJson = """{"Count":2,"Installed":2,"Titles":["Intel Wi-Fi 6E AX211 23.40.0","Realtek Audio 6.0.9500"]}""";
        var launcher = new ScriptedLauncher((file, args) =>
        {
            if (file.Equals("pnputil.exe", StringComparison.OrdinalIgnoreCase))
                return ScriptedLauncher.Ok("Device restarted.");
            return ScriptedLauncher.Ok(driverUpdateJson);
        });
        var svc = new RemediationService(new SystemCommandRunner(launcher), new SessionContext(SessionMode.Local));

        // 1a. Check & install driver updates
        var drvRes = await svc.ExecuteAsync(new(RemediationKind.CheckAndInstallDriverUpdates, "Check & install driver updates"));
        Assert.True(drvRes.Success);
        Assert.Contains("Installed 2 of 2 driver update(s)", drvRes.Message);
        Assert.Contains("Intel Wi-Fi 6E AX211", drvRes.Message);

        // 1b. Restart a Code 43 device & Enable a Code 22 device
        var devRep = DeviceDriversModule.Build(
            [
                new("NVIDIA RTX 4070", "Display", "PCI\\VEN_10DE", 43, "Error"),
                new("Legacy COM1", "Ports", "ACPI\\PNP0501", 22, "Error"),
            ],
            []);
        var probCard = devRep.Cards.Single(c => c.Id == "problems");
        Assert.Contains(probCard.Actions!, a => a.Kind == RemediationKind.CheckAndInstallDriverUpdates);
        Assert.Contains(probCard.Actions!, a => a.Kind == RemediationKind.ScanHardwareChanges);

        var restartAction = Assert.Single(probCard.Rows[0].Actions!);
        Assert.Equal(RemediationKind.RestartDevice, restartAction.Kind);
        var enableAction = Assert.Single(probCard.Rows[1].Actions!);
        Assert.Equal(RemediationKind.EnableDevice, enableAction.Kind);

        var r1 = await svc.ExecuteAsync(restartAction);
        Assert.True(r1.Success);
        Assert.Equal("Restarted NVIDIA RTX 4070", r1.Message);

        var r2 = await svc.ExecuteAsync(enableAction);
        Assert.True(r2.Success);
        Assert.Equal("Enabled Legacy COM1", r2.Message);
    }

    [Fact]
    public async Task Group2_PowerPlan_FastStartup_And_ProtectedProcessGuard()
    {
        var launcher = new ScriptedLauncher((_, _) => ScriptedLauncher.Ok(""));
        var svc = new RemediationService(new SystemCommandRunner(launcher), new SessionContext(SessionMode.Local));

        // 2a. Power saver attaches Switch to Balanced plan
        var batRep = BatteryPowerModule.Build([], "Power saver");
        var planCard = batRep.Cards.Single(c => c.Id == "plan");
        var switchAct = Assert.Single(planCard.Actions!);
        Assert.Equal(RemediationKind.SetBalancedPowerPlan, switchAct.Kind);
        var switchRes = await svc.ExecuteAsync(switchAct);
        Assert.True(switchRes.Success);
        Assert.Contains("Balanced", switchRes.Message);

        // 2b. Uptime >= 14 days with Fast Startup attaches DisableFastStartup & ScheduleCleanRestart
        var hogsRep = ResourceHogsModule.Build(
            new SystemUptimeInfo(1_500_000, 17, 6, 0, FastStartupEnabled: true),
            [
                new("chrome.exe", 1000, 500_000_000, 10_000, 1_000),
                new("svchost.exe", 800, 200_000_000, 5_000, 500),
            ]);
        var upCard = hogsRep.Cards.Single(c => c.Id == "uptime");
        Assert.Contains(upCard.Actions!, a => a.Kind == RemediationKind.DisableFastStartup);
        Assert.Contains(upCard.Actions!, a => a.Kind == RemediationKind.ScheduleCleanRestart);
        Assert.DoesNotContain(upCard.Actions!, a => a.Kind == RemediationKind.CancelScheduledRestart);
        var pendingRep = ResourceHogsModule.Build(new SystemUptimeInfo(1_500_000, 17, 6, 0, FastStartupEnabled: true), [], restartPending: true);
        Assert.Contains(pendingRep.Cards.Single(c => c.Id == "uptime").Actions!, a => a.Kind == RemediationKind.CancelScheduledRestart);

        var memCard = hogsRep.Cards.Single(c => c.Id == "memory");
        var chromeRow = memCard.Rows.Single(r => r.Values[0] == "chrome.exe");
        Assert.DoesNotContain(memCard.Rows, r => r.Values[0] == "svchost.exe"); var svchostRow = ResourceHogsModule.Build(new SystemUptimeInfo(1_500_000, 17, 6, 0, true), [new("dwm.exe", 800, 200_000_000, 5_000, 500)]).Cards.Single(c => c.Id == "memory").Rows.Single();
        Assert.NotNull(chromeRow.Actions);
        Assert.Null(svchostRow.Actions); // Protected Windows process has no End Task button

        // Direct attempt to kill a protected process is blocked without calling launcher
        var callsBefore = launcher.Calls.Count;
        var blocked = await svc.ExecuteAsync(new(RemediationKind.EndProcessGroup, "End task", "lsass.exe", "lsass.exe"));
        Assert.False(blocked.Success);
        Assert.Contains("protected by Windows", blocked.Message);
        Assert.Equal(callsBefore, launcher.Calls.Count);

        // Ending chrome.exe succeeds
        var endChrome = await svc.ExecuteAsync(chromeRow.Actions!.Single());
        Assert.True(endChrome.Success);
        Assert.StartsWith("Closed chrome.exe", endChrome.Message);
    }

    [Fact]
    public async Task Group3_NetworkProxy_Dns_And_FlushRenew()
    {
        var launcher = new ScriptedLauncher((_, _) => ScriptedLauncher.Ok(""));
        var settings = new FakeSystemSettings();
        var svc = new RemediationService(new SystemCommandRunner(launcher), new SessionContext(SessionMode.Remote), settings: settings);

        var wifiRep = WifiConfigModule.Build(
            null,
            wlanOk: true,
            new IpConfigSnapshot([new("Wi-Fi", "Intel Wi-Fi", "192.168.1.20", "192.168.1.1", "192.168.1.1", DnsManual: true)], ProxyEnabled: true, ProxyServer: "127.0.0.1:8888"),
            new DnsComparison(new("Your DNS", "192.168.1.1", 30, 12, 12), new("Cloudflare", "1.1.1.1", 10, 12, 12), new("Google", "8.8.8.8", 14, 12, 12)));

        var ipCard = wifiRep.Cards.Single(c => c.Id == "ipdns");
        Assert.Contains(ipCard.Actions!, a => a.Kind == RemediationKind.DisableSystemProxy);
        Assert.Contains(ipCard.Actions!, a => a.Kind == RemediationKind.FlushDnsAndRenewIp);

        // Remote session plan warns about brief pause during IP renew
        var flushAct = ipCard.Actions!.Single(a => a.Kind == RemediationKind.FlushDnsAndRenewIp);
        var plan = svc.Plan(flushAct);
        Assert.Contains("Remote mode", plan.Warning);

        var proxyRes = await svc.ExecuteAsync(ipCard.Actions!.Single(a => a.Kind == RemediationKind.DisableSystemProxy));
        Assert.True(proxyRes.Success);
        Assert.Equal("Remote user", svc.Recent.First().Actor);

        var rowActions = ipCard.Rows.Single().Actions!;
        Assert.Equal(2, rowActions.Count);
        var dnsRes = await svc.ExecuteAsync(rowActions.Single(a => a.Kind == RemediationKind.SetPublicDns));
        Assert.True(dnsRes.Success);
        Assert.Contains("1.1.1.1", dnsRes.Message);
        Assert.Equal(["proxy=0", "dns:Wi-Fi=1.1.1.1,8.8.8.8"], settings.Calls); // in process: no PowerShell for either
    }

    [Fact]
    public async Task Group4_StorageCleanup_And_SsdOptimize()
    {
        const string cleanJson = """{"RemovedFiles":42,"FreedBytes":524288000}""";
        var launcher = new ScriptedLauncher((_, _) => ScriptedLauncher.Ok(cleanJson));
        var svc = new RemediationService(new SystemCommandRunner(launcher), new SessionContext(SessionMode.Local));

        var drvRep = DriveHealthModule.Build(
            [new("Samsung SSD 980", "S1", "SSD", "NVMe", "Healthy", "OK", 1_000_000_000_000, 35, 2, 0, 0, 1000, "C")]);
        var card = Assert.Single(drvRep.Cards);
        Assert.Contains(card.Actions!, a => a.Kind == RemediationKind.CleanTempFiles);
        Assert.Contains(card.Actions!, a => a.Kind == RemediationKind.OptimizeSsd);

        var cleanRes = await svc.ExecuteAsync(card.Actions!.Single(a => a.Kind == RemediationKind.CleanTempFiles));
        Assert.True(cleanRes.Success);
        Assert.Contains("42 temporary file(s)", cleanRes.Message);
        Assert.Contains("500 MB freed", cleanRes.Message);
        Assert.Equal(524_288_000, cleanRes.FreedDiskBytes);
        Assert.Equal(42, cleanRes.RemovedFiles);

        var trimRes = await svc.ExecuteAsync(card.Actions!.Single(a => a.Kind == RemediationKind.OptimizeSsd));
        Assert.True(trimRes.Success);
        Assert.Contains("Optimized / Retrimmed Samsung SSD 980", trimRes.Message);
    }

    [Fact]
    public async Task SsdOptimize_RetrimsTheTargetDrive_NotAlwaysC()
    {
        var launcher = new ScriptedLauncher((_, _) => ScriptedLauncher.Ok(""));
        var svc = new RemediationService(new SystemCommandRunner(launcher), new SessionContext(SessionMode.Local));

        var res = await svc.ExecuteAsync(new(RemediationKind.OptimizeSsd, "Optimize / Retrim SSD", "D", "WD Blue SN580"));

        Assert.True(res.Success);
        Assert.Empty(launcher.Calls); // the Agent retrims in C#, no PowerShell
        Assert.Equal(new OptimizeVolumeAction("D"), Assert.Single(launcher.NativeCalls));
    }

    [Theory]
    [InlineData("msedgewebview2")]
    [InlineData("msedgewebview2.exe")]
    [InlineData("osqueryi")]
    [InlineData("MemTestHelper")]
    [InlineData("LsaIso")]
    [InlineData("StandardCollector.Service.exe")]
    [InlineData("standardcollector.service")]
    public async Task EndTask_IsRefused_ForProcessesTheMemoryPageAlsoProtects(string process)
    {
        var launcher = new ScriptedLauncher((_, _) => ScriptedLauncher.Ok(""));
        var svc = new RemediationService(new SystemCommandRunner(launcher), new SessionContext(SessionMode.Local));
        var action = new AreaAction(RemediationKind.EndProcessGroup, "End task", process, process);

        Assert.False(svc.Plan(action).Allowed);
        var res = await svc.ExecuteAsync(action);
        Assert.False(res.Success);
        Assert.Empty(launcher.Calls);
        var report = ResourceHogsModule.Build(null, [new(process, 123, 200_000_000, 5_000, 500)]);
        Assert.DoesNotContain(report.Cards.SelectMany(c => c.Rows).SelectMany(r => r.Actions ?? []),
            a => a.Kind == RemediationKind.EndProcessGroup);
    }

    [Fact]
    public void SsdOptimize_EachDiskTargetsItsOwnVolumes_AndDisksWithoutLettersGetNoButton()
    {
        var rep = DriveHealthModule.Build(
        [
            new("Samsung SSD 980", "S1", "SSD", "NVMe", "Healthy", "OK", 1_000_000_000_000, 35, 2, 0, 0, 1000, "C"),
            new("WD Blue SN580", "S2", "SSD", "NVMe", "Healthy", "OK", 2_000_000_000_000, 33, 1, 0, 0, 500, "DE"),
            new("Crucial MX500", "S3", "SSD", "SATA", "Healthy", "OK", 500_000_000_000, 30, 1, 0, 0, 100, ""),
        ]);
        Assert.Equal("C", rep.Cards[0].Actions!.Single(a => a.Kind == RemediationKind.OptimizeSsd).Target);
        Assert.Equal("DE", rep.Cards[1].Actions!.Single(a => a.Kind == RemediationKind.OptimizeSsd).Target);
        Assert.DoesNotContain(rep.Cards[2].Actions ?? [], a => a.Kind == RemediationKind.OptimizeSsd);
    }

    [Theory]
    [InlineData("C", "C")]
    [InlineData("d:", "D")]
    [InlineData("D,E", "DE")]
    [InlineData("", "")]
    [InlineData("C; Remove-Item", "")]
    public void DriveLetters_OnlyAcceptsLetters(string target, string expected) =>
        Assert.Equal(expected, RemediationService.DriveLetters(target));

    [Fact]
    public async Task SsdOptimize_WithNoValidLetter_IsRefusedAndRunsNothing()
    {
        var launcher = new ScriptedLauncher((_, _) => ScriptedLauncher.Ok(""));
        var svc = new RemediationService(new SystemCommandRunner(launcher), new SessionContext(SessionMode.Local));
        var res = await svc.ExecuteAsync(new(RemediationKind.OptimizeSsd, "Optimize / Retrim SSD", "C; Stop-Computer", "SSD"));
        Assert.False(res.Success);
        Assert.Empty(launcher.Calls);
    }

    [Fact]
    public async Task HistorySummary_AggregatesDiskReclaimed_MemorySaved_Fixes_And_DiagnosticRuns()
    {
        const string cleanJson = """{"RemovedFiles":18,"FreedBytes":1073741824}""";
        var launcher = new ScriptedLauncher((_, _) => ScriptedLauncher.Ok(cleanJson));
        var remSvc = new RemediationService(new SystemCommandRunner(launcher), new SessionContext(SessionMode.Local));
        await remSvc.ExecuteAsync(new(RemediationKind.CleanTempFiles, "Clean temporary files"));

        var now = DateTimeOffset.UtcNow;
        var memRecord = new RemediationRecord(
            now.LocalDateTime,
            ServiceActor.Remote,
            RemediationKind.EndProcessGroup,
            "chrome.exe",
            true,
            "Closed chrome.exe (freed about 750 MB of RAM).",
            FreedMemoryBytes: 750L * 1024 * 1024);
        var formattedMemEvent = HistorySummary.FormatRemediationEvent(memRecord, "PC-1", "1.0.0");
        var parsedMemEntry = HistoryEventParser.Parse(formattedMemEvent, now);
        Assert.NotNull(parsedMemEntry);
        Assert.True(HistorySummary.IsFixEntry(parsedMemEntry!));

        var diagEntry1 = new HistoryEntry(now, "DriveHealth", "Drive health", "OK", "2 healthy drive(s)", 1.2, null, [], "PC-1", "1.0.0");
        var diagEntry2 = new HistoryEntry(now, "Crashes", "Crashes & unexpected restarts", "Warning", "1 BSOD", 0.8, null, [], "PC-1", "1.0.0");

        var summary = HistorySummary.Build([parsedMemEntry!, diagEntry1, diagEntry2], remSvc, null, null, HistoryRange.All, now);

        Assert.Equal(1_073_741_824L, summary.DiskReclaimedBytes);
        Assert.Equal(18, summary.TempFilesCleaned);
        Assert.Equal("1 GB", summary.DiskHeadline);
        Assert.Contains("18 file(s) cleaned", summary.DiskMeta);
        Assert.Equal(1, summary.StorageFixesCount); // the temp-file cleanup

        Assert.Equal(750L * 1024 * 1024, summary.MemorySavedBytes);
        Assert.Equal(1, summary.MemoryFixesCount);
        Assert.Equal("750 MB", summary.MemoryHeadline);

        Assert.Equal(2, summary.TotalFixesCount);
        Assert.Equal(2, summary.SuccessfulFixesCount);
        Assert.Equal(2, summary.Fixes.Count);

        Assert.Equal(2, summary.TotalRunsCount);
        Assert.Equal(1, summary.PassedRunsCount);
        Assert.Equal(1, summary.WarningRunsCount);
        Assert.Equal(0, summary.CriticalRunsCount);
    }

    [Fact]
    public async Task Reboot_WhenTheResumeTaskCannotBeRegistered_FallsBackToRunOnce()
    {
        var launcher = new ScriptedLauncher((file, args) => file == "agent:RegisterTask" || file.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase) && args[^1].Contains("Register-ScheduledTask")
            ? ScriptedLauncher.Fail("Access is denied.") : ScriptedLauncher.Ok(""));
        var statePath = Path.Combine(Path.GetTempPath(), $"rpcd-resume-{Guid.NewGuid():N}.json");
        try
        {
            var coordinator = new RebootResumeCoordinator(new SystemCommandRunner(launcher), stateFilePath: statePath, executablePath: @"C:\App\RemotePCDiagnostics.Host.exe");
            await coordinator.PrepareForRebootAsync("Local user", new SessionContext(SessionMode.Local), new ResourceBaselineSnapshot(3600, 4L << 30, 110, "chrome.exe (2 GB)").Encode());

            var add = Assert.Single(launcher.Calls, c => c.File.EndsWith("reg.exe", StringComparison.OrdinalIgnoreCase) && c.Args.Contains("add"));
            Assert.Contains(RebootResumeCoordinator.RunOnceValueName, add.Args);
            Assert.Contains("\"C:\\App\\RemotePCDiagnostics.Host.exe\" --post-reboot", add.Args);
        }
        finally { try { File.Delete(statePath); } catch (IOException) { } }
    }

    [Fact]
    public void ResumeTaskScript_ForALocalSession_PassesOnlyPostReboot_AndStopsFiringAfterThePendingStateExpires()
    {
        var now = new DateTimeOffset(2026, 11, 17, 15, 0, 0, TimeSpan.Zero);
        var script = RebootResumeCoordinator.BuildRegisterResumeTaskScript(@"C:\Bud's Apps\RemotePCDiagnostics.Host.exe",
            "\"C:\\Bud's Apps\\RemotePCDiagnostics.Host.exe\" --post-reboot", @"PC\o'neil", now);

        Assert.Contains(@"-Execute 'C:\Bud''s Apps\RemotePCDiagnostics.Host.exe' -Argument '--post-reboot' -WorkingDirectory 'C:\Bud''s Apps'", script);
        Assert.Contains(@"-AtLogOn -User 'PC\o''neil'", script);
        // No Agent next to the app: the task starts the app itself with normal rights, never highest (the app never runs as administrator).
        Assert.Contains(@"-UserId 'PC\o''neil' -LogonType Interactive -RunLevel Limited", script);
        Assert.DoesNotContain("Highest", script);
        var end = now.Add(SessionLaunchOptions.PendingRebootMaxAge).LocalDateTime.ToString("s", System.Globalization.CultureInfo.InvariantCulture);
        Assert.Contains($"$t.EndBoundary='{end}'", script);
    }

    [Fact]
    public void ResumeTaskScript_WithTheAgent_RunsItsLauncherFromItsOwnFolder_WhichStartsTheAppUnelevated()
    {
        var now = new DateTimeOffset(2026, 11, 20, 15, 0, 0, TimeSpan.Zero);
        var request = AgentScripts.Of(AgentScripts.ResumeTaskRegister, AgentScripts.RebootTask, @"PC\ann", "-u=https://server.example.com:34544",
            "-i=748279c7-4309-452c-8b30-e02ec52e498f", "--post-reboot");
        var plan = AgentScripts.Plan(request, @"C:\Bud's Apps", out var refusal, now);

        Assert.Null(refusal);
        var task = Assert.IsType<RegisterTaskAction>(plan!.Native);
        var xml = XDocument.Parse(task.TaskXml);
        Assert.Equal(@"C:\Bud's Apps\RemotePCDiagnostics.Agent.exe", Text(xml, "Command"));
        Assert.Equal("--launch -u=https://server.example.com:34544 -i=748279c7-4309-452c-8b30-e02ec52e498f --post-reboot", Text(xml, "Arguments"));
        Assert.Equal(@"C:\Bud's Apps", Text(xml, "WorkingDirectory"));
        // Highest only for the Agent's launcher, so there is no UAC prompt after the restart; it starts the app as the signed-in user.
        Assert.Equal("HighestAvailable", Text(xml, "RunLevel"));
        Assert.Equal(@"PC\ann", task.User);
        Assert.Equal(@"PC\ann", Text(xml, "UserId"));
        Assert.Equal(RebootResumeCoordinator.ResumeTaskName, task.TaskName);
        var end = now.Add(SessionLaunchOptions.PendingRebootMaxAge).LocalDateTime.ToString("s", System.Globalization.CultureInfo.InvariantCulture);
        Assert.Equal(end, Text(xml, "EndBoundary"));
    }

    [Theory]
    [InlineData(1, false)]  // the app was restarted during the 60-second countdown: keep everything for the start after the reboot
    [InlineData(30, true)]  // half an hour on and still no restart: it was called off, so the resume entry goes
    public async Task ScheduledRestart_ThatHasNotHappened_RecordsNothing(int minutesLater, bool cleared)
    {
        var launcher = new ScriptedLauncher((_, _) => ScriptedLauncher.Ok(""));
        var runner = new SystemCommandRunner(launcher);
        var session = new SessionContext(SessionMode.Remote, new Uri("https://relay.peakswc.com:34544"), Guid.NewGuid(), unattended: true);
        var coordinator = new RebootResumeCoordinator(runner, executablePath: @"C:\App\RemotePCDiagnostics.Host.exe");
        var remSvc = new RemediationService(runner, session, rebootResume: coordinator);
        var saved = await coordinator.PrepareForRebootAsync("Remote user", session, new ResourceBaselineSnapshot(172_800, 8L << 30, 180, "chrome.exe (4 GB)").Encode());
        launcher.Calls.Clear();

        // The PC has only been up longer: no restart since the session was saved.
        var stillUp = new ResourceBaselineSnapshot(172_800 + minutesLater * 60, 8L << 30, 180, "chrome.exe (4 GB)");
        var comparison = await coordinator.CompletePostRebootIfPendingAsync(remSvc, postBaselineOverride: stillUp, nowUtc: saved.InitiatedAtUtc.AddMinutes(minutesLater));

        Assert.Null(comparison);
        Assert.Empty(remSvc.Recent);
        Assert.Equal(cleared, coordinator.LoadPendingState() is null);
        Assert.Equal(cleared, launcher.Calls.Any(c => c.File.EndsWith("reg.exe", StringComparison.OrdinalIgnoreCase) && c.Args.Contains("delete") && c.Args.Contains(RebootResumeCoordinator.RunOnceValueName)));
        Assert.Equal(cleared, launcher.NativeCalls.Contains(new RemoveTaskAction(RebootResumeCoordinator.ResumeTaskName)));
    }

    [Fact]
    public async Task RemoteReboot_RegistersResumeTaskWithSameSessionStream_AndLogsPostRebootResourceReductionInHistory()
    {
        var launcher = new ScriptedLauncher((_, _) => ScriptedLauncher.Ok(""));
        var runner = new SystemCommandRunner(launcher);
        var serverUri = new Uri("https://relay.peakswc.com:34544");
        var sessionId = Guid.Parse("bfdffa8b-70ac-4740-bdb1-c7f62a0b598f");
        var session = new SessionContext(SessionMode.Remote, serverUri, sessionId, remoteUserName: "Pat Lee");
        var coordinator = new RebootResumeCoordinator(runner, executablePath: @"C:\App\RemotePCDiagnostics.Host.exe");
        var remSvc = new RemediationService(runner, session, rebootResume: coordinator);

        // 1. Even with 1 day uptime, high process memory (>= 6 GB) recommends a clean restart with pre-reboot baseline attached
        var preProcs = new List<ProcessResourceRow>
        {
            new("chrome.exe", 101, 5L * 1024 * 1024 * 1024, 50_000, 0),
            new("devenv.exe", 202, 3L * 1024 * 1024 * 1024, 40_000, 0),
        };
        var hogsRep = ResourceHogsModule.Build(new SystemUptimeInfo(90_000, 1, 1, 0, FastStartupEnabled: true), preProcs);
        var upCard = hogsRep.Cards.Single(c => c.Id == "uptime");
        var restartAction = upCard.Actions!.Single(a => a.Kind == RemediationKind.ScheduleCleanRestart);

        // 2. Remote user triggers ScheduleCleanRestart
        var schedRes = await remSvc.ExecuteAsync(restartAction);
        Assert.True(schedRes.Success);
        Assert.Contains("8 GB across 2 processes", schedRes.Message);

        // Verify the resume command line keeps the exact same remote server and session GUID
        Assert.NotNull(coordinator.LastRegisteredCommandLine);
        Assert.Equal(
            "\"C:\\App\\RemotePCDiagnostics.Host.exe\" -u=https://relay.peakswc.com:34544 -i=bfdffa8b-70ac-4740-bdb1-c7f62a0b598f --requester=Pat%20Lee --post-reboot",
            coordinator.LastRegisteredCommandLine);
        // It is registered as a sign-in task (the Agent's script: its launcher, from its own folder, with highest privileges), not as a RunOnce
        // entry, and the restart asks Windows to sign the same user back in (shutdown /g).
        var task = Assert.IsType<RegisterTaskAction>(Assert.Single(launcher.NativeCalls, a => a is RegisterTaskAction));
        Assert.Equal(RebootResumeCoordinator.ResumeTaskName, task.TaskName);
        var xml = XDocument.Parse(task.TaskXml);
        Assert.EndsWith(ElevationService.AdminHelperExeName, Text(xml, "Command"));
        Assert.Equal("--launch -u=https://relay.peakswc.com:34544 -i=bfdffa8b-70ac-4740-bdb1-c7f62a0b598f --requester=Pat%20Lee --post-reboot", Text(xml, "Arguments"));
        Assert.DoesNotContain("RemotePCDiagnostics.Host.exe", task.TaskXml);
        Assert.NotNull(Element(xml, "LogonTrigger"));
        Assert.Equal("HighestAvailable", Text(xml, "RunLevel"));
        Assert.NotNull(Text(xml, "EndBoundary"));
        Assert.DoesNotContain(launcher.Calls, c => c.File.EndsWith("reg.exe", StringComparison.OrdinalIgnoreCase) && c.Args.Contains("add"));
        Assert.Contains(launcher.Calls, c => c.File.EndsWith("shutdown.exe", StringComparison.OrdinalIgnoreCase) && c.Args.Contains("/g") && !c.Args.Contains("/r"));

        // Verify SessionLaunchOptions.Resolve parses the RunOnce arguments back into the identical Remote session stream
        var relaunchOpts = SessionLaunchOptions.Resolve(
            ["-u=https://relay.peakswc.com:34544", $"-i={sessionId}", "--post-reboot"],
            _ => null);
        Assert.Equal(SessionMode.Remote, relaunchOpts.Mode);
        Assert.Equal(serverUri, relaunchOpts.ServerUri);
        Assert.Equal(sessionId, relaunchOpts.Id);
        Assert.True(relaunchOpts.PostReboot);

        // 3. Simulate post-reboot startup: uptime reset to 120s, memory dropped from 8 GB to 3 GB (5 GB freed), processes from 2 to 1
        var postBaseline = new ResourceBaselineSnapshot(
            UptimeSeconds: 120,
            UsedMemoryBytes: 3L * 1024 * 1024 * 1024,
            ProcessCount: 1,
            TopProcesses: "explorer.exe (120 MB)");
        var comparison = await coordinator.CompletePostRebootIfPendingAsync(
            remSvc,
            diagnostics: null,
            postBaselineOverride: postBaseline);

        Assert.NotNull(comparison);
        Assert.Equal(5L * 1024 * 1024 * 1024, comparison!.FreedMemoryBytes);
        Assert.Equal(1, comparison.ReducedProcesses);
        Assert.Contains("freed about 5 GB of RAM", comparison.SummaryMessage);
        Assert.Contains("1 fewer background processes", comparison.SummaryMessage);
        Assert.Null(coordinator.LoadPendingState()); // Pending state cleaned up after completion

        // The record the app writes by itself after the restart is told apart from what the remote user did (no dialog at the PC for it),
        // while the restart they asked for still counts as theirs.
        Assert.True(RebootResumeCoordinator.IsPostRebootComparison(comparison.Record));
        Assert.Equal(RebootResumeCoordinator.PostRebootTarget, comparison.Record.Target);
        Assert.Contains(remSvc.Recent, r => r.Kind == RemediationKind.ScheduleCleanRestart && !RebootResumeCoordinator.IsPostRebootComparison(r));

        // 4. Verify HistorySummary logs the post-reboot memory reduction in System memory saved and Automated fixes
        var now = DateTimeOffset.UtcNow;
        var formattedRebootEvent = HistorySummary.FormatRemediationEvent(comparison.Record, "PC-1", "1.0.0");
        var parsedRebootEntry = HistoryEventParser.Parse(formattedRebootEvent, now);
        Assert.NotNull(parsedRebootEntry);

        var summary = HistorySummary.Build([parsedRebootEntry!], remediation: null, memory: null, services: null, HistoryRange.All, now);
        Assert.Equal(5L * 1024 * 1024 * 1024, summary.MemorySavedBytes);
        Assert.Equal("5 GB", summary.MemoryHeadline);
        Assert.Equal(1, summary.MemoryFixesCount);
        Assert.Single(summary.Fixes);
        Assert.Equal("+5 GB RAM", summary.Fixes[0].ImpactBadge);
        Assert.Equal("Pat Lee", summary.Fixes[0].Actor); // the technician who asked for the restart
    }
}
