using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Agent;
using RemotePCDiagnostics.Core.Alerts;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// The Agent's standby drain alert: rating each sleep on battery after the PC wakes, when it raises, the evidence it names (wakes, wake
/// timers, Sleep Study on Modern Standby), and the Sleep Study parser and Agent action behind the Sleep/wake check's new card.
/// </summary>
public sealed class StandbyDrainAlertTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 12, 15, 0, 0, TimeSpan.Zero);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "rpcd-standby-" + Guid.NewGuid().ToString("N"));

    public StandbyDrainAlertTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    // ---- fixtures ----

    /// <summary>A sleep on battery: <paramref name="percent"/> of a 40,000 mWh battery over <paramref name="hours"/>.</summary>
    private static string Sleep(DateTimeOffset start, double hours, double percent, string type = "Suspend", string ac = "0") =>
        $"<UsageEntry Timestamp=\"{start.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}\" Duration=\"{TimeSpan.FromHours(hours).Ticks}\" Ac=\"{ac}\" EntryType=\"{type}\" "
        + $"ChargeCapacity=\"30000\" Discharge=\"{(int)(percent * 400)}\" FullChargeCapacity=\"40000\" />";

    private static string Report(bool modernStandby, params string[] entries) =>
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><BatteryReport xmlns=\"http://schemas.microsoft.com/battery/2012\">"
        + $"<SystemInformation><ConnectedStandby>{(modernStandby ? 1 : 0)}</ConnectedStandby></SystemInformation><RecentUsage>"
        + string.Concat(entries) + "</RecentUsage></BatteryReport>";

    private static string EnteringSleep(DateTimeOffset t) =>
        $"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Kernel-Power'/><EventID>42</EventID><Level>4</Level><TimeCreated SystemTime='{t.UtcDateTime:O}'/><Channel>System</Channel></System><EventData><Data Name='TargetState'>4</Data></EventData></Event>";

    private static string Woke(DateTimeOffset slept, DateTimeOffset woke, string source, string timer = "") =>
        $"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Power-Troubleshooter'/><EventID>1</EventID><Level>4</Level><TimeCreated SystemTime='{woke.UtcDateTime:O}'/><Channel>System</Channel></System>"
        + $"<EventData><Data Name='SleepTime'>{slept.UtcDateTime:O}</Data><Data Name='WakeTime'>{woke.UtcDateTime:O}</Data><Data Name='WakeSourceText'>{source}</Data><Data Name='WakeTimerOwner'>{timer}</Data></EventData></Event>";

    private const string TwoTimers =
        "Timer set by [SERVICE] \\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe (SystemEventsBroker) expires at 3:15:11 AM on 12/13/2026.\r\n  Reason: Windows will execute 'NT TASK\\Microsoft\\Windows\\UpdateOrchestrator\\Reboot' scheduled task that requested waking the computer.\r\n\r\n"
        + "Timer set by [PROCESS] \\Device\\HarddiskVolume3\\Program Files\\Backup\\backup.exe expires at 4:00:00 AM on 12/13/2026.\r\n";

    /// <summary>Built from the Sleep Study XML layout: ScenarioInstances / ScenarioInstance Type="Sleep" / TopBlockers / TopBlocker.</summary>
    private static string SleepStudyXml(DateTimeOffset start) =>
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><SleepStudy><ReportInformation><UtcOffset>-7:00</UtcOffset></ReportInformation><ScenarioInstances>"
        + $"<ScenarioInstance Id=\"12\" Type=\"Sleep\" Ac=\"0\" TimeStamp=\"{start.UtcDateTime:yyyy-MM-ddTHH:mm:ss}Z\" Duration=\"{TimeSpan.FromHours(8).Ticks}\">"
        + "<TopBlockers>"
        + $"<TopBlocker Name=\"Intel(R) Wi-Fi 6E AX211 160MHz\" Type=\"Fx Device\" ActivityLevel=\"high\" ActiveTime=\"{TimeSpan.FromMinutes(95).Ticks}\" ScenarioActiveTimePercent=\"19.8\" />"
        + $"<TopBlocker Name=\"Teams.exe\" Type=\"Process\" ActivityLevel=\"low\" ActiveTime=\"{TimeSpan.FromMinutes(12).Ticks}\" ScenarioActiveTimePercent=\"2.5\" />"
        + "</TopBlockers></ScenarioInstance>"
        + $"<ScenarioInstance Id=\"13\" Type=\"Sleep\" Ac=\"1\" TimeStamp=\"{start.AddHours(9).UtcDateTime:yyyy-MM-ddTHH:mm:ss}Z\" Duration=\"{TimeSpan.FromHours(2).Ticks}\">"
        + $"<TopBlockers><TopBlocker Name=\"Plugged-in only.exe\" Type=\"Process\" ActivityLevel=\"high\" ActiveTime=\"{TimeSpan.FromMinutes(60).Ticks}\" /></TopBlockers></ScenarioInstance>"
        + $"<ScenarioInstance Id=\"14\" Type=\"Screen Off\" Ac=\"0\" TimeStamp=\"{start.AddHours(-1).UtcDateTime:yyyy-MM-ddTHH:mm:ss}Z\" Duration=\"{TimeSpan.FromMinutes(5).Ticks}\" />"
        + "</ScenarioInstances></SleepStudy>";

    private sealed class FakeReader(string? battery, string? events = "", string? timers = "There are no active wake timers in the system.\r\n", string? study = null) : IStandbyDrainReader
    {
        public int StudyReads;
        public string? Battery { get; set; } = battery;
        public Task<string?> BatteryReportXmlAsync(CancellationToken ct) => Task.FromResult(Battery);
        public Task<IReadOnlyList<WinEvent>?> SleepEventsAsync(int days, CancellationToken ct) =>
            Task.FromResult(events is null ? null : (IReadOnlyList<WinEvent>?)WindowsEventLog.Parse(events, "System"));
        public Task<string?> WakeTimersAsync(CancellationToken ct) => Task.FromResult(timers);
        public Task<string?> SleepStudyXmlAsync(CancellationToken ct) { StudyReads++; return Task.FromResult(study); }
    }

    private StandbyDrainWatch Watch(IStandbyDrainReader reader, Func<DateTimeOffset>? now = null) =>
        new(Path.Combine(_dir, StandbyDrainWatch.FileName), reader, now ?? (() => Now));

    private static IReadOnlyList<StandbySession> Sessions(params (int DaysAgo, double Hours, double Percent)[] sleeps) =>
        StandbyDrain.Parse(Report(false, [.. sleeps.Select(s => Sleep(Now.AddDays(-s.DaysAgo).AddHours(-10), s.Hours, s.Percent))]))!;

    // ---- the rule ----

    [Fact]
    public void Two_of_the_last_three_sleeps_high_or_one_very_high_raises()
    {
        var empty = StandbyDrainState.Empty;
        // 8 h at 1.6 %/h and 8 h at 2 %/h: two of the last three over 1.5.
        Assert.True(StandbyDrainAlert.Judge(Sessions((3, 8, 3), (2, 8, 12.8), (1, 8, 16)), empty, Now)!.High);
        // One high sleep among fine ones is not enough...
        Assert.False(StandbyDrainAlert.Judge(Sessions((3, 8, 3), (2, 8, 4), (1, 8, 16)), empty, Now)!.High);
        // ...unless it is at 4 %/h or more (36 % in 8 h = 4.5 %/h).
        Assert.True(StandbyDrainAlert.Judge(Sessions((2, 8, 4), (1, 8, 36)), empty, Now)!.High);
        // A sleep shorter than 30 minutes isn't rated at all.
        Assert.Null(StandbyDrainAlert.Judge(Sessions((1, 0.25, 10)), empty, Now));
    }

    [Fact]
    public void Only_new_sleeps_count_and_a_fine_new_sleep_does_not_raise_again()
    {
        var sleeps = Sessions((3, 8, 16), (2, 8, 16), (1, 8, 2));
        var latestHighStart = sleeps[1].Start;
        // The two high sleeps were rated by an earlier look; the new one is fine: two of three are still high, but nothing new is.
        var v = StandbyDrainAlert.Judge(sleeps, new StandbyDrainState(latestHighStart, null), Now)!;
        Assert.False(v.High);
        Assert.Equal(2, v.HighCount);
        // Nothing newer than the last look: no verdict.
        Assert.Null(StandbyDrainAlert.Judge(sleeps, new StandbyDrainState(sleeps[^1].Start, null), Now));
    }

    [Fact]
    public void A_handled_alert_comes_back_at_most_weekly_but_an_open_one_takes_repeats()
    {
        var v = StandbyDrainAlert.Judge(Sessions((2, 8, 16), (1, 8, 16)), StandbyDrainState.Empty, Now)!;
        var raisedYesterday = new StandbyDrainState(null, Now.AddDays(-1));
        Assert.True(StandbyDrainAlert.ShouldRaise(v, StandbyDrainState.Empty, Now, open: false));
        Assert.False(StandbyDrainAlert.ShouldRaise(v, raisedYesterday, Now, open: false));
        Assert.True(StandbyDrainAlert.ShouldRaise(v, raisedYesterday, Now, open: true));
        Assert.True(StandbyDrainAlert.ShouldRaise(v, new StandbyDrainState(null, Now.AddDays(-8)), Now, open: false));
    }

    // ---- one look, end to end ----

    [Fact]
    public async Task An_S3_laptop_with_two_high_sleeps_raises_with_its_wakes_and_wake_timers()
    {
        var s1 = Now.AddDays(-2).AddHours(-10);
        var s2 = Now.AddDays(-1).AddHours(-10);
        var battery = Report(false, Sleep(s1, 8, 16), Sleep(s2, 8, 20));
        var events = EnteringSleep(s1.AddSeconds(1)) + EnteringSleep(s2.AddSeconds(1))
            + Woke(s2, s2.AddHours(2), "Intel(R) Ethernet Connection I219-LM") + Woke(s2.AddHours(2.1), s2.AddHours(4), "Intel(R) Ethernet Connection I219-LM")
            + Woke(s2.AddHours(4.1), s2.AddHours(5), "", timer: "\\Device\\HarddiskVolume3\\Program Files\\Backup\\backup.exe")
            + Woke(s1, s1.AddHours(8), "Power Button"); // the earlier sleep's own wake isn't counted for the latest sleep
        var reader = new FakeReader(battery, events, TwoTimers);
        var watch = Watch(reader);

        var signal = await watch.CheckAsync(() => false, TestContext.Current.CancellationToken);

        Assert.NotNull(signal);
        Assert.Equal(AlertKinds.StandbyDrain, signal!.Kind);
        Assert.Equal(AlertLevel.Warning, signal.Level);
        Assert.StartsWith("The battery lost 2.5% an hour while asleep (8 h from", signal.Summary);
        Assert.Contains("Woke 3 time(s) during that sleep, mostly: Intel(R) Ethernet Connection I219-LM (2x).", signal.Summary);
        var facts = signal.Facts!.ToDictionary(f => f.Name, f => f.Value);
        Assert.Equal("2.5", facts["percent_per_hour"]);
        Assert.Equal("2 of 2", facts["recent_high"]);
        Assert.Equal("S3 sleep", facts["sleep_kind"]);
        Assert.Equal("3", facts["wakes_during_sleep"]);
        Assert.Equal("2", facts["wake_timers"]);
        Assert.Contains("Wake timer: \\Device\\HarddiskVolume3\\Program Files\\Backup\\backup.exe", facts["wake_sources"]);
        Assert.Equal(0, reader.StudyReads); // S3: Sleep Study has nothing to say

        // The same sleeps on the next look: nothing new, no alert.
        Assert.Null(await watch.CheckAsync(() => false, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_restart_the_battery_report_calls_Suspend_raises_nothing()
    {
        var s = Now.AddDays(-1);
        // 30 % in 2 h looks terrible, but Windows logged no "entering sleep": it was a restart or shutdown.
        var reader = new FakeReader(Report(false, Sleep(s, 2, 30)), events: Woke(s.AddDays(-3), s.AddDays(-3).AddHours(1), "Power Button"));
        Assert.Null(await Watch(reader).CheckAsync(() => false, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_Modern_Standby_PC_names_what_Sleep_Study_saw_active()
    {
        var start = Now.AddDays(-1).AddHours(-10);
        var reader = new FakeReader(Report(true, Sleep(start, 8, 40, type: "ConnectedStandby")), events: "", study: SleepStudyXml(start));

        var signal = await Watch(reader).CheckAsync(() => false, TestContext.Current.CancellationToken);

        Assert.NotNull(signal);
        Assert.Equal(1, reader.StudyReads);
        Assert.Contains("Most active while asleep: Intel(R) Wi-Fi 6E AX211 160MHz (95 min active), Teams.exe (12 min active).", signal!.Summary);
        var facts = signal.Facts!.ToDictionary(f => f.Name, f => f.Value);
        Assert.Equal("Modern Standby", facts["sleep_kind"]);
        Assert.DoesNotContain("Plugged-in only.exe", facts["active_during_sleep"]); // that session was on wall power
    }

    [Fact]
    public async Task A_failed_battery_report_or_a_PC_without_sleeps_on_battery_raises_nothing()
    {
        Assert.Null(await Watch(new FakeReader(null)).CheckAsync(() => false, TestContext.Current.CancellationToken));
        Assert.Null(await Watch(new FakeReader(Report(false))).CheckAsync(() => false, TestContext.Current.CancellationToken));
        var s = Now.AddDays(-1);
        Assert.Null(await Watch(new FakeReader(Report(false, Sleep(s, 8, 40, ac: "1")), EnteringSleep(s))).CheckAsync(() => false, TestContext.Current.CancellationToken));
    }

    // ---- in the Agent's alerts ----

    [Fact]
    public async Task The_Agent_looks_after_a_wake_and_keeps_the_alert_in_its_book()
    {
        var now = Now;
        var s1 = Now.AddDays(-2).AddHours(-10);
        var s2 = Now.AddDays(-1).AddHours(-10);
        var reader = new FakeReader(Report(false, Sleep(s1, 8, 16)), EnteringSleep(s1) + EnteringSleep(s2));
        var watch = new StandbyDrainWatch(Path.Combine(_dir, StandbyDrainWatch.FileName), reader, () => now);
        using var alerts = new AgentAlerts(_dir, () => "test", () => now, readings: new NoReadings(), pendingRestart: () => [], standbyDrain: watch);
        var ct = TestContext.Current.CancellationToken;

        // The catch-up look at start waits two minutes, then rates the one sleep (high, but alone).
        await alerts.CheckStandbyDrainIfDueAsync(ct);
        Assert.Empty(alerts.Book.Alerts);
        now = now.AddMinutes(3);
        await alerts.CheckStandbyDrainIfDueAsync(ct);
        Assert.Empty(alerts.Book.Alerts);

        // The PC slept again and woke: a look two minutes later sees the second high sleep and raises.
        reader.Battery = Report(false, Sleep(s1, 8, 16), Sleep(s2, 8, 16));
        alerts.NotifyResume();
        await alerts.CheckStandbyDrainIfDueAsync(ct);
        Assert.Empty(alerts.Book.Alerts); // not yet: Windows needs a moment to write the report
        now = now.AddMinutes(2);
        await alerts.CheckStandbyDrainIfDueAsync(ct);
        var alert = Assert.Single(alerts.Book.Alerts);
        Assert.Equal(AlertKinds.StandbyDrain, alert.Kind);
        Assert.Equal([ModuleSlugs.SleepWake, ModuleSlugs.BatteryPower], alert.RelatedChecks);
    }

    [Fact]
    public async Task A_shop_that_turned_the_alert_off_gets_no_look()
    {
        var s1 = Now.AddDays(-2).AddHours(-10);
        var reader = new FakeReader(Report(false, Sleep(s1, 8, 40)), EnteringSleep(s1));
        var now = Now;
        var watch = new StandbyDrainWatch(Path.Combine(_dir, StandbyDrainWatch.FileName), reader, () => now);
        AlertSettingsFile.Save(Path.Combine(_dir, AlertSettingsFile.FileName), AlertSettings.Default with { Revision = 1, DisabledKinds = [AlertKinds.StandbyDrain] });
        using var alerts = new AgentAlerts(_dir, () => "test", () => now, readings: new NoReadings(), pendingRestart: () => [], standbyDrain: watch);
        now = now.AddMinutes(3);
        await alerts.CheckStandbyDrainIfDueAsync(TestContext.Current.CancellationToken);
        Assert.Empty(alerts.Book.Alerts);
    }

    private sealed class NoReadings : IAlertReadings
    {
        public Task<RemotePCDiagnostics.Core.DataSources.WmiQueryResult> ReadAsync(string reading, long afterRecordId, TimeSpan lookBack, CancellationToken ct) =>
            Task.FromResult(AlertReadings.Failed(reading, "not in this test"));
    }

    // ---- Sleep Study and the Agent action ----

    [Fact]
    public void Sleep_Study_reads_standby_sessions_and_sums_offenders_on_battery()
    {
        var start = Now.AddDays(-1);
        var sessions = SleepStudy.Parse(SleepStudyXml(start))!;
        Assert.Equal(2, sessions.Count); // the Screen Off instance is not a sleep
        Assert.False(sessions[0].OnAc);
        Assert.Equal(TimeSpan.FromHours(8), sessions[0].Duration);

        var top = SleepStudy.TopOffenders(sessions);
        Assert.Equal(["Intel(R) Wi-Fi 6E AX211 160MHz", "Teams.exe"], top.Select(o => o.Name));
        Assert.True(top[0].HighActivity);
        Assert.Equal(95, top[0].ActiveMinutes);
        Assert.Null(SleepStudy.Parse("<BatteryReport />"));
        Assert.Null(SleepStudy.Parse("not xml"));
    }

    [Fact]
    public void The_Agent_runs_Sleep_Study_into_a_file_it_deletes_and_answers_JSON()
    {
        var start = Now.AddDays(-1);
        string? written = null;
        var r = AgentSleepStudy.Run(args =>
        {
            Assert.Equal("/sleepstudy", args[0]);
            written = args[3];
            File.WriteAllText(written, SleepStudyXml(start));
            return 0;
        }, _dir);
        Assert.Equal(0, r.ExitCode);
        Assert.False(File.Exists(written));
        var answer = SleepStudyAnswer.FromJson(r.StdOut)!;
        Assert.Equal(2, answer.Sessions);
        Assert.Equal("Intel(R) Wi-Fi 6E AX211 160MHz", answer.Offenders[0].Name);

        Assert.Equal(1, AgentSleepStudy.Run(_ => 1, _dir).ExitCode);
        Assert.IsType<SleepStudyAction>(AgentScripts.Plan(AgentScripts.Of(AgentScripts.SleepStudy), null, out _)?.Native);
        Assert.Null(AgentScripts.Plan(AgentScripts.Of(AgentScripts.SleepStudy, "C:\\elsewhere.xml"), null, out var refusal));
        Assert.NotNull(refusal);
    }

    // ---- the Sleep/wake check's card ----

    [Fact]
    public void The_drain_card_no_longer_says_to_run_anything_as_administrator_and_shows_what_was_active()
    {
        var start = Now.AddDays(-1);
        var standby = StandbyDrain.Parse(Report(true, Sleep(start, 8, 40, type: "ConnectedStandby")));
        var active = SleepStudy.TopOffenders(SleepStudy.Parse(SleepStudyXml(start))!);
        var facts = new SleepWakeFacts(null, [], [], [], [], [], standby, active);

        var r = SleepWakeModule.Build(facts, Now);

        var drain = r.Cards.Single(c => c.Id == "drain");
        Assert.DoesNotContain("administrator", drain.Note, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("\"Active while asleep\"", drain.Note);
        var card = r.Cards.Single(c => c.Id == "asleep");
        Assert.Equal(AreaLevel.Warning, card.Level);
        Assert.Equal("1 app or device very active", card.Headline);
        Assert.Equal(["Intel(R) Wi-Fi 6E AX211 160MHz", "Fx Device", "95 min", "1"], card.Rows[0].Values);

        // Without the Agent's answer there is no card and the note just points at the cards below.
        var without = SleepWakeModule.Build(facts with { ActiveWhileAsleep = null }, Now);
        Assert.DoesNotContain(without.Cards, c => c.Id == "asleep");
        Assert.DoesNotContain("administrator", without.Cards.Single(c => c.Id == "drain").Note, StringComparison.OrdinalIgnoreCase);
    }
}
