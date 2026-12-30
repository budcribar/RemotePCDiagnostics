using RemotePCDiagnostics.Core.Alerts;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.DataSources;

namespace RemotePCDiagnostics.Tests;

public class AgentAlertBookTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 25, 3, 0, 0, TimeSpan.Zero);

    private sealed class Clock { public DateTimeOffset Now = T0; }

    private static (AgentAlertBook Book, Clock Clock) NewBook(string? path = null)
    {
        var clock = new Clock();
        return (new AgentAlertBook(path, () => clock.Now, () => "1.2.3"), clock);
    }

    private static AlertSignal Crash(string app = "chrome.exe", int repeats = 3) =>
        new(AlertKinds.AppCrash, AlertLevel.Info, app, app, $"{app} crashed.", null, new AlertEventRef("Application", "Application Error", 1000, 1),
            new AlertEscalation(repeats, TimeSpan.FromDays(1), AlertLevel.Warning));

    [Fact]
    public void A_repeat_of_an_open_alert_counts_on_it_with_a_new_seq()
    {
        var (book, clock) = NewBook();
        var first = book.Raise(Crash(), AlertSettings.Default)!;
        clock.Now += TimeSpan.FromMinutes(5);
        var second = book.Raise(Crash(), AlertSettings.Default)!;

        Assert.Equal(first.AlertId, second.AlertId);
        Assert.Equal(2, second.Count);
        Assert.True(second.Seq > first.Seq);
        Assert.Equal(AlertLevel.Info, second.Level);
        Assert.Equal(["Crashes"], second.RelatedChecks);
        Assert.Single(book.Alerts);
    }

    [Fact]
    public void The_same_app_crashing_three_times_in_a_day_becomes_a_warning()
    {
        var (book, clock) = NewBook();
        book.Raise(Crash(), AlertSettings.Default);
        clock.Now += TimeSpan.FromHours(2);
        Assert.Equal(AlertLevel.Info, book.Raise(Crash(), AlertSettings.Default)!.Level);
        clock.Now += TimeSpan.FromHours(2);
        Assert.Equal(AlertLevel.Warning, book.Raise(Crash(), AlertSettings.Default)!.Level);
    }

    [Fact]
    public void Kinds_the_setting_turns_off_raise_nothing()
    {
        var (book, _) = NewBook();
        var settings = AlertSettings.From(2, true, [AlertKinds.AppCrash], 0, 0, 0, 0, 0);
        Assert.Null(book.Raise(Crash(), settings));
        Assert.Null(book.Raise(Crash(), AlertSettings.From(3, false, [], 0, 0, 0, 0, 0)));
        Assert.Empty(book.Alerts);
    }

    [Fact]
    public void After_Admin_handles_an_alert_a_repeat_within_the_hour_counts_on_it_and_later_opens_a_new_one()
    {
        var (book, clock) = NewBook();
        var first = book.Raise(Crash(), AlertSettings.Default)!;
        Assert.True(book.SetStatus(first.AlertId, AlertStatus.Handled));
        clock.Now += TimeSpan.FromMinutes(30);
        var again = book.Raise(Crash(), AlertSettings.Default)!;
        Assert.Equal((first.AlertId, AlertStatus.Handled, 2), (again.AlertId, again.Status, again.Count));

        clock.Now += TimeSpan.FromHours(1);
        var later = book.Raise(Crash(), AlertSettings.Default)!;
        Assert.NotEqual(first.AlertId, later.AlertId);
        Assert.Equal(AlertStatus.Open, later.Status);
    }

    [Fact]
    public void Past_twenty_new_alerts_in_a_day_one_too_many_alert_counts_the_rest()
    {
        var (book, clock) = NewBook();
        for (var i = 0; i < AgentAlertBook.MaxNewPerDay; i++)
        {
            book.Raise(Crash("app" + i + ".exe"), AlertSettings.Default);
            clock.Now += TimeSpan.FromMinutes(1);
        }
        var over = book.Raise(Crash("one-more.exe"), AlertSettings.Default)!;
        var overAgain = book.Raise(Crash("and-another.exe"), AlertSettings.Default)!;

        Assert.Equal(AlertKinds.TooMany, over.Kind);
        Assert.Equal((over.AlertId, 2), (overAgain.AlertId, overAgain.Count));
        Assert.Equal(AgentAlertBook.MaxNewPerDay + 1, book.Alerts.Count);
    }

    [Fact]
    public void Only_changes_since_the_last_acknowledgement_are_uploaded()
    {
        var (book, clock) = NewBook();
        var a = book.Raise(Crash("a.exe"), AlertSettings.Default)!;
        var b = book.Raise(Crash("b.exe"), AlertSettings.Default)!;
        Assert.Equal([a.Seq, b.Seq], book.NextBatch().Select(x => x.Seq));

        Assert.Equal(2, book.Acknowledge(b.Seq));
        Assert.Empty(book.NextBatch());

        clock.Now += TimeSpan.FromMinutes(1);
        var a2 = book.Raise(Crash("a.exe"), AlertSettings.Default)!;
        Assert.Equal([a2.AlertId], book.NextBatch().Select(x => x.AlertId)); // only the alert that changed, at its newest
        Assert.Equal(0, book.Acknowledge(b.Seq)); // an old acknowledgement changes nothing
    }

    [Fact]
    public void Level_alerts_clear_and_quiet_event_alerts_clear_after_seven_days()
    {
        var (book, clock) = NewBook();
        var disk = book.Raise(new AlertSignal(AlertKinds.LowDisk, AlertLevel.Warning, "C:", "C:", "low"), AlertSettings.Default)!;
        var crash = book.Raise(Crash(), AlertSettings.Default)!;

        Assert.Null(book.Clear(AlertKinds.LowDisk, "D:"));
        Assert.Equal(AlertStatus.Cleared, book.Clear(AlertKinds.LowDisk, "c:")!.Status);

        clock.Now += TimeSpan.FromDays(6);
        Assert.Equal(0, book.ExpireQuiet());
        clock.Now += TimeSpan.FromDays(1);
        Assert.Equal(1, book.ExpireQuiet());
        Assert.Empty(book.Open);
        Assert.Contains(book.NextBatch(), x => x.AlertId == crash.AlertId && x.Status == AlertStatus.Cleared);
        Assert.Contains(book.NextBatch(), x => x.AlertId == disk.AlertId);
    }

    [Fact]
    public void Closed_alerts_Admin_has_are_dropped_after_thirty_days()
    {
        var (book, clock) = NewBook();
        var a = book.Raise(Crash(), AlertSettings.Default)!;
        book.SetStatus(a.AlertId, AlertStatus.Handled);
        clock.Now += TimeSpan.FromDays(31);
        var b = book.Raise(Crash("other.exe"), AlertSettings.Default)!;
        book.Acknowledge(b.Seq);
        Assert.Equal([b.AlertId], book.Alerts.Select(x => x.AlertId));
    }

    [Fact]
    public void The_book_survives_a_restart_and_never_reuses_a_seq()
    {
        var path = Path.Combine(Path.GetTempPath(), "rpcd-alerts-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var (book, _) = NewBook(path);
            var a = book.Raise(Crash(), AlertSettings.Default)!;
            book.Acknowledge(a.Seq);
            var b = book.Raise(Crash("b.exe"), AlertSettings.Default)!;

            var (again, _) = NewBook(path);
            Assert.Equal(2, again.Alerts.Count);
            Assert.Equal([b.Seq], again.NextBatch().Select(x => x.Seq));
            Assert.True(again.Raise(Crash("c.exe"), AlertSettings.Default)!.Seq > b.Seq);

            File.WriteAllText(path, "{ not json");
            var (fresh, _) = NewBook(path);
            Assert.Empty(fresh.Alerts);
            Assert.True(File.Exists(path + ".bad"));
        }
        finally
        {
            foreach (var f in new[] { path, path + ".tmp", path + ".bad" }) try { File.Delete(f); } catch { }
        }
    }

    [Fact]
    public void A_pending_restart_does_not_clear_itself_after_seven_quiet_days()
    {
        var (book, clock) = NewBook();
        var alert = book.Raise(new AlertSignal(AlertKinds.PendingRestart, AlertLevel.Info, "", "Restart", "pending"), AlertSettings.Default)!;
        clock.Now += TimeSpan.FromDays(8);
        Assert.Equal(0, book.ExpireQuiet());
        Assert.Equal(AlertStatus.Open, Assert.Single(book.Open).Status);
        Assert.Equal(alert.AlertId, book.Clear(AlertKinds.PendingRestart, "")!.AlertId);
        Assert.Empty(book.Open);
    }
}

public class AlertRulesTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 25, 3, 0, 0, TimeSpan.Zero);

    private static AlertEvent Event(string channel, string provider, int id, params string[] props) =>
        new(channel, provider, id, 42, T0, props, "First line of the message.\r\nMore text.");

    [Fact]
    public void The_query_asks_for_the_channel_ids_at_warning_or_worse_after_the_last_record()
    {
        var q = AlertRules.Query(AlertRules.ApplicationChannel, 1234, TimeSpan.FromDays(1));
        Assert.Equal("*[System[(EventID=1000 or EventID=1002) and (Level=1 or Level=2 or Level=3) and EventRecordID>1234 and TimeCreated[timediff(@SystemTime) <= 86400000]]]", q);
    }

    [Theory]
    [InlineData("System", "disk", 7, AlertKinds.DiskErrors, AlertLevel.Warning)]
    [InlineData("System", "disk", 52, AlertKinds.SmartFailure, AlertLevel.Critical)]
    [InlineData("System", "Ntfs", 55, AlertKinds.FsCorruption, AlertLevel.Critical)]
    [InlineData("System", "Microsoft-Windows-Kernel-Power", 41, AlertKinds.UnexpectedShutdown, AlertLevel.Warning)]
    [InlineData("System", "Microsoft-Windows-WER-SystemErrorReporting", 1001, AlertKinds.Bluescreen, AlertLevel.Critical)]
    [InlineData("System", "Microsoft-Windows-WindowsUpdateClient", 20, AlertKinds.UpdateFailed, AlertLevel.Warning)]
    [InlineData("System", "Microsoft-Windows-Resource-Exhaustion-Detector", 2004, AlertKinds.LowMemory, AlertLevel.Warning)]
    [InlineData("Application", "Application Error", 1000, AlertKinds.AppCrash, AlertLevel.Info)]
    [InlineData("Application", "Application Hang", 1002, AlertKinds.AppCrash, AlertLevel.Info)]
    public void Events_map_to_their_alert(string channel, string provider, int id, string kind, AlertLevel level)
    {
        var signals = AlertRules.FromEvent(Event(channel, provider, id, "0x0000009f (0x3, 0x1)", "2026-11 Cumulative Update", "{guid}"), AlertSettings.Default, null, out _);
        var s = Assert.Single(signals);
        Assert.Equal((kind, level), (s.Kind, s.Level));
        Assert.Equal(id, s.Source!.EventId);
    }

    [Fact]
    public void Same_ids_from_another_provider_raise_nothing()
    {
        Assert.Empty(AlertRules.FromEvent(Event("System", "SomeDriver", 7, "x"), AlertSettings.Default, null, out _));
        Assert.Empty(AlertRules.FromEvent(Event("Application", "Application Error", 1000), AlertSettings.Default, null, out _)); // no app name
    }

    [Fact]
    public void Instances_come_from_the_event_data()
    {
        var bsod = Assert.Single(AlertRules.FromEvent(Event("System", "Microsoft-Windows-WER-SystemErrorReporting", 1001, "0x0000009f (0x3, 0x1)"), AlertSettings.Default, null, out _));
        Assert.Equal("0x0000009f", bsod.InstanceId);
        var ntfs = Assert.Single(AlertRules.FromEvent(Event("System", "Ntfs", 55, "\\Device\\HarddiskVolume3", "D:"), AlertSettings.Default, null, out _));
        Assert.Equal("D:", ntfs.InstanceId);
        var crash = Assert.Single(AlertRules.FromEvent(Event("Application", "Application Error", 1000, "Chrome.EXE"), AlertSettings.Default, null, out _));
        Assert.Equal(("chrome.exe", "Chrome.EXE"), (crash.InstanceId, crash.InstanceLabel));
        Assert.Equal("First line of the message.", crash.Summary);
    }

    [Fact]
    public void Update_failed_ignores_packages_in_use_formats_hex_hresult_and_keys_by_title()
    {
        // ERROR_PACKAGES_IN_USE (0x80073D02 / -2147009278): Store app open during background update is ignored.
        Assert.Empty(AlertRules.FromEvent(Event("System", "Microsoft-Windows-WindowsUpdateClient", 20, "-2147009278", "9P6K58THS811-AnthropicPBC.Claude", "{guid-1}"), AlertSettings.Default, null, out _));
        Assert.Empty(AlertRules.FromEvent(Event("System", "Microsoft-Windows-WindowsUpdateClient", 20, "0x80073d02", "9PLM9XGG6VKS-OpenAI.Codex", "{guid-2}"), AlertSettings.Default, null, out _));

        // Real OS update failure: signed int HRESULT formatted as hex; repeated attempts with different revision GUIDs share InstanceId.
        var first = Assert.Single(AlertRules.FromEvent(Event("System", "Microsoft-Windows-WindowsUpdateClient", 20, "-1047526943", "Windows 11, version 26H2", "{guid-1}"), AlertSettings.Default, null, out _));
        var second = Assert.Single(AlertRules.FromEvent(Event("System", "Microsoft-Windows-WindowsUpdateClient", 20, "-1047526943", "Windows 11, version 26H2", "{guid-2}"), AlertSettings.Default, null, out _));
        Assert.Equal("0xC19001E1", Assert.Single(first.Facts!).Value);
        Assert.Equal("windows 11, version 26h2", first.InstanceId);
        Assert.Equal(first.InstanceId, second.InstanceId);

        var book = new AgentAlertBook(null, () => T0, () => "1.2.3");
        book.Raise(first, AlertSettings.Default);
        var merged = book.Raise(second, AlertSettings.Default)!;
        Assert.Single(book.Open);
        Assert.Equal(2, merged.Count);
    }

    [Fact]
    public void The_low_disk_event_asks_for_a_reading_instead_of_an_alert()
    {
        Assert.Empty(AlertRules.FromEvent(Event("System", "srv", 2013, "C:"), AlertSettings.Default, null, out var readNow));
        Assert.True(readNow);
    }

    [Fact]
    public void A_shutdown_on_battery_with_charge_left_is_a_failing_battery_too()
    {
        var shutdown = Event("System", "Microsoft-Windows-Kernel-Power", 41);
        var onBattery = new PowerReading(T0 - TimeSpan.FromMinutes(10), OnBattery: true, Percent: 45, Charging: false, HasBattery: true);
        var kinds = AlertRules.FromEvent(shutdown, AlertSettings.Default, onBattery, out _).Select(s => s.Kind);
        Assert.Equal([AlertKinds.UnexpectedShutdown, AlertKinds.BatteryFailing], kinds);

        Assert.Single(AlertRules.FromEvent(shutdown, AlertSettings.Default, onBattery with { Percent = 8 }, out _));
        Assert.Equal(2, AlertRules.FromEvent(shutdown, AlertSettings.Default, onBattery with { TimeUtc = T0 - TimeSpan.FromHours(9) }, out _).Count); // off all night
        Assert.Single(AlertRules.FromEvent(shutdown, AlertSettings.Default, onBattery with { TimeUtc = T0 - TimeSpan.FromDays(8) }, out _));
        var whileAsleep = Event("System", "Microsoft-Windows-Kernel-Power", 41, "0", "0", "0", "0", "0", "true", "0");
        Assert.Single(AlertRules.FromEvent(whileAsleep, AlertSettings.Default, onBattery, out _));
        var powerButton = Event("System", "Microsoft-Windows-Kernel-Power", 41, "0", "0", "0", "0", "0", "false", "133456789");
        Assert.Single(AlertRules.FromEvent(powerButton, AlertSettings.Default, onBattery, out _));
        Assert.Single(AlertRules.FromEvent(shutdown, AlertSettings.Default, onBattery with { OnBattery = false }, out _));
    }

    [Theory]
    [InlineData(4.0, 500.0, LevelDecision.Raise, AlertLevel.Warning)]   // under 5 GB
    [InlineData(1.5, 500.0, LevelDecision.Raise, AlertLevel.Critical)]  // under 2 GB
    [InlineData(15.0, 200.0, LevelDecision.Raise, AlertLevel.Warning)]  // 7.5% and under 20 GB
    [InlineData(150.0, 2000.0, LevelDecision.None, AlertLevel.Info)]    // 7.5% of a big drive: plenty left
    [InlineData(50.0, 200.0, LevelDecision.None, AlertLevel.Info)]
    public void Disk_thresholds(double freeGb, double totalGb, LevelDecision expected, AlertLevel level)
    {
        var (decision, signal) = AlertRules.Disk(new DiskReading("C:", freeGb, totalGb), AlertSettings.Default, open: false);
        Assert.Equal(expected, decision);
        if (expected == LevelDecision.Raise) Assert.Equal(level, signal!.Level);
    }

    [Fact]
    public void Disk_clears_only_past_the_margin()
    {
        Assert.Equal(LevelDecision.None, AlertRules.Disk(new DiskReading("C:", 5.5, 50), AlertSettings.Default, open: true).Decision); // no longer low, not past the margin
        Assert.Equal(LevelDecision.Clear, AlertRules.Disk(new DiskReading("C:", 30, 500), AlertSettings.Default, open: true).Decision);
        Assert.Equal(LevelDecision.None, AlertRules.Disk(new DiskReading("C:", 30, 500), AlertSettings.Default, open: false).Decision);
        Assert.Equal(LevelDecision.None, AlertRules.Disk(new DiskReading("R:", 0.1, 0.5), AlertSettings.Default, open: false).Decision); // recovery partition
    }

    [Fact]
    public void Memory_needs_two_high_readings_and_clears_five_points_under()
    {
        Assert.Equal(LevelDecision.None, AlertRules.Memory(95, previousHigh: false, AlertSettings.Default, open: false).Decision);
        Assert.Equal(LevelDecision.Raise, AlertRules.Memory(95, previousHigh: true, AlertSettings.Default, open: false).Decision);
        Assert.Equal(LevelDecision.None, AlertRules.Memory(87, previousHigh: true, AlertSettings.Default, open: true).Decision);
        Assert.Equal(LevelDecision.Clear, AlertRules.Memory(80, previousHigh: true, AlertSettings.Default, open: true).Decision);
    }

    [Fact]
    public void A_battery_that_stays_low_while_plugged_in_and_not_charging_is_failing()
    {
        var earlier = new PowerReading(T0, OnBattery: false, Percent: 30, Charging: false, HasBattery: true);
        var now = earlier with { TimeUtc = T0 + TimeSpan.FromMinutes(30) };
        Assert.NotNull(AlertRules.NotCharging(now, earlier));
        Assert.Null(AlertRules.NotCharging(now with { Percent = 60 }, earlier with { Percent = 60 })); // could be a charge limit
        Assert.Null(AlertRules.NotCharging(now with { Percent = 31 }, earlier));                      // it went up
        Assert.Null(AlertRules.NotCharging(now with { Charging = true }, earlier));
        Assert.Null(AlertRules.NotCharging(now with { TimeUtc = T0 + TimeSpan.FromMinutes(15) }, earlier));
    }

    [Fact]
    public void Settings_from_Admin_use_defaults_for_zero_and_clamp_the_rest()
    {
        var s = AlertSettings.From(5, true, ["app_crash", " ", "APP_CRASH"], 0, 200, double.NaN, 1, 1000);
        Assert.Equal((5L, true), (s.Revision, s.Enabled));
        Assert.Equal(["app_crash"], s.DisabledKinds);
        Assert.Equal((AlertSettings.DefaultLowDiskFreeGb, 50.0, AlertSettings.DefaultMemoryCommitPercent, 2, 168, AlertSettings.DefaultPendingRestartWarningDays),
            (s.LowDiskFreeGb, s.LowDiskFreePercent, s.MemoryCommitPercent, s.AppCrashRepeats, s.AppCrashWindowHours, s.PendingRestartWarningDays));
        Assert.False(s.Allows(AlertKinds.AppCrash));
        Assert.True(s.Allows(AlertKinds.LowDisk));
        Assert.Equal(1, AlertSettings.From(6, true, [], 0, 0, 0, 0, 0, 1).PendingRestartWarningDays);
        Assert.Equal(30, AlertSettings.From(6, true, [], 0, 0, 0, 0, 0, 1000).PendingRestartWarningDays);
    }

    private static readonly DateTimeOffset RestartAt = new(2026, 12, 8, 15, 0, 0, TimeSpan.Zero);

    [Fact]
    public void A_pending_restart_is_info_until_it_has_been_pending_three_days()
    {
        var reasons = new[] { "Pending file rename operations" };
        var fresh = AlertRules.PendingRestart(reasons, RestartAt, null, AlertSettings.Default, open: false);
        Assert.Equal(LevelDecision.Raise, fresh.Decision);
        Assert.Equal((AlertKinds.PendingRestart, AlertLevel.Info, ""), (fresh.Signal!.Kind, fresh.Signal.Level, fresh.Signal.InstanceId));
        Assert.Equal(["WindowsMaintenance"], AlertKinds.RelatedChecks(fresh.Signal.Kind));
        Assert.Contains("Pending file rename operations", fresh.Signal.Summary);
        Assert.Contains("First seen 2026-12-08 15:00 UTC", fresh.Signal.Summary);
        Assert.Equal("0", fresh.Signal.Facts!.Single(f => f.Name == "pending_hours").Value);

        var still = AlertRules.PendingRestart(reasons, RestartAt.AddDays(3).AddTicks(-1), RestartAt, AlertSettings.Default, open: true);
        Assert.Equal(AlertLevel.Info, still.Signal!.Level);

        var due = AlertRules.PendingRestart(reasons, RestartAt.AddDays(3), RestartAt, AlertSettings.Default, open: true);
        Assert.Equal(AlertLevel.Warning, due.Signal!.Level);
        Assert.Contains("pending for 3 days", due.Signal.Summary);
        Assert.Equal("72", due.Signal.Facts!.Single(f => f.Name == "pending_hours").Value);
        Assert.Equal(RestartAt.ToString("O"), due.Signal.Facts!.Single(f => f.Name == "first_seen").Value);

        var sooner = AlertSettings.From(1, true, [], 0, 0, 0, 0, 0, 1);
        Assert.Equal(AlertLevel.Warning, AlertRules.PendingRestart(reasons, RestartAt.AddDays(1), RestartAt, sooner, open: true).Signal!.Level);
        Assert.Equal(AlertLevel.Info, AlertRules.PendingRestart(reasons, RestartAt.AddHours(23), RestartAt, sooner, open: true).Signal!.Level);
    }

    [Fact]
    public void A_pending_restart_clears_only_when_the_read_says_it_is_gone()
    {
        Assert.Equal(LevelDecision.None, AlertRules.PendingRestart([], RestartAt, null, AlertSettings.Default, open: false).Decision);
        Assert.Equal(LevelDecision.Clear, AlertRules.PendingRestart([], RestartAt, RestartAt, AlertSettings.Default, open: true).Decision);
        Assert.Equal(LevelDecision.None, AlertRules.PendingRestart(null, RestartAt, RestartAt, AlertSettings.Default, open: true).Decision);
        var several = AlertRules.PendingRestart(["Windows Update", "Pending file rename operations"], RestartAt, null, AlertSettings.Default, open: false).Signal!;
        Assert.Equal("Windows Update, Pending file rename operations", several.Facts!.Single(f => f.Name == "reasons").Value);
    }
}

public sealed class AgentAlertsUploadTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "rpcd-agent-alerts-" + Guid.NewGuid().ToString("N"));
    private DateTimeOffset _now = new(2026, 11, 25, 3, 0, 0, TimeSpan.Zero);

    public void Dispose() { try { Directory.Delete(_folder, recursive: true); } catch { } }

    private RemotePCDiagnostics.Agent.AgentAlerts New()
    {
        Directory.CreateDirectory(_folder);
        return new RemotePCDiagnostics.Agent.AgentAlerts(_folder, () => "1.2.3", () => _now);
    }

    private static AlertSignal Disk(string drive) => new(AlertKinds.LowDisk, AlertLevel.Critical, drive, drive, "low", [new AlertFactItem("free_gb", "1.5")]);

    [Fact]
    public async Task Changes_are_sent_and_kept_until_Admin_acknowledges()
    {
        var alerts = New();
        alerts.Book.Raise(Disk("C:"), alerts.Settings);
        var sent = new List<PeakSWC.RemoteWebView.Agent.AlertBatch>();
        alerts.Attach((m, _) =>
        {
            sent.Add(m.Alerts);
            alerts.Acknowledge(m.Alerts.Alerts.Max(a => a.Seq));
            return Task.CompletedTask;
        });
        await alerts.UploadAsync(CancellationToken.None);

        var alert = Assert.Single(Assert.Single(sent).Alerts);
        Assert.Equal(("low_disk", PeakSWC.RemoteWebView.Agent.AlertSeverity.AlertCritical, PeakSWC.RemoteWebView.Agent.AlertState.AlertOpen, "C:"),
            (alert.Kind, alert.Severity, alert.State, alert.InstanceId));
        Assert.Equal(["DriveHealth", "DiskSpace"], alert.RelatedChecks);
        Assert.Equal("1.5", Assert.Single(alert.Facts).Value);
        Assert.Equal(0, alerts.Book.Waiting);
    }

    [Fact]
    public async Task Without_an_acknowledgement_the_alert_stays_and_the_upload_backs_off()
    {
        var alerts = New();
        alerts.Book.Raise(Disk("C:"), alerts.Settings);
        var sends = 0;
        alerts.Attach((_, _) => { sends++; throw new IOException("stream gone"); });
        await alerts.UploadAsync(CancellationToken.None);
        await alerts.UploadAsync(CancellationToken.None);
        Assert.Equal(1, sends);
        _now += RemotePCDiagnostics.Agent.AgentAlerts.MinUploadBackoff + TimeSpan.FromSeconds(1);
        await alerts.UploadAsync(CancellationToken.None);
        Assert.Equal(2, sends);
        Assert.Equal(1, alerts.Book.Waiting);
    }

    [Fact]
    public void Admin_settings_are_saved_and_older_revisions_ignored_and_state_reaches_the_book()
    {
        var alerts = New();
        Assert.True(alerts.ApplySettings(new PeakSWC.RemoteWebView.Agent.AlertSettingsCommand { Revision = 3, Enabled = true, DisabledKinds = { "app_crash" } }));
        Assert.False(alerts.ApplySettings(new PeakSWC.RemoteWebView.Agent.AlertSettingsCommand { Revision = 2, Enabled = false }));
        Assert.Equal(3, New().SettingsRevision); // read back from the file

        var a = alerts.Book.Raise(Disk("C:"), alerts.Settings)!;
        alerts.ApplyState(new PeakSWC.RemoteWebView.Agent.AlertStateCommand { AlertId = a.AlertId, State = PeakSWC.RemoteWebView.Agent.AlertState.AlertHandled });
        Assert.Equal(AlertStatus.Handled, Assert.Single(alerts.Book.Alerts).Status);
    }
}

public sealed class PendingRestartSignalTests
{
    [Fact]
    public void The_shared_reboot_markers_and_the_extra_ones_are_reasons()
    {
        var all = PendingRestartSignals.Read(
            path => path is PendingUpdates.CbsRebootPendingKey or PendingUpdates.WuRebootRequiredKey,
            (path, name) => path == PendingUpdates.SessionManagerKey
                && name is PendingUpdates.PendingFileRenameValue or PendingUpdates.PendingFileRenameValue2,
            (path, name) => path == PendingRestartSignals.SccmRebootDataKey && name == PendingRestartSignals.RebootPendingValue ? 1 : 0,
            (path, name) => name == PendingRestartSignals.ComputerNameValue
                ? path == PendingRestartSignals.ComputerNameKey ? "NEW-PC" : "OLD-PC"
                : null);

        Assert.Equal(
            ["Component-Based Servicing (CBS)", "Windows Update", PendingUpdates.PendingFileRenameReason, PendingRestartSignals.SccmReason, PendingRestartSignals.ComputerRenameReason],
            all);
    }

    [Fact]
    public void Each_extra_marker_on_its_own_is_a_reason_and_a_match_is_not_repeated()
    {
        Assert.Equal([PendingUpdates.PendingFileRenameReason], OnlyFileRename(value2: true, value1: false));
        Assert.Equal([PendingUpdates.PendingFileRenameReason], OnlyFileRename(value2: true, value1: true));
        Assert.Equal([PendingUpdates.PendingFileRenameReason], OnlyFileRename(value2: false, value1: true));

        var sdk = PendingRestartSignals.Read(_ => false, (_, _) => false,
            (path, name) => path == PendingRestartSignals.ClientSdkKey && name == PendingRestartSignals.HardRebootPendingValue ? 1 : 0,
            (_, _) => null);
        Assert.Equal([PendingRestartSignals.SccmReason], sdk);

        Assert.Empty(PendingRestartSignals.Read(_ => false, (_, _) => false, (_, _) => 0, (_, _) => "same-pc")!);
        Assert.Empty(PendingRestartSignals.Read(_ => false, (_, _) => false, (_, _) => 0,
            (path, _) => path == PendingRestartSignals.ComputerNameKey ? "Same-PC" : "same-pc")!);
        Assert.Empty(PendingRestartSignals.Read(_ => false, (_, _) => false, (_, _) => null,
            (path, _) => path == PendingRestartSignals.ComputerNameKey ? "ONLY-NEW" : null)!);
    }

    [Fact]
    public void A_probe_that_throws_is_not_read_as_no_restart_unless_another_marker_is_there()
    {
        Assert.Null(PendingRestartSignals.Read(_ => throw new IOException("denied"), (_, _) => false, (_, _) => null, (_, _) => null));
        var rename = PendingRestartSignals.Read(
            path => path == PendingUpdates.CbsRebootPendingKey ? throw new IOException("denied") : false,
            (path, name) => path == PendingUpdates.SessionManagerKey && name == PendingUpdates.PendingFileRenameValue,
            (_, _) => null, (_, _) => null);
        Assert.Equal([PendingUpdates.PendingFileRenameReason], rename);
    }

    [Fact]
    public void The_default_read_is_empty_when_there_is_no_windows_registry()
    {
        if (!OperatingSystem.IsWindows())
            Assert.Empty(PendingRestartSignals.Read()!);
    }

    private static IReadOnlyList<string> OnlyFileRename(bool value2, bool value1) =>
        PendingRestartSignals.Read(_ => false,
            (path, name) => path == PendingUpdates.SessionManagerKey && (
                (value1 && name == PendingUpdates.PendingFileRenameValue) || (value2 && name == PendingUpdates.PendingFileRenameValue2)),
            (_, _) => null, (_, _) => null)!;
}

public sealed class PendingRestartAlertTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "rpcd-pending-restart-" + Guid.NewGuid().ToString("N"));
    private DateTimeOffset _now = new(2026, 12, 8, 15, 0, 0, TimeSpan.Zero);
    private DateTimeOffset _boot = new(2026, 12, 8, 8, 0, 0, TimeSpan.Zero);
    private List<string>? _reasons = ["Pending file rename operations"];

    public void Dispose() { try { Directory.Delete(_folder, recursive: true); } catch { } }

    private RemotePCDiagnostics.Agent.AgentAlerts New()
    {
        Directory.CreateDirectory(_folder);
        return new RemotePCDiagnostics.Agent.AgentAlerts(_folder, () => "1.2.3", () => _now, readings: new NoPc(), pendingRestart: () => _reasons, bootUtc: () => _boot);
    }

    [Fact]
    public async Task One_open_alert_tracks_the_pending_restart_and_clears_when_it_is_gone()
    {
        var alerts = New();
        await alerts.ScanAsync(CancellationToken.None);
        var first = Assert.Single(alerts.Book.Open);
        Assert.Equal((AlertKinds.PendingRestart, AlertLevel.Info, AlertStatus.Open, 1), (first.Kind, first.Level, first.Status, first.Count));
        Assert.Contains("Pending file rename operations", first.Summary);
        Assert.Contains("First seen 2026-12-08 15:00 UTC", first.Summary);
        Assert.Equal(["WindowsMaintenance"], first.RelatedChecks);

        _now += TimeSpan.FromMinutes(15);
        await alerts.ScanAsync(CancellationToken.None);
        var again = Assert.Single(alerts.Book.Alerts);
        Assert.Equal((first.AlertId, 2, AlertLevel.Info), (again.AlertId, again.Count, again.Level));

        _reasons = null; // the registry could not be read
        await alerts.ScanAsync(CancellationToken.None);
        Assert.Equal((first.AlertId, AlertStatus.Open, 2), (Assert.Single(alerts.Book.Open).AlertId, alerts.Book.Open[0].Status, alerts.Book.Open[0].Count));

        _reasons = ["Pending file rename operations", "Windows Update"];
        _now += TimeSpan.FromDays(3);
        await alerts.ScanAsync(CancellationToken.None);
        var warned = Assert.Single(alerts.Book.Open);
        Assert.Equal((first.AlertId, AlertLevel.Warning), (warned.AlertId, warned.Level));
        Assert.Contains("pending for 3 days", warned.Summary);
        Assert.Contains("Windows Update", warned.Summary);
        Assert.True(warned.Count > 2);

        _reasons = [];
        await alerts.ScanAsync(CancellationToken.None);
        Assert.Empty(alerts.Book.Open);
        Assert.Equal(AlertStatus.Cleared, Assert.Single(alerts.Book.Alerts).Status);

        _reasons = ["Pending file rename operations"];
        await alerts.ScanAsync(CancellationToken.None);
        var reopened = Assert.Single(alerts.Book.Open);
        Assert.NotEqual(first.AlertId, reopened.AlertId);
        Assert.Equal(AlertLevel.Info, reopened.Level);
    }

    [Fact]
    public async Task A_restart_closes_the_alert_and_something_still_pending_gets_its_own_start_time()
    {
        await New().ScanAsync(CancellationToken.None);
        _now += TimeSpan.FromDays(4);
        _boot = _now - TimeSpan.FromMinutes(5);
        var alerts = New(); // the Agent started again with Windows, and another program asks for a restart already
        await alerts.ScanAsync(CancellationToken.None);

        var open = Assert.Single(alerts.Book.Open);
        Assert.Equal((AlertLevel.Info, 1, _now), (open.Level, open.Count, open.FirstSeenUtc));
        Assert.Contains("First seen 2026-12-12 15:00 UTC", open.Summary);
        Assert.Equal(AlertStatus.Cleared, alerts.Book.Alerts.Single(a => a.AlertId != open.AlertId).Status);

        _now += TimeSpan.FromMinutes(15);
        await alerts.ScanAsync(CancellationToken.None);
        Assert.Equal((open.AlertId, 2), (Assert.Single(alerts.Book.Open).AlertId, alerts.Book.Open[0].Count));
    }

    [Fact]
    public async Task A_turned_off_pending_restart_raises_nothing_and_the_day_threshold_is_saved()
    {
        var alerts = New();
        Assert.True(alerts.ApplySettings(new PeakSWC.RemoteWebView.Agent.AlertSettingsCommand
        {
            Revision = 2, Enabled = true, DisabledKinds = { AlertKinds.PendingRestart }, PendingRestartWarningDays = 1,
        }));
        await alerts.ScanAsync(CancellationToken.None);
        Assert.Empty(alerts.Book.Alerts);

        var again = New();
        Assert.Equal((2L, 1, true), (again.SettingsRevision, again.Settings.PendingRestartWarningDays, again.Settings.DisabledKinds.Contains(AlertKinds.PendingRestart)));
    }

    [Fact]
    public void Wifi_limits_from_Admin_are_used_and_saved()
    {
        var alerts = New();
        Assert.True(alerts.ApplySettings(new PeakSWC.RemoteWebView.Agent.AlertSettingsCommand
        {
            Revision = 7, Enabled = true, WifiDropsThreshold = 5, WifiDropsWindowMinutes = 30, WifiWeakSignalDbm = -68, WifiConsecutiveReads = 2,
        }));
        foreach (var s in new[] { alerts.Settings, New().Settings })
            Assert.Equal((5, 30, -68, 2), (s.WifiDropsThreshold, s.WifiDropsWindowMinutes, s.WifiWeakSignalDbm, s.WifiConsecutiveReads));

        // An older Admin sends no Wi-Fi limits: the defaults apply.
        Assert.True(alerts.ApplySettings(new PeakSWC.RemoteWebView.Agent.AlertSettingsCommand { Revision = 8, Enabled = true }));
        Assert.Equal((3, 60, -75, 3), (alerts.Settings.WifiDropsThreshold, alerts.Settings.WifiDropsWindowMinutes,
            alerts.Settings.WifiWeakSignalDbm, alerts.Settings.WifiConsecutiveReads));
    }

    [Fact]
    public void An_older_settings_file_keeps_its_thresholds_and_uses_three_days()
    {
        var path = Path.Combine(_folder, AlertSettingsFile.FileName);
        Directory.CreateDirectory(_folder);
        File.WriteAllText(path, """
            {"Revision":4,"Enabled":true,"DisabledKinds":[],"LowDiskFreeGb":8,"LowDiskFreePercent":12,"MemoryCommitPercent":80,"AppCrashRepeats":4,"AppCrashWindowHours":12}
            """);
        var old = AlertSettingsFile.Load(path);
        Assert.Equal((0L, 8.0, 4, AlertSettings.DefaultPendingRestartWarningDays), (old.Revision, old.LowDiskFreeGb, old.AppCrashRepeats, old.PendingRestartWarningDays));

        AlertSettingsFile.Save(path, AlertSettings.From(5, true, [], 8, 12, 80, 4, 12, 5));
        Assert.Equal(5, AlertSettingsFile.Load(path).PendingRestartWarningDays);
    }

    [Fact]
    public void After_an_update_Admins_setting_is_taken_again_with_the_fields_the_older_build_dropped()
    {
        Directory.CreateDirectory(_folder);
        File.WriteAllText(Path.Combine(_folder, AlertSettingsFile.FileName), """
            {"Revision":9,"Enabled":true,"DisabledKinds":[],"WifiDropsThreshold":3,"WifiDropsWindowMinutes":60,"WifiWeakSignalDbm":-75,"WifiConsecutiveReads":3}
            """);
        var alerts = New();
        Assert.Equal(0, alerts.SettingsRevision); // behind, so Admin sends revision 9 again
        Assert.True(alerts.ApplySettings(new PeakSWC.RemoteWebView.Agent.AlertSettingsCommand { Revision = 9, Enabled = true, WifiWeakSignalDbm = -68 }));

        var again = New();
        Assert.Equal((9L, -68), (again.SettingsRevision, again.Settings.WifiWeakSignalDbm));
    }

    private sealed class NoPc : IAlertReadings
    {
        public Task<WmiQueryResult> ReadAsync(string reading, long afterRecordId, TimeSpan lookBack, CancellationToken ct) =>
            Task.FromResult(AlertReadings.Failed(reading, "none"));
    }
}

public sealed class AgentAlertsVersionTests
{
    [Theory]
    [InlineData("1.4.0-ci.2378.1", "1.4.0-ci.2380.1+62d81ae", "1.4.0-ci.2378.1")]
    [InlineData("", "1.4.0-ci.2380.1+62d81ae", "1.4.0-ci.2380.1")]
    [InlineData(null, "1.4.0", "1.4.0")]
    public void An_alert_names_the_app_version_or_else_the_Agent_build(string? app, string agent, string expected) =>
        Assert.Equal(expected, RemotePCDiagnostics.Agent.AgentAlerts.AppVersionOrAgent(app, agent));
}
