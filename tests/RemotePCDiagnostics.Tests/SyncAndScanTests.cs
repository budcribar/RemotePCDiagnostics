using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Tests;

/// <summary>Resource hogs &amp; uptime: cloud sync apps that look stuck, and a running Microsoft Defender scan.</summary>
public sealed class CloudSyncTests
{
    private const long MB = 1024 * 1024;
    private static readonly DateTimeOffset Now = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan Sample = TimeSpan.FromSeconds(2);

    private static ProcessResourceRow P(string name, double cpuSeconds, double hoursOld, long writes = 0, long reads = 0, int pid = 100) =>
        new(name, pid, 100 * MB, (long)(cpuSeconds * 1000), reads + writes, StartTime: Now.AddHours(-hoursOld).ToUnixTimeSeconds(), WriteBytes: writes);

    /// <summary>One run: the process uses <paramref name="cpuNow"/> cores and writes <paramref name="writesNow"/> bytes a second during the sample.</summary>
    private static CloudSyncApp Run(CloudSyncWatch watch, ProcessResourceRow before, double cpuNow, long writesNow = 0, DateTimeOffset? at = null) =>
        Assert.Single(watch.Read([before], [before with
        {
            CpuTimeMs = before.CpuTimeMs + (long)(cpuNow * Sample.TotalMilliseconds),
            WriteBytes = before.WriteBytes + writesNow * 2, DiskBytes = before.DiskBytes + writesNow * 2,
        }], Sample, at ?? Now));

    [Theory]
    [InlineData("OneDrive.exe", "OneDrive")]
    [InlineData("OneDrive.Sync.Service.exe", "OneDrive")]
    [InlineData("dropbox", "Dropbox")]
    [InlineData("GoogleDriveFS.exe", "Google Drive")]
    [InlineData("iCloudServices.exe", "iCloud")]
    [InlineData("OneDriveSetup.exe", null)]
    [InlineData("chrome.exe", null)]
    public void Knows_the_sync_apps(string process, string? app) => Assert.Equal(app, CloudSyncWatch.AppOf(process));

    [Fact]
    public void A_core_kept_busy_for_hours_looks_stuck()
    {
        var app = Run(new(), P("Dropbox.exe", cpuSeconds: 3 * 3600 * 0.9, hoursOld: 3), cpuNow: 0.9);
        Assert.True(app.LooksStuck);
        var card = ResourceHogsModule.CloudSyncCard([app])!;
        Assert.Equal((AreaLevel.Warning, "Dropbox may be stuck"), (card.Level, card.Headline));
        var row = Assert.Single(card.Rows);
        Assert.Equal(["Dropbox", "May be stuck", "0.90 cores, 0 B/s written", "0.90 cores, 0 B/s written (last 3 hours)"], row.Values);
        Assert.Equal((RemediationKind.EndProcessGroup, "Dropbox.exe"), (Assert.Single(row.Actions!).Kind, row.Actions![0].Target));
    }

    [Fact]
    public void A_short_sync_is_not_flagged()
    {
        // Signed in 20 minutes ago and busy since: too soon to say.
        var fresh = Run(new(), P("OneDrive.exe", 20 * 60, hoursOld: 1 / 3.0), cpuNow: 1);
        Assert.True(fresh.BusyNow);
        Assert.False(fresh.LooksStuck);
        Assert.Null(fresh.Over);
        // Running for two days, mostly idle, and syncing a few files now.
        var app = Run(new(), P("OneDrive.exe", 48 * 3600 * 0.06, hoursOld: 48), cpuNow: 1, writesNow: 50 * MB);
        Assert.True(app.BusyNow);
        Assert.False(app.LooksStuck);
        var card = ResourceHogsModule.CloudSyncCard([app])!;
        Assert.Equal((AreaLevel.Ok, "OneDrive syncing now"), (card.Level, card.Headline));
        Assert.Null(card.Rows[0].Actions);
    }

    [Fact]
    public void Busy_for_hours_but_quiet_now_is_not_flagged() =>
        Assert.False(Run(new(), P("OneDrive.exe", 5 * 3600, hoursOld: 6), cpuNow: 0).LooksStuck);

    [Fact]
    public void Writing_for_hours_looks_stuck_but_reading_does_not()
    {
        Assert.True(Run(new(), P("GoogleDriveFS.exe", 0, 10, writes: 10 * 3600 * 6 * MB), 0, writesNow: 6 * MB).LooksStuck);
        // Recorded on healthy laptops: terabytes "read" in two days.
        Assert.False(Run(new(), P("OneDrive.Sync.Service.exe", 0, 48, reads: 5_400_000 * MB), 0, writesNow: 6 * MB).LooksStuck);
    }

    [Fact]
    public void An_app_that_got_stuck_days_after_it_started_is_noticed_on_a_later_run()
    {
        var watch = new CloudSyncWatch();
        var p = P("OneDrive.exe", cpuSeconds: 1000, hoursOld: 100);
        Assert.False(Run(watch, p, cpuNow: 0).LooksStuck);
        var halfHour = Run(watch, p with { CpuTimeMs = p.CpuTimeMs + 1800_000 }, cpuNow: 1, at: Now.AddMinutes(30));
        Assert.False(halfHour.LooksStuck);
        var later = Run(watch, p with { CpuTimeMs = p.CpuTimeMs + 2 * 3600_000 }, cpuNow: 1, at: Now.AddHours(2));
        Assert.True(later.LooksStuck);
        // Measured since the run 90 minutes earlier, the newest that is an hour old.
        Assert.Equal(1.5, later.Over!.Value.TotalHours, 3);
    }

    [Fact]
    public void Heavy_work_before_an_earlier_run_does_not_count()
    {
        var watch = new CloudSyncWatch();
        var p = P("OneDrive.exe", cpuSeconds: 9 * 3600, hoursOld: 10);
        Run(watch, p, cpuNow: 0);
        Assert.False(Run(watch, p, cpuNow: 1, at: Now.AddHours(2)).LooksStuck);
    }

    [Fact]
    public void A_reused_process_id_is_not_compared_with_the_old_process()
    {
        var watch = new CloudSyncWatch();
        Run(watch, P("OneDrive.exe", 10, hoursOld: 10), 0);
        var restarted = new ProcessResourceRow("OneDrive.exe", 100, MB, 1800_000, 0, StartTime: Now.AddMinutes(90).ToUnixTimeSeconds());
        var app = Run(watch, restarted, cpuNow: 1, at: Now.AddHours(2));
        Assert.Null(app.Over);
        Assert.False(app.LooksStuck);
    }

    [Fact]
    public void One_apps_processes_count_together_and_a_single_snapshot_has_no_activity()
    {
        var app = Assert.Single(new CloudSyncWatch().Read(null, [P("OneDrive.exe", 3600, 2, pid: 1), P("OneDrive.Sync.Service.exe", 7200, 2, pid: 2), P("notepad.exe", 9999, 2, pid: 3)], TimeSpan.Zero, Now));
        Assert.Equal((2, "OneDrive.Sync.Service.exe"), (app.ProcessCount, app.BusiestProcess));
        Assert.Equal(1.5, app.CpuAverage!.Value, 3);
        Assert.Null(app.CpuNow);
        Assert.False(app.LooksStuck);
        Assert.Equal("Not measured", ResourceHogsModule.CloudSyncCard([app])!.Rows[0].Values[2]);
        Assert.Null(ResourceHogsModule.CloudSyncCard(new CloudSyncWatch().Read(null, [P("notepad.exe", 1, 1)], TimeSpan.Zero, Now)));
    }

    [Fact]
    public void A_stuck_app_makes_the_check_a_warning()
    {
        var app = Run(new(), P("Dropbox.exe", 3 * 3600, 3), 1);
        var report = ResourceHogsModule.Build(new(3600, 0, 1, 0, false), [], sync: [app]);
        Assert.Equal(DiagnosticStatus.Warning, report.Status);
        Assert.Contains("Dropbox may be stuck", report.Summary);
    }
}

public sealed class DefenderScanTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);

    /// <summary>One event as wevtutil prints it.</summary>
    private static string Event(int id, int minutesAgo, string scan = "{A}", int kind = 1) =>
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Windows Defender'/>"
        + $"<EventID>{id}</EventID><Level>4</Level><TimeCreated SystemTime='{Now.AddMinutes(-minutesAgo).UtcDateTime:O}'/><Channel>{DefenderScans.Channel}</Channel></System>"
        + $"<EventData><Data Name='Scan ID'>{scan}</Data><Data Name='Scan Type Index'>1</Data><Data Name='Scan Parameters Index'>{kind}</Data></EventData></Event>";

    private static DefenderScan? Running(DateTimeOffset? lastStart, params string[] events) =>
        DefenderScans.Running(WindowsEventLog.Parse(string.Concat(events)), lastStart);

    [Fact]
    public void A_scan_with_no_end_is_running() =>
        Assert.Equal(new DefenderScan("Full scan", Now.AddMinutes(-30)), Running(null, Event(1000, 30, kind: 2), Event(1001, 100, "{B}"), Event(1000, 110, "{B}")));

    [Theory]
    [InlineData(DefenderScans.Finished)]
    [InlineData(DefenderScans.Stopped)]
    [InlineData(DefenderScans.Failed)]
    public void A_scan_that_ended_is_not_running(int end) => Assert.Null(Running(null, Event(1000, 30), Event(end, 5)));

    [Fact]
    public void The_end_of_another_scan_does_not_end_this_one() =>
        Assert.Equal("Quick scan", Running(null, Event(1000, 30, "{A}"), Event(1001, 5, "{B}"))?.Kind);

    [Fact]
    public void A_scan_from_before_the_last_restart_is_over() => Assert.Null(Running(Now.AddMinutes(-10), Event(1000, 30)));

    [Fact]
    public void An_end_without_an_id_counts_for_any_scan() => Assert.Null(Running(null, Event(1000, 30), Event(1001, 5, "")));

    private static ResourceHogsModule Module(ScriptedLauncher launcher, bool defenderRuns = true) => new(new Source(new SystemCommandRunner(launcher), defenderRuns),
        timer: SampleTimer.Instant(), restartPending: () => false);

    private static async Task<AreaReport> RunAsync(ScriptedLauncher launcher, bool defenderRuns = true)
    {
        using var _ = ReportClock.Use(new FixedClock(Now));
        return Assert.IsType<AreaReport>((await Module(launcher, defenderRuns).RefreshAsync(null, TestContext.Current.CancellationToken)).Payload);
    }

    [Fact]
    public async Task The_check_reports_the_running_scan_without_a_warning()
    {
        string[]? asked = null;
        var report = await RunAsync(new ScriptedLauncher((_, args) => { asked = [.. args]; return ScriptedLauncher.Ok(Event(1000, 25)); }));
        Assert.Equal(WindowsEventLog.Arguments(DefenderScans.Channel, DefenderScans.Query, DefenderScans.MaxEvents), asked);
        var card = report.Cards.Single(c => c.Id == "defender-scan");
        Assert.Equal((AreaLevel.Neutral, "Quick scan running", "Started 25 minutes ago"), (card.Level, card.Headline, card.Meta));
        Assert.Contains(card.Rows, r => r.Values[0] == "Defender's use now" && r.Values[1].StartsWith("25% CPU", StringComparison.Ordinal));
        Assert.Equal(DiagnosticStatus.Ok, report.Status);
        Assert.Contains("Microsoft Defender: Quick scan running", report.Summary);
    }

    [Fact]
    public async Task No_scan_no_engine_and_an_unreadable_log_are_not_warnings()
    {
        async Task<string> Headline(ScriptedLauncher l, bool engine = true)
        {
            var report = await RunAsync(l, engine);
            Assert.Equal(DiagnosticStatus.Ok, report.Status);
            Assert.DoesNotContain("Defender", report.Summary);
            return report.Cards.Single(c => c.Id == "defender-scan").Headline;
        }
        Assert.Equal("No scan running", await Headline(new((_, _) => ScriptedLauncher.Ok(""))));
        Assert.Equal("No scan running", await Headline(new((_, _) => ScriptedLauncher.Ok(Event(1000, 25))), engine: false));
        Assert.Equal("Not known", await Headline(new((_, _) => new ProcessResult(5, "", "Access is denied."))));
    }

    /// <summary>A PC up for an hour whose Defender uses one of its four cores; its log is read as the app reads it.</summary>
    private sealed class Source(SystemCommandRunner commands, bool defenderRuns) : IResourceHogsSource
    {
        private readonly WmiResourceHogsSource _log = new(null!, null!, events: new WindowsEventLog(commands));
        private int _reads;
        public Task<SystemUptimeInfo?> ReadUptimeAsync(CancellationToken ct) => Task.FromResult<SystemUptimeInfo?>(WmiResourceHogsSource.FromSeconds(3600));
        public Task<IReadOnlyList<ProcessResourceRow>?> ReadProcessesAsync(CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<ProcessResourceRow>?>([new(defenderRuns ? "MsMpEng.exe" : "notepad.exe", 10, 1, 2000 * _reads++, 0, StartTime: 1)]);
        public Task<MemoryRead> ReadMemoryAsync(CancellationToken ct) => Task.FromResult(new MemoryRead(null, null));
        public Task<int> ReadLogicalProcessorsAsync(CancellationToken ct) => Task.FromResult(4);
        public Task<DefenderScanRead?> ReadDefenderScanAsync(DateTimeOffset? lastStart, CancellationToken ct) => _log.ReadDefenderScanAsync(lastStart, ct);
    }
}
