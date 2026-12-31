using RemotePCDiagnostics.Core.Alerts;

namespace RemotePCDiagnostics.Tests;

/// <summary>The real Linux Agent's journal events (LinuxJournalAlerts): journalctl JSON lines, what each means, and the alerts they raise.</summary>
public class LinuxJournalAlertsTests
{
    private static readonly AlertSettings Settings = AlertSettings.Default;
    private const long T0 = 1_765_400_000_000_000; // 2025-12-10, in microseconds

    private static string Line(long usec, string message, string identifier = "kernel", string transport = "kernel", string? extra = null) =>
        $"{{\"__REALTIME_TIMESTAMP\":\"{usec}\",\"MESSAGE\":\"{message}\",\"SYSLOG_IDENTIFIER\":\"{identifier}\",\"_TRANSPORT\":\"{transport}\"{(extra is null ? "" : "," + extra)}}}";

    private static AlertEvent? One(string line) => LinuxJournalAlerts.Classify(Assert.Single(LinuxJournalAlerts.Parse(line)));

    [Fact]
    public void Parse_reads_lines_and_binary_messages_and_skips_junk()
    {
        var text = Line(T0, "hello") + "\n\nnot json\n{\"__REALTIME_TIMESTAMP\":\"" + (T0 + 1) + "\",\"MESSAGE\":[104,105]}\n{\"MESSAGE\":\"no time\"}\n";
        var entries = LinuxJournalAlerts.Parse(text);
        Assert.Equal(2, entries.Count);
        Assert.Equal("hello", entries[0].Message);
        Assert.Equal("kernel", entries[0].Transport);
        Assert.Equal("hi", entries[1].Message);
        Assert.Empty(LinuxJournalAlerts.Parse(null));
    }

    [Fact]
    public void Kernel_disk_io_errors_name_the_device_and_skip_virtual_ones()
    {
        var e = One(Line(T0, "I/O error, dev sda, sector 123456 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2"))!;
        Assert.Equal(LinuxJournalAlerts.DiskIoError, e.EventId);
        Assert.Equal("sda", e.Properties[0]);
        Assert.Equal(T0, e.RecordId);
        Assert.Equal(LinuxJournalAlerts.Channel, e.Channel);
        Assert.Equal("nvme0n1", One(Line(T0, "blk_update_request: I/O error, dev nvme0n1, sector 99"))!.Properties[0]);
        Assert.Null(One(Line(T0, "I/O error, dev loop3, sector 0 op 0x0:(READ)")));
        Assert.Null(One(Line(T0, "I/O error, dev sr0, sector 0 op 0x0:(READ)")));
    }

    [Fact]
    public void Kernel_file_system_errors_memory_and_heat()
    {
        var ext4 = One(Line(T0, "EXT4-fs error (device sda2): ext4_lookup:1855: inode #2: comm ls: deleted inode referenced: 12"))!;
        Assert.Equal((LinuxJournalAlerts.FileSystemError, "sda2"), (ext4.EventId, ext4.Properties[0]));
        Assert.Equal("nvme0n1p3", One(Line(T0, "BTRFS error (device nvme0n1p3): bdev /dev/nvme0n1p3 errs: wr 0, rd 1"))!.Properties[0]);
        Assert.Equal("sdb1", One(Line(T0, "XFS (sdb1): Metadata corruption detected at xfs_buf_ioend"))!.Properties[0]);
        Assert.Null(One(Line(T0, "XFS (sdb1): Mounting V5 Filesystem")));

        var oom = One(Line(T0, "Out of memory: Killed process 4242 (firefox) total-vm:9000000kB, anon-rss:4000000kB"))!;
        Assert.Equal((LinuxJournalAlerts.OutOfMemory, "firefox"), (oom.EventId, oom.Properties[0]));
        Assert.Equal(LinuxJournalAlerts.Overheating, One(Line(T0, "CPU3: Core temperature above threshold, cpu clock throttled (total events = 1)"))!.EventId);
        Assert.Equal(LinuxJournalAlerts.Overheating, One(Line(T0, "thermal thermal_zone0: critical temperature reached, shutting down"))!.EventId);
        Assert.Null(One(Line(T0, "usb 1-1: new high-speed USB device number 2 using xhci_hcd")));
    }

    [Fact]
    public void Crashes_smart_and_failed_updates()
    {
        var crash = One(Line(T0, "Process 4242 (gedit) of user 1000 dumped core.", "systemd-coredump", "journal", "\"COREDUMP_COMM\":\"gedit\""))!;
        Assert.Equal((LinuxJournalAlerts.AppCrash, "gedit"), (crash.EventId, crash.Properties[0]));
        Assert.Equal("nautilus", One(Line(T0, "Process 77 (nautilus) of user 1000 dumped core.", "systemd-coredump", "journal"))!.Properties[0]);

        var smart = One(Line(T0, "Device: /dev/sda [SAT], FAILED SMART self-check. BACK UP DATA NOW!", "smartd", "syslog"))!;
        Assert.Equal((LinuxJournalAlerts.SmartFailed, "/dev/sda"), (smart.EventId, smart.Properties[0]));
        Assert.Equal(LinuxJournalAlerts.SmartBadSectors, One(Line(T0, "Device: /dev/sdb [SAT], 8 Currently unreadable (pending) sectors", "smartd", "syslog"))!.EventId);
        Assert.Null(One(Line(T0, "Device: /dev/sda [SAT], SMART Usage Attribute: 194 Temperature_Celsius changed from 64 to 63", "smartd", "syslog")));

        var update = One(Line(T0, "apt-daily-upgrade.service: Failed with result 'exit-code'.", "systemd", "journal", "\"UNIT\":\"apt-daily-upgrade.service\""))!;
        Assert.Equal((LinuxJournalAlerts.UpdateFailed, "apt-daily-upgrade.service"), (update.EventId, update.Properties[0]));
        Assert.Equal("dnf-automatic.service", One(Line(T0, "dnf-automatic.service: Failed with result 'exit-code'.", "systemd", "journal"))!.Properties[0]);
        Assert.Null(One(Line(T0, "cups.service: Failed with result 'exit-code'.", "systemd", "journal")));
    }

    [Fact]
    public void Previous_boot_clean_or_not()
    {
        var clean = LinuxJournalAlerts.Parse(string.Join('\n', Line(T0, "Stopping user@1000.service", "systemd", "journal"),
            Line(T0 + 5, "Reached target System Power Off.", "systemd", "journal"), Line(T0 + 9, "Journal stopped", "systemd-journald", "driver")));
        Assert.Null(LinuxJournalAlerts.PreviousBootEnd(clean));
        Assert.Null(LinuxJournalAlerts.PreviousBootEnd([]));

        var cut = LinuxJournalAlerts.Parse(string.Join('\n', Line(T0, "wlp2s0: associated", "kernel"), Line(T0 + 1_000_000, "Started cron job.", "systemd", "journal")));
        var e = LinuxJournalAlerts.PreviousBootEnd(cut)!;
        Assert.Equal((LinuxJournalAlerts.UncleanShutdown, T0 + 1_000_000, ""), (e.EventId, e.RecordId, e.Properties[1]));

        var asleep = LinuxJournalAlerts.Parse(string.Join('\n', Line(T0, "PM: suspend entry (s2idle)"), Line(T0 + 1, "PM: suspend exit"), Line(T0 + 2, "PM: suspend entry (deep)")));
        Assert.Equal("asleep", LinuxJournalAlerts.PreviousBootEnd(asleep)!.Properties[1]);
    }

    [Fact]
    public void Events_raise_the_same_alerts_as_on_Windows()
    {
        AlertSignal Single(string line, out bool readLevels) =>
            Assert.Single(AlertRules.FromEvent(One(line)!, Settings, null, out readLevels));

        var disk = Single(Line(T0, "I/O error, dev sda, sector 1"), out var r1);
        Assert.Equal((AlertKinds.DiskErrors, AlertLevel.Warning, "sda", false), (disk.Kind, disk.Level, disk.InstanceId, r1));
        Assert.Equal(AlertKinds.SmartFailure, Single(Line(T0, "Device: /dev/sda [SAT], FAILED SMART self-check.", "smartd", "syslog"), out _).Kind);
        Assert.Equal(AlertKinds.FsCorruption, Single(Line(T0, "EXT4-fs error (device sda2): x"), out _).Kind);
        var oom = Single(Line(T0, "Out of memory: Killed process 1 (java)"), out var r2);
        Assert.Equal(AlertKinds.LowMemory, oom.Kind);
        Assert.Contains("java", oom.Summary);
        Assert.True(r2);
        Assert.Equal(AlertKinds.Overheating, Single(Line(T0, "CPU0: Package temperature above threshold, cpu clock throttled"), out _).Kind);
        var crash = Single(Line(T0, "Process 4242 (Gedit) of user 1000 dumped core.", "systemd-coredump", "journal"), out _);
        Assert.Equal((AlertKinds.AppCrash, AlertLevel.Info, "gedit"), (crash.Kind, crash.Level, crash.InstanceId));
        Assert.Equal(AlertKinds.UpdateFailed, Single(Line(T0, "unattended-upgrades.service: Failed with result 'exit-code'.", "systemd", "journal"), out _).Kind);
    }

    [Fact]
    public void Unclean_shutdown_on_battery_also_flags_the_battery_unless_asleep()
    {
        var e = LinuxJournalAlerts.PreviousBootEnd(LinuxJournalAlerts.Parse(Line(T0, "Started cron job.", "systemd", "journal")))!;
        var power = new PowerReading(e.TimeUtc.AddMinutes(-10), OnBattery: true, Percent: 55, Charging: false, HasBattery: true);
        var signals = AlertRules.FromEvent(e, Settings, power, out _);
        Assert.Equal([AlertKinds.UnexpectedShutdown, AlertKinds.BatteryFailing], signals.Select(s => s.Kind));
        Assert.Contains("Linux", signals[0].Summary);

        var asleep = e with { Properties = ["", "asleep"] };
        Assert.Equal([AlertKinds.UnexpectedShutdown], AlertRules.FromEvent(asleep, Settings, power, out _).Select(s => s.Kind));
        Assert.Equal([AlertKinds.UnexpectedShutdown], AlertRules.FromEvent(e, Settings, power with { Percent = 5 }, out _).Select(s => s.Kind));
    }

    [Fact]
    public void Read_arguments_ask_for_warnings_and_worse_since_a_time()
    {
        var args = LinuxJournalAlerts.ReadArguments(DateTimeOffset.FromUnixTimeSeconds(1_765_400_000));
        Assert.Contains("--output=json", args);
        Assert.Contains("--priority=0..4", args);
        Assert.Contains("--since=@1765400000", args);
        Assert.Contains("--boot=-1", LinuxJournalAlerts.PreviousBootArguments);

        var wifiArgs = LinuxJournalAlerts.WifiReadArguments(DateTimeOffset.FromUnixTimeSeconds(1_765_400_000));
        Assert.Contains("--output=json", wifiArgs);
        Assert.DoesNotContain("--priority=0..4", wifiArgs);
        Assert.Contains("NetworkManager", wifiArgs);
        Assert.Contains("wpa_supplicant", wifiArgs);
    }

    [Fact]
    public void ClassifyWifi_deduplicates_nm_and_wpa_supplicant_and_raises_wifi_drops_on_repeats()
    {
        const long sec = 1_000_000;
        var journal = string.Join('\n',
            Line(T0, "<info>  [1.0] device (wlp2s0): Activation: starting connection 'OfficeWifi'", "NetworkManager", "syslog"),
            Line(T0 + 1 * sec, "wlp2s0: CTRL-EVENT-CONNECTED - Connection to aa:bb:cc:dd:ee:ff completed [id=0 id_str=]", "wpa_supplicant", "syslog"),
            // Drop 1: both wpa_supplicant and NetworkManager log within 1s -> must count as 1 drop, not 2
            Line(T0 + 60 * sec, "wlp2s0: CTRL-EVENT-DISCONNECTED bssid=aa:bb:cc:dd:ee:ff reason=4", "wpa_supplicant", "syslog"),
            Line(T0 + 61 * sec, "<info>  [2.0] device (wlp2s0): state change: activated -> disconnected (reason 'supplicant-disconnect', managed-type: 'full')", "NetworkManager", "syslog"),
            // Drop 2
            Line(T0 + 120 * sec, "wlp2s0: CTRL-EVENT-CONNECTED - Connection to aa:bb:cc:dd:ee:ff completed [id=0 id_str=]", "wpa_supplicant", "syslog"),
            Line(T0 + 180 * sec, "wlp2s0: CTRL-EVENT-DISCONNECTED bssid=aa:bb:cc:dd:ee:ff reason=4", "wpa_supplicant", "syslog"),
            Line(T0 + 181 * sec, "<info>  [3.0] device (wlp2s0): state change: activated -> disconnected (reason 'carrier-changed', managed-type: 'full')", "NetworkManager", "syslog"),
            // Drop 3
            Line(T0 + 240 * sec, "wlp2s0: CTRL-EVENT-CONNECTED - Connection to aa:bb:cc:dd:ee:ff completed [id=0 id_str=]", "wpa_supplicant", "syslog"),
            Line(T0 + 300 * sec, "wlp2s0: CTRL-EVENT-DISCONNECTED bssid=aa:bb:cc:dd:ee:ff reason=4", "wpa_supplicant", "syslog"),
            Line(T0 + 301 * sec, "<info>  [4.0] device (wlp2s0): state change: activated -> disconnected (reason 'supplicant-disconnect', managed-type: 'full')", "NetworkManager", "syslog"),
            // Ethernet cable unplug must be ignored
            Line(T0 + 310 * sec, "<info>  [5.0] device (enp0s3): state change: activated -> disconnected (reason 'carrier-changed', managed-type: 'full')", "NetworkManager", "syslog"));

        var events = LinuxJournalAlerts.ClassifyWifi(LinuxJournalAlerts.Parse(journal));
        // 3 disconnects (not 6) + 3 connects; Ethernet ignored
        Assert.Equal(3, events.Count(e => e.EventId == 8003));
        Assert.Equal(3, events.Count(e => e.EventId == 8001));

        var tracker = new WifiDropTracker();
        AlertSignal? raised = null;
        foreach (var ev in events)
            raised ??= tracker.Record(ev, Settings);

        Assert.NotNull(raised);
        Assert.Equal(AlertKinds.WifiDrops, raised!.Kind);
        Assert.DoesNotContain("OfficeWifi", raised.Summary, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(raised.Facts!, f => f.Name == "network_hash");
        Assert.Contains(raised.Facts!, f => f.Name == "ap_bssid_hash");
    }

    [Fact]
    public void ClassifyWifi_filters_sleep_user_requested_and_locally_generated_leaving()
    {
        const long sec = 1_000_000;
        var journal = string.Join('\n',
            Line(T0 + 10 * sec, "<info>  [1.0] device (wlp2s0): state change: activated -> unmanaged (reason 'sleeping', managed-type: 'full')", "NetworkManager", "syslog"),
            Line(T0 + 20 * sec, "<info>  [2.0] device (wlp2s0): state change: activated -> disconnected (reason 'user-requested', managed-type: 'full')", "NetworkManager", "syslog"),
            Line(T0 + 30 * sec, "<info>  [3.0] device (wlp2s0): state change: activated -> disconnected (reason 'new-activation', managed-type: 'full')", "NetworkManager", "syslog"),
            Line(T0 + 40 * sec, "wlp2s0: CTRL-EVENT-DISCONNECTED bssid=aa:bb:cc:dd:ee:ff reason=3 locally_generated=1", "wpa_supplicant", "syslog"));

        var events = LinuxJournalAlerts.ClassifyWifi(LinuxJournalAlerts.Parse(journal));
        var tracker = new WifiDropTracker();
        foreach (var ev in events)
            Assert.Null(tracker.Record(ev, Settings));
    }

    [Fact]
    public async Task LinuxAlertReadings_reads_wifi_channel_from_journalctl()
    {
        const long sec = 1_000_000;
        var now = DateTimeOffset.FromUnixTimeMilliseconds((T0 / 1000) + 600_000);
        var journal = string.Join('\n',
            Line(T0 + 10 * sec, "wlp2s0: CTRL-EVENT-DISCONNECTED bssid=aa:bb:cc:dd:ee:ff reason=4", "wpa_supplicant", "syslog"),
            Line(T0 + 20 * sec, "wlp2s0: CTRL-EVENT-SSID-TEMP-DISABLED id=0 ssid=\\\"HomeNet\\\" auth_failures=1 duration=10 reason=WRONG_KEY", "wpa_supplicant", "syslog"));

        var readings = new RemotePCDiagnostics.Agent.LinuxAlertReadings(
            journalctl: args => args.Contains("wpa_supplicant") ? journal : "",
            now: () => now,
            isWifiInterface: i => i.StartsWith("wl", StringComparison.Ordinal));

        var res = await readings.ReadAsync(AlertReadings.Events(WifiDropTracker.WlanChannel), 0, TimeSpan.FromHours(1), CancellationToken.None);
        Assert.Null(res.Error);
        var events = AlertReadings.ToEvents(WifiDropTracker.WlanChannel, res);
        Assert.Equal([8003, 11006], events.Select(e => e.EventId));
    }

    /// <summary>Reads the journal every minute as the Agent does, each read seeing only what is written by then.</summary>
    private static async Task<(List<AlertEvent> Events, List<AlertSignal> Signals)> PollEachMinute(List<(int At, string Message, string Id)> lines, int phase, int startMinute = 0, long after = 0)
    {
        const long sec = 1_000_000;
        long clock = 0;
        var readings = new RemotePCDiagnostics.Agent.LinuxAlertReadings(
            journalctl: args =>
            {
                var since = long.Parse(args.Single(a => a.StartsWith("--since=@", StringComparison.Ordinal))["--since=@".Length..], System.Globalization.CultureInfo.InvariantCulture) * sec;
                return string.Join('\n', lines.Where(l => T0 + l.At * sec >= since && T0 + l.At * sec <= clock).Select(l => Line(T0 + l.At * sec, l.Message, l.Id, "syslog")));
            },
            now: () => DateTimeOffset.FromUnixTimeMilliseconds(clock / 1000),
            isWifiInterface: i => i == "wlp2s0");
        var tracker = new WifiDropTracker();
        var events = new List<AlertEvent>();
        var signals = new List<AlertSignal>();
        for (var at = startMinute * 60 + phase; at <= lines.Max(l => l.At) + 60; at += 60)
        {
            clock = T0 + at * sec;
            var answer = await readings.ReadAsync(AlertReadings.Events(WifiDropTracker.WlanChannel), after, TimeSpan.FromDays(1), CancellationToken.None);
            foreach (var e in AlertReadings.ToEvents(WifiDropTracker.WlanChannel, answer))
            {
                after = e.RecordId;
                events.Add(e);
                if (tracker.Record(e, Settings) is { } signal) signals.Add(signal);
            }
        }
        return (events, signals);
    }

    /// <summary>Wi-Fi gone for 20 seconds: NetworkManager gives up after 15 ("link timed out") and connects again.</summary>
    private static IEnumerable<(int, string, string)> TimedOutDrop(int at) =>
    [
        (at, "wlp2s0: CTRL-EVENT-DISCONNECTED bssid=aa:bb:cc:dd:ee:ff reason=4 locally_generated=1", "wpa_supplicant"),
        (at + 15, "<info>  [1.0] device (wlp2s0): state change: activated -> failed (reason 'ssid-not-found', sys-iface-state: 'managed')", "NetworkManager"),
        (at + 15, "<warn>  [1.0] device (wlp2s0): Activation: failed for connection 'OfficeWifi'", "NetworkManager"),
        (at + 18, "<info>  [1.0] device (wlp2s0): Activation: starting connection 'OfficeWifi' (0b1c)", "NetworkManager"),
        (at + 20, "wlp2s0: CTRL-EVENT-CONNECTED - Connection to aa:bb:cc:dd:ee:ff completed [id=0 id_str=]", "wpa_supplicant"),
        (at + 21, "<info>  [1.0] device (wlp2s0): Activation: successful, device activated.", "NetworkManager"),
    ];

    [Theory]
    [InlineData(0)]
    [InlineData(7)]
    [InlineData(30)]
    [InlineData(50)]
    public async Task Wifi_drops_with_a_reconnect_within_30_seconds_alert_when_read_each_minute(int phase)
    {
        var lines = new List<(int, string, string)> { (0, "<info>  [1.0] device (wlp2s0): Activation: starting connection 'OfficeWifi' (0b1c)", "NetworkManager") };
        for (var drop = 0; drop < 3; drop++) lines.AddRange(TimedOutDrop(300 + drop * 300));

        var (events, signals) = await PollEachMinute(lines, phase);

        Assert.Equal(3, events.Count(e => e.EventId == 8003));
        Assert.Equal("3", Assert.Single(signals).Facts!.Single(f => f.Name == "drops").Value);
    }

    [Fact]
    public async Task Wifi_drop_whose_two_lines_fall_in_two_reads_counts_once()
    {
        var lines = new List<(int, string, string)> { (0, "<info>  [1.0] device (wlp2s0): Activation: starting connection 'OfficeWifi' (0b1c)", "NetworkManager") };
        foreach (var at in new[] { 60, 180 })
        {
            lines.Add((at, "wlp2s0: CTRL-EVENT-DISCONNECTED bssid=aa:bb:cc:dd:ee:ff reason=4", "wpa_supplicant"));
            lines.Add((at + 1, "<info>  [2.0] device (wlp2s0): state change: activated -> disconnected (reason 'supplicant-disconnect', managed-type: 'full')", "NetworkManager"));
            lines.Add((at + 10, "wlp2s0: CTRL-EVENT-CONNECTED - Connection to aa:bb:cc:dd:ee:ff completed [id=0 id_str=]", "wpa_supplicant"));
        }

        var (events, signals) = await PollEachMinute(lines, phase: 0);

        Assert.Equal(2, events.Count(e => e.EventId == 8003));
        Assert.Empty(signals);
    }

    [Fact]
    public async Task Wifi_network_name_is_read_back_after_the_agent_restarts_without_repeating_events()
    {
        var lines = new List<(int, string, string)> { (0, "<info>  [1.0] device (wlp2s0): Activation: starting connection 'OfficeWifi' (0b1c)", "NetworkManager") };
        for (var drop = 0; drop < 4; drop++) lines.AddRange(TimedOutDrop(300 + drop * 300));

        // The Agent starts at minute 8 and had already handled everything up to there.
        var (events, signals) = await PollEachMinute(lines, phase: 0, startMinute: 8, after: T0 + 480 * 1_000_000L);

        Assert.Equal(3, events.Count(e => e.EventId == 8003));
        Assert.Single(signals);
    }
}
