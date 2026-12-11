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
    }
}
