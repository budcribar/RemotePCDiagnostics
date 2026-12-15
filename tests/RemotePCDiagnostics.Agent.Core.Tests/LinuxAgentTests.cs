using System.Text;
using System.Runtime.Versioning;
using RemotePCDiagnostics.Agent;

namespace RemotePCDiagnostics.Agent.Core.Tests;

/// <summary>The real Linux Agent (docs/linux.md): finding the person's desktop from loginctl, its environment, runuser, consent, power, the unit.</summary>
public class LinuxAgentTests
{
    // loginctl list-sessions --no-legend on Ubuntu 24.04 with GDM: the login screen's greeter, a person's desktop and their ssh login.
    private const string List = """
          2  120 gdm     seat0 tty1   active  no  -
          5 1000 bud     seat0 tty2   active  no  -
         12 1000 bud     -     pts/0  active  no  -
        """;

    private static string Show(string id, string name, int uid, string type, string cls, string active = "yes", string remote = "no",
        string locked = "no", string idle = "no", string idleSince = "0", string seat = "seat0") => $"""
        Id={id}
        Name={name}
        User={uid}
        Type={type}
        Class={cls}
        State=active
        Active={active}
        Remote={remote}
        LockedHint={locked}
        IdleHint={idle}
        IdleSinceHint={idleSince}
        Seat={seat}
        Leader=1234
        """;

    [Fact]
    public void The_persons_graphical_desktop_is_picked_not_the_greeter_or_ssh()
    {
        Assert.Equal(["2", "5", "12"], LinuxDesktop.SessionIds(List));
        var sessions = new[]
        {
            LinuxDesktop.ParseSession(Show("2", "gdm", 120, "wayland", "greeter"))!,
            LinuxDesktop.ParseSession(Show("5", "bud", 1000, "wayland", "user"))!,
            LinuxDesktop.ParseSession(Show("12", "bud", 1000, "tty", "user", remote: "yes", seat: ""))!,
        };
        var desktop = LinuxDesktop.PickDesktop(sessions);
        Assert.NotNull(desktop);
        Assert.Equal("5", desktop.Id);
        Assert.Equal("bud", desktop.User);
        Assert.Equal(1000u, desktop.Uid);
    }

    [Fact]
    public void The_active_desktop_wins_when_two_people_are_signed_in_and_nobody_means_none()
    {
        var bud = LinuxDesktop.ParseSession(Show("5", "bud", 1000, "x11", "user", active: "no"))!;
        var ann = LinuxDesktop.ParseSession(Show("7", "ann", 1001, "wayland", "user"))!;
        Assert.Equal("ann", LinuxDesktop.PickDesktop([bud, ann])!.User);
        Assert.Null(LinuxDesktop.PickDesktop([LinuxDesktop.ParseSession(Show("2", "gdm", 120, "wayland", "greeter"))!]));
        Assert.Null(LinuxDesktop.PickDesktop([]));
        Assert.Null(LinuxDesktop.ParseSession("Id=3\nUser=1000\n"));
    }

    [Fact]
    public void Locked_and_idle_come_from_logind_hints()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        var idleSince = (ulong)(now.AddMinutes(-12).ToUnixTimeMilliseconds() * 1000);
        var s = LinuxDesktop.ParseSession(Show("5", "bud", 1000, "wayland", "user", locked: "yes", idle: "yes", idleSince: idleSince.ToString()))!;
        Assert.True(s.Locked);
        Assert.Equal(720, LinuxDesktop.IdleSeconds(s, now));
        var busy = LinuxDesktop.ParseSession(Show("5", "bud", 1000, "wayland", "user", idleSince: idleSince.ToString()))!;
        Assert.Equal(0, LinuxDesktop.IdleSeconds(busy, now));
        var unknown = LinuxDesktop.ParseSession(Show("5", "bud", 1000, "wayland", "user"))!;
        Assert.Null(LinuxDesktop.IdleSeconds(unknown, now));
    }

    [Fact]
    public void Desktop_variables_come_from_a_process_that_has_a_display()
    {
        var environ = Encoding.UTF8.GetBytes(
            "HOME=/home/bud\0WAYLAND_DISPLAY=wayland-0\0XDG_RUNTIME_DIR=/run/user/1000\0DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus\0SECRET=x\0");
        var env = LinuxDesktop.DesktopEnvironment(environ);
        Assert.Equal("wayland-0", env["WAYLAND_DISPLAY"]);
        Assert.Equal("/run/user/1000", env["XDG_RUNTIME_DIR"]);
        Assert.False(env.ContainsKey("SECRET"));
        Assert.False(env.ContainsKey("HOME"));
        // A background process with no display can't show a window either.
        Assert.Empty(LinuxDesktop.DesktopEnvironment(Encoding.UTF8.GetBytes("XDG_RUNTIME_DIR=/run/user/1000\0")));

        var x11 = LinuxDesktop.FallbackEnvironment(LinuxDesktop.ParseSession(Show("5", "bud", 1000, "x11", "user"))!);
        Assert.Equal(":0", x11["DISPLAY"]);
        Assert.Equal("unix:path=/run/user/1000/bus", x11["DBUS_SESSION_BUS_ADDRESS"]);
    }

    [Fact]
    public void The_app_runs_as_the_person_with_only_the_desktop_variables()
    {
        var env = new Dictionary<string, string> { ["WAYLAND_DISPLAY"] = "wayland-0", ["XDG_RUNTIME_DIR"] = "/run/user/1000" };
        var args = LinuxDesktop.RunAsUserArguments("bud", env, "/opt/remotepcdiagnostics/RemotePCDiagnostics.Host", ["-u=https://relay.example:34544", "-id=abc"]);
        Assert.Equal(["-u", "bud", "--", "env", "WAYLAND_DISPLAY=wayland-0", "XDG_RUNTIME_DIR=/run/user/1000",
            "/opt/remotepcdiagnostics/RemotePCDiagnostics.Host", "-u=https://relay.example:34544", "-id=abc"], args);
    }

    [Fact]
    [SupportedOSPlatform("linux")]
    public void A_launch_line_splits_back_into_the_arguments_it_was_joined_from()
    {
        string[] words = ["-u=https://relay.example:34544", "-id=7e57c0de-0000-4000-8000-000000000099", "-g=acme", "--requester=Ann O'Neil \"Tech\"", @"C:\a b\", ""];
        Assert.Equal(words, LinuxAgentPlatform.CommandLineSplit(WindowsCommandLine.Join(words)));
        Assert.Equal(["a", "b"], LinuxAgentPlatform.CommandLineSplit("  a   b "));
    }

    [Fact]
    public void Consent_answers_and_power_source()
    {
        Assert.Equal(ConsentOutcome.Allowed, LinuxDesktop.ZenityOutcome(0));
        Assert.Equal(ConsentOutcome.Declined, LinuxDesktop.ZenityOutcome(1));
        Assert.Equal(ConsentOutcome.TimedOut, LinuxDesktop.ZenityOutcome(5));
        Assert.Equal(ConsentOutcome.Failed, LinuxDesktop.ZenityOutcome(255));
        Assert.Contains("--timeout=60", LinuxDesktop.ZenityConsentArguments("Ann", 60));
        Assert.Contains(LinuxDesktop.ZenityConsentArguments("Ann", 60), a => a.StartsWith("--text=Ann wants", StringComparison.Ordinal));

        Assert.Equal(PowerReading.Ac, LinuxDesktop.PowerSource([("Mains", "1"), ("Battery", "")]));
        Assert.Equal(PowerReading.Battery, LinuxDesktop.PowerSource([("Mains", "0"), ("Battery", "")]));
        Assert.Equal(PowerReading.Ac, LinuxDesktop.PowerSource([("USB", "0"), ("USB_C", "1"), ("Battery", "")]));
        Assert.Equal(PowerReading.Unknown, LinuxDesktop.PowerSource([]));
    }

    [Fact]
    public void The_service_unit_runs_this_Agent_as_root_at_boot()
    {
        var unit = LinuxDesktop.SystemdUnit("/opt/remotepcdiagnostics/RemotePCDiagnostics.Agent");
        Assert.Contains("ExecStart=/opt/remotepcdiagnostics/RemotePCDiagnostics.Agent run\n", unit);
        Assert.Contains("WantedBy=multi-user.target", unit);
        Assert.Contains("Restart=on-failure", unit);
        Assert.DoesNotContain("User=", unit);
    }

    [Fact]
    public void Linux_install_and_status_parse_and_the_data_folder_is_var_lib()
    {
        var args = AgentCommandLine.Parse(["install", "--server=https://relay.example:34544", "--key=rpd_live_abc"]);
        Assert.Null(args.Error);
        Assert.Equal(AgentCommand.Install, args.Command);
        if (OperatingSystem.IsLinux() && string.IsNullOrEmpty(Environment.GetEnvironmentVariable(AgentLayout.ConfigPathEnvVar)))
            Assert.Equal("/var/lib/remotepcdiagnostics/agent.json", AgentLayout.ConfigPath());
    }
}

/// <summary>
/// Live launch on a Linux box with the app .deb installed, a signed-in desktop and root (RPD_LIVE_LINUX_LAUNCH=1).
/// Skipped everywhere else: it starts the real app in the person's desktop through runuser.
/// </summary>
public class LinuxAgentLiveLaunchTests
{
    [Fact]
    public async Task Root_agent_starts_the_app_in_the_signed_in_desktop()
    {
        if (!OperatingSystem.IsLinux() || Environment.GetEnvironmentVariable("RPD_LIVE_LINUX_LAUNCH") != "1") return;
        using var unix = new UnixAgentPlatform();
        var platform = new LinuxAgentPlatform(unix, Console.WriteLine);
        var desktop = platform.Desktop();
        Assert.NotNull(desktop);
        Assert.NotEqual("", platform.GetActiveSignedInUser());

        const string exe = "/opt/remotepcdiagnostics/RemotePCDiagnostics.Host";
        var (process, error) = platform.StartHostProcess(exe, "\"" + exe + "\" -g live-test");
        Assert.Null(error);
        var startedProcess = process ?? throw new InvalidOperationException(error ?? "The host process did not start.");
        using (startedProcess)
        {
            await Task.Delay(TimeSpan.FromSeconds(15));
            Assert.False(startedProcess.HasExited, "the app exited with " + startedProcess.ExitCode);
            var owner = File.ReadAllLines("/proc/" + FindHost() + "/status").First(l => l.StartsWith("Uid:", StringComparison.Ordinal));
            Assert.Contains(desktop!.Uid.ToString(System.Globalization.CultureInfo.InvariantCulture), owner);
            startedProcess.Kill();
        }
    }

    private static string FindHost()
    {
        foreach (var dir in Directory.EnumerateDirectories("/proc"))
        {
            try
            {
                if (File.ReadAllText(Path.Combine(dir, "cmdline")).Contains("live-test", StringComparison.Ordinal) &&
                    File.ReadAllText(Path.Combine(dir, "comm")).StartsWith("RemotePCDiagnos", StringComparison.Ordinal))
                    return Path.GetFileName(dir);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        throw new InvalidOperationException("no RemotePCDiagnostics.Host with -g live-test is running");
    }
}

/// <summary>The Linux Agent's service socket: who may connect, and who gets repairs (docs/linux.md).</summary>
[SupportedOSPlatform("linux")]
public class LinuxServiceSocketTests
{
    private const string Host = "/opt/remotepcdiagnostics/RemotePCDiagnostics.Host";

    [Fact]
    public void Only_the_installed_app_of_the_desktop_user_is_served()
    {
        static string? Exe(int pid) => pid == 10 ? Host : "/usr/bin/python3";
        var app = new RemotePCDiagnostics.Core.Session.UnixPeer.Credentials(10, 1000, 1000);
        Assert.True(LinuxSocketClients.Verify(app, Host, 1000, Exe).Allowed);
        Assert.False(LinuxSocketClients.Verify(app, Host, null, Exe).Allowed);                         // nobody at the desktop
        Assert.False(LinuxSocketClients.Verify(app with { Uid = 1001 }, Host, 1000, Exe).Allowed);     // another user (ssh)
        Assert.False(LinuxSocketClients.Verify(app with { Pid = 11 }, Host, 1000, Exe).Allowed);       // another program
        Assert.False(LinuxSocketClients.Verify(null, Host, 1000, Exe).Allowed);
    }

    [Fact]
    public void Sudo_admin_and_wheel_members_are_administrators()
    {
        var dir = Path.Combine(Path.GetTempPath(), "rpcd-groups-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var passwd = Path.Combine(dir, "passwd");
            var group = Path.Combine(dir, "group");
            File.WriteAllText(passwd, "root:x:0:0::/root:/bin/bash\nbud:x:1000:1000::/home/bud:/bin/bash\nkid:x:1001:1001::/home/kid:/bin/bash\nfed:x:1002:10::/home/fed:/bin/bash\n");
            File.WriteAllText(group, "root:x:0:\nwheel:x:10:\nsudo:x:27:bud\nkid:x:1001:\nusers:x:100:kid,bud\n");
            Assert.True(RemotePCDiagnostics.Core.Session.UnixPeer.IsAdministrator(0, group, passwd));
            Assert.True(RemotePCDiagnostics.Core.Session.UnixPeer.IsAdministrator(1000, group, passwd));
            Assert.False(RemotePCDiagnostics.Core.Session.UnixPeer.IsAdministrator(1001, group, passwd));
            Assert.True(RemotePCDiagnostics.Core.Session.UnixPeer.IsAdministrator(1002, group, passwd)); // wheel as primary group
            Assert.False(RemotePCDiagnostics.Core.Session.UnixPeer.IsAdministrator(4242, group, passwd));
        }
        finally { Directory.Delete(dir, recursive: true); }
    }
}

/// <summary>The Linux Agent's alert readings (docs/linux.md): memory, power and the pending restart, from /proc, /sys and /var/run.</summary>
public class LinuxAlertReadingsTests
{
    [Fact]
    public void Memory_counts_ram_and_swap_in_use()
    {
        const string meminfo = "MemTotal:       16000000 kB\nMemFree:          500000 kB\nMemAvailable:    4000000 kB\nSwapTotal:       4000000 kB\nSwapFree:        3000000 kB\n";
        Assert.Equal(65.0, LinuxAlertReadings.MemoryPercent(meminfo)); // (12 + 1) / 20
        Assert.Equal(75.0, LinuxAlertReadings.MemoryPercent("MemTotal: 8 kB\nMemAvailable: 2 kB\n"));
        Assert.Null(LinuxAlertReadings.MemoryPercent("MemTotal: 8 kB\n"));
        Assert.Null(LinuxAlertReadings.MemoryPercent(null));
    }

    [Fact]
    public void Power_is_on_battery_only_when_discharging_without_mains()
    {
        var now = DateTimeOffset.UtcNow;
        var unplugged = LinuxAlertReadings.Power([new("Mains", "0", null, null), new("Battery", null, "Discharging", "42")], now);
        Assert.True(unplugged.OnBattery);
        Assert.Equal(42, unplugged.Percent);
        Assert.True(unplugged.HasBattery);
        var charging = LinuxAlertReadings.Power([new("Mains", "1", null, null), new("Battery", null, "Charging", "80")], now);
        Assert.False(charging.OnBattery);
        Assert.True(charging.Charging);
        var desktop = LinuxAlertReadings.Power([new("Mains", "1", null, null)], now);
        Assert.False(desktop.HasBattery);
        Assert.Null(desktop.Percent);
    }

    [Fact]
    public void A_pending_restart_names_the_packages()
    {
        var dir = Path.Combine(Path.GetTempPath(), "rpcd-reboot-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var flag = Path.Combine(dir, "reboot-required");
            Assert.Empty(LinuxAlertReadings.PendingRestart(flag)!);
            File.WriteAllText(flag, "*** System restart required ***\n");
            File.WriteAllText(flag + ".pkgs", "linux-image-6.8.0-50-generic\nlinux-base\nlinux-base\n");
            var reason = Assert.Single(LinuxAlertReadings.PendingRestart(flag)!);
            Assert.Contains("linux-image-6.8.0-50-generic, linux-base", reason);
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public async Task Event_readings_answer_no_events_and_levels_answer()
    {
        if (!OperatingSystem.IsLinux()) return;
        var readings = new LinuxAlertReadings();
        var events = await readings.ReadAsync(RemotePCDiagnostics.Core.Alerts.AlertReadings.Events("System"), 0, TimeSpan.FromDays(1), default);
        Assert.Empty(events.Rows ?? []);
        var memory = await readings.ReadAsync(RemotePCDiagnostics.Core.Alerts.AlertReadings.Memory, 0, TimeSpan.Zero, default);
        Assert.NotNull(RemotePCDiagnostics.Core.Alerts.AlertReadings.ToCommitPercent(memory));
        var disks = await readings.ReadAsync(RemotePCDiagnostics.Core.Alerts.AlertReadings.Disks, 0, TimeSpan.Zero, default);
        Assert.Null(disks.Error);
    }

    [Fact]
    public async Task Journal_reading_reports_new_events_once_and_the_previous_boot_first()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_765_400_000);
        long Usec(TimeSpan ago) => (now - ago).ToUnixTimeMilliseconds() * 1000;
        string Line(long usec, string message, string id = "kernel", string transport = "kernel") =>
            $"{{\"__REALTIME_TIMESTAMP\":\"{usec}\",\"MESSAGE\":\"{message}\",\"SYSLOG_IDENTIFIER\":\"{id}\",\"_TRANSPORT\":\"{transport}\"}}";
        var calls = new List<IReadOnlyList<string>>();
        var previousBoot = Line(Usec(TimeSpan.FromHours(3)), "Started cron job.", "systemd", "journal");
        var current = string.Join('\n',
            Line(Usec(TimeSpan.FromHours(2)), "I/O error, dev sda, sector 1"),
            Line(Usec(TimeSpan.FromHours(1)), "usb 1-1: new device"),
            Line(Usec(TimeSpan.FromMinutes(5)), "Process 7 (gedit) of user 1000 dumped core.", "systemd-coredump", "journal"));
        var readings = new LinuxAlertReadings(args =>
        {
            calls.Add(args);
            return args.Contains("--boot=-1") ? previousBoot : current;
        }, () => now);
        var channel = RemotePCDiagnostics.Core.Alerts.AlertReadings.Events(RemotePCDiagnostics.Core.Alerts.LinuxJournalAlerts.Channel);

        var first = RemotePCDiagnostics.Core.Alerts.AlertReadings.ToEvents("journal",
            await readings.ReadAsync(channel, 0, TimeSpan.FromDays(1), default));
        Assert.Equal([RemotePCDiagnostics.Core.Alerts.LinuxJournalAlerts.UncleanShutdown, RemotePCDiagnostics.Core.Alerts.LinuxJournalAlerts.DiskIoError,
            RemotePCDiagnostics.Core.Alerts.LinuxJournalAlerts.AppCrash], first.Select(e => e.EventId));
        Assert.Contains("--since=@" + (now - TimeSpan.FromDays(1)).ToUnixTimeSeconds(), calls[^1]);

        // The next read starts after the last one seen, and the previous boot is looked at once per run.
        var again = RemotePCDiagnostics.Core.Alerts.AlertReadings.ToEvents("journal",
            await readings.ReadAsync(channel, first[^1].RecordId, TimeSpan.FromDays(1), default));
        Assert.Empty(again);
        Assert.Single(calls, c => c.Contains("--boot=-1"));

        var failing = new LinuxAlertReadings(_ => null, () => now);
        Assert.NotNull((await failing.ReadAsync(channel, 0, TimeSpan.FromDays(1), default)).Error);
    }

    /// <summary>
    /// The Agent's alerts on this PC's real journal (RPD_LIVE_LINUX_JOURNAL=1, as root, with journald running): write the lines first, e.g.
    /// <c>echo "&lt;3&gt;I/O error, dev sdz, sector 1" &gt; /dev/kmsg</c> and
    /// <c>echo "Process 4242 (gedit) of user 1000 dumped core." | systemd-cat -t systemd-coredump -p crit</c>.
    /// </summary>
    [Fact]
    public async Task Live_journal_raises_alerts()
    {
        if (!OperatingSystem.IsLinux() || Environment.GetEnvironmentVariable("RPD_LIVE_LINUX_JOURNAL") != "1") return;
        var state = Path.Combine(Path.GetTempPath(), "rpcd-journal-alerts-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(state);
        try
        {
            var log = new List<string>();
            using var alerts = new AgentAlerts(state, () => "1.0.0", log: m => { lock (log) log.Add(m); }, readings: new LinuxAlertReadings());
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            await alerts.RunAsync(cts.Token);
            foreach (var a in alerts.Book.Alerts) Console.WriteLine($"{a.Kind} {a.Level} {a.InstanceLabel}: {a.Summary}");
            lock (log) foreach (var m in log) Console.WriteLine(m);
            Assert.Contains(alerts.Book.Alerts, a => a.Kind == RemotePCDiagnostics.Core.Alerts.AlertKinds.DiskErrors);
            Assert.Contains(alerts.Book.Alerts, a => a.Kind == RemotePCDiagnostics.Core.Alerts.AlertKinds.AppCrash);
            Assert.True(File.Exists(Path.Combine(state, "alert-positions.txt")));
        }
        finally { Directory.Delete(state, recursive: true); }
    }

    [Fact]
    public async Task LinuxMetricsProbes_reads_battery_sensors_and_memory_key_metrics()
    {
        var root = Path.Combine(Path.GetTempPath(), "rpcd-linux-metrics-" + Guid.NewGuid().ToString("N"));
        void Write(string rel, string text)
        {
            var p = Path.Combine(root, rel.TrimStart('/').Replace('/', Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Path.GetDirectoryName(p)!);
            File.WriteAllText(p, text);
        }
        try
        {
            Write("/sys/class/power_supply/BAT0/type", "Battery\n");
            Write("/sys/class/power_supply/BAT0/status", "Discharging\n");
            Write("/sys/class/power_supply/BAT0/capacity", "82\n");
            Write("/sys/class/power_supply/BAT0/cycle_count", "114\n");
            Write("/sys/class/power_supply/BAT0/energy_full_design", "50000000\n");
            Write("/sys/class/power_supply/BAT0/energy_full", "45000000\n");
            Write("/sys/class/power_supply/BAT0/model_name", "L21C3P71\n");

            Write("/proc/cpuinfo", "model name\t: Intel Core i5-8250U\n");
            Write("/proc/meminfo", "MemTotal:       16000000 kB\nMemAvailable:    4000000 kB\n");

            Write("/sys/class/hwmon/hwmon0/name", "coretemp\n");
            Write("/sys/class/hwmon/hwmon0/temp1_label", "Package id 0\n");
            Write("/sys/class/hwmon/hwmon0/temp1_input", "56000\n");
            Write("/sys/class/hwmon/hwmon0/temp1_crit", "100000\n");

            var probes = new LinuxMetricsProbes(sysRoot: root);

            var bat = Assert.Single(await probes.MeasureAsync(RemotePCDiagnostics.Core.ModuleSlugs.BatteryPower, default));
            var batMetrics = ((RemotePCDiagnostics.Core.IKeyMetrics)bat.Payload!).KeyMetrics!;
            Assert.Contains(batMetrics, m => m.Id == "battery.health" && m.Value == 90);
            Assert.Contains(batMetrics, m => m.Id == "battery.capacity" && m.Value == 45000);
            Assert.Contains(batMetrics, m => m.Id == "battery.cycles" && m.Value == 114);

            var sens = Assert.Single(await probes.MeasureAsync(RemotePCDiagnostics.Core.ModuleSlugs.Sensors, default));
            var sensMetrics = ((RemotePCDiagnostics.Core.IKeyMetrics)sens.Payload!).KeyMetrics!;
            Assert.Contains(sensMetrics, m => m.Id == "sensors.cpu" && m.Value == 56);

            var mem = Assert.Single(await probes.MeasureAsync(RemotePCDiagnostics.Core.ModuleSlugs.ResourceHogs, default));
            var memMetrics = ((RemotePCDiagnostics.Core.IKeyMetrics)mem.Payload!).KeyMetrics!;
            Assert.Contains(memMetrics, m => m.Id == "memory.used" && m.Value == 75);
            Assert.Contains(memMetrics, m => m.Id == "uptime.days");
        }
        finally { Directory.Delete(root, recursive: true); }
    }
}
