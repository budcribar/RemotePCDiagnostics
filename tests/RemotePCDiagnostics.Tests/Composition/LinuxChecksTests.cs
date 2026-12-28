using System.Globalization;
using RemotePCDiagnostics.Composition.Linux;
using RemotePCDiagnostics.Composition.Linux.Checks;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using static RemotePCDiagnostics.Composition.Linux.Checks.LinuxSecurityCheck;

namespace RemotePCDiagnostics.Tests.Composition;

/// <summary>
/// The Linux versions of the OS checks (<see cref="LinuxChecks"/>): their parsers over real tool output (journalctl, coredumpctl,
/// systemctl, apt, dnf, /proc/acpi/wakeup) as Ubuntu 24.04 and Fedora 41 print it, and the cards they build. They run on any OS.
/// </summary>
[Collection("Localization")]
public sealed class LinuxChecksTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("rpcd-linux-checks-").FullName;
    private LinuxSystemFiles Files => new(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { }
    }

    private void Write(string linuxPath, string text)
    {
        var path = Files.Path(linuxPath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text + "\n");
    }

    private static readonly DateTimeOffset T0 = new(2026, 12, 8, 10, 0, 0, TimeSpan.Zero);

    private static string Journal(DateTimeOffset t, int priority, string message, string? identifier = null, bool kernel = false, string unit = "") =>
        System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["__REALTIME_TIMESTAMP"] = (t.ToUnixTimeMilliseconds() * 1000).ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["PRIORITY"] = priority.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["_TRANSPORT"] = kernel ? "kernel" : "journal",
            ["SYSLOG_IDENTIFIER"] = identifier ?? (kernel ? "kernel" : "app"),
            ["_SYSTEMD_UNIT"] = unit,
            ["MESSAGE"] = message,
        });

    private static JournalEntry Entry(DateTimeOffset t, string message, bool kernel = true, int priority = 3, string source = "kernel") =>
        new(t, priority, source, message, "", kernel);

    // ---- journal ----

    [Fact]
    public void Journal_lines_parse_with_time_priority_source_and_byte_array_messages()
    {
        var bytes = System.Text.Json.JsonSerializer.Serialize(new { __REALTIME_TIMESTAMP = "1765188000000000", PRIORITY = "2", SYSLOG_IDENTIFIER = "gdm", MESSAGE = new[] { 104, 105 } });
        var output = string.Join('\n', Journal(T0, 3, "  Failed to start foo.service  ", unit: "init.scope"), "not json", bytes, Journal(T0, 4, "iwlwifi: error", kernel: true), "");

        var entries = LinuxJournal.Parse(output);

        Assert.Equal(3, entries.Count);
        Assert.Equal(new JournalEntry(T0, 3, "app", "Failed to start foo.service", "init.scope", false), entries[0]);
        Assert.Equal("hi", entries[1].Message);
        Assert.Equal(2, entries[1].Priority);
        Assert.True(entries[2].Kernel);
        Assert.Equal("kernel", entries[2].Source);
    }

    [Fact]
    public void Group_key_folds_numbers_so_the_same_error_from_different_processes_groups()
    {
        Assert.Equal(LinuxJournal.GroupKey("pid 1234 exited with 9"), LinuxJournal.GroupKey("pid 77 exited with 15"));
        Assert.Equal("usb #-#: device descriptor read/#, error -#", LinuxJournal.GroupKey("usb 1-3: device descriptor read/64, error -71"));
    }

    // ---- error log ----

    [Fact]
    public void Error_log_groups_repeats_warns_on_critical_or_repeated_and_leaves_crashes_out()
    {
        var entries = new List<JournalEntry>();
        for (var i = 0; i < 5; i++) entries.Add(Entry(T0.AddMinutes(i), $"usb 1-{i}: device descriptor read/64, error -71"));
        entries.Add(Entry(T0, "one-off error", kernel: false, source: "NetworkManager"));
        entries.Add(Entry(T0, "Process 3321 (firefox) of user 1000 dumped core.", kernel: false, source: "systemd-coredump"));
        entries.Add(Entry(T0, "firefox[3321]: segfault at 0 ip 00007f sp 00007f error 4"));
        var kept = entries.Where(e => !LinuxEventLogCheck.IsCrashEntry(e)).ToList();

        var report = LinuxEventLogCheck.Build(kept, partial: true);

        Assert.Equal(6, kept.Count);
        var kernel = report.Cards.Single(c => c.Id == "kernel");
        var row = Assert.Single(kernel.Rows);
        Assert.Equal(AreaLevel.Warning, row.Level);
        Assert.Equal("5", row.Values[3]);
        var system = report.Cards.Single(c => c.Id == "system");
        Assert.Equal(AreaLevel.Neutral, Assert.Single(system.Rows).Level);
        Assert.Equal(AreaLevel.Ok, system.Level);
        Assert.Equal(DiagnosticStatus.Warning, report.Status);
        Assert.Equal(LinuxJournal.PartialNotice, report.Notice);
        Assert.Equal("6 errors in the last 7 days", report.Summary);
    }

    [Fact]
    public void Error_log_with_no_errors_is_ok()
    {
        var report = LinuxEventLogCheck.Build([], partial: false);
        Assert.Equal(DiagnosticStatus.Ok, report.Status);
        Assert.Null(report.Notice);
        Assert.Equal("No errors in the last 7 days", report.Summary);
    }

    [Fact]
    public void Error_log_separates_benign_kernel_boot_noise_and_keeps_critical_errors()
    {
        var entries = new List<JournalEntry>();
        // Repeat benign BIOS/boot messages 6 times (above RepeatErrors=5) — should stay Ok in Likely benign, not warn.
        for (var i = 0; i < 6; i++)
        {
            entries.Add(Entry(T0.AddMinutes(i), @"ACPI BIOS Error (bug): AE_AML_PACKAGE_LIMIT, Index (0x000000005) is beyond end of object (length 0x5) (20251212/exoparg2-393)"));
            entries.Add(Entry(T0.AddMinutes(i), @"ACPI Error: Aborting method \_TZ.GETP due to previous error (AE_AML_PACKAGE_LIMIT) (20251212/psparse-543)"));
        }
        entries.Add(Entry(T0, "x86/cpu: VMX (outside TXT) disabled by BIOS"));
        entries.Add(Entry(T0, "x86/cpu: SGX disabled or unsupported by BIOS."));
        entries.Add(Entry(T0, "KHO: Failed to reserve lowmem scratch buffer"));

        var benignOnly = LinuxEventLogCheck.Build(entries, partial: false);
        Assert.Equal(DiagnosticStatus.Ok, benignOnly.Status);
        Assert.Empty(benignOnly.Cards.Single(c => c.Id == "kernel").Rows);
        var benignCard = benignOnly.Cards.Single(c => c.Id == "benign");
        Assert.Equal(AreaLevel.Ok, benignCard.Level);
        Assert.Equal(5, benignCard.Rows.Count);
        Assert.All(benignCard.Rows, r =>
        {
            Assert.Equal("Benign", r.Values[2]);
            Assert.Equal(AreaLevel.Neutral, r.Level);
            Assert.Contains("Why it's likely benign:", r.Detail ?? "");
        });
        Assert.Equal("No errors in the last 7 days · 15 likely benign", benignOnly.Summary);

        // Critical (priority 2) entries are never classified as benign, even if their message matches.
        var critical = Entry(T0, "KHO: Failed to reserve lowmem scratch buffer", priority: 2);
        Assert.Null(LinuxEventLogCheck.BenignReason(critical));
        var withCritical = LinuxEventLogCheck.Build([.. entries, critical], partial: false);
        Assert.Equal(DiagnosticStatus.Warning, withCritical.Status);
        Assert.Single(withCritical.Cards.Single(c => c.Id == "kernel").Rows);
        Assert.Equal("1 error in the last 7 days · 1 critical · 15 likely benign", withCritical.Summary);
    }

    [Fact]
    public void Error_log_separates_benign_desktop_noise_and_cancelled_polkit_prompts()
    {
        var entries = new List<JournalEntry>();
        for (var i = 0; i < 6; i++)
            entries.Add(Entry(T0.AddMinutes(i), "io/hpmud/musb.c 2102: Invalid usb_open: Permission denied", kernel: false, source: "colord-sane"));
        for (var i = 0; i < 5; i++)
        {
            entries.Add(Entry(T0.AddMinutes(i), "pam_unix(polkit-1:auth): auth could not identify password for [bud]", priority: 2, kernel: false, source: "polkit-agent-helper-1"));
            entries.Add(Entry(T0.AddMinutes(i), "pam_unix(polkit-1:auth): conversation failed", priority: 3, kernel: false, source: "polkit-agent-helper-1"));
        }
        entries.Add(Entry(T0, "gkr-pam: unable to locate daemon control file", kernel: false, source: "gdm-password]"));
        entries.Add(Entry(T0, "gkr-pam: couldn't unlock the login keyring.", kernel: false, source: "gdm-autologin]"));

        var report = LinuxEventLogCheck.Build(entries, partial: false);
        Assert.Equal(DiagnosticStatus.Ok, report.Status);
        Assert.Empty(report.Cards.Single(c => c.Id == "system").Rows);
        var benign = report.Cards.Single(c => c.Id == "benign");
        Assert.Equal(5, benign.Rows.Count);
        Assert.Equal("No errors in the last 7 days · 18 likely benign", report.Summary);

        // Actual wrong-password polkit auth failures stay in System and apps.
        var realAuthFail = Entry(T0, "pam_unix(polkit-1:auth): authentication failure; logname= uid=1000", priority: 3, kernel: false, source: "polkit-agent-helper-1");
        Assert.Null(LinuxEventLogCheck.BenignReason(realAuthFail));
    }

    // ---- crashes ----

    [Fact]
    public void Coredumps_parse_and_three_crashes_of_one_app_warn()
    {
        var us = T0.ToUnixTimeMilliseconds() * 1000;
        var json = $$"""
            [{"time":{{us}},"pid":3321,"uid":1000,"gid":1000,"sig":11,"corefile":"present","exe":"/usr/lib/firefox/firefox","size":1234},
             {"time":{{us + 1000000}},"pid":3322,"sig":11,"exe":"/usr/lib/firefox/firefox"},
             {"time":{{us + 2000000}},"pid":3323,"sig":6,"exe":"/usr/lib/firefox/firefox"},
             {"time":{{us}},"pid":10,"sig":11,"exe":"/usr/bin/gnome-shell"}]
            """;

        var apps = LinuxCrashesCheck.ParseCoredumps(json).ToList();
        var report = LinuxCrashesCheck.Build(apps, ["_usr_bin_gnome-shell.1000.crash", "_usr_bin_nautilus.1000.crash"], []);

        Assert.Equal(4, apps.Count);
        Assert.Equal(new LinuxCrashesCheck.AppCrash(T0, "firefox", "/usr/lib/firefox/firefox", 11), apps[0]);
        var card = report.Cards.Single(c => c.Id == "apps");
        Assert.Equal(3, card.Rows.Count); // firefox, gnome-shell (report folded into its dump), nautilus (report only)
        var firefox = card.Rows.Single(r => r.Values[1] == "firefox");
        Assert.Equal(AreaLevel.Warning, firefox.Level);
        Assert.Equal("aborted (SIGABRT)", firefox.Values[3]);
        Assert.Equal("crash report", card.Rows.Single(r => r.Values[1] == "nautilus").Values[3]);
        Assert.Equal(DiagnosticStatus.Warning, report.Status);
    }

    [Fact]
    public void No_coredumps_is_empty_and_missing_coredumpctl_says_crashes_arent_recorded()
    {
        Assert.Empty(LinuxCrashesCheck.ParseCoredumps(""));
        Assert.Empty(LinuxCrashesCheck.ParseCoredumps("No coredumps found."));

        var report = LinuxCrashesCheck.Build(null, [], []);

        var apps = report.Cards.Single(c => c.Id == "apps");
        Assert.Equal("Not recorded", apps.Headline);
        Assert.Contains("systemd-coredump", apps.Note);
        Assert.Equal(DiagnosticStatus.Ok, report.Status);
        Assert.Equal("No crashes in the last 7 days", report.Summary);
    }

    [Fact]
    public void Kernel_failures_are_named_most_specific_first()
    {
        var problems = LinuxCrashesCheck.KernelProblems([
            Entry(T0, "watchdog: BUG: soft lockup - CPU#2 stuck for 22s! [kworker/2:1:123]"),
            Entry(T0, "mce: [Hardware Error]: Machine check events logged"),
            Entry(T0, "i915 0000:00:02.0: [drm] GPU HANG: ecode 12:1:85dffffb"),
            Entry(T0, "BUG: kernel NULL pointer dereference, address: 0000000000000008"),
            Entry(T0, "usb 1-3: new high-speed USB device"),
        ]).ToList();

        Assert.Equal(["System froze (soft lockup)", "Hardware error (machine check)", "Graphics hang", "Kernel bug"], problems.Select(p => p.Kind));
        var report = LinuxCrashesCheck.Build([], [], problems);
        Assert.Equal(DiagnosticStatus.Error, report.Status);
        Assert.Equal("4 system problems", report.Summary);
    }

    // ---- services ----

    [Fact]
    public void Failed_units_parse_from_plain_output_and_warn()
    {
        const string output = """
            ● snapd.seeded.service loaded failed failed Wait until snapd is fully seeded
            fwupd-refresh.service  loaded failed failed Refresh fwupd metadata and update motd

            """;

        var units = LinuxServicesCheck.ParseUnits(output);
        var report = LinuxServicesCheck.Build(units, [new LinuxServicesCheck.Unit("pipewire.service", "loaded", "failed", "failed", "PipeWire")], 212);

        Assert.Equal(2, units.Count);
        Assert.Equal(new LinuxServicesCheck.Unit("snapd.seeded.service", "loaded", "failed", "failed", "Wait until snapd is fully seeded"), units[0]);
        var rows = report.Cards[0].Rows;
        Assert.Equal(3, rows.Count);
        Assert.Equal("Yours", rows[2].Values[2]);
        Assert.Equal("See why: journalctl --user -u pipewire.service -b", rows[2].Detail);
        Assert.Equal(DiagnosticStatus.Warning, report.Status);
        Assert.Equal("All services are fine · 212 running", LinuxServicesCheck.Build([], [], 212).Summary);
    }

    // ---- programs and updates ----

    [Fact]
    public void Apt_upgradable_list_parses_and_flags_security_updates()
    {
        const string output = """
            Listing... Done
            firefox/noble-security 133.0+build1-0ubuntu0.24.04.1 amd64 [upgradable from: 132.0+build1]
            libc6/noble-updates 2.39-0ubuntu8.4 amd64 [upgradable from: 2.39-0ubuntu8.3]
            """;

        var updates = LinuxProgramsCheck.ParseApt(output);

        Assert.Equal([new("firefox", "133.0+build1-0ubuntu0.24.04.1", true), new LinuxProgramsCheck.Update("libc6", "2.39-0ubuntu8.4", false)], updates);
    }

    [Fact]
    public void Dnf_check_update_parses_package_lines_only()
    {
        const string output = """

            kernel.x86_64                 6.12.4-200.fc41           updates
            openssl-libs.x86_64           1:3.2.2-9.fc41            updates-security
            Obsoleting Packages
            """;

        var updates = LinuxProgramsCheck.ParseDnf(output);

        Assert.Equal([new("kernel", "6.12.4-200.fc41", false), new LinuxProgramsCheck.Update("openssl-libs", "1:3.2.2-9.fc41", true)], updates);
    }

    [Fact]
    public void Last_apt_run_is_the_last_start_date()
    {
        var last = LinuxProgramsCheck.LastAptRun([
            "Start-Date: 2026-11-01  09:00:00", "Commandline: apt upgrade", "End-Date: 2026-11-01  09:01:00", "",
            "Start-Date: 2026-12-01  10:22:33", "Install: foo:amd64 (1.0)",
        ]);
        Assert.Equal(new DateTime(2026, 12, 1, 10, 22, 33), last!.Value.DateTime);
        Assert.Null(LinuxProgramsCheck.LastAptRun([]));
    }

    [Fact]
    public void Programs_report_shows_the_system_waiting_updates_and_a_restart_needed()
    {
        var os = new Dictionary<string, string> { ["PRETTY_NAME"] = "Ubuntu 24.04.1 LTS", ["NAME"] = "Ubuntu" };
        var report = LinuxProgramsCheck.Build(os, "6.8.0-49-generic", "apt", [new("firefox", "133.0", true), new("libc6", "2.39", false)],
            rebootRequired: true, ["linux-image-6.8.0-50-generic", "linux-image-6.8.0-50-generic"], T0.AddDays(-2), 1834, 12, 0, T0);

        var system = report.Cards.Single(c => c.Id == "system");
        Assert.Equal("Ubuntu 24.04.1 LTS", system.Headline);
        var restart = system.Rows.Single(r => r.Values[0] == "Restart needed");
        Assert.Equal("Updated: linux-image-6.8.0-50-generic", restart.Detail);
        Assert.Equal("1,834 packages · 12 snaps", system.Rows.Single(r => r.Values[0] == "Installed").Values[1]);
        var updates = report.Cards.Single(c => c.Id == "updates");
        Assert.Equal("Waiting updates", updates.Title);
        Assert.Equal("2 updates waiting (1 security)", updates.Headline);
        Assert.Equal("No updates are waiting.", updates.EmptyText);
        Assert.Contains("sudo apt update && sudo apt upgrade", updates.Note);
        Assert.Equal("firefox", updates.Rows[0].Values[0]);
        Assert.Equal("Security", updates.Rows[0].Values[2]);
        Assert.Equal("Ubuntu 24.04.1 LTS · 2 updates waiting · restart needed", report.Summary);
        Assert.Equal(DiagnosticStatus.Warning, report.Status);
    }

    [Fact]
    public void Programs_report_without_a_known_package_manager_says_updates_werent_checked()
    {
        var report = LinuxProgramsCheck.Build(new Dictionary<string, string>(), "6.6.1-arch1", "", null, false, [], null, null, null, null, T0);

        Assert.Equal("Not checked", report.Cards.Single(c => c.Id == "updates").Headline);
        Assert.Equal("Linux", report.Summary);
        Assert.Equal(DiagnosticStatus.Ok, report.Status);
    }

    [Fact]
    public void Programs_card_translates_waiting_security_hints_and_restart_text()
    {
        var previous = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("es");
            var report = LinuxProgramsCheck.Build(
                new Dictionary<string, string> { ["PRETTY_NAME"] = "Ubuntu 24.04.1 LTS" },
                "6.8.0-49-generic", "apt",
                [new("firefox", "133.0", true), new("libc6", "2.39", false)],
                rebootRequired: true, ["linux-image"], null, 10, 1, 2, T0);

            var updates = report.Cards.Single(c => c.Id == "updates");
            Assert.Equal("Actualizaciones pendientes", updates.Title);
            Assert.Equal("2 actualizaciones pendientes (1 de seguridad)", updates.Headline);
            Assert.Equal("No hay actualizaciones pendientes.", updates.EmptyText);
            Assert.Contains("Instalar actualizaciones", updates.Note);
            Assert.Contains("sudo apt update && sudo apt upgrade", updates.Note);
            Assert.DoesNotContain("waiting", updates.Headline, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Waiting updates", updates.Title, StringComparison.Ordinal);
            Assert.Equal("Seguridad", updates.Rows[0].Values[2]);
            Assert.Equal("Actualización", updates.Rows[1].Values[2]);
            Assert.Contains("es necesario reiniciar", report.Summary);
            Assert.DoesNotContain("restart needed", report.Summary, StringComparison.OrdinalIgnoreCase);

            var system = report.Cards.Single(c => c.Id == "system");
            Assert.Equal("Reinicio necesario", system.Rows.Single(r => r.Values[0] == "Reinicio necesario").Values[0]);
            Assert.Equal("Una actualización termina cuando el equipo se reinicia", system.Rows.Single(r => r.Values[0] == "Reinicio necesario").Values[1]);
            Assert.Contains("10 paquetes", system.Rows.Single(r => r.Values[0] == "Instalado").Values[1]);
            Assert.Contains("1 snap", system.Rows.Single(r => r.Values[0] == "Instalado").Values[1]);

            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("de");
            var german = LinuxProgramsCheck.Build(
                new Dictionary<string, string> { ["PRETTY_NAME"] = "Ubuntu" }, "6.8.0", "dnf",
                [new("openssl", "1.1", false)], false, [], null, null, null, null, T0);
            var deCard = german.Cards.Single(c => c.Id == "updates");
            Assert.Equal("Ausstehende Updates", deCard.Title);
            Assert.Equal("1 Update ausstehend", deCard.Headline);
            Assert.Equal("Update", deCard.Rows[0].Values[2]);
            Assert.Contains("sudo dnf upgrade", deCard.Note);
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }

    // ---- drivers ----

    [Fact]
    public void Devices_that_need_a_driver_and_missing_firmware_are_problems()
    {
        Assert.True(LinuxDriversCheck.NeedsDriver("0x028000")); // Wi-Fi
        Assert.True(LinuxDriversCheck.NeedsDriver("0x0c0330")); // USB 3
        Assert.False(LinuxDriversCheck.NeedsDriver("0x060400")); // PCI bridge
        Assert.False(LinuxDriversCheck.NeedsDriver("0x0c0500")); // SMBus

        var firmware = LinuxDriversCheck.FirmwareFailures([
            Entry(T0, "iwlwifi 0000:00:14.3: Direct firmware load for iwlwifi-ty-a0-gf-a0-83.ucode failed with error -2"),
            Entry(T0, "iwlwifi 0000:00:14.3: Direct firmware load for iwlwifi-ty-a0-gf-a0-83.ucode failed with error -2"),
            Entry(T0, "bluetooth hci0: firmware: failed to load rtl_bt/rtl8852bu_fw.bin (-2)"),
            Entry(T0, "iwlwifi 0000:00:14.3: loaded firmware version 83.e8f84e98.0"),
        ]).ToList();
        var report = LinuxDriversCheck.Build([
            new("0000:00:14.3", "0x028000", "Wi-Fi 6 AX201", "Intel Corporation", null),
            new("0000:00:1c.0", "0x060400", "PCI Express Root Port", "Intel Corporation", null),
            new("0000:00:02.0", "0x030000", "Iris Xe Graphics", "Intel Corporation", "i915"),
        ], firmware);

        Assert.Equal(["iwlwifi-ty-a0-gf-a0-83.ucode", "rtl_bt/rtl8852bu_fw.bin"], firmware.Select(f => f.File));
        var problems = report.Cards.Single(c => c.Id == "problems");
        Assert.Equal(3, problems.Rows.Count);
        Assert.Equal("0000:00:14.3", problems.Rows[0].Key);
        Assert.Equal(RemediationKind.InstallLinuxDrivers, Assert.Single(problems.Actions!).Kind);
        Assert.Equal("i915", Assert.Single(report.Cards.Single(c => c.Id == "drivers").Rows).Values[2]);
        Assert.Equal(DiagnosticStatus.Warning, report.Status);

        var nomodesetReport = LinuxDriversCheck.Build([new("0000:00:02.0", "0x030000", "HD Graphics 620", "Intel Corporation", null)], [], nomodeset: true);
        Assert.Contains("nomodeset", nomodesetReport.Cards[0].Rows[0].Detail);
        Assert.Equal("nvidia-driver-550", LinuxDriversCheck.ParseRecommendedDriver("driver   : nvidia-driver-550 - distro non-free recommended\n"));
    }

    // ---- security audit ----

    [Fact]
    public void Linux_security_audit_builds_findings_and_offers_ufw_fix()
    {
        Write("/proc/sys/kernel/randomize_va_space", "2");
        Write("/proc/sys/kernel/kptr_restrict", "1");
        Write("/proc/sys/net/ipv4/tcp_syncookies", "1");
        Write("/proc/sys/net/ipv4/ip_forward", "1");
        Write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nbud:x:1000:1000::/home/bud:/bin/bash");
        Write("/etc/ssh/sshd_config", "PermitRootLogin yes\nPermitEmptyPasswords no");

        var findings = LinuxSecurityAuditModule.BuildFindings(Files, new Facts(Firewall.Off, true, true, true, "AppArmor", IsLaptop: true, UfwInstalled: true));
        Assert.Contains(findings, f => f.Id == "LNX-1001" && f.Outcome == RemotePCDiagnostics.Core.Security.AuditOutcome.Failed);
        Assert.Contains(findings, f => f.Id == "LNX-2001" && f.Outcome == RemotePCDiagnostics.Core.Security.AuditOutcome.Passed);
        Assert.Contains(findings, f => f.Id == "LNX-4001" && f.Outcome == RemotePCDiagnostics.Core.Security.AuditOutcome.Passed);
        Assert.Contains(findings, f => f.Id == "LNX-4002" && f.Outcome == RemotePCDiagnostics.Core.Security.AuditOutcome.Failed);
        Assert.Equal(RemediationKind.EnableLinuxFirewall, RemotePCDiagnostics.Core.Security.SecurityAuditFixes.ForId("LNX-1001")?.Kind);
        Assert.Equal(RemediationKind.ApplyLinuxSysctl, RemotePCDiagnostics.Core.Security.SecurityAuditFixes.ForId("LNX-2007")?.Kind);
        Assert.Equal(RemediationKind.ApplyLinuxSysctl, RemotePCDiagnostics.Core.Security.SecurityAuditFixes.ForId("LNX-3003")?.Kind);
        Assert.Equal(RemediationKind.ApplyLinuxSysctl, RemotePCDiagnostics.Core.Security.SecurityAuditFixes.ForId("LNX-3004")?.Kind);
        Assert.Equal(RemediationKind.ApplyLinuxSysctl, RemotePCDiagnostics.Core.Security.SecurityAuditFixes.ForId("LNX-3006")?.Kind);

        // Verify LinuxSysctlFixes.Apply writes both /proc/sys and /etc/sysctl.d/99-rpcd-hardening.conf cleanly.
        Write("/proc/sys/net/ipv4/conf/all/accept_redirects", "1");
        Write("/proc/sys/net/ipv4/conf/default/accept_redirects", "1");
        var redirectFix = RemotePCDiagnostics.Core.Security.LinuxSysctlFixes.FindByFindingId("LNX-3003")!;
        var (ok, err) = RemotePCDiagnostics.Core.Security.LinuxSysctlFixes.Apply(redirectFix, _root);
        Assert.True(ok, err);
        Assert.Equal("0", Files.Text("/proc/sys/net/ipv4/conf/all/accept_redirects")?.Trim());
        Assert.Equal("0", Files.Text("/proc/sys/net/ipv4/conf/default/accept_redirects")?.Trim());
        var conf = Files.Text(RemotePCDiagnostics.Core.Security.LinuxSysctlFixes.PersistenceFile);
        Assert.Contains("net.ipv4.conf.all.accept_redirects = 0", conf);
        Assert.Contains("net.ipv4.conf.default.accept_redirects = 0", conf);
    }

    // ---- Wi-Fi radio ----

    [Fact]
    public void Linux_wifi_parsers_read_iw_proc_wireless_and_nmcli()
    {
        var iw = LinuxWifiRadioSource.ParseIwLink("Connected to aa:bb:cc:dd:ee:ff (on wlp2s0)\n\tSSID: PeakOffice\n\tfreq: 5180.0\n\tsignal: -58 dBm\n\trx bitrate: 866.7 MBit/s\n\ttx bitrate: 780.0 MBit/s");
        Assert.True(iw.Connected);
        Assert.Equal("PeakOffice", iw.Ssid);
        Assert.Equal(5180, iw.FrequencyMhz);
        Assert.Equal(-58, iw.RssiDbm);
        Assert.Equal("aa:bb:cc:dd:ee:ff", iw.Bssid);
        Assert.Equal("780.0", iw.TxRateMbps);

        var proc = LinuxWifiRadioSource.ParseProcNetWireless("Inter-| sta-|   Quality        |   Discarded packets\n face | tus | link level noise |  nwid  crypt   frag\nwlp2s0: 0000   52.  -58.  -256        0      0      0\n");
        Assert.Equal(-58, proc["wlp2s0"]);

        var nets = LinuxWifiRadioSource.ParseNmcliWifiList("yes:PeakOffice:WPA2:5180 MHz:84\nno:Guest\\:Net:--:2437 MHz:42\n");
        Assert.Equal(2, nets.Count);
        Assert.True(nets[0].Connected);
        Assert.Equal("PeakOffice", nets[0].Ssid);
        Assert.Equal("Guest:Net", nets[1].Ssid);
        Assert.Equal(WifiRadio.Open, nets[1].Security);
    }

    // ---- security ----

    [Fact]
    public void Security_warns_on_firewall_off_no_auto_updates_and_an_unencrypted_laptop()
    {
        var report = Build(new Facts(Firewall.Off, false, false, false, "AppArmor", IsLaptop: true));

        var rows = report.Cards[0].Rows;
        Assert.Equal(["Firewall", "Automatic security updates", "Disk encryption"], rows.Where(r => r.Level == AreaLevel.Warning).Select(r => r.Values[0]));
        Assert.Equal(AreaLevel.Neutral, rows.Single(r => r.Values[0] == "Secure Boot").Level);
        Assert.Equal("Firewall off · Automatic security updates off · Disk encryption off", report.Summary);
        Assert.Equal(DiagnosticStatus.Warning, report.Status);
    }

    [Fact]
    public void Security_on_an_unencrypted_desktop_with_firewall_and_updates_is_ok()
    {
        var report = Build(new Facts(Firewall.Ufw, true, false, true, null, IsLaptop: false));

        Assert.Equal("On (ufw)", report.Cards[0].Rows[0].Values[1]);
        Assert.Equal(DiagnosticStatus.Ok, report.Status);
        Assert.Equal("Firewall, updates and encryption are fine", report.Summary);
    }

    [Fact]
    public void Root_on_lvm_inside_luks_counts_as_encrypted_and_secure_boot_reads_the_efi_variable()
    {
        Write("/proc/self/mounts", "/dev/mapper/ubuntu--vg-ubuntu--lv / ext4 rw,relatime 0 0\n/dev/nvme0n1p1 /boot/efi vfat rw 0 0");
        Write("/sys/block/dm-1/dm/name", "ubuntu--vg-ubuntu--lv");
        Write("/sys/block/dm-1/dm/uuid", "LVM-abc");
        Write("/sys/block/dm-1/slaves/dm-0", "");
        Write("/sys/block/dm-0/dm/name", "dm_crypt-0");
        Write("/sys/block/dm-0/dm/uuid", "CRYPT-LUKS2-0123-dm_crypt-0");
        var check = new LinuxSecurityCheck(Files, null);

        Assert.True(check.RootEncrypted());
        Assert.Null(check.SecureBoot()); // no /sys/firmware/efi: a BIOS start

        Directory.CreateDirectory(Path.GetDirectoryName(Files.Path(SecureBootVariable))!);
        File.WriteAllBytes(Files.Path(SecureBootVariable), [6, 0, 0, 0, 1]);
        Assert.True(check.SecureBoot());
        File.WriteAllBytes(Files.Path(SecureBootVariable), [6, 0, 0, 0, 0]);
        Assert.False(check.SecureBoot());
    }

    [Fact]
    public void Plain_root_partition_is_not_encrypted()
    {
        Write("/proc/self/mounts", "/dev/nvme0n1p2 / ext4 rw,relatime 0 0");
        Assert.False(new LinuxSecurityCheck(Files, null).RootEncrypted());
    }

    // ---- sleep and wake ----

    [Fact]
    public void Mem_sleep_shows_the_choices_and_the_one_in_use()
    {
        var (choices, current) = LinuxSleepWakeCheck.MemSleep("s2idle [deep]");
        Assert.Equal(["s2idle", "deep"], choices);
        Assert.Equal("deep", current);
        Assert.Null(LinuxSleepWakeCheck.MemSleep(null).Current);
    }

    [Fact]
    public void Sleeps_pair_entering_and_returning_and_mark_failures()
    {
        var sleeps = LinuxSleepWakeCheck.Sleeps([
            Entry(T0, "Performing sleep operation 'suspend'...", kernel: false, source: "systemd-sleep"),
            Entry(T0.AddHours(8), "System returned from sleep operation 'suspend'.", kernel: false, source: "systemd-sleep"),
            Entry(T0.AddHours(9), "Entering sleep state 'hibernate'...", kernel: false, source: "systemd-sleep"),
            Entry(T0.AddHours(9).AddSeconds(3), "Failed to put system to sleep. System resumed again: Device or resource busy", kernel: false, source: "systemd-sleep"),
            Entry(T0.AddHours(10), "Performing sleep operation 'suspend'...", kernel: false, source: "systemd-sleep"),
        ]);

        Assert.Equal(3, sleeps.Count);
        Assert.Equal(new LinuxSleepWakeCheck.Sleep(T0, T0.AddHours(8), "suspend", false), sleeps[0]);
        Assert.Equal("hibernate", sleeps[1].Kind);
        Assert.True(sleeps[1].Failed);
        Assert.Null(sleeps[2].End);

        var report = LinuxSleepWakeCheck.Build("s2idle [deep]", "freeze mem disk", sleeps, [("XHC", "pci:0000:00:14.0")]);
        Assert.Equal("Deep sleep · 3 sleeps this week · 1 failed", report.Summary);
        Assert.Equal(DiagnosticStatus.Warning, report.Status);
        Assert.Equal("Offered by the kernel", report.Cards[0].Rows.Single(r => r.Values[0] == "Hibernate").Values[1]);
    }

    [Fact]
    public void Wake_devices_are_the_enabled_ones()
    {
        var wake = LinuxSleepWakeCheck.WakeDevices([
            "Device\tS-state\t  Status   Sysfs node",
            "GPP0\t  S4\t*disabled",
            "XHC\t  S3\t*enabled   pci:0000:00:14.0",
            "LID\t  S4\t*enabled   platform:PNP0C0D:00",
        ]);
        Assert.Equal([("XHC", "pci:0000:00:14.0"), ("LID", "platform:PNP0C0D:00")], wake);
    }

    [Fact]
    public void No_sleep_states_from_the_kernel_warn()
    {
        var report = LinuxSleepWakeCheck.Build(null, "", [], []);
        Assert.Contains(report.Cards[0].Rows, r => r.Level == AreaLevel.Warning);
        Assert.Equal("0 sleeps this week", report.Summary);
    }

    // ---- which version runs ----

    [Fact]
    public void Each_check_runs_as_its_linux_version_over_linux_readers_or_as_not_on_linux_yet()
    {
        Assert.Equal(11, LinuxChecks.OwnVersions.Count);
        Assert.Null(LinuxChecks.For(Guid.NewGuid()));
        Assert.NotNull(LinuxChecks.For(ModuleIds.SecurityAudit));
        Assert.NotNull(LinuxChecks.For(ModuleIds.Displays));
        foreach (var slug in new[] { ModuleSlugs.CpuStress, ModuleSlugs.MemoryTest, ModuleSlugs.DiskSpeed, ModuleSlugs.NetworkTest,
                     ModuleSlugs.GpuStress, ModuleSlugs.GpuMemory,
                     ModuleSlugs.DiskSurfaceScan, ModuleSlugs.DriveSelfTest, ModuleSlugs.VideoPlayback,
                     ModuleSlugs.MicToSpeaker, ModuleSlugs.AudioDevices, ModuleSlugs.ChargerReplug, ModuleSlugs.EthernetPort })
            Assert.Contains(slug, LinuxChecks.OverLinuxReaders);
        foreach (var (id, make) in LinuxChecks.OwnVersions)
            Assert.Equal(id, make(Files, null, null).Id);
    }
}
