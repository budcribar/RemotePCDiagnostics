using RemotePCDiagnostics.Tests;
using RemotePCDiagnostics.Composition.Linux;
using RemotePCDiagnostics.Composition.Linux.Checks;
using RemotePCDiagnostics.Composition.Unix;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Audio;
using RemotePCDiagnostics.Core.Display;
using RemotePCDiagnostics.Core.Usb;

namespace RemotePCDiagnostics.Tests.Composition;

public sealed class LinuxModulesTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("rpcd-linux-mods-").FullName;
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

    private void WriteBytes(string linuxPath, byte[] bytes)
    {
        var path = Files.Path(linuxPath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, bytes);
    }

    [Fact]
    public void All_18_requested_modules_are_registered_for_linux_not_placeholder()
    {
        Guid[] expectedIds =
        [
            ModuleIds.Sound,
            ModuleIds.SoundCheck,
            ModuleIds.SpeakerToMic,
            ModuleIds.UsbPortCheck,
            ModuleIds.UsbPorts,
            ModuleIds.DisplayOutputCheck,
            ModuleIds.VideoPlayback,
            ModuleIds.Webcam,
            ModuleIds.WifiConnect,
            ModuleIds.GpuStress,
            ModuleIds.GpuMemory,
            ModuleIds.Cooling,
            ModuleIds.BiosFirmware,
            ModuleIds.DiskSpace,
            ModuleIds.DuplicateFiles,
            ModuleIds.DiskSurfaceScan,
            ModuleIds.DriveSelfTest,
            ModuleIds.NpuTest,
        ];

        foreach (var id in expectedIds)
        {
            var factory = LinuxChecks.For(id, Files);
            if (factory is not null)
            {
                var module = factory(new EmptyServiceProvider());
                Assert.IsNotType<NotOnThisPlatformModule>(module);
            }
            else
            {
                var slug = BuiltInModules.Descriptors.Single(d => d.Id == id).Slug;
                Assert.Contains(slug, LinuxChecks.OverLinuxReaders);
            }
        }
    }

    [Fact]
    public void DiskSpace_skips_linux_virtual_filesystems_and_uses_slash_root()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal("/", DiskSpaceModule.SystemRoot);
            Assert.True(DiskSpaceModule.IsSystemDirectory("/proc"));
            Assert.True(DiskSpaceModule.IsSystemDirectory("/sys"));
            Assert.True(DiskSpaceModule.IsSystemDirectory("/dev"));
            Assert.True(DiskSpaceModule.IsSystemDirectory("/run"));
            Assert.True(DiskSpaceModule.IsSystemDirectory("/snap"));
            Assert.False(DiskSpaceModule.IsSystemDirectory("/home"));
        }
    }

    [Fact]
    public void LinuxCpuLoadSource_reads_proc_stat_deltas()
    {
        Write("/proc/stat", "cpu  100 0 100 800 0 0 0 0");
        var src = new LinuxCpuLoadSource(Files);
        Assert.Null(src.Sample()); // first sample establishes baseline

        Write("/proc/stat", "cpu  250 0 250 1000 0 0 0 0"); // +500 total, +200 idle => 60% busy
        Assert.Equal(60.0, src.Sample());
    }

    [Fact]
    public void LinuxUsbTreeSource_reads_root_hubs_and_devices()
    {
        Write("/sys/bus/usb/devices/usb1/idVendor", "1d6b");
        Write("/sys/bus/usb/devices/usb1/idProduct", "0003");
        Write("/sys/bus/usb/devices/usb1/product", "xHCI Host Controller");
        Write("/sys/bus/usb/devices/usb1/bDeviceClass", "09");
        Write("/sys/bus/usb/devices/usb1/speed", "5000");
        Write("/sys/bus/usb/devices/usb1/maxchild", "2");

        Write("/sys/bus/usb/devices/1-1/idVendor", "046d");
        Write("/sys/bus/usb/devices/1-1/idProduct", "c52b");
        Write("/sys/bus/usb/devices/1-1/manufacturer", "Logitech");
        Write("/sys/bus/usb/devices/1-1/product", "Unifying Receiver");
        Write("/sys/bus/usb/devices/1-1/speed", "12");
        Write("/sys/bus/usb/devices/1-1/version", "2.00");
        Write("/sys/bus/usb/devices/1-1/authorized", "1");

        var snap = LinuxUsbTreeSource.Read(Files);
        Assert.Null(snap.Error);
        Assert.Equal(2, snap.Nodes.Count);
        var hub = Assert.Single(snap.Nodes, n => n.Kind == UsbNodeKind.RootHub);
        Assert.Equal(2, hub.Ports!.Count);
        Assert.Equal(UsbPortStatus.Connected, hub.Ports[0].Status);
        Assert.Equal(UsbSpeed.Full, hub.Ports[0].Speed);
        Assert.Equal(UsbPortStatus.NoDevice, hub.Ports[1].Status);
    }

    [Fact]
    public void LinuxDisplaySource_reads_drm_connectors_and_modes()
    {
        Write("/sys/class/drm/card0-HDMI-A-1/status", "connected");
        Write("/sys/class/drm/card0-HDMI-A-1/enabled", "enabled");
        Write("/sys/class/drm/card0-HDMI-A-1/modes", "1920x1080\n1280x720");
        Write("/sys/class/drm/card0-DP-1/status", "disconnected");

        var snap = LinuxDisplaySource.Read(Files);
        Assert.Null(snap.Error);
        Assert.Equal(2, snap.Outputs.Count);
        var hdmi = Assert.Single(snap.Outputs, o => o.Connector == DisplayConnector.Hdmi);
        Assert.True(hdmi.Available);
        Assert.True(hdmi.Active);
        Assert.Equal(1920, hdmi.Width);
        Assert.Equal(1080, hdmi.Height);
    }

    [Fact]
    public void LinuxBiosFirmwareCheck_reads_dmi_secureboot_tpm_and_fwupd()
    {
        Write("/sys/class/dmi/id/bios_vendor", "American Megatrends");
        Write("/sys/class/dmi/id/bios_version", "F.42");
        Write("/sys/class/dmi/id/bios_date", "08/12/2025");
        WriteBytes("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c", [6, 0, 0, 0, 1]);
        Write("/sys/class/tpm/tpm0/tpm_version_major", "2");

        Assert.True(LinuxBiosFirmwareCheck.ReadSecureBoot(Files));
        Assert.Equal("TPM 2.0", LinuxBiosFirmwareCheck.ReadTpmVersion(Files));

        var updates = LinuxBiosFirmwareCheck.ParseFwupdUpdates("""
            {"Devices":[{"Name":"System Firmware","Version":"1.0","Releases":[{"Version":"1.2","Summary":"Security fix"}]}]}
            """);
        var u = Assert.Single(updates);
        Assert.Equal("System Firmware", u.DeviceName);
        Assert.Equal("1.2", u.NewVersion);
    }

    [Fact]
    public async Task LinuxBiosFirmwareCheck_offers_firmware_update_action_and_allowlists_fwupdmgr()
    {
        Write("/sys/class/dmi/id/bios_vendor", "HP");
        Write("/sys/class/dmi/id/bios_version", "P83 Ver. 01.32");
        const string fwupdJson = """
            {"Devices":[{"Name":"UEFI dbx","Version":"20230501","Releases":[{"Version":"20260402","Summary":"UEFI Secure Boot Forbidden Signature Database"}]}]}
            """;
        var runner = new SystemCommandRunner(new FakeLauncher(fwupdJson));
        var check = new LinuxBiosFirmwareCheck(Files, runner);
        var result = await check.RefreshAsync(null);

        Assert.Equal(DiagnosticStatus.Warning, result.Status);
        var report = Assert.IsType<AreaReport>(result.Payload);
        var card = Assert.Single(report.Cards, c => c.Id == "fwupd-updates");
        var action = Assert.Single(card.Actions!);
        Assert.Equal(RemediationKind.InstallLinuxFirmware, action.Kind);
        Assert.Contains("UEFI dbx", action.ButtonText);

        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("fwupdmgr", ["update", "--assume-yes", "--no-reboot-check"]));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("fwupdmgr", ["refresh"]));
        Assert.False(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("fwupdmgr", ["update", "-y"]));
        Assert.False(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("fwupdmgr", ["install", "/tmp/evil.cab"]));
        Assert.True(FixAccess.NeedsAgent(RemediationKind.InstallLinuxFirmware));
        Assert.Equal("Firmware update", RemotePCDiagnostics.Core.History.HistorySummary.FriendlyKind(RemediationKind.InstallLinuxFirmware));
        Assert.Equal("installlinuxfirmware", RemotePCDiagnostics.Core.Workflow.FixKeys.Of(RemediationKind.InstallLinuxFirmware));
    }

    [Fact]
    public void InterpretFwupdUpdateOutput_reports_silent_failures_and_success_accurately()
    {
        var skipped = RemediationService.InterpretFwupdUpdateOutput(
            0,
            "Devices with no available firmware updates:\n • System Firmware\nDevices that were not updated correctly:\n • UEFI dbx (20230501 → 20260402): Secure Boot is disabled\n",
            "");
        Assert.False(skipped.Success);
        Assert.Contains("UEFI dbx", skipped.Message);
        Assert.Contains("Secure Boot is disabled", skipped.Message);
        Assert.DoesNotContain("•", skipped.Message);

        var silentNoOp = RemediationService.InterpretFwupdUpdateOutput(0, "Upgrade available for UEFI dbx. Skipped in non-interactive mode.", "");
        Assert.False(silentNoOp.Success);
        Assert.Contains("Skipped", silentNoOp.Message);

        var installed = RemediationService.InterpretFwupdUpdateOutput(0, "Successfully installed firmware", "");
        Assert.True(installed.Success);
        Assert.False(installed.RestartNeeded);

        var staged = RemediationService.InterpretFwupdUpdateOutput(0, "Successfully installed firmware\nAn update requires a reboot to complete.", "");
        Assert.True(staged.Success);
        Assert.True(staged.RestartNeeded);

        var alreadyUpToDate = RemediationService.InterpretFwupdUpdateOutput(2, "", "");
        Assert.True(alreadyUpToDate.Success);
        Assert.Equal(0, alreadyUpToDate.UpdatesInstalled);
    }

    [Fact]
    public async Task InstallLinuxUpdates_uses_update_timeout_noninteractive_env_and_surfaces_apt_errors()
    {
        if (!OperatingSystem.IsLinux() || (!File.Exists("/usr/bin/apt-get") && !File.Exists("/bin/apt-get")))
            return;

        var psi = RemotePCDiagnostics.Core.Osquery.SystemProcessLauncher.BuildStartInfo("/usr/bin/apt-get", ["-y", "upgrade"], null);
        Assert.Equal("noninteractive", psi.Environment["DEBIAN_FRONTEND"]);
        Assert.Equal("none", psi.Environment["APT_LISTCHANGES_FRONTEND"]);
        Assert.Equal("a", psi.Environment["NEEDRESTART_MODE"]);

        var calls = new List<(string File, IReadOnlyList<string> Args, TimeSpan Timeout)>();
        var launcher = new RecordingLauncher((file, args, timeout) =>
        {
            calls.Add((file, args, timeout));
            return args.Contains("upgrade")
                ? new RemotePCDiagnostics.Core.Osquery.ProcessResult(100, "", "E: Could not get lock /var/lib/dpkg/lock-frontend.\nE: Unable to acquire the dpkg frontend lock", false)
                : new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "", "", false);
        });
        var runner = new SystemCommandRunner(launcher, isProcessElevated: () => true);
        var svc = new RemediationService(runner);

        var res = await svc.ExecuteAsync(new AreaAction(RemediationKind.InstallLinuxUpdates, "Install updates"), CancellationToken.None);

        Assert.False(res.Success);
        Assert.Contains("Could not get lock /var/lib/dpkg/lock-frontend", res.Message);
        var upgradeCall = Assert.Single(calls, c => c.Args.Contains("upgrade"));
        Assert.Equal(RemediationService.UpdateTimeout, upgradeCall.Timeout);
        Assert.Equal("env", Path.GetFileName(upgradeCall.File));
        Assert.Equal("LC_ALL=C", upgradeCall.Args[0]);
    }

    [Fact]
    public async Task InstallLinuxUpdates_keeps_the_skipped_packages_note_after_a_successful_fix_missing_retry()
    {
        // Linux-only integration path; ci.yml's unix-host job runs this test class on Linux.
        if (!OperatingSystem.IsLinux() || (!File.Exists("/usr/bin/apt-get") && !File.Exists("/bin/apt-get"))) return;

        var calls = new List<(string File, IReadOnlyList<string> Args, TimeSpan Timeout)>();
        var launcher = new RecordingLauncher((file, args, timeout) =>
        {
            calls.Add((file, args, timeout));
            if (args.Contains("upgrade") && args.Contains("--fix-missing"))
                return new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "0 upgraded, 0 newly installed, 0 to remove and 2 not upgraded.", "E: Failed to fetch package.deb 404 Not Found", false);
            if (args.Contains("upgrade"))
                return new RemotePCDiagnostics.Core.Osquery.ProcessResult(100, "", "E: Failed to fetch package.deb 404 Not Found", false);
            return new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "", "", false);
        });

        var service = new RemediationService(new SystemCommandRunner(launcher, isProcessElevated: () => true));
        var result = await service.ExecuteAsync(new AreaAction(RemediationKind.InstallLinuxUpdates, "Install updates"), CancellationToken.None);

        Assert.True(result.Success);
        Assert.Contains("were skipped", result.Message);
        var retry = Assert.Single(calls, call => call.Args.Contains("--fix-missing"));
        Assert.Equal("LC_ALL=C", retry.Args[0]);
    }

    [Fact]
    public async Task InstallLinuxUpdates_omits_the_skipped_packages_note_when_the_retry_installs_everything()
    {
        if (!OperatingSystem.IsLinux() || (!File.Exists("/usr/bin/apt-get") && !File.Exists("/bin/apt-get"))) return;

        var launcher = new RecordingLauncher((file, args, timeout) =>
            args.Contains("upgrade") && !args.Contains("--fix-missing")
                ? new RemotePCDiagnostics.Core.Osquery.ProcessResult(100, "", "E: Failed to fetch package.deb 404 Not Found", false)
                : new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "2 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.", "", false));
        var service = new RemediationService(new SystemCommandRunner(launcher, isProcessElevated: () => true));
        var result = await service.ExecuteAsync(new AreaAction(RemediationKind.InstallLinuxUpdates, "Install updates"), CancellationToken.None);

        Assert.True(result.Success);
        Assert.Contains("Installed 2 updates.", result.Message);
        Assert.DoesNotContain("were skipped", result.Message);
    }

    [Fact]
    public void LinuxSecurityAudit_fixes_cover_auto_updates_uefi_reboot_and_ssh_hardening()
    {
        Assert.Equal(RemediationKind.EnableLinuxAutoUpdates, RemotePCDiagnostics.Core.Security.SecurityAuditFixes.ForId("LNX-1002")?.Kind);
        Assert.Equal(RemediationKind.RebootToUefiSetup, RemotePCDiagnostics.Core.Security.SecurityAuditFixes.ForId("LNX-1005")?.Kind);
        Assert.Equal(RemediationKind.ApplyLinuxSshSetting, RemotePCDiagnostics.Core.Security.SecurityAuditFixes.ForId("LNX-4002")?.Kind);
        Assert.Equal(RemediationKind.ApplyLinuxSshSetting, RemotePCDiagnostics.Core.Security.SecurityAuditFixes.ForId("LNX-4003")?.Kind);
        Assert.Equal(RemediationKind.ApplyLinuxSshSetting, RemotePCDiagnostics.Core.Security.SecurityAuditFixes.ForId("LNX-4004")?.Kind);

        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("systemctl", ["reboot", "--firmware-setup"]));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("systemctl", ["enable", "--now", "dnf-automatic.timer"]));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("systemctl", ["reload-or-restart", "--", "ssh.service"]));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("systemctl", ["is-active", "--", "ssh.service"]));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("systemctl", ["is-active", "--", "sshd.service"]));
        Assert.False(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("systemctl", ["is-active", "ssh.service"]));
        Assert.False(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("systemctl", ["is-active", "--", "not a unit"]));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("env", ["LC_ALL=C", "apt-get", "update"]));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("apt-get", ["install", "-y", "unattended-upgrades"]));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("dnf", ["install", "-y", "dnf-automatic"]));

        var tmpRoot = Path.Combine(Path.GetTempPath(), "rpcd-ssh-fix-" + Guid.NewGuid().ToString("N"));
        try
        {
            var sshFix = RemotePCDiagnostics.Core.Security.LinuxSshFixes.Find("PermitRootLogin")!;
            Assert.True(RemotePCDiagnostics.Core.Security.LinuxSshFixes.Apply(sshFix, tmpRoot).Ok);
            var conf = File.ReadAllText(Path.Combine(tmpRoot, "etc", "ssh", "sshd_config.d", "00-rpcd-hardening.conf"));
            Assert.Contains("PermitRootLogin prohibit-password", conf);

            var aptConfPath = Path.Combine(tmpRoot, "etc", "apt", "apt.conf.d", "20auto-upgrades");
            Directory.CreateDirectory(Path.GetDirectoryName(aptConfPath)!);
            File.WriteAllText(aptConfPath, "// keep this comment\nAPT::Periodic::Unattended-Upgrade \"0\";\nAPT::Periodic::AutocleanInterval \"7\";\n");
            Assert.True(RemotePCDiagnostics.Core.Security.LinuxSshFixes.EnableAptAutoUpgrades(tmpRoot).Ok);
            var aptConf = File.ReadAllText(aptConfPath);
            Assert.Contains("// keep this comment", aptConf);
            Assert.Contains("APT::Periodic::AutocleanInterval \"7\";", aptConf);
            Assert.Contains("APT::Periodic::Update-Package-Lists \"1\";", aptConf);
            Assert.Contains("APT::Periodic::Unattended-Upgrade \"1\";", aptConf);
        }
        finally
        {
            try { Directory.Delete(tmpRoot, recursive: true); } catch { }
        }
    }

    private sealed class RecordingLauncher(
        Func<string, IReadOnlyList<string>, TimeSpan, RemotePCDiagnostics.Core.Osquery.ProcessResult> respond)
        : RemotePCDiagnostics.Core.Osquery.IProcessLauncher
    {
        public Task<RemotePCDiagnostics.Core.Osquery.ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken) =>
            Task.FromResult(respond(fileName, arguments, timeout));
    }

    private sealed class FakeLauncher(string stdout) : RemotePCDiagnostics.Core.Osquery.IProcessLauncher
    {
        public Task<RemotePCDiagnostics.Core.Osquery.ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken) =>
            Task.FromResult(new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, stdout, "", false));
    }

    [Fact]
    public void LinuxAudioStateSource_parses_pactl_and_alsa()
    {
        const string sinks = """
            Sink #1
                State: RUNNING
                Name: alsa_output.pci-0000_00_1f.3.analog-stereo
                Description: Built-in Audio Analog Stereo
                Mute: no
                Volume: front-left: 49152 /  75% / -7.50 dB
                Sample Specification: s16le 2ch 48000Hz
            """;
        var parsed = LinuxAudioStateSource.ParsePactlEndpoints(sinks, AudioFlow.Output, "alsa_output.pci-0000_00_1f.3.analog-stereo");
        var dev = Assert.Single(parsed);
        Assert.True(dev.IsDefault);
        Assert.Equal(0.75, dev.Volume);
        Assert.False(dev.Muted);

        var alsa = LinuxAudioStateSource.ParseAlsaCards([" 0 [PCH            ]: HDA-Intel - HDA Intel PCH"]);
        Assert.Single(alsa);
        Assert.Equal("plughw:0,0", alsa[0].Id);
    }

    [Fact]
    public void LinuxWebcamIo_discovers_v4l2_capture_devices_and_skips_metadata_nodes()
    {
        Write("/sys/class/video4linux/video0/name", "Integrated Webcam");
        Write("/sys/class/video4linux/video0/index", "0");
        Write("/sys/class/video4linux/video1/name", "Integrated Webcam");
        Write("/sys/class/video4linux/video1/index", "1");

        var devices = LinuxWebcamIo.DiscoverDevices(Files);
        var cam = Assert.Single(devices);
        Assert.Equal("/dev/video0", cam.Id);
        Assert.Equal("Integrated Webcam", cam.Name);
    }

    [Fact]
    public void LinuxWifiConnector_parses_nmcli_state_and_wlan_xml()
    {
        var state = LinuxWifiConnector.ParseDeviceShow("GENERAL.STATE:100 (connected)\nGENERAL.CONNECTION:HomeWiFi\n");
        Assert.NotNull(state);
        Assert.True(state!.IsConnected);
        Assert.Equal("HomeWiFi", state.Ssid);

        var (ssid, pwd) = LinuxWifiConnector.ParseWlanProfileXml(
            "<WLANProfile><SSIDConfig><SSID><name>TestNet</name></SSID></SSIDConfig><MSM><security><sharedKey><keyMaterial>secret123</keyMaterial></sharedKey></security></MSM></WLANProfile>");
        Assert.Equal("TestNet", ssid);
        Assert.Equal("secret123", pwd);
    }

    [Fact]
    public void LinuxDriveSelfTestCheck_parses_smartctl_json()
    {
        const string json = """
            {
              "smart_status": { "passed": true },
              "ata_smart_self_test_log": {
                "standard": {
                  "table": [
                    { "type": { "string": "Short offline" }, "status": { "string": "Completed without error", "passed": true }, "lifetime_hours": 1200 }
                  ]
                }
              }
            }
            """;
        var parsed = LinuxDriveSelfTestCheck.ParseSmartctlJson(json);
        Assert.True(parsed.HealthPassed);
        var entry = Assert.Single(parsed.Entries);
        Assert.False(entry.Failed);
        Assert.Equal(1200, entry.Hours);
    }

    [Fact]
    public void LinuxGpuDiscovery_and_VideoPlayback_and_Npu_parse_linux_sysfs()
    {
        Write("/sys/class/drm/card0/device/vendor", "0x1002");
        Write("/sys/class/drm/card0/device/device", "0x744c");
        Write("/sys/class/drm/card0/device/mem_info_vram_total", "8589934592");
        var gpus = LinuxGpuDiscovery.Discover(Files);
        var gpu = Assert.Single(gpus);
        Assert.Equal("AMD", gpu.Vendor);
        Assert.Equal(8589934592L, gpu.VramTotalBytes);

        var codecs = LinuxVideoPlaybackCheck.ParseVaapiCodecs("VAProfileH264High\nVAProfileHEVCMain\nVAProfileAV1Profile0\n");
        Assert.Equal(["H.264", "HEVC", "AV1"], codecs);

        Write("/sys/class/accel/accel0/device/vendor", "0x8086");
        Write("/sys/class/accel/accel0/device/device", "0x7d1d");
        var npus = LinuxNpuIo.DiscoverDevices(Files);
        var npu = Assert.Single(npus);
        Assert.Equal("Intel", npu.Vendor);
    }

    [Fact]
    public async Task LinuxDriveSelfTestCheck_warns_and_offers_install_fix_when_smartctl_missing()
    {
        Write("/sys/block/nvme0n1/device/model", "SAMSUNG MZVKW512");
        Write("/sys/block/nvme0n1/size", "1000215216");
        Write("/sys/block/nvme0n1/queue/rotational", "0");

        var check = new LinuxDriveSelfTestCheck(Files, commands: null);
        var result = await check.RefreshAsync(null);
        var report = Assert.IsType<AreaReport>(result.Payload);

        Assert.Equal(DiagnosticStatus.Warning, report.Status);
        Assert.NotNull(report.CouldNotRunReason);
        var card = Assert.Single(report.Cards);
        Assert.Equal(AreaLevel.Warning, card.Level);
        var action = Assert.Single(card.Actions!);
        Assert.Equal(RemediationKind.InstallLinuxTool, action.Kind);
        Assert.Equal("smartmontools", action.Target);

        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("apt-get", ["install", "-y", "smartmontools"]));
        Assert.False(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("apt-get", ["install", "-y", "evilpkg"]));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("smartctl", ["-i", "-H", "-l", "selftest", "-j", "/dev/nvme0n1"]));
        Assert.False(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("smartctl", ["-i", "-H", "-l", "selftest", "-j", "/etc/passwd"]));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("dd", ["if=/dev/nvme0n1", "of=/dev/null", "bs=1048576", "count=1", "skip=0"]));
        Assert.False(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("dd", ["if=/dev/zero", "of=/dev/nvme0n1", "bs=1048576", "count=1", "skip=0"]));
    }

    [Fact]
    public void LinuxGpuDeviceFactory_discovers_drm_adapters_and_rejects_software_renderers()
    {
        Write("/sys/class/drm/card0/device/vendor", "0x8086");
        Write("/sys/class/drm/card0/device/device", "0x1916");
        Write("/sys/class/drm/card0/device/subsystem_vendor", "0x103c");
        Write("/sys/class/drm/card0/device/subsystem_device", "0x80fd");
        Write("/sys/class/drm/card0/device/revision", "0x07");

        var adapters = LinuxGpuDeviceFactory.DiscoverAdapters(Files);
        var gpu = Assert.Single(adapters);
        Assert.Equal(0x8086u, gpu.VendorId);
        Assert.Contains("VEN_8086&DEV_1916", gpu.Id);
        Assert.False(gpu.IsSoftware);

        Assert.True(LinuxGpuDeviceFactory.IsSoftwareRenderer("llvmpipe (LLVM 19.1.0, 256 bits)"));
        Assert.True(LinuxGpuDeviceFactory.IsSoftwareRenderer("softpipe"));
        Assert.False(LinuxGpuDeviceFactory.IsSoftwareRenderer("Mesa Intel(R) HD Graphics 520 (SKL GT2)"));
        Assert.Equal(0x3098, LinuxGpuDeviceFactory.EglContextMajorVersion);
        Assert.Equal(0x30FB, LinuxGpuDeviceFactory.EglContextMinorVersion);
        Assert.Equal(1 << 18, LinuxGpuDeviceFactory.DefaultThreads);
    }

    [Fact]
    public void Linux_graphics_memory_uses_system_ram_for_an_intel_igpu_and_vram_for_a_discrete_gpu()
    {
        Write("/sys/class/drm/card0/device/vendor", "0x8086");
        Write("/sys/class/drm/card0/device/device", "0x5916");
        Write("/sys/class/drm/card1/device/vendor", "0x1002");
        Write("/sys/class/drm/card1/device/device", "0x744c");
        Write("/sys/class/drm/card1/device/mem_info_vram_total", "8589934592");
        Write("/proc/meminfo", "MemTotal:       16000000 kB\nMemAvailable:    8000000 kB\n");

        var adapters = LinuxGpuMemorySource.Discover(Files);
        Assert.Equal(2, adapters.Count);
        var intel = Assert.Single(adapters, a => a.VendorId == 0x8086);
        Assert.True(intel.Integrated);
        Assert.Equal(0, intel.DedicatedBytes);
        Assert.Equal(8000000L * 1024, intel.BudgetBytes);
        Assert.Contains("VEN_8086", intel.Id);
        Assert.Contains("0x7FEB352Du", LinuxGpuMemorySource.ComputeShaderSource);
        Assert.Contains("atomicAdd", LinuxGpuMemorySource.ComputeShaderSource);

        var amd = Assert.Single(adapters, a => a.VendorId == 0x1002);
        Assert.False(amd.Integrated);
        Assert.Equal(8589934592L, amd.DedicatedBytes);
        Assert.Equal(8589934592L, amd.BudgetBytes);

        Assert.Empty(LinuxGpuMemorySource.Discover(new LinuxSystemFiles(Path.Combine(_root, "empty"))));
    }

    [Fact]
    public void LinuxProgramsCheck_offers_install_updates_fix_when_updates_waiting()
    {
        var os = new Dictionary<string, string> { ["PRETTY_NAME"] = "Ubuntu 26.04.1 LTS" };
        var report = LinuxProgramsCheck.Build(
            os, "6.14.0", "apt",
            [new LinuxProgramsCheck.Update("bluez", "5.85-4ubuntu0.5", Security: false)],
            rebootRequired: false, [], null, 1500, 10, 0, DateTimeOffset.UtcNow);

        var card = report.Cards.Single(c => c.Id == "updates");
        var action = Assert.Single(card.Actions!);
        Assert.Equal(RemediationKind.InstallLinuxUpdates, action.Kind);
        Assert.Equal("Install updates", action.ButtonText);

        var upToDate = LinuxProgramsCheck.Build(os, "6.14.0", "apt", [], false, [], null, 1500, 10, 0, DateTimeOffset.UtcNow);
        Assert.Null(upToDate.Cards.Single(c => c.Id == "updates").Actions);

        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand(
            "apt-get", [.. RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.AptUpgradeArgs]));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand(
            "apt-get", [.. RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.AptUpgradeFixMissingArgs]));
        Assert.False(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("apt-get", ["-y", "--fix-missing", "upgrade"]));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("dnf", ["-y", "upgrade"]));

        Assert.True(RemediationService.IsAptFetchFailure(new RemotePCDiagnostics.Core.Osquery.ProcessResult(100, "",
            "E: Failed to fetch http://security.ubuntu.com/ubuntu/pool/main/libg/libgphoto2/x.deb  404  Not Found")));
        Assert.False(RemediationService.IsAptFetchFailure(new RemotePCDiagnostics.Core.Osquery.ProcessResult(100, "", "E: Could not get lock /var/lib/dpkg/lock-frontend")));
        Assert.False(RemediationService.IsAptFetchFailure(null));
        var firstAttempt = new RemotePCDiagnostics.Core.Osquery.ProcessResult(100, "", "E: Failed to fetch package.deb 404 Not Found");
        Assert.True(RemediationService.IsAptFetchFailure(firstAttempt));
        var installedAll = new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.", "");
        Assert.Equal("", RemediationService.AptRetryNote(true, installedAll));
        var skipped = new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "1 upgraded, 0 newly installed, 0 to remove and 2 not upgraded.", "");
        Assert.Contains("were skipped", RemediationService.AptRetryNote(true, skipped));
        var phasedOnly = new RemotePCDiagnostics.Core.Osquery.ProcessResult(0,
            "The following upgrades have been deferred due to phasing:\n  libegl-mesa0\n1 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.\n", "");
        Assert.Equal("", RemediationService.AptRetryNote(true, phasedOnly));
        Assert.Equal("", RemediationService.AptRetryNote(false, skipped));
        Assert.Contains("were skipped", RemediationService.AptRetryNote(true,
            new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "2 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.", "E: Failed to fetch package.deb 404 Not Found")));
    }

    [Fact]
    public void Sshd_reload_succeeds_when_the_service_is_absent_or_inactive_and_reports_a_running_reload_failure()
    {
        var write = new RemediationResult(true, "SSH setting applied.");
        var absentState = new RemotePCDiagnostics.Core.Osquery.ProcessResult(4, "inactive", "Unit ssh.service not found.");
        Assert.True(RemediationService.SshdServiceIsAbsentOrInactive(absentState));
        Assert.False(RemediationService.SshdServiceIsRunning(absentState));
        var absent = RemediationService.SshdReloadResult(write, sshdRunning: false, reload: null);
        Assert.True(absent.Success);
        Assert.Contains("SSH setting applied.", absent.Message);
        Assert.Contains("takes effect when the SSH service starts", absent.Message);

        var inactiveState = new RemotePCDiagnostics.Core.Osquery.ProcessResult(3, "inactive", "");
        Assert.True(RemediationService.SshdServiceIsAbsentOrInactive(inactiveState));
        var inactive = RemediationService.SshdReloadResult(write, sshdRunning: false, reload: inactiveState);
        Assert.True(inactive.Success);
        Assert.Contains("takes effect when the SSH service starts", inactive.Message);

        Assert.True(RemediationService.SshdServiceIsAbsentOrInactive(
            new RemotePCDiagnostics.Core.Osquery.ProcessResult(1, "", "System has not been booted with systemd as init system (PID 1). Can't operate.\nFailed to connect to bus: Host is down")));
        Assert.False(RemediationService.SshdServiceIsAbsentOrInactive(new RemotePCDiagnostics.Core.Osquery.ProcessResult(1, "", "Access denied")));
        Assert.False(RemediationService.SshdServiceIsRunning(new RemotePCDiagnostics.Core.Osquery.ProcessResult(1, "", "Access denied")));

        var active = new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "active\n", "");
        Assert.True(RemediationService.SshdServiceIsRunning(active));
        Assert.False(RemediationService.SshdServiceIsAbsentOrInactive(active));
        var failed = RemediationService.SshdReloadResult(write, sshdRunning: true,
            new RemotePCDiagnostics.Core.Osquery.ProcessResult(1, "", "Job for ssh.service failed because the control process exited with error code."));
        Assert.False(failed.Success);
        Assert.Contains("could not be reloaded", failed.Message);
        Assert.Contains("Job for ssh.service failed", failed.Message);

        var reloaded = RemediationService.SshdReloadResult(write, sshdRunning: true, new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "", ""));
        Assert.True(reloaded.Success);
        Assert.Equal("SSH setting applied.", reloaded.Message);
    }

    [Fact]
    public async Task Ssh_hardening_succeeds_when_sshd_is_absent_or_inactive_and_fails_when_a_running_sshd_will_not_reload()
    {
        if (!OperatingSystem.IsLinux()) return;

        var absent = await RunSshFix((file, args) => file == "systemctl"
            ? args is ["is-active", "--", _]
                ? new RemotePCDiagnostics.Core.Osquery.ProcessResult(4, "inactive", "Unit ssh.service not found.")
                : new RemotePCDiagnostics.Core.Osquery.ProcessResult(1, "", "reload should not run when sshd is absent")
            : ScriptedLauncher.Ok(""));
        Assert.True(absent.Result.Success);
        Assert.Contains("takes effect when the SSH service starts", absent.Result.Message);
        Assert.DoesNotContain(absent.Calls, c => c.Args.Contains("reload-or-restart"));

        var inactive = await RunSshFix((file, args) => file == "systemctl"
            ? args is ["is-active", "--", _]
                ? new RemotePCDiagnostics.Core.Osquery.ProcessResult(3, "inactive", "")
                : new RemotePCDiagnostics.Core.Osquery.ProcessResult(1, "", "reload should not run when sshd is inactive")
            : ScriptedLauncher.Ok(""));
        Assert.True(inactive.Result.Success);
        Assert.Contains("takes effect when the SSH service starts", inactive.Result.Message);
        Assert.DoesNotContain(inactive.Calls, c => c.Args.Contains("reload-or-restart"));

        var failed = await RunSshFix((file, args) =>
        {
            if (file == "systemctl" && args is ["is-active", "--", "ssh.service"])
                return new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "active", "");
            if (file == "systemctl" && args is ["is-active", "--", "sshd.service"])
                return new RemotePCDiagnostics.Core.Osquery.ProcessResult(4, "inactive", "Unit sshd.service not found.");
            if (file == "systemctl" && args.Contains("reload-or-restart"))
                return new RemotePCDiagnostics.Core.Osquery.ProcessResult(1, "", "Job for ssh.service failed because the control process exited with error code.");
            return ScriptedLauncher.Ok("");
        });
        Assert.False(failed.Result.Success);
        Assert.Contains("could not be reloaded", failed.Result.Message);
        Assert.Contains(failed.Calls, c => c.Args.Contains("reload-or-restart") && c.Args.Contains("ssh.service"));

        var reloaded = await RunSshFix((file, args) =>
        {
            if (file == "systemctl" && args is ["is-active", "--", "sshd.service"])
                return new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "active", "");
            if (file == "systemctl" && args is ["is-active", "--", "ssh.service"])
                return new RemotePCDiagnostics.Core.Osquery.ProcessResult(4, "unknown", "Unit ssh.service not found.");
            if (file == "systemctl")
                return new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "", "");
            return ScriptedLauncher.Ok("");
        });
        Assert.True(reloaded.Result.Success);
        Assert.Equal("Restricted SSH root login (PermitRootLogin prohibit-password).", reloaded.Result.Message);
        Assert.Contains(reloaded.Calls, c => c.Args.Contains("reload-or-restart") && c.Args.Contains("sshd.service"));
    }

    private static async Task<(RemediationResult Result, List<(string File, IReadOnlyList<string> Args)> Calls)> RunSshFix(
        Func<string, IReadOnlyList<string>, RemotePCDiagnostics.Core.Osquery.ProcessResult> respond)
    {
        var launcher = new ScriptedLauncher(respond);
        var runner = new SystemCommandRunner(launcher, isProcessElevated: () => true);
        var result = await new RemediationService(runner).ExecuteAsync(
            new AreaAction(RemediationKind.ApplyLinuxSshSetting, "Restrict root SSH login", "PermitRootLogin"), CancellationToken.None);
        return (result, launcher.Calls);
    }

    [Fact]
    public void Apt_held_back_updates_are_reported_not_offered_again()
    {
        const string apt2 = """
            Calculating upgrade...
            The following upgrades have been deferred due to phasing:
              libegl-mesa0 libgbm1
            The following packages have been kept back:
              foo:amd64
            The following packages will be upgraded:
              bar
            1 upgraded, 0 newly installed, 0 to remove and 3 not upgraded.
            """;
        const string apt3 = """
            Upgrading:
              bar baz
            Not upgrading yet due to phasing:
              libegl-mesa0 libgbm1
            Not upgrading:
              foo
            Summary:
              Upgrading: 2, Installing: 0, Removing: 0, Not Upgrading: 3
            """;
        foreach (var output in new[] { apt2, apt3 })
        {
            var held = AptOutput.Held(output);
            Assert.Equal(AptHold.Phased, held["libegl-mesa0"]);
            Assert.Equal(AptHold.Phased, held["libgbm1"]);
            Assert.Equal(AptHold.KeptBack, held["foo"]);
            Assert.False(held.ContainsKey("bar"));
        }
        Assert.Equal(1, AptOutput.Upgraded(apt2));
        Assert.Equal(2, AptOutput.Upgraded(apt3));
        Assert.Equal(3, AptOutput.NotUpgraded(apt2));
        Assert.Equal(3, AptOutput.NotUpgraded(apt3));
        Assert.Equal("", RemediationService.AptRetryNote(true, new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, apt3, "")));
        Assert.Equal("Installed 1 update. 2 updates are still in the distribution's gradual (phased) rollout and will install once released to this PC. 1 update was held back because installing would remove other packages (sudo apt full-upgrade).",
            RemediationService.AptUpgradeSummary(apt2));
        Assert.Equal("Everything is already up to date.", RemediationService.AptUpgradeSummary("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded."));

        var os = new Dictionary<string, string> { ["PRETTY_NAME"] = "Ubuntu 26.04.1 LTS" };
        var updates = LinuxProgramsCheck.MarkHeld(
            [new LinuxProgramsCheck.Update("libegl-mesa0", "26.2.4", Security: false), new LinuxProgramsCheck.Update("libgbm1", "26.2.4", Security: true)],
            AptOutput.Held(apt2));
        var report = LinuxProgramsCheck.Build(os, "7.0.0", "apt", updates, false, [], null, 1500, 0, 0, DateTimeOffset.UtcNow);
        var card = report.Cards.Single(c => c.Id == "updates");
        Assert.Null(card.Actions);
        Assert.Equal(AreaLevel.Ok, card.Level);
        Assert.Equal("2 updates held back", card.Headline);
        Assert.All(card.Rows, r => Assert.Equal("Phased rollout", r.Values[2]));
        Assert.Contains("2 updates held back", report.Summary);
    }

    [Fact]
    public async Task LinuxDiskScanSource_reads_disks_and_runs_surface_scan()
    {
        Write("/sys/block/nvme0n1/size", "1048576");
        Write("/sys/block/nvme0n1/queue/rotational", "0");
        Write("/sys/block/nvme0n1/queue/logical_block_size", "512");
        Write("/sys/block/nvme0n1/device/model", "Test NVMe SSD");
        Write("/sys/block/nvme0n1/nvme0n1p1/start", "2048");
        Write("/sys/block/nvme0n1/nvme0n1p1/size", "524288");

        var source = new LinuxDiskScanSource(Files, openOverride: _ => new FakeBlockDevice(4 * 1024 * 1024));
        var disks = await source.ReadDisksAsync(CancellationToken.None);
        Assert.NotNull(disks);
        var disk = Assert.Single(disks!);
        Assert.Equal(0, disk.Number);
        Assert.Equal("Test NVMe SSD", disk.Drive.Name);
        Assert.Contains("/dev/nvme0n1", disk.Instance.Details);

        var start = await source.SendAsync(new RemotePCDiagnostics.Core.Storage.DiskScanRequest(
            RemotePCDiagnostics.Core.Storage.DiskReadScanAction.Start, 0, RemotePCDiagnostics.Core.Storage.DiskScanMode.Quick), CancellationToken.None);
        Assert.NotNull(start.Status);
        var status = start.Status!;
        for (var i = 0; i < 100 && status.IsRunning; i++)
        {
            await Task.Delay(20);
            status = (await source.SendAsync(new RemotePCDiagnostics.Core.Storage.DiskScanRequest(
                RemotePCDiagnostics.Core.Storage.DiskReadScanAction.Status, 0), CancellationToken.None)).Status!;
        }
        Assert.Equal(RemotePCDiagnostics.Core.Storage.DiskScanStatus.Finished, status.State);
        Assert.Equal(0, status.Unreadable);
        Assert.True(status.Read > 0);

        // RecordingDiskScanSource wraps LinuxDiskScanSource in production DI — verify ReadDisksAsync forwards through it.
        var wrapped = new RemotePCDiagnostics.Core.Recording.RecordingDiskScanSource(source, new RemotePCDiagnostics.Core.Recording.CallRecorder());
        var wrappedDisks = await wrapped.ReadDisksAsync(CancellationToken.None);
        Assert.NotNull(wrappedDisks);
        Assert.Single(wrappedDisks!);

        // Verify Linux root-Agent allowlist accepts the read-only dd & smartctl self-test commands.
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("dd",
            ["if=/dev/nvme0n1", "of=/dev/null", "bs=1048576", "count=1", "skip=2097152", "iflag=skip_bytes"]));
        Assert.False(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("dd",
            ["if=/dev/zero", "of=/dev/nvme0n1", "bs=1048576", "count=1", "skip=0", "iflag=skip_bytes"]));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("smartctl",
            ["-i", "-H", "-c", "-l", "selftest", "-j", "/dev/nvme0n1"]));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("smartctl",
            ["-t", "short", "-j", "/dev/nvme0n1"]));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("smartctl",
            ["-X", "-j", "/dev/nvme0n1"]));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsAllowedLinuxToolPackage("ffmpeg"));
        Assert.True(RemotePCDiagnostics.Core.Session.AdminCommandAllowlist.IsLinuxAdminCommand("apt-get", ["install", "-y", "ffmpeg"]));
    }

    [Fact]
    public void LinuxDriveSelfTestSource_parses_ata_and_nvme_smartctl_states()
    {
        const string nvmeJson = """
            {
              "device": { "protocol": "NVMe" },
              "nvme_extended_self_test_time": 12,
              "nvme_self_test_log": {
                "current_self_test_operation": { "value": 1, "string": "Short device self-test in progress" },
                "current_self_test_completion_percent": 40,
                "table": [
                  {
                    "self_test_code": { "value": 1, "string": "Short" },
                    "self_test_result": { "value": 0, "string": "Completed without error" },
                    "power_on_hours": 150
                  }
                ]
              }
            }
            """;
        var nvme = LinuxDriveSelfTestSource.ParseSmartctlState(0, "Samsung 990 PRO", "NVMe", nvmeJson);
        Assert.Equal(RemotePCDiagnostics.Core.Storage.SelfTestProtocol.Nvme, nvme.Protocol);
        Assert.True(nvme.Supported);
        Assert.True(nvme.IsRunning);
        Assert.Equal(RemotePCDiagnostics.Core.Storage.SelfTestKind.Short, nvme.Running);
        Assert.Equal(40, nvme.PercentDone);
        Assert.Equal(12, nvme.ExtendedMinutes);
        var entry = Assert.Single(nvme.Log);
        Assert.Equal(RemotePCDiagnostics.Core.Storage.SelfTestOutcome.Passed, entry.Outcome);

        // Pre-decoded SelfTestDriveAnswer flows straight through SelfTestDecoder.Decode.
        var answer = new RemotePCDiagnostics.Core.Storage.SelfTestDriveAnswer { Disk = 0, Model = "Samsung 990 PRO", Bus = "NVMe", Protocol = "nvme", Decoded = nvme };
        Assert.Equal(nvme, RemotePCDiagnostics.Core.Storage.SelfTestDecoder.Decode(answer));
    }

    [Fact]
    public void LinuxVideoPlaybackSource_parses_vaapi_playerctl_and_proc_stat()
    {
        var formats = LinuxVideoPlaybackSource.ParseVaapiFormats("VAProfileH264High\nVAProfileHEVCMain\nVAProfileVP9Profile0\n");
        Assert.Equal(["H.264", "HEVC", "VP9"], formats);

        var sessions = LinuxVideoPlaybackSource.ParsePlayerctlSessions("firefox|Playing\nspotify|Paused\n");
        Assert.Equal(2, sessions.Count);
        Assert.True(sessions[0].Playing);
        Assert.Equal("firefox", sessions[0].AppId);
        Assert.False(sessions[1].Playing);

        Write("/proc/4321/comm", "firefox");
        Write("/proc/4321/stat", "4321 (firefox) S 1 4321 4321 0 -1 4194304 100 0 0 0 250 50 0 0 20 0 1 0 1000 0 0");
        var src = new LinuxVideoPlaybackSource(Files);
        var proc = Assert.Single(src.ReadProcesses());
        Assert.Equal((4321, "firefox", TimeSpan.FromSeconds(3.0)), (proc.ProcessId, proc.Name, proc.CpuTime));
    }

    [Fact]
    public void LinuxVideoPlaybackSource_probes_vaapi_on_the_render_device_and_reads_profiles_from_both_outputs()
    {
        Write("/dev/dri/renderD128", "render node");
        IReadOnlyList<string>? observedArgs = null;
        var launcher = new RecordingLauncher((file, args, _) =>
        {
            Assert.Equal("vainfo", Path.GetFileName(file));
            observedArgs = args;
            return new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "", "VAProfileH264High\n", false);
        });
        var source = new LinuxVideoPlaybackSource(Files, new SystemCommandRunner(launcher));

        Assert.Equal(["H.264"], source.ReadHardwareDecodeFormats());
        Assert.Equal(["--display", "drm", "--device", "/dev/dri/renderD128"], observedArgs);
    }

    [Fact]
    public void LinuxVideoPlaybackSource_uses_ffmpeg_decode_probe_when_vainfo_is_unavailable()
    {
        Write("/dev/dri/renderD128", "render node");
        var clipPath = Files.Path("/media/clip.mp4");
        Write("/media/clip.mp4", "video clip");
        var calls = new List<(string File, IReadOnlyList<string> Args)>();
        var launcher = new RecordingLauncher((file, args, _) =>
        {
            calls.Add((Path.GetFileName(file), args));
            return Path.GetFileName(file) == "vainfo"
                ? new RemotePCDiagnostics.Core.Osquery.ProcessResult(1, "", "vainfo unavailable", false)
                : new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "", "", false);
        });
        var source = new LinuxVideoPlaybackSource(Files, new SystemCommandRunner(launcher), clipPath);

        Assert.Equal(["H.264"], source.ReadHardwareDecodeFormats());
        var probe = Assert.Single(calls, call => call.File == "ffmpeg");
        Assert.Contains("-hwaccel", probe.Args);
        Assert.Contains("vaapi", probe.Args);
        Assert.Contains("/dev/dri/renderD128", probe.Args);
        Assert.Contains(clipPath, probe.Args);
    }

    private sealed class FakeBlockDevice(long sizeBytes) : RemotePCDiagnostics.Core.Storage.IDiskBlockDevice
    {
        public long SizeBytes => sizeBytes;
        public int SectorBytes => 512;
        public bool? IncursSeekPenalty => false;
        public IReadOnlyList<RemotePCDiagnostics.Core.Storage.DiskPartitionInfo> Partitions => [];
        public int Read(long offset, int length) => 0;
        public void Dispose() { }
    }

    private sealed class EmptyServiceProvider : IServiceProvider
    {
        public object? GetService(Type serviceType) => null;
    }
}
