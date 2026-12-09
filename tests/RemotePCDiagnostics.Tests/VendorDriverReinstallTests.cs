using System.Net;
using System.Text;
using System.Text.Json;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Drivers;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

public class VendorDriverReinstallTests
{
    private sealed class FakeHttpHandler(byte[] body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) });
    }

    private sealed class FakeVerifier(bool valid) : IBiosSignatureVerifier
    {
        public Task<bool> VerifyAuthenticodeAsync(string filePath, CancellationToken ct = default) => Task.FromResult(valid);
        public Task<bool> VerifyAuthenticodeAsync(string filePath, IReadOnlyCollection<string> allowedSignerOrganizations, CancellationToken ct = default) => Task.FromResult(valid);
        public Task<bool> VerifyCatalogMemberAsync(string catalogPath, string memberFilePath, IReadOnlyCollection<string> allowedSignerOrganizations, CancellationToken ct = default) => Task.FromResult(valid);
    }

    private sealed class ScriptedLauncher(Func<string, IReadOnlyList<string>, ProcessResult> fn) : IProcessLauncher
    {
        public List<(string FileName, IReadOnlyList<string> Args)> Calls { get; } = [];
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct)
        {
            Calls.Add((fileName, arguments));
            return Task.FromResult(fn(fileName, arguments));
        }
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? onOutputLine) =>
            RunAsync(fileName, arguments, timeout, ct);
    }

    private sealed class ScriptedAgentBridge(Func<AdminPipeScript, ProcessResult> onScript) : IElevatedCommandBridge
    {
        public bool IsConnected => true;
        public List<AdminPipeScript> Scripts { get; } = [];
        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null) =>
            Task.FromResult<ProcessResult?>(new ProcessResult(0, "", ""));
        public Task<ProcessResult> RunAgentScriptAsync(AdminPipeScript script, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null)
        {
            Scripts.Add(script);
            return Task.FromResult(onScript(script));
        }
        public Task<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) => Task.FromResult<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?>(null);
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DriveHealth>?>(null);
    }

    [Fact]
    public void DeviceDriversModule_AttachesReinstallFromHpAction_ToCode43ProblemRow()
    {
        var problems = new[]
        {
            new ProblemDevice("Synaptics FS7605 Touch Fingerprint Sensor with PurePrint(TM)", "Biometric", @"USB\VID_06CB&PID_00F0\C339", 43, "Error"),
        };
        var hpPkg = new VendorDriverUpdate(
            "Synaptics Fingerprint Sensor Driver",
            "Driver - Keyboard, Mouse and Input Devices",
            "6.0.130.1110",
            "6.0.130.1110",
            new DateOnly(2024, 5, 8),
            "https://ftp.hp.com/pub/softpaq/sp154001-154500/sp154321.exe",
            PackageId: "sp154321");
        var scan = new VendorDriverScan("HP", Updates: [], Compared: 10, AllPackages: [hpPkg]);

        var report = DeviceDriversModule.WithPendingUpdates(DeviceDriversModule.Build(problems, []), null, scan);
        var problemsCard = report.Cards.First(c => c.Id == "problems");
        var actions = problemsCard.Rows[0].Actions!;
        Assert.Equal(2, actions.Count);
        Assert.Equal(RemediationKind.RestartDevice, actions[0].Kind);
        Assert.Equal(RemediationKind.ReinstallVendorDriver, actions[1].Kind);
        Assert.Equal("Reinstall from HP (sp154321)", actions[1].ButtonText);
        Assert.True(VendorDriverInstaller.TryParseTarget(actions[1].Target, out var vendor, out var pkgId, out var url, out var device));
        Assert.Equal(@"USB\VID_06CB&PID_00F0\C339", device);
        Assert.Equal("HP", vendor);
        Assert.Equal("sp154321", pkgId);
        Assert.Equal("https://ftp.hp.com/pub/softpaq/sp154001-154500/sp154321.exe", url);
    }

    [Fact]
    public void VendorDriverInstaller_RejectsUntrustedHostsNonExeAndBadPackageIds()
    {
        Assert.Null(VendorDriverInstaller.FormatTarget("HP", "sp154321", "https://evil.example.com/sp154321.exe"));
        Assert.Null(VendorDriverInstaller.FormatTarget("HP", "sp154321", "http://ftp.hp.com/pub/softpaq/sp154321.exe"));
        Assert.Null(VendorDriverInstaller.FormatTarget("HP", "sp154321", "https://ftp.hp.com/pub/softpaq/sp154321.zip"));
        Assert.Null(VendorDriverInstaller.FormatTarget("HP", "../sp154321", "https://ftp.hp.com/pub/softpaq/sp154321.exe"));
        Assert.Null(VendorDriverInstaller.FormatTarget("HP", "..", "https://ftp.hp.com/pub/softpaq/sp154321.exe"));
        Assert.Null(VendorDriverInstaller.FormatTarget("HP", "a..b", "https://ftp.hp.com/pub/softpaq/sp154321.exe"));
        Assert.Null(VendorDriverInstaller.FormatTarget("HP", "sp154321", "https://ftp.hp.com/pub/..%2f/sp154321.exe"));
        Assert.Null(VendorDriverInstaller.FormatTarget("HP", "sp154321", "https://ftp.hp.com/pub/@evil/sp154321.exe"));

        Assert.Null(AgentScripts.Plan(AgentScripts.Of(AgentScripts.InstallVendorDriver, "stage", "HP", "sp154321", "https://evil.example.com/a.exe"), null, out _));
        Assert.Null(AgentScripts.Plan(AgentScripts.Of(AgentScripts.InstallVendorDriver, "install", "HP", "sp154321", "not-a-sha256"), null, out _));
        Assert.NotNull(AgentScripts.Plan(AgentScripts.Of(AgentScripts.InstallVendorDriver, "stage", "HP", "sp154321", "https://ftp.hp.com/pub/softpaq/sp154321.exe"), null, out _));
    }

    [Fact]
    public void FindBestMatch_RejectsCrossMatchedNetDriversFirmwareAndUnrelatedPeripherals()
    {
        var wifiPkg = new VendorDriverUpdate(
            "Intel Wireless LAN Driver",
            "Driver - Network",
            "23.60.1.2",
            "23.60.1.2",
            new DateOnly(2025, 1, 10),
            "https://ftp.hp.com/pub/softpaq/sp155001-155500/sp155100.exe",
            PackageId: "sp155100");
        var firmwarePkg = new VendorDriverUpdate(
            "Realtek PCIe GbE Firmware Update",
            "Firmware",
            "1.0",
            "1.1",
            new DateOnly(2025, 2, 1),
            "https://ftp.hp.com/pub/softpaq/sp155001-155500/sp155200.exe",
            PackageId: "sp155200");
        var cameraPkg = new VendorDriverUpdate(
            "HP HD Camera Driver",
            "Driver - Camera",
            "10.0",
            "10.0",
            new DateOnly(2025, 2, 1),
            "https://ftp.hp.com/pub/softpaq/sp155001-155500/sp155300.exe",
            PackageId: "sp155300");
        var scan = new VendorDriverScan("HP", Updates: [], Compared: 3, AllPackages: [wifiPkg, firmwarePkg, cameraPkg]);

        // Wired Ethernet NIC must NOT match Intel Wi-Fi or a Firmware package.
        Assert.Null(VendorDriverInstaller.FindBestMatch(scan, "Realtek PCIe GbE Family Controller", "Net", @"PCI\VEN_10EC&DEV_8168\1"));
        // Third-party USB webcam must NOT match built-in HP HD Camera purely via the synthetic "camera" class hint.
        Assert.Null(VendorDriverInstaller.FindBestMatch(scan, "Logitech Brio 4K Stream Edition", "Camera", @"USB\VID_046D&PID_085E\1"));
        // Intel Wi-Fi adapter DOES match Intel Wireless LAN Driver.
        var wifiMatch = VendorDriverInstaller.FindBestMatch(scan, "Intel(R) Wi-Fi 6E AX211 160MHz", "Net", @"PCI\VEN_8086&DEV_51F1\1");
        Assert.NotNull(wifiMatch);
        Assert.Equal("sp155100", wifiMatch!.Value.Package.PackageId);
    }

    [Fact]
    public void FindBestMatch_PrefersHardwareIdMatchAndExcludesDellFirmware()
    {
        var dockFw = new VendorDriverUpdate(
            "Dell WD19 Dock Firmware Utility",
            "Firmware",
            "1.0",
            "2.0",
            null,
            "https://downloads.dell.com/FOLDER12345M/1/WD19FW.exe",
            PackageId: "WD19FW",
            HardwareIds: "VEN_10EC&DEV_8168");
        var ethDrv = new VendorDriverUpdate(
            "Realtek PCIe Ethernet Controller Driver",
            "Network",
            "10.60",
            "10.68",
            null,
            "https://downloads.dell.com/FOLDER12346M/1/RealtekEth.exe",
            PackageId: "R8168",
            HardwareIds: "VEN_10EC&DEV_8168");
        var scan = new VendorDriverScan("Dell", Updates: [ethDrv], Compared: 2, AllPackages: [dockFw, ethDrv]);

        var match = VendorDriverInstaller.FindBestMatch(scan, "Unknown Ethernet Adapter", "Net", @"PCI\VEN_10EC&DEV_8168&SUBSYS_0A1B1028\1");
        Assert.NotNull(match);
        Assert.Equal("R8168", match!.Value.Package.PackageId);
        Assert.True(match.Value.IsNewer);
    }

    [Fact]
    public void FindBestMatch_MatchesGenericHpFingerprintPackageForSynapticsBiometricDevice()
    {
        var fingerprintPkg = new VendorDriverUpdate(
            "HP Universal WBF Fingerprint Driver",
            "Driver - Keyboard, Mouse and Input Devices",
            "6.0.130.1110",
            "6.0.130.1110",
            new DateOnly(2024, 6, 25),
            "https://ftp.hp.com/pub/softpaq/sp153001-153500/sp153464.exe",
            PackageId: "sp153464");
        var sensorHubPkg = new VendorDriverUpdate(
            "Intel Sensor Hub Components Driver",
            "Driver - Chipset",
            "3.1.0.4599",
            "3.1.0.4599",
            new DateOnly(2025, 12, 8),
            "https://ftp.hp.com/pub/softpaq/sp167001-167500/sp167164.exe",
            PackageId: "sp167164");
        var scan = new VendorDriverScan("HP", Updates: [], Compared: 20, AllPackages: [sensorHubPkg, fingerprintPkg]);

        var match = VendorDriverInstaller.FindBestMatch(
            scan,
            "Synaptics FS7605 Touch Fingerprint Sensor with PurePrint(TM)",
            "Biometric",
            @"USB\VID_06CB&PID_00F0\C339B5BD8711");
        Assert.NotNull(match);
        Assert.Equal("sp153464", match!.Value.Package.PackageId);
        Assert.False(match.Value.IsNewer);
    }

    [Fact]
    public async Task StageAndInstallStaged_VerifiesSignatureAndHash_RunsSilentArgs_AndCleansUp()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-drv-stage-");
        try
        {
            var fakeBytes = Encoding.UTF8.GetBytes("fake-hp-softpaq-payload");
            using var http = new HttpClient(new FakeHttpHandler(fakeBytes));

            // Bad signature is rejected and does not leave a staged file.
            var badSig = await VendorDriverInstaller.StageAsync("HP", "sp154321", "https://ftp.hp.com/pub/softpaq/sp154321.exe", ct, http, new FakeVerifier(false), dir.FullName);
            Assert.NotEqual(0, badSig.ExitCode);
            Assert.False(File.Exists(VendorDriverInstaller.StagedFilePath("HP", "sp154321", dir.FullName)));

            // Valid signature stages file and returns SHA-256.
            var staged = await VendorDriverInstaller.StageAsync("HP", "sp154321", "https://ftp.hp.com/pub/softpaq/sp154321.exe", ct, http, new FakeVerifier(true), dir.FullName);
            Assert.Equal(0, staged.ExitCode);
            using var doc = JsonDocument.Parse(staged.StdOut);
            var sha = doc.RootElement.GetProperty("sha256").GetString()!;
            Assert.Equal(64, sha.Length);

            // Install runs with HP silent arg "-s", maps 3010 to rebootRequired=true, and deletes the staged file.
            var launcher = new ScriptedLauncher((_, _) => new ProcessResult(3010, "", ""));
            var installed = await VendorDriverInstaller.InstallStagedAsync("HP", "sp154321", sha, ct, new FakeVerifier(true), launcher, dir.FullName);
            Assert.Equal(0, installed.ExitCode);
            Assert.Equal(["-s"], Assert.Single(launcher.Calls).Args);
            Assert.False(File.Exists(VendorDriverInstaller.StagedFilePath("HP", "sp154321", dir.FullName)));
            using var instDoc = JsonDocument.Parse(installed.StdOut);
            Assert.True(instDoc.RootElement.GetProperty("rebootRequired").GetBoolean());
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    [Fact]
    public async Task InstallStaged_RejectsHashMismatchBadSigAndHandlesDellRebootCodeAndFailure()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-drv-install-");
        try
        {
            var fakeBytes = Encoding.UTF8.GetBytes("fake-dell-dup-payload");
            using var http = new HttpClient(new FakeHttpHandler(fakeBytes));

            // 1. Hash mismatch aborts before running installer and cleans up staged file.
            var staged1 = await VendorDriverInstaller.StageAsync("Dell", "R8168", "https://downloads.dell.com/FOLDER1/R8168.exe", ct, http, new FakeVerifier(true), dir.FullName);
            Assert.Equal(0, staged1.ExitCode);
            var badHashLauncher = new ScriptedLauncher((_, _) => new ProcessResult(0, "", ""));
            var badHash = await VendorDriverInstaller.InstallStagedAsync("Dell", "R8168", new string('0', 64), ct, new FakeVerifier(true), badHashLauncher, dir.FullName);
            Assert.NotEqual(0, badHash.ExitCode);
            Assert.Empty(badHashLauncher.Calls);
            Assert.False(File.Exists(VendorDriverInstaller.StagedFilePath("Dell", "R8168", dir.FullName)));

            // 2. Phase-2 signature failure aborts before running installer.
            var staged2 = await VendorDriverInstaller.StageAsync("Dell", "R8168", "https://downloads.dell.com/FOLDER1/R8168.exe", ct, http, new FakeVerifier(true), dir.FullName);
            var sha = JsonDocument.Parse(staged2.StdOut).RootElement.GetProperty("sha256").GetString()!;
            var badSigLauncher = new ScriptedLauncher((_, _) => new ProcessResult(0, "", ""));
            var badSig = await VendorDriverInstaller.InstallStagedAsync("Dell", "R8168", sha, ct, new FakeVerifier(false), badSigLauncher, dir.FullName);
            Assert.NotEqual(0, badSig.ExitCode);
            Assert.Empty(badSigLauncher.Calls);

            // 3. Dell exit code 2 maps to success + rebootRequired=true with /s /f (so a same-version reinstall is allowed).
            var staged3 = await VendorDriverInstaller.StageAsync("Dell", "R8168", "https://downloads.dell.com/FOLDER1/R8168.exe", ct, http, new FakeVerifier(true), dir.FullName);
            var sha3 = JsonDocument.Parse(staged3.StdOut).RootElement.GetProperty("sha256").GetString()!;
            var dellLauncher = new ScriptedLauncher((_, _) => new ProcessResult(2, "", ""));
            var dellRes = await VendorDriverInstaller.InstallStagedAsync("Dell", "R8168", sha3, ct, new FakeVerifier(true), dellLauncher, dir.FullName);
            Assert.Equal(0, dellRes.ExitCode);
            Assert.Equal(["/s", "/f"], Assert.Single(dellLauncher.Calls).Args);
            Assert.True(JsonDocument.Parse(dellRes.StdOut).RootElement.GetProperty("rebootRequired").GetBoolean());

            // 4. Non-zero failure exit code returns failure.
            var staged4 = await VendorDriverInstaller.StageAsync("Dell", "R8168", "https://downloads.dell.com/FOLDER1/R8168.exe", ct, http, new FakeVerifier(true), dir.FullName);
            var sha4 = JsonDocument.Parse(staged4.StdOut).RootElement.GetProperty("sha256").GetString()!;
            var failLauncher = new ScriptedLauncher((_, _) => new ProcessResult(1603, "", "Fatal error"));
            var failRes = await VendorDriverInstaller.InstallStagedAsync("Dell", "R8168", sha4, ct, new FakeVerifier(true), failLauncher, dir.FullName);
            Assert.NotEqual(0, failRes.ExitCode);
            Assert.Contains("1603", failRes.StdErr);
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    [Fact]
    public async Task InstallStaged_Lenovo_ExtractsAndInstallsInfViaPnpUtil_OrFailsWhenNoInfUnpacked()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-drv-lenovo-");
        try
        {
            var fakeBytes = Encoding.UTF8.GetBytes("fake-lenovo-sfx-payload");
            using var http = new HttpClient(new FakeHttpHandler(fakeBytes));

            // Case A: SFX extracts an .inf file -> pnputil /add-driver ...\*.inf /subdirs /install runs and succeeds.
            var staged = await VendorDriverInstaller.StageAsync("Lenovo", "n3xwl12w", "https://download.lenovo.com/pccbbs/mobiles/n3xwl12w.exe", ct, http, new FakeVerifier(true), dir.FullName);
            Assert.Equal(0, staged.ExitCode);
            var sha = JsonDocument.Parse(staged.StdOut).RootElement.GetProperty("sha256").GetString()!;

            var launcher = new ScriptedLauncher((file, args) =>
            {
                if (!file.Equals("pnputil.exe", StringComparison.OrdinalIgnoreCase))
                {
                    var dirArg = args.First(a => a.StartsWith("/DIR=", StringComparison.OrdinalIgnoreCase))["/DIR=".Length..];
                    File.WriteAllText(Path.Combine(dirArg, "netwtw6e.inf"), "[Version]");
                    return new ProcessResult(0, "", "");
                }
                return new ProcessResult(3010, "", "");
            });

            var res = await VendorDriverInstaller.InstallStagedAsync("Lenovo", "n3xwl12w", sha, ct, new FakeVerifier(true), launcher, dir.FullName);
            Assert.Equal(0, res.ExitCode);
            Assert.Equal(2, launcher.Calls.Count);
            Assert.Contains("/EXTRACT=YES", launcher.Calls[0].Args);
            Assert.Equal("pnputil.exe", launcher.Calls[1].FileName);
            Assert.Contains("/add-driver", launcher.Calls[1].Args);
            Assert.Contains("/subdirs", launcher.Calls[1].Args);
            Assert.Contains("/install", launcher.Calls[1].Args);
            Assert.True(JsonDocument.Parse(res.StdOut).RootElement.GetProperty("rebootRequired").GetBoolean());
            Assert.Empty(Directory.GetDirectories(dir.FullName));

            // Case B: SFX extracts no .inf files -> fails cleanly instead of falsely reporting success.
            var staged2 = await VendorDriverInstaller.StageAsync("Lenovo", "n3xwl12w", "https://download.lenovo.com/pccbbs/mobiles/n3xwl12w.exe", ct, http, new FakeVerifier(true), dir.FullName);
            var sha2 = JsonDocument.Parse(staged2.StdOut).RootElement.GetProperty("sha256").GetString()!;
            var noInfLauncher = new ScriptedLauncher((_, _) => new ProcessResult(0, "", ""));
            var noInfRes = await VendorDriverInstaller.InstallStagedAsync("Lenovo", "n3xwl12w", sha2, ct, new FakeVerifier(true), noInfLauncher, dir.FullName);
            Assert.NotEqual(0, noInfRes.ExitCode);
            Assert.Single(noInfLauncher.Calls);
            Assert.Contains(".inf", noInfRes.StdErr, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    [Fact]
    public async Task StageAsync_RejectsSymlinkTargetAndSweepsStaleFiles()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-drv-sec-");
        try
        {
            var staleFile = Path.Combine(dir.FullName, "hp-sp000001.exe");
            File.WriteAllText(staleFile, "stale");
            File.SetLastWriteTimeUtc(staleFile, DateTime.UtcNow.AddDays(-2));

            var decoy = Path.Combine(dir.FullName, "decoy.exe");
            File.WriteAllText(decoy, "decoy");
            var linkPath = VendorDriverInstaller.StagedFilePath("HP", "sp999999", dir.FullName);
            var symlinkCreated = false;
            try
            {
                File.CreateSymbolicLink(linkPath, decoy);
                symlinkCreated = true;
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }

            using var http = new HttpClient(new FakeHttpHandler(Encoding.UTF8.GetBytes("payload")));
            if (symlinkCreated)
            {
                var rejected = await VendorDriverInstaller.StageAsync("HP", "sp999999", "https://ftp.hp.com/pub/softpaq/sp999999.exe", ct, http, new FakeVerifier(true), dir.FullName);
                Assert.NotEqual(0, rejected.ExitCode);
                Assert.Contains("symbolic link", rejected.StdErr, StringComparison.OrdinalIgnoreCase);
            }

            // Stale file (> 24h) is swept during staging.
            var ok = await VendorDriverInstaller.StageAsync("HP", "sp154322", "https://ftp.hp.com/pub/softpaq/sp154322.exe", ct, http, new FakeVerifier(true), dir.FullName);
            Assert.Equal(0, ok.ExitCode);
            Assert.False(File.Exists(staleFile));
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    [Fact]
    public async Task RemediationService_ReinstallVendorDriver_ReportsStepByStepProgress()
    {
        var ct = TestContext.Current.CancellationToken;
        var fakeSha = new string('a', 64);
        var bridge = new ScriptedAgentBridge(script => script.Args![0] switch
        {
            "stage" => new ProcessResult(0, JsonSerializer.Serialize(new { vendor = "HP", packageId = "sp154321", stagedBytes = 12_582_912L, sha256 = fakeSha }), ""),
            "install" => new ProcessResult(0, JsonSerializer.Serialize(new { vendor = "HP", packageId = "sp154321", exitCode = 3010, rebootRequired = true }), ""),
            _ => new ProcessResult(1, "", "unexpected"),
        });
        var runner = new SystemCommandRunner(new ScriptedLauncher((_, _) => new ProcessResult(0, "", "")), elevatedBridge: bridge, isProcessElevated: () => false, scripted: false);
        var service = new RemediationService(runner);

        var progressMessages = new List<string>();
        var target = VendorDriverInstaller.FormatTarget("HP", "sp154321", "https://ftp.hp.com/pub/softpaq/sp154321.exe")!;
        var action = new AreaAction(RemediationKind.ReinstallVendorDriver, "Reinstall from HP (sp154321)", target, "Synaptics Fingerprint Sensor Driver (sp154321)");
        var updateAction = new AreaAction(RemediationKind.ReinstallVendorDriver, "Update from HP (sp154321)", target, "Synaptics Fingerprint Sensor Driver (sp154321)");

        var plan = service.Plan(action);
        Assert.True(plan.Allowed);
        Assert.Contains("reinstall", plan.Title, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("sp154321", plan.WhatItIs);

        var updatePlan = service.Plan(updateAction);
        Assert.True(updatePlan.Allowed);
        Assert.Contains("update", updatePlan.Title, StringComparison.OrdinalIgnoreCase);

        service.RepairProgress = new SyncProgress(progressMessages.Add);
        var result = await service.ExecuteAsync(action, ct);
        Assert.True(result.Success);
        Assert.True(result.RestartNeeded);
        Assert.Equal(1, result.UpdatesInstalled);
        Assert.Equal(2, bridge.Scripts.Count);
        Assert.Equal("stage", bridge.Scripts[0].Args![0]);
        Assert.Equal("install", bridge.Scripts[1].Args![0]);
        Assert.Contains(progressMessages, m => m.Contains("Downloading & verifying", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(progressMessages, m => m.Contains("Verified HP signature", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(progressMessages, m => m.Contains("Rescanning hardware", StringComparison.OrdinalIgnoreCase));
    }

    private sealed class FakeForcer(IReadOnlyList<string> hardwareIds, int result, int? problemCode = 0, bool? reboot = null) : IDeviceDriverForcer
    {
        public List<(string HardwareId, string Inf)> Calls { get; } = [];
        public int? ProblemCode(string deviceInstanceId) => problemCode;
        public IReadOnlyList<string> HardwareIds(string deviceInstanceId) => hardwareIds;
        public int ForceInstall(string hardwareId, string infPath, out bool rebootRequired)
        {
            Calls.Add((hardwareId, infPath));
            rebootRequired = reboot ?? result == 0;
            return result;
        }
    }

    private const string WifiDevice = @"PCI\VEN_8086&DEV_2723&SUBSYS_00848086&REV_1A\3&11583659&0&A3";
    private const string LenovoUrl = "https://download.lenovo.com/pccbbs/mobiles/n3xwl12w.exe";

    [Fact]
    public void Target_CarriesTheDeviceInstanceId_AndRejectsUnsafeOnes()
    {
        var target = VendorDriverInstaller.FormatTarget("Lenovo", "n3xwl12w", LenovoUrl, WifiDevice)!;
        Assert.True(VendorDriverInstaller.TryParseTarget(target, out var vendor, out var pkg, out var url, out var device));
        Assert.Equal(("Lenovo", "n3xwl12w", LenovoUrl, WifiDevice), (vendor, pkg, url, device));

        // Old three-part targets still parse, with no device.
        Assert.True(VendorDriverInstaller.TryParseTarget($"Lenovo|n3xwl12w|{LenovoUrl}", out _, out _, out _, out var none));
        Assert.Null(none);

        Assert.Null(VendorDriverInstaller.FormatTarget("Lenovo", "n3xwl12w", LenovoUrl, "PCI\\VEN_1\"&calc"));
        Assert.Null(VendorDriverInstaller.FormatTarget("Lenovo", "n3xwl12w", LenovoUrl, "PCI\\%TEMP%"));
        Assert.Null(VendorDriverInstaller.FormatTarget("Lenovo", "n3xwl12w", LenovoUrl, new string('A', 201)));
        Assert.False(VendorDriverInstaller.TryParseTarget($"Lenovo|n3xwl12w|bad\"id|{LenovoUrl}", out _, out _, out _, out _));

        var sha = new string('a', 64);
        Assert.NotNull(AgentScripts.Plan(AgentScripts.Of(AgentScripts.InstallVendorDriver, "install", "Lenovo", "n3xwl12w", sha, WifiDevice), null, out _));
        Assert.Null(AgentScripts.Plan(AgentScripts.Of(AgentScripts.InstallVendorDriver, "install", "Lenovo", "n3xwl12w", sha, "bad|id"), null, out _));
        Assert.Null(AgentScripts.Plan(AgentScripts.Of(AgentScripts.InstallVendorDriver, "stage", "Lenovo", "n3xwl12w", LenovoUrl, WifiDevice), null, out _));
    }

    [Fact]
    public void InfListsHardwareId_MatchesWholeIdsInUtf8AndUtf16Infs()
    {
        var dir = Directory.CreateTempSubdirectory("rpcd-inf-");
        try
        {
            var utf16 = Path.Combine(dir.FullName, "netwtw.inf");
            File.WriteAllText(utf16, "[Intel.NTamd64]\r\n%NIC% = Install, PCI\\VEN_8086&DEV_2723&SUBSYS_00848086\r\n", Encoding.Unicode);
            var utf8 = Path.Combine(dir.FullName, "other.inf");
            File.WriteAllText(utf8, "%NIC% = Install, PCI\\VEN_8086&DEV_27231\r\n");

            Assert.True(VendorDriverInstaller.InfListsHardwareId(utf16, "PCI\\VEN_8086&DEV_2723&SUBSYS_00848086"));
            Assert.False(VendorDriverInstaller.InfListsHardwareId(utf16, "PCI\\VEN_8086&DEV_2723&SUBSYS_00848086&REV_1A"));
            Assert.False(VendorDriverInstaller.InfListsHardwareId(utf16, "PCI\\VEN_8086&DEV_2723")); // only continues as &SUBSYS_
            Assert.False(VendorDriverInstaller.InfListsHardwareId(utf8, "PCI\\VEN_8086&DEV_2723"));
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    private static async Task<string> StageLenovoAsync(string dir, CancellationToken ct)
    {
        using var http = new HttpClient(new FakeHttpHandler(Encoding.UTF8.GetBytes("fake-lenovo-sfx-payload")));
        var staged = await VendorDriverInstaller.StageAsync("Lenovo", "n3xwl12w", LenovoUrl, ct, http, new FakeVerifier(true), dir);
        Assert.Equal(0, staged.ExitCode);
        return JsonDocument.Parse(staged.StdOut).RootElement.GetProperty("sha256").GetString()!;
    }

    private static ScriptedLauncher LenovoLauncher(int pnpAddExit) => new((file, args) =>
    {
        if (!file.Equals("pnputil.exe", StringComparison.OrdinalIgnoreCase))
        {
            var dirArg = args.First(a => a.StartsWith("/DIR=", StringComparison.OrdinalIgnoreCase))["/DIR=".Length..];
            Directory.CreateDirectory(Path.Combine(dirArg, "WLAN"));
            File.WriteAllText(Path.Combine(dirArg, "WLAN", "netwtw6e.inf"), "%NIC% = Install, PCI\\VEN_8086&DEV_2723&SUBSYS_00848086\r\n");
            File.WriteAllText(Path.Combine(dirArg, "unrelated.inf"), "%X% = Install, PCI\\VEN_10EC&DEV_8168\r\n");
            return new ProcessResult(0, "", "");
        }
        return new ProcessResult(args[0] == "/add-driver" ? pnpAddExit : 0, "", "");
    });

    [Fact]
    public async Task InstallStaged_Lenovo_ForceInstallsTheMatchingInfOnTheDevice()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-drv-force-");
        try
        {
            var sha = await StageLenovoAsync(dir.FullName, ct);
            var forcer = new FakeForcer([@"PCI\VEN_8086&DEV_2723&SUBSYS_00848086&REV_1A", @"PCI\VEN_8086&DEV_2723&SUBSYS_00848086"], result: 0);
            var launcher = LenovoLauncher(pnpAddExit: 0);

            var res = await VendorDriverInstaller.InstallStagedAsync("Lenovo", "n3xwl12w", sha, ct, new FakeVerifier(true), launcher, dir.FullName, WifiDevice, forcer);

            Assert.Equal(0, res.ExitCode);
            var call = Assert.Single(forcer.Calls);
            Assert.Equal(@"PCI\VEN_8086&DEV_2723&SUBSYS_00848086", call.HardwareId);
            Assert.Equal("netwtw6e.inf", Path.GetFileName(call.Inf));
            Assert.Single(launcher.Calls); // only the extractor; no pnputil
            var json = JsonDocument.Parse(res.StdOut).RootElement;
            Assert.Equal("forced", json.GetProperty("method").GetString());
            Assert.True(json.GetProperty("rebootRequired").GetBoolean());
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    [Fact]
    public async Task InstallStaged_Lenovo_WhenForceFailsAndPnpUtilUpdatesNothing_RemovesTheDeviceAndRescans()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-drv-remove-");
        try
        {
            var sha = await StageLenovoAsync(dir.FullName, ct);
            var forcer = new FakeForcer([@"PCI\VEN_8086&DEV_2723&SUBSYS_00848086"], result: 5);
            var launcher = LenovoLauncher(pnpAddExit: VendorDriverInstaller.PnpUtilNoDevicesUpdated);

            var res = await VendorDriverInstaller.InstallStagedAsync("Lenovo", "n3xwl12w", sha, ct, new FakeVerifier(true), launcher, dir.FullName, WifiDevice, forcer);

            Assert.Equal(0, res.ExitCode);
            Assert.Single(forcer.Calls);
            Assert.Equal(["/remove-device", WifiDevice], launcher.Calls[2].Args);
            Assert.Equal(["/scan-devices"], launcher.Calls[3].Args);
            Assert.Equal("reinstalledDevice", JsonDocument.Parse(res.StdOut).RootElement.GetProperty("method").GetString());

            // Without a device, "nothing updated" means the driver was already there: a success, not a failure.
            var sha2 = await StageLenovoAsync(dir.FullName, ct);
            var noDevice = LenovoLauncher(pnpAddExit: VendorDriverInstaller.PnpUtilNoDevicesUpdated);
            var res2 = await VendorDriverInstaller.InstallStagedAsync("Lenovo", "n3xwl12w", sha2, ct, new FakeVerifier(true), noDevice, dir.FullName, forcer: forcer);
            Assert.Equal(0, res2.ExitCode);
            Assert.Equal(2, noDevice.Calls.Count);
            Assert.Equal("alreadyInstalled", JsonDocument.Parse(res2.StdOut).RootElement.GetProperty("method").GetString());
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    private const string FingerprintDevice = @"USB\VID_06CB&PID_00F0\C339B5BD8711";
    private static readonly string[] FingerprintIds = [@"USB\VID_06CB&PID_00F0&REV_0000", @"USB\VID_06CB&PID_00F0"];

    private static async Task<string> StageHpAsync(string dir, CancellationToken ct)
    {
        using var http = new HttpClient(new FakeHttpHandler(Encoding.UTF8.GetBytes("fake-hp-softpaq-payload")));
        var staged = await VendorDriverInstaller.StageAsync("HP", "sp153464", "https://ftp.hp.com/pub/softpaq/sp153001-153500/sp153464.exe", ct, http, new FakeVerifier(true), dir);
        return JsonDocument.Parse(staged.StdOut).RootElement.GetProperty("sha256").GetString()!;
    }

    /// <summary>The SoftPaq: "-e -f&lt;dir&gt;" unpacks it (with the fingerprint INF when <paramref name="withInf"/>); "-s" runs HP's install.</summary>
    private static ScriptedLauncher HpLauncher(bool withInf = true, int installExit = 0) => new((_, args) =>
    {
        if (args.Contains("-e"))
        {
            var dirArg = args.Single(a => a.StartsWith("-f", StringComparison.Ordinal))[2..];
            Directory.CreateDirectory(Path.Combine(dirArg, "src", "driver", "x64", "SYNA"));
            File.WriteAllText(Path.Combine(dirArg, "src", "driver", "x64", "SYNA", withInf ? "synaWudfBioUsbUwpSvc.inf" : "readme.inf"),
                withInf ? "%FS7605% = Biometric_Install, USB\\VID_06CB&PID_00F0\r\n" : "nothing\r\n");
            return new ProcessResult(0, "", "");
        }
        return new ProcessResult(installExit, "", "");
    });

    [Fact]
    public async Task InstallStaged_Hp_ForADevice_ForceInstallsTheSoftPaqsOwnInf()
    {
        // IA8: the SoftPaq's pnputil /install found the device already on 6.0.130.1110 and updated nothing, yet the fix said it worked.
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-drv-hp-dev-");
        try
        {
            var sha = await StageHpAsync(dir.FullName, ct);
            var launcher = HpLauncher();
            var forcer = new FakeForcer(FingerprintIds, 0, problemCode: 0);

            var res = await VendorDriverInstaller.InstallStagedAsync("HP", "sp153464", sha, ct, new FakeVerifier(true), launcher, dir.FullName, FingerprintDevice, forcer, TimeSpan.Zero);

            Assert.Equal(0, res.ExitCode);
            Assert.Contains("-e", Assert.Single(launcher.Calls).Args); // unpacked only: no "-s" install, no pnputil, nothing from the driver store
            var call = Assert.Single(forcer.Calls);
            Assert.Equal(@"USB\VID_06CB&PID_00F0", call.HardwareId);
            Assert.Equal("synaWudfBioUsbUwpSvc.inf", Path.GetFileName(call.Inf));
            Assert.Equal("forced", JsonDocument.Parse(res.StdOut).RootElement.GetProperty("method").GetString());
            Assert.Empty(Directory.GetDirectories(dir.FullName, "hp-extract-*"));
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    [Fact]
    public async Task InstallStaged_Hp_ExportsAndPurgesSingleDeviceOemInf_SkipsSharedOrInbox_AndRollsBackOnForceFailure()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-drv-hp-purge-");
        try
        {
            Assert.True(VendorDriverInstaller.IsOemPublishedInf("oem101.inf"));
            Assert.True(VendorDriverInstaller.IsOemPublishedInf("OEM0.INF"));
            Assert.False(VendorDriverInstaller.IsOemPublishedInf("usb.inf"));
            Assert.False(VendorDriverInstaller.IsOemPublishedInf("oem.inf"));
            Assert.False(VendorDriverInstaller.IsOemPublishedInf("..\\oem101.inf"));

            static ScriptedLauncher HpExportLauncher(bool exportSucceeds = true) => new((file, args) =>
            {
                if (args.Contains("-e"))
                {
                    var f = args.First(a => a.StartsWith("-f", StringComparison.Ordinal))[2..];
                    var infDir = Path.Combine(f, "src", "driver", "x64", "SYNA");
                    Directory.CreateDirectory(infDir);
                    File.WriteAllText(Path.Combine(infDir, "synaWudfBioUsbUwpSvc.inf"), "%Desc%=Install, USB\\VID_06CB&PID_00F0\r\n");
                    return new ProcessResult(0, "", "");
                }
                if (file == "pnputil.exe" && args.Count >= 3 && args[0] == "/export-driver")
                {
                    if (!exportSucceeds) return new ProcessResult(1, "", "export failed");
                    Directory.CreateDirectory(args[2]);
                    File.WriteAllText(Path.Combine(args[2], "synaWudfBioUsbUwpSvc.inf"), "%Desc%=Install, USB\\VID_06CB&PID_00F0\r\n");
                    return new ProcessResult(0, "", "");
                }
                return new ProcessResult(0, "", "");
            });

            // 1. Single device uses oem101.inf: exports backup first, then purges, logs affected device, and force-installs.
            var sha = await StageHpAsync(dir.FullName, ct);
            var launcher = HpExportLauncher();
            var forcer = new OemInfForcer(FingerprintIds, "oem101.inf", [FingerprintDevice], forceExit: 0);

            var res = await VendorDriverInstaller.InstallStagedAsync("HP", "sp153464", sha, ct, new FakeVerifier(true), launcher, dir.FullName,
                FingerprintDevice, forcer, TimeSpan.Zero);

            Assert.Equal(0, res.ExitCode);
            Assert.Equal(3, launcher.Calls.Count);
            Assert.Equal("pnputil.exe", launcher.Calls[1].FileName);
            Assert.Equal("/export-driver", launcher.Calls[1].Args[0]);
            Assert.Equal("oem101.inf", launcher.Calls[1].Args[1]);
            Assert.Equal("pnputil.exe", launcher.Calls[2].FileName);
            Assert.Equal(["/delete-driver", "oem101.inf", "/uninstall", "/force"], launcher.Calls[2].Args);
            var doc = JsonDocument.Parse(res.StdOut).RootElement;
            Assert.Equal("forced", doc.GetProperty("method").GetString());
            Assert.Contains("purged oem101.inf", doc.GetProperty("forceDiagnostic").GetString());
            Assert.Contains(FingerprintDevice, doc.GetProperty("forceDiagnostic").GetString());

            // 2. Shared INF (2 devices use oem101.inf): skips export & purge so the other device is never touched.
            var shaShared = await StageHpAsync(dir.FullName, ct);
            var launcherShared = HpExportLauncher();
            var sharedForcer = new OemInfForcer(FingerprintIds, "oem101.inf", [FingerprintDevice, @"USB\VID_06CB&PID_00F0\OTHER"], forceExit: 0);
            var resShared = await VendorDriverInstaller.InstallStagedAsync("HP", "sp153464", shaShared, ct, new FakeVerifier(true), launcherShared, dir.FullName,
                FingerprintDevice, sharedForcer, TimeSpan.Zero);
            Assert.Equal(0, resShared.ExitCode);
            Assert.Single(launcherShared.Calls); // only extract; no /export-driver or /delete-driver
            Assert.Contains("shared by 2 devices", JsonDocument.Parse(resShared.StdOut).RootElement.GetProperty("forceDiagnostic").GetString());

            // 3. Force-install fails after purge: rolls back exported oem101.inf via pnputil /add-driver ... /install.
            var shaRollback = await StageHpAsync(dir.FullName, ct);
            var launcherRollback = HpExportLauncher();
            var failForcer = new OemInfForcer(FingerprintIds, "oem101.inf", [FingerprintDevice], forceExit: 5, problemCode: 43);
            var resRollback = await VendorDriverInstaller.InstallStagedAsync("HP", "sp153464", shaRollback, ct, new FakeVerifier(true), launcherRollback, dir.FullName,
                FingerprintDevice, failForcer, TimeSpan.Zero);
            Assert.Contains(launcherRollback.Calls, c => c.FileName == "pnputil.exe" && c.Args[0] == "/add-driver" && c.Args.Contains("/install"));
            Assert.Contains("Rolled back oem101.inf", resRollback.StdErr);

            // 4. Export fails: never deletes oem101.inf.
            var shaNoExport = await StageHpAsync(dir.FullName, ct);
            var launcherNoExport = HpExportLauncher(exportSucceeds: false);
            var noExportForcer = new OemInfForcer(FingerprintIds, "oem101.inf", [FingerprintDevice], forceExit: 0);
            var resNoExport = await VendorDriverInstaller.InstallStagedAsync("HP", "sp153464", shaNoExport, ct, new FakeVerifier(true), launcherNoExport, dir.FullName,
                FingerprintDevice, noExportForcer, TimeSpan.Zero);
            Assert.Equal(0, resNoExport.ExitCode);
            Assert.DoesNotContain(launcherNoExport.Calls, c => c.FileName == "pnputil.exe" && c.Args[0] == "/delete-driver");

            // 5. Inbox INF (not oem*.inf): never exported or deleted.
            var shaInbox = await StageHpAsync(dir.FullName, ct);
            var launcherInbox = HpExportLauncher();
            var inboxForcer = new OemInfForcer(FingerprintIds, "input.inf", [FingerprintDevice], forceExit: 0);
            var resInbox = await VendorDriverInstaller.InstallStagedAsync("HP", "sp153464", shaInbox, ct, new FakeVerifier(true), launcherInbox, dir.FullName,
                FingerprintDevice, inboxForcer, TimeSpan.Zero);
            Assert.Equal(0, resInbox.ExitCode);
            Assert.Single(launcherInbox.Calls);
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    private sealed class OemInfForcer(IReadOnlyList<string> hwids, string? currentInf, IReadOnlyList<string>? users, int forceExit, int? problemCode = 0) : IDeviceDriverForcer
    {
        public IReadOnlyList<string> HardwareIds(string deviceInstanceId) => hwids;
        public int ForceInstall(string hardwareId, string infPath, out bool rebootRequired) { rebootRequired = false; return forceExit; }
        public int? ProblemCode(string deviceInstanceId) => problemCode;
        public string? CurrentDriverInf(string deviceInstanceId) => currentInf;
        public IReadOnlyList<string>? DevicesUsingDriverInf(string publishedInf) => users;
    }

    [Fact]
    public async Task InstallStaged_Hp_ReportsADeviceThatStillFailsAndFallsBackToHpsInstallerWithoutAMatchingInf()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-drv-hp-43-");
        try
        {
            // Forced in, but the device still has Code 43: a failure, and only now blames the device/firmware.
            var sha = await StageHpAsync(dir.FullName, ct);
            var res = await VendorDriverInstaller.InstallStagedAsync("HP", "sp153464", sha, ct, new FakeVerifier(true), HpLauncher(), dir.FullName,
                FingerprintDevice, new FakeForcer(FingerprintIds, 0, problemCode: 43, reboot: false), TimeSpan.Zero);
            Assert.Equal(1, res.ExitCode);
            Assert.Contains("Code 43", res.StdErr);
            Assert.Contains("Restart Windows", res.StdErr);

            // No INF in the package fits the device: HP's own installer runs, and the failure says forced INF reinstall did not run (NOT hardware/firmware).
            var sha2 = await StageHpAsync(dir.FullName, ct);
            var noInf = HpLauncher(withInf: false);
            var forcer2 = new FakeForcer(FingerprintIds, 0, problemCode: 43);
            var res2 = await VendorDriverInstaller.InstallStagedAsync("HP", "sp153464", sha2, ct, new FakeVerifier(true), noInf, dir.FullName, FingerprintDevice, forcer2, TimeSpan.Zero);
            Assert.Equal(["-s"], noInf.Calls[1].Args);
            Assert.Empty(forcer2.Calls);
            Assert.Equal(1, res2.ExitCode);
            Assert.Contains("Code 43", res2.StdErr);
            Assert.Contains("Forced INF reinstall did not run", res2.StdErr);
            Assert.DoesNotContain("hardware, firmware", res2.StdErr);

            // A pending restart isn't judged: the device can't be expected to work before it.
            var sha3 = await StageHpAsync(dir.FullName, ct);
            var res3 = await VendorDriverInstaller.InstallStagedAsync("HP", "sp153464", sha3, ct, new FakeVerifier(true), HpLauncher(withInf: false, installExit: 3010), dir.FullName,
                FingerprintDevice, new FakeForcer(FingerprintIds, 0, problemCode: 43), TimeSpan.Zero);
            Assert.Equal(0, res3.ExitCode);
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    [Fact]
    public async Task InstallStaged_Hp_RetriesWithoutPdf_AndMatchesBomlessUtf16Inf_AndFallbackHardwareIds()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-drv-hp-retry-");
        try
        {
            var sha = await StageHpAsync(dir.FullName, ct);
            // Simulate a SoftPaq that rejects -pdf (exit 1, unpacks nothing) and succeeds on -s -e -f<dir> with a BOM-less UTF-16 LE INF.
            var launcher = new ScriptedLauncher((_, args) =>
            {
                if (args.Contains("-pdf"))
                    return new ProcessResult(1, "", "unknown switch -pdf");
                if (args.Contains("-e"))
                {
                    var f = args.First(a => a.StartsWith("-f", StringComparison.Ordinal))[2..];
                    var infDir = Path.Combine(f, "src", "driver", "x64", "SYNA");
                    Directory.CreateDirectory(infDir);
                    var infText = "[Models.NTamd64]\r\n; USB\\VID_0000&PID_0000\r\n%Desc%=Install, USB\\VID_06CB&PID_00F0\r\n";
                    File.WriteAllBytes(Path.Combine(infDir, "synaWudfBioUsbUwpSvc.inf"), System.Text.Encoding.Unicode.GetBytes(infText));
                    return new ProcessResult(1168, "", ""); // non-zero exit even though files unpacked
                }
                return new ProcessResult(0, "", "");
            });
            // Even when cfgmgr32 returns no hardware IDs, VendorDriverInstaller derives USB\VID_06CB&PID_00F0 from the device instance ID.
            var forcer = new FakeForcer([], 0, problemCode: 0);

            var res = await VendorDriverInstaller.InstallStagedAsync("HP", "sp153464", sha, ct, new FakeVerifier(true), launcher, dir.FullName,
                FingerprintDevice, forcer, TimeSpan.Zero);

            Assert.Equal(0, res.ExitCode);
            Assert.Equal(2, launcher.Calls.Count); // -pdf attempt + -s -e -f<dir> retry; never fell back to -s installer
            var call = Assert.Single(forcer.Calls);
            Assert.Equal(@"USB\VID_06CB&PID_00F0", call.HardwareId);
            Assert.Equal("synaWudfBioUsbUwpSvc.inf", Path.GetFileName(call.Inf));
            Assert.Equal("forced", JsonDocument.Parse(res.StdOut).RootElement.GetProperty("method").GetString());
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    [Fact]
    public void HardwareIdsForMatching_StripsRevAndDerivesFromDeviceInstanceId()
    {
        var ids = VendorDriverInstaller.HardwareIdsForMatching(
            @"USB\VID_06CB&PID_00F0\C339B5BD8711",
            new FakeForcer([@"USB\VID_06CB&PID_00F0&REV_0164"], 0));

        Assert.Equal([@"USB\VID_06CB&PID_00F0&REV_0164", @"USB\VID_06CB&PID_00F0"], ids);
    }

    [Fact]
    public async Task CheckDeviceWorksAsync_CatchesPostStartCode43AfterTransientHealthyStart()
    {
        // Right after UpdateDriverForPlugAndPlayDevices returns, a UMDF driver can briefly report DN_STARTED (0)
        // before failing post-start with Code 43 (CM_PROB_FAILED_POST_START).
        var ct = TestContext.Current.CancellationToken;
        var forcer = new SequenceForcer(0, 0, 43);
        var installed = new ProcessResult(0, JsonSerializer.Serialize(new { vendor = "HP", packageId = "sp153464", exitCode = 0, rebootRequired = false, method = "forced" }), "");

        var res = await VendorDriverInstaller.CheckDeviceWorksAsync(
            installed, "HP", "sp153464", FingerprintDevice, forcer,
            settle: TimeSpan.FromMilliseconds(150), ct, forcedInstall: true, forceReason: null,
            pollInterval: TimeSpan.FromMilliseconds(10));

        Assert.Equal(1, res.ExitCode);
        Assert.Contains("Code 43", res.StdErr);
        Assert.Contains("Restart Windows", res.StdErr);
    }

    [Fact]
    public async Task InstallStaged_Hp_PropagatesRebootRequiredFromPurge3010_AndCode14()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-drv-hp-reboot-");
        try
        {
            // 1. pnputil /delete-driver exits 3010 (reboot required): returns ExitCode=0 with rebootRequired=true even if device currently shows Code 43.
            var sha = await StageHpAsync(dir.FullName, ct);
            var launcher = new ScriptedLauncher((file, args) =>
            {
                if (args.Contains("-e"))
                {
                    var f = args.First(a => a.StartsWith("-f", StringComparison.Ordinal))[2..];
                    var infDir = Path.Combine(f, "src", "driver", "x64", "SYNA");
                    Directory.CreateDirectory(infDir);
                    File.WriteAllText(Path.Combine(infDir, "synaWudfBioUsbUwpSvc.inf"), "%Desc%=Install, USB\\VID_06CB&PID_00F0\r\n");
                    return new ProcessResult(0, "", "");
                }
                if (file == "pnputil.exe" && args.Count >= 3 && args[0] == "/export-driver")
                {
                    Directory.CreateDirectory(args[2]);
                    File.WriteAllText(Path.Combine(args[2], "synaWudfBioUsbUwpSvc.inf"), "%Desc%=Install, USB\\VID_06CB&PID_00F0\r\n");
                    return new ProcessResult(0, "", "");
                }
                if (file == "pnputil.exe" && args[0] == "/delete-driver")
                    return new ProcessResult(3010, "", "");
                return new ProcessResult(0, "", "");
            });
            var forcer = new OemInfForcer(FingerprintIds, "oem101.inf", [FingerprintDevice], forceExit: 0, problemCode: 43);

            var res = await VendorDriverInstaller.InstallStagedAsync("HP", "sp153464", sha, ct, new FakeVerifier(true), launcher, dir.FullName,
                FingerprintDevice, forcer, TimeSpan.Zero);

            Assert.Equal(0, res.ExitCode);
            Assert.True(JsonDocument.Parse(res.StdOut).RootElement.GetProperty("rebootRequired").GetBoolean());

            // 2. Device reports Code 14 (CM_PROB_NEED_RESTART): CheckDeviceWorksAsync returns ExitCode=0 with rebootRequired=true.
            var installed = new ProcessResult(0, JsonSerializer.Serialize(new { vendor = "HP", packageId = "sp153464", exitCode = 0, rebootRequired = false, method = "forced" }), "");
            var res14 = await VendorDriverInstaller.CheckDeviceWorksAsync(
                installed, "HP", "sp153464", FingerprintDevice, new SequenceForcer(14),
                settle: TimeSpan.FromMilliseconds(50), ct, forcedInstall: true, forceReason: null,
                pollInterval: TimeSpan.FromMilliseconds(10));
            Assert.Equal(0, res14.ExitCode);
            Assert.True(JsonDocument.Parse(res14.StdOut).RootElement.GetProperty("rebootRequired").GetBoolean());
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    private sealed class SequenceForcer(params int?[] problemCodes) : IDeviceDriverForcer
    {
        private int _index;
        public IReadOnlyList<string> HardwareIds(string deviceInstanceId) => [];
        public int ForceInstall(string hardwareId, string infPath, out bool rebootRequired) { rebootRequired = false; return 0; }
        public int? ProblemCode(string deviceInstanceId)
        {
            var i = Interlocked.Increment(ref _index) - 1;
            return problemCodes[Math.Min(i, problemCodes.Length - 1)];
        }
    }

    [Fact]
    public async Task RemediationService_PassesTheDeviceToTheAgentInstall()
    {
        var ct = TestContext.Current.CancellationToken;
        var bridge = new ScriptedAgentBridge(script => script.Args![0] switch
        {
            "stage" => new ProcessResult(0, JsonSerializer.Serialize(new { sha256 = new string('b', 64), stagedBytes = 10L }), ""),
            "install" => new ProcessResult(0, JsonSerializer.Serialize(new { rebootRequired = false, method = "forced" }), ""),
            _ => new ProcessResult(1, "", "unexpected"),
        });
        var runner = new SystemCommandRunner(new ScriptedLauncher((_, _) => new ProcessResult(0, "", "")), elevatedBridge: bridge, isProcessElevated: () => false, scripted: false);
        var service = new RemediationService(runner);
        var target = VendorDriverInstaller.FormatTarget("Lenovo", "n3xwl12w", LenovoUrl, WifiDevice)!;

        var result = await service.ExecuteAsync(new AreaAction(RemediationKind.ReinstallVendorDriver, "Reinstall from Lenovo (n3xwl12w)", target, "Intel Wi-Fi 6 AX200"), ct);

        Assert.True(result.Success);
        Assert.Equal(["install", "Lenovo", "n3xwl12w", new string('b', 64), WifiDevice], bridge.Scripts[1].Args);
    }

    [Fact]
    public void SetupApiSectionIndicatesReboot_Detects0xbc3And0xbc2AndIgnoresOlderSections()
    {
        const string devId = @"USB\VID_06CB&PID_00F0\C339B5BD8711";

        const string logWith0xbc3 = """
            >>>  [Device Install (UpdateDriverForPlugAndPlayDevices) - USB\VID_06CB&PID_00F0]
            >>>  Section start 2026/12/08 19:01:12.100
                 dvi: Force Installing Driver: synawudfbiousbuwpsvc.inf
                 dvi: Device Status: 0x01802400 [0x2b]
                 dvi: {Install Device - exit(0x00000bc3)} 19:01:14.200
            <<<  Section end 2026/12/08 19:01:14.250
            <<<  [Exit status: SUCCESS (REBOOT_REQUIRED)]
            """;
        Assert.True(VendorDriverInstaller.SetupApiSectionIndicatesReboot(logWith0xbc3, devId, "synawudfbiousbuwpsvc.inf"));

        const string logWith0xbc2AndFile = """
            >>>  [Device Install (UpdateDriverForPlugAndPlayDevices) - USB\VID_06CB&PID_00F0]
                 dvi: Flags: DI_NEEDREBOOT (0xbc2)
            <<<  Section end
            """;
        var tmp = Path.GetTempFileName();
        try
        {
            File.WriteAllText(tmp, logWith0xbc2AndFile);
            Assert.True(VendorDriverInstaller.ReadSetupApiRebootRequired(devId, "synawudfbiousbuwpsvc.inf", tmp));
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }

        // Older section had 0xbc3, latest section for same device succeeded cleanly with 0x00000000 -> false
        const string logLatestClean = """
            >>>  [Device Install (UpdateDriverForPlugAndPlayDevices) - USB\VID_06CB&PID_00F0]
                 dvi: {Install Device - exit(0x00000bc3)}
            <<<  Section end
            >>>  [Device Install (UpdateDriverForPlugAndPlayDevices) - USB\VID_06CB&PID_00F0]
                 dvi: {Install Device - exit(0x00000000)}
            <<<  Section end
            <<<  [Exit status: SUCCESS]
            """;
        Assert.False(VendorDriverInstaller.SetupApiSectionIndicatesReboot(logLatestClean, devId, "synawudfbiousbuwpsvc.inf"));
    }

    private sealed class SyncProgress(Action<string> report) : IProgress<string>
    {
        public void Report(string value) => report(value);
    }
}
