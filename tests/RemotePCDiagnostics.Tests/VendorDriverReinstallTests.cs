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
        Assert.True(VendorDriverInstaller.TryParseTarget(actions[1].Target, out var vendor, out var pkgId, out var url));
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

        Assert.Null(AgentScripts.Plan(AgentScripts.Of(AgentScripts.InstallVendorDriver, "stage", "HP", "sp154321", "https://evil.example.com/a.exe"), null, out _));
        Assert.Null(AgentScripts.Plan(AgentScripts.Of(AgentScripts.InstallVendorDriver, "install", "HP", "sp154321", "not-a-sha256"), null, out _));
        Assert.NotNull(AgentScripts.Plan(AgentScripts.Of(AgentScripts.InstallVendorDriver, "stage", "HP", "sp154321", "https://ftp.hp.com/pub/softpaq/sp154321.exe"), null, out _));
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

        var plan = service.Plan(action);
        Assert.True(plan.Allowed);
        Assert.Contains("sp154321", plan.WhatItIs);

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

    private sealed class SyncProgress(Action<string> report) : IProgress<string>
    {
        public void Report(string value) => report(value);
    }
}
