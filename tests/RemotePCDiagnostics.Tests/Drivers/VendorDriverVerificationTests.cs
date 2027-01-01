using System.Net;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using RemotePCDiagnostics.Commands;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Drivers;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests.Drivers;

/// <summary>
/// Acceptance tests for Section 4 (per-INF setupapi verification, honest outcomes, HP catalog hardware applicability,
/// bound-driver vs package version labelling, setupapi text search + forward paging, driver store listing,
/// per-SoftPaq audit records, and fix-result persistence across restarts).
/// </summary>
public sealed class VendorDriverVerificationTests
{
    private const string BluetoothAlreadyCurrentLog = """
        >>>  [Import Driver Package - C:\SWSetup\sp173984\src\Drivers\GFP\ibtusb.inf]
        >>>  Section start 2026/12/09 12:04:04.100
             sto:      Outcome         - Already Imported
             sto:      Driver INF      - ibtusb.inf (oem46.inf)
             sto:      Driver Version  - 07/02/2026,24.40.11.1
        <<<  Section end 2026/12/09 12:04:04.200
        <<<  [Exit status: SUCCESS]
        >>>  [Device Install (UpdateDriverForPlugAndPlayDevices) - USB\VID_8087&PID_0033\5&1234]
        >>>  Section start 2026/12/09 12:04:04.250
             dvi:      Driver INF      - ibtusb.inf (oem46.inf)
             dvi:      Device does not need an update.
             dvi:      No better matching drivers found
             dvi:      No devices were updated.
        <<<  Section end 2026/12/09 12:04:04.350
        <<<  [Exit status: FAILURE(0x00000103)]
        """;

    private const string IntelMePartialLog = """
        >>>  [Import Driver Package - C:\SWSetup\sp173746\MEI\win10\heci.inf]
        >>>  Section start 2026/12/09 12:04:48.100
             sto:      Outcome         - Already Imported
             sto:      Driver INF      - heci.inf (oem10.inf)
             sto:      Driver Version  - 01/13/2026,2603.9.4.0
             dvi:      Device PCI\VEN_8086&DEV_51E0\3&1: No better matching drivers found
             dvi:      No devices were updated.
        <<<  Section end 2026/12/09 12:04:48.200
        <<<  [Exit status: FAILURE(0x00000103)]
        >>>  [Import Driver Package - C:\SWSetup\sp173746\LMS\LMS.inf]
        >>>  Section start 2026/12/09 12:04:48.500
             sto:      Outcome         - Already Imported
             sto:      Driver INF      - LMS.inf (oem263.inf)
             sto:      Driver Version  - 01/13/2026,2613.9.7.0
             dvi:      No devices were updated.
        <<<  Section end 2026/12/09 12:04:48.600
        <<<  [Exit status: FAILURE(0x00000103)]
        >>>  [Device Install (UpdateDriverForPlugAndPlayDevices) - C:\SWSetup\sp173746\DAL\dal.inf]
        >>>  Section start 2026/12/09 12:04:49.000
             sto:      Driver INF      - dal.inf (oem81.inf)
             sto:      Driver Version  - 11/24/2025,1.46.2024.221
             dvi:      Switched from oem97.inf to oem81.inf
             dvi:      Installing best driver (oem81.inf)
             dvi:      Device Updated: true
             dvi:      {Configure Driver Package: exit(0x00000bc3)}
             dvi:      Restart required for any devices using this driver
        <<<  Section end 2026/12/09 12:04:49.400
        <<<  [Exit status: SUCCESS]
        """;

    private const string StagedNoDeviceLog = """
        >>>  [Import Driver Package - C:\SWSetup\sp154711\Alcor.inf]
        >>>  Section start 2026/12/09 12:03:10.000
             sto:      Outcome         - Imported
             sto:      Driver INF      - alcor.inf (oem210.inf)
             sto:      Driver Version  - 03/01/2025,1.9.17.2325
             dvi:      No devices were updated.
        <<<  Section end 2026/12/09 12:03:10.300
        <<<  [Exit status: FAILURE(0x00000103)]
        """;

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
    public async Task Acceptance1_Bluetooth_sp173984_AlreadyImported0x103_ReportsAlreadyCurrentNotInstalled()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-bt-verify-");
        var setupApiLog = Path.Combine(dir.FullName, "setupapi.dev.log");
        try
        {
            File.WriteAllText(setupApiLog, ">>>  [Earlier]\n<<<  [Exit status: SUCCESS]\n");
            using var http = new HttpClient(new FakeHttpHandler(Encoding.UTF8.GetBytes("fake-sp173984")));
            var staged = await VendorDriverInstaller.StageAsync("HP", "sp173984", "https://ftp.hp.com/pub/softpaq/sp173501-174000/sp173984.exe", ct, http, new FakeVerifier(true), dir.FullName);
            var sha = JsonDocument.Parse(staged.StdOut).RootElement.GetProperty("sha256").GetString()!;

            var launcher = new ScriptedLauncher((_, _) =>
            {
                File.AppendAllText(setupApiLog, BluetoothAlreadyCurrentLog + "\n");
                return new ProcessResult(0, "", "");
            });
            var installed = await VendorDriverInstaller.InstallStagedAsync("HP", "sp173984", sha, ct, new FakeVerifier(true), launcher, dir.FullName,
                setupApiLogPath: setupApiLog, readPendingRestartSignals: () => []);
            Assert.Equal(0, installed.ExitCode);
            using var doc = JsonDocument.Parse(installed.StdOut);
            Assert.Equal(VendorDriverOutcomes.AlreadyCurrent, doc.RootElement.GetProperty("outcome").GetString());
            Assert.False(doc.RootElement.GetProperty("rebootRequired").GetBoolean());

            // End-to-end through RemediationService: must NOT report success or "installed".
            var journal = new MemoryChangeJournal();
            var installLog = new VendorDriverInstallLog();
            var url = "https://ftp.hp.com/pub/softpaq/sp173501-174000/sp173984.exe";
            var pkg = new VendorDriverUpdate("Intel Bluetooth Driver", "Driver - Network", "24.40.11.1", "24.60.0.4", null, url,
                PackageId: "sp173984", PackageVersion: "24.60.0.4", BoundDriverInf: "oem46.inf", BoundDriverVersion: "24.40.11.1", HardwarePresent: true);
            var bridge = new ScriptedAgentBridge(script => script.Args![0] == "stage" ? staged : installed);
            var runner = new SystemCommandRunner(new ScriptedLauncher((_, _) => new ProcessResult(0, "", "")), elevatedBridge: bridge, isProcessElevated: () => false, scripted: false);
            var service = new RemediationService(runner, journal: journal, vendorInstalls: installLog,
                scanVendorDrivers: _ => Task.FromResult<VendorDriverScan?>(new VendorDriverScan("HP", [pkg], 20, AllPackages: [pkg])),
                readPendingRestartSignals: () => []);

            var res = await service.ExecuteAsync(new AreaAction(RemediationKind.ReinstallVendorDriver, "Install from HP",
                VendorDriverInstaller.FormatTarget("HP", "sp173984", url)!, "Intel Bluetooth Driver (sp173984)"), ct);

            Assert.False(res.Success);
            Assert.Equal(0, res.UpdatesInstalled);
            Assert.False(res.RestartNeeded);
            Assert.Contains("already_current", res.Message);
            Assert.DoesNotContain("Installed ", res.Message);
            Assert.Empty(journal.All);
            var audit = Assert.Single(installLog.Records);
            Assert.Equal(VendorDriverOutcomes.AlreadyCurrent, audit.Outcome);
            Assert.Equal("sp173984", audit.PackageId);
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    [Fact]
    public async Task Acceptance2_IntelMe_sp173746_DalUpdatedWith0xbc3AndHeciUnchanged_ReportsPartialWithNamedRebootComponent()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-me-verify-");
        var setupApiLog = Path.Combine(dir.FullName, "setupapi.dev.log");
        try
        {
            File.WriteAllText(setupApiLog, ">>>  [Earlier]\n<<<  [Exit status: SUCCESS]\n");
            using var http = new HttpClient(new FakeHttpHandler(Encoding.UTF8.GetBytes("fake-sp173746")));
            var staged = await VendorDriverInstaller.StageAsync("HP", "sp173746", "https://ftp.hp.com/pub/softpaq/sp173501-174000/sp173746.exe", ct, http, new FakeVerifier(true), dir.FullName);
            var sha = JsonDocument.Parse(staged.StdOut).RootElement.GetProperty("sha256").GetString()!;

            var launcher = new ScriptedLauncher((_, _) =>
            {
                File.AppendAllText(setupApiLog, IntelMePartialLog + "\n");
                return new ProcessResult(0, "", "");
            });
            var installed = await VendorDriverInstaller.InstallStagedAsync("HP", "sp173746", sha, ct, new FakeVerifier(true), launcher, dir.FullName,
                setupApiLogPath: setupApiLog, readPendingRestartSignals: () => []);
            Assert.Equal(0, installed.ExitCode);
            using var doc = JsonDocument.Parse(installed.StdOut);
            Assert.Equal(VendorDriverOutcomes.Partial, doc.RootElement.GetProperty("outcome").GetString());
            Assert.True(doc.RootElement.GetProperty("rebootRequired").GetBoolean());

            var journal = new MemoryChangeJournal();
            var installLog = new VendorDriverInstallLog();
            var url = "https://ftp.hp.com/pub/softpaq/sp173501-174000/sp173746.exe";
            var pkg = new VendorDriverUpdate("Intel Management Engine Driver", "Driver - Chipset", "2603.9.4.0", "2613.9.28", null, url,
                PackageId: "sp173746", PackageVersion: "2613.9.28", BoundDriverInf: "oem10.inf", BoundDriverVersion: "2603.9.4.0", HardwarePresent: true);
            var bridge = new ScriptedAgentBridge(script => script.Args![0] == "stage" ? staged : installed);
            var runner = new SystemCommandRunner(new ScriptedLauncher((_, _) => new ProcessResult(0, "", "")), elevatedBridge: bridge, isProcessElevated: () => false, scripted: false);
            var service = new RemediationService(runner, journal: journal, vendorInstalls: installLog,
                scanVendorDrivers: _ => Task.FromResult<VendorDriverScan?>(new VendorDriverScan("HP", [pkg], 20, AllPackages: [pkg])),
                readPendingRestartSignals: () => []);

            var res = await service.ExecuteAsync(new AreaAction(RemediationKind.ReinstallVendorDriver, "Install from HP",
                VendorDriverInstaller.FormatTarget("HP", "sp173746", url)!, "Intel Management Engine Driver (sp173746)"), ct);

            Assert.True(res.Success);
            Assert.Equal(1, res.UpdatesInstalled);
            Assert.True(res.RestartNeeded);
            Assert.Contains("Partially updated", res.Message);
            Assert.Contains("Intel DAL component updated", res.Message);
            Assert.Contains("ME interface unchanged", res.Message);
            Assert.Contains("Restart required (Intel DAL component)", res.Message);
            Assert.Contains("Device driver: oem10.inf 2603.9.4.0 · HP package: 2613.9.28", res.Message);

            // Pending card row reflects named reboot component after install.
            var card = PendingUpdates.Card(new PendingUpdateList([], false), drivers: true, new VendorDriverScan("HP", [pkg], 20), installLog);
            Assert.Equal("Restart required (Intel DAL component)", card.Rows[0].Values[3]);
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    [Fact]
    public void Acceptance3And4_HpCatalog_ComparesBoundDriverVersion_LabelsSeparately_AndExcludesAbsentHardware()
    {
        var xml = XDocument.Parse("""
            <ImagePal>
              <Devices>
                <Device>
                  <DeviceId>USB\VID_058F&amp;PID_9540</DeviceId>
                  <HardwareId>USB\VID_058F&amp;PID_9540</HardwareId>
                  <Solutions><UpdateInfo IdRef="sp154711" /></Solutions>
                </Device>
                <Device>
                  <DeviceId>USB\VID_8087&amp;PID_0033</DeviceId>
                  <HardwareId>USB\VID_8087&amp;PID_0033</HardwareId>
                  <Solutions><UpdateInfo IdRef="sp173984" /></Solutions>
                </Device>
                <Device>
                  <DeviceId>PCI\VEN_8086&amp;DEV_51E0</DeviceId>
                  <HardwareId>PCI\VEN_8086&amp;DEV_51E0</HardwareId>
                  <Solutions><UpdateInfo IdRef="sp173746" /></Solutions>
                </Device>
              </Devices>
              <Solutions>
                <UpdateInfo>
                  <Id>sp154711</Id>
                  <Name>Alcor Micro Smart Card Reader Driver</Name>
                  <Category>Driver - Storage</Category>
                  <Version>1.9.17.2325</Version>
                  <Url>ftp.hp.com/pub/softpaq/sp154501-155000/sp154711.exe</Url>
                  <DetailFileInformation>
                    <FileDetail><OS>W11_26H2</OS><Directory>&lt;DRIVERS&gt;</Directory><FileName>alcor.sys</FileName><Version>1.9.17.2325</Version></FileDetail>
                  </DetailFileInformation>
                </UpdateInfo>
                <UpdateInfo>
                  <Id>sp173984</Id>
                  <Name>Intel Bluetooth Driver</Name>
                  <Category>Driver - Network</Category>
                  <Version>24.60.0.4</Version>
                  <Url>ftp.hp.com/pub/softpaq/sp173501-174000/sp173984.exe</Url>
                  <DetailFileInformation>
                    <FileDetail><OS>W11_26H2</OS><Directory>&lt;DRIVERS&gt;</Directory><FileName>ibtusb.sys</FileName><Version>24.40.11.1</Version></FileDetail>
                  </DetailFileInformation>
                </UpdateInfo>
                <UpdateInfo>
                  <Id>sp173746</Id>
                  <Name>Intel Management Engine Driver</Name>
                  <Category>Driver - Chipset</Category>
                  <Version>2613.9.28</Version>
                  <Url>ftp.hp.com/pub/softpaq/sp173501-174000/sp173746.exe</Url>
                  <DetailFileInformation>
                    <FileDetail><OS>W11_26H2</OS><Directory>&lt;DRIVERS&gt;</Directory><FileName>heci.sys</FileName><Version>2613.9.28</Version></FileDetail>
                  </DetailFileInformation>
                </UpdateInfo>
              </Solutions>
            </ImagePal>
            """);

        // Present devices: Realtek card reader (NO Alcor VID_058F), Intel Bluetooth already at INF 24.40.11.1 (oem46.inf), Intel ME at 2603.9.4.0 (oem10.inf).
        InstalledDriver[] presentDevices =
        [
            new(@"USB\VID_0BDA&PID_0315\1", @"USB\VID_0BDA&PID_0315", "Realtek USB 3.0 Card Reader", "10.0.22621.21365", "oem5.inf"),
            new(@"USB\VID_8087&PID_0033\5&1", @"USB\VID_8087&PID_0033", "Intel(R) Wireless Bluetooth(R)", "24.40.11.1", "oem46.inf"),
            new(@"PCI\VEN_8086&DEV_51E0\3&1", @"PCI\VEN_8086&DEV_51E0", "Intel(R) Management Engine Interface #1", "2603.9.4.0", "oem10.inf"),
        ];
        // Even if stale files exist on disk for Alcor (1.9.15) and ME (2149.16.0.2602):
        var files = new Dictionary<string, Version>(StringComparer.OrdinalIgnoreCase)
        {
            [@"%SystemRoot%\System32\drivers\alcor.sys"] = new(1, 9, 15, 0),
            [@"%SystemRoot%\System32\drivers\ibtusb.sys"] = new(24, 40, 11, 1),
            [@"%SystemRoot%\System32\drivers\heci.sys"] = new(2149, 16, 0, 2602),
        };

        var (updates, all, _) = HpDriverCatalog.EvaluateCatalog(xml, ["W11_26H2"], p => files.GetValueOrDefault(p), HpDriverCatalog.DriverVersions(presentDevices), presentDevices);

        // Acceptance 4: Alcor is NOT in updates (HardwarePresent == false).
        Assert.DoesNotContain(updates, u => u.PackageId == "sp154711");
        Assert.False(all.Single(p => p.PackageId == "sp154711").HardwarePresent);

        // Acceptance 3: BT INF version (24.40.11.1) is NOT newer than bound driver (24.40.11.1) despite HP package version 24.60.0.4 -> NOT shown as update!
        Assert.DoesNotContain(updates, u => u.PackageId == "sp173984");

        // ME IS newer (bound 2603.9.4.0 < INF 2613.9.28) and uses bound driver version (2603.9.4.0), NOT stale file 2149.16.0.2602!
        var me = Assert.Single(updates);
        Assert.Equal("sp173746", me.PackageId);
        Assert.Equal("oem10.inf", me.BoundDriverInf);
        Assert.Equal("2603.9.4.0", me.BoundDriverVersion);
        Assert.Equal("2613.9.28", me.PackageVersion);
        Assert.True(me.HardwarePresent);

        // Card labels bound device driver INF/DriverVer and HP package version separately, and omits Alcor from "Install all from HP".
        var card = PendingUpdates.Card(new PendingUpdateList([], false), drivers: true, new VendorDriverScan("HP", updates, Compared: 2));
        var row = Assert.Single(card.Rows);
        Assert.Contains("Device driver: oem10.inf 2603.9.4.0 · HP package: 2613.9.28", row.Values[1]);
        var batch = Assert.Single(card.Actions!);
        Assert.Equal("HP|sp173746", batch.Target);
    }

    [Fact]
    public async Task Acceptance5_UnknownAndStagedNoDevice_NeverReportInstalled_AndBatchReportsHonestMixedResult()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-unknown-verify-");
        var setupApiLog = Path.Combine(dir.FullName, "setupapi.dev.log");
        try
        {
            File.WriteAllText(setupApiLog, ">>>  [Earlier]\n<<<  [Exit status: SUCCESS]\n");
            using var http = new HttpClient(new FakeHttpHandler(Encoding.UTF8.GetBytes("fake-pkg")));

            // 1. Unknown: installer exits 0, writes nothing to setupapi.dev.log, no bound driver changed -> outcome = "unknown".
            var stUnknown = await VendorDriverInstaller.StageAsync("HP", "sp144422", "https://ftp.hp.com/pub/softpaq/sp144422.exe", ct, http, new FakeVerifier(true), dir.FullName);
            var shaUnknown = JsonDocument.Parse(stUnknown.StdOut).RootElement.GetProperty("sha256").GetString()!;
            var silentNoop = new ScriptedLauncher((_, _) => new ProcessResult(0, "", ""));
            var instUnknown = await VendorDriverInstaller.InstallStagedAsync("HP", "sp144422", shaUnknown, ct, new FakeVerifier(true), silentNoop, dir.FullName,
                setupApiLogPath: setupApiLog, readPendingRestartSignals: () => []);
            Assert.Equal(VendorDriverOutcomes.Unknown, JsonDocument.Parse(instUnknown.StdOut).RootElement.GetProperty("outcome").GetString());

            // 2. StagedNoDevice: INF newly Imported, 0x103, no devices updated -> outcome = "staged_no_device".
            var stStaged = await VendorDriverInstaller.StageAsync("HP", "sp154711", "https://ftp.hp.com/pub/softpaq/sp154711.exe", ct, http, new FakeVerifier(true), dir.FullName);
            var shaStaged = JsonDocument.Parse(stStaged.StdOut).RootElement.GetProperty("sha256").GetString()!;
            var stagedLauncher = new ScriptedLauncher((_, _) =>
            {
                File.AppendAllText(setupApiLog, StagedNoDeviceLog + "\n");
                return new ProcessResult(0, "", "");
            });
            var instStaged = await VendorDriverInstaller.InstallStagedAsync("HP", "sp154711", shaStaged, ct, new FakeVerifier(true), stagedLauncher, dir.FullName,
                setupApiLogPath: setupApiLog, readPendingRestartSignals: () => []);
            Assert.Equal(VendorDriverOutcomes.StagedNoDevice, JsonDocument.Parse(instStaged.StdOut).RootElement.GetProperty("outcome").GetString());

            // 3. Batch with mixed outcomes (unknown + staged_no_device): never reports success or "installed".
            var p1 = new VendorDriverUpdate("Alcor", "Driver - Storage", "1.9.15", "1.9.17.2325", null, "https://ftp.hp.com/pub/softpaq/sp154711.exe", PackageId: "sp154711");
            var p2 = new VendorDriverUpdate("Intel TXT/ACM", "Driver - Chipset", "1.18.4", "1.18.11", null, "https://ftp.hp.com/pub/softpaq/sp144422.exe", PackageId: "sp144422");
            var bridge = new ScriptedAgentBridge(script => (script.Args![0], script.Args[2]) switch
            {
                ("stage", "sp154711") => stStaged,
                ("install", "sp154711") => instStaged,
                ("stage", "sp144422") => stUnknown,
                ("install", "sp144422") => instUnknown,
                _ => new ProcessResult(1, "", "unexpected"),
            });
            var runner = new SystemCommandRunner(new ScriptedLauncher((_, _) => new ProcessResult(0, "", "")), elevatedBridge: bridge, isProcessElevated: () => false, scripted: false);
            var svc = new RemediationService(runner,
                scanVendorDrivers: _ => Task.FromResult<VendorDriverScan?>(new VendorDriverScan("HP", [p1, p2], 2, AllPackages: [p1, p2])),
                readPendingRestartSignals: () => []);

            var batchRes = await svc.ExecuteAsync(new AreaAction(RemediationKind.InstallAllVendorDrivers, "Install all from HP", "HP|sp154711,sp144422", "Alcor, TXT"), ct);
            Assert.False(batchRes.Success);
            Assert.Equal(0, batchRes.UpdatesInstalled);
            Assert.Contains("sp154711: staged_no_device", batchRes.Message);
            Assert.Contains("sp144422: unknown", batchRes.Message);
            Assert.DoesNotContain("installed (", batchRes.Message);
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    [Fact]
    public async Task Acceptance6_Diagnostics_SetupApiFilterAndForwardPaging_DriverStoreListing_AndFixResultAcrossRestart()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-diag-verify-");
        var setupApiLog = Path.Combine(dir.FullName, "setupapi.dev.log");
        var lastRunFile = Path.Combine(dir.FullName, "last-fix-run.json");
        var auditFile = Path.Combine(dir.FullName, "vendor-driver-installs.json");
        try
        {
            File.WriteAllText(setupApiLog, BluetoothAlreadyCurrentLog + "\n" + IntelMePartialLog + "\n");

            // 1. setupapi search by "sp173984" returns matching sections, and offset / logOffset pages strictly forward!
            const string pnpEnumOutput = """
                Microsoft PnP Utility

                Published Name:     oem46.inf
                Original Name:      ibtusb.inf
                Provider Name:      Intel Corporation
                Class Name:         Bluetooth
                Class GUID:         {e0cbf06c-cd8b-4647-bb8a-263b43f0f974}
                Driver Version:     07/02/2026 24.40.11.1
                Signer Name:        Microsoft Windows Hardware Compatibility Publisher

                Published Name:     oem210.inf
                Original Name:      alcor.inf
                Provider Name:      Alcor Micro
                Class Name:         SmartCardReader
                Driver Version:     03/01/2025 1.9.17.2325
                Signer Name:        Microsoft Windows Hardware Compatibility Publisher
                """;
            const string pnpJson = """[{"name":"Intel(R) Wireless Bluetooth(R)","deviceId":"USB\\VID_8087&PID_0033\\5&1","hardwareId":"USB\\VID_8087&PID_0033","class":"Bluetooth","status":"OK","problemCode":0,"provider":"Intel Corporation","version":"24.40.11.1","date":"2026-07-02","infName":"oem46.inf","signer":"Microsoft"}]""";

            var diagLauncher = new ScriptedLauncher((file, args) =>
            {
                if (file.Contains("pnputil", StringComparison.OrdinalIgnoreCase))
                    return new ProcessResult(0, pnpEnumOutput, "");
                return new ProcessResult(0, pnpJson, "");
            });

            // Persist an audit record and reload from disk to simulate restart.
            var auditWriter = new VendorDriverInstallLog(auditFile);
            auditWriter.RecordAudit(new VendorDriverInstallRecord(
                new DateTimeOffset(2026, 12, 9, 19, 3, 0, TimeSpan.Zero), "HP", "sp173984", "Intel Bluetooth Driver",
                "https://ftp.hp.com/pub/softpaq/sp173984.exe", true, 12_600_000, true, new string('a', 64), true,
                0, "vendorInstaller", VendorDriverOutcomes.AlreadyCurrent, "already current", false, [],
                [new("/scan-devices", 0)], [.. VendorDriverSetupApiAnalyzer.ParseSections(BluetoothAlreadyCurrentLog)], []));
            var reloadedAuditLog = new VendorDriverInstallLog(auditFile);

            var queryRunner = new SystemCommandRunner(diagLauncher, scripted: false);
            var queries = new WindowsDiagnosticsQueryCommands(queryRunner, vendorInstalls: reloadedAuditLog, setupApiLogPathOverride: setupApiLog);

            // Page 1 of setupapi search by "sp173984" (maxLogLines: 3)
            var page1Reply = await queries.DriversLookupAsync(new DriversLookupRequest(
                Include: ["installLog"], MaxLogLines: 3, LogFilter: "sp173984"), ct);
            Assert.Equal(DiagnosticsQueryOutcomes.Ok, page1Reply.Outcome);
            using var p1Doc = JsonDocument.Parse(page1Reply.Json!);
            var log1 = p1Doc.RootElement.GetProperty("installLog");
            Assert.Equal("logFilter", log1.GetProperty("matchedBy").GetString());
            var lines1 = log1.GetProperty("lines").EnumerateArray().ToList();
            Assert.Equal(3, lines1.Count);
            var nextLine = log1.GetProperty("nextLine").GetInt32();
            Assert.True(nextLine > lines1[^1].GetProperty("lineNo").GetInt32());

            // Page 2 using offset=nextLine advances forward instead of repeating page 1!
            var page2Reply = await queries.DriversLookupAsync(new DriversLookupRequest(
                Include: ["installLog"], MaxLogLines: 3, Offset: nextLine, LogFilter: "sp173984"), ct);
            using var p2Doc = JsonDocument.Parse(page2Reply.Json!);
            var lines2 = p2Doc.RootElement.GetProperty("installLog").GetProperty("lines").EnumerateArray().ToList();
            Assert.NotEmpty(lines2);
            Assert.True(lines2[0].GetProperty("lineNo").GetInt32() >= nextLine);
            Assert.NotEqual(lines1[0].GetProperty("lineNo").GetInt32(), lines2[0].GetProperty("lineNo").GetInt32());

            // 2. driverStore returns oem46.inf with DriverVer 07/02/2026, 24.40.11.1 + bound Bluetooth device, and oem210.inf with 0 bound devices!
            var storeReply = await queries.DriversLookupAsync(new DriversLookupRequest(Include: ["driverStore"]), ct);
            Assert.Equal(DiagnosticsQueryOutcomes.Ok, storeReply.Outcome);
            using var storeDoc = JsonDocument.Parse(storeReply.Json!);
            var entries = storeDoc.RootElement.GetProperty("driverStore").GetProperty("entries").EnumerateArray().ToList();
            var oem46 = Assert.Single(entries, e => e.GetProperty("publishedName").GetString() == "oem46.inf");
            Assert.Equal("ibtusb.inf", oem46.GetProperty("originalName").GetString());
            Assert.Equal("07/02/2026, 24.40.11.1", oem46.GetProperty("driverVer").GetString());
            Assert.Single(oem46.GetProperty("devices").EnumerateArray());
            var oem210 = Assert.Single(entries, e => e.GetProperty("publishedName").GetString() == "oem210.inf");
            Assert.Empty(oem210.GetProperty("devices").EnumerateArray());

            // 3. installRecords exposes persisted per-SoftPaq audit record after restart.
            var recReply = await queries.DriversLookupAsync(new DriversLookupRequest(Include: ["installRecords"], LogFilter: "sp173984"), ct);
            Assert.Equal(DiagnosticsQueryOutcomes.Ok, recReply.Outcome);
            using var recDoc = JsonDocument.Parse(recReply.Json!);
            var rec = Assert.Single(recDoc.RootElement.GetProperty("installRecords").EnumerateArray());
            Assert.Equal("sp173984", rec.GetProperty("packageId").GetString());
            Assert.Equal(VendorDriverOutcomes.AlreadyCurrent, rec.GetProperty("outcome").GetString());
            Assert.True(rec.GetProperty("signatureVerified").GetBoolean());
            Assert.True(rec.GetProperty("hashVerified").GetBoolean());

            // 4. Fix result survives restart via FileLastFixRunStore (get_status kind=fix stays readable after reboot).
            var remRunner = new SystemCommandRunner(diagLauncher, scripted: true);
            var store1 = new FileLastFixRunStore(lastRunFile);
            var remBeforeReboot = new RemediationService(remRunner, lastRunStore: store1);
            var action = new AreaAction(RemediationKind.ScanHardwareChanges, "Scan for hardware changes");
            var runRes = await remBeforeReboot.RunTrackedAsync(action, ModuleSlugs.DeviceDrivers);
            Assert.True(runRes.Success, runRes.Message);

            // Simulate app restart with a brand new RemediationService reading from the same store!
            var remAfterReboot = new RemediationService(remRunner, lastRunStore: new FileLastFixRunStore(lastRunFile));
            Assert.NotNull(remAfterReboot.LastRun);
            Assert.Equal(1, remAfterReboot.LastRun!.Seq);
            Assert.Equal(ModuleSlugs.DeviceDrivers, remAfterReboot.LastRun.Origin);
            Assert.Equal(RemediationKind.ScanHardwareChanges, remAfterReboot.LastRun.Action.Kind);
            var stateJson = AgentExports.FixState(remAfterReboot.Running, remAfterReboot.LastRun);
            Assert.Contains("\"origin\":\"DeviceDrivers\"", stateJson);
            Assert.Contains("\"outcome\":\"succeeded\"", stateJson);

            // Next tracked fix after reboot continues monotonic Seq.
            await remAfterReboot.RunTrackedAsync(action, ModuleSlugs.DeviceDrivers);
            Assert.Equal(2, remAfterReboot.LastRun!.Seq);

            // Permanent list_changes record exports detail field across restart.
            var perm = Undoability.Permanent("ReinstallVendorDriver:HP|sp173746", "Download & install Intel ME", "Remote", needsRestart: true,
                detail: "Partially updated: Intel DAL component updated (oem97.inf → oem81.inf); ME interface unchanged.");
            var undoJson = AgentExports.Undo(true, [], [perm], false, 0, null, null);
            Assert.Contains("Intel DAL component updated", undoJson);
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    [Fact]
    public void FollowUp_Bug1_PendingCard_SuppressesSettledOutcomes_PersistsAcrossRestart_AndReoffersOnNewerVersion()
    {
        var dir = Directory.CreateTempSubdirectory("rpcd-bug1-");
        var auditFile = Path.Combine(dir.FullName, "vendor-driver-installs.json");
        try
        {
            var log = new VendorDriverInstallLog(auditFile);
            log.RecordAudit(new VendorDriverInstallRecord(DateTimeOffset.UtcNow, "HP", "sp165987", "HP Services Scan", "https://ftp.hp.com/pub/softpaq/sp165987.exe",
                true, 1000, true, new string('a', 64), true, 0, "vendorInstaller", VendorDriverOutcomes.StagedNoDevice, "2 INFs staged", false, [], [], [], [],
                BoundDriverInfBefore: "oem186.inf", BoundDriverVersionBefore: "4.8.130.0", PackageVersion: "4.8.125.0"));
            log.RecordAudit(new VendorDriverInstallRecord(DateTimeOffset.UtcNow, "HP", "sp168641", "HP Universal Camera", "https://ftp.hp.com/pub/softpaq/sp168641.exe",
                true, 1000, true, new string('b', 64), true, 0, "vendorInstaller", VendorDriverOutcomes.AlreadyCurrent, "already current", false, [], [], [], [],
                BoundDriverInfBefore: "oem61.inf", BoundDriverVersionBefore: "5.0.8.87", PackageVersion: "5.0.8.87"));
            log.RecordAudit(new VendorDriverInstallRecord(DateTimeOffset.UtcNow, "HP", "sp173984", "Intel Bluetooth", "https://ftp.hp.com/pub/softpaq/sp173984.exe",
                true, 1000, true, new string('c', 64), true, 0, "vendorInstaller", VendorDriverOutcomes.AlreadyCurrent, "already current", false, [], [], [], [],
                BoundDriverInfBefore: "oem46.inf", BoundDriverVersionBefore: "24.40.11.1", PackageVersion: "24.60.0.4"));
            log.RecordAudit(new VendorDriverInstallRecord(DateTimeOffset.UtcNow, "HP", "sp151788", "Intel Chipset", "https://ftp.hp.com/pub/softpaq/sp151788.exe",
                true, 1000, true, new string('d', 64), true, 0, "vendorInstaller", VendorDriverOutcomes.Partial, "2 updated, 2 unchanged", false, [], [], [], [],
                BoundDriverInfBefore: "oem138.inf", BoundDriverVersionBefore: "10.1.45.9", PackageVersion: "10.1.19627.8423"));
            log.RecordAudit(new VendorDriverInstallRecord(DateTimeOffset.UtcNow, "HP", "sp173746", "Intel ME", "https://ftp.hp.com/pub/softpaq/sp173746.exe",
                true, 1000, true, new string('e', 64), true, 0, "vendorInstaller", VendorDriverOutcomes.AlreadyCurrent, "already current", false, [], [], [], [],
                BoundDriverInfBefore: "oem10.inf", BoundDriverVersionBefore: "2603.9.4.0", PackageVersion: "2613.9.28.0"));

            // Reload from disk to simulate restart.
            var reloaded = new VendorDriverInstallLog(auditFile);

            VendorDriverUpdate[] updates =
            [
                new("HP Services Scan for Commercial", "Driver - System", "4.8.125.0", "4.8.125.0", null, "https://ftp.hp.com/pub/softpaq/sp165987.exe", PackageId: "sp165987", PackageVersion: "4.8.125.0", BoundDriverInf: "oem186.inf", BoundDriverVersion: "4.8.130.0", HardwarePresent: true),
                new("HP Universal Camera Driver", "Driver - Camera", "5.0.8.87", "5.0.8.87", null, "https://ftp.hp.com/pub/softpaq/sp168641.exe", PackageId: "sp168641", PackageVersion: "5.0.8.87", BoundDriverInf: "oem61.inf", BoundDriverVersion: "5.0.8.87", HardwarePresent: true),
                new("Intel Bluetooth Driver", "Driver - Network", "24.40.11.1", "24.60.0.4", null, "https://ftp.hp.com/pub/softpaq/sp173984.exe", PackageId: "sp173984", PackageVersion: "24.60.0.4", BoundDriverInf: "oem46.inf", BoundDriverVersion: "24.40.11.1", HardwarePresent: true),
                new("Intel Chipset Installation Utility", "Driver - Chipset", "10.1.45.9", "10.1.19627.8423", null, "https://ftp.hp.com/pub/softpaq/sp151788.exe", PackageId: "sp151788", PackageVersion: "10.1.19627.8423", BoundDriverInf: "oem138.inf", BoundDriverVersion: "10.1.45.9", HardwarePresent: true),
                new("Intel Management Engine Driver", "Driver - Chipset", "2603.9.4.0", "2613.9.28.0", null, "https://ftp.hp.com/pub/softpaq/sp173746.exe", PackageId: "sp173746", PackageVersion: "2613.9.28.0", BoundDriverInf: "oem10.inf", BoundDriverVersion: "2603.9.4.0", HardwarePresent: true),
            ];

            var card = PendingUpdates.Card(new PendingUpdateList([], false), drivers: true, new VendorDriverScan("HP", updates, Compared: 5), reloaded);
            Assert.Equal("No driver updates waiting", card.Headline);
            Assert.Null(card.Actions); // No "Install all from HP"
            Assert.All(card.Rows, r => Assert.Null(r.Actions)); // No per-row "Install from HP"
            Assert.Contains("Already current: the device uses oem46.inf 24.40.11.1", card.Rows.Single(r => r.Key == "hp:sp173984").Values[1]);
            Assert.Contains("Nothing on this PC uses this driver yet", card.Rows.Single(r => r.Key == "hp:sp165987").Values[1]);
            Assert.Contains("Partly applied", card.Rows.Single(r => r.Key == "hp:sp151788").Values[1]);

            // When HP publishes a newer INF/package version, it comes back as actionable.
            var newerBt = updates[2] with { PackageId = "sp175000", AvailableVersion = "24.70.0.1", PackageVersion = "24.70.0.1" };
            var cardNewer = PendingUpdates.Card(new PendingUpdateList([], false), drivers: true, new VendorDriverScan("HP", [newerBt], Compared: 1), reloaded);
            Assert.Equal("1 driver update waiting", cardNewer.Headline);
            Assert.Single(cardNewer.Rows[0].Actions!, a => a.Kind == RemediationKind.ReinstallVendorDriver);
            Assert.Single(cardNewer.Actions!, a => a.Kind == RemediationKind.InstallAllVendorDrivers);
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    [Fact]
    public void FollowUp_Bug2_HpServicesScan_ExtensionBindsToSwcNotApplicationDriver_NeverOffersDowngrade()
    {
        var xml = XDocument.Parse("""
            <ImagePal>
              <Devices>
                <Device>
                  <ClassName>System</ClassName>
                  <FriendlyName>HP Application Driver</FriendlyName>
                  <DeviceId>ACPI\HPIC000C</DeviceId>
                  <HardwareId>acpi\hpic000c</HardwareId>
                  <DriverVersion>1.66.3710.0</DriverVersion>
                  <Solutions><UpdateInfo IdRef="sp173791" /></Solutions>
                </Device>
                <Device>
                  <ClassName>Extension</ClassName>
                  <FriendlyName>HP Application Driver</FriendlyName>
                  <DeviceId>ACPI\HPIC000C</DeviceId>
                  <DriverVersion>4.8.125.0</DriverVersion>
                  <Solutions><UpdateInfo IdRef="sp165987" /></Solutions>
                </Device>
              </Devices>
              <Solutions>
                <UpdateInfo>
                  <Id>sp173791</Id>
                  <Name>HP Application Driver</Name>
                  <Category>Driver - System</Category>
                  <Version>1.66.3710.0</Version>
                  <Url>ftp.hp.com/pub/softpaq/sp173501-174000/sp173791.exe</Url>
                </UpdateInfo>
                <UpdateInfo>
                  <Id>sp165987</Id>
                  <Name>HP Services Scan for Commercial</Name>
                  <Category>Driver - System</Category>
                  <Version>4.8.125.0</Version>
                  <Url>ftp.hp.com/pub/softpaq/sp165501-166000/sp165987.exe</Url>
                  <DetailFileInformation>
                    <FileDetail><OS>W11_26H2</OS><Directory>&lt;WINSYSDIR&gt;\DriverStore\FileRepository\hpsvcsscancomp.inf_amd64_af1aa699aae8adfb\x64</Directory><FileName>hpsvcsscan.exe</FileName><Version>4.8.125.0</Version></FileDetail>
                  </DetailFileInformation>
                </UpdateInfo>
              </Solutions>
            </ImagePal>
            """);

        InstalledDriver[] present =
        [
            new(@"ACPI\HPIC000C\0", @"ACPI\HPIC000C", "HP Application Driver", "1.88.4838.0", "oem82.inf"),
            new(@"SWC\HPTPSH000C\4&1", @"SWC\HPTPSH000C", "HP Services Scan", "4.8.130.0", "oem186.inf"),
        ];

        var (updates, all, _) = HpDriverCatalog.EvaluateCatalog(xml, ["W11_26H2"], _ => null, HpDriverCatalog.DriverVersions(present), present);

        Assert.DoesNotContain(updates, u => u.PackageId == "sp165987");
        Assert.DoesNotContain(updates, u => u.PackageId == "sp173791");

        var scanPkg = Assert.Single(all, p => p.PackageId == "sp165987");
        Assert.Equal("oem186.inf", scanPkg.BoundDriverInf);
        Assert.Equal("4.8.130.0", scanPkg.BoundDriverVersion);

        var appPkg = Assert.Single(all, p => p.PackageId == "sp173791");
        Assert.Equal("oem82.inf", appPkg.BoundDriverInf);
        Assert.Equal("1.88.4838.0", appPkg.BoundDriverVersion);
    }

    [Fact]
    public void FollowUp_Bug3_MultiVariantCatalogUsesPerDeviceDriverVer_AndSetupApiMergesByPublishedOem()
    {
        var xml = XDocument.Parse("""
            <ImagePal>
              <Devices>
                <Device>
                  <ClassName>Bluetooth</ClassName>
                  <DeviceId>USB\VID_8087&amp;PID_0036&amp;REV_0000</DeviceId>
                  <DriverVersion>24.60.0.4</DriverVersion>
                  <Solutions><UpdateInfo IdRef="sp173984" /></Solutions>
                </Device>
                <Device>
                  <ClassName>Bluetooth</ClassName>
                  <DeviceId>USB\VID_8087&amp;PID_0033\5&amp;E36035&amp;0&amp;10</DeviceId>
                  <HardwareId>usb\vid_8087&amp;pid_0033&amp;rev_0000</HardwareId>
                  <DriverVersion>24.40.11.1</DriverVersion>
                  <Solutions><UpdateInfo IdRef="sp173984" /></Solutions>
                </Device>
                <Device>
                  <ClassName>System</ClassName>
                  <DeviceId>PCI\VEN_8086&amp;DEV_51E0</DeviceId>
                  <DriverVersion>2603.9.4.0</DriverVersion>
                  <Solutions><UpdateInfo IdRef="sp173746" /></Solutions>
                </Device>
              </Devices>
              <Solutions>
                <UpdateInfo>
                  <Id>sp173984</Id>
                  <Name>Intel Bluetooth Driver</Name>
                  <Category>Driver - Network</Category>
                  <Version>24.60.0.4</Version>
                  <Url>ftp.hp.com/pub/softpaq/sp173501-174000/sp173984.exe</Url>
                  <DetailFileInformation>
                    <FileDetail><OS>W11_26H2</OS><Directory>&lt;DRIVERS&gt;</Directory><FileName>ibtusb.sys</FileName><Version>24.60.0.4</Version></FileDetail>
                  </DetailFileInformation>
                </UpdateInfo>
                <UpdateInfo>
                  <Id>sp173746</Id>
                  <Name>Intel Management Engine Driver</Name>
                  <Category>Driver - Chipset</Category>
                  <Version>2613.9.28.0</Version>
                  <Url>ftp.hp.com/pub/softpaq/sp173501-174000/sp173746.exe</Url>
                  <DetailFileInformation>
                    <FileDetail><OS>W11_26H2</OS><Directory>&lt;DRIVERS&gt;</Directory><FileName>IntelMEFWVer.dll</FileName><Version>2613.9.28.0</Version></FileDetail>
                  </DetailFileInformation>
                </UpdateInfo>
              </Solutions>
            </ImagePal>
            """);

        InstalledDriver[] present =
        [
            new(@"USB\VID_8087&PID_0033\5&1", @"USB\VID_8087&PID_0033&REV_0000", "Intel(R) Wireless Bluetooth(R)", "24.40.11.1", "oem46.inf"),
            new(@"PCI\VEN_8086&DEV_51E0\3&1", @"PCI\VEN_8086&DEV_51E0", "Intel(R) Management Engine Interface #1", "2603.9.4.0", "oem10.inf"),
        ];

        var (updates, _, _) = HpDriverCatalog.EvaluateCatalog(xml, ["W11_26H2"], _ => null, HpDriverCatalog.DriverVersions(present), present);
        Assert.DoesNotContain(updates, u => u.PackageId == "sp173984");
        Assert.DoesNotContain(updates, u => u.PackageId == "sp173746");

        // Replay sp173984 setupapi with FMP/GAP/GFP/HRP/ibtpci variants -> keeps 1 entry per published oem*.inf, identifies oem46.inf 24.40.11.1 (exit 259).
        const string multiVariantBtLog = """
            >>>  [Import Driver Package - C:\SWSetup\sp173984\src\Drivers\FMP\ibtusb.inf]
                 sto:      Outcome         - Already Imported
                 sto:      Driver INF      - ibtusb.inf (oem22.inf)
                 sto:      Driver Version  - 07/02/2026,24.60.0.4
                 dvi:      Unable to find any matching devices.
            <<<  [Exit status: SUCCESS]
            >>>  [Import Driver Package - C:\SWSetup\sp173984\src\Drivers\GAP\ibtusb.inf]
                 sto:      Outcome         - Already Imported
                 sto:      Driver INF      - ibtusb.inf (oem41.inf)
                 sto:      Driver Version  - 07/02/2026,24.60.0.4
                 dvi:      Unable to find any matching devices.
            <<<  [Exit status: SUCCESS]
            >>>  [Import Driver Package - C:\SWSetup\sp173984\src\Drivers\GFP\ibtusb.inf]
                 sto:      Outcome         - Already Imported
                 sto:      Driver INF      - ibtusb.inf (oem46.inf)
                 sto:      Driver Version  - 07/02/2026,24.40.11.1
            <<<  [Exit status: SUCCESS]
            >>>  [Device Install (UpdateDriverForPlugAndPlayDevices) - USB\VID_8087&PID_0033\5&1]
                 dvi:      Driver INF      - ibtusb.inf (oem46.inf)
                 dvi:      Device does not need an update.
                 dvi:      No devices were updated.
            <<<  [Exit status: FAILURE(0x00000103)]
            >>>  [Import Driver Package - C:\SWSetup\sp173984\src\Drivers\HRP\ibtusb.inf]
                 sto:      Outcome         - Already Imported
                 sto:      Driver INF      - ibtusb.inf (oem43.inf)
                 sto:      Driver Version  - 07/02/2026,24.40.11.1
                 dvi:      Unable to find any matching devices.
            <<<  [Exit status: SUCCESS]
            >>>  [Import Driver Package - C:\SWSetup\sp173984\src\Drivers\ibtpci\ibtpci.inf]
                 sto:      Outcome         - Already Imported
                 sto:      Driver INF      - ibtpci.inf (oem51.inf)
                 sto:      Driver Version  - 07/02/2026,24.60.0.4
                 dvi:      Unable to find any matching devices.
            <<<  [Exit status: SUCCESS]
            """;

        var parsed = VendorDriverSetupApiAnalyzer.ParseSections(multiVariantBtLog);
        Assert.Equal(5, parsed.Count);
        var oem46 = Assert.Single(parsed, i => i.PublishedInf == "oem46.inf");
        Assert.Equal("ibtusb.inf", oem46.InfName);
        Assert.Contains("24.40.11.1", oem46.DriverVersion);
        Assert.Equal(259, oem46.ExitCode);
        Assert.Equal(@"USB\VID_8087&PID_0033\5&1", oem46.DeviceId);

        var summary = VendorDriverSetupApiAnalyzer.Classify(parsed, [], 0, false, false, true, presentDrivers: present, boundDriverInfBefore: "oem46.inf");
        Assert.Equal(VendorDriverOutcomes.AlreadyCurrent, summary.Outcome);
        Assert.Contains("oem46.inf 24.40.11.1", summary.Reason);
        Assert.DoesNotContain("oem22.inf", summary.Reason);
    }

    [Fact]
    public void FollowUp_Bug4_UniversalCamera_CatalogNotOffered_AndReplayWith27StagedPlus2BoundClassifiesAlreadyCurrent()
    {
        var xml = XDocument.Parse("""
            <ImagePal>
              <Devices>
                <Device>
                  <ClassName>Camera</ClassName>
                  <FriendlyName>HP 5MP Camera</FriendlyName>
                  <DeviceId>USB\VID_05C8&amp;PID_0615&amp;MI_00</DeviceId>
                  <DriverVersion>5.0.8.87</DriverVersion>
                  <Solutions><UpdateInfo IdRef="sp168641" /></Solutions>
                </Device>
                <Device>
                  <ClassName>Camera</ClassName>
                  <FriendlyName>HP 5MP Camera</FriendlyName>
                  <DeviceId>USB\VID_30C9&amp;PID_0096&amp;MI_00</DeviceId>
                  <DriverVersion>10.0.22000.20390</DriverVersion>
                  <Solutions><UpdateInfo IdRef="sp168641" /></Solutions>
                </Device>
              </Devices>
              <Solutions>
                <UpdateInfo>
                  <Id>sp168641</Id>
                  <Name>HP Universal Camera Driver</Name>
                  <Category>Driver - Camera</Category>
                  <Version>RTK20390.SPS50887</Version>
                  <Url>ftp.hp.com/pub/softpaq/sp168501-169000/sp168641.exe</Url>
                  <DetailFileInformation>
                    <FileDetail><OS>W11_26H2</OS><Directory>&lt;DRIVERS&gt;</Directory><FileName>SigFile.exe</FileName><Version>23.20390.50887.0</Version></FileDetail>
                  </DetailFileInformation>
                </UpdateInfo>
              </Solutions>
            </ImagePal>
            """);

        InstalledDriver[] present =
        [
            new(@"USB\VID_05C8&PID_0615&MI_00\6&1", @"USB\VID_05C8&PID_0615&MI_00", "HP 5MP Camera", "5.0.8.87", "oem49.inf"),
            new(@"USB\VID_05C8&PID_0615&MI_02\6&1", @"USB\VID_05C8&PID_0615&MI_02", "HP IR Camera", "5.0.8.87", "oem61.inf"),
        ];

        var (updates, _, _) = HpDriverCatalog.EvaluateCatalog(xml, ["W11_26H2"], _ => null, HpDriverCatalog.DriverVersions(present), present);
        Assert.DoesNotContain(updates, u => u.PackageId == "sp168641");

        // Replay sp168641 setupapi: 27 newly staged sibling INFs + 2 bound Already Imported INFs (oem49.inf, oem61.inf) -> already_current!
        var sb = new StringBuilder();
        for (var i = 1; i <= 27; i++)
        {
            sb.AppendLine($">>>  [Import Driver Package - C:\\SWSetup\\sp168641\\SPUVCbv{i}.inf]");
            sb.AppendLine("     sto:      Outcome         - Imported");
            sb.AppendLine($"     sto:      Driver INF      - SPUVCbv{i}.inf (oem{110 + i}.inf)");
            sb.AppendLine("     sto:      Driver Version  - 01/01/2026,5.0.8.87");
            sb.AppendLine("     dvi:      Unable to find any matching devices.");
            sb.AppendLine("<<<  [Exit status: SUCCESS]");
        }
        sb.AppendLine(">>>  [Import Driver Package - C:\\SWSetup\\sp168641\\SPUVCbv22.inf]");
        sb.AppendLine("     sto:      Outcome         - Already Imported");
        sb.AppendLine("     sto:      Driver INF      - SPUVCbv22.inf (oem49.inf)");
        sb.AppendLine("     sto:      Driver Version  - 01/01/2026,5.0.8.87");
        sb.AppendLine("     dvi:      No devices were updated.");
        sb.AppendLine("<<<  [Exit status: FAILURE(0x00000103)]");
        sb.AppendLine(">>>  [Import Driver Package - C:\\SWSetup\\sp168641\\SPUVCbvIR1.inf]");
        sb.AppendLine("     sto:      Outcome         - Already Imported");
        sb.AppendLine("     sto:      Driver INF      - SPUVCbvIR1.inf (oem61.inf)");
        sb.AppendLine("     sto:      Driver Version  - 01/01/2026,5.0.8.87");
        sb.AppendLine("     dvi:      No devices were updated.");
        sb.AppendLine("<<<  [Exit status: FAILURE(0x00000103)]");

        var parsed = VendorDriverSetupApiAnalyzer.ParseSections(sb.ToString());
        Assert.Equal(29, parsed.Count);
        var summary = VendorDriverSetupApiAnalyzer.Classify(parsed, [], 0, false, false, true, presentDrivers: present);
        Assert.Equal(VendorDriverOutcomes.AlreadyCurrent, summary.Outcome);
        Assert.Contains("oem49.inf", summary.Reason);
        Assert.Contains("oem61.inf", summary.Reason);
        Assert.True(summary.Reason.Length < 400);
    }

    [Fact]
    public async Task FollowUp_Bug5And6_FivePackageBatch_NeverTruncatesMidToken_ExposesStructuredPackages_AndJournalsAll5()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-bug56-");
        var setupApiLog = Path.Combine(dir.FullName, "setupapi.dev.log");
        try
        {
            File.WriteAllText(setupApiLog, ">>>  [Start]\n<<<  [Exit status: SUCCESS]\n");
            using var http = new HttpClient(new FakeHttpHandler(Encoding.UTF8.GetBytes("fake-pkg")));

            var sp165987Log = """
                >>>  [Import Driver Package - C:\SWSetup\sp165987\hpsvcsscancomp.inf]
                     sto:      Outcome         - Imported
                     sto:      Driver INF      - hpsvcsscancomp.inf (oem91.inf)
                     dvi:      No devices were updated.
                <<<  [Exit status: FAILURE(0x00000103)]
                >>>  [Import Driver Package - C:\SWSetup\sp165987\hpsvcsscanext.inf]
                     sto:      Outcome         - Imported
                     sto:      Driver INF      - hpsvcsscanext.inf (oem101.inf)
                     dvi:      No devices were updated.
                <<<  [Exit status: FAILURE(0x00000103)]
                """;
            var sp168641Sb = new StringBuilder();
            for (var i = 1; i <= 29; i++)
            {
                sp168641Sb.AppendLine($">>>  [Import Driver Package - C:\\SWSetup\\sp168641\\SPUVCbv{i}.inf]");
                sp168641Sb.AppendLine("     sto:      Outcome         - Imported");
                sp168641Sb.AppendLine($"     sto:      Driver INF      - SPUVCbv{i}.inf (oem{200 + i}.inf)");
                sp168641Sb.AppendLine("     dvi:      No devices were updated.");
                sp168641Sb.AppendLine("<<<  [Exit status: FAILURE(0x00000103)]");
            }

            async Task<(ProcessResult Staged, ProcessResult Installed)> Prep(string id, string logText)
            {
                var st = await VendorDriverInstaller.StageAsync("HP", id, $"https://ftp.hp.com/pub/softpaq/{id}.exe", ct, http, new FakeVerifier(true), dir.FullName);
                var sha = JsonDocument.Parse(st.StdOut).RootElement.GetProperty("sha256").GetString()!;
                var l = new ScriptedLauncher((_, _) => { File.AppendAllText(setupApiLog, logText + "\n"); return new ProcessResult(0, "", ""); });
                var inst = await VendorDriverInstaller.InstallStagedAsync("HP", id, sha, ct, new FakeVerifier(true), l, dir.FullName, setupApiLogPath: setupApiLog, readPendingRestartSignals: () => []);
                return (st, inst);
            }

            var p1 = await Prep("sp165987", sp165987Log);
            var p2 = await Prep("sp168641", sp168641Sb.ToString());
            var p3 = await Prep("sp173984", BluetoothAlreadyCurrentLog);
            var p4 = await Prep("sp151788", IntelMePartialLog);
            var p5 = await Prep("sp173746", BluetoothAlreadyCurrentLog);

            var updates = new[]
            {
                new VendorDriverUpdate("HP Services Scan", "Driver - System", "1.0", "4.8.125.0", null, "https://ftp.hp.com/pub/softpaq/sp165987.exe", PackageId: "sp165987"),
                new VendorDriverUpdate("HP Universal Camera", "Driver - Camera", "1.0", "5.0.8.87", null, "https://ftp.hp.com/pub/softpaq/sp168641.exe", PackageId: "sp168641"),
                new VendorDriverUpdate("Intel Bluetooth", "Driver - Network", "24.40.11.1", "24.60.0.4", null, "https://ftp.hp.com/pub/softpaq/sp173984.exe", PackageId: "sp173984"),
                new VendorDriverUpdate("Intel Chipset", "Driver - Chipset", "10.1.45.9", "10.1.19627.8423", null, "https://ftp.hp.com/pub/softpaq/sp151788.exe", PackageId: "sp151788"),
                new VendorDriverUpdate("Intel ME", "Driver - Chipset", "2603.9.4.0", "2613.9.28.0", null, "https://ftp.hp.com/pub/softpaq/sp173746.exe", PackageId: "sp173746"),
            };

            var bridge = new ScriptedAgentBridge(s => (s.Args![0], s.Args[2]) switch
            {
                ("stage", "sp165987") => p1.Staged, ("install", "sp165987") => p1.Installed,
                ("stage", "sp168641") => p2.Staged, ("install", "sp168641") => p2.Installed,
                ("stage", "sp173984") => p3.Staged, ("install", "sp173984") => p3.Installed,
                ("stage", "sp151788") => p4.Staged, ("install", "sp151788") => p4.Installed,
                ("stage", "sp173746") => p5.Staged, ("install", "sp173746") => p5.Installed,
                _ => new ProcessResult(1, "", "unexpected"),
            });
            var journal = new MemoryChangeJournal();
            var runner = new SystemCommandRunner(new ScriptedLauncher((_, _) => new ProcessResult(0, "", "")), elevatedBridge: bridge, isProcessElevated: () => false, scripted: false);
            var svc = new RemediationService(runner, journal: journal,
                scanVendorDrivers: _ => Task.FromResult<VendorDriverScan?>(new VendorDriverScan("HP", updates, 5, AllPackages: updates)),
                readPendingRestartSignals: () => []);

            var res = await svc.RunTrackedAsync(
                new AreaAction(RemediationKind.InstallAllVendorDrivers, "Install all from HP", "HP|sp165987,sp168641,sp173984,sp151788,sp173746", "All 5"),
                ModuleSlugs.DeviceDrivers);

            // Bug 5: all 5 package IDs and outcomes fit comfortably within 1024 chars without truncation.
            Assert.True(res.Message.Length <= AreaReportExport.MaxTextLength, $"Message length was {res.Message.Length}: {res.Message}");
            foreach (var id in new[] { "sp165987", "sp168641", "sp173984", "sp151788", "sp173746" })
                Assert.Contains(id, res.Message);

            var fixStateJson = AgentExports.FixState(svc.Running, svc.LastRun);
            using var stateDoc = JsonDocument.Parse(fixStateJson);
            var lastEl = stateDoc.RootElement.GetProperty("last");
            var exportedMsg = lastEl.GetProperty("message").GetString()!;
            foreach (var id in new[] { "sp165987", "sp168641", "sp173984", "sp151788", "sp173746" })
                Assert.Contains(id, exportedMsg);

            // Structured packages array has all 5 packages and all 29 camera INFs without truncation.
            var packages = lastEl.GetProperty("packages").EnumerateArray().ToList();
            Assert.Equal(5, packages.Count);
            var camPkg = Assert.Single(packages, p => p.GetProperty("packageId").GetString() == "sp168641");
            Assert.Equal(29, camPkg.GetProperty("infs").GetArrayLength());

            // Bug 6: list_changes journal has all 5 per-package entries, and staged_no_device lists added oem*.inf files.
            Assert.Equal(5, journal.All.Count);
            var scanJournal = Assert.Single(journal.All, c => c.Label.Contains("sp165987"));
            Assert.Contains("oem91.inf", scanJournal.Previous ?? "");
            Assert.Contains("oem101.inf", scanJournal.Previous ?? "");
            var camJournal = Assert.Single(journal.All, c => c.Label.Contains("sp168641"));
            Assert.Contains("oem201.inf", camJournal.Previous ?? "");
            Assert.Contains("oem229.inf", camJournal.Previous ?? "");
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }

    [Fact]
    public void FollowUp_Bug7_AdminAllowlist_AllowsReadOnlyPnpUtilEnumDrivers_AndRejectsOtherVerbs()
    {
        var pnp = SystemCommandRunner.SystemTool("pnputil.exe");
        Assert.True(AdminCommandAllowlist.TryValidateArguments(pnp, ["/enum-drivers"], out _));
        Assert.True(AdminCommandAllowlist.TryValidateArguments(pnp, ["/scan-devices"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments(pnp, ["/enum-drivers", "/files"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments(pnp, ["/delete-driver", "oem1.inf"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments(pnp, ["/add-driver", "bad.inf"], out _));
    }
}
