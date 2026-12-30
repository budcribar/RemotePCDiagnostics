using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using RemotePCDiagnostics.Commands;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Drivers;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Platform;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

public class DiagnosticsQueryCommandsTests
{
    private sealed class ScriptedLauncher(Func<string, IReadOnlyList<string>, ProcessResult> handler) : IProcessLauncher
    {
        public List<(string FileName, IReadOnlyList<string> Args)> Calls { get; } = [];
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct)
        {
            Calls.Add((fileName, arguments));
            return Task.FromResult(handler(fileName, arguments));
        }
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? onOutputLine) =>
            RunAsync(fileName, arguments, timeout, ct);
    }

    private static (WindowsDiagnosticsQueryCommands Cmds, ScriptedLauncher Launcher) Create(Func<string, IReadOnlyList<string>, ProcessResult> handler)
    {
        var launcher = new ScriptedLauncher(handler);
        var runner = new SystemCommandRunner(launcher, scripted: true);
        return (new WindowsDiagnosticsQueryCommands(runner), launcher);
    }

    private static (LinuxDiagnosticsQueryCommands Cmds, ScriptedLauncher Launcher) CreateLinux(Func<string, IReadOnlyList<string>, ProcessResult> handler, LinuxDiagnosticPaths? paths = null)
    {
        var launcher = new ScriptedLauncher(handler);
        var runner = new SystemCommandRunner(launcher, scripted: true);
        return (new LinuxDiagnosticsQueryCommands(runner, paths), launcher);
    }

    [Theory]
    [InlineData(true, 2, 1.4, false)]  // 1.4 MB in three seconds is not a leak, though it extrapolates to over 1 GB an hour
    [InlineData(true, 4, 0.1, false)]
    [InlineData(false, 4, 40, false)]
    [InlineData(true, 4, 40, true)]
    public void Only_large_steady_growth_is_a_leak_suspect(bool neverShrank, int samples, double deltaMb, bool suspect) =>
        Assert.Equal(suspect, DiagnosticQuerySupport.IsLeakSuspect(neverShrank, samples, deltaMb));

    [Fact]
    public void DiagnosticQuerySupport_CapsWholeRowsUnder64KiB_MasksPaths_AndRedactsSecrets()
    {
        var bigRows = Enumerable.Range(0, 200).Select(i => new string('x', 800) + "-" + i).ToList();
        var json = DiagnosticQuerySupport.SerializePaged(bigRows, 500, offset: 10, limit: 200, (slice, nextOffset, truncated, dropped) =>
        {
            var arr = new JsonArray();
            foreach (var r in slice) arr.Add(r);
            return new JsonObject { ["rows"] = arr, ["nextOffset"] = nextOffset, ["truncated"] = truncated, ["droppedRows"] = dropped };
        });

        Assert.True(System.Text.Encoding.UTF8.GetByteCount(json) <= DiagnosticQuerySupport.MaxReplyBytes);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        Assert.True(root.GetProperty("truncated").GetBoolean());
        var dropped = root.GetProperty("droppedRows").GetInt32();
        Assert.True(dropped > 0);
        var kept = root.GetProperty("rows").GetArrayLength();
        Assert.Equal(200 - dropped, kept);
        Assert.Equal(10 + kept, root.GetProperty("nextOffset").GetInt32());

        var masked = DiagnosticQuerySupport.MaskUserPaths(@"C:\Users\Alice\AppData\Local\foo.exe and C:\Users\Public\bar.txt and /home/bob/app and /Users/Carol/docs and /Users/Shared/pub");
        Assert.DoesNotContain("Alice", masked);
        Assert.DoesNotContain("bob", masked);
        Assert.DoesNotContain("Carol", masked);
        Assert.Contains("<user:", masked);
        Assert.Contains(@"C:\Users\Public\bar.txt", masked);
        Assert.Contains("/Users/Shared/pub", masked);

        var redacted = DiagnosticQuerySupport.RedactCommandLine(@"C:\Users\Alice\app.exe --token supersecret123 --mode fast Password=hunter2");
        Assert.DoesNotContain("Alice", redacted);
        Assert.DoesNotContain("supersecret123", redacted);
        Assert.DoesNotContain("hunter2", redacted);
        Assert.Contains("<redacted>", redacted);
        Assert.Contains("--mode fast", redacted);

        Assert.True(DiagnosticQuerySupport.MatchesFilter("WorkloadsSessionHost", "*SessionHost*", forceGlob: true));
        Assert.False(DiagnosticQuerySupport.MatchesFilter("chrome", "*SessionHost*", forceGlob: true));
    }

    [Fact]
    public void AreaReportExport_DeleteDuplicateFiles_TargetRemainsValidJsonWhenOversized()
    {
        var sets = Enumerable.Range(1, 25)
            .Select(i => new { keep = $@"C:\Users\Test\Downloads\file_{i}_keep_long_name.bin", delete = new[] { $@"C:\Users\Test\Downloads\file_{i}_copy_long_name.bin" } })
            .ToList();
        var rawTarget = JsonSerializer.Serialize(sets);
        Assert.True(rawTarget.Length > AreaReportExport.MaxTextLength);

        var report = new AreaReport(
            [new AreaCard("duplicates", "Duplicates", AreaLevel.Neutral, "25 sets", "", ["File"], [],
                Actions: [new AreaAction(RemediationKind.DeleteDuplicateFiles, "Delete all", rawTarget, "25 files")])],
            "25 sets",
            DiagnosticStatus.Ok);

        var exported = AreaReportExport.Build(report);
        var exportedTarget = exported.Cards[0].Actions![0].Target;
        Assert.True(exportedTarget.Length <= AreaReportExport.MaxTextLength);
        using var parsed = JsonDocument.Parse(exportedTarget);
        Assert.Equal(JsonValueKind.Array, parsed.RootElement.ValueKind);
        Assert.True(parsed.RootElement.GetArrayLength() > 0);
    }

    [Fact]
    public async Task EventsBreakdown_SplitsDotNetByAppAndException_AndRejectsUnknownLog()
    {
        var payload = new
        {
            scanTruncated = false,
            events = new[]
            {
                new { id = "Application:1", atUtc = "2026-12-07T10:00:00Z", log = "Application", provider = ".NET Runtime", eventId = 1026, level = 2,
                    message = "Application: AppA.exe\nFramework Version: v8.0\nException Info: System.NullReferenceException: Object ref\n   at AppA.Main()" },
                new { id = "Application:2", atUtc = "2026-12-07T10:05:00Z", log = "Application", provider = ".NET Runtime", eventId = 1026, level = 2,
                    message = "Application: AppA.exe\nFramework Version: v8.0\nException Info: System.IO.IOException: Disk busy\n   at AppA.Save()" },
                new { id = "Application:3", atUtc = "2026-12-07T10:10:00Z", log = "Application", provider = ".NET Runtime", eventId = 1026, level = 2,
                    message = "Application: AppB.exe\nFramework Version: v8.0\nException Info: System.NullReferenceException: Missing cfg\n   at AppB.Init()" },
            }
        };
        var (cmds, _) = Create((_, _) => new ProcessResult(0, JsonSerializer.Serialize(payload), ""));

        var bad = await cmds.EventsBreakdownAsync(new EventsBreakdownRequest(Logs: ["Security"]), TestContext.Current.CancellationToken);
        Assert.Equal(DiagnosticsQueryOutcomes.InvalidArgument, bad.Outcome);

        var split = await cmds.EventsBreakdownAsync(new EventsBreakdownRequest(ParseExceptions: true), TestContext.Current.CancellationToken);
        Assert.Equal(DiagnosticsQueryOutcomes.Ok, split.Outcome);
        using (var doc = JsonDocument.Parse(split.Json!))
        {
            Assert.Equal(3, doc.RootElement.GetProperty("totalGroups").GetInt32());
        }

        var unsplit = await cmds.EventsBreakdownAsync(new EventsBreakdownRequest(ParseExceptions: false), TestContext.Current.CancellationToken);
        Assert.Equal(DiagnosticsQueryOutcomes.Ok, unsplit.Outcome);
        using (var doc = JsonDocument.Parse(unsplit.Json!))
        {
            Assert.Equal(1, doc.RootElement.GetProperty("totalGroups").GetInt32());
        }

        var entry = await cmds.EventsBreakdownAsync(new EventsBreakdownRequest(Mode: "entries", EntryIds: ["Application:1"], MaxMessageChars: 80), TestContext.Current.CancellationToken);
        Assert.Equal(DiagnosticsQueryOutcomes.Ok, entry.Outcome);
        using (var doc = JsonDocument.Parse(entry.Json!))
        {
            var e0 = doc.RootElement.GetProperty("entries")[0];
            Assert.True(e0.GetProperty("messageTruncated").GetBoolean());
            Assert.Equal("System.NullReferenceException", e0.GetProperty("dotNet").GetProperty("exceptionType").GetString());
        }
    }

    [Fact]
    public async Task ProgramsList_FiltersFrameworksPublisherGlobAndDate()
    {
        var payload = new object[]
        {
            new { name = "Antigravity", version = "2.36.0", publisher = "Google", installed = (string?)"2026-12-01", source = "registry", architecture = "x64", isFramework = false },
            new { name = "Microsoft.WindowsAppRuntime.2.7", version = "2.7.0.0", publisher = "Microsoft", installed = (string?)null, source = "appx-framework", architecture = "x64", isFramework = true },
            new { name = "OldTool", version = "1.0", publisher = "Acme", installed = (string?)"2024-01-01", source = "registry", architecture = "x86", isFramework = false },
        };
        var (cmds, _) = Create((_, _) => new ProcessResult(0, JsonSerializer.Serialize(payload), ""));

        var noFw = await cmds.ProgramsListAsync(new ProgramsListRequest(IncludeFrameworks: false), TestContext.Current.CancellationToken);
        using (var doc = JsonDocument.Parse(noFw.Json!))
            Assert.Equal(2, doc.RootElement.GetProperty("matched").GetInt32());

        var withFw = await cmds.ProgramsListAsync(new ProgramsListRequest(IncludeFrameworks: true), TestContext.Current.CancellationToken);
        using (var doc = JsonDocument.Parse(withFw.Json!))
            Assert.Equal(3, doc.RootElement.GetProperty("matched").GetInt32());

        var filtered = await cmds.ProgramsListAsync(new ProgramsListRequest(Name: "Anti*", Publisher: "Google", InstalledSince: "2026-01-01"), TestContext.Current.CancellationToken);
        using (var doc = JsonDocument.Parse(filtered.Json!))
        {
            var p = doc.RootElement.GetProperty("programs")[0];
            Assert.Equal("Antigravity", p.GetProperty("name").GetString());
            Assert.Equal("2.36.0", p.GetProperty("version").GetString());
        }
    }

    [Theory]
    [InlineData("7-Zip 26.02 (arm64)", "x64", null, true, "arm64")]
    [InlineData("Microsoft Visual C++ v14 Redistributable (x64) - 14.51", "x86", null, true, "x64")] // its installer is a 32-bit program
    [InlineData("Git", "x64", 0xAA64, true, "arm64")]
    [InlineData("Git", "x64", 0x8664, true, "x64")]
    [InlineData("Git", "x64", 0x14C, true, "64-bit")] // the icon is a 32-bit uninstaller: it says nothing about the program
    [InlineData("Git", "x64", null, true, "64-bit")]
    [InlineData("Git", "x64", null, false, "x64")]
    [InlineData("OldTool", "x86", 0x14C, true, "x86")]
    [InlineData("Microsoft Edge", "x86", 0xAA64, true, "arm64")] // listed by its 32-bit installer
    [InlineData("OldTool", "user", 0xAA64, true, "user")]
    [InlineData("Spotify", "user", null, true, "user")]
    public void Program_architecture_on_x64_and_arm64_windows(string name, string listedAs, int? machine, bool arm64, string expected) =>
        Assert.Equal(expected, WindowsDiagnosticsQueryCommands.ProgramArchitecture(name, listedAs, machine, arm64));

    [Fact]
    public async Task PackagesList_LimitsTheDeploymentLog()
    {
        var payload = new
        {
            packages = Array.Empty<object>(),
            deploymentLog = Enumerable.Range(0, 80).Select(i => new { atUtc = "2026-12-07T10:01:00Z", eventId = 404, level = 2, errorCode = "0x80073D02", message = $"failed {i}" }).ToArray(),
        };
        var (cmds, _) = Create((_, _) => new ProcessResult(0, JsonSerializer.Serialize(payload), ""));
        foreach (var (limit, expected) in new[] { (3, 3), (25, 25), (100, 60) })
        {
            var reply = await cmds.PackagesListAsync(new PackagesListRequest(Include: ["deploymentLog"], Limit: limit), TestContext.Current.CancellationToken);
            using var doc = JsonDocument.Parse(reply.Json!);
            Assert.Equal(expected, doc.RootElement.GetProperty("deploymentLog").GetArrayLength());
            Assert.Equal(80, doc.RootElement.GetProperty("deploymentLogMatched").GetInt32());
        }
    }

    [Fact]
    public async Task DriversLookup_ProblemCode43_AndSetupApiSectionExtraction()
    {
        var payload = new[]
        {
            new { name = "Synaptics FS7605", deviceId = @"USB\VID_06CB&PID_00F0\C339", hardwareId = @"USB\VID_06CB&PID_00F0", @class = "Biometric", status = "Error", problemCode = 43, provider = "Synaptics", version = "6.0.130.1110", date = "2024-05-08", infName = "oem42.inf", signer = "Microsoft" },
            new { name = "Realtek Audio", deviceId = @"HDAUDIO\FUNC_01", hardwareId = @"HDAUDIO\FUNC_01", @class = "MEDIA", status = "OK", problemCode = 0, provider = "Realtek", version = "6.0.1.0", date = "2025-01-01", infName = "oem10.inf", signer = "Microsoft" },
        };
        var (cmds, _) = Create((_, _) => new ProcessResult(0, JsonSerializer.Serialize(payload), ""));

        var reply = await cmds.DriversLookupAsync(new DriversLookupRequest(ProblemCode: 43, Include: ["installed", "problem", "metadata"]), TestContext.Current.CancellationToken);
        Assert.Equal(DiagnosticsQueryOutcomes.Ok, reply.Outcome);
        using (var doc = JsonDocument.Parse(reply.Json!))
        {
            Assert.Equal(1, doc.RootElement.GetProperty("total").GetInt32());
            var row = doc.RootElement.GetProperty("installed")[0];
            Assert.Equal("oem42.inf", row.GetProperty("infName").GetString());
            Assert.Contains("Code 43", row.GetProperty("problemText").GetString());
        }

        // Verify setupapi section parser isolates only the matching device section and masks user paths.
        var tmp = Path.Combine(Path.GetTempPath(), "rpcd-setupapi-" + Guid.NewGuid().ToString("N") + ".log");
        try
        {
            await File.WriteAllTextAsync(tmp,
                ">>>  [Device Install - OTHER\\DEV]\n     Other line\n<<<  [Exit status: SUCCESS]\n" +
                ">>>  [Device Install - USB\\VID_06CB&PID_00F0\\C339]\n     Source C:\\Users\\Bud\\driver.inf\n<<<  [Exit status: FAILURE]\n",
                TestContext.Current.CancellationToken);
            var setupObj = WindowsDiagnosticsQueryCommands.ReadSetupApiSections([@"USB\VID_06CB&PID_00F0\C339"], @"USB\VID_06CB&PID_00F0\C339", null, 20, tmp);
            var lines = setupObj["lines"]!.AsArray();
            Assert.Equal(3, lines.Count);
            Assert.DoesNotContain("Bud", lines[1]!["text"]!.GetValue<string>());
            Assert.Contains("<user:", lines[1]!["text"]!.GetValue<string>());
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }
    }

    [Fact]
    public async Task ProcessesMemory_GroupsByApp_FiltersByGlobAndMinPrivate_AndRedactsCommandLine()
    {
        var payload = new
        {
            atUtc = "2026-12-07T15:00:00Z",
            totals = new { ramUsedPct = 70.5, usedMB = 11280.0, freeMB = 4720.0, usableMB = 16000.0, commitMB = 14000.0, commitLimitMB = 24000.0, processCount = 4, uptimeSec = 1000 },
            processes = new object[]
            {
                new { pid = 10, name = "chrome", privateMB = 300.0, workingSetMB = 350.0, handles = 100, threads = 10, cpuSec = 5.0, startTimeUtc = "2026-12-07T14:00:00Z", path = @"C:\Users\Bud\chrome.exe", version = "130.0", publisher = "Google", commandLine = (string?)@"C:\Users\Bud\chrome.exe --token abc123" },
                new { pid = 11, name = "chrome", privateMB = 450.0, workingSetMB = 500.0, handles = 120, threads = 12, cpuSec = 8.0, startTimeUtc = "2026-12-07T14:01:00Z", path = @"C:\Users\Bud\chrome.exe", version = "130.0", publisher = "Google", commandLine = (string?)@"C:\Users\Bud\chrome.exe --type=renderer" },
                new { pid = 20, name = "WorkloadsSessionHost", privateMB = 3700.0, workingSetMB = 3800.0, handles = 900, threads = 30, cpuSec = 40.0, startTimeUtc = "2026-12-07T14:05:00Z", path = @"C:\Windows\WorkloadsSessionHost.exe", version = "1.0", publisher = "Microsoft", commandLine = (string?)null },
            }
        };
        var (cmds, _) = Create((_, _) => new ProcessResult(0, JsonSerializer.Serialize(payload), ""));

        var grouped = await cmds.ProcessesMemoryAsync(new ProcessesMemoryRequest(GroupByApp: true, MinPrivateMb: 500, IncludeDetails: true, IncludeCommandLine: true), TestContext.Current.CancellationToken);
        Assert.Equal(DiagnosticsQueryOutcomes.Ok, grouped.Outcome);
        using (var doc = JsonDocument.Parse(grouped.Json!))
        {
            var apps = doc.RootElement.GetProperty("apps");
            Assert.Equal(2, apps.GetArrayLength());
            Assert.Equal("WorkloadsSessionHost", apps[0].GetProperty("app").GetString());
            Assert.Equal("chrome", apps[1].GetProperty("app").GetString());
            Assert.Equal(2, apps[1].GetProperty("pidCount").GetInt32());
            Assert.Equal(750.0, apps[1].GetProperty("privateMB").GetDouble());
            var cmdLine = apps[1].GetProperty("processes")[1].GetProperty("commandLine").GetString()!;
            Assert.DoesNotContain("abc123", cmdLine);
            Assert.DoesNotContain("Bud", cmdLine);
        }

        var globbed = await cmds.ProcessesMemoryAsync(new ProcessesMemoryRequest(NameGlob: "*SessionHost*"), TestContext.Current.CancellationToken);
        using (var doc = JsonDocument.Parse(globbed.Json!))
            Assert.Equal(1, doc.RootElement.GetProperty("apps").GetArrayLength());
    }

    [Fact]
    public async Task CrashesServicingReliabilityStartupAndPowerRequests_WorkEndToEnd()
    {
        // Crashes
        var crashPayload = new
        {
            events = new[]
            {
                new { recordId = "10", atUtc = "2026-12-07T12:00:00Z", eventId = 1000, provider = "Application Error",
                    message = "Faulting application name: PhoneExperienceHost.exe, version: 1.26101.119.0\nFaulting module name: Microsoft.UI.Xaml.dll, version: 3.3.0.0\nException code: 0xc000027b\nFault offset: 0x001234\nReport Id: rep-1" },
                new { recordId = "11", atUtc = "2026-12-07T12:05:00Z", eventId = 1000, provider = "Application Error",
                    message = "Faulting application name: PhoneExperienceHost.exe, version: 1.26101.119.0\nFaulting module name: Microsoft.UI.Xaml.dll, version: 3.3.0.0\nException code: 0xc000027b\nFault offset: 0x001234\nReport Id: rep-2" },
                new { recordId = "12", atUtc = "2026-12-07T12:10:00Z", eventId = 1000, provider = "Application Error",
                    message = "Faulting application name: Taskmgr.exe, version: 10.0\nFaulting module name: OLEAUT32.dll, version: 10.0\nException code: 0xc0000005\nReport Id: rep-3" },
            },
            wer = Array.Empty<object>(),
        };
        var (crashCmds, _) = Create((_, _) => new ProcessResult(0, JsonSerializer.Serialize(crashPayload), ""));
        var crashRes = await crashCmds.CrashesDetailsAsync(new CrashesDetailsRequest(Module: "Xaml"), TestContext.Current.CancellationToken);
        using (var doc = JsonDocument.Parse(crashRes.Json!))
        {
            Assert.Equal(1, doc.RootElement.GetProperty("totalGroups").GetInt32());
            Assert.Equal(2, doc.RootElement.GetProperty("groups")[0].GetProperty("count").GetInt32());
            Assert.Equal("3.3.0.0", doc.RootElement.GetProperty("groups")[0].GetProperty("moduleVersion").GetString());
        }

        // Updates log (never invokes dism.exe)
        var servPayload = new
        {
            pendingRestart = true,
            reasons = new[] { "PendingFileRenameOperations" },
            wu = new[] { new { atUtc = "2026-12-07T10:00:00Z", level = 2, eventId = 20, message = "Installation Failure: KB5132057 failed with error 0x800f0922." } },
        };
        var (servCmds, servLauncher) = Create((_, _) => new ProcessResult(0, JsonSerializer.Serialize(servPayload), ""));
        var servRes = await servCmds.UpdatesLogAsync(new UpdatesLogRequest(Sources: ["wu"], Mode: "summary"), TestContext.Current.CancellationToken);
        Assert.DoesNotContain(servLauncher.Calls, c => c.FileName.Contains("dism", StringComparison.OrdinalIgnoreCase));
        using (var doc = JsonDocument.Parse(servRes.Json!))
        {
            Assert.True(doc.RootElement.GetProperty("summary").GetProperty("pendingRestart").GetBoolean());
            Assert.Equal("KB5132057", doc.RootElement.GetProperty("summary").GetProperty("failuresByUpdate")[0].GetProperty("updateId").GetString());
        }

        // Reliability disabled gracefully
        var (relCmds, _) = Create((_, _) => new ProcessResult(0, "{\"available\":false,\"metrics\":[],\"records\":[]}", ""));
        var relRes = await relCmds.ReliabilityHistoryAsync(new ReliabilityHistoryRequest(Days: 14), TestContext.Current.CancellationToken);
        Assert.Equal(DiagnosticsQueryOutcomes.Ok, relRes.Outcome);
        using (var doc = JsonDocument.Parse(relRes.Json!))
        {
            Assert.False(doc.RootElement.GetProperty("available").GetBoolean());
            Assert.Equal(14, doc.RootElement.GetProperty("daily").GetArrayLength());
        }

        // Power requests parser
        var parsedPower = WindowsDiagnosticsQueryCommands.ParsePowerCfgRequests(
            "DISPLAY:\n[PROCESS] \\Device\\HarddiskVolume3\\Users\\Bud\\Antigravity.exe\nElectron\n\nSYSTEM:\nNone.\n");
        var req = Assert.Single(parsedPower);
        Assert.Equal("display", req.Type);
        Assert.Equal("Electron", req.Reason);
        Assert.DoesNotContain("Bud", req.Process);
    }

    private sealed class FakeBiosProbe(BiosSystemIdentity identity) : IBiosSystemProbe
    {
        public Task<BiosSystemIdentity> ProbeAsync(CancellationToken ct) => Task.FromResult(identity);
    }

    private sealed class FakeDriverInventory : IDriverInventory
    {
        public Task<string> ReadDisplayVersionAsync(CancellationToken ct) => Task.FromResult("24H2");
        public Version? ReadFileVersion(string path) => null;
        public Task<IReadOnlyList<InstalledDriver>?> ReadDriversAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<InstalledDriver>?>([]);
    }

    private sealed class ScriptedVendorCatalog(string vendor, Func<CancellationToken, Task<VendorDriverScan>> scan) : IVendorDriverCatalog
    {
        public int Calls { get; private set; }
        public string Vendor { get; } = vendor;
        public bool CanHandle(BiosSystemIdentity system) => true;
        public async Task<VendorDriverScan> ScanAsync(BiosSystemIdentity system, IDriverInventory pc, CancellationToken ct)
        {
            Calls++;
            return await scan(ct).ConfigureAwait(false);
        }
    }

    [Fact]
    public async Task DriversLookup_CatalogReturnsReinstallMatches_CachesFor12Hours_AndReturnsPendingWhenCold()
    {
        var ct = TestContext.Current.CancellationToken;

        // 1. Verify HpDriverCatalog.EvaluateCatalog exposes same-version and not-installed SoftPaqs alongside newer ones.
        var hpXml = XDocument.Parse("""
            <ImagePal>
              <Solutions>
                <UpdateInfo>
                  <Id>sp154321</Id>
                  <Name>Synaptics Fingerprint Sensor Driver</Name>
                  <Category>Driver - Keyboard, Mouse and Input Devices</Category>
                  <Version>6.0.130.1110</Version>
                  <DateReleased>2024-05-08</DateReleased>
                  <Url>ftp.hp.com/pub/softpaq/sp154001-154500/sp154321.exe</Url>
                  <DetailFileInformation>
                    <FileDetail>
                      <OS>W11_24H2</OS>
                      <Directory>&lt;WINSYSDIR&gt;\DriverStore\FileRepository\syna.inf_amd64_abcd1234</Directory>
                      <FileName>synafp.dll</FileName>
                      <Version>6.0.130.1110</Version>
                    </FileDetail>
                  </DetailFileInformation>
                </UpdateInfo>
                <UpdateInfo>
                  <Id>sp160000</Id>
                  <Name>Intel Wi-Fi Driver</Name>
                  <Category>Driver - Network</Category>
                  <Version>23.80.0.1</Version>
                  <Url>ftp.hp.com/pub/softpaq/sp160001-160500/sp160000.exe</Url>
                  <DetailFileInformation>
                    <FileDetail>
                      <OS>W11_24H2</OS>
                      <Directory>&lt;DRIVERS&gt;</Directory>
                      <FileName>netwtw.sys</FileName>
                      <Version>23.80.0.1</Version>
                    </FileDetail>
                  </DetailFileInformation>
                </UpdateInfo>
                <UpdateInfo>
                  <Id>sp160001</Id>
                  <Name>Realtek Audio Driver</Name>
                  <Category>Driver - Audio</Category>
                  <Version>6.0.9700.1</Version>
                  <Url>ftp.hp.com/pub/softpaq/sp160001-160500/sp160001.exe</Url>
                  <DetailFileInformation>
                    <FileDetail>
                      <OS>W11_24H2</OS>
                      <Directory>&lt;DRIVERS&gt;</Directory>
                      <FileName>rtkvhd64.sys</FileName>
                      <Version>6.0.9700.1</Version>
                    </FileDetail>
                  </DetailFileInformation>
                </UpdateInfo>
              </Solutions>
            </ImagePal>
            """);
        var (hpUpdates, hpAll, hpCompared) = HpDriverCatalog.EvaluateCatalog(hpXml, ["W11_24H2"], path =>
            path.Contains("synafp.dll", StringComparison.OrdinalIgnoreCase) ? new Version(6, 0, 130, 1110) // same version (broken!)
            : path.Contains("netwtw.sys", StringComparison.OrdinalIgnoreCase) ? new Version(23, 40, 0, 1)  // older -> newer available
            : null); // audio missing/uninstalled
        Assert.Equal(2, hpCompared);
        Assert.Single(hpUpdates);
        Assert.Equal("sp160000", hpUpdates[0].PackageId);
        Assert.Equal(3, hpAll.Count);
        Assert.Contains(hpAll, p => p.PackageId == "sp154321" && p.InstalledVersion == "6.0.130.1110" && p.AvailableVersion == "6.0.130.1110");
        Assert.Contains(hpAll, p => p.PackageId == "sp160001" && p.InstalledVersion == "");

        // 2. Verify lookup_driver returns catalog.matching (same_version reinstall URL) + caches for 12 h.
        var devicePayload = new[]
        {
            new { name = "Synaptics FS7605 Touch Fingerprint Sensor", deviceId = @"USB\VID_06CB&PID_00F0\C339", hardwareId = @"USB\VID_06CB&PID_00F0", @class = "Biometric", status = "Error", problemCode = 43, provider = "Synaptics", version = "6.0.130.1110", date = "2024-05-08", infName = "oem42.inf", signer = "Microsoft" },
        };
        var fakeScan = new VendorDriverScan("HP", hpUpdates, hpCompared, AllPackages: hpAll);
        var catalogGate = new TaskCompletionSource<VendorDriverScan>(TaskCreationOptions.RunContinuationsAsynchronously);
        var catalog = new ScriptedVendorCatalog("HP", _ => catalogGate.Task);
        var vendorUpdates = new VendorDriverUpdates(
            new FakeBiosProbe(new BiosSystemIdentity("HP", "HP Laptop", "8A1B", "HP", "8A1B", "1.0", "", "Windows 11", "x64",
                new BiosCurrentInfo("HP", "F.10", null, "", "", BiosFirmwareMode.Uefi))),
            [catalog],
            new FakeDriverInventory());

        var launcher = new ScriptedLauncher((_, _) => new ProcessResult(0, JsonSerializer.Serialize(devicePayload), ""));
        var cmds = new WindowsDiagnosticsQueryCommands(new SystemCommandRunner(launcher, scripted: true), vendorUpdates, catalogColdWait: TimeSpan.FromMilliseconds(40));

        // Cold call exceeds short wait budget -> returns installed immediately with catalog.status == "pending".
        var pending = await cmds.DriversLookupAsync(new DriversLookupRequest(ProblemCode: 43), ct);
        Assert.Equal(DiagnosticsQueryOutcomes.Ok, pending.Outcome);
        using (var doc = JsonDocument.Parse(pending.Json!))
        {
            Assert.Equal(1, doc.RootElement.GetProperty("installed").GetArrayLength());
            Assert.Equal("pending", doc.RootElement.GetProperty("catalog").GetProperty("status").GetString());
        }

        // Complete the background scan and retry -> returns compared + matching reinstall SoftPaq without re-scanning.
        catalogGate.SetResult(fakeScan);
        await Task.Delay(25, ct);
        var warm1 = await cmds.DriversLookupAsync(new DriversLookupRequest(ProblemCode: 43), ct);
        var warm2 = await cmds.DriversLookupAsync(new DriversLookupRequest(ProblemCode: 43), ct);
        Assert.Equal(1, catalog.Calls);
        using (var doc = JsonDocument.Parse(warm1.Json!))
        {
            var cat = doc.RootElement.GetProperty("catalog");
            Assert.Equal("compared", cat.GetProperty("status").GetString());
            Assert.Equal("HP", cat.GetProperty("vendor").GetString());
            var match0 = cat.GetProperty("matching")[0];
            Assert.Equal("sp154321", match0.GetProperty("packageId").GetString());
            Assert.Equal("same_version", match0.GetProperty("relation").GetString());
            Assert.Contains("sp154321.exe", match0.GetProperty("downloadUrl").GetString());
        }
        using (var doc = JsonDocument.Parse(warm2.Json!))
            Assert.Equal("compared", doc.RootElement.GetProperty("catalog").GetProperty("status").GetString());
    }

    private sealed class FailingAgentBridge(bool connected, string? lastError, Func<AdminPipeScript, ProcessResult>? onScript = null) : IElevatedCommandBridge
    {
        public bool IsConnected => connected;
        public string? LastCommandError => lastError;
        public List<AdminPipeScript> ScriptCalls { get; } = [];
        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null) =>
            Task.FromResult<ProcessResult?>(null);
        public Task<ProcessResult> RunAgentScriptAsync(AdminPipeScript script, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null)
        {
            ScriptCalls.Add(script);
            return Task.FromResult(onScript is not null ? onScript(script) : new ProcessResult(1, "", lastError ?? "Agent script failed"));
        }
        public Task<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) =>
            Task.FromResult<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?>(null);
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DriveHealth>?>(null);
    }

    [Fact]
    public async Task Regression_CrashesProps_PackagesFiltersAndSidMask_AndAgentPowerRequestsError()
    {
        var ct = TestContext.Current.CancellationToken;

        // 1. Crashes: ignores non-Application Error 1000, parses structured Event 1000 props[] even when message is empty, matches app=PhoneExperienceHost.
        var crashPayload = new
        {
            events = new object[]
            {
                new { recordId = "1", atUtc = "2026-12-07T12:00:00Z", eventId = 1000, provider = ".NET Runtime", message = "Unrelated event 1000", props = Array.Empty<string>() },
                new { recordId = "2", atUtc = "2026-12-07T12:05:00Z", eventId = 1000, provider = "Application Error", message = "",
                    props = new[] { "PhoneExperienceHost.exe", "1.26101.119.0", "67500000", "Microsoft.UI.Xaml.dll", "3.3.0.0", "67500001", "c000027b", "00000000001234", "0x123", "0x456", @"C:\Program Files\WindowsApps\PhoneExperienceHost.exe", @"C:\Program Files\WindowsApps\Microsoft.UI.Xaml.dll", "rep-pe-1", "Microsoft.YourPhone_1.26" } },
            },
            wer = Array.Empty<object>(),
        };
        var (crashCmds, _) = Create((_, _) => new ProcessResult(0, JsonSerializer.Serialize(crashPayload), ""));
        var peCrashes = await crashCmds.CrashesDetailsAsync(new CrashesDetailsRequest(App: "PhoneExperienceHost"), ct);
        Assert.Equal(DiagnosticsQueryOutcomes.Ok, peCrashes.Outcome);
        using (var doc = JsonDocument.Parse(peCrashes.Json!))
        {
            Assert.Equal(1, doc.RootElement.GetProperty("totalGroups").GetInt32());
            var g0 = doc.RootElement.GetProperty("groups")[0];
            Assert.Equal("PhoneExperienceHost.exe", g0.GetProperty("app").GetString());
            Assert.Equal("Microsoft.UI.Xaml.dll", g0.GetProperty("faultingModule").GetString());
            Assert.Equal("0xc000027b", g0.GetProperty("exceptionCode").GetString());
        }

        // 2. Packages: filters deploymentLog, excludes Event 617 success rows under errorCodeOnly=true, masks SIDs (including _S-1-5-21-..._42.rslc inside paths),
        //    deduplicates inUse with count/lastUtc, falls back with warning on allUsers, and explains compact skip.
        var pkgPayload = new
        {
            actualUserScope = "currentUser",
            scopeWarning = "userScope='allUsers' requires elevation (Access is denied.); returned currentUser packages instead.",
            packages = new[]
            {
                new { name = "Microsoft.YourPhone", displayName = "Microsoft.YourPhone", packageFullName = "Microsoft.YourPhone_1.26", version = "1.26", publisher = "CN=Microsoft", architecture = "X64", isFramework = false, installLocation = @"C:\Program Files\WindowsApps\Microsoft.YourPhone_1.26", installedForUsers = 1 },
            },
            deploymentLog = new object[]
            {
                new { atUtc = "2026-12-07T10:00:00Z", eventId = 617, level = 4, errorCode = "0x00000001", message = "Successfully updated the status for Microsoft.YourPhone with flags 0x00000001" },
                new { atUtc = "2026-12-07T10:01:00Z", eventId = 404, level = 2, errorCode = "0x80073D02", message = "AppX Deployment operation failed for OtherApp_1.0 user S-1-5-21-1111111111-2222222222-3333333333-1001" },
                new { atUtc = "2026-12-07T10:02:00Z", eventId = 404, level = 2, errorCode = "0x80073D02", message = @"error 0x80073D02: Creating Resiliency File C:\ProgramData\Microsoft\Windows\AppRepository\abcd1234_S-1-5-21-1111111111-2222222222-3333333333-1001_42.rslc for Microsoft.YourPhone because the following apps need to be closed: PhoneExperienceHost" },
            },
            inUse = new object[]
            {
                new { atUtc = "2026-12-07T10:01:00Z", packageFullName = "Microsoft.YourPhone_1.26", errorCode = "0x80073D02", holdingProcesses = Array.Empty<object>(), source = "deploymentLog",
                    message = "error 0x80073D02: Unable to install Microsoft.YourPhone because the following apps need to be closed: PhoneExperienceHost" },
                new { atUtc = "2026-12-07T10:02:00Z", packageFullName = "Microsoft.YourPhone_1.26", errorCode = "0x80073D02", holdingProcesses = Array.Empty<object>(), source = "deploymentLog",
                    message = "error 0x80073D02: Unable to install Microsoft.YourPhone because the following apps need to be closed: PhoneExperienceHost" },
            },
        };
        var (pkgCmds, _) = Create((_, _) => new ProcessResult(0, JsonSerializer.Serialize(pkgPayload), ""));
        // Verify AgentScripts.ListAllUsersPackages plans natively (no PowerShell) and validates its argument.
        var listPlan = AgentScripts.Plan(AgentScripts.Of(AgentScripts.ListAllUsersPackages, "false"), null, out var listRefusal);
        Assert.Null(listRefusal);
        Assert.Null(listPlan!.Script);
        Assert.Equal(new ListAllUsersPackagesAction(IncludeFrameworks: false), listPlan.Native);
        Assert.Null(AgentScripts.Plan(AgentScripts.Of(AgentScripts.ListAllUsersPackages, "bogus"), null, out _));

        // userScope=allUsers runs via AgentScripts.ListAllUsersPackages when the Agent is connected...
        var agentBridge = new FailingAgentBridge(connected: true, lastError: null, onScript: s =>
            new ProcessResult(0, JsonSerializer.Serialize(new { packages = pkgPayload.packages }), ""));
        var agentRunner = new SystemCommandRunner(new ScriptedLauncher((_, _) => new ProcessResult(0, JsonSerializer.Serialize(pkgPayload), "")),
            elevatedBridge: agentBridge, isProcessElevated: () => false, scripted: false);
        var agentPkgCmds = new WindowsDiagnosticsQueryCommands(agentRunner);
        var allUsersOk = await agentPkgCmds.PackagesListAsync(new PackagesListRequest(NameFilter: "YourPhone", UserScope: "allUsers"), ct);
        Assert.Equal(DiagnosticsQueryOutcomes.Ok, allUsersOk.Outcome);
        Assert.Contains(agentBridge.ScriptCalls, s => s.Name == AgentScripts.ListAllUsersPackages);
        using (var doc = JsonDocument.Parse(allUsersOk.Json!))
        {
            Assert.Equal("allUsers", doc.RootElement.GetProperty("userScope").GetString());
            Assert.Equal(1, doc.RootElement.GetProperty("total").GetInt32());
            Assert.False(doc.RootElement.TryGetProperty("warning", out _));
        }

        // ...and falls back to currentUser with a clear warning when the Agent isn't connected.
        var noAgentRunner = new SystemCommandRunner(new ScriptedLauncher((_, _) => new ProcessResult(0, JsonSerializer.Serialize(pkgPayload), "")),
            elevatedBridge: new FailingAgentBridge(connected: false, lastError: "Not connected"), isProcessElevated: () => false, scripted: false);
        var pkgRes = await new WindowsDiagnosticsQueryCommands(noAgentRunner).PackagesListAsync(
            new PackagesListRequest(NameFilter: "YourPhone", UserScope: "allUsers", Include: ["packages", "deploymentLog", "inUse"], ErrorCodeOnly: true), ct);
        Assert.Equal(DiagnosticsQueryOutcomes.Ok, pkgRes.Outcome);
        Assert.DoesNotContain("1111111111-2222222222", pkgRes.Json!);
        using (var doc = JsonDocument.Parse(pkgRes.Json!))
        {
            Assert.Equal("currentUser", doc.RootElement.GetProperty("userScope").GetString());
            Assert.Equal("allUsers", doc.RootElement.GetProperty("requestedUserScope").GetString());
            Assert.Contains("requires the elevated Agent", doc.RootElement.GetProperty("warning").GetString()!);
            var dep = doc.RootElement.GetProperty("deploymentLog");
            Assert.Equal(1, dep.GetArrayLength());
            Assert.Equal(404, dep[0].GetProperty("eventId").GetInt32());
            Assert.Contains("_S-1-5-21-<sid:", dep[0].GetProperty("resultText").GetString()!);
            Assert.Contains("_42.rslc", dep[0].GetProperty("resultText").GetString()!);
            var inUse = doc.RootElement.GetProperty("inUse");
            Assert.Equal(1, inUse.GetArrayLength());
            Assert.Equal(2, inUse[0].GetProperty("count").GetInt32());
            Assert.Equal("PhoneExperienceHost", inUse[0].GetProperty("holdingProcesses")[0].GetProperty("name").GetString());
        }
        var pkgBatch = await pkgCmds.PackagesListAsync(new PackagesListRequest(NameFilter: "YourPhone", Include: ["packages", "inUse"], Compact: true), ct);
        using (var doc = JsonDocument.Parse(pkgBatch.Json!))
            Assert.True(doc.RootElement.TryGetProperty("inUseSkipped", out _));

        // 2b. EventsBreakdown partial: reports raw scannedEvents, matchedEvents, per-log logsScanned, and scanTruncatedReason.
        var partialEvPayload = new
        {
            scanTruncated = true,
            logsScanned = new object[]
            {
                new { log = "System", scanned = 4, truncated = false, error = (string?)null },
                new { log = "Application", scanned = 300, truncated = true, error = (string?)null },
            },
            events = new[]
            {
                new { id = "System:1", atUtc = "2026-12-07T10:00:00Z", log = "System", provider = "Kernel-PnP", eventId = 219, level = 2, message = "WUDFRd failed" },
                new { id = "Application:2", atUtc = "2026-12-07T10:01:00Z", log = "Application", provider = "Other", eventId = 100, level = 2, message = "unrelated noise" },
            },
        };
        var (evPartialCmds, _) = Create((_, _) => new ProcessResult(0, JsonSerializer.Serialize(partialEvPayload), ""));
        var evPartial = await evPartialCmds.EventsBreakdownAsync(new EventsBreakdownRequest(Logs: ["System", "Application"], Text: "WUDFRd"), ct);
        Assert.Equal(DiagnosticsQueryOutcomes.Partial, evPartial.Outcome);
        Assert.Contains("Application", evPartial.Message);
        using (var doc = JsonDocument.Parse(evPartial.Json!))
        {
            Assert.Equal(2, doc.RootElement.GetProperty("scannedEvents").GetInt32());
            Assert.Equal(1, doc.RootElement.GetProperty("matchedEvents").GetInt32());
            Assert.Contains("Application", doc.RootElement.GetProperty("scanTruncatedReason").GetString()!);
            Assert.Equal(2, doc.RootElement.GetProperty("logsScanned").GetArrayLength());
        }

        // 3. PowerRequests: surfaces real Agent error without misleading "Update Remote PC Diagnostics" message.
        var bridge = new FailingAgentBridge(connected: true, lastError: "Agent helper pipe disconnected.");
        var runner = new SystemCommandRunner(new ScriptedLauncher((_, _) => new ProcessResult(0, "", "")), elevatedBridge: bridge, isProcessElevated: () => false, scripted: false);
        var powerCmds = new WindowsDiagnosticsQueryCommands(runner);
        var powerRes = await powerCmds.PowerRequestsAsync(new PowerRequestsRequest(), ct);
        Assert.Equal(DiagnosticsQueryOutcomes.AgentUnavailable, powerRes.Outcome);
        Assert.Contains("Agent helper pipe disconnected", powerRes.Message);
        Assert.DoesNotContain("Update Remote PC Diagnostics", powerRes.Message);
    }

    [Fact]
    public async Task LinuxCommands_EventsProgramsDriversMemoryCrashesAndSubsystems_WorkEndToEnd()
    {
        var ct = TestContext.Current.CancellationToken;
        var tmpDir = Directory.CreateTempSubdirectory("rpcd-linux-q-");
        try
        {
            var rebootFile = Path.Combine(tmpDir.FullName, "reboot-required");
            var rebootPkgs = Path.Combine(tmpDir.FullName, "reboot-required.pkgs");
            var aptLog = Path.Combine(tmpDir.FullName, "history.log");
            var autostartDir = Path.Combine(tmpDir.FullName, "autostart");
            Directory.CreateDirectory(autostartDir);
            await File.WriteAllTextAsync(rebootFile, "*** System restart required ***\n", ct);
            await File.WriteAllTextAsync(rebootPkgs, "linux-image-6.8.0-generic\n", ct);
            await File.WriteAllTextAsync(aptLog,
                $"Start-Date: {DateTime.Now:yyyy-MM-dd HH:mm:ss}\nUpgrade: mesa-vulkan-drivers:amd64 (24.0, 24.1)\nError: Sub-process /usr/bin/dpkg returned an error code (1)\n", ct);
            await File.WriteAllTextAsync(Path.Combine(autostartDir, "tracker.desktop"),
                "[Desktop Entry]\nName=Tracker\nExec=/home/alice/bin/tracker --token secret999\n", ct);

            var paths = new LinuxDiagnosticPaths(rebootFile, rebootPkgs, aptLog, Path.Combine(tmpDir.FullName, "missing-dpkg.log"), autostartDir);
            var (linux, _) = CreateLinux((file, args) => file switch
            {
                "journalctl" when args.Contains("-o") && args.Contains("json") => new ProcessResult(0,
                    "{\"__CURSOR\":\"s=1\",\"__REALTIME_TIMESTAMP\":\"1796640000000000\",\"_SYSTEMD_UNIT\":\"kernel\",\"PRIORITY\":\"3\",\"MESSAGE\":\"firefox[1234]: segfault at 0 ip 00007f in libxul.so\"}\n" +
                    "{\"__CURSOR\":\"s=2\",\"__REALTIME_TIMESTAMP\":\"1796640060000000\",\"_SYSTEMD_UNIT\":\"myapp.service\",\"PRIORITY\":\"3\",\"_COMM\":\"myapp\",\"MESSAGE\":\"Unhandled System.IO.IOException: /home/alice/data.db locked\"}\n", ""),
                "journalctl" => new ProcessResult(0, "2026-12-07T10:00:00Z host kernel: nvidia 0000:01:00.0: GPU initialized\n", ""),
                "dpkg-query" => new ProcessResult(0,
                    "firefox\t133.0\tamd64\tMozilla\tweb\n" +
                    "libssl3\t3.0.13\tamd64\tUbuntu\tlibs\n", ""),
                "flatpak" when args.Any(a => a.Contains("installation")) => new ProcessResult(0,
                    "org.mozilla.firefox\tFirefox\t133.0\tflathub\tapp/org.mozilla.firefox/x86_64/stable\tsystem\n" +
                    "org.freedesktop.Platform\tPlatform\t24.08\tflathub\truntime/org.freedesktop.Platform/x86_64/24.08\tsystem\n", ""),
                "flatpak" => new ProcessResult(0,
                    "org.mozilla.firefox\t133.0\tflathub\tapp/org.mozilla.firefox/x86_64/stable\n" +
                    "org.freedesktop.Platform\t24.08\tflathub\truntime/org.freedesktop.Platform/x86_64/24.08\n", ""),
                "snap" => new ProcessResult(0, "Name Version Rev Tracking Publisher Notes\ncore22 20261101 100 latest/stable canonical base\ncode 1.95 200 latest/stable vscode classic\n", ""),
                "lspci" => new ProcessResult(0,
                    "01:00.0 VGA compatible controller [0300]: NVIDIA Corporation GA102 [GeForce RTX 3090] [10de:2204] (rev a1)\n" +
                    "\tKernel driver in use: nvidia\n" +
                    "\tKernel modules: nvidiafb, nouveau, nvidia\n", ""),
                "modinfo" => new ProcessResult(0, "filename: /lib/modules/6.8/nvidia.ko\nversion: 560.35.03\nsigner: Ubuntu Secure Boot\n", ""),
                "ps" => new ProcessResult(0,
                    " 100 chrome 307200 1000000 12 3600 45 /home/alice/chrome --token secret999\n" +
                    " 101 chrome 409600 1200000 14 3500 50 /home/alice/chrome --type=renderer\n", ""),
                "free" => new ProcessResult(0,
                    "               total        used        free      shared  buff/cache   available\n" +
                    "Mem:     17179869184  8589934592  4294967296   104857600  4294967296  8589934592\n", ""),
                "coredumpctl" => new ProcessResult(0,
                    "[{\"time\":1796640000000000,\"pid\":1234,\"sig\":11,\"exe\":\"/home/alice/bin/firefox\",\"corefile\":\"present\",\"size\":10485760}]", ""),
                "systemctl" when args.Contains("list-unit-files") => new ProcessResult(0, "ssh.service enabled enabled\n", ""),
                "systemctl" when args.Contains("list-timers") => new ProcessResult(0, "Mon 2026-12-07 12:00:00 UTC 1h left Mon 2026-12-07 11:00:00 UTC 1h ago apt-daily.timer apt-daily.service\n", ""),
                "systemd-inhibit" => new ProcessResult(0,
                    "[{\"who\":\"/home/alice/app\",\"uid\":1000,\"user\":\"alice\",\"pid\":42,\"comm\":\"app\",\"what\":\"idle:sleep\",\"why\":\"Video playback\",\"mode\":\"block\"}]", ""),
                _ => new ProcessResult(1, "", "not mocked"),
            }, paths);

            // Events: rejects bad unit, parses segfault & masks /home/alice/
            var badEv = await linux.EventsBreakdownAsync(new EventsBreakdownRequest(Logs: ["bad unit; rm -rf"]), ct);
            Assert.Equal(DiagnosticsQueryOutcomes.InvalidArgument, badEv.Outcome);
            var ev = await linux.EventsBreakdownAsync(new EventsBreakdownRequest(ParseExceptions: true), ct);
            Assert.Equal(DiagnosticsQueryOutcomes.Ok, ev.Outcome);
            using (var doc = JsonDocument.Parse(ev.Json!))
            {
                Assert.Equal(2, doc.RootElement.GetProperty("totalGroups").GetInt32());
                Assert.DoesNotContain("alice", ev.Json!, StringComparison.OrdinalIgnoreCase);
            }

            // Programs: skips lib* & flatpak runtimes by default
            var progs = await linux.ProgramsListAsync(new ProgramsListRequest(IncludeFrameworks: false), ct);
            using (var doc = JsonDocument.Parse(progs.Json!))
                Assert.Equal(2, doc.RootElement.GetProperty("matched").GetInt32()); // firefox (dpkg) + org.mozilla.firefox (flatpak)

            // Drivers: parses lspci + modinfo + kernel events + explicit catalog unavailable
            var drv = await linux.DriversLookupAsync(new DriversLookupRequest(HardwareId: "10de:2204", Include: ["installed", "problem", "metadata", "events", "catalog"]), ct);
            using (var doc = JsonDocument.Parse(drv.Json!))
            {
                var d0 = doc.RootElement.GetProperty("installed")[0];
                Assert.Equal("nvidia", d0.GetProperty("provider").GetString());
                Assert.Equal("560.35.03", d0.GetProperty("version").GetString());
                Assert.Equal(1, doc.RootElement.GetProperty("events").GetArrayLength());
                Assert.Equal("unavailable", doc.RootElement.GetProperty("catalog").GetProperty("status").GetString());
            }

            // Process memory: groups chrome + redacts token & /home/alice
            var mem = await linux.ProcessesMemoryAsync(new ProcessesMemoryRequest(GroupByApp: true, IncludeDetails: true, IncludeCommandLine: true), ct);
            using (var doc = JsonDocument.Parse(mem.Json!))
            {
                var app = doc.RootElement.GetProperty("apps")[0];
                Assert.Equal("chrome", app.GetProperty("app").GetString());
                Assert.Equal(2, app.GetProperty("pidCount").GetInt32());
                Assert.Equal(700.0, app.GetProperty("privateMB").GetDouble());
                Assert.DoesNotContain("secret999", mem.Json!);
                Assert.DoesNotContain("alice", mem.Json!, StringComparison.OrdinalIgnoreCase);
            }

            // Crashes: coredumpctl SIGSEGV + single crashId lookup
            var cr = await linux.CrashesDetailsAsync(new CrashesDetailsRequest(ExceptionCode: "SIGSEGV"), ct);
            string crashId;
            using (var doc = JsonDocument.Parse(cr.Json!))
            {
                var g = doc.RootElement.GetProperty("groups")[0];
                Assert.Equal("firefox", g.GetProperty("app").GetString());
                crashId = g.GetProperty("crashIds")[0].GetString()!;
            }
            var crDetail = await linux.CrashesDetailsAsync(new CrashesDetailsRequest(CrashId: crashId), ct);
            using (var doc = JsonDocument.Parse(crDetail.Json!))
            {
                Assert.True(doc.RootElement.GetProperty("found").GetBoolean());
                Assert.True(doc.RootElement.GetProperty("dumpAvailable").GetBoolean());
                Assert.DoesNotContain("alice", crDetail.Json!, StringComparison.OrdinalIgnoreCase);
            }

            // Packages: flatpak + snap (skips runtimes/core22 when includeFrameworks=false)
            var pkgs = await linux.PackagesListAsync(new PackagesListRequest(IncludeFrameworks: false), ct);
            using (var doc = JsonDocument.Parse(pkgs.Json!))
                Assert.Equal(2, doc.RootElement.GetProperty("total").GetInt32());

            // Updates: reboot-required + apt history error
            var upd = await linux.UpdatesLogAsync(new UpdatesLogRequest(Sources: ["apt"], Mode: "summary"), ct);
            using (var doc = JsonDocument.Parse(upd.Json!))
            {
                var s = doc.RootElement.GetProperty("summary");
                Assert.True(s.GetProperty("pendingRestart").GetBoolean());
                Assert.Equal("mesa-vulkan-drivers", s.GetProperty("failuresByUpdate")[0].GetProperty("updateId").GetString());
            }

            // Startup: service + timer + autostart desktop entry (redacted)
            var startup = await linux.StartupListAsync(new StartupListRequest(), ct);
            using (var doc = JsonDocument.Parse(startup.Json!))
            {
                Assert.Equal(3, doc.RootElement.GetProperty("total").GetInt32());
                Assert.DoesNotContain("secret999", startup.Json!);
                Assert.DoesNotContain("alice", startup.Json!, StringComparison.OrdinalIgnoreCase);
            }

            // Power requests: systemd-inhibit mapped to display
            var pwr = await linux.PowerRequestsAsync(new PowerRequestsRequest(), ct);
            using (var doc = JsonDocument.Parse(pwr.Json!))
            {
                var r0 = doc.RootElement.GetProperty("requests")[0];
                Assert.Equal("display", r0.GetProperty("type").GetString());
                Assert.Equal("Video playback", r0.GetProperty("reason").GetString());
                Assert.DoesNotContain("alice", pwr.Json!, StringComparison.OrdinalIgnoreCase);
            }

            // Unsupported platform fallback (macOS placeholder)
            var mac = new UnsupportedDiagnosticsQueryCommands(PlatformKind.MacOS);
            var macReply = await mac.PowerRequestsAsync(new PowerRequestsRequest(), ct);
            Assert.Equal(DiagnosticsQueryOutcomes.Unavailable, macReply.Outcome);
        }
        finally
        {
            try { tmpDir.Delete(true); } catch { }
        }
    }
}
