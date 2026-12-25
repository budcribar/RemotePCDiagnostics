using System.Text.Json;
using System.Text.Json.Nodes;
using RemotePCDiagnostics.Agent.Grpc;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Battery;
using RemotePCDiagnostics.Core.Cooling;
using RemotePCDiagnostics.Core.Drivers;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Storage;
using RemotePCDiagnostics.Core.Stress;
using Xunit;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// An action's answer crosses the Agent's pipe as a typed detail, not as JSON in std_out, and the app reads back exactly what the Agent
/// found. Every field has a value here that isn't its default, so a field left out of either mapping fails.
/// </summary>
public sealed class AgentTypedAnswersTests
{
    private static readonly DateTimeOffset At = new(2026, 12, 23, 18, 30, 15, 250, TimeSpan.Zero);

    private static readonly SelfTestAnswer DecodedDrive = new()
    {
        KeepingAwake = true,
        Drives =
        [
            new() { Disk = 1, Model = "Disk A", Bus = "Sata", Protocol = "ata", SmartData = "00FFA1", SelfTestLog = "0102" },
            new() { Disk = 2, Model = "Disk B", Bus = "Nvme", Protocol = "nvme", NvmeOacs = 0x17, NvmeExtendedMinutes = 40, Error = "busy" },
            new()
            {
                Disk = 3, Model = "Disk C", Bus = "Sata", Protocol = "ata",
                Decoded = new SelfTestDriveState(3, "Disk C", "Sata", SelfTestProtocol.Ata, "not here", 2, 90, SelfTestKind.Extended, 30,
                    [new(SelfTestKind.Short, "Short", SelfTestOutcome.FailedRead, 10, 1234, ulong.MaxValue, 3, "0x7"), new(null, "Conveyance", SelfTestOutcome.Unknown, 0, 1, null)],
                    SelfTestOutcome.Passed, "log unreadable"),
            },
        ],
    };

    public static TheoryData<string, string[], string> Answers() => new()
    {
        { AgentScripts.MemoryDiagnostic, ["status"], new MemoryDiagnosticAnswer
            { Scheduled = true, RequestedAtUtc = At, Mix = OfflineMemoryMix.Extended, BitLockerOn = true, RecoveryPassword = false, FastStartup = true, BootTimeUtc = At.AddDays(-1) }.ToJson() },
        { AgentScripts.MemoryDiagnostic, ["status"], new MemoryDiagnosticAnswer().ToJson() },
        { AgentScripts.DiskReadScan, ["status", "1"], new DiskScanStatus
            {
                Disk = 1, Mode = "full", State = DiskScanStatus.TimeLimit, Error = "gone", SizeBytes = 2_000_000_000_000, SectorBytes = 512, Media = "HDD", SlowMs = 150,
                Planned = 900, Read = 800, Unreadable = 3, Retried = 4, Slow = 5, MaxLatencyMs = 812.5, AverageLatencyMs = 6.25, BytesRead = 7_000_000_000, ElapsedSeconds = 60.5,
                ThrottledSeconds = 2.5, Throttle = "hot", Map = "..x!", BadBlocks = [new(123456789012, 8, 23, "Data error (cyclic redundancy check).", "C:")],
            }.ToJson() },
        { AgentScripts.DiskReadScan, ["status", "0"], new DiskScanStatus().ToJson() },
        { AgentScripts.DriveSelfTest, ["list"], DecodedDrive.ToJson() },
        { AgentScripts.CoolingModes, ["list"], new CoolingModesAnswer(
            [
                new(CoolingModes.WindowsKind, "Windows power mode", "a", [new("a", "Balanced"), new("b", "Best performance")]),
                new(CoolingModes.MakerKind, "HP thermal profile", null, [], "Not on this PC."),
                new(CoolingModes.FanMaxKind, "Fans", "on", [new("on", "On")]),
            ], "refused", false).ToJson() },
        { AgentScripts.BatteryDrainPower, ["status"], new BatteryDrainPowerAnswer(true, [new("Sleep", 900, 0), new("Dim", null, null)], At, 60, "kept").ToJson() },
        { AgentScripts.SleepStudy, [], new SleepStudyAnswer(4, [new("svc", "Activator", 12.5, 3, true)]).ToJson() },
        { AgentScripts.ListAllUsersPackages, ["true"], JsonSerializer.Serialize(new AllUsersPackagesPayload(
            [new("Contoso.App", "App", "Contoso.App_1.2.3.4_x64__abc", "1.2.3.4", "CN=Contoso", "X64", true, @"C:\Program Files\WindowsApps\a", 2)])) },
        { AgentScripts.ShadowStorage, ["read", "C"], JsonSerializer.Serialize(new ShadowStorageAnswer("C", true, ulong.MaxValue, 5, 6, 7, true)) },
        { AgentScripts.CleanTemp, [], """{"RemovedFiles":12,"FreedBytes":3456789012}""" },
        { AgentScripts.StopProcess, ["chrome"], """{"FreedMemoryBytes":104857600}""" },
        { AgentScripts.WindowsUpdate, ["drivers"], """{"Count":2,"Installed":1,"InstallResult":3,"HResult":-2145107924,"RebootRequired":true,"Titles":["A","B"],"Error":"Download: x"}""" },
        { AgentScripts.WindowsUpdate, ["software"], """{"Count":0,"Installed":0,"InstallResult":-1,"HResult":0,"RebootRequired":false,"Titles":[]}""" },
        { AgentScripts.InstallUpdate, ["748279c7-4309-452c-8b30-e02ec52e498f"],
            """{"Found":true,"Installed":true,"DownloadResult":2,"ResultCode":2,"HResult":5,"RebootRequired":true,"Title":"KB1","Error":"why"}""" },
        { AgentScripts.InstallUpdate, ["748279c7-4309-452c-8b30-e02ec52e498f"],
            """{"Found":false,"Installed":false,"DownloadResult":-1,"ResultCode":-1,"HResult":0,"RebootRequired":false,"Title":"","Error":""}""" },
        { AgentScripts.InstallDotNetSdk, ["11"], """{"SdkVersion":"11.0.100","InstallDir":"C:\\Program Files\\dotnet","AlreadyInstalled":false,"ExitCode":3010}""" },
        { AgentScripts.InstallDotNetSdk, ["11"], """{"SdkVersion":"11.0.100","InstallDir":"C:\\Program Files\\dotnet","AlreadyInstalled":true}""" },
        { AgentScripts.SystemProtection, ["checkpoint", "C"], """{"Created":true,"Count":4}""" },
        { AgentScripts.InstallVendorDriver, ["stage", "hp", "sp150000", "https://ftp.hp.com/pub/softpaq/sp150001-150500/sp150000.exe"],
            """{"vendor":"HP","packageId":"sp150000","stagedBytes":5000000000,"sha256":"ab12"}""" },
        { AgentScripts.InstallVendorDriver, ["install", "HP", "sp150000", new string('a', 64)], JsonSerializer.Serialize(new
            {
                vendor = "HP", packageId = "sp150000", exitCode = 3010, rebootRequired = true, method = "vendorInstaller", forceDiagnostic = "note", setupApiInspected = true,
                outcome = VendorDriverOutcomes.Partial, outcomeReason = "one of two", rebootComponents = new[] { "Audio" },
                infResults = new[] { new VendorInfInstallResult("a.inf", "oem1.inf", "1.2", "ok", 0, true, true, true, "PCI\\X", "Audio", "p.inf", "n.inf", "1.0", "1.2") },
                pnputilCalls = new[] { new VendorPnpUtilCall("/add-driver a.inf", 259) },
            }) },
        { AgentScripts.InstallVendorDriver, ["install", "HP", "sp150000", new string('a', 64)],
            """{"vendor":"HP","packageId":"sp150000","exitCode":1,"rebootRequired":false,"method":"pnputil","forceDiagnostic":null}""" },
    };

    [Theory]
    [MemberData(nameof(Answers))]
    public async Task An_answer_crosses_the_pipe_typed_and_reads_the_same_in_the_app(string script, string[] args, string answer)
    {
        var (result, lines) = await RunAsync(AgentScripts.Of(script, args), new ProcessResult(0, answer, ""));

        Assert.Equal(0, result.ExitCode);
        AssertSame(answer, result.StdOut);
        Assert.Empty(lines); // the app passes on whatever std_out held: nothing did
    }

    [Fact]
    public async Task A_failed_install_still_gives_its_answer()
    {
        const string Answer = """{"vendor":"HP","packageId":"sp150000","exitCode":5,"rebootRequired":false,"method":"vendorInstaller"}""";
        var (result, _) = await RunAsync(AgentScripts.Of(AgentScripts.InstallVendorDriver, "install", "HP", "sp150000", new string('a', 64)), new ProcessResult(1, Answer, "The installer failed."));

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("The installer failed.", result.StdErr);
        Assert.Equal(5, JsonNode.Parse(result.StdOut)!["exitCode"]!.GetValue<int>());
    }

    [Fact]
    public async Task Text_that_is_no_answer_stays_text()
    {
        var (result, _) = await RunAsync(AgentScripts.Of(AgentScripts.SecurityRead, SecurityFixes.Llmnr), new ProcessResult(0, "0", ""));
        Assert.Equal("0", result.StdOut);

        (result, _) = await RunAsync(AgentScripts.Of(AgentScripts.SleepStudy), new ProcessResult(0, "No report.", ""));
        Assert.Equal("No report.", result.StdOut);
    }

    /// <summary>The self-test outcomes are mapped by their order, so the two lists have to stay the same.</summary>
    [Fact]
    public void Self_test_outcomes_have_the_same_names_in_the_contract() =>
        Assert.Equal(["Unspecified", .. Enum.GetNames<SelfTestOutcome>()], Enum.GetNames<Agent.Grpc.V1.SelfTestOutcome>());

    private static async Task<(ProcessResult Result, List<string> Lines)> RunAsync(AdminPipeScript script, ProcessResult answer)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        cts.CancelAfter(TimeSpan.FromSeconds(20));
        var lines = new List<string>();
        ProcessResult result;
        var (server, task, client) = await GrpcTestHarness.StartLegacyTupleAsync(
            new AgentControlHandlerDependencies { ProcessLauncher = new ScriptedLauncher((_, _) => answer) }, cts.Token);
        using (server)
        {
            using (client) result = await client.RunAgentScriptAsync(script, TimeSpan.FromSeconds(10), cts.Token, lines.Add);
            await task;
        }
        return (result, lines);
    }

    /// <summary>The same JSON; to every reader a null, an empty list and a missing property mean the same, and a name's case doesn't matter.</summary>
    private static void AssertSame(string expected, string actual)
    {
        var (a, b) = (Trim(JsonNode.Parse(expected)), Trim(JsonNode.Parse(actual)));
        Assert.True(JsonNode.DeepEquals(a, b), $"Expected {a?.ToJsonString()}\nActual   {b?.ToJsonString()}");
    }

    private static JsonNode? Trim(JsonNode? node)
    {
        switch (node)
        {
            case JsonObject o:
                var kept = new JsonObject();
                foreach (var (name, value) in o)
                    if (value is not null and not JsonArray { Count: 0 } && !(name == "setupApiInspected" && !value.GetValue<bool>()))
                        kept[name.ToLowerInvariant()] = Trim(value);
                return kept;
            case JsonArray list: return new JsonArray([.. list.Select(Trim)]);
            default: return node?.DeepClone();
        }
    }
}
