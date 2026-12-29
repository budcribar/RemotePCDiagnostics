using System.Diagnostics;
using System.Xml.Linq;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Agent.Grpc.Security;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

public sealed class AdminHelperAndElevationTests
{
    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "RemotePCDiagnostics.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repository root containing RemotePCDiagnostics.sln.");
    }

    private sealed class RecordingLauncher(Func<string, IReadOnlyList<string>, ProcessResult>? handler = null) : IProcessLauncher
    {
        public List<(string FileName, IReadOnlyList<string> Arguments)> Calls { get; } = [];

        public Task<ProcessResult> RunAsync(
            string fileName,
            IReadOnlyList<string> arguments,
            TimeSpan timeout,
            CancellationToken cancellationToken)
        {
            Calls.Add((fileName, arguments.ToArray()));
            var result = handler is not null
                ? handler(fileName, arguments)
                : new ProcessResult(0, "ok", "");
            return Task.FromResult(result);
        }
    }

    private sealed class FakeBridge(bool connected, Func<string, IReadOnlyList<string>, ProcessResult?> handler) : IElevatedCommandBridge
    {
        public bool IsConnected { get; set; } = connected;
        public List<(string FileName, IReadOnlyList<string> Arguments)> Calls { get; } = [];
        public List<AdminPipeScript> Scripts { get; } = [];
        public bool ScriptThrows { get; set; }

        public Task<ProcessResult> RunAgentScriptAsync(AdminPipeScript script, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null)
        {
            if (ScriptThrows) throw new IOException("pipe is broken");
            Scripts.Add(script);
            return Task.FromResult(new ProcessResult(0, "done", ""));
        }

        public Task<ProcessResult?> RunElevatedAsync(
            string fileName,
            IReadOnlyList<string> arguments,
            TimeSpan timeout,
            CancellationToken ct,
            Action<string>? outputLine = null)
        {
            Calls.Add((fileName, arguments.ToArray()));
            var result = handler(fileName, arguments);
            if (result is not null && outputLine is not null && !string.IsNullOrEmpty(result.StdOut))
            {
                foreach (var line in result.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                    outputLine(line);
            }
            return Task.FromResult(result);
        }

        public Task<SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default)
        {
            return Task.FromResult<SensorSnapshot?>(null);
        }

        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default)
        {
            return Task.FromResult<IReadOnlyList<DriveHealth>?>(null);
        }
    }

    [Fact]
    public void AdminCommandAllowlist_AllowsSystemRepairToolsAndRejectsSpoofedOrArbitraryBinaries()
    {
        Assert.True(AdminCommandAllowlist.TryResolveSystemTool("sfc.exe", out var sfc));
        Assert.EndsWith("sfc.exe", sfc, StringComparison.OrdinalIgnoreCase);

        Assert.True(AdminCommandAllowlist.TryResolveSystemTool("DISM.exe", out var dism));
        Assert.EndsWith("DISM.exe", dism, StringComparison.OrdinalIgnoreCase);

        // Not PowerShell: the Agent runs only its own scripts (agent_script), never one the app sends.
        Assert.False(AdminCommandAllowlist.TryResolveSystemTool(SystemCommandRunner.PowerShell, out _));

        // Rejects non-allowlisted tools even in System32.
        Assert.False(AdminCommandAllowlist.TryResolveSystemTool("cmd.exe", out _));
        Assert.False(AdminCommandAllowlist.TryResolveSystemTool("calc.exe", out _));
        Assert.False(AdminCommandAllowlist.TryResolveSystemTool("", out _));

        // Rejects spoofed paths outside Environment.SystemDirectory when SystemDirectory is populated.
        if (!string.IsNullOrEmpty(Environment.SystemDirectory))
        {
            var spoofed = Path.Combine(Path.GetTempPath(), "sfc.exe");
            Assert.False(AdminCommandAllowlist.TryResolveSystemTool(spoofed, out _));
        }
    }

    [Fact]
    public async Task GrpcServerAndClient_ExecuteAllowlistedCommandsAndRejectDisallowedOnes()
    {
        var launcher = new RecordingLauncher((exe, args) =>
            new ProcessResult(0, $"ran:{Path.GetFileName(exe)} {string.Join(' ', args)}", ""));

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using var harness = await GrpcTestHarness.StartAsync(
            new AgentControlHandlerDependencies { ProcessLauncher = launcher },
            cts.Token);

        Assert.True(harness.Bridge.IsConnected);

        var allowed = await harness.Bridge.RunElevatedAsync("ipconfig.exe", ["/flushdns"], TimeSpan.FromSeconds(10), cts.Token);
        Assert.NotNull(allowed);
        Assert.Equal(0, allowed.ExitCode);
        Assert.Contains("ipconfig.exe /flushdns", allowed.StdOut, StringComparison.OrdinalIgnoreCase);
        Assert.Single(launcher.Calls);

        var denied = await harness.Bridge.RunElevatedAsync("notepad.exe", [], TimeSpan.FromSeconds(10), cts.Token);
        Assert.Null(denied);
        Assert.Single(launcher.Calls);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AgentServicePipe_GivesStandardUsersOnlyReadOps(bool clientIsAdmin)
    {
        var launcher = new RecordingLauncher((exe, args) => new ProcessResult(0, "ran", ""));
        var journalPath = Path.Combine(Path.GetTempPath(), $"rpd-svc-{Guid.NewGuid():N}.json");
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try
        {
            await using var harness = await GrpcTestHarness.StartAsync(
                new AgentControlHandlerDependencies
                {
                    ProcessLauncher = launcher,
                    ChangeJournalFactory = () => new RemotePCDiagnostics.Core.Changes.FileChangeJournal(journalPath, null),
                },
                cts.Token,
                restricted: !clientIsAdmin);

            var run = await harness.Bridge.RunElevatedAsync("ipconfig.exe", ["/flushdns"], TimeSpan.FromSeconds(10), cts.Token);
            if (clientIsAdmin)
            {
                Assert.NotNull(run);
                Assert.Equal(0, run.ExitCode);
                Assert.Single(launcher.Calls);
            }
            else
            {
                Assert.Null(run);
                Assert.Empty(launcher.Calls);
                Assert.Contains("standard-user", harness.Bridge.LastCommandError ?? "", StringComparison.OrdinalIgnoreCase);
            }

            // Reads still work for everyone.
            Assert.NotNull(await harness.Bridge.ReadChangeJournalAsync(cts.Token));
        }
        finally
        {
            try { File.Delete(journalPath); } catch { }
        }
    }

    [Fact]
    public void AgentServicePipe_ReadOnlyOpsChangeNothing()
    {
        string[] changing =
        [
            "/rpcd.agent.v1.AgentControl/PrepareMachine",
            "/rpcd.agent.v1.AgentControl/ManageService",
            "/rpcd.agent.v1.AgentControl/ApplySystemSetting",
            "/rpcd.agent.v1.AgentControl/ApplyMachineTweak",
            "/rpcd.agent.v1.AgentControl/SetPowerSetting",
            "/rpcd.agent.v1.AgentControl/SyncSystemTime",
            "/rpcd.agent.v1.AgentControl/ManageShutdown",
            "/rpcd.agent.v1.AgentControl/RemoveAppx",
            "/rpcd.agent.v1.AgentControl/KeepReinstalledAppx",
            "/rpcd.agent.v1.AgentControl/RunUninstaller",
            "/rpcd.agent.v1.AgentControl/SetScheduledTask",
            "/rpcd.agent.v1.AgentControl/SetTaskWakeToRun",
            "/rpcd.agent.v1.AgentControl/ManageResumeTask",
            "/rpcd.agent.v1.AgentControl/ManageSecuritySetting",
            "/rpcd.agent.v1.AgentControl/ApplyLinuxHardening",
            "/rpcd.agent.v1.AgentControl/OptimizeVolumes",
            "/rpcd.agent.v1.AgentControl/InstallOsUpdates",
            "/rpcd.agent.v1.AgentControl/CleanTempFiles",
            "/rpcd.agent.v1.AgentControl/StopProcess",
            "/rpcd.agent.v1.AgentControl/AnalyzeCrashDump",
            "/rpcd.agent.v1.AgentControl/SetCapturePrivacy",
            "/rpcd.agent.v1.AgentControl/ManageAudioServices",
            "/rpcd.agent.v1.AgentControl/InstallDotNetSdk",
            "/rpcd.agent.v1.AgentControl/ManageHpBatteryCharge",
            "/rpcd.agent.v1.AgentControl/ManageMemoryDiagnostic",
            "/rpcd.agent.v1.AgentControl/ManageDiskReadScan",
            "/rpcd.agent.v1.AgentControl/ManageDriveSelfTest",
            "/rpcd.agent.v1.AgentControl/ManageCoolingModes",
            "/rpcd.agent.v1.AgentControl/ManageBatteryDrainPower",
            "/rpcd.agent.v1.AgentControl/RunSleepStudy",
            "/rpcd.agent.v1.AgentControl/ListAllUsersPackages",
            "/rpcd.agent.v1.AgentControl/ManageVendorDriver",
            "/rpcd.agent.v1.AgentControl/ManageSystemProtection",
            "/rpcd.agent.v1.AgentControl/ManageShadowStorage",
            "/rpcd.agent.v1.AgentControl/RunSecurityAudit",
            "/rpcd.agent.v1.AgentControl/SelfUpdate",
            "/rpcd.agent.v1.AgentControl/UpdateRpcd",
            "/rpcd.agent.v1.AgentControl/StartModuleHost",
            "/rpcd.agent.v1.AgentControl/WriteState",
            "/rpcd.agent.v1.AgentControl/AddJournalEntry",
            "/rpcd.agent.v1.AgentControl/RemoveJournalEntry",
            "/rpcd.agent.v1.AgentControl/SuspendBitLocker",
            "/rpcd.agent.v1.AgentControl/InstallFirmware",
        ];
        foreach (var method in changing)
            Assert.False(ReadOnlyOpsInterceptor.AllowedMethods.Contains(method), method);
    }

    [Fact]
    public void ElevationService_RestrictedAgentClientIsNotAdminCapable()
    {
        // HasAdminCapabilities needs an Agent that does repairs for this user, never the app's own elevation.
        using var elevation = new ElevationService(new SessionContext(SessionMode.Local), isProcessElevated: () => true,
            customConnector: (_, _) => throw new IOException("none"));
        Assert.False(elevation.HasAdminCapabilities);
    }

    [Fact]
    public async Task ElevationService_StoreEditionNeverStartsTheBundledAgentElevated()
    {
        // The Store package ships Agent.exe next to the app, but without allowElevation it must never be started with a UAC prompt.
        var dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "rpcd-store-elev-" + Guid.NewGuid().ToString("N"))).FullName;
        try
        {
            File.WriteAllText(Path.Combine(dir, ElevationService.AdminHelperExeName), "");
            var noAgentMsi = Path.Combine(dir, "not-installed", ElevationService.AdminHelperExeName);
            using var elevation = new ElevationService(new SessionContext(SessionMode.Local), baseDirectory: dir, isProcessElevated: () => false,
                installedAgentExePath: noAgentMsi, canStartHelper: false);
            Assert.False(((IElevationContext)elevation).CanStartHelper);
            var r = await elevation.EnableAdminModeAsync();
            Assert.False(r.Success);
            Assert.False(r.Cancelled);
            Assert.Equal(ElevationService.NoHelperInStoreEdition, r.Message);
            Assert.False(elevation.IsAdminHelperConnected);
            Assert.True(((IElevationContext)new ElevationService(new SessionContext(SessionMode.Local), baseDirectory: dir)).CanStartHelper);
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    private sealed class FakeAgentService(AgentServiceState state, bool starts = true) : IAgentService
    {
        public int Starts;
        public AgentServiceState State { get; set; } = state;
        public bool TryStart(out string? problem)
        {
            Starts++;
            problem = starts ? null : "Windows error 5";
            if (starts) State = AgentServiceState.Running;
            return starts;
        }
    }

    [Theory]
    [InlineData(AgentServiceState.NotInstalled)]
    [InlineData(AgentServiceState.Stopped)]
    [InlineData(AgentServiceState.Running)]
    [InlineData(AgentServiceState.Unknown)]
    public async Task ElevationService_StoreEditionNeverStartsAnAgentExe(AgentServiceState state)
    {
        // Neither its own packaged copy nor one the Agent MSI installed: starting either shows a UAC prompt.
        var dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "rpcd-store-msi-" + Guid.NewGuid().ToString("N"))).FullName;
        try
        {
            File.WriteAllText(Path.Combine(dir, ElevationService.AdminHelperExeName), "");
            var installed = Path.Combine(Directory.CreateDirectory(Path.Combine(dir, "RemotePCDiagnosticsAgent")).FullName, ElevationService.AdminHelperExeName);
            File.WriteAllText(installed, "");
            var started = 0;
            var service = new FakeAgentService(state, starts: false);
            using var elevation = new ElevationService(new SessionContext(SessionMode.Local), baseDirectory: dir, isProcessElevated: () => false,
                customConnector: (_, _) => { started++; throw new IOException("started an Agent.exe"); },
                installedAgentExePath: installed, canStartHelper: false, agentService: service);
            Assert.False(((IElevationContext)elevation).CanStartHelper);
            var r = await elevation.EnableAdminModeAsync();
            Assert.False(r.Success);
            Assert.Equal(ElevationService.AgentDidNotStart, r.Message);
            Assert.Equal(0, started);
            Assert.Equal(state == AgentServiceState.Stopped ? 1 : 0, service.Starts);
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public async Task ElevationService_starting_a_stopped_agent_never_falls_back_to_a_prompt()
    {
        var started = 0;
        var service = new FakeAgentService(AgentServiceState.Stopped, starts: false);
        using var elevation = new ElevationService(new SessionContext(SessionMode.Local), isProcessElevated: () => false,
            customConnector: (_, _) => { started++; throw new IOException("started an Agent.exe"); }, agentService: service); // Setup edition
        Assert.True(elevation.AgentStopped);
        Assert.False(elevation.AgentReady);
        Assert.False((await elevation.StartAgentAsync()).Success);
        Assert.Equal((1, 0), (service.Starts, started));

        service.State = AgentServiceState.Running; // on its way up: what needs it isn't hidden for that moment
        Assert.True(elevation.AgentReady);
        Assert.False(elevation.AgentStopped);
        service.State = AgentServiceState.NotInstalled;
        Assert.False(elevation.AgentReady);
        Assert.False(elevation.AgentStopped);
    }

    [Fact]
    public async Task SystemCommandRunner_RoutesThroughElevatedBridgeOnlyWhenUnelevatedAndConnected()
    {
        var local = new RecordingLauncher((_, _) => new ProcessResult(0, "local", ""));
        var lines = new List<string>();
        var bridge = new FakeBridge(connected: true, (_, _) => new ProcessResult(0, "elevated-line-1\nelevated-line-2", ""));
        var sfc = SystemCommandRunner.SystemTool("sfc.exe");

        var unElevatedRunner = new SystemCommandRunner(
            launcher: local,
            elevatedBridge: bridge,
            isProcessElevated: () => false);

        var res = await unElevatedRunner.RunAsync(sfc, ["/verifyonly"], TimeSpan.FromSeconds(10), CancellationToken.None, lines.Add);
        Assert.NotNull(res);
        Assert.Contains("elevated-line-1", res!.StdOut);
        Assert.Equal(["elevated-line-1", "elevated-line-2"], lines);
        Assert.Single(bridge.Calls);
        Assert.Empty(local.Calls);

        // PowerShell is never sent to the Agent: it runs with the app's own rights.
        var ps = await unElevatedRunner.RunPowerShellAsync("Write-Output 'ok'", CancellationToken.None);
        Assert.Equal("local", ps!.StdOut);
        Assert.Single(bridge.Calls);
        Assert.Single(local.Calls);

        // When already elevated, runs directly without crossing the bridge.
        var elevatedRunner = new SystemCommandRunner(
            launcher: local,
            elevatedBridge: bridge,
            isProcessElevated: () => true);

        var directRes = await elevatedRunner.RunAsync(sfc, ["/verifyonly"], CancellationToken.None);
        Assert.NotNull(directRes);
        Assert.Equal("local", directRes!.StdOut);
        Assert.Single(bridge.Calls);
        Assert.Equal(2, local.Calls.Count);

        // Without the Agent the tool runs with the app's own rights (and Windows refuses what needs more).
        bridge.IsConnected = false;
        var notConnected = await unElevatedRunner.RunAsync(sfc, ["/verifyonly"], CancellationToken.None);
        Assert.Equal("local", notConnected!.StdOut);
        Assert.Equal(3, local.Calls.Count);
    }

    [Theory]
    [InlineData(true)]   // the pipe broke
    [InlineData(false)]  // the Agent refused it (an older Agent, or arguments it doesn't allow)
    public async Task SystemCommandRunner_WhenTheAgentCallFails_DoesNotRunTheToolItself_AndSaysToTurnOnAdminRepairMode(bool throws)
    {
        var local = new RecordingLauncher((_, _) => new ProcessResult(0, "local", ""));
        var bridge = new FakeBridge(connected: true, (_, _) => throws ? throw new IOException("pipe is broken") : null);
        var runner = new SystemCommandRunner(launcher: local, elevatedBridge: bridge, isProcessElevated: () => false);

        var res = await runner.RunAsync(SystemCommandRunner.SystemTool("dism.exe"), ["/Online", "/Cleanup-Image", "/ScanHealth"], CancellationToken.None);

        Assert.Empty(local.Calls);
        Assert.NotNull(res);
        Assert.NotEqual(0, res!.ExitCode);
        var why = SystemCommandRunner.AgentFailure(res);
        Assert.NotNull(why);
        if (throws) Assert.Contains(ElevationService.AdminRepairHint, why);
        Assert.Null(SystemCommandRunner.AgentFailure(new ProcessResult(1, "", "")));
    }

    [Fact]
    public async Task SystemCommandRunner_AgentScript_GoesToTheAgentByName_AndFailsWithTheHintWhenThePipeBreaks()
    {
        var local = new RecordingLauncher((_, _) => new ProcessResult(0, "local", ""));
        var bridge = new FakeBridge(connected: true, (_, _) => null);
        var runner = new SystemCommandRunner(launcher: local, elevatedBridge: bridge, isProcessElevated: () => false);

        var ok = await runner.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.CleanTemp), null, CancellationToken.None);
        Assert.Equal(0, ok!.ExitCode);
        Assert.Equal(AgentScripts.CleanTemp, Assert.Single(bridge.Scripts).Name);
        Assert.Empty(local.Calls);
        Assert.Empty(bridge.Calls);

        bridge.ScriptThrows = true;
        var broken = await runner.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.CleanTemp), null, CancellationToken.None);
        Assert.Contains(ElevationService.AdminRepairHint, SystemCommandRunner.AgentFailure(broken));
        Assert.Empty(local.Calls);
    }

    [Fact]
    public async Task ElevationService_ManagesHelperConnectionState()
    {
        var sessionId = Guid.Parse("a8f5e2c1-4b3d-4e9f-8a1c-2d3e4f5a6b7c");
        var session = new SessionContext(
            SessionMode.Remote,
            new Uri("https://relay.peakswc.com:34544/"),
            sessionId,
            unattended: true,
            voice: true,
            group: "Acme-PC");

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        GrpcTestHarness? activeHarness = null;

        using var elevation = new ElevationService(
            session,
            isProcessElevated: () => false,
            customConnector: async (req, token) =>
            {
                activeHarness = await GrpcTestHarness.StartAsync(
                    new AgentControlHandlerDependencies { ProcessLauncher = new RecordingLauncher() },
                    token,
                    endpointAddress: req.PipeName);
                var grpcSession = await GrpcBridgeFactory.ConnectAndVerifyAsync(
                    req.PipeName,
                    new IpcChannelOptions { ConnectTimeout = TimeSpan.FromSeconds(10) },
                    ct: token);
                return grpcSession.Bridge;
            });

        var changedCount = 0;
        elevation.Changed += () => Interlocked.Increment(ref changedCount);

        Assert.False(elevation.IsProcessElevated);
        Assert.False(elevation.IsAdminHelperConnected);
        Assert.False(elevation.HasAdminCapabilities);

        var enableRes = await elevation.EnableAdminModeAsync(cts.Token);
        Assert.True(enableRes.Success);
        Assert.False(enableRes.Cancelled);
        Assert.True(elevation.IsAdminHelperConnected);
        Assert.True(elevation.HasAdminCapabilities);
        Assert.True(changedCount >= 1);

        elevation.Dispose();
        if (activeHarness is not null)
            await activeHarness.DisposeAsync();
    }

    [Fact]
    public void AdminHelperCli_ParsesValidFlagsAndRejectsInvalidArguments()
    {
        Assert.True(RemotePCDiagnostics.Agent.Core.AgentCommandLine.TryParseHelperArguments(
            ["--mode=helper", "--parent-pid=4321", "--pipe=rpd-admin-123", "--client-sid=S-1-5-18"],
            out var pid1,
            out var pipe1,
            out var sid1));
        Assert.Equal(4321, pid1);
        Assert.Equal("rpd-admin-123", pipe1);
        Assert.Equal("S-1-5-18", sid1);

        Assert.True(RemotePCDiagnostics.Agent.Core.AgentCommandLine.TryParseHelperArguments(
            ["--mode", "helper", "--parent-pid", "99", "--pipe", "rpd-admin-abc"],
            out var pid2,
            out var pipe2,
            out var sid2));
        Assert.Equal(99, pid2);
        Assert.Equal("rpd-admin-abc", pipe2);
        Assert.Null(sid2);

        Assert.False(RemotePCDiagnostics.Agent.Core.AgentCommandLine.TryParseHelperArguments(["--mode=service", "--parent-pid=99", "--pipe=ok"], out _, out _, out _));
        Assert.False(RemotePCDiagnostics.Agent.Core.AgentCommandLine.TryParseHelperArguments(["--mode=helper", "--parent-pid=0", "--pipe=ok"], out _, out _, out _));
        Assert.False(RemotePCDiagnostics.Agent.Core.AgentCommandLine.TryParseHelperArguments(["--mode=helper", "--parent-pid=99", @"--pipe=..\evil"], out _, out _, out _));
    }

    [Fact]
    public async Task RealAdminHelperProcess_AnswersOnlyItsHostAndExitsCleanlyWhenPipeCloses()
    {
        var adminExe = Path.Combine(AppContext.BaseDirectory, "RemotePCDiagnostics.Agent.exe");
        var adminDll = Path.Combine(AppContext.BaseDirectory, "RemotePCDiagnostics.Agent.dll");

        ProcessStartInfo BuildPsi(params string[] args)
        {
            ProcessStartInfo psi;
            if (File.Exists(adminExe))
            {
                psi = new ProcessStartInfo(adminExe);
                foreach (var a in args) psi.ArgumentList.Add(a);
            }
            else
            {
                Assert.True(File.Exists(adminDll), $"Neither {adminExe} nor {adminDll} was found in test output.");
                psi = new ProcessStartInfo("dotnet");
                psi.ArgumentList.Add(adminDll);
                foreach (var a in args) psi.ArgumentList.Add(a);
            }
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.Environment["RPD_ADMIN_ALLOW_TEST_PARENT"] = "1";
            return psi;
        }

        using (var selfCheck = Process.Start(BuildPsi("--self-check"))!)
        {
            Assert.True(selfCheck.WaitForExit(15_000));
            Assert.Equal(0, selfCheck.ExitCode);
        }

        var pipeName = $"rpd-live-{Guid.NewGuid():N}";
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        using var helper = Process.Start(BuildPsi(
            "--mode=helper",
            $"--parent-pid={Environment.ProcessId}",
            $"--pipe={pipeName}"))!;

        try
        {
#if DEBUG
            // Debug builds honour RPD_ADMIN_ALLOW_TEST_PARENT, so the helper accepts this test process as its client.
            using (var channel = IpcChannelFactory.Create(pipeName, new IpcChannelOptions { ConnectTimeout = TimeSpan.FromSeconds(15) }))
            {
                var client = new RemotePCDiagnostics.Agent.Grpc.V1.AgentControl.AgentControlClient(channel);
                var status = await client.GetStatusAsync(new RemotePCDiagnostics.Agent.Grpc.V1.GetStatusRequest(), cancellationToken: cts.Token);
                Assert.True(status.ContractVersion >= ContractCompatibility.CurrentContractVersion);
                Assert.Equal(helper.Id, status.HelperPid);
            }
#else
            // Release builds ignore RPD_ADMIN_ALLOW_TEST_PARENT: only RemotePCDiagnostics.Host.exe next to the helper may connect,
            // so the helper must reject this test process with PermissionDenied before answering anything.
            using (var channel = IpcChannelFactory.Create(pipeName, new IpcChannelOptions { ConnectTimeout = TimeSpan.FromSeconds(15) }))
            {
                var client = new RemotePCDiagnostics.Agent.Grpc.V1.AgentControl.AgentControlClient(channel);
                var ex = await Assert.ThrowsAsync<RpcException>(async () =>
                    await client.GetStatusAsync(new RemotePCDiagnostics.Agent.Grpc.V1.GetStatusRequest(), cancellationToken: cts.Token));
                Assert.Equal(StatusCode.PermissionDenied, ex.StatusCode);
            }
#endif

            // Disposing the client closes the named pipe; the helper must exit promptly without lingering.
            using var exitCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await helper.WaitForExitAsync(exitCts.Token);
            Assert.Equal(0, helper.ExitCode);
        }
        finally
        {
            if (!helper.HasExited)
            {
                try { helper.Kill(entireProcessTree: true); } catch { }
            }
        }
    }

    [Fact]
    public void StorePolicy10_2_9_ManifestsMsixAssetsAndBuildScript_AreValidAndAsciiClean()
    {
        var root = FindRepoRoot();

        // Both Host and Agent manifests must launch asInvoker (Microsoft Store Policy 10.2.9).
        foreach (var rel in new[]
        {
            Path.Combine("src", "RemotePCDiagnostics.Host", "app.manifest"),
            Path.Combine("src", "RemotePCDiagnostics.Agent", "app.manifest"),
        })
        {
            var full = Path.Combine(root, rel);
            Assert.True(File.Exists(full), $"Missing manifest: {full}");
            var text = File.ReadAllText(full);
            Assert.Contains("level=\"asInvoker\"", text);
            Assert.DoesNotContain("requireAdministrator", text);
        }

        // AppxManifest template declares Windows.FullTrustApplication + runFullTrust, and never allowElevation: the Store app doesn't run as administrator.
        var appxPath = Path.Combine(root, "msix", "AppxManifest.template.xml");
        Assert.True(File.Exists(appxPath), $"Missing AppxManifest template: {appxPath}");
        var appxRaw = File.ReadAllText(appxPath);
        var appxDoc = XDocument.Load(appxPath);
        Assert.NotNull(appxDoc.Root);
        Assert.Contains("Windows.FullTrustApplication", appxRaw);
        Assert.Contains("RemotePCDiagnostics.Host.exe", appxRaw);
        Assert.Contains("Name=\"runFullTrust\"", appxRaw);
        Assert.DoesNotContain("allowElevation", appxRaw);

        // Visual PNG assets exist with valid PNG signatures and exact pixel dimensions.
        var expectedPngs = new (string Name, int Width, int Height)[]
        {
            ("Square44x44Logo.png", 44, 44),
            ("StoreLogo.png", 50, 50),
            ("Square150x150Logo.png", 150, 150),
            ("Wide310x150Logo.png", 310, 150),
        };
        foreach (var (name, expectedW, expectedH) in expectedPngs)
        {
            var pngPath = Path.Combine(root, "msix", "Assets", name);
            Assert.True(File.Exists(pngPath), $"Missing MSIX PNG asset: {pngPath}");
            var bytes = File.ReadAllBytes(pngPath);
            Assert.True(bytes.Length > 24);
            Assert.Equal(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }, bytes[..8]);
            var actualW = (bytes[16] << 24) | (bytes[17] << 16) | (bytes[18] << 8) | bytes[19];
            var actualH = (bytes[20] << 24) | (bytes[21] << 16) | (bytes[22] << 8) | bytes[23];
            Assert.Equal((expectedW, expectedH), (actualW, actualH));
        }

        // Build-Msix.ps1 must enforce zero .sys drivers, invoke MakeAppx, and remain strictly 7-bit ASCII (no BOM).
        var buildMsixPath = Path.Combine(root, "msix", "Build-Msix.ps1");
        Assert.True(File.Exists(buildMsixPath), $"Missing MSIX build script: {buildMsixPath}");
        var scriptBytes = File.ReadAllBytes(buildMsixPath);
        Assert.DoesNotContain(scriptBytes, b => b > 127);
        var scriptText = File.ReadAllText(buildMsixPath);
        Assert.Contains("*.sys", scriptText);
        Assert.Contains("makeappx", scriptText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("no custom uninstall action", scriptText);
    }

    private static async Task<IElevatedCommandBridge> ConnectTestGrpcBridgeAsync(string pipeName, TimeSpan timeout, CancellationToken ct)
    {
        var session = await GrpcBridgeFactory.ConnectAndVerifyAsync(
            pipeName,
            new IpcChannelOptions { ConnectTimeout = timeout },
            ct: ct).ConfigureAwait(false);
        return session.Bridge;
    }

    [Fact]
    public async Task GrpcServer_ListensAgainAfterTheClientDrops()
    {
        var pipeName = $"rpd-again-{Guid.NewGuid():N}";
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using var harness = await GrpcTestHarness.StartAsync(
            new AgentControlHandlerDependencies { ProcessLauncher = new RecordingLauncher() },
            cts.Token,
            endpointAddress: pipeName);

        using (var first = await GrpcBridgeFactory.ConnectAndVerifyAsync(pipeName, new IpcChannelOptions { ConnectTimeout = TimeSpan.FromSeconds(10) }, ct: cts.Token))
        {
            Assert.True(first.Compatibility.IsCompatible);
        }

        using var second = await GrpcBridgeFactory.ConnectAndVerifyAsync(pipeName, new IpcChannelOptions { ConnectTimeout = TimeSpan.FromSeconds(10) }, ct: cts.Token);
        Assert.True(second.Compatibility.IsCompatible);
    }

    [Fact]
    public async Task ElevationService_ReconnectsWhenTheAdminPipeComesBack()
    {
        var pipeName = $"rpd-rejoin-{Guid.NewGuid():N}";
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));

        var firstHarness = await GrpcTestHarness.StartAsync(
            new AgentControlHandlerDependencies { ProcessLauncher = new RecordingLauncher() },
            cts.Token,
            endpointAddress: pipeName);

        using var elevation = new ElevationService(
            new SessionContext(SessionMode.Local),
            initialPipeName: pipeName,
            bridgeConnector: ConnectTestGrpcBridgeAsync);
        Assert.True(await WaitUntilAsync(() => elevation.IsAdminHelperConnected, TimeSpan.FromSeconds(10)));

        await firstHarness.DisposeAsync();
        try { await elevation.ReadAgentEnrollmentAsync(cts.Token); } catch { }
        Assert.False(elevation.IsAdminHelperConnected);

        await using var secondHarness = await GrpcTestHarness.StartAsync(
            new AgentControlHandlerDependencies { ProcessLauncher = new RecordingLauncher() },
            cts.Token,
            endpointAddress: pipeName);
        Assert.True(await WaitUntilAsync(() => elevation.IsAdminHelperConnected, TimeSpan.FromSeconds(12)));
    }

    [Fact]
    public async Task ElevationService_LeavesAdminRepairModeWhenTheAgentPipeComesBack()
    {
        // VH1, Nov 28: the app started while an update was replacing the Agent service, fell back to the UAC helper and never left it.
        var keptPipe = $"rpd-back-{Guid.NewGuid():N}";
        var previousEvery = ElevationService.ReturnToPipeEveryLoops;
        ElevationService.ReturnToPipeEveryLoops = 1;
        GrpcTestHarness? helperHarness = null;
        var helperDisconnected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            using var elevation = new ElevationService(
                new SessionContext(SessionMode.Local),
                isProcessElevated: () => false,
                initialPipeName: keptPipe,
                bridgeConnector: ConnectTestGrpcBridgeAsync,
                customConnector: async (req, token) =>
                {
                    helperHarness = await GrpcTestHarness.StartAsync(
                        new AgentControlHandlerDependencies { ProcessLauncher = new RecordingLauncher() },
                        token,
                        endpointAddress: req.PipeName,
                        onClientDisconnected: () => helperDisconnected.TrySetResult());
                    return await ConnectTestGrpcBridgeAsync(req.PipeName, TimeSpan.FromSeconds(10), token);
                });

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            Assert.True((await elevation.EnableAdminModeAsync(cts.Token)).Success);
            Assert.StartsWith("rpd-admin-", elevation.ConnectedPipeName);

            await using var agentHarness = await GrpcTestHarness.StartAsync(
                new AgentControlHandlerDependencies { ProcessLauncher = new RecordingLauncher() },
                cts.Token,
                endpointAddress: keptPipe);

            Assert.True(await WaitUntilAsync(() => elevation.ConnectedPipeName == keptPipe, TimeSpan.FromSeconds(15)));
            Assert.True(elevation.HasAdminCapabilities);
            // The helper's session ends once nothing runs on it, which is what ends a real helper process.
            await helperDisconnected.Task.WaitAsync(TimeSpan.FromSeconds(10), cts.Token);

            elevation.Dispose();
        }
        finally
        {
            ElevationService.ReturnToPipeEveryLoops = previousEvery;
            if (helperHarness is not null)
                await helperHarness.DisposeAsync();
        }
    }

    [Fact]
    public void SystemProcessLauncher_redirects_stdin_so_detached_console_handles_are_not_inherited()
    {
        var psi = SystemProcessLauncher.BuildStartInfo(@"C:\Windows\System32\dism.exe", ["/English", "/Online", "/Cleanup-Image", "/ScanHealth"], null);
        Assert.False(psi.UseShellExecute);
        Assert.True(psi.CreateNoWindow);
        Assert.True(psi.RedirectStandardInput);
        Assert.True(psi.RedirectStandardOutput);
        Assert.True(psi.RedirectStandardError);
    }

    [Fact]
    public async Task PowerShell_output_keeps_its_umlauts()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Windows PowerShell's code page.");
        SystemProcessLauncher.TryGetWindowsOemEncoding(); // once code pages are registered, .NET's own default is the ANSI one

        var r = await new SystemProcessLauncher().RunAsync(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            ["-NoProfile", "-NonInteractive", "-Command", "[string][char]0xFC + [char]0xE4"], TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        Assert.Equal("\u00FC\u00E4", r.StdOut.Trim());
    }

    private static async Task<bool> WaitUntilAsync(Func<bool> ready, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (ready())
                return true;
            await Task.Delay(100);
        }
        return ready();
    }

    [Fact]
    public void Initial_pipe_name_comes_from_the_admin_pipe_argument()
    {
        string[] args = ["RemotePCDiagnostics.Host.exe", "-u=https://relay.example:34544", "--unattended", ElevationService.AdminPipeArgPrefix + "rpd-admin-0123abcd"];
        Assert.Equal("rpd-admin-0123abcd", ElevationService.TryResolveInitialPipeName(args));
    }

    [Fact]
    public void Initial_pipe_name_ignores_an_empty_admin_pipe_argument()
    {
        string[] args = ["RemotePCDiagnostics.Host.exe", ElevationService.AdminPipeArgPrefix, ElevationService.AdminPipeArgPrefix + " rpd-admin-second "];
        Assert.Equal("rpd-admin-second", ElevationService.TryResolveInitialPipeName(args));
    }

    [Fact]
    public void Initial_pipe_name_with_no_args_reads_this_process_command_line()
    {
        // The test runner has no --admin-pipe argument, so the answer is whatever the environment variable says.
        var expected = Environment.GetEnvironmentVariable(ElevationService.AdminPipeEnvVar)?.Trim();
        Assert.Equal(string.IsNullOrEmpty(expected) ? null : expected, ElevationService.TryResolveInitialPipeName());
        Assert.DoesNotContain(Environment.GetCommandLineArgs(), a => a.StartsWith(ElevationService.AdminPipeArgPrefix, StringComparison.OrdinalIgnoreCase));
    }
}
