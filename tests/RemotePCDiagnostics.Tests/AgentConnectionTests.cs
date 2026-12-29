using System.Collections.Concurrent;
using RemotePCDiagnostics.Agent.Grpc;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Agent.Grpc.Transport;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;
using SensorSnapshot = RemotePCDiagnostics.Core.Sensors.SensorSnapshot;
using DriveHealth = RemotePCDiagnostics.Core.Areas.DriveHealth;
using RpcdUpdateRequest = RemotePCDiagnostics.Core.Session.RpcdUpdateRequest;

namespace RemotePCDiagnostics.Tests;

/// <summary>The app's connection to the Agent, end to end over the real gRPC server: how it is made, noticed as lost, and given up.</summary>
[Collection(nameof(AgentConnectionTests))]
public sealed class AgentConnectionTests
{
    private static string NewEndpoint(string name) => OperatingSystem.IsWindows()
        ? $"rpd-{name}-{Guid.NewGuid():N}"
        : Path.Combine(Path.GetTempPath(), $"rpd-{name}-{Guid.NewGuid():N}.sock");

    private static async Task<IElevatedCommandBridge> ConnectAsync(string endpoint, TimeSpan timeout, CancellationToken ct) =>
        (await GrpcBridgeFactory.ConnectAndVerifyAsync(endpoint, new IpcChannelOptions { ConnectTimeout = timeout }, ct: ct)).Bridge;

    private static ElevationService DesktopApp(string servicePipe,
        Func<AdminHelperStartRequest, CancellationToken, Task<IElevatedCommandBridge>>? helper = null) => new(
        new SessionContext(SessionMode.Local),
        isProcessElevated: () => false,
        customConnector: helper,
        canStartHelper: helper is not null,
        initialPipeName: helper is null ? null : servicePipe,
        bridgeConnector: ConnectAsync,
        localServicePipe: () => servicePipe);

    private static async Task Eventually(Func<bool> ready, string what, int seconds = 15)
    {
        var deadline = DateTime.UtcNow.AddSeconds(seconds);
        while (!ready())
        {
            Assert.True(DateTime.UtcNow < deadline, what);
            await Task.Delay(50);
        }
    }

    [Fact]
    public async Task An_app_opened_from_the_desktop_connects_to_the_agent_service_and_notices_when_it_stops()
    {
        var pipe = NewEndpoint("service");
        var first = await GrpcTestHarness.StartAsync(new() { ProcessLauncher = new Launcher() }, endpointAddress: pipe);
        using var app = DesktopApp(pipe);
        await Eventually(() => app.HasAdminCapabilities, "The app never connected to the Agent service.");
        Assert.Equal(pipe, app.ConnectedPipeName);

        var changes = 0;
        app.Changed += () => Interlocked.Increment(ref changes);
        await first.DisposeAsync();
        await Eventually(() => !app.IsAdminHelperConnected, "An idle app still says it is connected to a stopped Agent.");
        Assert.True(changes > 0);

        await using var second = await GrpcTestHarness.StartAsync(new() { ProcessLauncher = new Launcher() }, endpointAddress: pipe);
        await Eventually(() => app.HasAdminCapabilities, "The app didn't come back to the restarted Agent.");
    }

    [Fact]
    public async Task Admin_mode_uses_the_agent_service_when_it_answers()
    {
        var pipe = NewEndpoint("service");
        await using var service = await GrpcTestHarness.StartAsync(new() { ProcessLauncher = new Launcher() }, endpointAddress: pipe);
        using var app = DesktopApp(pipe);
        var result = await app.EnableAdminModeAsync();
        Assert.True(result.Success, result.Message);
        Assert.Equal(pipe, app.ConnectedPipeName);
    }

    [Fact]
    public async Task A_standard_user_on_the_agent_service_is_connected_without_admin_capabilities()
    {
        var pipe = NewEndpoint("service");
        await using var service = await GrpcTestHarness.StartAsync(new() { ProcessLauncher = new Launcher() }, endpointAddress: pipe, restricted: true);
        using var app = DesktopApp(pipe);
        await Eventually(() => app.IsAdminHelperConnected, "The app never connected.");
        Assert.False(app.HasAdminCapabilities);
    }

    [Fact]
    public async Task The_endpoints_policy_decides_what_is_restricted_not_only_who_asks()
    {
        // The helper a standard user approved with an administrator's password serves that user fully.
        var handlers = AgentControlHandlerFactory.Create(new()
        {
            ProcessLauncher = new Launcher(),
            PeerResolver = _ => new PeerInfo("a standard user", 1, 1000, null, IsAdministrator: false, "test"),
        });
        await using var helper = await GrpcTestHarness.StartAsync(new(), customHandlers: handlers, restricted: false);
        Assert.True((await helper.Bridge.CheckCompatibilityAsync()).IsCompatible);
        Assert.False(helper.Bridge.Restricted);
    }

    /// <summary>
    /// After a PC restart the resumed app's own pipe ends with the launcher that started it. When the relay then restarted, the copy that
    /// reconnected waited for that pipe for good, and most checks said they couldn't read the PC.
    /// </summary>
    [Fact]
    public async Task A_copy_whose_own_pipe_is_gone_uses_the_Agent_service()
    {
        var pipe = NewEndpoint("service");
        await using var service = await GrpcTestHarness.StartAsync(new() { ProcessLauncher = new Launcher() }, endpointAddress: pipe);
        var asked = new ConcurrentQueue<string>();
        using var app = new ElevationService(new SessionContext(SessionMode.Local), canStartHelper: false, initialPipeName: "rpd-admin-gone",
            bridgeConnector: (name, timeout, ct) =>
            {
                asked.Enqueue(name);
                return name == pipe ? ConnectAsync(name, timeout, ct) : throw new IOException("no such pipe");
            },
            localServicePipe: () => pipe);

        await Eventually(() => app.ConnectedPipeName == pipe, "The app never reached the Agent service.");

        Assert.Equal(["rpd-admin-gone", "rpd-admin-gone", pipe], asked.Take(3)); // its own pipe first, and not after one slow answer
    }

    [Fact]
    public async Task The_app_stays_on_the_helper_when_the_service_only_serves_reads()
    {
        var every = ElevationService.ReturnToPipeEveryLoops;
        ElevationService.ReturnToPipeEveryLoops = 1;
        GrpcTestHarness? helper = null;
        try
        {
            var pipe = NewEndpoint("service");
            using var app = DesktopApp(pipe, async (request, ct) =>
            {
                var endpoint = NewEndpoint("helper");
                helper = await GrpcTestHarness.StartAsync(new() { ProcessLauncher = new Launcher() }, ct, endpointAddress: endpoint);
                return await ConnectAsync(endpoint, TimeSpan.FromSeconds(10), ct);
            });
            Assert.True((await app.EnableAdminModeAsync()).Success);
            await using var service = await GrpcTestHarness.StartAsync(new() { ProcessLauncher = new Launcher() }, endpointAddress: pipe, restricted: true);
            await Task.Delay(TimeSpan.FromSeconds(5)); // two looks at the service
            Assert.StartsWith("rpd-admin-", app.ConnectedPipeName);
            Assert.True(app.HasAdminCapabilities);
        }
        finally
        {
            ElevationService.ReturnToPipeEveryLoops = every;
            if (helper is not null) await helper.DisposeAsync();
        }
    }

    [Fact]
    public async Task A_repair_running_on_the_helper_finishes_after_the_app_moves_back_to_the_service()
    {
        var every = ElevationService.ReturnToPipeEveryLoops;
        ElevationService.ReturnToPipeEveryLoops = 1;
        var helperLauncher = new Launcher { Finish = new TaskCompletionSource<ProcessResult>(TaskCreationOptions.RunContinuationsAsynchronously) };
        var helperClosed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        GrpcTestHarness? helper = null;
        try
        {
            var pipe = NewEndpoint("service");
            using var app = DesktopApp(pipe, async (request, ct) =>
            {
                var endpoint = NewEndpoint("helper");
                helper = await GrpcTestHarness.StartAsync(new() { ProcessLauncher = helperLauncher }, ct, endpointAddress: endpoint,
                    onClientDisconnected: () => helperClosed.TrySetResult());
                return await ConnectAsync(endpoint, TimeSpan.FromSeconds(10), ct);
            });
            Assert.True((await app.EnableAdminModeAsync()).Success);
            var repair = app.RunElevatedAsync("sfc.exe", ["/scannow"], TimeSpan.FromMinutes(5), CancellationToken.None);
            await Eventually(() => !helperLauncher.Calls.IsEmpty, "The repair never started.");

            await using var service = await GrpcTestHarness.StartAsync(new() { ProcessLauncher = new Launcher() }, endpointAddress: pipe);
            await Eventually(() => app.ConnectedPipeName == pipe, "The app didn't move back to the service.");
            await Task.Delay(ElevationService.IdlePollInterval * 3);
            Assert.False(repair.IsCompleted, "The repair was cut off.");
            Assert.False(helperClosed.Task.IsCompleted, "The helper was closed under a running repair.");

            helperLauncher.Finish.SetResult(new ProcessResult(0, "no integrity violations", ""));
            var result = await repair.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(0, result?.ExitCode);
            await helperClosed.Task.WaitAsync(TimeSpan.FromSeconds(10));
        }
        finally
        {
            ElevationService.ReturnToPipeEveryLoops = every;
            if (helper is not null) await helper.DisposeAsync();
        }
    }

    [Fact]
    public async Task A_connection_that_started_a_firmware_update_is_never_closed_for_another()
    {
        var updating = new FakeBridge { Restricted = true, StartedBiosJob = true };
        var idle = new FakeBridge { Restricted = true };
        var last = new FakeBridge();
        var queue = new ConcurrentQueue<FakeBridge>([idle, updating, last]);
        using var app = new ElevationService(new SessionContext(SessionMode.Local), canStartHelper: false,
            bridgeConnector: (_, _, _) => Task.FromResult<IElevatedCommandBridge>(queue.TryDequeue(out var next) ? next : throw new IOException("no more")),
            localServicePipe: () => null);
        Assert.True(await app.TryConnectPipeAsync("one", TimeSpan.FromSeconds(1)));
        Assert.True(await app.TryConnectPipeAsync("two", TimeSpan.FromSeconds(1)));
        Assert.True(await app.TryConnectPipeAsync("three", TimeSpan.FromSeconds(1)));
        await Eventually(() => idle.Disposed, "The replaced idle connection was never closed.");
        await Task.Delay(ElevationService.IdlePollInterval * 2);
        Assert.False(updating.Disposed);
        Assert.False(last.Disposed);
    }

    [Theory]
    [InlineData("sfc.exe", "/scannow")]
    [InlineData("dism.exe", "/English|/Online|/Cleanup-Image|/RestoreHealth")]
    [InlineData("cleanmgr.exe", "/sagerun:4317")]
    public async Task Cancelling_a_long_command_stops_it_in_the_agent(string tool, string args)
    {
        var launcher = new Launcher { Finish = new TaskCompletionSource<ProcessResult>() };
        await using var harness = await GrpcTestHarness.StartAsync(new() { ProcessLauncher = launcher });
        using var cancel = new CancellationTokenSource();
        var run = harness.Bridge.RunElevatedAsync(tool, args.Split('|'), TimeSpan.FromMinutes(5), cancel.Token);
        await Eventually(() => !launcher.Calls.IsEmpty, "The command never started.");
        Assert.False(harness.Bridge.IsIdle);
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run.WaitAsync(TimeSpan.FromSeconds(10)));
        await launcher.Stopped.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(harness.Bridge.IsConnected);
        await Eventually(() => harness.Bridge.IsIdle, "The cancelled call still counts as running.");
    }

    [Fact]
    public async Task Starting_an_rpcd_update_answers_with_its_status()
    {
        await using var harness = await GrpcTestHarness.StartAsync(new()
        {
            ProcessLauncher = new Launcher(),
            RpcdUpdater = async (request, report, ct) =>
            {
                await Task.Delay(50, ct); // "accepted" and "running" are sent first
                var status = new RemotePCDiagnostics.Agent.Grpc.V1.RpcdUpdateStatus { RequestId = "update-1", Stage = RpcdUpdateStage.Downloading };
                report(10, null, status);
                return new OperationOutcome { Result = new OperationResult { Ok = true }, RpcdUpdate = status };
            },
        });
        var started = await harness.Bridge.StartRpcdUpdateAsync(new RpcdUpdateRequest("stable", null, Approved: true, ApprovedBy: "Tech"));
        Assert.Equal("update-1", started?.RequestId);
    }

    private sealed class Launcher : IProcessLauncher
    {
        public ConcurrentQueue<string> Calls { get; } = new();
        /// <summary>Set to hold the command until the test finishes it.</summary>
        public TaskCompletionSource<ProcessResult>? Finish { get; init; }
        public TaskCompletionSource Stopped { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken)
        {
            Calls.Enqueue(fileName + " " + string.Join(' ', arguments));
            if (Finish is null) return new ProcessResult(0, "ok", "");
            try { return await Finish.Task.WaitAsync(cancellationToken); }
            catch (OperationCanceledException) { Stopped.TrySetResult(); throw; }
        }
    }

    private sealed class FakeBridge : IElevatedCommandBridge, IDisposable
    {
        public bool Disposed { get; private set; }
        public bool IsConnected => !Disposed;
        public bool Restricted { get; init; }
        public bool StartedBiosJob { get; init; }
        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null) =>
            Task.FromResult<ProcessResult?>(null);
        public Task<SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) => Task.FromResult<SensorSnapshot?>(null);
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DriveHealth>?>(null);
        public void Dispose() => Disposed = true;
    }
}
