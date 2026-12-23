using System.IO.Pipes;
using System.Net.Sockets;
using AgentGrpcSpike;
using AgentGrpcSpike.V1;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Grpc.Net.Client;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

const int MaxMessageBytes = 16 * 1024 * 1024; // Match AdminPipeFraming.MaxFrameBytes (16 MiB)

var mode = args.Length > 0 ? args[0].ToLowerInvariant() : "self-test";
var endpoint = GetArg(args, "--endpoint") ?? DefaultEndpoint();
var restrict = args.Contains("--restrict-standard-users", StringComparer.OrdinalIgnoreCase);

return mode switch
{
    "server" => await RunServerAsync(endpoint, restrict, CancellationToken.None),
    "client" => await RunClientChecksAsync(endpoint, restrict, expectRestricted: restrict),
    "self-test" => await RunSelfTestAsync(),
    _ => PrintUsage(),
};

static int PrintUsage()
{
    Console.WriteLine("Usage:");
    Console.WriteLine("  AgentGrpcSpike self-test");
    Console.WriteLine("  AgentGrpcSpike server [--endpoint <pipe-or-socket>] [--restrict-standard-users]");
    Console.WriteLine("  AgentGrpcSpike client [--endpoint <pipe-or-socket>] [--restrict-standard-users]");
    return 2;
}

static string DefaultEndpoint() =>
    OperatingSystem.IsWindows()
        ? $"rpcd-agent-grpc-spike-{Environment.ProcessId}"
        : Path.Combine(Path.GetTempPath(), $"rpcd-agent-grpc-spike-{Environment.ProcessId}.sock");

static string? GetArg(string[] argv, string name)
{
    for (var i = 0; i < argv.Length - 1; i++)
    {
        if (string.Equals(argv[i], name, StringComparison.OrdinalIgnoreCase))
            return argv[i + 1];
    }
    return null;
}

static WebApplication BuildServer(string endpoint, bool restrict)
{
    if (OperatingSystem.IsLinux() && File.Exists(endpoint))
        File.Delete(endpoint);

    var spikeOptions = new SpikeOptions
    {
        RestrictStandardUsers = restrict,
        TransportName = OperatingSystem.IsWindows() ? $"named-pipe:{endpoint}" : $"unix-socket:{endpoint}",
    };

    var builder = WebApplication.CreateSlimBuilder();
    builder.Logging.ClearProviders();
    builder.Logging.SetMinimumLevel(LogLevel.Warning);

    builder.Services.AddSingleton(spikeOptions);
    builder.Services.AddSingleton<IConnectionListenerFactory, IpcConnectionListenerFactory>();
    builder.Services.AddGrpc(o =>
    {
        o.MaxReceiveMessageSize = MaxMessageBytes;
        o.MaxSendMessageSize = MaxMessageBytes;
        o.Interceptors.Add<ReadOnlyOpsInterceptor>();
    });

    builder.WebHost.ConfigureKestrel(kestrel =>
    {
        kestrel.Limits.MaxRequestBodySize = MaxMessageBytes;

        var ipcEndPoint = OperatingSystem.IsWindows()
            ? new IpcEndPoint(endpoint, isNamedPipe: true)
            : new IpcEndPoint(
                endpoint,
                isNamedPipe: false,
                unixSocketMode: UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite);

        kestrel.Listen(ipcEndPoint, listen => listen.Protocols = HttpProtocols.Http2);
    });

    var app = builder.Build();
    app.Use(async (ctx, next) =>
    {
        var itemsFeature = ctx.Features.Get<Microsoft.AspNetCore.Connections.Features.IConnectionItemsFeature>();
        if (itemsFeature is not null)
        {
            if (itemsFeature.Items.TryGetValue(PeerIdentity.ContextItemKey, out var peer))
                ctx.Items[PeerIdentity.ContextItemKey] = peer;
            if (itemsFeature.Items.TryGetValue(PeerIdentity.PeerAccessorKey, out var accessor))
                ctx.Items[PeerIdentity.PeerAccessorKey] = accessor;
        }
        await next();
    });
    app.MapGrpcService<SpikeService>();
    return app;
}

static async Task<int> RunServerAsync(string endpoint, bool restrict, CancellationToken ct)
{
    var app = BuildServer(endpoint, restrict);
    await app.StartAsync(ct);

    if (OperatingSystem.IsLinux())
        File.SetUnixFileMode(endpoint, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite);

    Console.WriteLine($"Spike server listening on {endpoint} (restricted={restrict}, pid={Environment.ProcessId})");
    await Microsoft.Extensions.Hosting.HostingAbstractionsHostExtensions.WaitForShutdownAsync(app, ct);
    return 0;
}

static GrpcChannel CreateIpcChannel(string endpoint)
{
    var handler = new SocketsHttpHandler
    {
        EnableMultipleHttp2Connections = false,
        ConnectCallback = async (_, ct) =>
        {
            if (OperatingSystem.IsWindows())
            {
                var pipe = new NamedPipeClientStream(".", endpoint, PipeDirection.InOut, PipeOptions.Asynchronous);
                await pipe.ConnectAsync(ct);
                return pipe;
            }

            var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(endpoint), ct);
            return new NetworkStream(socket, ownsSocket: true);
        },
    };

    return GrpcChannel.ForAddress("http://localhost", new GrpcChannelOptions
    {
        HttpHandler = handler,
        MaxReceiveMessageSize = MaxMessageBytes,
        MaxSendMessageSize = MaxMessageBytes,
    });
}

static async Task<int> RunClientChecksAsync(string endpoint, bool restrictedLabel, bool expectRestricted)
{
    using var channel = CreateIpcChannel(endpoint);
    var client = new AgentControlSpike.AgentControlSpikeClient(channel);

    Console.WriteLine($"=== Spike checks against '{endpoint}' (expectRestricted={expectRestricted}) ===");

    // 1. GetStatus (unary, read-only)
    var status = await client.GetStatusAsync(new Empty());
    Console.WriteLine($"[PASS] GetStatus: serverPid={status.ServerPid}, transport={status.Transport}, restricted={status.Restricted}");
    Console.WriteLine($"       PeerInfo:  {status.PeerSummary}");

    // 2. WriteState (unary mutating, including unset json = delete + 12 MiB payload)
    if (expectRestricted)
    {
        try
        {
            await client.WriteStateAsync(new WriteStateRequest { OperationId = "op-deny-1", Name = "test.json", Json = "{}" });
            Console.WriteLine("[FAIL] WriteState should have been rejected with PermissionDenied.");
            return 1;
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.PermissionDenied)
        {
            Console.WriteLine($"[PASS] WriteState rejected on restricted pipe: {ex.Status.Detail}");
        }

        try
        {
            using var call = client.RunSystemFileRepair(new SystemFileRepairRequest
            {
                OperationId = "op-deny-2",
                Sfc = new SfcAction { Mode = SfcAction.Types.Mode.VerifyOnly },
            });
            await call.ResponseStream.MoveNext(CancellationToken.None);
            Console.WriteLine("[FAIL] RunSystemFileRepair should have been rejected with PermissionDenied.");
            return 1;
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.PermissionDenied)
        {
            Console.WriteLine($"[PASS] RunSystemFileRepair rejected on restricted pipe: {ex.Status.Detail}");
        }

        return 0;
    }

    var writeDelete = await client.WriteStateAsync(new WriteStateRequest { OperationId = "op-del-1", Name = "test.json" });
    if (!writeDelete.Deleted)
        throw new InvalidOperationException("Expected unset json to signal delete.");
    Console.WriteLine($"[PASS] WriteState (delete): {writeDelete.Message}");

    var bigPayload = new string('x', 12 * 1024 * 1024); // 12 MiB > 4 MiB gRPC default
    var writeBig = await client.WriteStateAsync(new WriteStateRequest { OperationId = "op-big-1", Name = "big.json", Json = bigPayload });
    Console.WriteLine($"[PASS] WriteState (12 MiB): bytesReceived={writeBig.BytesReceived}");

    // 3. RunSystemFileRepair (typed server stream)
    var updates = new List<OperationUpdate>();
    using (var call = client.RunSystemFileRepair(new SystemFileRepairRequest
    {
        OperationId = "op-dism-1",
        Dism = new DismAction { Mode = DismAction.Types.Mode.ScanHealth },
        TotalSteps = 3,
        StepDelayMs = 20,
    }))
    {
        await foreach (var update in call.ResponseStream.ReadAllAsync())
            updates.Add(update);
    }
    Console.WriteLine($"[PASS] RunSystemFileRepair stream: {updates.Count} events, finalStage={updates.Last().Stage}");

    // 4. Mid-stream cancellation
    using var cancelCts = new CancellationTokenSource();
    var receivedBeforeCancel = 0;
    try
    {
        using var call = client.RunSystemFileRepair(new SystemFileRepairRequest
        {
            OperationId = "op-sfc-cancel-1",
            Sfc = new SfcAction { Mode = SfcAction.Types.Mode.ScanNow },
            TotalSteps = 20,
            StepDelayMs = 50,
        }, cancellationToken: cancelCts.Token);

        await foreach (var update in call.ResponseStream.ReadAllAsync(cancelCts.Token))
        {
            receivedBeforeCancel++;
            if (receivedBeforeCancel >= 2)
                cancelCts.Cancel();
        }
        Console.WriteLine("[FAIL] Stream did not cancel as expected.");
        return 1;
    }
    catch (RpcException ex) when (ex.StatusCode == StatusCode.Cancelled)
    {
        Console.WriteLine($"[PASS] Stream cancelled mid-flight after {receivedBeforeCancel} events.");
    }

    // 5. Vertical slice through real IElevatedCommandBridge
    using (var bridge = new GrpcElevatedCommandBridge(CreateIpcChannel(endpoint)))
    {
        RemotePCDiagnostics.Core.Session.IElevatedCommandBridge iface = bridge;
        var wrote = await iface.WriteStateFileAsync("slice.json", "{\"hello\":\"grpc\"}");
        if (!wrote) throw new InvalidOperationException($"WriteStateFileAsync failed: {iface.LastCommandError}");
        var readBack = await iface.ReadStateFileAsync("slice.json");
        if (!readBack.Ok || readBack.Json != "{\"hello\":\"grpc\"}")
            throw new InvalidOperationException($"ReadStateFileAsync mismatch: ok={readBack.Ok}, json={readBack.Json}");
        var deleted = await iface.WriteStateFileAsync("slice.json", null);
        var readAfterDelete = await iface.ReadStateFileAsync("slice.json");
        if (!deleted || !readAfterDelete.Ok || readAfterDelete.Json is not null)
            throw new InvalidOperationException("Delete semantics failed through IElevatedCommandBridge.");

        var streamedLines = 0;
        var procResult = await iface.RunElevatedAsync(
            "dism.exe",
            ["/Online", "/Cleanup-Image", "/ScanHealth"],
            TimeSpan.FromMinutes(1),
            CancellationToken.None,
            outputLine: _ => streamedLines++);
        if (procResult is null || procResult.ExitCode != 0 || streamedLines == 0)
            throw new InvalidOperationException($"RunElevatedAsync failed: exit={procResult?.ExitCode}, lines={streamedLines}");
        Console.WriteLine($"[PASS] IElevatedCommandBridge vertical slice: state R/W/D + dism stream ({streamedLines} lines, exit={procResult.ExitCode})");

        // Group A: Read-only / ReadOnlyOps
        var enrollment = await iface.ReadAgentEnrollmentAsync();
        var wmi = await iface.QueryWmiAsync("root\\cimv2", "SELECT Caption FROM Win32_OperatingSystem");
        var journalEmpty = await iface.ReadChangeJournalAsync();
        if (enrollment?.MachineId != "spike-machine-001" || !wmi.Success || wmi.Rows?.Count != 1 || journalEmpty is null)
            throw new InvalidOperationException("Group A read-only RPCs failed.");
        Console.WriteLine($"[PASS] Group A (ReadOnlyOps): enrollment={enrollment.MachineId}, wmiRows={wmi.Rows.Count}, journalCount={journalEmpty.Count}");

        // Group B: Elevated mutations, journal, settings & app removal
        var change = RemotePCDiagnostics.Core.Changes.ChangeRecord.New(
            default, "test-setting", "before", "Spike test", "Local user");
        var added = await iface.AddJournalChangeAsync(change);
        var journalAfterAdd = await iface.ReadChangeJournalAsync();
        var removed = await iface.RemoveJournalChangeAsync(change.Id);
        var (powerOk, powerMsg) = await iface.SetPowerSettingAsync("PROCTHROTTLEMAX", 80, true);
        var taskRes = await iface.SetScheduledTaskEnabledAsync("\\Spike\\Task", false);
        if (!added || journalAfterAdd?.Count != 1 || !removed || !powerOk || taskRes.TaskState != "Disabled")
            throw new InvalidOperationException($"Group B mutations failed: added={added}, count={journalAfterAdd?.Count}, removed={removed}, power={powerOk}, task={taskRes.TaskState}");
        Console.WriteLine($"[PASS] Group B (Mutations): journal R/W/D, power={powerMsg}, taskState={taskRes.TaskState}");

        // Group C: Streaming audit, BIOS installer + job status
        var auditLines = 0;
        var auditRes = await bridge.StreamSecurityAuditAsync(CancellationToken.None, _ => auditLines++);
        var (biosJobId, biosStatus) = await bridge.RunBiosInstallerAndCheckAsync(CancellationToken.None);
        if (auditRes?.Ok != true || auditLines == 0 || !biosStatus.Found || biosStatus.Running)
            throw new InvalidOperationException("Group C streaming/BIOS RPCs failed.");
        Console.WriteLine($"[PASS] Group C (Streaming/BIOS): auditLines={auditLines}, biosJob={biosJobId}, running={biosStatus.Running}");
    }

    return 0;
}

static async Task<int> RunSelfTestAsync()
{
    var ep1 = DefaultEndpoint() + "-unrestricted";
    var ep2 = DefaultEndpoint() + "-restricted";

    await using (var app = BuildServer(ep1, restrict: false))
    {
        await app.StartAsync();
        var rc = await RunClientChecksAsync(ep1, restrictedLabel: false, expectRestricted: false);
        await app.StopAsync();
        if (rc != 0) return rc;
    }

    await using (var app = BuildServer(ep2, restrict: true))
    {
        await app.StartAsync();
        var rc = await RunClientChecksAsync(ep2, restrictedLabel: true, expectRestricted: true);
        await app.StopAsync();
        if (rc != 0) return rc;
    }

    Console.WriteLine("=== All spike checks passed! ===");
    return 0;
}
