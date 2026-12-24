using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Net.Sockets;
using System.Security.Principal;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Grpc.Net.Client;
using RemotePCDiagnostics.Agent.Grpc.Operations;
using RemotePCDiagnostics.Agent.Grpc.Security;
using RemotePCDiagnostics.Agent.Grpc.Server;
using RemotePCDiagnostics.Agent.Grpc.Transport;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Server.Tests;

public sealed class AgentControlGrpcServerTests
{
    private static IpcEndPoint CreateUniqueEndPoint()
    {
        var id = Guid.NewGuid().ToString("N");
        if (OperatingSystem.IsWindows())
            return new IpcEndPoint($"rpcd-grpc-test-{id}", isNamedPipe: true);

        var path = Path.Combine(Path.GetTempPath(), $"rpcd-grpc-test-{id}.sock");
        return new IpcEndPoint(path, isNamedPipe: false, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    private static GrpcChannel CreateChannel(IpcEndPoint endPoint)
    {
        var handler = new SocketsHttpHandler
        {
            ConnectCallback = async (_, cancellationToken) =>
            {
                if (endPoint.IsNamedPipe)
                {
                    var pipe = new NamedPipeClientStream(
                        ".",
                        endPoint.Address,
                        PipeDirection.InOut,
                        PipeOptions.Asynchronous,
                        TokenImpersonationLevel.Identification);
                    await pipe.ConnectAsync(cancellationToken).ConfigureAwait(false);
                    return pipe;
                }

                var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                await socket.ConnectAsync(new UnixDomainSocketEndPoint(endPoint.Address), cancellationToken).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
        };

        return GrpcChannel.ForAddress("http://localhost", new GrpcChannelOptions
        {
            HttpHandler = handler,
            MaxReceiveMessageSize = AgentControlGrpcHost.MaxMessageSizeBytes,
            MaxSendMessageSize = AgentControlGrpcHost.MaxMessageSizeBytes
        });
    }

    private static PeerInfo? GetHeaderPeer(ServerCallContext context)
    {
        var role = context.RequestHeaders.GetValue("x-test-role");
        var caller = context.RequestHeaders.GetValue("x-test-caller") ?? "default-caller";
        if (role is null)
            return null;

        var isAdmin = string.Equals(role, "elevated", StringComparison.OrdinalIgnoreCase);
        return new PeerInfo(caller, 1234, isAdmin ? 0u : 1000u, "test.exe", isAdmin, "test");
    }

    private static ReadOnlyOpsInterceptor CreateHeaderRoleInterceptor() =>
        new(ctx => GetHeaderPeer(ctx)?.IsAdministrator != true);

    private static OperationCallerIdentity ResolveHeaderCaller(ServerCallContext context)
    {
        var peer = GetHeaderPeer(context);
        var callerId = peer?.Summary ?? "unknown";
        return peer?.IsAdministrator == true
            ? OperationCallerIdentity.Elevated(callerId)
            : OperationCallerIdentity.Restricted(callerId);
    }

    private static Metadata Headers(string role, string caller = "caller-1") => new()
    {
        { "x-test-role", role },
        { "x-test-caller", caller }
    };

    [Fact]
    public async Task GetStatus_ReturnsContractVersionCapabilitiesAndCallerRestriction()
    {
        var endPoint = CreateUniqueEndPoint();
        var handlers = new AgentControlHandlers
        {
            ContractVersion = 1,
            Version = "1.4.0-test",
            Elevated = true,
            Capabilities = ["firmware.fwupd", "sensors"],
            PeerResolver = GetHeaderPeer
        };

        await using var host = new AgentControlGrpcHost(
            endPoint,
            handlers,
            interceptor: CreateHeaderRoleInterceptor(),
            callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();

        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);

        var elevatedStatus = await client.GetStatusAsync(new GetStatusRequest(), headers: Headers("elevated", "admin"));
        Assert.Equal(1u, elevatedStatus.ContractVersion);
        Assert.Equal("1.4.0-test", elevatedStatus.Version);
        Assert.True(elevatedStatus.Elevated);
        Assert.False(elevatedStatus.Restricted);
        Assert.Equal(["firmware.fwupd", "sensors"], elevatedStatus.Capabilities);

        var restrictedStatus = await client.GetStatusAsync(new GetStatusRequest(), headers: Headers("restricted", "user-a"));
        Assert.Equal(1u, restrictedStatus.ContractVersion);
        Assert.True(restrictedStatus.Restricted);
    }

    [Fact]
    public async Task ReadOnlyOpsInterceptor_EnforcesAllowAndDeny_OverRealIpc()
    {
        var endPoint = CreateUniqueEndPoint();
        var handlers = new AgentControlHandlers
        {
            PeerResolver = GetHeaderPeer,
            ReadSensorsAsync = _ => Task.FromResult(new SensorSnapshot { IsElevated = true }),
            ReadDrivesAsync = _ => Task.FromResult(new DriveListResponse()),
            ReadStateAsync = (_, _) => Task.FromResult<string?>("state-value"),
            WriteStateAsync = (_, _, _) => Task.FromResult(new OperationOutcome
            {
                Result = new OperationResult { Ok = true }
            }),
            ReadDefenderStatusAsync = _ => Task.FromResult(new DefenderStatus { On = true })
        };

        await using var host = new AgentControlGrpcHost(
            endPoint,
            handlers,
            interceptor: CreateHeaderRoleInterceptor(),
            callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();

        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);
        var restricted = Headers("restricted", "user-a");

        // Allowed standard-user reads
        Assert.True((await client.ReadSensorsAsync(new ReadSensorsRequest(), restricted)).IsElevated);
        Assert.NotNull(await client.ReadDrivesAsync(new ReadDrivesRequest(), restricted));
        Assert.Equal("state-value", (await client.ReadStateAsync(new ReadStateRequest { Name = "settings" }, restricted)).Contents);

        // Denied elevated-only RPCs
        var writeEx = await Assert.ThrowsAsync<RpcException>(async () =>
            await client.WriteStateAsync(new WriteStateRequest { OperationId = "op-1", Name = "settings", Contents = "x" }, restricted));
        Assert.Equal(StatusCode.PermissionDenied, writeEx.StatusCode);

        var defenderEx = await Assert.ThrowsAsync<RpcException>(async () =>
            await client.ReadDefenderStatusAsync(new ReadDefenderStatusRequest(), restricted));
        Assert.Equal(StatusCode.PermissionDenied, defenderEx.StatusCode);

        var statusEx = await Assert.ThrowsAsync<RpcException>(async () =>
            await client.GetOperationStatusAsync(new GetOperationStatusRequest { OperationId = "op-1" }, restricted));
        Assert.Equal(StatusCode.PermissionDenied, statusEx.StatusCode);

        // Allowed for elevated caller
        Assert.True((await client.ReadDefenderStatusAsync(new ReadDefenderStatusRequest(), Headers("elevated", "admin"))).On);
    }

    [Fact]
    public async Task WriteStateAndReadState_RoundTripsEnforcesIdempotencyAndDeletes()
    {
        var endPoint = CreateUniqueEndPoint();
        var state = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);
        var writeCount = 0;

        var handlers = new AgentControlHandlers
        {
            PeerResolver = GetHeaderPeer,
            ReadStateAsync = (name, _) => Task.FromResult(state.TryGetValue(name, out var val) ? val : null),
            WriteStateAsync = (name, contents, ct) =>
            {
                Interlocked.Increment(ref writeCount);
                if (contents is null)
                    state.TryRemove(name, out _);
                else
                    state[name] = contents;

                return Task.FromResult(new OperationOutcome
                {
                    Result = new OperationResult { Ok = true, Message = $"wrote:{name}" }
                });
            }
        };

        await using var host = new AgentControlGrpcHost(
            endPoint,
            handlers,
            interceptor: CreateHeaderRoleInterceptor(),
            callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();

        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);
        var elevated = Headers("elevated", "admin");

        var writeReq = new WriteStateRequest { OperationId = "op-write-1", Name = "app.json", Contents = "{\"a\":1}" };
        var outcome1 = await client.WriteStateAsync(writeReq, elevated);
        Assert.True(outcome1.Result.Ok);
        Assert.Equal(1, writeCount);

        // Retry with same operation_id + same request returns stored outcome without re-running handler.
        var outcome2 = await client.WriteStateAsync(writeReq, elevated);
        Assert.True(outcome2.Result.Ok);
        Assert.Equal("wrote:app.json", outcome2.Result.Message);
        Assert.Equal(1, writeCount);

        // Same operation_id + different request is rejected with AlreadyExists.
        var conflictReq = new WriteStateRequest { OperationId = "op-write-1", Name = "app.json", Contents = "{\"a\":2}" };
        var conflictEx = await Assert.ThrowsAsync<RpcException>(async () =>
            await client.WriteStateAsync(conflictReq, elevated));
        Assert.Equal(StatusCode.AlreadyExists, conflictEx.StatusCode);

        var read = await client.ReadStateAsync(new ReadStateRequest { Name = "app.json" }, elevated);
        Assert.True(read.HasContents);
        Assert.Equal("{\"a\":1}", read.Contents);

        // Delete by omitting contents.
        await client.WriteStateAsync(new WriteStateRequest { OperationId = "op-del-1", Name = "app.json", Delete = new Empty() }, elevated);
        var afterDelete = await client.ReadStateAsync(new ReadStateRequest { Name = "app.json" }, elevated);
        Assert.False(afterDelete.HasContents);
    }

    [Fact]
    public async Task WatchOperation_ReplaysAfterSequence_OverRealIpc()
    {
        var endPoint = CreateUniqueEndPoint();
        var tracker = new OperationTracker();
        tracker.StartOrJoin("op-replay", "hash-replay", OperationCallerIdentity.Elevated("admin")); // seq 1
        tracker.MarkRunning("op-replay", percent: 25, outputLine: "quarter"); // seq 2
        tracker.AppendUpdate("op-replay", percent: 75, outputLine: "three-quarter"); // seq 3
        tracker.Complete("op-replay", new OperationOutcome
        {
            Result = new OperationResult { Ok = true, Message = "finished" }
        }); // seq 4

        var handlers = new AgentControlHandlers { PeerResolver = GetHeaderPeer };
        await using var host = new AgentControlGrpcHost(
            endPoint,
            handlers,
            operations: tracker,
            interceptor: CreateHeaderRoleInterceptor(),
            callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();

        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);

        var updates = new List<OperationUpdate>();
        using var call = client.WatchOperation(
            new WatchOperationRequest { OperationId = "op-replay", AfterSequence = 1 },
            headers: Headers("elevated", "admin"));

        await foreach (var update in call.ResponseStream.ReadAllAsync())
        {
            updates.Add(update);
        }

        Assert.Equal([2UL, 3UL, 4UL], updates.Select(u => u.Sequence).ToArray());
        Assert.Equal("quarter", updates[0].OutputLine);
        Assert.Equal("three-quarter", updates[1].OutputLine);
        Assert.Equal("finished", updates[2].Outcome.Result.Message);
    }

    [Fact]
    public async Task CancelOperation_EnforcesCallerScope_OverRealIpc()
    {
        var endPoint = CreateUniqueEndPoint();
        var tracker = new OperationTracker();
        var startA = tracker.StartOrJoin("op-user-a", "hash-a", OperationCallerIdentity.Restricted("user-a"));
        var startB = tracker.StartOrJoin("op-user-b", "hash-b", OperationCallerIdentity.Restricted("user-b"));

        var handlers = new AgentControlHandlers { PeerResolver = GetHeaderPeer };
        await using var host = new AgentControlGrpcHost(
            endPoint,
            handlers,
            operations: tracker,
            interceptor: CreateHeaderRoleInterceptor(),
            callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();

        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);

        // Restricted user-b cannot cancel user-a's operation (receives NotFound).
        var denied = await client.CancelOperationAsync(
            new CancelOperationRequest { OperationId = "op-user-a" },
            headers: Headers("restricted", "user-b"));
        Assert.Equal(CancelOutcome.NotFound, denied.Outcome);
        Assert.False(startA.CancellationToken.IsCancellationRequested);

        // Owning user-a can cancel its own operation.
        var own = await client.CancelOperationAsync(
            new CancelOperationRequest { OperationId = "op-user-a" },
            headers: Headers("restricted", "user-a"));
        Assert.Equal(CancelOutcome.Accepted, own.Outcome);
        Assert.True(startA.CancellationToken.IsCancellationRequested);

        // Elevated admin can cancel user-b's operation.
        var adminCancel = await client.CancelOperationAsync(
            new CancelOperationRequest { OperationId = "op-user-b" },
            headers: Headers("elevated", "admin"));
        Assert.Equal(CancelOutcome.Accepted, adminCancel.Outcome);
        Assert.True(startB.CancellationToken.IsCancellationRequested);
    }

    [Fact]
    public async Task RunSystemFileRepair_StreamsUpdatesAndCompletesWithOutcome()
    {
        var endPoint = CreateUniqueEndPoint();
        var handlers = new AgentControlHandlers
        {
            PeerResolver = GetHeaderPeer,
            RunSystemFileRepairAsync = async (req, report, ct) =>
            {
                Assert.Equal(SystemFileRepairRequest.ActionOneofCase.Sfc, req.ActionCase);
                report(10, "Starting verification");
                await Task.Yield();
                report(60, "Scanning system files");
                await Task.Yield();
                return new OperationOutcome
                {
                    Result = new OperationResult
                    {
                        Ok = true,
                        ExitCode = 0,
                        StdOut = "No integrity violations found."
                    }
                };
            }
        };

        await using var host = new AgentControlGrpcHost(
            endPoint,
            handlers,
            interceptor: CreateHeaderRoleInterceptor(),
            callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();

        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);
        var elevated = Headers("elevated", "admin");

        var updates = new List<OperationUpdate>();
        using var call = client.RunSystemFileRepair(
            new SystemFileRepairRequest
            {
                OperationId = "op-sfc-1",
                Sfc = new SfcAction { Mode = SfcAction.Types.Mode.VerifyOnly }
            },
            headers: elevated);

        await foreach (var update in call.ResponseStream.ReadAllAsync())
        {
            updates.Add(update);
        }

        Assert.True(updates.Count >= 4);
        Assert.Equal(OperationStage.Accepted, updates[0].Stage);
        Assert.Contains(updates, u => u.OutputLine == "Starting verification" && u.Percent == 10);
        Assert.Contains(updates, u => u.OutputLine == "Scanning system files" && u.Percent == 60);
        Assert.NotNull(updates[^1].Outcome);
        Assert.True(updates[^1].Outcome.Result.Ok);
        Assert.Equal("No integrity violations found.", updates[^1].Outcome.Result.StdOut);

        var opStatus = await client.GetOperationStatusAsync(new GetOperationStatusRequest { OperationId = "op-sfc-1" }, elevated);
        Assert.True(opStatus.Found);
        Assert.Equal(OperationStage.Completed, opStatus.Stage);
    }

    [Fact]
    public async Task RunSystemFileRepair_UnsetActionOrUnspecifiedMode_ReturnsInvalidArgument()
    {
        var endPoint = CreateUniqueEndPoint();
        var handlers = new AgentControlHandlers
        {
            PeerResolver = GetHeaderPeer,
            RunSystemFileRepairAsync = (_, _, _) => Task.FromResult(new OperationOutcome
            {
                Result = new OperationResult { Ok = true }
            })
        };

        await using var host = new AgentControlGrpcHost(
            endPoint,
            handlers,
            interceptor: CreateHeaderRoleInterceptor(),
            callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();

        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);
        var elevated = Headers("elevated", "admin");

        var unsetEx = await Assert.ThrowsAsync<RpcException>(async () =>
        {
            using var call = client.RunSystemFileRepair(new SystemFileRepairRequest { OperationId = "op-bad-1" }, elevated);
            await foreach (var _ in call.ResponseStream.ReadAllAsync()) { }
        });
        Assert.Equal(StatusCode.InvalidArgument, unsetEx.StatusCode);

        var unspecEx = await Assert.ThrowsAsync<RpcException>(async () =>
        {
            using var call = client.RunSystemFileRepair(
                new SystemFileRepairRequest { OperationId = "op-bad-2", Sfc = new SfcAction { Mode = SfcAction.Types.Mode.Unspecified } },
                elevated);
            await foreach (var _ in call.ResponseStream.ReadAllAsync()) { }
        });
        Assert.Equal(StatusCode.InvalidArgument, unspecEx.StatusCode);
    }
}
