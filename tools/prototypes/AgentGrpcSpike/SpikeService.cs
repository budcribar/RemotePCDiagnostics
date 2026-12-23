using System.Collections.Frozen;
using AgentGrpcSpike.V1;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Grpc.Core.Interceptors;

namespace AgentGrpcSpike;

internal sealed class SpikeOptions
{
    public bool RestrictStandardUsers { get; set; }
    public string TransportName { get; set; } = "";
}

/// <summary>
/// Centralized authorization interceptor mirroring AdminPipeServer.ReadOnlyOps.
/// </summary>
internal sealed class ReadOnlyOpsInterceptor(SpikeOptions options) : Interceptor
{
    private static readonly FrozenSet<string> ReadOnlyMethods = new[]
    {
        "/rpcd.agent.spike.v1.AgentControlSpike/GetStatus",
        "/rpcd.agent.spike.v1.AgentControlSpike/ReadState",
    }.ToFrozenSet(StringComparer.Ordinal);

    private void Authorize(ServerCallContext context)
    {
        if (!options.RestrictStandardUsers)
            return;

        if (ReadOnlyMethods.Contains(context.Method))
            return;

        // In the real Agent, we only deny when PeerInfo.IsAdministrator == false.
        // For spike testing, --restrict-standard-users enforces the deny path deterministically.
        throw new RpcException(new Status(
            StatusCode.PermissionDenied,
            $"Method '{context.Method}' requires an administrator account."));
    }

    public override Task<TResponse> UnaryServerHandler<TRequest, TResponse>(
        TRequest request,
        ServerCallContext context,
        UnaryServerMethod<TRequest, TResponse> continuation)
    {
        Authorize(context);
        return continuation(request, context);
    }

    public override Task ServerStreamingServerHandler<TRequest, TResponse>(
        TRequest request,
        IServerStreamWriter<TResponse> responseStream,
        ServerCallContext context,
        ServerStreamingServerMethod<TRequest, TResponse> continuation)
    {
        Authorize(context);
        return continuation(request, responseStream, context);
    }
}

internal sealed class SpikeService(SpikeOptions options) : AgentControlSpike.AgentControlSpikeBase
{
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> StateStore = new(StringComparer.Ordinal);

    public override Task<SpikeStatus> GetStatus(Empty request, ServerCallContext context)
    {
        var httpContext = context.GetHttpContext();
        PeerInfo peer;
        if (httpContext.Items.TryGetValue(PeerIdentity.PeerAccessorKey, out var accessor) && accessor is Func<PeerInfo> resolve)
            peer = resolve();
        else if (httpContext.Items.TryGetValue(PeerIdentity.ContextItemKey, out var value) && value is PeerInfo info)
            peer = info;
        else
            peer = new PeerInfo("not-captured", null, null, null, null, "unknown");

        return Task.FromResult(new SpikeStatus
        {
            Ok = true,
            Elevated = Environment.IsPrivilegedProcess,
            ServerPid = Environment.ProcessId,
            Restricted = options.RestrictStandardUsers,
            Transport = options.TransportName,
            Os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
            PeerSummary = peer.Summary,
        });
    }

    public override Task<ReadStateResponse> ReadState(ReadStateRequest request, ServerCallContext context)
    {
        if (string.IsNullOrWhiteSpace(request.Name))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "name is required."));

        var resp = new ReadStateResponse { Ok = true };
        if (StateStore.TryGetValue(request.Name, out var json))
            resp.Json = json;
        return Task.FromResult(resp);
    }

    public override Task<OperationResult> WriteState(WriteStateRequest request, ServerCallContext context)
    {
        if (string.IsNullOrWhiteSpace(request.OperationId))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "operation_id is required."));
        if (string.IsNullOrWhiteSpace(request.Name))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "name is required."));

        var deleted = !request.HasJson;
        var bytes = deleted ? 0 : System.Text.Encoding.UTF8.GetByteCount(request.Json);
        if (deleted)
            StateStore.TryRemove(request.Name, out _);
        else
            StateStore[request.Name] = request.Json;

        return Task.FromResult(new OperationResult
        {
            Ok = true,
            Code = "OK",
            Message = deleted
                ? $"Deleted state '{request.Name}' (op={request.OperationId})"
                : $"Wrote {bytes} bytes to state '{request.Name}' (op={request.OperationId})",
            BytesReceived = bytes,
            Deleted = deleted,
        });
    }

    public override async Task RunSystemFileRepair(
        SystemFileRepairRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        var label = request.ActionCase switch
        {
            SystemFileRepairRequest.ActionOneofCase.Sfc => $"sfc {request.Sfc.Mode}",
            SystemFileRepairRequest.ActionOneofCase.Dism => $"dism {request.Dism.Mode}",
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "action (sfc or dism) is required.")),
        };

        var totalSteps = request.TotalSteps > 0 ? request.TotalSteps : 5;
        var delayMs = request.StepDelayMs > 0 ? request.StepDelayMs : 50;

        await responseStream.WriteAsync(new OperationUpdate
        {
            OperationId = request.OperationId,
            Stage = OperationUpdate.Types.Stage.Accepted,
            Percent = 0,
            OutputLine = $"Accepted typed repair: {label}",
        }, context.CancellationToken);

        for (var i = 1; i <= totalSteps; i++)
        {
            await Task.Delay(delayMs, context.CancellationToken);
            var pct = i * 100 / totalSteps;
            await responseStream.WriteAsync(new OperationUpdate
            {
                OperationId = request.OperationId,
                Stage = OperationUpdate.Types.Stage.Running,
                Percent = pct,
                OutputLine = $"[{label}] Verification {pct}% complete.",
            }, context.CancellationToken);
        }

        await responseStream.WriteAsync(new OperationUpdate
        {
            OperationId = request.OperationId,
            Stage = OperationUpdate.Types.Stage.Completed,
            Percent = 100,
            OutputLine = $"[{label}] Completed successfully.",
            Result = new OperationResult
            {
                Ok = true,
                Code = "OK",
                Message = $"{label} completed",
            },
        }, context.CancellationToken);
    }
}
