using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Microsoft.AspNetCore.Connections.Features;
using RemotePCDiagnostics.Agent.Grpc.Operations;
using RemotePCDiagnostics.Agent.Grpc.Transport;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Server;

/// <summary>
/// Implements <see cref="AgentControl.AgentControlBase"/> over injectable
/// <see cref="AgentControlHandlers"/> and a shared <see cref="OperationTracker"/>.
/// </summary>
public sealed class AgentControlGrpcService : AgentControl.AgentControlBase
{
    private readonly OperationTracker _operations;
    private readonly AgentControlHandlers _handlers;
    private readonly Func<ServerCallContext, OperationCallerIdentity> _callerResolver;

    public AgentControlGrpcService(
        OperationTracker operations,
        AgentControlHandlers handlers,
        Func<ServerCallContext, OperationCallerIdentity>? callerIdentityResolver = null)
    {
        _operations = operations ?? throw new ArgumentNullException(nameof(operations));
        _handlers = handlers ?? throw new ArgumentNullException(nameof(handlers));
        _callerResolver = callerIdentityResolver ?? ResolveCallerIdentityFromContext;
    }

    public override Task<AgentStatus> GetStatus(Empty request, ServerCallContext context)
    {
        var peer = ResolvePeer(context);
        var restricted = peer?.IsAdministrator != true;

        var status = new AgentStatus
        {
            ContractVersion = _handlers.ContractVersion,
            Version = _handlers.Version,
            Elevated = _handlers.Elevated,
            Restricted = restricted,
            HelperPid = _handlers.HelperPid,
            StartedAt = Timestamp.FromDateTimeOffset(_handlers.StartedAt)
        };

        if (_handlers.Capabilities.Count > 0)
            status.Capabilities.AddRange(_handlers.Capabilities);

        return Task.FromResult(status);
    }

    public override async Task<SensorSnapshot> ReadSensors(Empty request, ServerCallContext context)
    {
        var handler = _handlers.ReadSensorsAsync
            ?? throw Unimplemented("ReadSensors");
        return await handler(context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<DriveListResponse> ReadDrives(Empty request, ServerCallContext context)
    {
        var handler = _handlers.ReadDrivesAsync
            ?? throw Unimplemented("ReadDrives");
        return await handler(context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<DeviceEncryptionSupport> ReadDeviceEncryptionSupport(Empty request, ServerCallContext context)
    {
        var handler = _handlers.ReadDeviceEncryptionSupportAsync
            ?? throw Unimplemented("ReadDeviceEncryptionSupport");
        return await handler(context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<DefenderStatus> ReadDefenderStatus(Empty request, ServerCallContext context)
    {
        var handler = _handlers.ReadDefenderStatusAsync
            ?? throw Unimplemented("ReadDefenderStatus");
        return await handler(context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<ServiceState> GetServiceState(ServiceStateRequest request, ServerCallContext context)
    {
        if (string.IsNullOrWhiteSpace(request.ServiceName))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "service_name is required."));

        var handler = _handlers.GetServiceStateAsync
            ?? throw Unimplemented("GetServiceState");
        return await handler(request.ServiceName, context.CancellationToken).ConfigureAwait(false);
    }

    public override Task<OperationStatus> GetOperationStatus(OperationIdRequest request, ServerCallContext context)
    {
        return Task.FromResult(_operations.GetStatus(request.OperationId));
    }

    public override async Task WatchOperation(
        WatchOperationRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        await foreach (var update in _operations.WatchAsync(
            request.OperationId,
            request.AfterSequence,
            context.CancellationToken).ConfigureAwait(false))
        {
            await responseStream.WriteAsync(update, context.CancellationToken).ConfigureAwait(false);
        }
    }

    public override Task<CancelOperationResponse> CancelOperation(OperationIdRequest request, ServerCallContext context)
    {
        var caller = _callerResolver(context);
        return Task.FromResult(_operations.CancelOperation(request.OperationId, caller));
    }

    public override async Task<ReadStateResponse> ReadState(ReadStateRequest request, ServerCallContext context)
    {
        if (string.IsNullOrWhiteSpace(request.Name))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "name is required."));

        var handler = _handlers.ReadStateAsync
            ?? throw Unimplemented("ReadState");

        var contents = await handler(request.Name, context.CancellationToken).ConfigureAwait(false);
        var response = new ReadStateResponse();
        if (contents is not null)
            response.Contents = contents;
        return response;
    }

    public override async Task<OperationOutcome> WriteState(WriteStateRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (string.IsNullOrWhiteSpace(request.Name))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "name is required."));

        var handler = _handlers.WriteStateAsync
            ?? throw Unimplemented("WriteState");

        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Name, request.HasContents ? request.Contents : null, ct)).ConfigureAwait(false);
    }

    public override async Task<JournalListResponse> ListJournalEntries(Empty request, ServerCallContext context)
    {
        var handler = _handlers.ListJournalEntriesAsync
            ?? throw Unimplemented("ListJournalEntries");
        return await handler(context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> AddJournalEntry(AddJournalEntryRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.Record is null)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "record is required."));

        var handler = _handlers.AddJournalEntryAsync
            ?? throw Unimplemented("AddJournalEntry");

        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Record.Clone(), ct)).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> RemoveJournalEntry(RemoveJournalEntryRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (string.IsNullOrWhiteSpace(request.ChangeId))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "change_id is required."));

        var handler = _handlers.RemoveJournalEntryAsync
            ?? throw Unimplemented("RemoveJournalEntry");

        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.ChangeId, ct)).ConfigureAwait(false);
    }

    public override async Task RunSystemFileRepair(
        SystemFileRepairRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        ValidateSystemFileRepairRequest(request);

        var handler = _handlers.RunSystemFileRepairAsync
            ?? throw Unimplemented("RunSystemFileRepair");

        var caller = _callerResolver(context);
        var hash = OperationRequestHash.Compute(request);
        var start = _operations.StartOrJoin(request.OperationId, hash, caller);
        start.ThrowIfRejected();

        if (start.ShouldExecute)
        {
            var timeout = OperationTimeouts.ResolveTimeout(
                request.HasTimeoutMs ? request.TimeoutMs : null,
                OperationTimeouts.SystemFileRepairDefaultMs);

            var requestCopy = request.Clone();
            var opId = start.OperationId;
            var opToken = start.CancellationToken;

            _ = Task.Run(async () =>
            {
                using var timeoutCts = new CancellationTokenSource(timeout);
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(opToken, timeoutCts.Token);

                try
                {
                    _operations.MarkRunning(opId);
                    var outcome = await handler(
                        requestCopy,
                        (percent, line) => _operations.AppendUpdate(opId, percent, line),
                        linked.Token).ConfigureAwait(false);

                    _operations.Complete(opId, outcome);
                }
                catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested && !opToken.IsCancellationRequested)
                {
                    _operations.Complete(opId, new OperationOutcome
                    {
                        Result = new OperationResult
                        {
                            Ok = false,
                            ErrorCode = ErrorCode.TimedOut,
                            Error = $"RunSystemFileRepair timed out after {(int)timeout.TotalMilliseconds} ms."
                        }
                    }, OperationStage.Failed);
                }
                catch (OperationCanceledException)
                {
                    _operations.Complete(opId, new OperationOutcome
                    {
                        Result = new OperationResult
                        {
                            Ok = false,
                            ErrorCode = ErrorCode.Cancelled,
                            Error = "RunSystemFileRepair was cancelled."
                        }
                    }, OperationStage.Cancelled);
                }
                catch (Exception ex)
                {
                    _operations.Complete(opId, new OperationOutcome
                    {
                        Result = new OperationResult
                        {
                            Ok = false,
                            ErrorCode = ErrorCode.Failed,
                            Error = ex.Message
                        }
                    }, OperationStage.Failed);
                }
            }, CancellationToken.None);
        }

        await foreach (var update in _operations.WatchAsync(
            start.OperationId,
            afterSequence: 0,
            context.CancellationToken).ConfigureAwait(false))
        {
            await responseStream.WriteAsync(update, context.CancellationToken).ConfigureAwait(false);
        }
    }

    private async Task<OperationOutcome> RunUnaryOperationAsync(
        string operationId,
        string requestHash,
        ServerCallContext context,
        Func<CancellationToken, Task<OperationOutcome>> work)
    {
        var caller = _callerResolver(context);
        var start = _operations.StartOrJoin(operationId, requestHash, caller);
        start.ThrowIfRejected();

        if (start.Kind == OperationStartKind.AlreadyCompleted && start.Outcome is not null)
            return start.Outcome;

        if (start.ShouldExecute)
        {
            try
            {
                _operations.MarkRunning(start.OperationId);
                var outcome = await work(start.CancellationToken).ConfigureAwait(false);
                _operations.Complete(start.OperationId, outcome);
                return outcome;
            }
            catch (OperationCanceledException)
            {
                var cancelled = new OperationOutcome
                {
                    Result = new OperationResult
                    {
                        Ok = false,
                        ErrorCode = ErrorCode.Cancelled,
                        Error = "Operation was cancelled."
                    }
                };
                _operations.Complete(start.OperationId, cancelled, OperationStage.Cancelled);
                return cancelled;
            }
            catch (Exception ex)
            {
                var failed = new OperationOutcome
                {
                    Result = new OperationResult
                    {
                        Ok = false,
                        ErrorCode = ErrorCode.Failed,
                        Error = ex.Message
                    }
                };
                _operations.Complete(start.OperationId, failed, OperationStage.Failed);
                return failed;
            }
        }

        // Joined an already-running operation: wait for its terminal update without cancelling it on disconnect.
        OperationOutcome? joinedOutcome = null;
        await foreach (var update in _operations.WatchAsync(
            start.OperationId,
            afterSequence: 0,
            context.CancellationToken).ConfigureAwait(false))
        {
            if (update.Outcome is not null)
                joinedOutcome = update.Outcome;
        }

        return joinedOutcome ?? new OperationOutcome
        {
            Result = new OperationResult
            {
                Ok = false,
                ErrorCode = ErrorCode.Failed,
                Error = "Joined operation ended without an outcome."
            }
        };
    }

    private static void ValidateSystemFileRepairRequest(SystemFileRepairRequest request)
    {
        switch (request.ActionCase)
        {
            case SystemFileRepairRequest.ActionOneofCase.Sfc:
                if (request.Sfc.Mode == SfcAction.Types.Mode.Unspecified ||
                    !System.Enum.IsDefined(request.Sfc.Mode))
                {
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "SfcAction.mode must be a known non-unspecified value."));
                }
                break;

            case SystemFileRepairRequest.ActionOneofCase.Dism:
                if (request.Dism.Mode == DismAction.Types.Mode.Unspecified ||
                    !System.Enum.IsDefined(request.Dism.Mode))
                {
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "DismAction.mode must be a known non-unspecified value."));
                }
                break;

            default:
                throw new RpcException(new Status(StatusCode.InvalidArgument, "SystemFileRepairRequest.action must be set."));
        }
    }

    private PeerInfo? ResolvePeer(ServerCallContext context)
    {
        if (_handlers.PeerResolver is not null)
            return _handlers.PeerResolver(context);

        Microsoft.AspNetCore.Http.HttpContext? httpContext;
        try
        {
            httpContext = context.GetHttpContext();
        }
        catch (InvalidOperationException)
        {
            return null;
        }

        var items = httpContext?.Features.Get<IConnectionItemsFeature>()?.Items;
        if (items is null)
            return null;

        if (items.TryGetValue(PeerIdentity.PeerAccessorKey, out var accessorObj) &&
            accessorObj is Func<PeerInfo> resolvePeer)
        {
            return resolvePeer();
        }

        if (items.TryGetValue(PeerIdentity.ContextItemKey, out var peerObj) &&
            peerObj is PeerInfo directPeer)
        {
            return directPeer;
        }

        return null;
    }

    private OperationCallerIdentity ResolveCallerIdentityFromContext(ServerCallContext context)
    {
        var peer = ResolvePeer(context);
        var callerId = peer switch
        {
            { ClientUid: { } uid, ClientPid: { } pid } => $"uid:{uid}:pid:{pid}",
            { ClientPid: { } pid } => $"pid:{pid}",
            { Summary: { Length: > 0 } summary } => summary,
            _ => "unknown"
        };

        return peer?.IsAdministrator == true
            ? OperationCallerIdentity.Elevated(callerId)
            : OperationCallerIdentity.Restricted(callerId);
    }

    private static RpcException Unimplemented(string rpcName) =>
        new(new Status(StatusCode.Unimplemented, $"{rpcName} is not configured on this Agent."));
}
