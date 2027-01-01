using System.Collections.Frozen;
using Grpc.Core;
using Grpc.Core.Interceptors;
using Microsoft.AspNetCore.Connections.Features;
using RemotePCDiagnostics.Agent.Grpc.Transport;

namespace RemotePCDiagnostics.Agent.Grpc.Security;

/// <summary>
/// Server interceptor enforcing the exact standard-user allowlist from <c>agent_control.proto</c>.
/// Deny-by-default: any RPC not listed in <see cref="AllowedMethods"/> is rejected with
/// <see cref="StatusCode.PermissionDenied"/> for restricted callers or when caller privilege cannot be determined.
/// </summary>
public sealed class ReadOnlyOpsInterceptor : Interceptor
{
    public const string ServiceName = "rpcd.agent.v1.AgentControl";
    private const string MethodPrefix = $"/{ServiceName}/";

    /// <summary>
    /// Exact standard-user allowlist from the first section of <c>service AgentControl</c> in
    /// <c>Protos/agent_control.proto</c>.
    /// </summary>
    public static FrozenSet<string> AllowedMethods { get; } = new[]
    {
        // Status, enrollment and update status
        $"{MethodPrefix}GetStatus",
        $"{MethodPrefix}GetEnrollment",
        $"{MethodPrefix}GetUpdateStatus",
        $"{MethodPrefix}UploadBenchmark",
        $"{MethodPrefix}PublishReport",

        // OS-neutral domain inventory, posture & diagnostic reads
        $"{MethodPrefix}ReadHardwareInventory",
        $"{MethodPrefix}ReadDeviceDrivers",
        $"{MethodPrefix}ReadResourceUsage",
        $"{MethodPrefix}ReadNetworkAdapters",
        $"{MethodPrefix}ReadSensors",
        $"{MethodPrefix}ReadDrives",
        $"{MethodPrefix}ReadCrashInfo",
        $"{MethodPrefix}ReadBatteryInfo",
        $"{MethodPrefix}ReadSecurityPosture",
        $"{MethodPrefix}ReadBiosSettings",
        $"{MethodPrefix}ListRestorePoints",
        $"{MethodPrefix}ReadDeviceEncryptionSupport",

        // Protected state and undo journal reads
        $"{MethodPrefix}ReadState",
        $"{MethodPrefix}ListJournalEntries",

        // Keep-awake leases (caller's own leases only)
        $"{MethodPrefix}GetAwakeStatus",
        $"{MethodPrefix}AcquireAwakeLease",
        $"{MethodPrefix}ReleaseAwakeLease",

        // Caller-scoped operation cancellation
        $"{MethodPrefix}CancelOperation",
    }.ToFrozenSet(StringComparer.Ordinal);

    private readonly Func<ServerCallContext, bool> _isRestrictedCaller;

    public ReadOnlyOpsInterceptor()
        : this(DefaultIsRestrictedCaller)
    {
    }

    public ReadOnlyOpsInterceptor(Func<ServerCallContext, bool> isRestrictedCaller)
    {
        _isRestrictedCaller = isRestrictedCaller ?? throw new ArgumentNullException(nameof(isRestrictedCaller));
    }

    public static bool IsAllowed(string? fullMethodName) =>
        fullMethodName is not null && AllowedMethods.Contains(fullMethodName);

    public override Task<TResponse> UnaryServerHandler<TRequest, TResponse>(
        TRequest request,
        ServerCallContext context,
        UnaryServerMethod<TRequest, TResponse> continuation)
    {
        Enforce(context);
        return continuation(request, context);
    }

    public override Task<TResponse> ClientStreamingServerHandler<TRequest, TResponse>(
        IAsyncStreamReader<TRequest> requestStream,
        ServerCallContext context,
        ClientStreamingServerMethod<TRequest, TResponse> continuation)
    {
        Enforce(context);
        return continuation(requestStream, context);
    }

    public override Task ServerStreamingServerHandler<TRequest, TResponse>(
        TRequest request,
        IServerStreamWriter<TResponse> responseStream,
        ServerCallContext context,
        ServerStreamingServerMethod<TRequest, TResponse> continuation)
    {
        Enforce(context);
        return continuation(request, responseStream, context);
    }

    public override Task DuplexStreamingServerHandler<TRequest, TResponse>(
        IAsyncStreamReader<TRequest> requestStream,
        IServerStreamWriter<TResponse> responseStream,
        ServerCallContext context,
        DuplexStreamingServerMethod<TRequest, TResponse> continuation)
    {
        Enforce(context);
        return continuation(requestStream, responseStream, context);
    }

    /// <summary>
    /// Whether this endpoint only serves reads to the caller, as decided for this call, or null when no interceptor ran.
    /// The endpoint's policy decides, not only who the caller is: a helper started for a standard user serves that user fully.
    /// </summary>
    public static bool? RestrictedDecision(ServerCallContext context) =>
        context.UserState.TryGetValue(RestrictedKey, out var value) && value is bool restricted ? restricted : null;

    private static readonly object RestrictedKey = new();

    private void Enforce(ServerCallContext context)
    {
        var restricted = _isRestrictedCaller(context);
        context.UserState[RestrictedKey] = restricted;
        if (!restricted)
            return;

        if (!IsAllowed(context.Method))
        {
            throw new RpcException(new Status(
                StatusCode.PermissionDenied,
                $"Method '{context.Method}' is not permitted for a standard-user caller."));
        }
    }

    private static bool DefaultIsRestrictedCaller(ServerCallContext context)
    {
        Microsoft.AspNetCore.Http.HttpContext? httpContext;
        try
        {
            httpContext = context.GetHttpContext();
        }
        catch (InvalidOperationException)
        {
            return true; // fail closed when HttpContext is unavailable
        }

        var items = httpContext?.Features.Get<IConnectionItemsFeature>()?.Items;
        if (items is null)
            return true; // fail closed when connection peer metadata is unavailable

        PeerInfo? peer = null;
        if (items.TryGetValue(PeerIdentity.PeerAccessorKey, out var accessorObj) &&
            accessorObj is Func<PeerInfo> resolvePeer)
        {
            peer = resolvePeer();
        }
        else if (items.TryGetValue(PeerIdentity.ContextItemKey, out var peerObj) &&
                 peerObj is PeerInfo directPeer)
        {
            peer = directPeer;
        }

        // Fail closed: only an explicit IsAdministrator == true grants elevated access.
        return peer?.IsAdministrator != true;
    }
}
