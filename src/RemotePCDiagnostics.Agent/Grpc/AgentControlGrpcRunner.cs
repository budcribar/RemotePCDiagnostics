using System.IO.Pipes;
using Grpc.Core;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.Win32.SafeHandles;
using RemotePCDiagnostics.Agent.Grpc.Operations;
using RemotePCDiagnostics.Agent.Grpc.Security;
using RemotePCDiagnostics.Agent.Grpc.Server;
using RemotePCDiagnostics.Agent.Grpc.Transport;

namespace RemotePCDiagnostics.Agent.Grpc;

/// <summary>
/// Starts and manages <see cref="AgentControlGrpcHost"/> on the platform's local IPC endpoint
/// (Windows named pipe with optional DACL/integrity label or Linux Unix domain socket).
/// </summary>
public static class AgentControlGrpcRunner
{
    public static IpcEndPoint CreateEndPoint(
        string address,
        UnixFileMode? unixSocketMode = null,
        Func<PipeSecurity>? pipeSecurityFactory = null,
        bool firstPipeInstance = false,
        Action<SafePipeHandle>? postCreatePipeHandle = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var isNamedPipe = OperatingSystem.IsWindows();
        return new IpcEndPoint(
            address,
            isNamedPipe,
            isNamedPipe ? null : unixSocketMode,
            isNamedPipe ? pipeSecurityFactory : null,
            isNamedPipe && firstPipeInstance,
            isNamedPipe ? postCreatePipeHandle : null);
    }

    /// <summary>
    /// Wraps <see cref="WindowsPipeCallerPolicy.EvaluateCaller"/> in a <see cref="ReadOnlyOpsInterceptor"/>
    /// so every RPC on the Windows named pipe enforces remote-client rejection, active console session,
    /// expected PID, executable path, Store AppContainer identity/root, and split-token UAC admin checks.
    /// </summary>
    public static ReadOnlyOpsInterceptor CreateWindowsPolicyInterceptor(WindowsPipeCallerPolicyOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return new ReadOnlyOpsInterceptor(context =>
        {
            var peer = ResolvePeerFromContext(context);
            var decision = WindowsPipeCallerPolicy.EvaluateCaller(peer, options);
            if (!decision.Allowed)
            {
                throw new RpcException(new Status(
                    StatusCode.PermissionDenied,
                    decision.Reason ?? "Caller failed named-pipe security verification."));
            }

            return decision.Restricted;
        });
    }

    public static (string? MachineId, string? Group) TryReadEnrollment()
    {
        var cfg = AgentPaths.TryLoadConfig(out _);
        return cfg is null ? (null, null) : (cfg.MachineId, cfg.Group);
    }

    public static async Task RunUntilCancelledAsync(
        string address,
        AgentControlHandlers handlers,
        CancellationToken cancellationToken,
        UnixFileMode? unixSocketMode = null,
        OperationTracker? operations = null,
        ReadOnlyOpsInterceptor? interceptor = null,
        Func<PipeSecurity>? pipeSecurityFactory = null,
        bool firstPipeInstance = false,
        Action<SafePipeHandle>? postCreatePipeHandle = null)
    {
        var endPoint = CreateEndPoint(
            address,
            unixSocketMode,
            pipeSecurityFactory,
            firstPipeInstance,
            postCreatePipeHandle);

        await using var host = new AgentControlGrpcHost(
            endPoint,
            handlers,
            operations: operations,
            interceptor: interceptor);

        await host.StartAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        finally
        {
            await host.StopAsync().ConfigureAwait(false);
        }
    }

    private static PeerInfo? ResolvePeerFromContext(ServerCallContext context)
    {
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
}
