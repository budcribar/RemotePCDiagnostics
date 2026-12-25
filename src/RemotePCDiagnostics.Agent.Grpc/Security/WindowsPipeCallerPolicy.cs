using Grpc.Core;
using Grpc.Core.Interceptors;
using Microsoft.AspNetCore.Connections.Features;
using RemotePCDiagnostics.Agent.Grpc.Transport;

namespace RemotePCDiagnostics.Agent.Grpc.Security;

public sealed class WindowsPipeCallerPolicyOptions
{
    public int? ExpectedClientPid { get; init; }
    /// <summary>
    /// The expected PID, asked for on every call, when it can change: an app that restarts itself is still the same session under a new
    /// PID. Used instead of <see cref="ExpectedClientPid"/>. No PID (null) refuses every caller.
    /// </summary>
    public Func<int?>? ExpectedClientPidProvider { get; init; }
    public string? ExpectedClientExePath { get; init; }
    public string? StorePackageFamilyName { get; init; }
    public string? StoreAppsRoot { get; init; }
    public bool RequireActiveConsoleSession { get; init; }
    public bool RestrictStandardUsers { get; init; }
    public Func<uint?>? ActiveConsoleSessionIdProvider { get; init; }
}

public readonly record struct CallerPolicyDecision(bool Allowed, bool Restricted, string? Reason);

/// <summary>
/// Enforces Windows named-pipe caller verification (remote pipe rejection, active console session,
/// expected PID, expected executable path, Store AppContainer package identity/root, and
/// split-token admin <c>ReadOnlyOps</c> restriction).
/// </summary>
public static class WindowsPipeCallerPolicy
{
    public const uint NoActiveConsoleSessionId = 0xFFFFFFFF;

    public static (bool Allowed, string? Reason) VerifyActiveConsoleSession(uint? clientSessionId, uint? activeConsoleSessionId)
    {
        if (clientSessionId is null)
            return (false, "Could not determine the client's Windows session ID.");
        if (activeConsoleSessionId is null || activeConsoleSessionId == NoActiveConsoleSessionId)
            return (false, "No active console user session is currently logged on.");
        if (activeConsoleSessionId == 0)
            return (false, "Active console session is Session 0 (no interactive desktop user).");
        if (clientSessionId != activeConsoleSessionId)
            return (false, $"Client session {clientSessionId} is not the active console session ({activeConsoleSessionId}).");
        return (true, null);
    }

    public static CallerPolicyDecision EvaluateCaller(PeerInfo? peer, WindowsPipeCallerPolicyOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (peer is null)
            return new CallerPolicyDecision(false, true, "Caller peer identity metadata is unavailable.");

        if (peer.IsRemotePipeClient)
            return new CallerPolicyDecision(false, true, "Remote network named-pipe clients are prohibited.");

        if (options.RequireActiveConsoleSession)
        {
            var consoleId = options.ActiveConsoleSessionIdProvider is not null
                ? options.ActiveConsoleSessionIdProvider()
                : PeerIdentity.GetActiveConsoleSessionId();
            var (sessionOk, sessionReason) = VerifyActiveConsoleSession(peer.ClientSessionId, consoleId);
            if (!sessionOk)
                return new CallerPolicyDecision(false, true, sessionReason);
        }

        var pidRequired = options.ExpectedClientPidProvider is not null || options.ExpectedClientPid is not null;
        var expectedPid = options.ExpectedClientPidProvider is { } currentPid ? currentPid() : options.ExpectedClientPid;
        if (pidRequired && (expectedPid is null || peer.ClientPid != expectedPid))
        {
            return new CallerPolicyDecision(
                false,
                true,
                $"Client PID {peer.ClientPid?.ToString() ?? "?"} did not match expected parent PID {expectedPid?.ToString() ?? "?"}.");
        }

        var storeFamily = string.IsNullOrWhiteSpace(options.StorePackageFamilyName)
            ? null
            : options.StorePackageFamilyName.Trim();

        if (!string.IsNullOrWhiteSpace(options.ExpectedClientExePath) || storeFamily is not null)
        {
            if (string.IsNullOrWhiteSpace(peer.ClientExePath))
            {
                return new CallerPolicyDecision(
                    false,
                    true,
                    $"Could not query executable path for client PID {peer.ClientPid?.ToString() ?? "?"}.");
            }

            var actualFull = Path.GetFullPath(peer.ClientExePath);
            var expectedFull = string.IsNullOrWhiteSpace(options.ExpectedClientExePath)
                ? null
                : Path.GetFullPath(options.ExpectedClientExePath);
            var isInstalledHost = expectedFull is not null
                && string.Equals(actualFull, expectedFull, StringComparison.OrdinalIgnoreCase);

            if (!isInstalledHost)
            {
                if (storeFamily is null)
                {
                    return new CallerPolicyDecision(
                        false,
                        true,
                        $"Client executable '{actualFull}' did not match expected '{expectedFull}'.");
                }

                if (!string.Equals(peer.ClientPackageFamilyName, storeFamily, StringComparison.OrdinalIgnoreCase))
                {
                    return new CallerPolicyDecision(
                        false,
                        true,
                        $"Client '{actualFull}' (package '{peer.ClientPackageFamilyName ?? "<none>"}') is neither the installed app nor the Store app '{storeFamily}'.");
                }

                if (!string.IsNullOrWhiteSpace(options.StoreAppsRoot))
                {
                    var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(options.StoreAppsRoot)) + Path.DirectorySeparatorChar;
                    if (!actualFull.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                    {
                        return new CallerPolicyDecision(
                            false,
                            true,
                            $"Client '{actualFull}' has the Store app's package identity but is outside '{root}'.");
                    }
                }
            }
        }

        // Per-session verified callers are unrestricted when RestrictStandardUsers is false.
        // When RestrictStandardUsers is true, fail closed unless IsAdministrator == true.
        var restricted = options.RestrictStandardUsers && peer.IsAdministrator != true;
        return new CallerPolicyDecision(true, restricted, null);
    }

    public static Interceptor CreateInterceptor(
        WindowsPipeCallerPolicyOptions options,
        Func<ServerCallContext, PeerInfo?>? peerResolver = null) =>
        new WindowsPipeCallerPolicyInterceptor(options, peerResolver ?? ResolvePeerFromContext);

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

    private sealed class WindowsPipeCallerPolicyInterceptor(
        WindowsPipeCallerPolicyOptions options,
        Func<ServerCallContext, PeerInfo?> peerResolver) : Interceptor
    {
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

        private void Enforce(ServerCallContext context)
        {
            var peer = peerResolver(context);
            var decision = EvaluateCaller(peer, options);
            if (!decision.Allowed)
            {
                throw new RpcException(new Status(
                    StatusCode.PermissionDenied,
                    decision.Reason ?? "Caller failed named-pipe security verification."));
            }

            if (decision.Restricted && !ReadOnlyOpsInterceptor.IsAllowed(context.Method))
            {
                throw new RpcException(new Status(
                    StatusCode.PermissionDenied,
                    $"Method '{context.Method}' is not permitted for a standard-user caller."));
            }
        }
    }
}
