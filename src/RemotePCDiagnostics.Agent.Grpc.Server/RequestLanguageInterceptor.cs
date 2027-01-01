using Grpc.Core;
using Grpc.Core.Interceptors;
using RemotePCDiagnostics.Core.Localization;

namespace RemotePCDiagnostics.Agent.Grpc.Server;

/// <summary>
/// Server interceptor that reads the caller's <see cref="LanguageHeader.Name"/> metadata header and scopes
/// <see cref="SupportedLanguages.WithRequestCulture"/> for the duration of the RPC (including any async work it spawns).
/// Calls without the header keep the Agent's process/OS culture.
/// </summary>
public sealed class RequestLanguageInterceptor : Interceptor
{
    public override async Task<TResponse> UnaryServerHandler<TRequest, TResponse>(
        TRequest request,
        ServerCallContext context,
        UnaryServerMethod<TRequest, TResponse> continuation)
    {
        using var _ = EnterScope(context);
        return await continuation(request, context).ConfigureAwait(false);
    }

    public override async Task<TResponse> ClientStreamingServerHandler<TRequest, TResponse>(
        IAsyncStreamReader<TRequest> requestStream,
        ServerCallContext context,
        ClientStreamingServerMethod<TRequest, TResponse> continuation)
    {
        using var _ = EnterScope(context);
        return await continuation(requestStream, context).ConfigureAwait(false);
    }

    public override async Task ServerStreamingServerHandler<TRequest, TResponse>(
        TRequest request,
        IServerStreamWriter<TResponse> responseStream,
        ServerCallContext context,
        ServerStreamingServerMethod<TRequest, TResponse> continuation)
    {
        using var _ = EnterScope(context);
        await continuation(request, responseStream, context).ConfigureAwait(false);
    }

    public override async Task DuplexStreamingServerHandler<TRequest, TResponse>(
        IAsyncStreamReader<TRequest> requestStream,
        IServerStreamWriter<TResponse> responseStream,
        ServerCallContext context,
        DuplexStreamingServerMethod<TRequest, TResponse> continuation)
    {
        using var _ = EnterScope(context);
        await continuation(requestStream, responseStream, context).ConfigureAwait(false);
    }

    private static IDisposable EnterScope(ServerCallContext context) =>
        SupportedLanguages.WithRequestCulture(context.RequestHeaders?.GetValue(LanguageHeader.Name));
}
