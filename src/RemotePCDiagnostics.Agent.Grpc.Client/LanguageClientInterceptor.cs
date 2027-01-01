using Grpc.Core;
using Grpc.Core.Interceptors;
using RemotePCDiagnostics.Core.Localization;

namespace RemotePCDiagnostics.Agent.Grpc.Client;

/// <summary>
/// Client interceptor that attaches the app's active language (<see cref="SupportedLanguages.CurrentCode"/>)
/// as the <see cref="LanguageHeader.Name"/> gRPC metadata header on every outbound call.
/// </summary>
public sealed class LanguageClientInterceptor : Interceptor
{
    public override TResponse BlockingUnaryCall<TRequest, TResponse>(
        TRequest request,
        ClientInterceptorContext<TRequest, TResponse> context,
        BlockingUnaryCallContinuation<TRequest, TResponse> continuation) =>
        continuation(request, WithLanguageHeader(context));

    public override AsyncUnaryCall<TResponse> AsyncUnaryCall<TRequest, TResponse>(
        TRequest request,
        ClientInterceptorContext<TRequest, TResponse> context,
        AsyncUnaryCallContinuation<TRequest, TResponse> continuation) =>
        continuation(request, WithLanguageHeader(context));

    public override AsyncClientStreamingCall<TRequest, TResponse> AsyncClientStreamingCall<TRequest, TResponse>(
        ClientInterceptorContext<TRequest, TResponse> context,
        AsyncClientStreamingCallContinuation<TRequest, TResponse> continuation) =>
        continuation(WithLanguageHeader(context));

    public override AsyncServerStreamingCall<TResponse> AsyncServerStreamingCall<TRequest, TResponse>(
        TRequest request,
        ClientInterceptorContext<TRequest, TResponse> context,
        AsyncServerStreamingCallContinuation<TRequest, TResponse> continuation) =>
        continuation(request, WithLanguageHeader(context));

    public override AsyncDuplexStreamingCall<TRequest, TResponse> AsyncDuplexStreamingCall<TRequest, TResponse>(
        ClientInterceptorContext<TRequest, TResponse> context,
        AsyncDuplexStreamingCallContinuation<TRequest, TResponse> continuation) =>
        continuation(WithLanguageHeader(context));

    private static ClientInterceptorContext<TRequest, TResponse> WithLanguageHeader<TRequest, TResponse>(
        ClientInterceptorContext<TRequest, TResponse> context)
        where TRequest : class
        where TResponse : class
    {
        var existing = context.Options.Headers;
        if (existing?.GetValue(LanguageHeader.Name) is not null)
            return context;

        var headers = new Metadata();
        if (existing is not null)
        {
            foreach (var entry in existing)
                headers.Add(entry);
        }
        headers.Add(LanguageHeader.Name, SupportedLanguages.CurrentCode);

        return new ClientInterceptorContext<TRequest, TResponse>(
            context.Method,
            context.Host,
            context.Options.WithHeaders(headers));
    }
}
