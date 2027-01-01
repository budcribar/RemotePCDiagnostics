using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using RemotePCDiagnostics.Agent.Grpc.Operations;
using RemotePCDiagnostics.Agent.Grpc.Security;
using RemotePCDiagnostics.Agent.Grpc.Transport;

namespace RemotePCDiagnostics.Agent.Grpc.Server;

/// <summary>
/// Hosts <see cref="AgentControlGrpcService"/> on Kestrel HTTP/2 over a zero-reflection
/// <see cref="IpcConnectionListenerFactory"/> (Windows named pipe or Linux Unix domain socket)
/// with 16 MiB message limits and <see cref="ReadOnlyOpsInterceptor"/> enabled globally.
/// </summary>
public sealed class AgentControlGrpcHost : IAsyncDisposable
{
    public const int MaxMessageSizeBytes = 16 * 1024 * 1024; // 16 MiB per agent_control.proto

    private readonly WebApplication _app;
    private bool _started;

    public IpcEndPoint EndPoint { get; }
    public OperationTracker Operations { get; }

    public AgentControlGrpcHost(
        IpcEndPoint endPoint,
        AgentControlHandlers handlers,
        OperationTracker? operations = null,
        ReadOnlyOpsInterceptor? interceptor = null,
        Func<global::Grpc.Core.ServerCallContext, OperationCallerIdentity>? callerIdentityResolver = null,
        Action<ILoggingBuilder>? configureLogging = null)
    {
        EndPoint = endPoint ?? throw new ArgumentNullException(nameof(endPoint));
        ArgumentNullException.ThrowIfNull(handlers);

        Operations = operations ?? new OperationTracker();
        var effectiveInterceptor = interceptor ?? new ReadOnlyOpsInterceptor();
        var service = new AgentControlGrpcService(Operations, handlers, callerIdentityResolver);

        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        configureLogging?.Invoke(builder.Logging);

        builder.Services.AddSingleton<IConnectionListenerFactory, IpcConnectionListenerFactory>();
        builder.Services.AddSingleton(effectiveInterceptor);
        builder.Services.AddSingleton<RequestLanguageInterceptor>();
        builder.Services.AddSingleton(service);
        builder.Services.AddGrpc(options =>
        {
            options.MaxReceiveMessageSize = MaxMessageSizeBytes;
            options.MaxSendMessageSize = MaxMessageSizeBytes;
            options.Interceptors.Add<ReadOnlyOpsInterceptor>();
            options.Interceptors.Add<RequestLanguageInterceptor>();
        });

        builder.WebHost.ConfigureKestrel(options =>
        {
            // An app may ask nothing for minutes, and a helper ends when its app's connection does: never close an idle one.
            options.Limits.KeepAliveTimeout = TimeSpan.MaxValue;
            options.Listen(endPoint, listenOptions =>
            {
                listenOptions.Protocols = HttpProtocols.Http2;
            });
        });

        _app = builder.Build();
        _app.MapGrpcService<AgentControlGrpcService>();
    }

    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        if (_started)
            return;

        await _app.StartAsync(cancellationToken).ConfigureAwait(false);
        _started = true;
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        if (!_started)
            return;

        await _app.StopAsync(cancellationToken).ConfigureAwait(false);
        _started = false;
    }

    public async ValueTask DisposeAsync()
    {
        if (_started)
        {
            try { await _app.StopAsync().ConfigureAwait(false); } catch { }
            _started = false;
        }

        await _app.DisposeAsync().ConfigureAwait(false);
    }
}
