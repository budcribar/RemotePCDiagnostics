using System.IO.Pipes;
using System.Net.Sockets;
using Grpc.Net.Client;

namespace RemotePCDiagnostics.Agent.Grpc.Client;

/// <summary>
/// Selects the local IPC transport used by <see cref="IpcChannelFactory"/>.
/// </summary>
public enum IpcTransportKind
{
    /// <summary>Named pipe on Windows, Unix domain socket on Linux/macOS.</summary>
    PlatformDefault = 0,
    /// <summary>Windows named pipe (<see cref="NamedPipeClientStream"/>).</summary>
    NamedPipe = 1,
    /// <summary>Unix domain socket (<see cref="UnixDomainSocketEndPoint"/>).</summary>
    UnixDomainSocket = 2,
}

/// <summary>
/// Configuration for creating a local IPC <see cref="GrpcChannel"/>.
/// </summary>
public sealed class IpcChannelOptions
{
    /// <summary>Maximum inbound gRPC message size in bytes. Defaults to 16 MiB per <c>agent_control.proto</c>.</summary>
    public int MaxReceiveMessageSize { get; init; } = IpcChannelFactory.MaxMessageBytes;

    /// <summary>Maximum outbound gRPC message size in bytes. Defaults to 16 MiB per <c>agent_control.proto</c>.</summary>
    public int MaxSendMessageSize { get; init; } = IpcChannelFactory.MaxMessageBytes;

    /// <summary>Transport kind override. Defaults to <see cref="IpcTransportKind.PlatformDefault"/>.</summary>
    public IpcTransportKind Transport { get; init; } = IpcTransportKind.PlatformDefault;

    /// <summary>Optional connect timeout applied when connecting to the pipe or socket.</summary>
    public TimeSpan? ConnectTimeout { get; init; }

    /// <summary>Optional server name for Windows named pipes. Defaults to <c>"."</c> (local machine).</summary>
    public string PipeServerName { get; init; } = ".";
}

/// <summary>
/// Creates cross-platform local IPC <see cref="GrpcChannel"/> instances (Windows named pipe or Linux Unix domain socket)
/// with HTTP/2 over <see cref="SocketsHttpHandler.ConnectCallback"/> and explicit 16 MiB message limits.
/// </summary>
public static class IpcChannelFactory
{
    /// <summary>Explicit message size limit required by <c>agent_control.proto</c> (16 MiB).</summary>
    public const int MaxMessageBytes = 16 * 1024 * 1024;

    /// <summary>Logical address passed to <see cref="GrpcChannel.ForAddress(string, GrpcChannelOptions)"/> for local IPC.</summary>
    public const string LoopbackAddress = "http://localhost";

    /// <summary>
    /// Resolves the effective <see cref="IpcTransportKind"/> for the current operating system.
    /// </summary>
    public static IpcTransportKind ResolveTransport(IpcTransportKind requested = IpcTransportKind.PlatformDefault) =>
        requested switch
        {
            IpcTransportKind.PlatformDefault => OperatingSystem.IsWindows()
                ? IpcTransportKind.NamedPipe
                : IpcTransportKind.UnixDomainSocket,
            IpcTransportKind.NamedPipe => IpcTransportKind.NamedPipe,
            IpcTransportKind.UnixDomainSocket => IpcTransportKind.UnixDomainSocket,
            _ => throw new ArgumentOutOfRangeException(nameof(requested), requested, "Unknown IPC transport kind."),
        };

    /// <summary>
    /// Creates a <see cref="GrpcChannel"/> connected to a Windows named pipe or Unix domain socket.
    /// </summary>
    public static GrpcChannel Create(string endpoint, IpcChannelOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(endpoint);
        var effective = options ?? new IpcChannelOptions();
        ValidateOptions(effective);

        var transport = ResolveTransport(effective.Transport);
        var handler = CreateHttpHandler(endpoint, transport, effective);
        var channelOptions = BuildGrpcChannelOptions(handler, effective);

        return GrpcChannel.ForAddress(LoopbackAddress, channelOptions);
    }

    /// <summary>
    /// Creates a <see cref="GrpcChannel"/> connected to a Windows named pipe.
    /// </summary>
    public static GrpcChannel CreateNamedPipeChannel(string pipeName, IpcChannelOptions? options = null)
    {
        var baseOptions = options ?? new IpcChannelOptions();
        return Create(pipeName, new IpcChannelOptions
        {
            MaxReceiveMessageSize = baseOptions.MaxReceiveMessageSize,
            MaxSendMessageSize = baseOptions.MaxSendMessageSize,
            Transport = IpcTransportKind.NamedPipe,
            ConnectTimeout = baseOptions.ConnectTimeout,
            PipeServerName = baseOptions.PipeServerName,
        });
    }

    /// <summary>
    /// Creates a <see cref="GrpcChannel"/> connected to a Unix domain socket.
    /// </summary>
    public static GrpcChannel CreateUnixSocketChannel(string socketPath, IpcChannelOptions? options = null)
    {
        var baseOptions = options ?? new IpcChannelOptions();
        return Create(socketPath, new IpcChannelOptions
        {
            MaxReceiveMessageSize = baseOptions.MaxReceiveMessageSize,
            MaxSendMessageSize = baseOptions.MaxSendMessageSize,
            Transport = IpcTransportKind.UnixDomainSocket,
            ConnectTimeout = baseOptions.ConnectTimeout,
            PipeServerName = baseOptions.PipeServerName,
        });
    }

    /// <summary>
    /// Builds the <see cref="SocketsHttpHandler"/> configured with a local IPC <see cref="SocketsHttpHandler.ConnectCallback"/>.
    /// </summary>
    public static SocketsHttpHandler CreateHttpHandler(
        string endpoint,
        IpcTransportKind transport,
        IpcChannelOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(endpoint);
        var effective = options ?? new IpcChannelOptions();
        ValidateOptions(effective);

        var resolved = ResolveTransport(transport);
        var pipeServer = effective.PipeServerName;
        var connectTimeout = effective.ConnectTimeout;

        return new SocketsHttpHandler
        {
            EnableMultipleHttp2Connections = false,
            // A helper ends when its app's connection does, so an idle connection stays open.
            PooledConnectionIdleTimeout = Timeout.InfiniteTimeSpan,
            ConnectCallback = async (_, ct) =>
            {
                using var timeoutCts = connectTimeout.HasValue
                    ? CancellationTokenSource.CreateLinkedTokenSource(ct)
                    : null;
                if (timeoutCts is not null)
                    timeoutCts.CancelAfter(connectTimeout!.Value);

                var effectiveCt = timeoutCts?.Token ?? ct;

                if (resolved == IpcTransportKind.NamedPipe)
                {
                    var pipe = new NamedPipeClientStream(
                        pipeServer,
                        endpoint,
                        PipeDirection.InOut,
                        PipeOptions.Asynchronous);
                    try
                    {
                        await pipe.ConnectAsync(effectiveCt).ConfigureAwait(false);
                        if (ServiceEndpointCheck.Problem(endpoint, pipe) is { } problem)
                            throw new IOException(problem);
                        return pipe;
                    }
                    catch
                    {
                        await pipe.DisposeAsync().ConfigureAwait(false);
                        throw;
                    }
                }

                var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                try
                {
                    await socket.ConnectAsync(new UnixDomainSocketEndPoint(endpoint), effectiveCt).ConfigureAwait(false);
                    if (ServiceEndpointCheck.Problem(endpoint, socket) is { } problem)
                        throw new IOException(problem);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
        };
    }

    /// <summary>
    /// Builds <see cref="GrpcChannelOptions"/> with explicit 16 MiB (or configured) send/receive limits.
    /// </summary>
    public static GrpcChannelOptions BuildGrpcChannelOptions(HttpMessageHandler handler, IpcChannelOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(handler);
        var effective = options ?? new IpcChannelOptions();
        ValidateOptions(effective);

        return new GrpcChannelOptions
        {
            HttpHandler = handler,
            DisposeHttpClient = true,
            MaxReceiveMessageSize = effective.MaxReceiveMessageSize,
            MaxSendMessageSize = effective.MaxSendMessageSize,
        };
    }

    private static void ValidateOptions(IpcChannelOptions options)
    {
        if (options.MaxReceiveMessageSize <= 0)
            throw new ArgumentOutOfRangeException(nameof(options.MaxReceiveMessageSize), "MaxReceiveMessageSize must be positive.");
        if (options.MaxSendMessageSize <= 0)
            throw new ArgumentOutOfRangeException(nameof(options.MaxSendMessageSize), "MaxSendMessageSize must be positive.");
        if (options.ConnectTimeout.HasValue && options.ConnectTimeout.Value <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(options.ConnectTimeout), "ConnectTimeout must be positive when specified.");
        if (string.IsNullOrWhiteSpace(options.PipeServerName))
            throw new ArgumentException("PipeServerName must not be empty.", nameof(options.PipeServerName));
    }
}
