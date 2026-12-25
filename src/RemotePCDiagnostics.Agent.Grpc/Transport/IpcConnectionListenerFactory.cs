using System.IO.Pipelines;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using RemotePCDiagnostics.Agent.Grpc.Security;

namespace RemotePCDiagnostics.Agent.Grpc.Transport;

/// <summary>
/// Zero-reflection Kestrel transport factory owning the raw <see cref="NamedPipeServerStream"/>
/// (Windows) or <see cref="Socket"/> (Linux) directly. Attaches <see cref="PeerInfo"/> and a
/// lazy impersonation accessor onto <see cref="ConnectionContext.Items"/> before HTTP/2 starts.
/// </summary>
public sealed class IpcConnectionListenerFactory(ILoggerFactory? loggers = null) : IConnectionListenerFactory
{
    private readonly ILogger _log = (loggers ?? NullLoggerFactory.Instance).CreateLogger("AgentPipeListener");

    public ValueTask<IConnectionListener> BindAsync(EndPoint endpoint, CancellationToken cancellationToken = default)
    {
        if (endpoint is not IpcEndPoint ipc)
            throw new NotSupportedException($"Unsupported endpoint type: {endpoint.GetType().FullName}");

        if (ipc.IsNamedPipe)
            return ValueTask.FromResult<IConnectionListener>(new NamedPipeConnectionListener(ipc, _log));

        return ValueTask.FromResult<IConnectionListener>(new UnixSocketConnectionListener(ipc));
    }
}

internal sealed class NamedPipeConnectionListener(IpcEndPoint endPoint, ILogger log) : IConnectionListener
{
    /// <summary>The wait after a failed attempt, so a failure that repeats doesn't spin.</summary>
    private static readonly TimeSpan RetryDelay = TimeSpan.FromSeconds(1);

    private readonly CancellationTokenSource _disposeCts = new();
    private NamedPipeServerStream? _pending;
    private int _openInstances;
    private string? _lastProblem;

    public EndPoint EndPoint => endPoint;

    private NamedPipeServerStream CreateServerPipe()
    {
        var pipeOpts = System.IO.Pipes.PipeOptions.Asynchronous;
        // Whenever none of this listener's own instances is open, so also after a failed attempt and after the last app left.
        if (endPoint.FirstPipeInstance && Volatile.Read(ref _openInstances) == 0)
            pipeOpts |= System.IO.Pipes.PipeOptions.FirstPipeInstance;

        if (OperatingSystem.IsWindows() && endPoint.PipeSecurityFactory is { } securityFactory)
        {
            var security = securityFactory();
            if (endPoint.LowIntegrityLabel)
                return WindowsPipeSecurity.CreateLabelledPipe(endPoint.Address, security, pipeOpts.HasFlag(System.IO.Pipes.PipeOptions.FirstPipeInstance));

            return NamedPipeServerStreamAcl.Create(
                endPoint.Address,
                PipeDirection.InOut,
                NamedPipeServerStream.MaxAllowedServerInstances,
                PipeTransmissionMode.Byte,
                pipeOpts,
                inBufferSize: 65536,
                outBufferSize: 65536,
                security);
        }

        return new NamedPipeServerStream(
            endPoint.Address,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            pipeOpts);
    }

    public async ValueTask<ConnectionContext?> AcceptAsync(CancellationToken cancellationToken = default)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
        while (true)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = CreateServerPipe();
                Interlocked.Increment(ref _openInstances);
                _pending = pipe;
                _lastProblem = null;

                await pipe.WaitForConnectionAsync(linked.Token).ConfigureAwait(false);
                _pending = null;

                // Capture PID, exe path, session ID, package family & remote flag immediately;
                // impersonation (split-token UAC admin check) runs lazily after Kestrel reads from the pipe.
                var connected = pipe;
                var initial = PeerIdentity.InspectNamedPipeBasic(connected);
                var ctx = new StreamConnectionContext(
                    Guid.NewGuid().ToString("N"),
                    connected,
                    endPoint,
                    () => PeerIdentity.InspectNamedPipeWithImpersonation(connected, initial),
                    () =>
                    {
                        Interlocked.Decrement(ref _openInstances);
                        endPoint.OnClientDisconnected?.Invoke();
                    });
                ctx.Items[PeerIdentity.ContextItemKey] = initial;
                ctx.Items[PeerIdentity.PeerAccessorKey] = (Func<PeerInfo>)ctx.ResolvePeer;
                return ctx;
            }
            catch (Exception ex)
            {
                _pending = null;
                if (pipe is not null)
                {
                    pipe.Dispose();
                    Interlocked.Decrement(ref _openInstances);
                }
                if (linked.IsCancellationRequested || ex is OperationCanceledException or ObjectDisposedException)
                    return null;

                // Kestrel stops accepting for good when this method throws, so one bad connection would leave the Agent
                // running with nobody answering its pipe. Say what happened and listen again.
                // A problem that stays the same is logged once, not every second.
                if (_lastProblem != ex.Message)
                    log.LogWarning(ex, "The Agent's pipe '{Pipe}' could not take a connection; listening again.", endPoint.Address);
                _lastProblem = ex.Message;
                try { await Task.Delay(RetryDelay, linked.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { return null; }
            }
        }
    }

    public ValueTask UnbindAsync(CancellationToken cancellationToken = default)
    {
        _disposeCts.Cancel();
        _pending?.Dispose();
        _pending = null;
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync()
    {
        _disposeCts.Cancel();
        _pending?.Dispose();
        _pending = null;
        _disposeCts.Dispose();
        return ValueTask.CompletedTask;
    }
}

internal sealed class UnixSocketConnectionListener : IConnectionListener
{
    private readonly IpcEndPoint _endPoint;
    private readonly Socket _listener;

    public EndPoint EndPoint => _endPoint;

    public UnixSocketConnectionListener(IpcEndPoint endPoint)
    {
        _endPoint = endPoint;
        if (File.Exists(endPoint.Address))
            File.Delete(endPoint.Address);

        _listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        _listener.Bind(new UnixDomainSocketEndPoint(endPoint.Address));
        if (endPoint.UnixSocketMode is { } mode && !OperatingSystem.IsWindows())
            File.SetUnixFileMode(endPoint.Address, mode);
        _listener.Listen(backlog: 32);
    }

    public async ValueTask<ConnectionContext?> AcceptAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var client = await _listener.AcceptAsync(cancellationToken).ConfigureAwait(false);
            var peer = PeerIdentity.InspectUnixSocket(client);
            var stream = new NetworkStream(client, ownsSocket: true);
            var ctx = new StreamConnectionContext(
                Guid.NewGuid().ToString("N"),
                stream,
                _endPoint,
                () => peer,
                _endPoint.OnClientDisconnected);
            ctx.Items[PeerIdentity.ContextItemKey] = peer;
            ctx.Items[PeerIdentity.PeerAccessorKey] = (Func<PeerInfo>)ctx.ResolvePeer;
            return ctx;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (ObjectDisposedException)
        {
            return null;
        }
        catch (SocketException)
        {
            return null;
        }
    }

    public ValueTask UnbindAsync(CancellationToken cancellationToken = default)
    {
        try { _listener.Dispose(); } catch { }
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync()
    {
        try { _listener.Dispose(); } catch { }
        try
        {
            if (File.Exists(_endPoint.Address))
                File.Delete(_endPoint.Address);
        }
        catch { }
        return ValueTask.CompletedTask;
    }
}

internal sealed class StreamConnectionContext : ConnectionContext
{
    private readonly Stream _stream;
    private readonly Func<PeerInfo> _peerResolver;
    private readonly Action? _onClientDisconnected;
    private readonly CancellationTokenSource _aborted = new();
    private IDuplexPipe _transport;
    private PeerInfo? _cachedFullPeer;
    private int _disposed;

    public StreamConnectionContext(
        string connectionId,
        Stream stream,
        EndPoint localEndPoint,
        Func<PeerInfo> peerResolver,
        Action? onClientDisconnected = null)
    {
        ConnectionId = connectionId;
        _stream = stream;
        _peerResolver = peerResolver;
        _onClientDisconnected = onClientDisconnected;
        LocalEndPoint = localEndPoint;
        _transport = new StreamDuplexPipe(stream);
        ConnectionClosed = _aborted.Token;
        Features.Set<IConnectionItemsFeature>(new ConnectionItemsFeature(Items));
    }

    private sealed class ConnectionItemsFeature(IDictionary<object, object?> items) : IConnectionItemsFeature
    {
        public IDictionary<object, object?> Items { get; set; } = items;
    }

    public override string ConnectionId { get; set; }
    public override IFeatureCollection Features { get; } = new FeatureCollection();
    public override IDictionary<object, object?> Items { get; set; } = new ConnectionItems();
    public override IDuplexPipe Transport
    {
        get => _transport;
        set => _transport = value;
    }

    public PeerInfo ResolvePeer()
    {
        if (_cachedFullPeer is not null)
            return _cachedFullPeer;
        var resolved = _peerResolver();
        if (resolved.IsAdministrator is not null)
            _cachedFullPeer = resolved;
        return resolved;
    }

    public override void Abort(ConnectionAbortedException abortReason)
    {
        if (Volatile.Read(ref _disposed) != 0)
            return;

        try { _aborted.Cancel(); } catch { }
        try { _transport.Input.CancelPendingRead(); } catch { }
        try { _transport.Output.CancelPendingFlush(); } catch { }
        try { _stream.Dispose(); } catch { }
    }

    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        try { _aborted.Cancel(); } catch { }
        try { _transport.Input.CancelPendingRead(); } catch { }
        try { _transport.Output.CancelPendingFlush(); } catch { }
        try { await _stream.DisposeAsync().ConfigureAwait(false); } catch { }
        try { await _transport.Input.CompleteAsync().ConfigureAwait(false); } catch { }
        try { await _transport.Output.CompleteAsync().ConfigureAwait(false); } catch { }
        _aborted.Dispose();
        try { _onClientDisconnected?.Invoke(); } catch { }
    }

    private sealed class StreamDuplexPipe(Stream stream) : IDuplexPipe
    {
        public PipeReader Input { get; } = PipeReader.Create(stream, new StreamPipeReaderOptions(leaveOpen: true));
        public PipeWriter Output { get; } = PipeWriter.Create(stream, new StreamPipeWriterOptions(leaveOpen: true));
    }
}
