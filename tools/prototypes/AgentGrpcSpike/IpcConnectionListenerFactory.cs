using System.IO.Pipelines;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Http.Features;

namespace AgentGrpcSpike;

/// <summary>
/// Endpoint marker for <see cref="IpcConnectionListenerFactory"/> so Kestrel listens on a
/// Windows named pipe or Linux Unix domain socket that WE own directly — zero reflection.
/// </summary>
internal sealed class IpcEndPoint(string address, bool isNamedPipe, UnixFileMode? unixSocketMode = null) : EndPoint
{
    public string Address { get; } = address;
    public bool IsNamedPipe { get; } = isNamedPipe;
    public UnixFileMode? UnixSocketMode { get; } = unixSocketMode;
    public override string ToString() => IsNamedPipe ? $"named-pipe:{Address}" : $"unix-socket:{Address}";
}

/// <summary>
/// Zero-reflection Kestrel transport factory owning the raw <see cref="NamedPipeServerStream"/>
/// (Windows) or <see cref="Socket"/> (Linux) directly. Attaches <see cref="PeerInfo"/> and a
/// lazy impersonation accessor onto <see cref="ConnectionContext.Items"/> before HTTP/2 starts.
/// </summary>
internal sealed class IpcConnectionListenerFactory : IConnectionListenerFactory
{
    public ValueTask<IConnectionListener> BindAsync(EndPoint endpoint, CancellationToken cancellationToken = default)
    {
        if (endpoint is not IpcEndPoint ipc)
            throw new NotSupportedException($"Unsupported endpoint type: {endpoint.GetType().FullName}");

        if (ipc.IsNamedPipe)
            return ValueTask.FromResult<IConnectionListener>(new NamedPipeConnectionListener(ipc));

        return ValueTask.FromResult<IConnectionListener>(new UnixSocketConnectionListener(ipc));
    }
}

internal sealed class NamedPipeConnectionListener(IpcEndPoint endPoint) : IConnectionListener
{
    private readonly CancellationTokenSource _disposeCts = new();
    private NamedPipeServerStream? _pending;

    public EndPoint EndPoint => endPoint;

    public async ValueTask<ConnectionContext?> AcceptAsync(CancellationToken cancellationToken = default)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
        try
        {
            var pipe = new NamedPipeServerStream(
                endPoint.Address,
                PipeDirection.InOut,
                NamedPipeServerStream.MaxAllowedServerInstances,
                PipeTransmissionMode.Byte,
                System.IO.Pipes.PipeOptions.Asynchronous);
            _pending = pipe;

            await pipe.WaitForConnectionAsync(linked.Token).ConfigureAwait(false);
            _pending = null;

            // Capture PID & exe path immediately; impersonation runs lazily after Kestrel reads from the pipe.
            var initial = PeerIdentity.InspectNamedPipeBasic(pipe);
            var ctx = new StreamConnectionContext(
                Guid.NewGuid().ToString("N"),
                pipe,
                endPoint,
                () => PeerIdentity.InspectNamedPipeWithImpersonation(pipe, initial));
            ctx.Items[PeerIdentity.ContextItemKey] = initial;
            ctx.Items[PeerIdentity.PeerAccessorKey] = (Func<PeerInfo>)ctx.ResolvePeer;
            return ctx;
        }
        catch (OperationCanceledException)
        {
            _pending?.Dispose();
            _pending = null;
            return null;
        }
        catch (ObjectDisposedException)
        {
            return null;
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
        if (endPoint.UnixSocketMode is { } mode)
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
                () => peer);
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
    private readonly CancellationTokenSource _aborted = new();
    private IDuplexPipe _transport;
    private PeerInfo? _cachedFullPeer;

    public StreamConnectionContext(
        string connectionId,
        Stream stream,
        EndPoint localEndPoint,
        Func<PeerInfo> peerResolver)
    {
        ConnectionId = connectionId;
        _stream = stream;
        _peerResolver = peerResolver;
        LocalEndPoint = localEndPoint;
        _transport = new StreamDuplexPipe(stream);
        ConnectionClosed = _aborted.Token;
        Features.Set<Microsoft.AspNetCore.Connections.Features.IConnectionItemsFeature>(new ConnectionItemsFeature(Items));
    }

    private sealed class ConnectionItemsFeature(IDictionary<object, object?> items)
        : Microsoft.AspNetCore.Connections.Features.IConnectionItemsFeature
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
        _aborted.Cancel();
        try { _stream.Dispose(); } catch { }
    }

    public override async ValueTask DisposeAsync()
    {
        await _transport.Input.CompleteAsync().ConfigureAwait(false);
        await _transport.Output.CompleteAsync().ConfigureAwait(false);
        await _stream.DisposeAsync().ConfigureAwait(false);
        _aborted.Dispose();
    }

    private sealed class StreamDuplexPipe(Stream stream) : IDuplexPipe
    {
        public PipeReader Input { get; } = PipeReader.Create(stream, new StreamPipeReaderOptions(leaveOpen: true));
        public PipeWriter Output { get; } = PipeWriter.Create(stream, new StreamPipeWriterOptions(leaveOpen: true));
    }
}
