using System.IO.Pipes;
using System.Net;

namespace RemotePCDiagnostics.Agent.Grpc.Transport;

/// <summary>
/// Endpoint marker for <see cref="IpcConnectionListenerFactory"/> so Kestrel listens on a
/// Windows named pipe or Linux Unix domain socket owned directly by the host — zero reflection.
/// </summary>
public sealed class IpcEndPoint : EndPoint
{
    public string Address { get; }
    public bool IsNamedPipe { get; }
    public UnixFileMode? UnixSocketMode { get; }
    public Func<PipeSecurity>? PipeSecurityFactory { get; }
    public bool FirstPipeInstance { get; }
    /// <summary>Lets the sandboxed Store app open the pipe. Used only with <see cref="PipeSecurityFactory"/>.</summary>
    public bool LowIntegrityLabel { get; }
    public Action? OnClientDisconnected { get; }

    public IpcEndPoint(string address, bool isNamedPipe, UnixFileMode? unixSocketMode = null)
        : this(address, isNamedPipe, unixSocketMode, pipeSecurityFactory: null, firstPipeInstance: false, lowIntegrityLabel: false, onClientDisconnected: null)
    {
    }

    public IpcEndPoint(
        string address,
        bool isNamedPipe,
        UnixFileMode? unixSocketMode,
        Func<PipeSecurity>? pipeSecurityFactory,
        bool firstPipeInstance = false,
        bool lowIntegrityLabel = false,
        Action? onClientDisconnected = null)
    {
        Address = address;
        IsNamedPipe = isNamedPipe;
        UnixSocketMode = unixSocketMode;
        PipeSecurityFactory = pipeSecurityFactory;
        FirstPipeInstance = firstPipeInstance;
        LowIntegrityLabel = lowIntegrityLabel;
        OnClientDisconnected = onClientDisconnected;
    }

    public override string ToString() => IsNamedPipe ? $"named-pipe:{Address}" : $"unix-socket:{Address}";
}
