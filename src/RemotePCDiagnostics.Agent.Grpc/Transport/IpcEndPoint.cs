using System.Net;

namespace RemotePCDiagnostics.Agent.Grpc.Transport;

/// <summary>
/// Endpoint marker for <see cref="IpcConnectionListenerFactory"/> so Kestrel listens on a
/// Windows named pipe or Linux Unix domain socket owned directly by the host — zero reflection.
/// </summary>
public sealed class IpcEndPoint(string address, bool isNamedPipe, UnixFileMode? unixSocketMode = null) : EndPoint
{
    public string Address { get; } = address;
    public bool IsNamedPipe { get; } = isNamedPipe;
    public UnixFileMode? UnixSocketMode { get; } = unixSocketMode;

    public override string ToString() => IsNamedPipe ? $"named-pipe:{Address}" : $"unix-socket:{Address}";
}
