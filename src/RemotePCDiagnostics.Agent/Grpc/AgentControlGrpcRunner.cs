using RemotePCDiagnostics.Agent.Grpc.Operations;
using RemotePCDiagnostics.Agent.Grpc.Security;
using RemotePCDiagnostics.Agent.Grpc.Server;
using RemotePCDiagnostics.Agent.Grpc.Transport;

namespace RemotePCDiagnostics.Agent.Grpc;

/// <summary>
/// Starts and manages <see cref="AgentControlGrpcHost"/> on the platform's local IPC endpoint
/// (Windows named pipe or Linux Unix domain socket).
/// </summary>
public static class AgentControlGrpcRunner
{
    public static IpcEndPoint CreateEndPoint(string address, UnixFileMode? unixSocketMode = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var isNamedPipe = OperatingSystem.IsWindows();
        return new IpcEndPoint(address, isNamedPipe, isNamedPipe ? null : unixSocketMode);
    }

    public static async Task RunUntilCancelledAsync(
        string address,
        AgentControlHandlers handlers,
        CancellationToken cancellationToken,
        UnixFileMode? unixSocketMode = null,
        OperationTracker? operations = null,
        ReadOnlyOpsInterceptor? interceptor = null)
    {
        var endPoint = CreateEndPoint(address, unixSocketMode);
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
}
