using RemotePCDiagnostics.Agent.Grpc;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Agent.Grpc.Server;
using RemotePCDiagnostics.Agent.Grpc.Transport;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// Spins up an in-process <see cref="AgentControlGrpcHost"/> backed by
/// <see cref="AgentControlHandlerFactory"/> and connects a <see cref="GrpcElevatedCommandBridge"/>
/// over a unique Windows named pipe or Linux Unix domain socket.
/// </summary>
internal sealed class GrpcTestHarness : IAsyncDisposable
{
    public AgentControlGrpcHost Host { get; }
    public GrpcElevatedCommandBridge Bridge { get; }
    public IpcEndPoint EndPoint { get; }

    private GrpcTestHarness(AgentControlGrpcHost host, GrpcElevatedCommandBridge bridge, IpcEndPoint endPoint)
    {
        Host = host;
        Bridge = bridge;
        EndPoint = endPoint;
    }

    public static async Task<GrpcTestHarness> StartAsync(
        AgentControlHandlerDependencies deps,
        CancellationToken ct = default,
        string? endpointAddress = null,
        bool restricted = false,
        Action? onClientDisconnected = null,
        AgentControlHandlers? customHandlers = null)
    {
        var id = Guid.NewGuid().ToString("N");
        var address = endpointAddress ?? (OperatingSystem.IsWindows()
            ? $"rpd-grpc-test-{id}"
            : Path.Combine(Path.GetTempPath(), $"rpd-grpc-test-{id}.sock"));
        var endPoint = new IpcEndPoint(
            address,
            isNamedPipe: OperatingSystem.IsWindows(),
            unixSocketMode: null,
            pipeSecurityFactory: null,
            firstPipeInstance: false,
            postCreatePipeHandle: null,
            onClientDisconnected: onClientDisconnected);

        var handlers = customHandlers ?? AgentControlHandlerFactory.Create(deps);
        var host = new AgentControlGrpcHost(
            endPoint,
            handlers,
            interceptor: new RemotePCDiagnostics.Agent.Grpc.Security.ReadOnlyOpsInterceptor(_ => restricted));
        await host.StartAsync(ct);

        var bridge = GrpcElevatedCommandBridge.Create(endPoint.Address);
        return new GrpcTestHarness(host, bridge, endPoint);
    }

    public static async Task<(IDisposable Server, Task Task, GrpcElevatedCommandBridge Client)> StartLegacyTupleAsync(
        AgentControlHandlerDependencies deps,
        CancellationToken ct = default)
    {
        var harness = await StartAsync(deps, ct);
        return (new SyncDisposer(harness), Task.CompletedTask, harness.Bridge);
    }

    public async ValueTask DisposeAsync()
    {
        Bridge.Dispose();
        await Host.DisposeAsync();
        if (!OperatingSystem.IsWindows() && EndPoint.Address.StartsWith(Path.GetTempPath(), StringComparison.Ordinal))
        {
            try { File.Delete(EndPoint.Address); } catch { }
        }
    }

    private sealed class SyncDisposer(GrpcTestHarness harness) : IDisposable
    {
        public void Dispose() => harness.DisposeAsync().AsTask().GetAwaiter().GetResult();
    }
}
