using RemotePCDiagnostics.Agent.Grpc;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Agent.Grpc.Operations;
using RemotePCDiagnostics.Agent.Grpc.Security;
using RemotePCDiagnostics.Agent.Grpc.Server;
using RemotePCDiagnostics.Agent.Grpc.Transport;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests.Bios;

/// <summary>
/// Cross-platform in-process gRPC IPC test fixture pairing <see cref="AgentControlGrpcHost"/>
/// (backed by <see cref="AgentControlHandlerFactory"/>) with <see cref="GrpcElevatedCommandBridge"/>
/// over a Windows named pipe or Linux Unix domain socket.
/// </summary>
internal sealed class BiosGrpcTestPipe : IAsyncDisposable
{
    public IpcEndPoint EndPoint { get; }
    public AgentControlGrpcHost Host { get; }
    public GrpcElevatedCommandBridge Bridge { get; }

    private BiosGrpcTestPipe(IpcEndPoint endPoint, AgentControlGrpcHost host, GrpcElevatedCommandBridge bridge)
    {
        EndPoint = endPoint;
        Host = host;
        Bridge = bridge;
    }

    public static async Task<BiosGrpcTestPipe> StartAsync(
        string prefix,
        IProcessLauncher? launcher = null,
        IAgentBiosOperations? biosOperations = null,
        CancellationToken ct = default,
        ILogger? log = null)
    {
        var id = Guid.NewGuid().ToString("N");
        var endPoint = OperatingSystem.IsWindows()
            ? new IpcEndPoint($"{prefix}-{id}", isNamedPipe: true)
            : new IpcEndPoint(
                Path.Combine(Path.GetTempPath(), $"{prefix}-{id}.sock"),
                isNamedPipe: false,
                UnixFileMode.UserRead | UnixFileMode.UserWrite);

        var handlers = AgentControlHandlerFactory.Create(new AgentControlHandlerDependencies
        {
            ProcessLauncher = launcher,
            BiosOperations = biosOperations,
            Log = log,
        });

        var host = new AgentControlGrpcHost(
            endPoint,
            handlers,
            interceptor: new ReadOnlyOpsInterceptor(_ => false),
            callerIdentityResolver: _ => OperationCallerIdentity.Elevated("bios-test-caller"));
        await host.StartAsync(ct).ConfigureAwait(false);

        var bridge = GrpcElevatedCommandBridge.Create(endPoint.Address);
        return new BiosGrpcTestPipe(endPoint, host, bridge);
    }

    public async ValueTask DisposeAsync()
    {
        Bridge.Dispose();
        await Host.DisposeAsync().ConfigureAwait(false);
    }
}
