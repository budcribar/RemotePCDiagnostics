using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent.Grpc.Client.Tests;

public sealed class GrpcBridgeFactoryTests
{
    [Fact]
    public void ResolveEndpoint_RespectsPrecedenceAndPlatformDefaults()
    {
        // Explicit overrides env var and platform default
        Assert.Equal("custom-pipe", GrpcBridgeFactory.ResolveEndpoint(
            explicitEndpoint: "  custom-pipe  ",
            getEnvironmentVariable: _ => "env-pipe",
            isWindows: () => true,
            isLinux: () => false));

        // Env var overrides platform default
        Assert.Equal("env-sock", GrpcBridgeFactory.ResolveEndpoint(
            explicitEndpoint: null,
            getEnvironmentVariable: name => name == GrpcBridgeFactory.EndpointEnvVar ? "env-sock" : null,
            isWindows: () => false,
            isLinux: () => true));

        // Windows default
        Assert.Equal(ElevationService.ServiceAdminPipeName, GrpcBridgeFactory.ResolveEndpoint(
            explicitEndpoint: null,
            getEnvironmentVariable: _ => null,
            isWindows: () => true,
            isLinux: () => false));

        // Linux default
        Assert.Equal(ElevationService.LinuxServiceSocketPath, GrpcBridgeFactory.ResolveEndpoint(
            explicitEndpoint: null,
            getEnvironmentVariable: _ => null,
            isWindows: () => false,
            isLinux: () => true));

        // Unsupported platform returns null
        Assert.Null(GrpcBridgeFactory.ResolveEndpoint(
            explicitEndpoint: null,
            getEnvironmentVariable: _ => null,
            isWindows: () => false,
            isLinux: () => false));
    }

    [Fact]
    public async Task VerifyAndWrapAsync_CompatibleAgent_ReturnsSessionAndDisposesCleanly()
    {
        var invoker = new StatusCallInvoker(_ => new AgentStatus { ContractVersion = 1, Version = "1.4.0" });
        var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        using var session = await GrpcBridgeFactory.VerifyAndWrapAsync("test-pipe", bridge, requiredVersion: 1);

        Assert.Equal("test-pipe", session.Endpoint);
        Assert.Same(bridge, session.Bridge);
        Assert.True(session.Compatibility.IsCompatible);
        Assert.True(bridge.IsConnected);

        session.Dispose();
        Assert.False(bridge.IsConnected);
    }

    [Fact]
    public async Task VerifyAndWrapAsync_IncompatibleAgent_DisposesBridgeAndThrows()
    {
        var invoker = new StatusCallInvoker(_ => new AgentStatus { ContractVersion = 1, Version = "1.0.0" });
        var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            GrpcBridgeFactory.VerifyAndWrapAsync("test-pipe", bridge, requiredVersion: 2));

        Assert.Contains("Update the Agent", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(bridge.IsConnected);
    }

    [Fact]
    public async Task VerifyAndWrapAsync_UnreachableAgent_DisposesBridgeAndThrows()
    {
        var invoker = new StatusCallInvoker(_ => throw new RpcException(new Status(StatusCode.Unavailable, "pipe down")));
        var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            GrpcBridgeFactory.VerifyAndWrapAsync("test-pipe", bridge, requiredVersion: 1));

        Assert.Contains("pipe down", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(bridge.IsConnected);
    }

    private sealed class StatusCallInvoker(Func<GetStatusRequest, AgentStatus> handler) : CallInvoker
    {
        public override AsyncUnaryCall<TResponse> AsyncUnaryCall<TRequest, TResponse>(
            Method<TRequest, TResponse> method, string? host, CallOptions options, TRequest request)
        {
            Task<TResponse> responseTask;
            try
            {
                if (method.FullName != "/rpcd.agent.v1.AgentControl/GetStatus")
                    throw new RpcException(new Status(StatusCode.Unimplemented, method.FullName));
                responseTask = Task.FromResult((TResponse)(object)handler((GetStatusRequest)(object)request));
            }
            catch (Exception ex)
            {
                responseTask = Task.FromException<TResponse>(ex);
            }

            return new AsyncUnaryCall<TResponse>(responseTask, Task.FromResult(new Metadata()), () => Status.DefaultSuccess, () => new Metadata(), () => { });
        }

        public override TResponse BlockingUnaryCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options, TRequest request) => throw new NotSupportedException();
        public override AsyncClientStreamingCall<TRequest, TResponse> AsyncClientStreamingCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options) => throw new NotSupportedException();
        public override AsyncServerStreamingCall<TResponse> AsyncServerStreamingCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options, TRequest request) => throw new NotSupportedException();
        public override AsyncDuplexStreamingCall<TRequest, TResponse> AsyncDuplexStreamingCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options) => throw new NotSupportedException();
    }
}
