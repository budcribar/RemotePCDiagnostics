using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Client.Tests;

public sealed class GrpcDomainReadClientTests
{
    [Fact]
    public async Task AllNineDomainReads_ReturnTypedSnapshotsWhenOk()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<ReadHardwareInventoryRequest, HardwareInventorySnapshot>("/rpcd.agent.v1.AgentControl/ReadHardwareInventory",
            _ => new HardwareInventorySnapshot { Ok = true, Computer = new ComputerSystemInfo { Manufacturer = "Dell" } });
        invoker.OnUnary<ReadDeviceDriversRequest, DeviceDriversSnapshot>("/rpcd.agent.v1.AgentControl/ReadDeviceDrivers",
            _ => new DeviceDriversSnapshot { Ok = true });
        invoker.OnUnary<ReadResourceUsageRequest, ResourceUsageSnapshot>("/rpcd.agent.v1.AgentControl/ReadResourceUsage",
            _ => new ResourceUsageSnapshot { Ok = true, LogicalProcessorCount = 16 });
        invoker.OnUnary<ReadNetworkAdaptersRequest, NetworkAdaptersSnapshot>("/rpcd.agent.v1.AgentControl/ReadNetworkAdapters",
            _ => new NetworkAdaptersSnapshot { Ok = true });
        invoker.OnUnary<ReadCrashInfoRequest, CrashInfoSnapshot>("/rpcd.agent.v1.AgentControl/ReadCrashInfo",
            _ => new CrashInfoSnapshot { Ok = true });
        invoker.OnUnary<ReadBatteryInfoRequest, BatteryInfoSnapshot>("/rpcd.agent.v1.AgentControl/ReadBatteryInfo",
            _ => new BatteryInfoSnapshot { Ok = true, AcOnline = true });
        invoker.OnUnary<ReadSecurityPostureRequest, SecurityPostureSnapshot>("/rpcd.agent.v1.AgentControl/ReadSecurityPosture",
            _ => new SecurityPostureSnapshot { Ok = true, SystemDrive = "C:" });
        invoker.OnUnary<ReadBiosSettingsRequest, BiosSettingsSnapshot>("/rpcd.agent.v1.AgentControl/ReadBiosSettings",
            _ => new BiosSettingsSnapshot { Ok = true, Vendor = BiosVendor.Lenovo });
        invoker.OnUnary<ListRestorePointsRequest, RestorePointsResponse>("/rpcd.agent.v1.AgentControl/ListRestorePoints",
            _ => new RestorePointsResponse { Ok = true });

        using var client = new GrpcDomainReadClient(new AgentControl.AgentControlClient(invoker));

        var hw = await client.ReadHardwareInventoryAsync();
        Assert.True(hw.Ok);
        Assert.False(hw.IsPartial);
        Assert.False(hw.IsRpcFailure);
        Assert.Equal("Dell", hw.Snapshot?.Computer?.Manufacturer);

        Assert.True((await client.ReadDeviceDriversAsync()).Ok);
        Assert.Equal(16, (await client.ReadResourceUsageAsync()).Snapshot?.LogicalProcessorCount);
        Assert.True((await client.ReadNetworkAdaptersAsync()).Ok);
        Assert.True((await client.ReadCrashInfoAsync()).Ok);
        Assert.True((await client.ReadBatteryInfoAsync()).Snapshot?.AcOnline);
        Assert.Equal("C:", (await client.ReadSecurityPostureAsync()).Snapshot?.SystemDrive);
        Assert.Equal(BiosVendor.Lenovo, (await client.ReadBiosSettingsAsync()).Snapshot?.Vendor);
        Assert.True((await client.ListRestorePointsAsync()).Ok);
    }

    [Fact]
    public async Task PartialReadWithProblems_PreservesSnapshotAndExposesProblemLookup()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<ReadHardwareInventoryRequest, HardwareInventorySnapshot>("/rpcd.agent.v1.AgentControl/ReadHardwareInventory", _ =>
            new HardwareInventorySnapshot
            {
                Ok = false,
                Error = "Partial read failure",
                Computer = new ComputerSystemInfo { Model = "XPS 15" },
                Problems = { new ReadProblem { Field = "services", Error = "Access denied (0x5)" } },
            });

        using var client = new GrpcDomainReadClient(new AgentControl.AgentControlClient(invoker));
        var result = await client.ReadHardwareInventoryAsync();

        Assert.False(result.Ok);
        Assert.True(result.IsPartial);
        Assert.False(result.IsRpcFailure);
        Assert.Null(result.GrpcStatusCode);
        Assert.Equal("XPS 15", result.Snapshot?.Computer?.Model);
        Assert.Equal("Partial read failure", result.Error);
        Assert.True(result.HasProblem("services"));
        Assert.True(result.HasProblem("SERVICES"));
        Assert.False(result.HasProblem("bios"));
        Assert.Equal("Access denied (0x5)", result.GetProblemError("services"));
        Assert.Null(result.GetProblemError("bios"));
    }

    [Fact]
    public async Task RpcFailure_ReturnsFailedResultWithStatusCode()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<ReadSecurityPostureRequest, SecurityPostureSnapshot>("/rpcd.agent.v1.AgentControl/ReadSecurityPosture",
            _ => throw new RpcException(new Status(StatusCode.Internal, "CIM query failed")));

        using var client = new GrpcDomainReadClient(new AgentControl.AgentControlClient(invoker));
        var result = await client.ReadSecurityPostureAsync();

        Assert.False(result.Ok);
        Assert.False(result.IsPartial);
        Assert.True(result.IsRpcFailure);
        Assert.Null(result.Snapshot);
        Assert.Empty(result.Problems);
        Assert.Equal(StatusCode.Internal, result.GrpcStatusCode);
        Assert.Equal("CIM query failed", result.Error);
    }

    [Fact]
    public async Task CancelledCall_WhenTokenRequested_ThrowsOperationCanceledException()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var invoker = new FakeCallInvoker();
        invoker.OnUnary<ReadBatteryInfoRequest, BatteryInfoSnapshot>("/rpcd.agent.v1.AgentControl/ReadBatteryInfo",
            _ => throw new RpcException(new Status(StatusCode.Cancelled, "caller cancelled")));

        using var client = new GrpcDomainReadClient(new AgentControl.AgentControlClient(invoker));

        await Assert.ThrowsAsync<OperationCanceledException>(() => client.ReadBatteryInfoAsync(cts.Token));
    }

    private sealed class FakeCallInvoker : CallInvoker
    {
        private readonly Dictionary<string, Func<object, object>> _unaryHandlers = new(StringComparer.Ordinal);

        public void OnUnary<TReq, TResp>(string fullName, Func<TReq, TResp> handler)
            where TReq : class where TResp : class
            => _unaryHandlers[fullName] = req => handler((TReq)req);

        public override AsyncUnaryCall<TResponse> AsyncUnaryCall<TRequest, TResponse>(
            Method<TRequest, TResponse> method, string? host, CallOptions options, TRequest request)
        {
            if (!_unaryHandlers.TryGetValue(method.FullName, out var handler))
                return new AsyncUnaryCall<TResponse>(
                    Task.FromException<TResponse>(new RpcException(new Status(StatusCode.Unimplemented, method.FullName))),
                    Task.FromResult(new Metadata()), () => Status.DefaultSuccess, () => new Metadata(), () => { });

            Task<TResponse> task;
            try { task = Task.FromResult((TResponse)handler(request)); }
            catch (Exception ex) { task = Task.FromException<TResponse>(ex); }

            return new AsyncUnaryCall<TResponse>(task, Task.FromResult(new Metadata()), () => Status.DefaultSuccess, () => new Metadata(), () => { });
        }

        public override TResponse BlockingUnaryCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options, TRequest request) => throw new NotSupportedException();
        public override AsyncClientStreamingCall<TRequest, TResponse> AsyncClientStreamingCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options) => throw new NotSupportedException();
        public override AsyncServerStreamingCall<TResponse> AsyncServerStreamingCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options, TRequest request) => throw new NotSupportedException();
        public override AsyncDuplexStreamingCall<TRequest, TResponse> AsyncDuplexStreamingCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options) => throw new NotSupportedException();
    }
}
