using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Client.Tests;

public sealed class GrpcElevatedToolRouterTests
{
    [Fact]
    public void WindowsToolMappers_MapAllAllowlistedTools()
    {
        Assert.Equal(HibernationFileType.Full,
            GrpcElevatedToolRouter.TryMapHibernationSetting("op", ["/h", "/type", "full"])?.HibernationFileType);
        Assert.Equal(HibernationFileType.Reduced,
            GrpcElevatedToolRouter.TryMapHibernationSetting("op", ["/h", "/type", "reduced"])?.HibernationFileType);

        Assert.Equal(NetworkToolRequest.Types.Action.IpconfigFlushDns,
            GrpcElevatedToolRouter.TryMapNetworkTool("op", "ipconfig.exe", ["/flushdns"], null)?.Action);
        Assert.Equal(NetworkToolRequest.Types.Action.NetshWlanInterfaces,
            GrpcElevatedToolRouter.TryMapNetworkTool("op", "netsh.exe", ["wlan", "show", "interfaces"], null)?.Action);

        Assert.Equal(PowerCfgRead.ActiveScheme,
            GrpcElevatedToolRouter.TryMapPowerCfg("op", ["/getactivescheme"], null)?.Read);
        Assert.Equal(PowerCfgRead.WakeArmedDevices,
            GrpcElevatedToolRouter.TryMapPowerCfg("op", ["/devicequery", "wake_armed"], null)?.Read);
        Assert.Equal("abc",
            GrpcElevatedToolRouter.TryMapPowerCfg("op", ["/setactive", "abc"], null)?.SetActiveSchemeGuid);

        var evt = GrpcElevatedToolRouter.TryMapEventLogQuery("op", ["qe", "System", "/c:50", "/rd:true", "/f:xml"], 5000);
        Assert.NotNull(evt);
        Assert.Equal("System", evt.Channel);
        Assert.Equal(50, evt.MaxEvents);
        Assert.True(evt.ReverseDirection);
        Assert.Equal(EventLogQueryRequest.Types.Format.Xml, evt.Format);

        Assert.Equal(PnpToolRequest.ActionOneofCase.ScanDevices,
            GrpcElevatedToolRouter.TryMapPnpTool("op", ["/scan-devices"], null)?.ActionCase);
        Assert.Equal("DEV\\1",
            GrpcElevatedToolRouter.TryMapPnpTool("op", ["/restart-device", "DEV\\1"], null)?.RestartDeviceInstanceId);

        Assert.Equal(ShutdownRequest.ActionOneofCase.Abort,
            GrpcElevatedToolRouter.TryMapShutdown("op", "shutdown.exe", ["/a"])?.ActionCase);
        var restart = GrpcElevatedToolRouter.TryMapShutdown("op", "shutdown.exe", ["/g", "/t", "30", "/c", "bye"]);
        Assert.True(restart?.Restart?.ReopenApps);
        Assert.Equal(30, restart?.Restart?.DelaySeconds);
        Assert.Equal("bye", restart?.Restart?.Message);
    }

    [Fact]
    public void LinuxToolMappers_MapPackageSmartCtlDdAndShutdown()
    {
        Assert.Equal(LinuxPackageActionRequest.Types.Action.AptUpdate,
            GrpcElevatedToolRouter.TryMapLinuxPackageAction("op", "apt-get", ["update"], null)?.Action);
        Assert.Equal(LinuxPackageActionRequest.Types.Package.Smartmontools,
            GrpcElevatedToolRouter.TryMapLinuxPackageAction("op", "apt-get", ["install", "-y", "smartmontools"], null)?.Package);
        Assert.Equal(LinuxPackageActionRequest.Types.Action.DnfUpgrade,
            GrpcElevatedToolRouter.TryMapLinuxPackageAction("op", "dnf", ["-y", "upgrade"], null)?.Action);
        Assert.Equal(LinuxPackageActionRequest.Types.Action.UbuntuDriversAutoinstall,
            GrpcElevatedToolRouter.TryMapLinuxPackageAction("op", "ubuntu-drivers", ["autoinstall"], null)?.Action);

        Assert.Equal(SmartCtlRequest.Types.Action.QueryHealth,
            GrpcElevatedToolRouter.TryMapSmartCtl("op", ["-i", "-H", "-l", "selftest", "-j", "/dev/sda"], null)?.Action);
        var dd = GrpcElevatedToolRouter.TryMapSurfaceSample("op", ["if=/dev/sda", "of=/dev/null", "bs=1048576", "count=1", "skip=0"], null);
        Assert.Equal("/dev/sda", dd?.DevicePath);
        Assert.Equal(1048576, dd?.BlockSizeBytes);

        var linuxRestart = GrpcElevatedToolRouter.TryMapShutdown("op", "shutdown", ["-r", "+2", "rebooting"]);
        Assert.Equal(120, linuxRestart?.Restart?.DelaySeconds);
    }

    [Fact]
    public async Task SetScheduledTaskEnabledAsync_MapsEmptyTaskStateToNull()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<SetScheduledTaskRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/SetScheduledTask", _ =>
            new OperationOutcome
            {
                Result = new OperationResult { Ok = false, ErrorCode = ErrorCode.Refused, Error = "refused" },
                AppRemoval = new AppRemovalDetail { TaskState = "" },
            });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));
        var res = await bridge.SetScheduledTaskEnabledAsync(@"\Bad\Task", false);

        Assert.False(res.Ok);
        Assert.Null(res.TaskState);
    }

    [Fact]
    public async Task SuspendBitLockerAsync_MidCallCancellationPropagatesAndKeepsBridgeConnected()
    {
        using var cts = new CancellationTokenSource();
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<SuspendBitLockerRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/SuspendBitLocker", _ =>
        {
            cts.Cancel();
            throw new RpcException(new Status(StatusCode.Cancelled, "cancelled"));
        });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => bridge.SuspendBitLockerAsync("C:", cts.Token));
        Assert.True(bridge.IsConnected);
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
