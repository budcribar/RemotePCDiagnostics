using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Http;
using RemotePCDiagnostics.Agent.Grpc.Security;
using RemotePCDiagnostics.Agent.Grpc.Transport;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Tests;

public sealed class ReadOnlyOpsInterceptorTests
{
    private const string Prefix = "/rpcd.agent.v1.AgentControl/";

    public static TheoryData<string> AllowedMethodNames =>
    [
        "GetStatus",
        "GetEnrollment",
        "GetUpdateStatus",
        "UploadBenchmark",
        "PublishReport",
        "ReadHardwareInventory",
        "ReadDeviceDrivers",
        "ReadResourceUsage",
        "ReadNetworkAdapters",
        "ReadSensors",
        "ReadDrives",
        "ReadCrashInfo",
        "ReadBatteryInfo",
        "ReadSecurityPosture",
        "ReadBiosSettings",
        "ListRestorePoints",
        "ReadDeviceEncryptionSupport",
        "ReadState",
        "ListJournalEntries",
        "GetAwakeStatus",
        "AcquireAwakeLease",
        "ReleaseAwakeLease",
        "CancelOperation",
    ];

    public static TheoryData<string> ElevatedMethodNames =>
    [
        "GetOperationStatus",
        "WatchOperation",
        "ReadDefenderStatus",
        "GetServiceState",
        "ReadStartupTasks",
        "PrepareMachine",
        "WriteState",
        "AddJournalEntry",
        "RemoveJournalEntry",
        "ManageService",
        "ApplySystemSetting",
        "ApplyMachineTweak",
        "SetPowerSetting",
        "SyncSystemTime",
        "ManageShutdown",
        "RemoveAppx",
        "KeepReinstalledAppx",
        "RunUninstaller",
        "SetScheduledTask",
        "SetTaskWakeToRun",
        "ManageResumeTask",
        "ManageSecuritySetting",
        "ApplyLinuxHardening",
        "OptimizeVolumes",
        "InstallOsUpdates",
        "CleanTempFiles",
        "StopProcess",
        "AnalyzeCrashDump",
        "SetCapturePrivacy",
        "ManageAudioServices",
        "InstallDotNetSdk",
        "ManageHpBatteryCharge",
        "ManageMemoryDiagnostic",
        "ManageDiskReadScan",
        "ManageDriveSelfTest",
        "ManageCoolingModes",
        "ManageBatteryDrainPower",
        "RunSleepStudy",
        "ListAllUsersPackages",
        "ManageVendorDriver",
        "ManageSystemProtection",
        "ManageShadowStorage",
        "RunSecurityAudit",
        "SelfUpdate",
        "UpdateRpcd",
        "StartModuleHost",
        "RunSystemFileRepair",
        "RunNetworkTool",
        "RunPowerCfg",
        "QueryEventLog",
        "RunPnpTool",
        "GetSystemInfoTool",
        "RunDiskCleanup",
        "EnableFirewall",
        "RunLinuxPackageAction",
        "RunSmartCtl",
        "SampleBlockDeviceSurface",
        "SuspendBitLocker",
        "RefreshFirmwareCatalog",
        "InstallFirmware",
    ];

    [Fact]
    public void AllowedMethods_AllExistInProtoDescriptor()
    {
        var protoMethods = AgentControl.Descriptor.Methods
            .Select(m => $"{Prefix}{m.Name}")
            .ToHashSet(StringComparer.Ordinal);

        Assert.NotEmpty(ReadOnlyOpsInterceptor.AllowedMethods);
        foreach (var allowed in ReadOnlyOpsInterceptor.AllowedMethods)
        {
            Assert.Contains(allowed, protoMethods);
        }
    }

    [Fact]
    public void AllowedMethods_MatchesExpectedCount()
    {
        Assert.Equal(23, ReadOnlyOpsInterceptor.AllowedMethods.Count);
        Assert.Equal(
            AgentControl.Descriptor.Methods.Count,
            AllowedMethodNames.Count + ElevatedMethodNames.Count);
    }

    [Theory]
    [MemberData(nameof(AllowedMethodNames))]
    public async Task Unary_RestrictedCaller_AllowsAllowlistedMethod(string methodName)
    {
        var interceptor = new ReadOnlyOpsInterceptor(_ => true);
        var context = new FakeServerCallContext($"{Prefix}{methodName}");
        var called = false;

        var result = await interceptor.UnaryServerHandler(
            new Empty(),
            context,
            (_, _) =>
            {
                called = true;
                return Task.FromResult("ok");
            });

        Assert.True(called);
        Assert.Equal("ok", result);
    }

    [Theory]
    [MemberData(nameof(ElevatedMethodNames))]
    public async Task Unary_RestrictedCaller_DeniesElevatedMethod(string methodName)
    {
        var interceptor = new ReadOnlyOpsInterceptor(_ => true);
        var context = new FakeServerCallContext($"{Prefix}{methodName}");
        var called = false;

        var ex = await Assert.ThrowsAsync<RpcException>(() =>
            interceptor.UnaryServerHandler(
                new Empty(),
                context,
                (_, _) =>
                {
                    called = true;
                    return Task.FromResult("should-not-run");
                }));

        Assert.False(called);
        Assert.Equal(StatusCode.PermissionDenied, ex.StatusCode);
    }

    [Theory]
    [InlineData("/rpcd.agent.v1.AgentControl/FutureUnknownRpc")]
    [InlineData("/rpcd.agent.v1.AgentControl/getstatus")]
    [InlineData("/other.Service/GetStatus")]
    [InlineData("")]
    public async Task Unary_RestrictedCaller_DeniesUnknownOrMismatchedMethod(string fullMethod)
    {
        var interceptor = new ReadOnlyOpsInterceptor(_ => true);
        var context = new FakeServerCallContext(fullMethod);

        var ex = await Assert.ThrowsAsync<RpcException>(() =>
            interceptor.UnaryServerHandler(
                new Empty(),
                context,
                (_, _) => Task.FromResult("should-not-run")));

        Assert.Equal(StatusCode.PermissionDenied, ex.StatusCode);
    }

    [Theory]
    [MemberData(nameof(ElevatedMethodNames))]
    public async Task Unary_ElevatedCaller_AllowsElevatedMethod(string methodName)
    {
        var interceptor = new ReadOnlyOpsInterceptor(_ => false);
        var context = new FakeServerCallContext($"{Prefix}{methodName}");
        var called = false;

        var result = await interceptor.UnaryServerHandler(
            new Empty(),
            context,
            (_, _) =>
            {
                called = true;
                return Task.FromResult("ok");
            });

        Assert.True(called);
        Assert.Equal("ok", result);
    }

    [Fact]
    public async Task StreamingHandlers_EnforceAllowlistForRestrictedCaller()
    {
        var interceptor = new ReadOnlyOpsInterceptor(_ => true);
        var deniedContext = new FakeServerCallContext($"{Prefix}WatchOperation");

        await Assert.ThrowsAsync<RpcException>(() =>
            interceptor.ServerStreamingServerHandler<Empty, Empty>(
                new Empty(), null!, deniedContext, (_, _, _) => Task.CompletedTask));

        await Assert.ThrowsAsync<RpcException>(() =>
            interceptor.ClientStreamingServerHandler<Empty, Empty>(
                null!, deniedContext, (_, _) => Task.FromResult(new Empty())));

        await Assert.ThrowsAsync<RpcException>(() =>
            interceptor.DuplexStreamingServerHandler<Empty, Empty>(
                null!, null!, deniedContext, (_, _, _) => Task.CompletedTask));
    }

    [Fact]
    public async Task DefaultConstructor_FailsClosedWhenPeerInfoMissing()
    {
        var interceptor = new ReadOnlyOpsInterceptor();
        var context = new FakeServerCallContext($"{Prefix}PrepareMachine");

        var ex = await Assert.ThrowsAsync<RpcException>(() =>
            interceptor.UnaryServerHandler(
                new Empty(),
                context,
                (_, _) => Task.FromResult("should-not-run")));

        Assert.Equal(StatusCode.PermissionDenied, ex.StatusCode);
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task DefaultConstructor_RespectsPeerIdentityIsAdministrator(bool? isAdmin, bool expectDenied)
    {
        var httpContext = new DefaultHttpContext();
        var items = new Dictionary<object, object?>
        {
            [PeerIdentity.ContextItemKey] = new PeerInfo("test", 123, null, null, isAdmin, "test")
        };
        httpContext.Features.Set<IConnectionItemsFeature>(new TestConnectionItemsFeature(items));

        var interceptor = new ReadOnlyOpsInterceptor();
        var context = new FakeServerCallContext($"{Prefix}PrepareMachine", httpContext);

        if (expectDenied)
        {
            var ex = await Assert.ThrowsAsync<RpcException>(() =>
                interceptor.UnaryServerHandler(new Empty(), context, (_, _) => Task.FromResult("nope")));
            Assert.Equal(StatusCode.PermissionDenied, ex.StatusCode);
        }
        else
        {
            var result = await interceptor.UnaryServerHandler(new Empty(), context, (_, _) => Task.FromResult("ok"));
            Assert.Equal("ok", result);
        }
    }

    [Fact]
    public async Task DefaultConstructor_UsesLazyPeerAccessorKeyWhenPresent()
    {
        var httpContext = new DefaultHttpContext();
        var accessorCalled = false;
        var items = new Dictionary<object, object?>
        {
            [PeerIdentity.ContextItemKey] = new PeerInfo("basic", 123, null, null, null, "test"),
            [PeerIdentity.PeerAccessorKey] = (Func<PeerInfo>)(() =>
            {
                accessorCalled = true;
                return new PeerInfo("resolved", 123, null, null, true, "test");
            })
        };
        httpContext.Features.Set<IConnectionItemsFeature>(new TestConnectionItemsFeature(items));

        var interceptor = new ReadOnlyOpsInterceptor();
        var context = new FakeServerCallContext($"{Prefix}PrepareMachine", httpContext);

        var result = await interceptor.UnaryServerHandler(new Empty(), context, (_, _) => Task.FromResult("ok"));

        Assert.True(accessorCalled);
        Assert.Equal("ok", result);
    }

    private sealed class TestConnectionItemsFeature(IDictionary<object, object?> items) : IConnectionItemsFeature
    {
        public IDictionary<object, object?> Items { get; set; } = items;
    }

    private sealed class FakeServerCallContext(string method, HttpContext? httpContext = null) : ServerCallContext
    {
        private readonly IDictionary<object, object> _userState = new Dictionary<object, object>();

        protected override string MethodCore => method;
        protected override string HostCore => "localhost";
        protected override string PeerCore => "ipc:test";
        protected override DateTime DeadlineCore => DateTime.MaxValue;
        protected override Metadata RequestHeadersCore => [];
        protected override CancellationToken CancellationTokenCore => CancellationToken.None;
        protected override Metadata ResponseTrailersCore => [];
        protected override Status StatusCore { get; set; }
        protected override WriteOptions? WriteOptionsCore { get; set; }
        protected override AuthContext AuthContextCore => new(null, []);
        protected override IDictionary<object, object> UserStateCore
        {
            get
            {
                if (httpContext is not null && !_userState.ContainsKey("__HttpContext"))
                    _userState["__HttpContext"] = httpContext;
                return _userState;
            }
        }

        protected override ContextPropagationToken CreatePropagationTokenCore(ContextPropagationOptions? options) =>
            throw new NotSupportedException();

        protected override Task WriteResponseHeadersAsyncCore(Metadata responseHeaders) => Task.CompletedTask;
    }
}
