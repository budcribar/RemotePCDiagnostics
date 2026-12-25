using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Session;
using V1 = RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Client.Tests;

public sealed class GrpcDomainReadSourceTests
{
    private static readonly DateTimeOffset SampleTimeUtc = new(2026, 12, 23, 20, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task AllNineDomainReads_MapToTransportNeutralCoreDtos()
    {
        var ts = Timestamp.FromDateTimeOffset(SampleTimeUtc);
        var invoker = new FakeCallInvoker();

        invoker.OnUnary<V1.ReadHardwareInventoryRequest, V1.HardwareInventorySnapshot>("/rpcd.agent.v1.AgentControl/ReadHardwareInventory", _ =>
            new V1.HardwareInventorySnapshot
            {
                Ok = true,
                Computer = new V1.ComputerSystemInfo { Manufacturer = "Dell", Model = "XPS 15", TotalPhysicalMemoryBytes = 34_359_738_368 },
                ChassisTypes = { 10 },
                Cpus = { new V1.CpuInfo { Name = "i7", Cores = 8, LogicalProcessors = 16, CurrentClockMhz = 3200 } },
                Os = new V1.OsInfo { Caption = "Windows 11", LastBootAt = ts },
            });
        invoker.OnUnary<V1.ReadDeviceDriversRequest, V1.DeviceDriversSnapshot>("/rpcd.agent.v1.AgentControl/ReadDeviceDrivers", _ =>
            new V1.DeviceDriversSnapshot
            {
                Ok = true,
                SignedDrivers = { new V1.DeviceDriverEntry { DeviceName = "Audio", IsSigned = true, HardwareIds = { "HDAUDIO\\1" } } },
            });
        invoker.OnUnary<V1.ReadResourceUsageRequest, V1.ResourceUsageSnapshot>("/rpcd.agent.v1.AgentControl/ReadResourceUsage", _ =>
            new V1.ResourceUsageSnapshot
            {
                Ok = true,
                LastBootAt = ts,
                LogicalProcessorCount = 16,
                TotalVisibleMemoryBytes = 16_000_000_000,
                Processes = { new V1.ProcessUsageEntry { Pid = 42, Name = "rpcd" } },
            });
        invoker.OnUnary<V1.ReadNetworkAdaptersRequest, V1.NetworkAdaptersSnapshot>("/rpcd.agent.v1.AgentControl/ReadNetworkAdapters", _ =>
            new V1.NetworkAdaptersSnapshot
            {
                Ok = true,
                Adapters = { new V1.NetworkAdapterInfo { Name = "Ethernet", Connected = true, LinkSpeedBps = 1_000_000_000, IpAddresses = { "10.0.0.2" } } },
            });
        invoker.OnUnary<V1.ReadCrashInfoRequest, V1.CrashInfoSnapshot>("/rpcd.agent.v1.AgentControl/ReadCrashInfo", _ =>
            new V1.CrashInfoSnapshot
            {
                Ok = true,
                MemoryDump = new V1.CrashDumpFileInfo { Name = "MEMORY.DMP", SizeBytes = 4096, LastModifiedAt = ts },
                LiveKernelFolders = { "WATCHDOG" },
            });
        invoker.OnUnary<V1.ReadBatteryInfoRequest, V1.BatteryInfoSnapshot>("/rpcd.agent.v1.AgentControl/ReadBatteryInfo", _ =>
            new V1.BatteryInfoSnapshot
            {
                Ok = true,
                AcOnline = true,
                ProcessorMaxFrequencyPercent = 100,
                Batteries = { new V1.BatteryUnit { Name = "BAT0", ChargePercent = 92 } },
            });
        invoker.OnUnary<V1.ReadSecurityPostureRequest, V1.SecurityPostureSnapshot>("/rpcd.agent.v1.AgentControl/ReadSecurityPosture", _ =>
            new V1.SecurityPostureSnapshot
            {
                Ok = true,
                SystemDrive = "C:",
                Defender = new V1.DefenderStatus { On = true, RunningMode = "Normal", ExclusionsReadable = true, ExcludedFolders = { "C:\\Temp" } },
                FirewallProfiles = { new V1.FirewallProfileStatus { Profile = V1.FirewallProfileKind.Domain, Enabled = true } },
                LogicalDisks = { new V1.LogicalDiskInfo { DeviceId = "C:", FileSystem = "NTFS" } },
            });
        invoker.OnUnary<V1.ReadBiosSettingsRequest, V1.BiosSettingsSnapshot>("/rpcd.agent.v1.AgentControl/ReadBiosSettings", _ =>
            new V1.BiosSettingsSnapshot
            {
                Ok = true,
                Vendor = V1.BiosVendor.Lenovo,
                Attributes = { new V1.BiosAttribute { Name = "SecureBoot", CurrentValue = "Enabled", PossibleValues = { "Enabled", "Disabled" } } },
            });
        invoker.OnUnary<V1.ListRestorePointsRequest, V1.RestorePointsResponse>("/rpcd.agent.v1.AgentControl/ListRestorePoints", _ =>
            new V1.RestorePointsResponse
            {
                Ok = true,
                RestorePoints = { new V1.RestorePointInfo { SequenceNumber = 7, Description = "Update", CreatedAt = ts, RestorePointType = 12 } },
            });

        using var source = new GrpcDomainReadSource(new GrpcDomainReadClient(new V1.AgentControl.AgentControlClient(invoker)));
        IAgentDomainReadSource iface = source;

        var hw = await iface.ReadHardwareInventoryAsync();
        Assert.True(hw.Ok);
        Assert.False(hw.IsPartial);
        Assert.Equal("Dell", hw.Data!.Computer!.Manufacturer);
        Assert.Equal([10], hw.Data.ChassisTypes);
        Assert.Equal(3200, hw.Data.Cpus[0].CurrentClockMhz);
        Assert.Equal(SampleTimeUtc, hw.Data.Os!.LastBootAt);

        var drv = await iface.ReadDeviceDriversAsync();
        Assert.True(drv.Ok);
        Assert.Equal(["HDAUDIO\\1"], drv.Data!.SignedDrivers[0].HardwareIds);

        var usage = await iface.ReadResourceUsageAsync();
        Assert.True(usage.Ok);
        Assert.Equal(16, usage.Data!.LogicalProcessorCount);
        Assert.Null(usage.Data.InstalledMemoryBytes);
        Assert.Equal(42, usage.Data.Processes[0].Pid);

        var net = await iface.ReadNetworkAdaptersAsync();
        Assert.True(net.Ok);
        Assert.Equal(["10.0.0.2"], net.Data!.Adapters[0].IpAddresses);

        var crash = await iface.ReadCrashInfoAsync();
        Assert.True(crash.Ok);
        Assert.Equal("MEMORY.DMP", crash.Data!.MemoryDump!.Name);
        Assert.Equal(["WATCHDOG"], crash.Data.LiveKernelFolders);

        var bat = await iface.ReadBatteryInfoAsync();
        Assert.True(bat.Ok);
        Assert.True(bat.Data!.AcOnline);
        Assert.Equal(100, bat.Data.ProcessorMaxFrequencyPercent);
        Assert.Equal(92, bat.Data.Batteries[0].ChargePercent);

        var sec = await iface.ReadSecurityPostureAsync();
        Assert.True(sec.Ok);
        Assert.Null(sec.Data!.DeviceEncryption);
        Assert.True(sec.Data.Defender!.On);
        Assert.Equal(["C:\\Temp"], sec.Data.Defender.ExcludedFolders);
        Assert.Equal("Domain", sec.Data.FirewallProfiles[0].Name);
        Assert.Equal("NTFS", sec.Data.LogicalDisks[0].FileSystem);

        var bios = await iface.ReadBiosSettingsAsync();
        Assert.True(bios.Ok);
        Assert.Equal("lenovo", bios.Data!.Vendor);
        Assert.Equal(["Enabled", "Disabled"], bios.Data.Attributes[0].PossibleValues);

        var rp = await iface.ListRestorePointsAsync();
        Assert.True(rp.Ok);
        Assert.Equal(7, rp.Data!.RestorePoints[0].SequenceNumber);
        Assert.Equal(SampleTimeUtc, rp.Data.RestorePoints[0].CreatedAt);
    }

    [Fact]
    public async Task StartupTasks_MapToCoreFacts()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<V1.ReadStartupTasksRequest, V1.StartupTasksResponse>("/rpcd.agent.v1.AgentControl/ReadStartupTasks", _ =>
            new V1.StartupTasksResponse { Ok = true, Tasks = { new V1.StartupTaskInfo { Path = @"\A\B", Author = "HP", Command = "x.exe", Enabled = true, AtBoot = true } } });
        using var source = new GrpcDomainReadSource(new GrpcDomainReadClient(new V1.AgentControl.AgentControlClient(invoker)));
        var result = await source.ReadStartupTasksAsync();
        Assert.True(result.Ok);
        Assert.Equal(new StartupTaskFact(@"\A\B", "HP", "x.exe", true, false, true), Assert.Single(result.Data!.Tasks));

        invoker.OnUnary<V1.ReadStartupTasksRequest, V1.StartupTasksResponse>("/rpcd.agent.v1.AgentControl/ReadStartupTasks", _ =>
            throw new global::Grpc.Core.RpcException(new(global::Grpc.Core.StatusCode.Unimplemented, "")));
        Assert.Equal(IAgentDomainReadSource.NoStartupTasks, (await source.ReadStartupTasksAsync()).Error); // an older Agent
    }

    [Fact]
    public async Task PartialReadProblems_MapToDomainReadProblems()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<V1.ReadHardwareInventoryRequest, V1.HardwareInventorySnapshot>("/rpcd.agent.v1.AgentControl/ReadHardwareInventory", _ =>
            new V1.HardwareInventorySnapshot
            {
                Ok = false,
                Error = "Could not read services.",
                Computer = new V1.ComputerSystemInfo { Manufacturer = "Contoso" },
                Problems = { new V1.ReadProblem { Field = "services", Error = "Access denied" } },
            });

        using var source = new GrpcDomainReadSource(new GrpcDomainReadClient(new V1.AgentControl.AgentControlClient(invoker)));
        var result = await source.ReadHardwareInventoryAsync();

        Assert.False(result.Ok);
        Assert.True(result.IsPartial);
        Assert.Equal("Contoso", result.Data!.Computer!.Manufacturer);
        Assert.True(result.HasProblem("services"));
        Assert.True(result.HasProblem("SERVICES"));
        Assert.False(result.HasProblem("bios"));
        Assert.Equal("Access denied", result.GetProblemError("services"));
        Assert.Null(result.GetProblemError("bios"));
    }

    [Fact]
    public async Task RpcFailure_ReturnsNullDataWithError()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<V1.ReadBatteryInfoRequest, V1.BatteryInfoSnapshot>("/rpcd.agent.v1.AgentControl/ReadBatteryInfo", _ =>
            throw new RpcException(new Status(StatusCode.Internal, "WMI failed")));

        using var source = new GrpcDomainReadSource(new GrpcDomainReadClient(new V1.AgentControl.AgentControlClient(invoker)));
        var result = await source.ReadBatteryInfoAsync();

        Assert.False(result.Ok);
        Assert.False(result.IsPartial);
        Assert.Null(result.Data);
        Assert.Empty(result.Problems);
        Assert.Equal("WMI failed", result.Error);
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
