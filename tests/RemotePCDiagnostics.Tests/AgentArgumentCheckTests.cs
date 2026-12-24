using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Agent.Grpc.Server;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Tests;

/// <summary>The Agent checks the values a request carries itself, whatever the app already checked: a bad one runs nothing.</summary>
public sealed class AgentArgumentCheckTests
{
    public static TheoryData<string> BadDisks =>
        ["", "sda", "/dev/", "/dev/mem", "/dev/null", "/dev/zero", "/dev/../etc/shadow", "/dev/sda/../mem", "/dev/sda b", "/etc/shadow", "--help"];

    [Theory, MemberData(nameof(BadDisks))]
    public async Task A_drive_test_takes_only_a_disk(string path)
    {
        foreach (var action in new[] { SmartCtlRequest.Types.Action.QueryHealth, SmartCtlRequest.Types.Action.StartLongTest, SmartCtlRequest.Types.Action.AbortTest })
            await AssertRefusedAsync((handlers, ct) => handlers.RunSmartCtlAsync!(new SmartCtlRequest { Action = action, DevicePath = path }, ct));
    }

    [Theory, MemberData(nameof(BadDisks))]
    public Task A_surface_sample_takes_only_a_disk(string path) =>
        AssertRefusedAsync((handlers, ct) => handlers.SampleBlockDeviceSurfaceAsync!(new SurfaceSampleRequest { DevicePath = path, BlockSizeBytes = 4096 }, ct));

    [Theory]
    [InlineData("/dev/sda")]
    [InlineData("/dev/nvme0n1")]
    [InlineData("/dev/mmcblk0")]
    [InlineData("/dev/vda")]
    [InlineData("/dev/dm-0")]
    public async Task Every_kind_of_disk_can_be_tested(string path)
    {
        var launcher = new Launcher();
        var handlers = AgentControlHandlerFactory.Create(new() { ProcessLauncher = launcher });
        var ct = TestContext.Current.CancellationToken;

        await handlers.RunSmartCtlAsync!(new SmartCtlRequest { Action = SmartCtlRequest.Types.Action.QueryHealth, DevicePath = path }, ct);
        await handlers.SampleBlockDeviceSurfaceAsync!(new SurfaceSampleRequest { DevicePath = path, BlockSizeBytes = 4096 }, ct);

        Assert.Equal(["smartctl", "dd"], launcher.Tools);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(int.MaxValue)]
    public async Task A_surface_sample_reads_a_small_block(int size)
    {
        var launcher = new Launcher();
        var handlers = AgentControlHandlerFactory.Create(new() { ProcessLauncher = launcher });

        var outcome = await handlers.SampleBlockDeviceSurfaceAsync!(
            new SurfaceSampleRequest { DevicePath = "/dev/sda", BlockSizeBytes = size }, TestContext.Current.CancellationToken);

        Assert.False(outcome.Result.Ok);
        Assert.Empty(launcher.Tools);
    }

    [Theory]
    [InlineData("")]
    [InlineData("scheme_min")]
    [InlineData("/export")]
    public Task A_power_plan_is_a_guid(string plan) =>
        AssertRefusedAsync((handlers, ct) => handlers.RunPowerCfgAsync!(new PowerCfgRequest { SetActiveSchemeGuid = plan }, ct));

    [Theory]
    [InlineData("")]
    [InlineData("/force")]
    [InlineData("HID\nKeyboard")]
    public async Task A_device_is_named_plainly(string device)
    {
        await AssertRefusedAsync((handlers, ct) => handlers.RunPowerCfgAsync!(new PowerCfgRequest { DisableDeviceWake = device }, ct));
        await AssertRefusedAsync((handlers, ct) => handlers.RunPowerCfgAsync!(new PowerCfgRequest { EnableDeviceWake = device }, ct));
        await AssertRefusedAsync((handlers, ct) => handlers.RunPnpToolAsync!(new PnpToolRequest { RestartDeviceInstanceId = device }, ct));
        await AssertRefusedAsync((handlers, ct) => handlers.RunPnpToolAsync!(new PnpToolRequest { EnableDeviceInstanceId = device }, ct));
    }

    [Theory]
    [InlineData("", "*", 5)]
    [InlineData("/lf:true", "*", 5)]
    [InlineData("System", "*\n", 5)]
    [InlineData("System", "*", 100_001)]
    public Task An_event_query_reads_one_log(string channel, string query, int count) =>
        AssertRefusedAsync((handlers, ct) => handlers.QueryEventLogAsync!(new EventLogQueryRequest
        {
            Channel = channel,
            XpathQuery = query,
            MaxEvents = count,
            Format = EventLogQueryRequest.Types.Format.RenderedXml,
        }, ct));

    [Fact]
    public async Task Every_power_read_passes_the_check()
    {
        foreach (var read in Enum.GetValues<PowerCfgRead>().Where(r => (int)r != 0))
        {
            var launcher = new Launcher();
            var handlers = AgentControlHandlerFactory.Create(new() { ProcessLauncher = launcher });
            await handlers.RunPowerCfgAsync!(new PowerCfgRequest { Read = read }, TestContext.Current.CancellationToken);
            Assert.Equal(["powercfg.exe"], launcher.Tools);
        }
    }

    private static async Task AssertRefusedAsync(Func<AgentControlHandlers, CancellationToken, Task<OperationOutcome>> call)
    {
        var launcher = new Launcher();
        var handlers = AgentControlHandlerFactory.Create(new() { ProcessLauncher = launcher });

        var refusal = await Assert.ThrowsAsync<RpcException>(() => call(handlers, TestContext.Current.CancellationToken));

        Assert.Equal(StatusCode.InvalidArgument, refusal.StatusCode);
        Assert.Empty(launcher.Tools);
    }

    private sealed class Launcher : IProcessLauncher
    {
        public List<string> Tools { get; } = [];

        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken)
        {
            Tools.Add(fileName);
            return Task.FromResult(new ProcessResult(0, "ok", ""));
        }
    }
}
