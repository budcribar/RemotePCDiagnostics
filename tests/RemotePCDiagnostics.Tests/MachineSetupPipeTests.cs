using RemotePCDiagnostics.Core.Session;
using Xunit;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// The app never runs as administrator: the Agent secures the state folder, and registers the Event Log source for it, over the admin
/// pipe.
/// </summary>
public sealed class MachineSetupPipeTests
{
    [Fact]
    public async Task The_agent_does_the_machine_setup_and_reports_what_it_did()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var setup = new FakeSetup(new MachineSetupResult(true, true));
        await using var harness = await GrpcTestHarness.StartAsync(new RemotePCDiagnostics.Agent.Grpc.AgentControlHandlerDependencies { MachineSetup = setup }, cts.Token);
        var result = await harness.Bridge.PrepareMachineAsync(cts.Token);
        Assert.Equal(setup.Result, result);
        Assert.True(result!.Done);
        Assert.Equal(1, setup.Calls);
    }

    [Fact]
    public void Setup_isnt_done_while_a_part_failed()
    {
        Assert.False(new MachineSetupResult(false, true).Done);
        Assert.False(new MachineSetupResult(true, false).Done);
        Assert.True(new MachineSetupResult(true, true).Done);
    }

    [Fact]
    public async Task An_older_agent_says_its_not_supported()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using var harness = await GrpcTestHarness.StartAsync(new RemotePCDiagnostics.Agent.Grpc.AgentControlHandlerDependencies { MachineSetup = null }, cts.Token);
        Assert.Null(await harness.Bridge.PrepareMachineAsync(cts.Token));
    }

    private sealed class FakeSetup(MachineSetupResult result) : IMachineSetup
    {
        public MachineSetupResult Result => result;
        public int Calls { get; private set; }
        public MachineSetupResult Prepare() { Calls++; return result; }
    }
}
