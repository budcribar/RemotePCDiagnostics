using System.Net;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using RemotePCDiagnostics.Agent.Grpc.Transport;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Tests;

public sealed class ProtoContractTests
{
    [Fact]
    public void ServiceDescriptor_MatchesExpectedNameAndGeneratesClientAndServerTypes()
    {
        Assert.Equal("rpcd.agent.v1.AgentControl", AgentControl.Descriptor.FullName);
        Assert.True(typeof(AgentControl.AgentControlClient).IsNestedPublic);
        Assert.True(typeof(AgentControl.AgentControlBase).IsAbstract);
        Assert.True(typeof(AgentControl.AgentControlBase).IsNestedPublic);
    }

    [Fact]
    public void AgentStatus_RoundTripsThroughProtobuf()
    {
        var now = Timestamp.FromDateTime(DateTime.SpecifyKind(new DateTime(2026, 12, 23, 12, 0, 0), DateTimeKind.Utc));
        var original = new AgentStatus
        {
            ContractVersion = 1,
            Version = "1.4.0",
            Elevated = true,
            Restricted = false,
            HelperPid = 4242,
            StartedAt = now,
        };
        original.Capabilities.Add("firmware.fwupd");

        var roundTripped = AgentStatus.Parser.ParseFrom(original.ToByteArray());

        Assert.Equal(original, roundTripped);
    }

    [Fact]
    public void OperationOutcome_AndUpdate_RoundTripThroughProtobuf()
    {
        var outcome = new OperationOutcome
        {
            Result = new OperationResult
            {
                Ok = true,
                ErrorCode = ErrorCode.Unspecified,
                ExitCode = 0,
                Message = "done",
            },
            MachineSetup = new MachineSetupDetail
            {
                StateFolderSecured = true,
                EventSourceReady = true,
            },
        };

        var update = new OperationUpdate
        {
            OperationId = "op-123",
            Sequence = 3,
            Stage = OperationStage.Completed,
            Percent = 100,
            Outcome = outcome,
        };

        var parsed = OperationUpdate.Parser.ParseFrom(update.ToByteArray());

        Assert.Equal("op-123", parsed.OperationId);
        Assert.Equal(3UL, parsed.Sequence);
        Assert.Equal(OperationStage.Completed, parsed.Stage);
        Assert.True(parsed.Outcome.Result.Ok);
        Assert.True(parsed.Outcome.MachineSetup.StateFolderSecured);
    }

    [Fact]
    public void IpcEndPoint_FormatsTransportSpecificString()
    {
        var pipe = new IpcEndPoint("rpcd-agent", isNamedPipe: true);
        var uds = new IpcEndPoint("/run/rpcd/agent.sock", isNamedPipe: false, UnixFileMode.UserRead | UnixFileMode.UserWrite);

        Assert.Equal("named-pipe:rpcd-agent", pipe.ToString());
        Assert.Equal("unix-socket:/run/rpcd/agent.sock", uds.ToString());
    }

    [Fact]
    public async Task IpcConnectionListenerFactory_RejectsUnsupportedEndPoint()
    {
        var factory = new IpcConnectionListenerFactory();
        var ipEndPoint = new IPEndPoint(IPAddress.Loopback, 5000);

        await Assert.ThrowsAsync<NotSupportedException>(async () => await factory.BindAsync(ipEndPoint));
    }
}
