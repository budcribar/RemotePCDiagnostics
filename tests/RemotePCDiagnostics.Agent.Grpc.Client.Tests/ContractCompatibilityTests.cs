using Google.Protobuf.WellKnownTypes;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Client.Tests;

public sealed class ContractCompatibilityTests
{
    [Fact]
    public void Check_ExactMatch_IsCompatible()
    {
        var status = new AgentStatus { ContractVersion = 1 };
        var result = ContractCompatibility.Check(status, requiredVersion: 1);

        Assert.True(result.IsCompatible);
        Assert.Equal(ContractCompatibilityStatus.Compatible, result.Status);
        Assert.Equal(1u, result.ActualVersion);
        Assert.Equal(1u, result.RequiredVersion);
    }

    [Fact]
    public void Check_OlderAgent_ReturnsAgentTooOldWithUpdateGuidance()
    {
        var status = new AgentStatus { ContractVersion = 1 };
        var result = ContractCompatibility.Check(status, requiredVersion: 2);

        Assert.False(result.IsCompatible);
        Assert.Equal(ContractCompatibilityStatus.AgentTooOld, result.Status);
        Assert.Contains("Update the Agent", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Check_NewerAgent_IsCompatibleWithAgentNewerStatus()
    {
        var status = new AgentStatus { ContractVersion = 3 };
        var result = ContractCompatibility.Check(status, requiredVersion: 1);

        Assert.True(result.IsCompatible);
        Assert.Equal(ContractCompatibilityStatus.AgentNewer, result.Status);
    }

    [Fact]
    public void Check_NullOrZeroVersion_IsInvalid()
    {
        var nullResult = ContractCompatibility.Check(null);
        Assert.False(nullResult.IsCompatible);
        Assert.Equal(ContractCompatibilityStatus.Invalid, nullResult.Status);

        var zeroResult = ContractCompatibility.Check(new AgentStatus { ContractVersion = 0 });
        Assert.False(zeroResult.IsCompatible);
        Assert.Equal(ContractCompatibilityStatus.Invalid, zeroResult.Status);
    }

    [Fact]
    public void Check_ZeroRequiredVersion_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            ContractCompatibility.Check(new AgentStatus { ContractVersion = 1 }, requiredVersion: 0));
    }

    [Fact]
    public void HasCapability_MatchesCaseInsensitively()
    {
        var status = new AgentStatus();
        status.Capabilities.Add("firmware.fwupd");

        Assert.True(ContractCompatibility.HasCapability(status, "firmware.fwupd"));
        Assert.True(ContractCompatibility.HasCapability(status, "FIRMWARE.FWUPD"));
        Assert.False(ContractCompatibility.HasCapability(status, "other.cap"));
        Assert.False(ContractCompatibility.HasCapability(null, "firmware.fwupd"));
    }

    [Fact]
    public void DidAgentRestart_DetectsChangedStartedAt()
    {
        var t1 = Timestamp.FromDateTimeOffset(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        var t2 = Timestamp.FromDateTimeOffset(new DateTimeOffset(2026, 1, 1, 0, 5, 0, TimeSpan.Zero));

        var s1 = new AgentStatus { StartedAt = t1 };
        var s2 = new AgentStatus { StartedAt = t1.Clone() };
        var s3 = new AgentStatus { StartedAt = t2 };

        Assert.False(ContractCompatibility.DidAgentRestart(s1, s2));
        Assert.True(ContractCompatibility.DidAgentRestart(s1, s3));
        Assert.False(ContractCompatibility.DidAgentRestart(null, s3));
        Assert.False(ContractCompatibility.DidAgentRestart(new AgentStatus(), s3));
    }
}
