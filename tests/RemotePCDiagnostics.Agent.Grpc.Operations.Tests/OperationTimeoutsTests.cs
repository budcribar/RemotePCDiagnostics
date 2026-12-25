using RemotePCDiagnostics.Agent.Grpc;

namespace RemotePCDiagnostics.Agent.Grpc.Operations.Tests;

public sealed class OperationTimeoutsTests
{
    [Theory]
    [InlineData(null, OperationTimeouts.NetworkToolDefaultMs, false, 60_000)]
    [InlineData(0, OperationTimeouts.AgentActionDefaultMs, false, 600_000)]
    [InlineData(-500, OperationTimeouts.SecurityAuditDefaultMs, false, 1_800_000)]
    [InlineData(1, OperationTimeouts.NetworkToolDefaultMs, false, 1_000)]
    [InlineData(999, OperationTimeouts.NetworkToolDefaultMs, false, 1_000)]
    [InlineData(1_000, OperationTimeouts.NetworkToolDefaultMs, false, 1_000)]
    [InlineData(45_000, OperationTimeouts.NetworkToolDefaultMs, false, 45_000)]
    [InlineData(3_600_000, OperationTimeouts.LinuxPackageActionDefaultMs, false, 3_600_000)]
    [InlineData(9_999_999, OperationTimeouts.LinuxPackageActionDefaultMs, false, 3_600_000)]
    [InlineData(null, OperationTimeouts.InstallFirmwareDefaultMs, true, 600_000)]
    [InlineData(0, OperationTimeouts.InstallFirmwareDefaultMs, true, 600_000)]
    [InlineData(-1, OperationTimeouts.InstallFirmwareDefaultMs, true, 600_000)]
    [InlineData(500, OperationTimeouts.InstallFirmwareDefaultMs, true, 1_000)]
    [InlineData(1_800_000, OperationTimeouts.InstallFirmwareDefaultMs, true, 1_800_000)]
    [InlineData(2_500_000, OperationTimeouts.InstallFirmwareDefaultMs, true, 1_800_000)]
    public void ResolveTimeoutMs_AppliesDefaultsAndClamping(
        int? requested,
        int defaultMs,
        bool isFirmware,
        int expectedMs)
    {
        Assert.Equal(expectedMs, OperationTimeouts.ResolveTimeoutMs(requested, defaultMs, isFirmware));
        Assert.Equal(TimeSpan.FromMilliseconds(expectedMs), OperationTimeouts.ResolveTimeout(requested, defaultMs, isFirmware));
    }

    [Fact]
    public void ResolveFirmwareTimeoutMs_MatchesProtoContract()
    {
        Assert.Equal(600_000, OperationTimeouts.ResolveFirmwareTimeoutMs(null));
        Assert.Equal(1_800_000, OperationTimeouts.ResolveFirmwareTimeoutMs(3_600_000));
        Assert.Equal(1_000, OperationTimeouts.ResolveFirmwareTimeoutMs(10));
    }

    [Fact]
    public void DocumentedDefaults_MatchAgentControlProto()
    {
        Assert.Equal(600_000, OperationTimeouts.AgentActionDefaultMs);
        Assert.Equal(1_800_000, OperationTimeouts.SecurityAuditDefaultMs);
        Assert.Equal(1_800_000, OperationTimeouts.SystemFileRepairDefaultMs);
        Assert.Equal(60_000, OperationTimeouts.NetworkToolDefaultMs);
        Assert.Equal(60_000, OperationTimeouts.PowerCfgDefaultMs);
        Assert.Equal(60_000, OperationTimeouts.EventLogQueryDefaultMs);
        Assert.Equal(60_000, OperationTimeouts.PnpToolDefaultMs);
        Assert.Equal(60_000, OperationTimeouts.SystemInfoToolDefaultMs);
        Assert.Equal(1_800_000, OperationTimeouts.DiskCleanupDefaultMs);
        Assert.Equal(2_700_000, OperationTimeouts.LinuxPackageActionDefaultMs);
        Assert.Equal(60_000, OperationTimeouts.SmartCtlDefaultMs);
        Assert.Equal(60_000, OperationTimeouts.SurfaceSampleDefaultMs);
        Assert.Equal(600_000, OperationTimeouts.InstallFirmwareDefaultMs);
    }
}
