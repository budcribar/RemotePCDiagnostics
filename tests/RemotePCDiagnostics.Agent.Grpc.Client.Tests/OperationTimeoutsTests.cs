using RemotePCDiagnostics.Agent.Grpc;

namespace RemotePCDiagnostics.Agent.Grpc.Client.Tests;

public sealed class OperationTimeoutsTests
{
    [Theory]
    [InlineData(null, 60_000, 60_000)]
    [InlineData(0, 60_000, 60_000)]
    [InlineData(-500, 60_000, 60_000)]
    [InlineData(500, 60_000, 1_000)]
    [InlineData(45_000, 60_000, 45_000)]
    [InlineData(5_000_000, 60_000, 3_600_000)]
    public void Resolve_UsesDefaultWhenUnsetOrNonPositiveAndClamps(int? requested, int defaultMs, int expected)
    {
        Assert.Equal(expected, OperationTimeouts.Resolve(requested, defaultMs));
    }

    [Theory]
    [InlineData(null, 600_000)]
    [InlineData(0, 600_000)]
    [InlineData(100, 1_000)]
    [InlineData(900_000, 900_000)]
    [InlineData(3_600_000, 1_800_000)]
    public void ResolveFirmware_CapsAt1800000Ms(int? requested, int expected)
    {
        Assert.Equal(expected, OperationTimeouts.ResolveFirmware(requested));
    }

    [Fact]
    public void FromTimeSpan_AndToOptionalProtoTimeoutMs_MatchRules()
    {
        Assert.Equal(60_000, OperationTimeouts.FromTimeSpan(null, OperationTimeouts.NetworkToolDefaultMs));
        Assert.Equal(60_000, OperationTimeouts.FromTimeSpan(TimeSpan.Zero, OperationTimeouts.NetworkToolDefaultMs));
        Assert.Equal(1_000, OperationTimeouts.FromTimeSpan(TimeSpan.FromMilliseconds(200), OperationTimeouts.NetworkToolDefaultMs));
        Assert.Equal(3_600_000, OperationTimeouts.FromTimeSpan(TimeSpan.FromHours(2), OperationTimeouts.NetworkToolDefaultMs));

        Assert.Null(OperationTimeouts.ToOptionalProtoTimeoutMs(null));
        Assert.Null(OperationTimeouts.ToOptionalProtoTimeoutMs(TimeSpan.Zero));
        Assert.Null(OperationTimeouts.ToOptionalProtoTimeoutMs(TimeSpan.FromSeconds(-1)));
        Assert.Equal(1_000, OperationTimeouts.ToOptionalProtoTimeoutMs(TimeSpan.FromMilliseconds(500)));
        Assert.Equal(120_000, OperationTimeouts.ToOptionalProtoTimeoutMs(TimeSpan.FromMinutes(2)));
        Assert.Equal(1_800_000, OperationTimeouts.ToOptionalProtoTimeoutMs(TimeSpan.FromHours(1), OperationTimeouts.MaxFirmwareTimeoutMs));
    }
}
