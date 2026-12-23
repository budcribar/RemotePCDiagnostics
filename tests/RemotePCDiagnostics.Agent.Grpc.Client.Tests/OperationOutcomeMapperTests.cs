using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Client.Tests;

public sealed class OperationOutcomeMapperTests
{
    [Fact]
    public void FromOutcome_Success_PreservesUnsetExitCodeAndFields()
    {
        var outcome = new OperationOutcome
        {
            Result = new OperationResult
            {
                Ok = true,
                StdOut = "output",
                StdErr = "",
                Message = "done",
            },
            RegistryKeyDelete = new RegistryKeyDeleteDetail { Deleted = true },
        };

        var mapped = OperationOutcomeMapper.FromOutcome(outcome);

        Assert.True(mapped.Ok);
        Assert.True(mapped.RequestStarted);
        Assert.Equal(BridgeErrorKind.None, mapped.ErrorKind);
        Assert.Null(mapped.GrpcStatusCode);
        Assert.Null(mapped.ExitCode);
        Assert.Equal("output", mapped.StdOut);
        Assert.Equal("done", mapped.Message);
        Assert.False(mapped.ShouldRetry);

        var detail = OperationOutcomeMapper.GetDetail(mapped.RawOutcome, o => o.RegistryKeyDelete);
        Assert.NotNull(detail);
        Assert.True(detail.Deleted);
    }

    [Fact]
    public void FromOutcome_ExplicitZeroExitCode_IsPreserved()
    {
        var outcome = new OperationOutcome
        {
            Result = new OperationResult
            {
                Ok = true,
                ExitCode = 0,
            },
        };

        var mapped = OperationOutcomeMapper.FromOutcome(outcome);

        Assert.Equal(0, mapped.ExitCode);
    }

    [Theory]
    [InlineData(ErrorCode.Failed, BridgeErrorKind.OperationFailed)]
    [InlineData(ErrorCode.TimedOut, BridgeErrorKind.OperationTimedOut)]
    [InlineData(ErrorCode.Cancelled, BridgeErrorKind.OperationCancelled)]
    [InlineData(ErrorCode.Refused, BridgeErrorKind.OperationRefused)]
    [InlineData(ErrorCode.NotKept, BridgeErrorKind.OperationNotKept)]
    [InlineData(ErrorCode.NotSupported, BridgeErrorKind.OperationNotSupported)]
    [InlineData(ErrorCode.Unspecified, BridgeErrorKind.OperationFailed)]
    public void FromOutcome_Failure_MapsErrorCodesAndMarksRequestStarted(ErrorCode code, BridgeErrorKind expected)
    {
        var outcome = new OperationOutcome
        {
            Result = new OperationResult
            {
                Ok = false,
                ErrorCode = code,
                Error = "boom",
                ExitCode = 42,
            },
        };

        var mapped = OperationOutcomeMapper.FromOutcome(outcome);

        Assert.False(mapped.Ok);
        Assert.True(mapped.RequestStarted);
        Assert.Equal(expected, mapped.ErrorKind);
        Assert.Equal(code, mapped.OperationErrorCode);
        Assert.Equal(42, mapped.ExitCode);
        Assert.Equal("boom", mapped.Error);
        Assert.False(OperationOutcomeMapper.IsSafeToRetry(mapped));
    }

    [Fact]
    public void FromOutcome_MissingResult_ReturnsUnknown()
    {
        var mapped = OperationOutcomeMapper.FromOutcome(new OperationOutcome());

        Assert.False(mapped.Ok);
        Assert.False(mapped.RequestStarted);
        Assert.Equal(BridgeErrorKind.Unknown, mapped.ErrorKind);
    }

    [Theory]
    [InlineData(StatusCode.InvalidArgument, BridgeErrorKind.InvalidArgument, false)]
    [InlineData(StatusCode.PermissionDenied, BridgeErrorKind.PermissionDenied, false)]
    [InlineData(StatusCode.FailedPrecondition, BridgeErrorKind.FailedPrecondition, false)]
    [InlineData(StatusCode.Aborted, BridgeErrorKind.Aborted, true)]
    [InlineData(StatusCode.AlreadyExists, BridgeErrorKind.AlreadyExists, false)]
    [InlineData(StatusCode.NotFound, BridgeErrorKind.NotFound, false)]
    [InlineData(StatusCode.Unimplemented, BridgeErrorKind.Unimplemented, false)]
    [InlineData(StatusCode.Internal, BridgeErrorKind.Internal, false)]
    [InlineData(StatusCode.Unavailable, BridgeErrorKind.Unavailable, true)]
    [InlineData(StatusCode.Cancelled, BridgeErrorKind.Cancelled, false)]
    [InlineData(StatusCode.DeadlineExceeded, BridgeErrorKind.DeadlineExceeded, false)]
    public void FromGrpcStatus_MarksRequestNotStartedAndRetryPolicy(
        StatusCode code,
        BridgeErrorKind expectedKind,
        bool expectedRetry)
    {
        var mapped = OperationOutcomeMapper.FromRpcException(new RpcException(new Status(code, "detail")));

        Assert.False(mapped.Ok);
        Assert.False(mapped.RequestStarted);
        Assert.Equal(expectedKind, mapped.ErrorKind);
        Assert.Equal(code, mapped.GrpcStatusCode);
        Assert.Equal("detail", mapped.Error);
        Assert.Equal(expectedRetry, OperationOutcomeMapper.IsSafeToRetry(mapped));
    }
}
