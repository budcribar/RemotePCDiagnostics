using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Client;

/// <summary>
/// Unified error classification distinguishing gRPC status errors (request never started)
/// from <see cref="OperationOutcome"/> errors (work started and ended unsuccessfully).
/// </summary>
public enum BridgeErrorKind
{
    None = 0,

    // gRPC Status errors (request was not carried out; nothing changed)
    InvalidArgument = 10,
    PermissionDenied = 11,
    FailedPrecondition = 12,
    Aborted = 13,
    AlreadyExists = 14,
    NotFound = 15,
    Unimplemented = 16,
    Internal = 17,
    Unavailable = 18,
    Cancelled = 19,
    DeadlineExceeded = 20,

    // OperationOutcome errors (work started and ended)
    OperationFailed = 30,
    OperationTimedOut = 31,
    OperationCancelled = 32,
    OperationRefused = 33,
    OperationNotKept = 34,
    OperationNotSupported = 35,

    Unknown = 99,
}

/// <summary>
/// Unwrapped result from either a gRPC status error or an <see cref="OperationOutcome"/>.
/// </summary>
public sealed record BridgeOutcome
{
    public bool Ok { get; init; }
    public bool RequestStarted { get; init; }
    public BridgeErrorKind ErrorKind { get; init; }
    public StatusCode? GrpcStatusCode { get; init; }
    public ErrorCode? OperationErrorCode { get; init; }
    public int? ExitCode { get; init; }
    public string StdOut { get; init; } = "";
    public string StdErr { get; init; } = "";
    public string Message { get; init; } = "";
    public string Error { get; init; } = "";
    public bool ShouldRetry { get; init; }
    public OperationOutcome? RawOutcome { get; init; }
}

/// <summary>
/// Unwraps <see cref="OperationOutcome"/> messages and maps gRPC <see cref="Status"/> errors
/// according to the single error rule in <c>Protos/agent_control.proto</c>.
/// </summary>
public static class OperationOutcomeMapper
{
    /// <summary>
    /// Unwraps an <see cref="OperationOutcome"/> returned by a unary RPC, the final <see cref="OperationUpdate"/>,
    /// or <see cref="OperationStatus.Outcome"/>.
    /// </summary>
    public static BridgeOutcome FromOutcome(OperationOutcome? outcome)
    {
        if (outcome?.Result is null)
        {
            return new BridgeOutcome
            {
                Ok = false,
                RequestStarted = false,
                ErrorKind = BridgeErrorKind.Unknown,
                Error = "OperationOutcome did not contain a Result.",
                RawOutcome = outcome,
            };
        }

        var result = outcome.Result;
        var exitCode = result.HasExitCode ? result.ExitCode : (int?)null;

        if (result.Ok)
        {
            return new BridgeOutcome
            {
                Ok = true,
                RequestStarted = true,
                ErrorKind = BridgeErrorKind.None,
                OperationErrorCode = ErrorCode.Unspecified,
                ExitCode = exitCode,
                StdOut = result.StdOut,
                StdErr = result.StdErr,
                Message = result.Message,
                RawOutcome = outcome,
            };
        }

        var errorKind = MapErrorCode(result.ErrorCode);
        return new BridgeOutcome
        {
            Ok = false,
            RequestStarted = true,
            ErrorKind = errorKind,
            OperationErrorCode = result.ErrorCode,
            ExitCode = exitCode,
            StdOut = result.StdOut,
            StdErr = result.StdErr,
            Message = result.Message,
            Error = result.Error,
            ShouldRetry = false,
            RawOutcome = outcome,
        };
    }

    /// <summary>
    /// <see cref="FromOutcome(OperationOutcome?)"/> for a call its caller can cancel. Cancelling also tells the Agent to stop, and its
    /// "cancelled" answer can arrive before the call itself ends: that is a cancellation, not a failed result. Work that finished
    /// anyway keeps its result.
    /// </summary>
    /// <exception cref="OperationCanceledException">The caller cancelled and the Agent stopped the operation.</exception>
    public static BridgeOutcome FromOutcome(OperationOutcome? outcome, CancellationToken ct)
    {
        var mapped = FromOutcome(outcome);
        if (ct.IsCancellationRequested && (outcome?.Result is null || mapped.ErrorKind == BridgeErrorKind.OperationCancelled))
            throw new OperationCanceledException(mapped.Error, ct);
        return mapped;
    }

    /// <summary>
    /// Maps a gRPC <see cref="Status"/> (request never started) into a <see cref="BridgeOutcome"/>.
    /// </summary>
    public static BridgeOutcome FromGrpcStatus(Status status)
    {
        var (kind, shouldRetry) = status.StatusCode switch
        {
            StatusCode.OK => (BridgeErrorKind.None, false),
            StatusCode.InvalidArgument => (BridgeErrorKind.InvalidArgument, false),
            StatusCode.PermissionDenied => (BridgeErrorKind.PermissionDenied, false),
            StatusCode.FailedPrecondition => (BridgeErrorKind.FailedPrecondition, false),
            StatusCode.Aborted => (BridgeErrorKind.Aborted, true),
            StatusCode.AlreadyExists => (BridgeErrorKind.AlreadyExists, false),
            StatusCode.NotFound => (BridgeErrorKind.NotFound, false),
            StatusCode.Unimplemented => (BridgeErrorKind.Unimplemented, false),
            StatusCode.Internal => (BridgeErrorKind.Internal, false),
            StatusCode.Unavailable => (BridgeErrorKind.Unavailable, true),
            StatusCode.Cancelled => (BridgeErrorKind.Cancelled, false),
            StatusCode.DeadlineExceeded => (BridgeErrorKind.DeadlineExceeded, false),
            _ => (BridgeErrorKind.Unknown, false),
        };

        return new BridgeOutcome
        {
            Ok = status.StatusCode == StatusCode.OK,
            RequestStarted = false,
            ErrorKind = kind,
            GrpcStatusCode = status.StatusCode,
            Error = status.Detail ?? "",
            ShouldRetry = shouldRetry,
        };
    }

    /// <summary>
    /// Maps a gRPC <see cref="RpcException"/> into a <see cref="BridgeOutcome"/>.
    /// </summary>
    public static BridgeOutcome FromRpcException(RpcException exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        return FromGrpcStatus(exception.Status);
    }

    /// <summary>
    /// Maps an <see cref="ErrorCode"/> from <see cref="OperationResult"/> to a <see cref="BridgeErrorKind"/>.
    /// </summary>
    public static BridgeErrorKind MapErrorCode(ErrorCode errorCode) =>
        errorCode switch
        {
            ErrorCode.Failed => BridgeErrorKind.OperationFailed,
            ErrorCode.TimedOut => BridgeErrorKind.OperationTimedOut,
            ErrorCode.Cancelled => BridgeErrorKind.OperationCancelled,
            ErrorCode.Refused => BridgeErrorKind.OperationRefused,
            ErrorCode.NotKept => BridgeErrorKind.OperationNotKept,
            ErrorCode.NotSupported => BridgeErrorKind.OperationNotSupported,
            ErrorCode.Unspecified => BridgeErrorKind.OperationFailed,
            _ => BridgeErrorKind.Unknown,
        };

    /// <summary>
    /// Returns <c>true</c> if the caller may safely retry the same request (e.g. gRPC <c>ABORTED</c> or <c>UNAVAILABLE</c>).
    /// </summary>
    public static bool IsSafeToRetry(BridgeOutcome outcome)
    {
        ArgumentNullException.ThrowIfNull(outcome);
        return outcome.ShouldRetry;
    }

    /// <summary>
    /// Attempts to extract a typed detail payload from <see cref="OperationOutcome"/>.
    /// </summary>
    public static TDetail? GetDetail<TDetail>(OperationOutcome? outcome, Func<OperationOutcome, TDetail?> selector)
        where TDetail : class
    {
        ArgumentNullException.ThrowIfNull(selector);
        return outcome is null ? null : selector(outcome);
    }
}
