using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Operations;

public enum OperationStartKind
{
    /// <summary>A brand-new operation was registered; the caller owns executing it.</summary>
    Started,

    /// <summary>An active operation with the same <c>operation_id</c> and request hash already exists.</summary>
    JoinedExisting,

    /// <summary>A different <c>operation_id</c> requested firmware that is already installing; join <see cref="OperationStartResult.OperationId"/>.</summary>
    JoinedFirmwareInstall,

    /// <summary>The operation already reached a terminal state; return <see cref="OperationStartResult.Outcome"/> without re-running work.</summary>
    AlreadyCompleted,

    /// <summary>The <c>operation_id</c> was previously used with a different request hash.</summary>
    ConflictAlreadyExists,

    /// <summary>The firmware installer timed out earlier but is still running; refuse with <c>FAILED_PRECONDITION</c> until it exits.</summary>
    FirmwareRefusedRunning
}

/// <summary>
/// Result of attempting to start or join an operation in <see cref="OperationTracker"/>.
/// </summary>
public sealed class OperationStartResult
{
    public required OperationStartKind Kind { get; init; }

    /// <summary>
    /// The canonical operation ID to track. For <see cref="OperationStartKind.JoinedFirmwareInstall"/>,
    /// this is the running firmware operation's ID rather than the caller's retry ID.
    /// </summary>
    public required string OperationId { get; init; }

    public OperationStage Stage { get; init; }

    public OperationOutcome? Outcome { get; init; }

    /// <summary>
    /// Cancellation token for the operation's work. Cancelled when <see cref="OperationTracker.CancelOperation"/>
    /// returns <see cref="CancelOutcome.Accepted"/>. Never cancelled when a watcher disconnects.
    /// </summary>
    public CancellationToken CancellationToken { get; init; }

    public string? Message { get; init; }

    public bool ShouldExecute => Kind == OperationStartKind.Started;

    /// <summary>
    /// Throws the gRPC <see cref="RpcException"/> specified by <c>agent_control.proto</c>
    /// if the start request was rejected (<see cref="OperationStartKind.ConflictAlreadyExists"/>
    /// or <see cref="OperationStartKind.FirmwareRefusedRunning"/>).
    /// </summary>
    public void ThrowIfRejected()
    {
        switch (Kind)
        {
            case OperationStartKind.ConflictAlreadyExists:
                throw new RpcException(
                    new Status(StatusCode.AlreadyExists,
                        Message ?? $"operation_id '{OperationId}' was already used for a different request."));

            case OperationStartKind.FirmwareRefusedRunning:
                throw new RpcException(
                    new Status(StatusCode.FailedPrecondition,
                        Message ?? $"Firmware installation '{OperationId}' timed out but the installer is still running."));
        }
    }
}
