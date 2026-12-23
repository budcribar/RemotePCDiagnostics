using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Client;

/// <summary>
/// Summary returned by <see cref="WatchOperationCursor.WatchWithResumeAsync"/>.
/// </summary>
public sealed record WatchOperationResult(
    string OperationId,
    ulong LastSequence,
    OperationStage LastStage,
    OperationOutcome? Outcome,
    bool HadGap,
    int ResumeCount);

/// <summary>
/// Tracks <c>operation_id</c> and <c>after_sequence</c> across <c>WatchOperation</c> reconnects.
/// Handles firmware install ID redirection (first update naming the running operation ID),
/// duplicate replay suppression, and sequence gap detection.
/// </summary>
public sealed class WatchOperationCursor
{
    public WatchOperationCursor(string operationId, ulong initialAfterSequence = 0)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(operationId);
        OperationId = operationId;
        LastSequence = initialAfterSequence;
    }

    /// <summary>Current operation ID being watched. Updated if the Agent redirects to a joined operation (e.g. firmware dedup).</summary>
    public string OperationId { get; private set; }

    /// <summary>Last <see cref="OperationUpdate.Sequence"/> accepted.</summary>
    public ulong LastSequence { get; private set; }

    /// <summary>Most recently observed <see cref="OperationStage"/>.</summary>
    public OperationStage LastStage { get; private set; } = OperationStage.Unspecified;

    /// <summary>Final <see cref="OperationOutcome"/> once received.</summary>
    public OperationOutcome? Outcome { get; private set; }

    /// <summary><c>true</c> if a sequence gap was observed (older updates were dropped by the Agent).</summary>
    public bool HadGap { get; private set; }

    /// <summary><c>true</c> when an <see cref="OperationOutcome"/> has been received or a terminal stage was reached.</summary>
    public bool IsCompleted => Outcome is not null || IsTerminalStage(LastStage);

    /// <summary>
    /// Applies an incoming <see cref="OperationUpdate"/>. Returns <c>true</c> if the update was newly accepted,
    /// or <c>false</c> if it was a duplicate/stale replay (<c>sequence &lt;= LastSequence</c>).
    /// </summary>
    public bool Apply(OperationUpdate update)
    {
        ArgumentNullException.ThrowIfNull(update);

        if (!string.IsNullOrEmpty(update.OperationId)
            && !string.Equals(update.OperationId, OperationId, StringComparison.Ordinal))
        {
            // Firmware dedup: a retry under a new operation_id joins the running install and the first update names its ID.
            OperationId = update.OperationId;
            LastSequence = 0;
        }

        if (update.Sequence > 0 && update.Sequence <= LastSequence)
            return false;

        if (LastSequence > 0 && update.Sequence > LastSequence + 1)
            HadGap = true;

        if (update.Sequence > LastSequence)
            LastSequence = update.Sequence;

        if (update.Stage != OperationStage.Unspecified)
            LastStage = update.Stage;

        if (update.Outcome is not null)
            Outcome = update.Outcome;

        return true;
    }

    /// <summary>
    /// Builds a <see cref="WatchOperationRequest"/> resuming strictly after <see cref="LastSequence"/>.
    /// </summary>
    public WatchOperationRequest CreateResumeRequest() =>
        new()
        {
            OperationId = OperationId,
            AfterSequence = LastSequence,
        };

    /// <summary>
    /// Returns <c>true</c> for terminal <see cref="OperationStage"/> values.
    /// </summary>
    public static bool IsTerminalStage(OperationStage stage) =>
        stage is OperationStage.Completed or OperationStage.Failed or OperationStage.Cancelled;

    /// <summary>
    /// Consumes a <c>WatchOperation</c> stream, automatically resuming with <see cref="CreateResumeRequest"/>
    /// on transient gRPC errors (<see cref="StatusCode.Unavailable"/> or <see cref="StatusCode.Aborted"/>).
    /// Non-transient errors (such as <see cref="StatusCode.NotFound"/> or <see cref="StatusCode.PermissionDenied"/>) are rethrown.
    /// </summary>
    public async Task<WatchOperationResult> WatchWithResumeAsync(
        Func<WatchOperationRequest, CancellationToken, IAsyncEnumerable<OperationUpdate>> openStream,
        Action<OperationUpdate>? onUpdate = null,
        int maxResumes = 5,
        Func<int, TimeSpan>? retryDelay = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(openStream);
        if (maxResumes < 0)
            throw new ArgumentOutOfRangeException(nameof(maxResumes), "maxResumes must be non-negative.");

        var resumeCount = 0;

        while (!IsCompleted)
        {
            ct.ThrowIfCancellationRequested();
            var request = CreateResumeRequest();

            try
            {
                await foreach (var update in openStream(request, ct).WithCancellation(ct).ConfigureAwait(false))
                {
                    if (Apply(update))
                        onUpdate?.Invoke(update);

                    if (IsCompleted)
                        break;
                }

                // Stream ended without reaching a terminal state; break to avoid a tight loop.
                break;
            }
            catch (RpcException ex) when (IsTransientStreamError(ex.StatusCode) && !ct.IsCancellationRequested && resumeCount < maxResumes)
            {
                resumeCount++;
                var delay = retryDelay?.Invoke(resumeCount) ?? TimeSpan.FromMilliseconds(200 * resumeCount);
                if (delay > TimeSpan.Zero)
                    await Task.Delay(delay, ct).ConfigureAwait(false);
            }
        }

        return new WatchOperationResult(OperationId, LastSequence, LastStage, Outcome, HadGap, resumeCount);
    }

    /// <summary>
    /// Returns <c>true</c> for gRPC status codes that warrant re-opening a <c>WatchOperation</c> stream.
    /// </summary>
    public static bool IsTransientStreamError(StatusCode statusCode) =>
        statusCode is StatusCode.Unavailable or StatusCode.Aborted;
}
