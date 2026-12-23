using System.Runtime.CompilerServices;
using System.Threading.Channels;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Operations;

/// <summary>
/// Thread-safe in-memory operation tracker implementing the <c>agent_control.proto</c> OPERATIONS rules:
/// <list type="bullet">
///   <item><c>operation_id</c> idempotency (same ID + same hash joins or returns outcome; same ID + different hash rejects with <c>ALREADY_EXISTS</c>).</item>
///   <item>Monotonic numbered <see cref="OperationUpdate"/> replay for <c>WatchOperation(after_sequence)</c>.</item>
///   <item>1-hour (configurable) TTL retention after terminal state without dropping outcomes on read.</item>
///   <item>Firmware deduplication by package key (retry under a new <c>operation_id</c> joins the running install; timed-out still-running installer refuses with <c>FAILED_PRECONDITION</c>).</item>
///   <item>Caller-scoped cancellation (<c>CancelOperation</c> denies a restricted standard-user caller from cancelling another caller's operation).</item>
/// </list>
/// </summary>
public sealed class OperationTracker
{
    public static readonly TimeSpan DefaultRetentionTtl = TimeSpan.FromHours(1);
    public const int DefaultMaxRetainedUpdatesPerOperation = 512;
    public const int DefaultMaxRecentOutputLines = 64;

    private readonly object _gate = new();
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _retentionTtl;
    private readonly int _maxRetainedUpdates;
    private readonly int _maxRecentOutputLines;

    private readonly Dictionary<string, TrackedOperation> _operations = new(StringComparer.Ordinal);
    private readonly Dictionary<string, FirmwareSlot> _activeFirmware = new(StringComparer.Ordinal);

    public OperationTracker(
        TimeProvider? timeProvider = null,
        TimeSpan? retentionTtl = null,
        int maxRetainedUpdatesPerOperation = DefaultMaxRetainedUpdatesPerOperation,
        int maxRecentOutputLines = DefaultMaxRecentOutputLines)
    {
        if (retentionTtl.HasValue && retentionTtl.Value <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(retentionTtl), "Retention TTL must be positive.");
        if (maxRetainedUpdatesPerOperation < 1)
            throw new ArgumentOutOfRangeException(nameof(maxRetainedUpdatesPerOperation), "Must retain at least 1 update per operation.");
        if (maxRecentOutputLines < 1)
            throw new ArgumentOutOfRangeException(nameof(maxRecentOutputLines), "Must retain at least 1 recent output line.");

        _timeProvider = timeProvider ?? TimeProvider.System;
        _retentionTtl = retentionTtl ?? DefaultRetentionTtl;
        _maxRetainedUpdates = maxRetainedUpdatesPerOperation;
        _maxRecentOutputLines = maxRecentOutputLines;
    }

    public TimeSpan RetentionTtl => _retentionTtl;

    /// <summary>
    /// Starts a new operation, joins an existing matching one, returns a stored terminal outcome,
    /// joins an active firmware install, or reports a conflict/refusal.
    /// </summary>
    public OperationStartResult StartOrJoin(
        string operationId,
        string requestHash,
        OperationCallerIdentity caller,
        string? firmwareKey = null,
        bool cancellable = true)
    {
        ValidateOperationId(operationId);
        if (string.IsNullOrWhiteSpace(requestHash))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "requestHash must not be empty."));
        ArgumentNullException.ThrowIfNull(caller);

        lock (_gate)
        {
            var now = _timeProvider.GetUtcNow();
            PruneExpiredLocked(now);

            if (_operations.TryGetValue(operationId, out var existing))
            {
                if (!string.Equals(existing.RequestHash, requestHash, StringComparison.Ordinal))
                {
                    return new OperationStartResult
                    {
                        Kind = OperationStartKind.ConflictAlreadyExists,
                        OperationId = operationId,
                        Stage = existing.Stage,
                        Message = $"operation_id '{operationId}' was already used for a different request."
                    };
                }

                if (existing.IsTerminal)
                {
                    return new OperationStartResult
                    {
                        Kind = OperationStartKind.AlreadyCompleted,
                        OperationId = existing.OperationId,
                        Stage = existing.Stage,
                        Outcome = existing.Outcome?.Clone(),
                        CancellationToken = existing.Cts.Token
                    };
                }

                return new OperationStartResult
                {
                    Kind = OperationStartKind.JoinedExisting,
                    OperationId = existing.OperationId,
                    Stage = existing.Stage,
                    CancellationToken = existing.Cts.Token
                };
            }

            if (!string.IsNullOrWhiteSpace(firmwareKey) &&
                _activeFirmware.TryGetValue(firmwareKey, out var slot))
            {
                if (slot.InstallerStillRunningAfterTimeout)
                {
                    return new OperationStartResult
                    {
                        Kind = OperationStartKind.FirmwareRefusedRunning,
                        OperationId = slot.OperationId,
                        Stage = OperationStage.Failed,
                        Message = $"Firmware install '{slot.OperationId}' timed out, but the installer is still running."
                    };
                }

                if (_operations.TryGetValue(slot.OperationId, out var runningFirmware) && !runningFirmware.IsTerminal)
                {
                    return new OperationStartResult
                    {
                        Kind = OperationStartKind.JoinedFirmwareInstall,
                        OperationId = runningFirmware.OperationId,
                        Stage = runningFirmware.Stage,
                        CancellationToken = runningFirmware.Cts.Token
                    };
                }
            }

            var entry = new TrackedOperation(
                operationId: operationId,
                requestHash: requestHash,
                caller: caller,
                firmwareKey: string.IsNullOrWhiteSpace(firmwareKey) ? null : firmwareKey,
                cancellable: cancellable,
                startedAt: now);

            AppendUpdateLocked(entry, OperationStage.Accepted, percent: null, outputLine: null, updateStatus: null, outcome: null, now);
            _operations[operationId] = entry;

            if (entry.FirmwareKey is not null)
            {
                _activeFirmware[entry.FirmwareKey] = new FirmwareSlot(entry.OperationId, InstallerStillRunningAfterTimeout: false);
            }

            return new OperationStartResult
            {
                Kind = OperationStartKind.Started,
                OperationId = entry.OperationId,
                Stage = entry.Stage,
                CancellationToken = entry.Cts.Token
            };
        }
    }

    /// <summary>
    /// Marks an accepted operation as running and emits a numbered <see cref="OperationUpdate"/>.
    /// Returns <c>false</c> if the operation is unknown or already terminal.
    /// </summary>
    public bool MarkRunning(string operationId, int? percent = null, string? outputLine = null)
        => AppendUpdate(operationId, percent, outputLine, updateStatus: null, stage: OperationStage.Running);

    /// <summary>
    /// Appends a numbered <see cref="OperationUpdate"/> to an active operation.
    /// Returns <c>false</c> if the operation is unknown or already terminal.
    /// </summary>
    public bool AppendUpdate(
        string operationId,
        int? percent = null,
        string? outputLine = null,
        RpcdUpdateStatus? updateStatus = null,
        OperationStage? stage = null)
    {
        lock (_gate)
        {
            var now = _timeProvider.GetUtcNow();
            PruneExpiredLocked(now);

            if (!_operations.TryGetValue(operationId, out var entry) || entry.IsTerminal)
                return false;

            var nextStage = stage ?? (entry.Stage == OperationStage.Accepted ? OperationStage.Running : entry.Stage);
            if (IsTerminalStage(nextStage))
                throw new ArgumentException("Use Complete(...) to transition an operation to a terminal stage.", nameof(stage));

            AppendUpdateLocked(entry, nextStage, percent, outputLine, updateStatus, outcome: null, now);
            return true;
        }
    }

    /// <summary>
    /// Updates whether an active operation can currently be cancelled (e.g., set <c>false</c> once a firmware flash starts).
    /// </summary>
    public bool SetCancellable(string operationId, bool cancellable)
    {
        lock (_gate)
        {
            if (!_operations.TryGetValue(operationId, out var entry) || entry.IsTerminal)
                return false;

            entry.Cancellable = cancellable;
            return true;
        }
    }

    /// <summary>
    /// Completes an operation with a final <see cref="OperationOutcome"/>, emits the terminal
    /// <see cref="OperationUpdate"/>, completes watcher streams, and starts the retention TTL.
    /// </summary>
    public bool Complete(string operationId, OperationOutcome outcome, OperationStage? terminalStage = null)
    {
        ArgumentNullException.ThrowIfNull(outcome);
        return CompleteCore(operationId, outcome, terminalStage, keepFirmwareSlotAfterTimeout: false);
    }

    /// <summary>
    /// Ends a firmware operation with <c>TIMED_OUT</c> while keeping its firmware deduplication slot
    /// blocked (<see cref="OperationStartKind.FirmwareRefusedRunning"/>) until
    /// <see cref="ReleaseFirmwareInstaller"/> is called after the installer exits.
    /// </summary>
    public bool MarkFirmwareTimedOutLeavingInstallerRunning(string operationId, OperationOutcome outcome)
    {
        ArgumentNullException.ThrowIfNull(outcome);
        return CompleteCore(operationId, outcome, OperationStage.Failed, keepFirmwareSlotAfterTimeout: true);
    }

    /// <summary>
    /// Releases a firmware deduplication slot that remained locked after a timed-out install.
    /// </summary>
    public bool ReleaseFirmwareInstaller(string firmwareKey)
    {
        if (string.IsNullOrWhiteSpace(firmwareKey))
            return false;

        lock (_gate)
        {
            return _activeFirmware.Remove(firmwareKey);
        }
    }

    /// <summary>
    /// Returns a snapshot of the operation status without deleting it.
    /// If the operation is unknown or expired, returns <see cref="OperationStatus.Found"/> = <c>false</c>.
    /// </summary>
    public OperationStatus GetStatus(string operationId)
    {
        ValidateOperationId(operationId);

        lock (_gate)
        {
            var now = _timeProvider.GetUtcNow();
            PruneExpiredLocked(now);

            if (!_operations.TryGetValue(operationId, out var entry))
            {
                return new OperationStatus
                {
                    Found = false,
                    OperationId = operationId
                };
            }

            var status = new OperationStatus
            {
                Found = true,
                OperationId = entry.OperationId,
                Stage = entry.Stage,
                LastSequence = entry.LastSequence,
                StartedAt = Timestamp.FromDateTimeOffset(entry.StartedAt),
                UpdatedAt = Timestamp.FromDateTimeOffset(entry.UpdatedAt)
            };

            if (entry.Percent.HasValue)
                status.Percent = entry.Percent.Value;

            if (entry.RecentOutputLines.Count > 0)
                status.RecentOutputLines.AddRange(entry.RecentOutputLines);

            if (entry.Outcome is not null)
                status.Outcome = entry.Outcome.Clone();

            return status;
        }
    }

    /// <summary>
    /// Streams retained <see cref="OperationUpdate"/> messages with <c>sequence &gt; afterSequence</c>,
    /// then any subsequent live updates until the terminal update carrying <see cref="OperationOutcome"/>.
    /// Closing or cancelling <paramref name="cancellationToken"/> stops watching only; it never cancels the operation.
    /// </summary>
    public async IAsyncEnumerable<OperationUpdate> WatchAsync(
        string operationId,
        ulong afterSequence,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ValidateOperationId(operationId);

        List<OperationUpdate> replay;
        Channel<OperationUpdate>? liveChannel = null;
        TrackedOperation? entry;
        bool alreadyTerminal;

        lock (_gate)
        {
            var now = _timeProvider.GetUtcNow();
            PruneExpiredLocked(now);

            if (!_operations.TryGetValue(operationId, out entry))
            {
                throw new RpcException(
                    new Status(StatusCode.NotFound, $"Operation '{operationId}' was not found."));
            }

            replay = new List<OperationUpdate>();
            foreach (var update in entry.Updates)
            {
                if (update.Sequence > afterSequence)
                    replay.Add(update.Clone());
            }

            alreadyTerminal = entry.IsTerminal;
            if (!alreadyTerminal)
            {
                liveChannel = Channel.CreateUnbounded<OperationUpdate>(new UnboundedChannelOptions
                {
                    SingleReader = true,
                    SingleWriter = false
                });
                entry.Subscribers.Add(liveChannel);
            }
        }

        try
        {
            var lastYielded = afterSequence;
            foreach (var update in replay)
            {
                cancellationToken.ThrowIfCancellationRequested();
                lastYielded = update.Sequence;
                yield return update;
            }

            if (alreadyTerminal || liveChannel is null)
                yield break;

            await foreach (var update in liveChannel.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                if (update.Sequence <= lastYielded)
                    continue;

                lastYielded = update.Sequence;
                yield return update;

                if (update.Outcome is not null)
                    yield break;
            }
        }
        finally
        {
            if (liveChannel is not null && entry is not null)
            {
                lock (_gate)
                {
                    entry.Subscribers.Remove(liveChannel);
                }
            }
        }
    }

    /// <summary>
    /// Attempts to cancel an operation respecting caller scope and cancellability.
    /// A restricted standard-user caller receives <see cref="CancelOutcome.NotFound"/>
    /// when naming another caller's operation.
    /// </summary>
    public CancelOperationResponse CancelOperation(string operationId, OperationCallerIdentity caller)
    {
        ValidateOperationId(operationId);
        ArgumentNullException.ThrowIfNull(caller);

        CancellationTokenSource? toCancel = null;
        CancelOutcome result;

        lock (_gate)
        {
            var now = _timeProvider.GetUtcNow();
            PruneExpiredLocked(now);

            if (!_operations.TryGetValue(operationId, out var entry))
            {
                result = CancelOutcome.NotFound;
            }
            else if (caller.IsRestricted &&
                     !string.Equals(entry.Caller.CallerId, caller.CallerId, StringComparison.Ordinal))
            {
                // Matches agent_control.proto: CANCEL_OUTCOME_NOT_FOUND also covers a standard user naming someone else's operation.
                result = CancelOutcome.NotFound;
            }
            else if (entry.IsTerminal)
            {
                result = CancelOutcome.AlreadyFinished;
            }
            else if (!entry.Cancellable)
            {
                result = CancelOutcome.NotCancellable;
            }
            else
            {
                result = CancelOutcome.Accepted;
                toCancel = entry.Cts;
            }
        }

        if (toCancel is not null)
        {
            try
            {
                toCancel.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }

        return new CancelOperationResponse { Outcome = result };
    }

    /// <summary>
    /// Explicitly removes terminal operations whose retention TTL has elapsed.
    /// Returns the number of pruned operations.
    /// </summary>
    public int PruneExpired()
    {
        lock (_gate)
        {
            return PruneExpiredLocked(_timeProvider.GetUtcNow());
        }
    }

    /// <summary>
    /// Current number of retained operations (active + unexpired terminal).
    /// </summary>
    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _operations.Count;
            }
        }
    }

    public static void ValidateOperationId(string? operationId)
    {
        if (string.IsNullOrWhiteSpace(operationId))
        {
            throw new RpcException(
                new Status(StatusCode.InvalidArgument, "operation_id is required."));
        }
    }

    private bool CompleteCore(
        string operationId,
        OperationOutcome outcome,
        OperationStage? terminalStage,
        bool keepFirmwareSlotAfterTimeout)
    {
        List<Channel<OperationUpdate>> subscribersToClose;
        OperationUpdate terminalUpdate;

        lock (_gate)
        {
            var now = _timeProvider.GetUtcNow();
            if (!_operations.TryGetValue(operationId, out var entry) || entry.IsTerminal)
                return false;

            var resolvedStage = terminalStage ?? InferTerminalStage(outcome);
            if (!IsTerminalStage(resolvedStage))
                throw new ArgumentException($"Stage {resolvedStage} is not a terminal OperationStage.", nameof(terminalStage));

            var clonedOutcome = outcome.Clone();
            entry.Outcome = clonedOutcome;
            entry.CompletedAt = now;

            terminalUpdate = AppendUpdateLocked(entry, resolvedStage, entry.Percent, outputLine: null, updateStatus: null, clonedOutcome, now);

            if (entry.FirmwareKey is not null)
            {
                if (keepFirmwareSlotAfterTimeout)
                {
                    _activeFirmware[entry.FirmwareKey] = new FirmwareSlot(entry.OperationId, InstallerStillRunningAfterTimeout: true);
                }
                else if (_activeFirmware.TryGetValue(entry.FirmwareKey, out var slot) &&
                         string.Equals(slot.OperationId, entry.OperationId, StringComparison.Ordinal))
                {
                    _activeFirmware.Remove(entry.FirmwareKey);
                }
            }

            subscribersToClose = new List<Channel<OperationUpdate>>(entry.Subscribers);
            entry.Subscribers.Clear();
        }

        foreach (var subscriber in subscribersToClose)
        {
            subscriber.Writer.TryWrite(terminalUpdate.Clone());
            subscriber.Writer.TryComplete();
        }

        return true;
    }

    private OperationUpdate AppendUpdateLocked(
        TrackedOperation entry,
        OperationStage stage,
        int? percent,
        string? outputLine,
        RpcdUpdateStatus? updateStatus,
        OperationOutcome? outcome,
        DateTimeOffset now)
    {
        entry.LastSequence++;
        entry.Stage = stage;
        entry.UpdatedAt = now;

        if (percent.HasValue)
            entry.Percent = percent.Value;

        if (!string.IsNullOrEmpty(outputLine))
        {
            if (entry.RecentOutputLines.Count >= _maxRecentOutputLines)
                entry.RecentOutputLines.Dequeue();
            entry.RecentOutputLines.Enqueue(outputLine);
        }

        var update = new OperationUpdate
        {
            OperationId = entry.OperationId,
            Sequence = entry.LastSequence,
            Stage = stage
        };

        if (percent.HasValue)
            update.Percent = percent.Value;
        else if (entry.Percent.HasValue)
            update.Percent = entry.Percent.Value;

        if (!string.IsNullOrEmpty(outputLine))
            update.OutputLine = outputLine;

        if (updateStatus is not null)
            update.UpdateStatus = updateStatus.Clone();

        if (outcome is not null)
            update.Outcome = outcome.Clone();

        if (entry.Updates.Count >= _maxRetainedUpdates)
            entry.Updates.Dequeue();
        entry.Updates.Enqueue(update);

        if (outcome is null)
        {
            foreach (var subscriber in entry.Subscribers)
            {
                subscriber.Writer.TryWrite(update.Clone());
            }
        }

        return update;
    }

    private int PruneExpiredLocked(DateTimeOffset now)
    {
        List<string>? toRemove = null;
        foreach (var pair in _operations)
        {
            var entry = pair.Value;
            if (entry.CompletedAt.HasValue && now - entry.CompletedAt.Value >= _retentionTtl)
            {
                toRemove ??= new List<string>();
                toRemove.Add(pair.Key);
            }
        }

        if (toRemove is null)
            return 0;

        foreach (var key in toRemove)
        {
            if (_operations.Remove(key, out var removed))
            {
                removed.Cts.Dispose();
            }
        }

        return toRemove.Count;
    }

    private static OperationStage InferTerminalStage(OperationOutcome outcome)
    {
        if (outcome.Result?.Ok == true)
            return OperationStage.Completed;
        if (outcome.Result?.ErrorCode == ErrorCode.Cancelled)
            return OperationStage.Cancelled;
        return OperationStage.Failed;
    }

    private static bool IsTerminalStage(OperationStage stage) =>
        stage is OperationStage.Completed or OperationStage.Failed or OperationStage.Cancelled;

    private sealed record FirmwareSlot(string OperationId, bool InstallerStillRunningAfterTimeout);

    private sealed class TrackedOperation
    {
        public TrackedOperation(
            string operationId,
            string requestHash,
            OperationCallerIdentity caller,
            string? firmwareKey,
            bool cancellable,
            DateTimeOffset startedAt)
        {
            OperationId = operationId;
            RequestHash = requestHash;
            Caller = caller;
            FirmwareKey = firmwareKey;
            Cancellable = cancellable;
            StartedAt = startedAt;
            UpdatedAt = startedAt;
        }

        public string OperationId { get; }
        public string RequestHash { get; }
        public OperationCallerIdentity Caller { get; }
        public string? FirmwareKey { get; }
        public bool Cancellable { get; set; }
        public DateTimeOffset StartedAt { get; }
        public DateTimeOffset UpdatedAt { get; set; }
        public DateTimeOffset? CompletedAt { get; set; }
        public OperationStage Stage { get; set; } = OperationStage.Accepted;
        public int? Percent { get; set; }
        public ulong LastSequence { get; set; }
        public OperationOutcome? Outcome { get; set; }
        public bool IsTerminal => CompletedAt.HasValue;
        public Queue<OperationUpdate> Updates { get; } = new();
        public Queue<string> RecentOutputLines { get; } = new();
        public List<Channel<OperationUpdate>> Subscribers { get; } = new();
        public CancellationTokenSource Cts { get; } = new();
    }
}
