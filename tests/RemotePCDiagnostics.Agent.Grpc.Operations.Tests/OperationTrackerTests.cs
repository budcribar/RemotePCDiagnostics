using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.Operations;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Operations.Tests;

public sealed class OperationTrackerTests
{
    private static readonly OperationCallerIdentity ElevatedCaller = OperationCallerIdentity.Elevated("admin-1");
    private static readonly OperationCallerIdentity UserA = OperationCallerIdentity.Restricted("sid-user-a");
    private static readonly OperationCallerIdentity UserB = OperationCallerIdentity.Restricted("sid-user-b");

    private static OperationOutcome SuccessOutcome(string message = "done") => new()
    {
        Result = new OperationResult
        {
            Ok = true,
            ErrorCode = ErrorCode.Unspecified,
            Message = message,
            ExitCode = 0
        }
    };

    private static OperationOutcome TimedOutOutcome() => new()
    {
        Result = new OperationResult
        {
            Ok = false,
            ErrorCode = ErrorCode.TimedOut,
            Error = "Operation timed out."
        }
    };

    [Fact]
    public void StartOrJoin_Idempotency_JoinsActiveAndReturnsStoredOutcome()
    {
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
        var tracker = new OperationTracker(clock);
        var hash = OperationRequestHash.Compute(new NetworkToolRequest
        {
            OperationId = "op-1",
            Action = NetworkToolRequest.Types.Action.IpconfigFlushDns
        });

        var first = tracker.StartOrJoin("op-1", hash, ElevatedCaller);
        Assert.Equal(OperationStartKind.Started, first.Kind);
        Assert.True(first.ShouldExecute);

        var joined = tracker.StartOrJoin("op-1", hash, ElevatedCaller);
        Assert.Equal(OperationStartKind.JoinedExisting, joined.Kind);
        Assert.False(joined.ShouldExecute);
        Assert.Equal("op-1", joined.OperationId);
        Assert.Equal(first.CancellationToken, joined.CancellationToken);

        Assert.True(tracker.Complete("op-1", SuccessOutcome("flushed")));

        var completed1 = tracker.StartOrJoin("op-1", hash, ElevatedCaller);
        var completed2 = tracker.StartOrJoin("op-1", hash, ElevatedCaller);
        Assert.Equal(OperationStartKind.AlreadyCompleted, completed1.Kind);
        Assert.Equal(OperationStartKind.AlreadyCompleted, completed2.Kind);
        Assert.Equal("flushed", completed1.Outcome!.Result.Message);
        Assert.Equal("flushed", completed2.Outcome!.Result.Message);

        // Outcome must remain available after being read.
        var status = tracker.GetStatus("op-1");
        Assert.True(status.Found);
        Assert.Equal(OperationStage.Completed, status.Stage);
        Assert.Equal("flushed", status.Outcome.Result.Message);
    }

    [Fact]
    public void StartOrJoin_DifferentHashSameOperationId_RejectsAsAlreadyExists()
    {
        var tracker = new OperationTracker();
        var hash1 = OperationRequestHash.Compute(new NetworkToolRequest
        {
            OperationId = "op-dup",
            Action = NetworkToolRequest.Types.Action.IpconfigFlushDns
        });
        var hash2 = OperationRequestHash.Compute(new NetworkToolRequest
        {
            OperationId = "op-dup",
            Action = NetworkToolRequest.Types.Action.IpconfigRenew
        });

        Assert.NotEqual(hash1, hash2);

        var first = tracker.StartOrJoin("op-dup", hash1, ElevatedCaller);
        Assert.Equal(OperationStartKind.Started, first.Kind);

        var conflict = tracker.StartOrJoin("op-dup", hash2, ElevatedCaller);
        Assert.Equal(OperationStartKind.ConflictAlreadyExists, conflict.Kind);
        Assert.False(conflict.ShouldExecute);

        var ex = Assert.Throws<RpcException>(() => conflict.ThrowIfRejected());
        Assert.Equal(StatusCode.AlreadyExists, ex.StatusCode);
    }

    [Fact]
    public async Task WatchAsync_ReplaysAfterSequenceAndStreamsLiveUpdates()
    {
        var tracker = new OperationTracker();
        tracker.StartOrJoin("op-watch", "hash-w", ElevatedCaller); // seq 1: Accepted
        tracker.MarkRunning("op-watch", percent: 10, outputLine: "step 1"); // seq 2
        tracker.AppendUpdate("op-watch", percent: 50, outputLine: "step 2"); // seq 3

        var received = new List<OperationUpdate>();
        using var watchCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        var watchTask = Task.Run(async () =>
        {
            await foreach (var update in tracker.WatchAsync("op-watch", afterSequence: 1, watchCts.Token))
            {
                received.Add(update);
            }
        });

        // Give the watcher a brief moment to subscribe and consume replay.
        await Task.Delay(50);

        tracker.AppendUpdate("op-watch", percent: 90, outputLine: "step 3"); // seq 4
        tracker.Complete("op-watch", SuccessOutcome("all done")); // seq 5

        await watchTask;

        Assert.Equal([2UL, 3UL, 4UL, 5UL], received.Select(u => u.Sequence).ToArray());
        Assert.Equal("step 1", received[0].OutputLine);
        Assert.Equal("step 2", received[1].OutputLine);
        Assert.Equal("step 3", received[2].OutputLine);
        Assert.NotNull(received[3].Outcome);
        Assert.Equal("all done", received[3].Outcome.Result.Message);
        Assert.Equal(OperationStage.Completed, received[3].Stage);
    }

    [Fact]
    public async Task WatchAsync_CancellingWatcherDoesNotCancelOperation()
    {
        var tracker = new OperationTracker();
        var start = tracker.StartOrJoin("op-disconnect", "hash-d", ElevatedCaller);
        tracker.MarkRunning("op-disconnect", percent: 25, outputLine: "working");

        using var watcherCts = new CancellationTokenSource();
        watcherCts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await foreach (var _ in tracker.WatchAsync("op-disconnect", 0, watcherCts.Token))
            {
            }
        });

        Assert.False(start.CancellationToken.IsCancellationRequested);
        Assert.Equal(OperationStage.Running, tracker.GetStatus("op-disconnect").Stage);
    }

    [Fact]
    public async Task WatchAsync_BoundedRingBuffer_KeepsMonotonicSequenceNumbers()
    {
        var tracker = new OperationTracker(maxRetainedUpdatesPerOperation: 3);
        tracker.StartOrJoin("op-ring", "hash-r", ElevatedCaller); // seq 1
        tracker.MarkRunning("op-ring", percent: 10, outputLine: "a"); // seq 2
        tracker.AppendUpdate("op-ring", percent: 20, outputLine: "b"); // seq 3
        tracker.AppendUpdate("op-ring", percent: 30, outputLine: "c"); // seq 4
        tracker.Complete("op-ring", SuccessOutcome("ok")); // seq 5

        var updates = new List<OperationUpdate>();
        await foreach (var update in tracker.WatchAsync("op-ring", afterSequence: 0))
        {
            updates.Add(update);
        }

        Assert.Equal([3UL, 4UL, 5UL], updates.Select(u => u.Sequence).ToArray());
    }

    [Fact]
    public void RetentionTtl_KeepsOutcomeForOneHourAndPrunesAfter()
    {
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 23, 10, 0, 0, TimeSpan.Zero));
        var tracker = new OperationTracker(clock);

        tracker.StartOrJoin("op-active", "hash-a", ElevatedCaller);
        tracker.StartOrJoin("op-done", "hash-d", ElevatedCaller);
        tracker.Complete("op-done", SuccessOutcome("kept"));

        // 59m 59s later: still retained.
        clock.Advance(TimeSpan.FromMinutes(59) + TimeSpan.FromSeconds(59));
        Assert.True(tracker.GetStatus("op-done").Found);
        Assert.Equal(0, tracker.PruneExpired());

        // 1s later (exactly 1h): pruned.
        clock.Advance(TimeSpan.FromSeconds(1));
        var pruned = tracker.GetStatus("op-done");
        Assert.False(pruned.Found);

        // Active operation must survive past 1h.
        Assert.True(tracker.GetStatus("op-active").Found);
    }

    [Fact]
    public async Task WatchAsync_UnknownOrExpiredOperation_ThrowsNotFound()
    {
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 23, 10, 0, 0, TimeSpan.Zero));
        var tracker = new OperationTracker(clock);

        var unknownEx = await Assert.ThrowsAsync<RpcException>(async () =>
        {
            await foreach (var _ in tracker.WatchAsync("missing", 0))
            {
            }
        });
        Assert.Equal(StatusCode.NotFound, unknownEx.StatusCode);

        tracker.StartOrJoin("op-expire", "hash-e", ElevatedCaller);
        tracker.Complete("op-expire", SuccessOutcome());
        clock.Advance(TimeSpan.FromHours(1));

        var expiredEx = await Assert.ThrowsAsync<RpcException>(async () =>
        {
            await foreach (var _ in tracker.WatchAsync("op-expire", 0))
            {
            }
        });
        Assert.Equal(StatusCode.NotFound, expiredEx.StatusCode);
    }

    [Fact]
    public void FirmwareDedup_RetryUnderNewIdJoinsRunningInstall()
    {
        var tracker = new OperationTracker();
        var fwReq1 = new InstallFirmwareRequest
        {
            OperationId = "fw-1",
            WindowsUpdate = new WindowsUpdateFirmware { UpdateId = "11111111-2222-3333-4444-555555555555" }
        };
        var fwReq2 = new InstallFirmwareRequest
        {
            OperationId = "fw-2",
            WindowsUpdate = new WindowsUpdateFirmware { UpdateId = "11111111-2222-3333-4444-555555555555" }
        };
        var fwKey = FirmwareDeduplicationKey.FromRequest(fwReq1);

        var first = tracker.StartOrJoin("fw-1", OperationRequestHash.Compute(fwReq1), ElevatedCaller, fwKey, cancellable: false);
        Assert.Equal(OperationStartKind.Started, first.Kind);
        Assert.Equal("fw-1", first.OperationId);

        var retry = tracker.StartOrJoin("fw-2", OperationRequestHash.Compute(fwReq2), ElevatedCaller, fwKey, cancellable: false);
        Assert.Equal(OperationStartKind.JoinedFirmwareInstall, retry.Kind);
        Assert.Equal("fw-1", retry.OperationId);
        Assert.False(retry.ShouldExecute);

        // Once completed normally, a new attempt with the same firmware key can start.
        Assert.True(tracker.Complete("fw-1", SuccessOutcome("installed")));
        var afterComplete = tracker.StartOrJoin("fw-3", OperationRequestHash.Compute(fwReq2), ElevatedCaller, fwKey, cancellable: false);
        Assert.Equal(OperationStartKind.Started, afterComplete.Kind);
        Assert.Equal("fw-3", afterComplete.OperationId);
    }

    [Fact]
    public void FirmwareDedup_TimedOutLeavingInstallerRunning_RefusesUntilReleased()
    {
        var tracker = new OperationTracker();
        const string fwKey = "vendor:hp:1:abc:c:\\sp.exe";

        var first = tracker.StartOrJoin("fw-t1", "hash-1", ElevatedCaller, fwKey, cancellable: false);
        Assert.Equal(OperationStartKind.Started, first.Kind);

        Assert.True(tracker.MarkFirmwareTimedOutLeavingInstallerRunning("fw-t1", TimedOutOutcome()));
        Assert.Equal(OperationStage.Failed, tracker.GetStatus("fw-t1").Stage);
        Assert.Equal(ErrorCode.TimedOut, tracker.GetStatus("fw-t1").Outcome.Result.ErrorCode);

        var refused = tracker.StartOrJoin("fw-t2", "hash-2", ElevatedCaller, fwKey, cancellable: false);
        Assert.Equal(OperationStartKind.FirmwareRefusedRunning, refused.Kind);
        var ex = Assert.Throws<RpcException>(() => refused.ThrowIfRejected());
        Assert.Equal(StatusCode.FailedPrecondition, ex.StatusCode);

        // After the installer process exits, the firmware slot is released.
        Assert.True(tracker.ReleaseFirmwareInstaller(fwKey));
        var restarted = tracker.StartOrJoin("fw-t3", "hash-3", ElevatedCaller, fwKey, cancellable: false);
        Assert.Equal(OperationStartKind.Started, restarted.Kind);
    }

    [Fact]
    public void CancelOperation_EnforcesCallerScopeAndCancellability()
    {
        var tracker = new OperationTracker();
        var startA = tracker.StartOrJoin("op-a", "hash-a", UserA, cancellable: true);

        // Another restricted user cannot cancel UserA's operation.
        Assert.Equal(CancelOutcome.NotFound, tracker.CancelOperation("op-a", UserB).Outcome);
        Assert.False(startA.CancellationToken.IsCancellationRequested);

        // Unknown operation -> NotFound.
        Assert.Equal(CancelOutcome.NotFound, tracker.CancelOperation("op-missing", ElevatedCaller).Outcome);

        // Non-cancellable firmware flash -> NotCancellable.
        Assert.True(tracker.SetCancellable("op-a", false));
        Assert.Equal(CancelOutcome.NotCancellable, tracker.CancelOperation("op-a", UserA).Outcome);
        Assert.False(startA.CancellationToken.IsCancellationRequested);

        // Re-enable cancellation; owning restricted user can cancel.
        Assert.True(tracker.SetCancellable("op-a", true));
        Assert.Equal(CancelOutcome.Accepted, tracker.CancelOperation("op-a", UserA).Outcome);
        Assert.True(startA.CancellationToken.IsCancellationRequested);

        // Complete -> AlreadyFinished.
        tracker.Complete("op-a", new OperationOutcome
        {
            Result = new OperationResult { Ok = false, ErrorCode = ErrorCode.Cancelled }
        });
        Assert.Equal(CancelOutcome.AlreadyFinished, tracker.CancelOperation("op-a", UserA).Outcome);

        // Elevated caller can cancel a restricted user's operation.
        var startB = tracker.StartOrJoin("op-b", "hash-b", UserB, cancellable: true);
        Assert.Equal(CancelOutcome.Accepted, tracker.CancelOperation("op-b", ElevatedCaller).Outcome);
        Assert.True(startB.CancellationToken.IsCancellationRequested);
    }

    [Fact]
    public void StartOrJoin_ConcurrentCalls_ExactlyOneStarts()
    {
        var tracker = new OperationTracker();
        var results = new OperationStartResult[32];

        Parallel.For(0, results.Length, i =>
        {
            results[i] = tracker.StartOrJoin("op-race", "same-hash", ElevatedCaller);
        });

        Assert.Equal(1, results.Count(r => r.Kind == OperationStartKind.Started));
        Assert.Equal(results.Length - 1, results.Count(r => r.Kind == OperationStartKind.JoinedExisting));
    }

    private sealed class FakeTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;

        public FakeTimeProvider(DateTimeOffset startUtc)
        {
            _utcNow = startUtc;
        }

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan delta)
        {
            _utcNow = _utcNow.Add(delta);
        }
    }
}
