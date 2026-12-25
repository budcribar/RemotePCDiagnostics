using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Client.Tests;

public sealed class WatchOperationCursorTests
{
    [Fact]
    public void Apply_AdvancesSequenceSuppressesDuplicatesAndDetectsGaps()
    {
        var cursor = new WatchOperationCursor("op-1");

        Assert.True(cursor.Apply(new OperationUpdate { OperationId = "op-1", Sequence = 1, Stage = OperationStage.Accepted }));
        Assert.Equal(1ul, cursor.LastSequence);
        Assert.False(cursor.HadGap);

        // Duplicate replay must be ignored
        Assert.False(cursor.Apply(new OperationUpdate { OperationId = "op-1", Sequence = 1, Stage = OperationStage.Running }));
        Assert.Equal(OperationStage.Accepted, cursor.LastStage);

        // Gap between 1 and 4
        Assert.True(cursor.Apply(new OperationUpdate { OperationId = "op-1", Sequence = 4, Stage = OperationStage.Running }));
        Assert.Equal(4ul, cursor.LastSequence);
        Assert.True(cursor.HadGap);

        var resume = cursor.CreateResumeRequest();
        Assert.Equal("op-1", resume.OperationId);
        Assert.Equal(4ul, resume.AfterSequence);
    }

    [Fact]
    public void Apply_SwitchesOperationIdOnFirmwareDedupRedirect()
    {
        var cursor = new WatchOperationCursor("op-retry", initialAfterSequence: 0);

        Assert.True(cursor.Apply(new OperationUpdate { OperationId = "op-running", Sequence = 3, Stage = OperationStage.Running }));
        Assert.Equal("op-running", cursor.OperationId);
        Assert.Equal(3ul, cursor.LastSequence);

        var resume = cursor.CreateResumeRequest();
        Assert.Equal("op-running", resume.OperationId);
        Assert.Equal(3ul, resume.AfterSequence);
    }

    [Fact]
    public async Task WatchWithResumeAsync_ResumesAfterTransientDisconnect()
    {
        var cursor = new WatchOperationCursor("op-stream");
        var requests = new List<WatchOperationRequest>();
        var delivered = new List<ulong>();
        var attempt = 0;

        var result = await cursor.WatchWithResumeAsync(
            (req, _) =>
            {
                requests.Add(req);
                attempt++;
                return attempt == 1 ? FirstStream() : SecondStream();
            },
            onUpdate: u => delivered.Add(u.Sequence),
            maxResumes: 3,
            retryDelay: _ => TimeSpan.Zero);

        Assert.Equal(2, requests.Count);
        Assert.Equal(0ul, requests[0].AfterSequence);
        Assert.Equal(2ul, requests[1].AfterSequence);
        Assert.Equal([1ul, 2ul, 3ul], delivered);
        Assert.Equal(1, result.ResumeCount);
        Assert.Equal(3ul, result.LastSequence);
        Assert.Equal(OperationStage.Completed, result.LastStage);
        Assert.NotNull(result.Outcome);
        Assert.True(result.Outcome.Result.Ok);
        Assert.False(result.HadGap);

        static async IAsyncEnumerable<OperationUpdate> FirstStream()
        {
            yield return new OperationUpdate { OperationId = "op-stream", Sequence = 1, Stage = OperationStage.Accepted };
            yield return new OperationUpdate { OperationId = "op-stream", Sequence = 2, Stage = OperationStage.Running };
            await Task.Yield();
            throw new RpcException(new Status(StatusCode.Unavailable, "pipe dropped"));
        }

        static async IAsyncEnumerable<OperationUpdate> SecondStream()
        {
            // Replay sequence 2 (should be suppressed) and finish with sequence 3
            yield return new OperationUpdate { OperationId = "op-stream", Sequence = 2, Stage = OperationStage.Running };
            yield return new OperationUpdate
            {
                OperationId = "op-stream",
                Sequence = 3,
                Stage = OperationStage.Completed,
                Outcome = new OperationOutcome { Result = new OperationResult { Ok = true } },
            };
            await Task.Yield();
        }
    }

    [Fact]
    public async Task WatchWithResumeAsync_RethrowsNonTransientError()
    {
        var cursor = new WatchOperationCursor("op-missing");

        await Assert.ThrowsAsync<RpcException>(() =>
            cursor.WatchWithResumeAsync(
                (_, _) => ThrowingStream(),
                retryDelay: _ => TimeSpan.Zero));

        static async IAsyncEnumerable<OperationUpdate> ThrowingStream()
        {
            await Task.Yield();
            throw new RpcException(new Status(StatusCode.NotFound, "unknown op"));
#pragma warning disable CS0162
            yield break;
#pragma warning restore CS0162
        }
    }
}
