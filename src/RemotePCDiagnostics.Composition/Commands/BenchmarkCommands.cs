using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.UI;

namespace RemotePCDiagnostics.Commands;

/// <summary>The app's side of <see cref="IBenchmarkCommands"/>: the Benchmark page's start buttons, Stop, Start over, Customize tests,
/// Runs per test and Upload results over <see cref="BenchmarkService"/> and <see cref="BenchmarkUploader"/>.</summary>
public sealed class BenchmarkCommands(BenchmarkService bench, BenchmarkUploader? uploader = null) : IBenchmarkCommands
{
    /// <summary>How long run waits to see whether the pass started or was refused at once (a pass itself runs for minutes).</summary>
    public TimeSpan StartWait { get; init; } = TimeSpan.FromSeconds(3);
    /// <summary>How long upload waits for the round trip to Admin.</summary>
    public TimeSpan UploadWait { get; init; } = TimeSpan.FromSeconds(25);

    /// <summary>How long a read waits for the first look at which optional tests this PC can run.</summary>
    public TimeSpan EnvironmentWait { get; init; } = TimeSpan.FromSeconds(10);

    private string State() => AgentExports.Benchmark(bench);
    private bool Busy => bench.Running is not null || bench.Settling is not null;
    private BenchmarkActReply Reply(string outcome, string? message = null, string? setting = null) => new(outcome, State(), message, setting);

    public async Task<BenchmarkStateReply> StateAsync(BenchmarkStateRequest request, CancellationToken cancellationToken)
    {
        if (!Busy) await bench.EnsureEnvironmentKnownAsync(EnvironmentWait).ConfigureAwait(false);
        return new(State(), uploader is { Seq: > 0 } u ? new(u.Uploading, u.Failed, u.Message, u.CompareUrl, u.Seq) : null);
    }

    public async Task<BenchmarkActReply> ActAsync(BenchmarkActRequest request, CancellationToken cancellationToken)
    {
        switch (request.Action?.Trim().ToLowerInvariant())
        {
            case "run":
            {
                BenchmarkPhase phase;
                switch (request.Pass?.Trim().ToLowerInvariant())
                {
                    case "before": phase = BenchmarkPhase.Before; break;
                    case "after": phase = BenchmarkPhase.After; break;
                    default: return Reply(BenchmarkOutcomes.InvalidArgument, "Pass must be before or after.");
                }
                Task<BenchmarkPassStart> start;
                lock (Core.Workflow.RunGate.StartLock)
                {
                    if (bench.BlockFor(phase, request.Restart) is { } block)
                    {
                        if (!Busy) bench.RestoreTests();
                        return Reply(BenchmarkOutcomes.Blocked, block.Reason, block.Setting);
                    }
                    start = bench.BeginPassAsync(phase, request.Restart);
                }
                _ = start.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
                // A pass runs for minutes and a restart pass waits for Windows: answer once it started, or with the refusal it gave at once.
                if (await Task.WhenAny(start, Task.Delay(StartWait, CancellationToken.None)).ConfigureAwait(false) == start && start.IsCompletedSuccessfully
                    && start.Result is { Started: false } refused)
                {
                    if (!Busy) bench.RestoreTests();
                    return refused.Restart is { Success: false } restart
                        ? Reply(BenchmarkOutcomes.RestartRefused, restart.Message, refused.Blocked?.Setting)
                        : Reply(BenchmarkOutcomes.Blocked, refused.Blocked?.Reason, refused.Blocked?.Setting);
                }
                return Reply(request.Restart ? BenchmarkOutcomes.RestartRequested : BenchmarkOutcomes.Started);
            }
            case "stop":
                if (!Busy)
                    return Reply(BenchmarkOutcomes.NotRunning);
                bench.Stop();
                return Reply(BenchmarkOutcomes.Stopping);
            case "clear":
                if (Busy)
                    return Reply(BenchmarkOutcomes.Busy);
                if (bench.Before is null && bench.After is null)
                    return Reply(BenchmarkOutcomes.NothingToClear);
                bench.Clear();
                return Reply(BenchmarkOutcomes.Cleared);
            case "set_tests":
            {
                if (Busy)
                    return Reply(BenchmarkOutcomes.Busy);
                await bench.EnsureEnvironmentKnownAsync(EnvironmentWait).ConfigureAwait(false);
                var choices = bench.TestChoices();
                var wanted = new List<BenchmarkKind>();
                foreach (var name in request.Enabled ?? [])
                {
                    var choice = choices.FirstOrDefault(c => string.Equals(c.Id, name?.Trim(), StringComparison.OrdinalIgnoreCase));
                    if (choice is null || !Enum.TryParse<BenchmarkKind>(choice.Id, out var kind))
                        return Reply(BenchmarkOutcomes.InvalidArgument, $"'{name}' is not a benchmark test.");
                    if (!choice.Available)
                        return Reply(BenchmarkOutcomes.InvalidArgument, $"'{choice.Id}' can't run on this PC: {choice.Reason}");
                    wanted.Add(kind);
                }
                // For the next pass only: the list saved on this PC (Customize tests) comes back once that pass ends.
                return Reply(bench.UseTestsForNextPass(wanted)
                    ? BenchmarkOutcomes.TestsSet : BenchmarkOutcomes.Busy);
            }
            case "set_runs":
                if (request.Runs is not (1 or 3 or 5))
                    return Reply(BenchmarkOutcomes.InvalidArgument, "Runs must be 1, 3 or 5.");
                if (Busy)
                    return Reply(BenchmarkOutcomes.Busy);
                return Reply(bench.UpdateSettings(s => s with { Runs = request.Runs.Value }) ? BenchmarkOutcomes.RunsSet : BenchmarkOutcomes.Busy);
            case "upload":
            {
                if (Busy)
                    return Reply(BenchmarkOutcomes.Busy);
                if (bench.Before is null)
                    return Reply(BenchmarkOutcomes.NoResults, "No benchmark pass has run on this PC yet.");
                if (uploader is not { CanUpload: true })
                    return Reply(BenchmarkOutcomes.UploadNotSetUp, "Uploading needs the shop API key and relay URL on RPCD's QA & branding page.");
                var seq = uploader.Seq;
                var upload = uploader.UploadAsync();
                _ = upload.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
                await Task.WhenAny(upload, Task.Delay(UploadWait, CancellationToken.None)).ConfigureAwait(false);
                if (uploader.Seq == seq || uploader.Uploading)
                    return Reply(BenchmarkOutcomes.Busy, "RPCD is still uploading. Read the benchmark state in a minute.");
                if (uploader.NotEnrolled)
                    return Reply(BenchmarkOutcomes.UploadNotSetUp, uploader.Message);
                return Reply(uploader.Failed ? BenchmarkOutcomes.UploadFailed : BenchmarkOutcomes.Uploaded, uploader.CompareUrl ?? uploader.Message);
            }
            default:
                return Reply(BenchmarkOutcomes.InvalidArgument, "Action must be run, stop, clear, set_tests, set_runs or upload.");
        }
    }
}
