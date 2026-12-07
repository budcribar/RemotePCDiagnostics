using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Commands;

/// <summary>The app's side of <see cref="IStressCommands"/>: the Stress tests page's ticks, length, Run selected and Cancel.</summary>
public sealed class StressCommands(DiagnosticsService diagnostics, ResultStore store, ChecksScreenState screen) : IStressCommands
{
    private string State() => StressExport.Snapshot(screen, diagnostics, store);

    private bool Running => screen.IsBusy || diagnostics.IsAnyStressRunning;

    public Task<StressStateReply> StateAsync(StressStateRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(new StressStateReply(State()));

    public Task<StressRunReply> RunAsync(StressRunRequest request, CancellationToken cancellationToken)
    {
        if (Running)
            return Done(StressOutcomes.Running, [], json: State(), message: "A run is already going; nothing was started.");
        var modules = screen.Modules(CheckGroup.Stress);
        var byName = modules.ToDictionary(m => m.Name, StringComparer.OrdinalIgnoreCase);
        var asked = (request.Tests ?? []).Select(t => t?.Trim() ?? "").ToList();
        var unknown = asked.Where(t => !byName.ContainsKey(t)).ToList();
        if (unknown.Count > 0)
            return Done(StressOutcomes.UnknownTest, [], unknown, message: "These are not stress tests on this PC; nothing was started.");
        var wanted = asked.Select(t => byName[t].Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (wanted.Count == 0)
            return Done(StressOutcomes.NothingToRun, [], message: "No stress test to run.");

        // Tick exactly those tests and pick the length, as the person would (both are saved with their preferences), then Run selected.
        screen.Mode = request.Extended ? StressSuiteMode.Extended : StressSuiteMode.Short;
        screen.SelectAll(CheckGroup.Stress, false);
        foreach (var name in wanted) screen.SetSelected(name, true);
        var order = modules.Where(m => wanted.Contains(m.Name)).ToList();
        var steps = order.Where(m => !ChecksScreenState.IsSeparateStep(m)).Concat(order.Where(ChecksScreenState.IsSeparateStep)).Select(m => m.Name).ToList();
        var run = screen.RunGroupAsync(CheckGroup.Stress);
        _ = run.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
        // RunGroupAsync marks the group running before its first await.
        if (screen.RunningGroup == CheckGroup.Stress || run.IsCompletedSuccessfully)
            return Done(StressOutcomes.StressStarted, steps, json: State());
        return Done(StressOutcomes.Running, [], json: State(), message: "A run started first; nothing was started.");
    }

    public Task<StressStopReply> StopAsync(StressStopRequest request, CancellationToken cancellationToken)
    {
        if (!Running)
            return Task.FromResult(new StressStopReply(StressOutcomes.NotRunning));
        screen.Stop();
        return Task.FromResult(new StressStopReply(StressOutcomes.Stopping));
    }

    private static Task<StressRunReply> Done(string outcome, IReadOnlyList<string> started, IReadOnlyList<string>? unknown = null, string? json = null,
        string? message = null) => Task.FromResult(new StressRunReply(outcome, started, unknown, json, message));
}
