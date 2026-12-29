using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.GpuMemory;
using RemotePCDiagnostics.Core.Storage;

namespace RemotePCDiagnostics.Commands;

/// <summary>The app's side of <see cref="IStressCommands"/>: the Stress tests page's ticks, length, Run selected and Cancel, plus DriveSelfTest and GpuMemory.</summary>
public sealed class StressCommands(DiagnosticsService diagnostics, ResultStore store, ChecksScreenState screen, Func<string?>? busyReason = null) : IStressCommands
{
    private const int MaxDisk = 63;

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

        // Run exactly those tests at that length, this time only: the PC's ticks and stress length (its shop preset) stay as they are.
        var order = modules.Where(m => wanted.Contains(m.Name)).ToList();
        var steps = order.Where(m => !ChecksScreenState.IsSeparateStep(m)).Concat(order.Where(ChecksScreenState.IsSeparateStep)).Select(m => m.Name).ToList();
        lock (Core.Workflow.RunGate.StartLock)
        {
            if (!Running && busyReason?.Invoke() is { } why)
                return Done(StressOutcomes.Busy, [], json: State(), message: why);
            if (screen.TryStartGroup(CheckGroup.Stress, out var run, only: wanted, mode: request.Extended ? StressSuiteMode.Extended : StressSuiteMode.Short))
            {
                _ = run.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
                return Done(StressOutcomes.StressStarted, steps, json: State());
            }
        }
        return Done(StressOutcomes.Running, [], json: State(), message: "A run started first; nothing was started.");
    }

    public Task<StressStopReply> StopAsync(StressStopRequest request, CancellationToken cancellationToken)
    {
        if (!Running)
            return Task.FromResult(new StressStopReply(StressOutcomes.NotRunning));
        screen.Stop();
        return Task.FromResult(new StressStopReply(StressOutcomes.Stopping));
    }

    public async Task<DriveSelfTestReply> DriveSelfTestAsync(DriveSelfTestRequest request, CancellationToken cancellationToken)
    {
        var mode = request.Mode?.Trim();
        if (!string.Equals(mode, "short", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(mode, "extended", StringComparison.OrdinalIgnoreCase))
            return new DriveSelfTestReply(StressOutcomes.InvalidArgument, Message: "mode is short or extended.");
        if (request.Disks is { } disks && (disks.Count == 0 || disks.Any(d => d is < 0 or > MaxDisk)))
            return new DriveSelfTestReply(StressOutcomes.InvalidArgument, Message: "disks lists disk numbers from 0 to 63; leave it out for every drive.");

        var mod = diagnostics.Modules.OfType<DriveSelfTestModule>().FirstOrDefault();
        if (mod is null)
            return new DriveSelfTestReply(StressOutcomes.Unavailable, Message: "Drive self-test is not available on this PC.");
        if (diagnostics.IsRunning(mod.Name))
            return new DriveSelfTestReply(StressOutcomes.Running, RunIdOf(mod.Name), "Drive self-test is already running.");
        if (!screen.CanRunSingle(mod))
            return new DriveSelfTestReply(StressOutcomes.Busy, Message: "A run or a stress test is going; nothing was started.");

        var wanted = request.Disks is null ? null : request.Disks.ToHashSet();
        if (wanted is not null)
        {
            var drives = await mod.PreviewAsync(cancellationToken).ConfigureAwait(false);
            // Without the Agent (or when drives could not be read) Run reports why (Skipped with "Needs the Agent").
            if (drives.Count > 0)
            {
                var missing = wanted.Where(d => drives.All(x => x.Disk != d)).OrderBy(d => d).ToList();
                var unsupported = drives.Where(d => wanted.Contains(d.Disk) && !d.Supported).ToList();
                if (missing.Count > 0 || unsupported.Count > 0)
                {
                    var why = missing.Select(d => $"Disk {d} is not on this PC.")
                        .Concat(unsupported.Select(d => $"Disk {d.Disk} can't run a self-test: {d.Unsupported ?? "not supported"}."));
                    return new DriveSelfTestReply(StressOutcomes.DiskNotSupported, Message: string.Join(" ", why));
                }
            }
            if (diagnostics.IsRunning(mod.Name))
                return new DriveSelfTestReply(StressOutcomes.Running, RunIdOf(mod.Name), "Drive self-test is already running.");
            if (!screen.CanRunSingle(mod))
                return new DriveSelfTestReply(StressOutcomes.Busy, Message: "A run or a stress test is going; nothing was started.");
        }

        Task task;
        lock (Core.Workflow.RunGate.StartLock)
        {
            // Another request may have started it meanwhile: its mode and disks must stay.
            if (diagnostics.IsRunning(mod.Name))
                return new DriveSelfTestReply(StressOutcomes.Running, RunIdOf(mod.Name), "Drive self-test is already running.");
            if (!screen.CanRunSingle(mod))
                return new DriveSelfTestReply(StressOutcomes.Busy, Message: "A run or a stress test is going; nothing was started.");
            mod.Mode = string.Equals(mode, "extended", StringComparison.OrdinalIgnoreCase) ? SelfTestKind.Extended : SelfTestKind.Short;
            mod.Disks = wanted;
            task = screen.RunSingleAsync(mod);
        }
        _ = task.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
        return new DriveSelfTestReply(StressOutcomes.Started, RunIdOf(mod.Name) ?? store.Get(mod.Name).RunId);
    }

    public Task<GpuMemoryReply> GpuMemoryAsync(GpuMemoryRequest request, CancellationToken cancellationToken)
    {
        var mode = request.Mode?.Trim();
        if (!string.Equals(mode, "quick", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(mode, "extended", StringComparison.OrdinalIgnoreCase))
            return Task.FromResult(new GpuMemoryReply(StressOutcomes.InvalidArgument, Message: "mode is quick or extended."));

        var mod = diagnostics.Modules.OfType<GpuMemoryModule>().FirstOrDefault();
        if (mod is null)
            return Task.FromResult(new GpuMemoryReply(StressOutcomes.Unavailable, Message: "Graphics memory test is not available on this PC."));
        Task task;
        lock (Core.Workflow.RunGate.StartLock)
        {
            if (diagnostics.IsRunning(mod.Name))
                return Task.FromResult(new GpuMemoryReply(StressOutcomes.Running, RunIdOf(mod.Name), "Graphics memory test is already running."));
            if (!screen.CanRunSingle(mod))
                return Task.FromResult(new GpuMemoryReply(StressOutcomes.Busy, Message: "A run or a stress test is going; nothing was started."));

            mod.Mode = string.Equals(mode, "extended", StringComparison.OrdinalIgnoreCase) ? GpuMemoryMode.Extended : GpuMemoryMode.Quick;
            task = screen.RunSingleAsync(mod, followPageLength: false); // the request named the mode: don't let the page's length replace it
        }
        _ = task.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
        return Task.FromResult(new GpuMemoryReply(StressOutcomes.Started, RunIdOf(mod.Name) ?? store.Get(mod.Name).RunId));
    }

    private Guid? RunIdOf(string name) =>
        diagnostics.RunningModules.FirstOrDefault(run => string.Equals(run.ModuleName, name, StringComparison.OrdinalIgnoreCase)).RunId;

    private static Task<StressRunReply> Done(string outcome, IReadOnlyList<string> started, IReadOnlyList<string>? unknown = null, string? json = null,
        string? message = null) => Task.FromResult(new StressRunReply(outcome, started, unknown, json, message));
}
