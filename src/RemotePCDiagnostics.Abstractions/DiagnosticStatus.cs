namespace RemotePCDiagnostics.Core;

public enum DiagnosticStatus { NotRun, Running, Ok, Warning, Error }

/// <summary>Snapshot of a module's latest result.</summary>
public record DiagnosticResult(
    string ModuleName,
    DiagnosticStatus Status,
    string Message,
    DateTimeOffset Timestamp,
    object? Payload = null)
{
    public Guid? RunId { get; init; }

    /// <summary>
    /// The run was cancelled or stopped by the user: not a problem. Set where the cancel happens, so nothing has to recognise it from the
    /// (possibly translated) message.
    /// </summary>
    public bool Cancelled { get; init; }

    /// <summary>
    /// Waiting for the user to finish or answer an interactive test (not a finished verdict). Shown on the interactive page,
    /// never written to History or the event log.
    /// </summary>
    public bool AwaitingUser { get; init; }

    /// <summary>The hardware instance this result is for (<see cref="ModuleInstance.Key"/>), or null for the module as a whole.</summary>
    public string? InstanceKey { get; init; }
    /// <summary>The instance's label at run time ("Samsung 990 Pro 2 TB, Disk 1").</summary>
    public string? InstanceLabel { get; init; }

    public static DiagnosticResult NotRun(string module) =>
        new(module, DiagnosticStatus.NotRun, "Not run", DateTimeOffset.Now);
}

/// <summary>Strongly typed result wrapper.</summary>
public sealed record DiagnosticResult<T>(
    string ModuleName, DiagnosticStatus Status, string Message, DateTimeOffset Timestamp, T? Data)
    : DiagnosticResult(ModuleName, Status, Message, Timestamp, Data);

/// <summary>How a run ended when its status alone doesn't say: stopped by the user (not a problem), or couldn't run on this PC.</summary>
public enum RunEnd { Finished, Cancelled, CouldNotRun }

/// <summary>
/// A payload that knows how its run ended (a stress test's own outcome, <see cref="CouldNotRun"/>). The event log, History and the Checks
/// screen read this instead of looking for a property named Outcome.
/// </summary>
public interface IRunEnd
{
    RunEnd RunEnd { get; }
}

public record ModuleAvailability(bool IsAvailable, string? Reason = null)
{
    public static ModuleAvailability Available { get; } = new(true);
    public static ModuleAvailability Unavailable(string reason) => new(false, reason);
}

/// <summary>The one place that decides "cancelled, not a problem": the flag set where the run was cancelled.</summary>
public static class Cancellation
{
    public static bool IsCancelled(DiagnosticResult r) => r.Cancelled;
}
