namespace RemotePCDiagnostics.Core;

/// <summary>How long each test in the stress suite runs.</summary>
public enum StressSuiteMode { Short, Extended }

/// <summary>State of one test in the stress suite.</summary>
public enum StressSuiteStepState { Pending, Running, Passed, Problem, Skipped, NotRun }

public sealed record StressSuiteStep(string ModuleName, string DisplayName, StressSuiteStepState State, string? Message = null);

/// <summary>Progress of a stress suite run. <see cref="Index"/> is 1-based; 0 while the quick checks run.</summary>
public sealed record StressSuiteProgress(StressSuiteMode Mode, int Index, int Total, string? CurrentDisplayName,
    IReadOnlyList<StressSuiteStep> Steps, bool Finished, string? Message)
{
    /// <summary>User-facing line such as "Stress test 2 of 5: Memory".</summary>
    public string Headline => Finished ? Message ?? "Stress tests finished"
        : Index == 0 ? "Running quick checks…" : $"Stress test {Index} of {Total}: {CurrentDisplayName}";
}

public enum StressSuiteOutcome { Completed, StoppedOnProblem, Cancelled }

public sealed record StressSuiteResult(StressSuiteMode Mode, StressSuiteOutcome Outcome, IReadOnlyList<StressSuiteStep> Steps, string Message) : IRunEnd
{
    [System.Text.Json.Serialization.JsonIgnore] public RunEnd RunEnd => Outcome == StressSuiteOutcome.Cancelled ? RunEnd.Cancelled : RunEnd.Finished;
}

/// <summary>A stress-test module that the sequential stress suite can drive.</summary>
public interface IStressSuiteModule : IDiagnosticModule
{
    TimeSpan Duration { get; set; }
    /// <summary>Asks a running test to stop.</summary>
    void Stop();
    /// <summary>Gives back whatever the last run still holds (worker threads, helper process, temp file, device). The test runner calls this
    /// after every run however it ended, including when it hung and was skipped. Safe to call more than once; never throws.</summary>
    Task CleanupAsync() => Task.CompletedTask;
    /// <summary>Short name shown in suite progress ("CPU", "Memory", …).</summary>
    string SuiteName => DisplayName;
    /// <summary>Captures settings the suite changes, so they can be restored afterwards.</summary>
    object SaveSuiteSettings() => Duration;
    void RestoreSuiteSettings(object saved) => Duration = (TimeSpan)saved;
    /// <summary>Applies the suite's per-test length (and mode) for a run.</summary>
    void ApplySuiteMode(StressSuiteMode mode) => Duration = StressSuiteDurations.PerTest(mode);
    /// <summary>Called only by batch suite runs (never by "Run this test"): resets single-device / external-drive overrides to batch defaults.</summary>
    void PrepareBatchSuiteRun() { }
    /// <summary>True when a finished result means "this PC doesn't have that hardware" (skip, not a failure).</summary>
    bool IsUnavailableResult(DiagnosticResult result) => result.Report() is Stress.IStressReport { IsUnavailable: true };
    /// <summary>True when a result means the test stopped because the PC got too hot.</summary>
    bool IsOverheatedResult(DiagnosticResult result) => result.Report() is Stress.IStressReport { IsOverheated: true };
    /// <summary>True when the test couldn't run or finish for a reason that is not a hardware problem (too little free memory,
    /// helper couldn't start, the test itself crashed). The suite skips it with the reason and carries on.</summary>
    bool IsCouldNotRunResult(DiagnosticResult result) => result.Report() is Stress.IStressReport { IsCouldNotRun: true } or Exception;
    /// <summary>True when a result means the user stopped the test before it finished.</summary>
    bool IsStoppedByUserResult(DiagnosticResult result) => result.Cancelled || result.Report() is Stress.IStressReport { IsStoppedByUser: true };
}

/// <summary>An on-demand test that is not part of the stress suite but still runs for the Stress tests page's Short/Extended length
/// (the NPU and cooling tests): the page applies the chosen length before each run, whether the test runs on its own or after the suite.</summary>
public interface IStressLengthFollower
{
    void ApplyStressMode(StressSuiteMode mode);
    /// <summary>About how long a run of the given length takes, when that differs from the suite's ~1 / ~5 minutes (the cooling test's
    /// fixed load and cool-down come on top of its low-load watch). Null: the suite's per-test length.</summary>
    TimeSpan? ApproxLength(StressSuiteMode mode) => null;
}

/// <summary>How long each stress test runs in a suite of the given mode.</summary>
public static class StressSuiteDurations
{
    public static TimeSpan PerTest(StressSuiteMode mode) =>
        mode == StressSuiteMode.Extended ? TimeSpan.FromMinutes(5) : TimeSpan.FromMinutes(1);
}
