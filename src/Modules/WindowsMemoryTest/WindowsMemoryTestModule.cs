using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Modules.WindowsMemoryTest;

/// <summary>
/// Standalone Windows-only on-demand module on the Stress tests page for Windows Memory Diagnostic (pre-boot full-RAM test).
/// Schedules the boot test through the Agent (with optional clean restart + automatic RPCD resume),
/// reads <c>Microsoft-Windows-MemoryDiagnostics-Results</c> from the Event Log after sign-in,
/// and surfaces pass/fail results as its own diagnostic module.
/// Hidden when Windows has no boot memory test (<see cref="BootMemoryTestFiles"/>), as on Arm PCs.
/// </summary>
public sealed class WindowsMemoryTestModule(
    OfflineMemoryDiagnostic? offline = null,
    IWindowsMemoryDiagnosticLauncher? windowsDiagnostic = null,
    ILogger? log = null,
    bool present = true) : IHardwareGatedModule, IOfflineMemoryHost
{
    public const string ModuleName = ModuleSlugs.WindowsMemoryTest;

    public string Name => ModuleName;
    public Guid Id => ModuleIds.WindowsMemoryTest;
    public string DisplayName => "Windows memory test";
    public string? Description => "Schedules Windows Memory Diagnostic to test all RAM before Windows boots, then reports the result after restart.";

    public event EventHandler<DiagnosticResult>? Updated;

    /// <summary>Known from the start (a file check), so a restart's result page can open right away.</summary>
    public bool IsPresent => present;
    public Task<bool> DetectPresenceAsync(CancellationToken ct = default) => Task.FromResult(present);
    public string? NotPresentReason => present ? null : "Windows on this PC doesn't include the boot memory test (Windows on Arm leaves it out).";

    public OfflineMemoryDiagnostic? Offline => offline;
    public bool CanLaunchWindowsDiagnostic => windowsDiagnostic is not null;
    public bool LaunchWindowsDiagnostic() => windowsDiagnostic?.Launch() ?? false;

    public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default)
    {
        if (offline is null && windowsDiagnostic is null)
            return Task.FromResult(ModuleAvailability.Unavailable("Windows Memory Diagnostic is only available on Windows."));
        return Task.FromResult(ModuleAvailability.Available);
    }

    public async Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress = null, CancellationToken ct = default)
    {
        if (offline is null)
        {
            var r = MakeResult(
                DiagnosticStatus.Warning,
                windowsDiagnostic is not null
                    ? "Open Windows Memory Diagnostic below to schedule a pre-boot RAM test."
                    : "Windows Memory Diagnostic is unavailable on this PC.");
            Updated?.Invoke(this, r);
            return r;
        }

        try
        {
            var state = await offline.RefreshAsync(ct).ConfigureAwait(false);
            var result = ToResult(state);
            Updated?.Invoke(this, result);
            return result;
        }
        catch (OperationCanceledException)
        {
            return MakeResult(DiagnosticStatus.Warning, "Cancelled.");
        }
        catch (Exception ex)
        {
            log.Warn($"Windows memory test refresh failed: {ex.Message}");
            return MakeResult(DiagnosticStatus.Error, ex.Message);
        }
    }

    public DiagnosticResult ToResult(OfflineMemoryState s)
    {
        if (s.LastResult is { } lr)
        {
            var status = lr.Outcome == OfflineMemoryOutcome.NoErrors ? DiagnosticStatus.Ok : DiagnosticStatus.Error;
            return MakeResult(status, $"{lr.Headline} ({lr.TimeUtc.ToLocalTime():g})");
        }

        return s.Phase switch
        {
            OfflineMemoryPhase.Scheduled or OfflineMemoryPhase.Restarting or OfflineMemoryPhase.WaitingForResult =>
                MakeResult(DiagnosticStatus.Warning, s.Message ?? "Windows Memory Diagnostic is scheduled and waiting for results."),
            OfflineMemoryPhase.NotRun =>
                MakeResult(DiagnosticStatus.Warning, "The scheduled Windows Memory Diagnostic did not produce a result."),
            OfflineMemoryPhase.NeedsAgent =>
                MakeResult(DiagnosticStatus.Warning, "Needs the Agent to schedule the boot memory test automatically."),
            OfflineMemoryPhase.Unavailable =>
                MakeResult(DiagnosticStatus.Warning, s.Error ?? "Windows Memory Diagnostic is unavailable on this PC."),
            _ => MakeResult(DiagnosticStatus.Warning, "No Windows Memory Diagnostic result recorded yet. Schedule a boot test below."),
        };
    }

    private DiagnosticResult MakeResult(DiagnosticStatus status, string message) =>
        new(Name, status, message, DateTimeOffset.UtcNow);
}
