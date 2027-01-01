using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Modules.WindowsMemoryTest;

/// <summary>
/// Standalone Windows-only on-demand module on the Stress tests page for Windows Memory Diagnostic (pre-boot full-RAM test).
/// Schedules the boot test through the Agent (with optional clean restart + automatic RPCD resume),
/// reads <c>Microsoft-Windows-MemoryDiagnostics-Results</c> from the Event Log after sign-in,
/// and surfaces pass/fail results as its own diagnostic module.
/// Hidden when Windows has no boot memory test (<see cref="BootMemoryTestFiles"/>), as on Arm PCs, and while no Agent is running:
/// scheduling the test needs administrator rights, which only the Agent has.
/// </summary>
public sealed class WindowsMemoryTestModule(
    OfflineMemoryDiagnostic? offline = null,
    ILogger? log = null,
    bool present = true,
    Func<bool>? agentReady = null) : IHardwareGatedModule, IOfflineMemoryHost
{
    public const string ModuleName = ModuleSlugs.WindowsMemoryTest;

    public string Name => ModuleName;
    public Guid Id => ModuleIds.WindowsMemoryTest;
    public string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Windows memory test");
    public string? Description => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.WinMemTest.Description");

    public event EventHandler<DiagnosticResult>? Updated;

    /// <summary>Known from the start (a file check), so a restart's result page can open right away.</summary>
    public bool IsPresent => present && agentReady?.Invoke() != false;
    public Task<bool> DetectPresenceAsync(CancellationToken ct = default) => Task.FromResult(IsPresent);
    public string? NotPresentReason => !present ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.WinMemTest.NotIncludedArm")
        : IsPresent ? null : "it needs the Agent, which isn't running on this PC.";

    public OfflineMemoryDiagnostic? Offline => offline;

    public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default)
    {
        if (offline is null)
            return Task.FromResult(ModuleAvailability.Unavailable(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.WinMemTest.WindowsOnly")));
        return Task.FromResult(ModuleAvailability.Available);
    }

    public async Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress = null, CancellationToken ct = default)
    {
        if (offline is null)
        {
            var r = MakeResult(
                DiagnosticStatus.Warning,
                global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.WinMemTest.Unavailable"));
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
                MakeResult(DiagnosticStatus.Warning, s.Message ?? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.WinMemTest.ScheduledWaiting")),
            OfflineMemoryPhase.NotRun =>
                MakeResult(DiagnosticStatus.Warning, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.WinMemTest.NoResultProduced")),
            OfflineMemoryPhase.NeedsAgent =>
                MakeResult(DiagnosticStatus.Warning, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.WinMemTest.NeedsAgent")),
            OfflineMemoryPhase.Unavailable =>
                MakeResult(DiagnosticStatus.Warning, s.Error ?? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.WinMemTest.Unavailable")),
            _ => MakeResult(DiagnosticStatus.Warning, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.WinMemTest.NoneRecordedYet")),
        };
    }

    private DiagnosticResult MakeResult(DiagnosticStatus status, string message) =>
        new(Name, status, message, DateTimeOffset.UtcNow);
}
