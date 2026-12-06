using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Core.Simulation;

/// <summary>
/// Stands in for a check a simulated PC can't answer from its recording (docs/simulation.md): it says so ("doesn't apply") and reads
/// nothing from the computer that runs the simulation. The file scans (large files, duplicate files) would otherwise list the
/// server's own files, or fail where it has no C:\ (Linux). Registered by <see cref="SimulationSetup"/> under the check's name; the
/// check's plugin takes it before its real module.
/// </summary>
public sealed class NotSimulatedModule(string name, Guid id, string displayName, string reason) : AreaModuleBase(null)
{
    public const string FileScanReason = "Not simulated on this PC: the recording has no scan of its files, and nothing is read from this computer's disk.";

    public override string Name => name;
    public override Guid Id => id;
    public override string DisplayName => displayName;
    protected override string FailedMessage => reason;
    public string Reason => reason;

    public override Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(ModuleAvailability.Unavailable(reason));

    protected override Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct) =>
        Task.FromResult(new AreaReport([], reason, DiagnosticStatus.Ok));
}
