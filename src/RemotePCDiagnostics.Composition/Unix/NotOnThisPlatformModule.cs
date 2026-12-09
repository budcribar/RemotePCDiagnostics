using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Unix;

/// <summary>
/// Stands in for a check this OS doesn't run (yet): it keeps the check's name and id, says it isn't available, and reads nothing. The
/// Windows check would otherwise call Windows tools that aren't here and show a failure.
/// </summary>
public sealed class NotOnThisPlatformModule(string name, Guid id, string displayName, string reason) : AreaModuleBase(null)
{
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
