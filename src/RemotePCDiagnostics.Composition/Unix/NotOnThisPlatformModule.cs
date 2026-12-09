using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Unix;

/// <summary>
/// Stands in for a check this OS doesn't run (yet): it keeps the check's name and id, reads nothing, and is hidden the way a check for
/// hardware the PC doesn't have is (<see cref="IHardwareGatedModule"/>, never present): it isn't on the Checks page, in list_checks, in
/// Quick checks or a profile. An MCP call that names it gets unknown_check with <see cref="Reason"/> (<see cref="Commands.HiddenChecks"/>), so the AI
/// learns why instead of guessing. The Windows check would otherwise call Windows tools that aren't here.
/// </summary>
public sealed class NotOnThisPlatformModule(string name, Guid id, string displayName, string reason) : AreaModuleBase(null), IHardwareGatedModule
{
    public bool IsPresent => false;

    public Task<bool> DetectPresenceAsync(CancellationToken ct = default) => Task.FromResult(false);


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
