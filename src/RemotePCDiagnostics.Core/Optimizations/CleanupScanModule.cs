using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Core.Optimizations;

/// <summary>
/// One of the two scans that suggest a clean-up: <see cref="MemoryScanModule"/> and <see cref="StorageScanModule"/>. A suggestion is an
/// offer, not a fault, so the test passes with suggestions; the Service workflow lists them as fixes.
/// </summary>
/// <param name="memory">Resolved on the first run: the suggestions service is built from other modules.</param>
public abstract class CleanupScanModule(Func<MemorySuggestionService?> memory, ILogger? log) : AreaModuleBase(log), IHasAreaPanels
{
    protected MemorySuggestionService? Service => memory();
    public abstract AreaPanels Panels { get; }
    /// <summary>What the last scan of this app session suggests; empty until it ran.</summary>
    public abstract IReadOnlyList<MemorySuggestion> Suggestions { get; }
    /// <summary>The scan ran in this app session. A result restored from an earlier one has no suggestions to offer.</summary>
    public abstract bool Scanned { get; }
    protected override string FailedMessage => Localization.CoreText.L("Checks.CleanupScanFailed");
    protected abstract Task<string?> ScanAsync(MemorySuggestionService service, IProgress<string>? progress, CancellationToken ct);
    protected abstract string Message(int count);

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        if (Service is not { } service) return AreaReport.Failed(FailedMessage);
        var error = await ScanAsync(service, progress, ct).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        if (error is not null || !Scanned) return AreaReport.Failed(error ?? FailedMessage);
        var found = Suggestions;
        var message = Message(found.Count);
        var rows = found.Select(s => new AreaRow(AreaLevel.Neutral, [s.Title, s.SavingBytes is > 0 and var b ? MemoryText.Size(b) : s.SavingText ?? ""], Key: s.Id, Detail: s.Why)).ToList();
        return new AreaReport([new AreaCard("suggestions", DisplayName, AreaLevel.Ok, message, "", ["", ""], rows, PreserveRowOrder: true)], message, DiagnosticStatus.Ok);
    }
}

/// <summary>Apps, startup items and settings that use memory, and what can be done about them.</summary>
public sealed class MemoryScanModule(Func<MemorySuggestionService?> memory, ILogger? log = null) : CleanupScanModule(memory, log)
{
    public override Guid Id => ModuleIds.MemoryScan;
    public override string Name => ModuleSlugs.MemoryScan;
    public override string DisplayName => Localization.CoreText.ModuleName(Name, "Memory & startup apps");
    public override AreaPanels Panels => AreaPanels.MemorySuggestions;
    public override IReadOnlyList<MemorySuggestion> Suggestions => Service?.Suggestions ?? [];
    public override bool Scanned => Service?.Snapshot is not null;
    protected override string Message(int count) => count == 0 ? Localization.CoreText.L("Workflow.NoMemoryIssues") : Localization.CoreText.L("Workflow.MemorySuggestions", count);

    protected override async Task<string?> ScanAsync(MemorySuggestionService service, IProgress<string>? progress, CancellationToken ct)
    {
        await service.ScanAsync(ct, progress).ConfigureAwait(false);
        return service.ScanError;
    }
}

/// <summary>Caches, temporary files and leftovers that can be deleted, measured per category.</summary>
public sealed class StorageScanModule(Func<MemorySuggestionService?> memory, ILogger? log = null) : CleanupScanModule(memory, log)
{
    public override Guid Id => ModuleIds.StorageScan;
    public override string Name => ModuleSlugs.StorageScan;
    public override string DisplayName => Localization.CoreText.ModuleName(Name, "Caches & leftovers");
    public override AreaPanels Panels => AreaPanels.StorageCleanup;
    public override IReadOnlyList<MemorySuggestion> Suggestions => Service?.StorageSuggestions ?? [];
    public override bool Scanned => Service?.StorageScanned == true;
    protected override string Message(int count) => count == 0 ? Localization.CoreText.L("Workflow.NothingToClean") : Localization.CoreText.L("Workflow.CleanupItems", count);

    protected override async Task<string?> ScanAsync(MemorySuggestionService service, IProgress<string>? progress, CancellationToken ct)
    {
        await service.ScanStorageAsync(refresh: true, ct, progress).ConfigureAwait(false);
        return service.StorageError;
    }
}
