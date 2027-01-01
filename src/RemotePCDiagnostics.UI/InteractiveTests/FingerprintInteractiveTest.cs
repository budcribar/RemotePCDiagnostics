using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Localization;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

public sealed class FingerprintInteractiveTest(InteractiveTestContext page) : InteractiveTest(page)
{
    public override string Id => "fingerprint";
    public override string Slug => ModuleSlugs.FingerprintReader;
    public override string Icon => "sec";
    public override Type Pane => typeof(FingerprintPane);
    public override bool Visible => Diagnostics.Catalog.StateOf(ModuleIds.FingerprintReader) == ModuleState.Available;
    public override bool RunsLast => true;

    public FingerprintReaderReport? Report => Result.Payload as FingerprintReaderReport;
    public bool CouldNotRun => Report?.RunEnd == RunEnd.CouldNotRun;

    /// <summary>A reader that couldn't be tested (in use, turned off by policy, service off) is "Not run"; no reader at all is "Not applicable".</summary>
    public override InteractiveTestStatus Status => FromResultUnless(CouldNotRun,
        Report?.Outcome == FingerprintOutcome.Blocked ? CoreText.L("Status.NotRun") : L("Interactive.Status.NotApplicable"), L("Interactive.Fingerprint.SummaryDefault"));

    public override void Attach() => Diagnostics.Catalog.Changed += OnCatalogChanged; // the reader was found: the test is listed
    private void OnCatalogChanged(object? sender, EventArgs e) => _ = Page.RenderAsync();
    public override void Cancel() => Page.Module<OnDemandModuleBase>(Slug)?.Cancel();
    public override void Dispose() => Diagnostics.Catalog.Changed -= OnCatalogChanged;
}
