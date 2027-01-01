using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.TestPlan;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

public sealed class DisplayInteractiveTest(InteractiveTestContext page) : BenchInteractiveTest(page)
{
    public override string Id => "display";
    public override string Slug => ModuleSlugs.DisplayTest;
    public override Type Pane => typeof(DisplayPane);
    public override string Name => TestNames.ForTestId(TestCatalog.DisplayTest, Diagnostics.Catalog);
    public override bool Running => false; // the colors cover the screen, so the list needn't make room

    public override InteractiveTestStatus Status
    {
        get
        {
            var saved = Saved;
            return FromOutcome(saved.DisplayOutcome, saved.DisplayNotes
                ?? (saved.SolidColorsInspected > 0 ? L("Interactive.Display.SummaryStats", saved.SolidColorsInspected, saved.MaxTouchPoints) : L("Interactive.Display.SummaryDefault")));
        }
    }
}
