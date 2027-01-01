using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.TestPlan;
using RemotePCDiagnostics.UI.Shared;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>The keyboard and display tests share the bench service, which keeps both outcomes; their card starts them and reports the outcome.</summary>
public abstract class BenchInteractiveTest(InteractiveTestContext page) : InteractiveTest(page)
{
    /// <summary>The saved outcomes of both tests.</summary>
    protected PhysicalBenchQaSnapshot Saved => PhysicalBenchQaSnapshot.FromResults(Store) ?? new PhysicalBenchQaSnapshot();

    public override void TakeUpSaved()
    {
        var saved = Saved;
        if (saved.KeyboardOutcome != PhysicalCheckOutcome.NotRun || saved.DisplayOutcome != PhysicalCheckOutcome.NotRun)
            Page.PhysicalQa.HydrateIfNotRun(saved);
    }

    public override Task RunInBatchAsync(CancellationToken ct) => Diagnostics.RunAsync(Slug, ct: ct);

    /// <summary>The test got its Pass or Fail (the keyboard also passes by itself once every key was pressed).</summary>
    public void OnOutcome(string test, PhysicalCheckOutcome outcome)
    {
        if (outcome != PhysicalCheckOutcome.NotRun) Page.PersonFinished(this);
    }

    protected static InteractiveTestStatus FromOutcome(PhysicalCheckOutcome outcome, string summary) =>
        new(ResultBadge.ChipFor(outcome), Dot(outcome), ResultBadge.TextFor(outcome), summary);
}

public sealed class KeyboardInteractiveTest(InteractiveTestContext page) : BenchInteractiveTest(page)
{
    private bool _capturing;

    public override string Id => "keyboard";
    public override string Slug => ModuleSlugs.KeyboardTest;
    public override Type Pane => typeof(KeyboardPane);
    public override string Name => TestNames.ForTestId(TestCatalog.KeyboardTest, Diagnostics.Catalog);
    public override bool Running => _capturing;

    public override InteractiveTestStatus Status
    {
        get
        {
            var saved = Saved;
            return FromOutcome(saved.KeyboardOutcome, saved.KeyboardNotes ?? (saved.UniqueKeysPressed > 0 ? L("Interactive.Keyboard.SummaryStats", saved.UniqueKeysPressed, saved.PeakKeyRollover) : L("Interactive.Keyboard.SummaryDefault")));
        }
    }

    public void OnCapture(bool capturing)
    {
        if (_capturing == capturing) return;
        _capturing = capturing;
        _ = Page.RenderAsync();
    }
}
