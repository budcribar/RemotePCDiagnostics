using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Input;
using RemotePCDiagnostics.Core.Localization;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.TestPlan;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>Mouse, touchpad or touchscreen. Its service runs the test and keeps its state; the pane starts it.</summary>
public sealed class PointerInteractiveTest(InteractiveTestContext page) : InteractiveTest(page)
{
    private const string AwakeLease = "interactive:pointer";
    private PointerTestService? _fallback;

    public override string Id => "pointer";
    public override string Slug => ModuleSlugs.PointerTest;
    public override Type Pane => typeof(PointerPane);
    public override string Name => TestNames.ForTestId(TestCatalog.PointerTest, Diagnostics.Catalog);

    public PointerTestService Service => Page.App.PointerTest ?? (_fallback ??= new PointerTestService(Page.App.PhysicalInput));
    /// <summary>The last saved test, as the list shows it.</summary>
    public PointerTestSnapshot Saved => Result.Payload is PointerTestDiagnosticPayload p ? p.Pointer : new PointerTestSnapshot();
    public override bool Running => Saved.Verdict == PointerTestVerdict.Running;

    public override InteractiveTestStatus Status
    {
        get
        {
            var saved = Saved;
            var (chip, dot, label) = saved.Verdict switch
            {
                PointerTestVerdict.Passed => ("ok", "ok", CheckRows.OkText),
                PointerTestVerdict.Failed => ("err", "critical", CheckRows.ProblemText),
                PointerTestVerdict.Running => ("run", "running", CoreText.L("Status.RunningWord")),
                PointerTestVerdict.Skipped => ("na", "na", CoreText.L("Status.Skipped")),
                PointerTestVerdict.Cancelled => ("na", "na", L("Interactive.Status.Stopped")),
                _ => ("na", "na", L("Interactive.Status.NotTested")),
            };
            return new(chip, dot, label, saved.Notes ?? (saved.Device is { } device
                ? L("Interactive.Pointer.SummaryStats", device.Name, saved.Steps.Count(s => s.State == PointerStepState.Passed), saved.Steps.Count)
                : L("Interactive.Pointer.SummaryDefault")));
        }
    }

    public override void TakeUpSaved()
    {
        var saved = Saved;
        if (saved.Verdict is not (PointerTestVerdict.NotRun or PointerTestVerdict.Running)) Service.HydrateIfNotRun(saved);
    }

    public override void Attach() => Service.Changed += OnChanged;
    public override Task RunInBatchAsync(CancellationToken ct) => Diagnostics.RunAsync(Slug, ct: ct);
    public override void Cancel() => Service.Cancel();

    private void OnChanged()
    {
        var verdict = Service.Current.Verdict;
        if (verdict == PointerTestVerdict.Running)
            Page.App.KeepAwake?.BeginLease(AwakeLease, AwakeWorkKinds.Interactive, "running interactive pointer test", needsDisplay: true);
        else
            Page.App.KeepAwake?.EndLease(AwakeLease);
        if (verdict is not (PointerTestVerdict.NotRun or PointerTestVerdict.Running))
            _ = Page.InvokeAsync(() => Page.Control.ReturnAsync(Id));
        _ = Page.RenderAsync();
    }

    public override void Dispose()
    {
        Page.App.KeepAwake?.EndLease(AwakeLease);
        Service.Changed -= OnChanged;
        _fallback?.Dispose();
        _fallback = null;
    }
}
