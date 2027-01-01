using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Workflow;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>The person unplugs the charger and plugs it back in.</summary>
public sealed class ChargerInteractiveTest(InteractiveTestContext page) : InteractiveTest(page)
{
    private readonly ChargerPromptCountdown _countdown = new();
    private Timer? _timer;

    public override string Id => "charger";
    public override string Slug => ModuleSlugs.ChargerReplug;
    public override string Icon => "battery";
    public override Type Pane => typeof(ChargerPane);

    public ChargerReplugReport? Report => Result.Payload as ChargerReplugReport;
    public bool CouldNotRun => Report?.RunEnd == RunEnd.CouldNotRun;
    public override InteractiveTestStatus Status =>
        FromResultUnless(CouldNotRun, L("Interactive.Status.NotApplicable"), L("Interactive.Charger.SummaryDefault"));

    private OnDemandModuleBase? Module => Page.Module<OnDemandModuleBase>(Slug);
    public override void Cancel() => Module?.Cancel();

    /// <summary>The seconds left to do what the prompt asks; the page is drawn again every second while it counts.</summary>
    public int? SecondsLeft()
    {
        var left = _countdown.RemainingSeconds(Running, Result.Message);
        if (left is null || Page.Closed) StopTimer();
        else _timer ??= new Timer(_ =>
        {
            if (!Running) StopTimer();
            _ = Page.RenderAsync();
        }, null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));
        return left;
    }

    private void StopTimer() => Interlocked.Exchange(ref _timer, null)?.Dispose();

    public override void Dispose()
    {
        StopTimer();
        Cancel();
    }
}
