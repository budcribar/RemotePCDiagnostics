using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Battery;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>Runs the battery down, for hours: the other tests stay usable meanwhile.</summary>
public sealed class BatteryDrainInteractiveTest(InteractiveTestContext page) : InteractiveTest(page)
{
    public override string Id => "batterydrain";
    public override string Slug => ModuleSlugs.BatteryDrain;
    public override string Icon => "battery";
    public override Type Pane => typeof(BatteryDrainPane);
    public override bool Visible => !Page.App.NoAgent;
    public override bool RunsInBackground => true;
    public override bool StartDisabled => Module is null || base.StartDisabled;

    public BatteryDrainModule? Module => Page.Module<BatteryDrainModule>(Slug);

    public override InteractiveTestStatus Status => FromResult(L("Interactive.BatteryDrain.SummaryDefault"), Module?.Live?.Message);

    protected override Task RunAsync() => Module is null ? Task.CompletedTask : base.RunAsync();
    public override void Cancel() => Module?.Cancel();
}
