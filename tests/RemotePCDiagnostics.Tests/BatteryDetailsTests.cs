using Bunit;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Modules.BatteryPower;

namespace RemotePCDiagnostics.Tests;

public sealed class BatteryDetailsTests : BunitContext
{
    [Theory]
    [InlineData(DiagnosticStatus.NotRun, "Status.NotRun")]
    [InlineData(DiagnosticStatus.Running, "Status.Running")]
    public void Shows_a_status_before_a_battery_report_exists(DiagnosticStatus status, string expectedResource)
    {
        var result = new DiagnosticResult(ModuleSlugs.BatteryPower, status, "", DateTimeOffset.Now);
        var cut = Render<BatteryDetails>(p => p.AddCascadingValue(ModuleDetails.LastResult, result));

        Assert.Equal(RemotePCDiagnostics.Core.Localization.CoreText.L(expectedResource), cut.Find("[data-testid='battery-status']").TextContent);
        Assert.Empty(cut.FindAll("[data-testid='battery-gauges']"));
    }
}
