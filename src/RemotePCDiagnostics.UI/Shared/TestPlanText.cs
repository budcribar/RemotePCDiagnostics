using RemotePCDiagnostics.TestPlan;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.Shared;

/// <summary>The line under the test picker that says where this PC's presets came from and which version it has.</summary>
public static class TestPlanText
{
    public static string Status(PcTestSettings settings, string? shopName)
    {
        var plan = settings.Shop;
        if (plan is null || plan.Revision <= 0) return L("TestPlan.BuiltIn");
        var head = string.IsNullOrWhiteSpace(shopName) ? L("TestPlan.ShopVersion", plan.Revision) : L("TestPlan.ShopVersionFrom", shopName.Trim(), plan.Revision);
        return plan.UpdatedAt is { } at ? head + " · " + L("TestPlan.Updated", at.ToLocalTime().ToString("g")) : head;
    }
}
