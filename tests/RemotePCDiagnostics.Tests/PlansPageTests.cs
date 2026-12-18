using Bunit;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;
using RemotePCDiagnostics.UI.Shared;
using Xunit;

namespace RemotePCDiagnostics.Tests;

public sealed class PlansPageTests : BunitContext
{
    [Fact]
    public void Plans_page_renders_five_tiers_and_opens_plans_overview_video()
    {
        using var monitor = new AgentModeMonitor(_ => AgentModeSnapshot.LocalOnly, startLoop: false);
        Services.AddSingleton(monitor);

        var cut = Render<PlansPage>();

        Assert.Equal("plans", cut.Find("[data-rpcd-page='plans']").GetAttribute("data-rpcd-page"));
        Assert.NotNull(cut.Find("[data-testid='plan-card-free']"));
        Assert.NotNull(cut.Find("[data-testid='plan-card-home']"));
        Assert.NotNull(cut.Find("[data-testid='plan-card-bench']"));
        Assert.NotNull(cut.Find("[data-testid='plan-card-shop']"));
        Assert.NotNull(cut.Find("[data-testid='plan-card-pro']"));
        Assert.NotNull(cut.Find("[data-testid='plan-card-msp']"));
        Assert.NotNull(cut.Find("[data-testid='plan-current-free']"));

        // Clicking Watch 90-second overview opens the modal with PlansOverview.
        Assert.Empty(cut.FindAll("[data-testid='promo-video-modal']"));
        cut.Press("[data-testid='plans-watch-overview']");
        var modal = cut.Find("[data-testid='promo-video-modal']");
        Assert.Equal(PromoVideos.PlansOverview.Id, modal.GetAttribute("data-video-id"));
    }

    [Fact]
    public void One_pc_plan_is_listed_with_a_disabled_coming_soon_button()
    {
        var cut = Render<PlansCatalog>(p => p.Add(c => c.CurrentTierId, "free"));

        var card = cut.Find("[data-testid='plan-card-home']");
        Assert.Contains(RemotePCDiagnostics.Core.Plans.PlanTiers.HomePriceText, card.TextContent);
        var cta = cut.Find("[data-testid='plan-cta-home']");
        Assert.Equal("BUTTON", cta.TagName);
        Assert.True(cta.HasAttribute("disabled"));
        Assert.Equal("A", cut.Find("[data-testid='plan-cta-bench']").TagName);
    }
}
