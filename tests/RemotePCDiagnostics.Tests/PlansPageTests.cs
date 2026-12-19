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

    [Fact]
    public void One_pc_plan_on_sale_offers_Buy_with_the_portal_link_and_waits_after_the_click()
    {
        var tiers = PlansCatalog.PlanTierCatalog.Default
            .Select(t => t.Id == "home" ? t with { Available = true, PurchaseInApp = true } : t)
            .ToArray();
        var clicked = false;
        var cut = Render<PlansCatalog>(p => p
            .Add(c => c.Tiers, tiers)
            .Add(c => c.CurrentTierId, "free")
            .Add(c => c.BuyHref, "https://portal.example/buy/home?machine=x&claim=y")
            .Add(c => c.OnBuy, () => clicked = true));

        var buy = cut.Find("[data-testid='plan-buy-home']");
        Assert.Equal("https://portal.example/buy/home?machine=x&claim=y", buy.GetAttribute("href"));
        Assert.Contains("$9", buy.TextContent);
        buy.Click();
        Assert.True(clicked);

        cut.Render(p => p.Add(c => c.BuyWaiting, true));
        Assert.NotNull(cut.Find("[data-testid='plan-buy-waiting']"));

        // Bought: the card is this PC's plan and says so instead of offering Buy.
        cut.Render(p => p.Add(c => c.CurrentTierId, "home").Add(c => c.BuyHref, (string?)null));
        Assert.Empty(cut.FindAll("[data-testid='plan-buy-home']"));
        Assert.NotNull(cut.Find("[data-testid='plan-cta-home']"));
    }

    [Fact]
    public void Paid_one_pc_plan_without_the_agent_offers_the_agent_download_until_it_is_installed()
    {
        var tiers = PlansCatalog.PlanTierCatalog.Default
            .Select(t => t.Id == "home" ? t with { Available = true, PurchaseInApp = true } : t)
            .ToArray();
        const string download = "https://portal.example/buy/home/agent?machine=x&arch=x64";
        var cut = Render<PlansCatalog>(p => p
            .Add(c => c.Tiers, tiers)
            .Add(c => c.CurrentTierId, "home")
            .Add(c => c.InstallAgentHref, download));

        Assert.Equal(download, cut.Find("[data-testid='plan-install-agent-home']").GetAttribute("href"));
        Assert.Contains("Install the Agent", cut.Find("[data-testid='plan-cta-home']").TextContent);

        cut.Render(p => p.Add(c => c.InstallAgentHref, (string?)null));
        Assert.Empty(cut.FindAll("[data-testid='plan-install-agent-home']"));
        Assert.Contains("ready", cut.Find("[data-testid='plan-cta-home']").TextContent);
    }

    [Fact]
    public void The_shops_installer_leaves_out_the_one_pc_plan_it_cannot_sell()
    {
        var cut = Render<PlansCatalog>(p => p.Add(c => c.StoreApp, false));
        Assert.Empty(cut.FindAll("[data-testid='plan-card-home']"));
        Assert.NotNull(cut.Find("[data-testid='plan-card-free']"));
        Assert.NotNull(cut.Find("[data-testid='plan-card-bench']"));

        var store = Render<PlansCatalog>(p => p.Add(c => c.StoreApp, true));
        Assert.NotNull(store.Find("[data-testid='plan-card-home']"));
    }

    [Fact]
    public void Plans_page_in_the_shops_installer_has_no_one_pc_card()
    {
        using var monitor = new AgentModeMonitor(_ => AgentModeSnapshot.LocalOnly, startLoop: false);
        Services.AddSingleton(monitor);
        Services.AddSingleton(new RemotePCDiagnostics.Core.Plans.PlanEntitlements(() => false, () => false, null, () => ""));

        var cut = Render<PlansPage>();

        Assert.Empty(cut.FindAll("[data-testid='plan-card-home']"));
        Assert.NotNull(cut.Find("[data-testid='plan-card-shop']"));
    }
}
