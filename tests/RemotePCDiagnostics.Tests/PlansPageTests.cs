using Bunit;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;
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
        Assert.NotNull(cut.Find("[data-testid='plan-card-bench']"));
        Assert.NotNull(cut.Find("[data-testid='plan-card-shop']"));
        Assert.NotNull(cut.Find("[data-testid='plan-card-pro']"));
        Assert.NotNull(cut.Find("[data-testid='plan-card-msp']"));
        Assert.NotNull(cut.Find("[data-testid='plan-current-free']"));

        // Clicking Watch 90-second overview opens the modal with PlansOverview.
        Assert.Empty(cut.FindAll("[data-testid='promo-video-modal']"));
        cut.Find("[data-testid='plans-watch-overview']").Click();
        var modal = cut.Find("[data-testid='promo-video-modal']");
        Assert.Equal(PromoVideos.PlansOverview.Id, modal.GetAttribute("data-video-id"));
    }
}
