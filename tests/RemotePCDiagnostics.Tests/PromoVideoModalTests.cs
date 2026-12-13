using Bunit;
using Microsoft.AspNetCore.Components.Web;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Shared;
using Xunit;

namespace RemotePCDiagnostics.Tests;

public sealed class PromoVideoModalTests
{
    [Fact]
    public void PromoVideos_catalog_has_all_four_overview_videos_with_https_urls_and_highlights()
    {
        Assert.Equal(4, PromoVideos.All.Count);
        Assert.Contains(PromoVideos.All, v => v.Id == PromoVideos.PlansOverview.Id);
        Assert.Contains(PromoVideos.All, v => v.Id == PromoVideos.AgentOverview.Id);
        Assert.Contains(PromoVideos.All, v => v.Id == PromoVideos.RelayHelpdesk.Id);
        Assert.Contains(PromoVideos.All, v => v.Id == PromoVideos.RelayRepairShop.Id);

        foreach (var v in PromoVideos.All)
        {
            Assert.StartsWith("https://", v.VideoUrl, StringComparison.OrdinalIgnoreCase);
            Assert.EndsWith(".mp4", v.VideoUrl, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(RemotePCDiagnostics.Agent.Core.RpcdDomains.DefaultUpgradeUrl, v.LearnMoreUrl);
            Assert.True(v.Highlights.Count >= 3, $"Expected >= 3 highlights for {v.Id}");
        }
    }

    [Fact]
    public void PromoVideoModal_renders_nothing_when_video_is_null()
    {
        using var ctx = new BunitContext();
        var cut = ctx.Render<PromoVideoModal>(p => p.Add(c => c.Video, null));
        Assert.Empty(cut.FindAll("[data-testid='promo-video-modal']"));
    }

    [Fact]
    public void PromoVideoModal_renders_user_initiated_video_and_handles_offline_fallback_and_close()
    {
        using var ctx = new BunitContext();
        var closed = 0;
        var cut = ctx.Render<PromoVideoModal>(p => p
            .Add(c => c.Video, PromoVideos.AgentOverview)
            .Add(c => c.OnClose, () => { closed++; }));

        var modal = cut.Find("[data-testid='promo-video-modal']");
        Assert.Equal("agent-overview", modal.GetAttribute("data-video-id"));
        Assert.Contains(PromoVideos.AgentOverview.Title, cut.Find("[data-testid='promo-video-title']").TextContent);

        var video = cut.Find("[data-testid='promo-video-player']");
        Assert.Equal(PromoVideos.AgentOverview.VideoUrl, video.GetAttribute("src"));
        Assert.True(video.HasAttribute("controls"));
        Assert.True(video.HasAttribute("autoplay"));

        var learnMore = cut.Find("[data-testid='promo-video-learn-more']");
        Assert.Equal(PromoVideos.AgentOverview.LearnMoreUrl, learnMore.GetAttribute("href"));

        // Offline / load failure switches cleanly to highlight bullets without breaking the modal.
        video.TriggerEvent("onerror", EventArgs.Empty);
        Assert.Empty(cut.FindAll("[data-testid='promo-video-player']"));
        var fallback = cut.Find("[data-testid='promo-video-fallback']");
        Assert.Contains(PromoVideos.AgentOverview.Highlights[0], fallback.TextContent);

        // Single top-right × close button (no redundant footer Done button) and Escape key both invoke OnClose.
        var closeBtn = cut.Find("[data-testid='promo-video-close']");
        Assert.Equal("×", closeBtn.TextContent.Trim());
        Assert.Single(cut.FindAll("button"));
        closeBtn.Click();
        Assert.Equal(1, closed);
        cut.Find("[data-testid='promo-video-backdrop']").KeyDown(new KeyboardEventArgs { Key = "Escape" });
        Assert.Equal(2, closed);
    }
}
