namespace RemotePCDiagnostics.UI;

/// <summary>Metadata for a hosted overview video played on demand in <see cref="Shared.PromoVideoModal"/>.</summary>
public sealed record PromoVideoInfo(
    string Id,
    string Title,
    string Subtitle,
    string FileName,
    string LearnMoreUrl,
    IReadOnlyList<string> Highlights)
{
    public string VideoUrl => PromoVideos.ResolveUrl(FileName);
}

/// <summary>
/// Single source of truth for hosted RPCD overview videos (Agent upgrade and Relay remote support).
/// Videos are user-initiated HTTPS streams with an offline fallback and a neutral "Learn more" link
/// (never an in-app installer download, keeping Microsoft Store packaging compliant).
/// </summary>
public static class PromoVideos
{
    public const string DefaultBaseMediaUrl = "https://budcribar.github.io/RemotePCDiagnostics/media/";
    public const string DefaultLearnMoreUrl = RemotePCDiagnostics.Agent.Core.RpcdDomains.DefaultUpgradeUrl;

    public static PromoVideoInfo PlansOverview => new(
        "plans-overview",
        Localization.UiText.L("Promo.PlansOverview.Title"),
        Localization.UiText.L("Promo.PlansOverview.Subtitle"),
        "rpcd_plans_overview.mp4",
        DefaultLearnMoreUrl,
        [
            Localization.UiText.L("Promo.PlansOverview.Highlight1"),
            Localization.UiText.L("Promo.PlansOverview.HighlightOnePc"),
            Localization.UiText.L("Promo.PlansOverview.Highlight2"),
            Localization.UiText.L("Promo.PlansOverview.Highlight3"),
            Localization.UiText.L("Promo.PlansOverview.Highlight4"),
            Localization.UiText.L("Promo.PlansOverview.Highlight5"),
        ]);

    public static PromoVideoInfo AgentOverview => new(
        "agent-overview",
        Localization.UiText.L("Promo.AgentOverview.Title"),
        Localization.UiText.L("Promo.AgentOverview.Subtitle"),
        "rpcd_agent_overview.mp4",
        DefaultLearnMoreUrl,
        [
            Localization.UiText.L("Promo.AgentOverview.Highlight1"),
            Localization.UiText.L("Promo.AgentOverview.Highlight2"),
            Localization.UiText.L("Promo.AgentOverview.Highlight3"),
        ]);

    public static PromoVideoInfo RelayHelpdesk => new(
        "relay-helpdesk",
        Localization.UiText.L("Promo.RelayHelpdesk.Title"),
        Localization.UiText.L("Promo.RelayHelpdesk.Subtitle"),
        "rpcd_it_helpdesk_sales_guide.mp4",
        DefaultLearnMoreUrl,
        [
            Localization.UiText.L("Promo.RelayHelpdesk.Highlight1"),
            Localization.UiText.L("Promo.RelayHelpdesk.Highlight2"),
            Localization.UiText.L("Promo.RelayHelpdesk.Highlight3"),
        ]);

    public static PromoVideoInfo RelayRepairShop => new(
        "relay-repair-shop",
        Localization.UiText.L("Promo.RelayRepairShop.Title"),
        Localization.UiText.L("Promo.RelayRepairShop.Subtitle"),
        "rpcd_repair_shop_sales_guide.mp4",
        DefaultLearnMoreUrl,
        [
            Localization.UiText.L("Promo.RelayRepairShop.Highlight1"),
            Localization.UiText.L("Promo.RelayRepairShop.Highlight2"),
            Localization.UiText.L("Promo.RelayRepairShop.Highlight3"),
        ]);

    public static IReadOnlyList<PromoVideoInfo> All => [PlansOverview, AgentOverview, RelayHelpdesk, RelayRepairShop];

    public static string ResolveUrl(string fileName)
    {
        var baseUrl = Environment.GetEnvironmentVariable("REMOTEPC_VIDEO_BASE_URL");
        if (string.IsNullOrWhiteSpace(baseUrl) || !Uri.TryCreate(baseUrl, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
        {
            baseUrl = DefaultBaseMediaUrl;
        }
        return baseUrl.TrimEnd('/') + "/" + fileName.TrimStart('/');
    }
}
