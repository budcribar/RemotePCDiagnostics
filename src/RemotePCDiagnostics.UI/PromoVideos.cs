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
    public const string DefaultLearnMoreUrl = "https://mcp.peakswc.com/upgrade";

    public static readonly PromoVideoInfo PlansOverview = new(
        "plans-overview",
        "Which Plan Is Right for Me?",
        "A 90-second plain-English walkthrough of Free, Bench, Shop, Pro, and MSP + AI.",
        "rpcd_plans_overview.mp4",
        DefaultLearnMoreUrl,
        [
            "Free ($0): Check any PC's health in minutes — battery, storage, speed, screen, keyboard, speakers, and webcam.",
            "Bench ($15/mo): Add the Background Agent for one-click Windows repairs, live heat and fan readings, full Undo history, and your PCs in the Portal.",
            "Shop ($29/mo): Share branded QR health reports with your logo and warranty info that customers can scan and verify on their phone.",
            "Pro ($49/mo): Run diagnostics and help customers live from your web browser with their permission and easy control hand-off.",
            "MSP + AI ($99/mo): Connect an AI assistant to run checks and explain problems, plus automatic scheduled health checks and early-warning alerts.",
        ]);

    public static readonly PromoVideoInfo AgentOverview = new(
        "agent-overview",
        "Background Agent & One-Click Repairs",
        "Unlock live heat & fan readings, safe Windows repairs, and full History with Undo.",
        "rpcd_agent_overview.mp4",
        DefaultLearnMoreUrl,
        [
            "See live processor and graphics temperatures, fan speeds, and early drive wear warnings.",
            "Run safe one-click Windows repairs, updates, security fixes, and startup cleanup.",
            "Every change is recorded in History with one-click Undo — even after a restart.",
        ]);

    public static readonly PromoVideoInfo RelayHelpdesk = new(
        "relay-helpdesk",
        "Live Remote Support in Your Browser",
        "Help customers from anywhere with their permission and easy control hand-off.",
        "rpcd_it_helpdesk_sales_guide.mp4",
        DefaultLearnMoreUrl,
        [
            "Run the exact same PC health checks remotely in your browser without taking over their whole desktop.",
            "The person at the PC stays in control and approves every session.",
            "Hand control back and forth anytime, with a clear record of every check and repair.",
        ]);

    public static readonly PromoVideoInfo RelayRepairShop = new(
        "relay-repair-shop",
        "Branded QR Health Reports for Repair Shops",
        "Give every customer scannable proof their repaired or refurbished PC passed every test.",
        "rpcd_repair_shop_sales_guide.mp4",
        DefaultLearnMoreUrl,
        [
            "Create tamper-evident QR health reports with your shop's logo, contact info, and warranty terms.",
            "Customers and buyers can scan the QR code on their phone to see verified test results.",
            "Standardize intake, stress testing, and post-repair verification across every bench PC.",
        ]);

    public static IReadOnlyList<PromoVideoInfo> All { get; } = [PlansOverview, AgentOverview, RelayHelpdesk, RelayRepairShop];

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
