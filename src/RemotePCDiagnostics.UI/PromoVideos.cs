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
    public const string DefaultLearnMoreUrl = "https://github.com/budcribar/RemotePCDiagnostics#readme";

    public static readonly PromoVideoInfo AgentOverview = new(
        "agent-overview",
        "RPCD Agent Overview",
        "Unlock deep hardware telemetry, guarded Windows repairs, and full History & Undo.",
        "rpcd_agent_overview.mp4",
        DefaultLearnMoreUrl,
        [
            "Live CPU, GPU, and motherboard temperatures, fan RPMs, SMART drive wear, and disk surface scans.",
            "Guarded one-click Windows DISM/SFC repairs, updates, security hardening, and startup/service tuning.",
            "Administrator-protected change journal with one-click Undo (even after reboot) and Windows Event Log audit trail.",
        ]);

    public static readonly PromoVideoInfo RelayHelpdesk = new(
        "relay-helpdesk",
        "Remote Support for IT Help Desks",
        "Zero-install browser diagnostics with explicit local-owner consent and audited actions.",
        "rpcd_it_helpdesk_sales_guide.mp4",
        DefaultLearnMoreUrl,
        [
            "Run the exact same RPCD diagnostics remotely in a browser without full-desktop takeover.",
            "Explicit local-owner consent on every remote session plus full Windows Event Log auditing.",
            "Before-and-after proof and optional Fleet Agent scheduling for multi-endpoint IT teams.",
        ]);

    public static readonly PromoVideoInfo RelayRepairShop = new(
        "relay-repair-shop",
        "Bench, QR Certificates & Fleet for Repair Shops",
        "Branded Buyer Hardware QA QR certificates, remote intake triage, and multi-PC bench workflows.",
        "rpcd_repair_shop_sales_guide.mp4",
        DefaultLearnMoreUrl,
        [
            "Generate tamper-evident Buyer Hardware QA QR certificates with your shop's branding and hosted verification.",
            "Standardize intake, stress testing, and post-repair verification across every bench PC.",
            "Connect remote client PCs through your shop's Relay for fast pre-drop-off triage.",
        ]);

    public static IReadOnlyList<PromoVideoInfo> All { get; } = [AgentOverview, RelayHelpdesk, RelayRepairShop];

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
