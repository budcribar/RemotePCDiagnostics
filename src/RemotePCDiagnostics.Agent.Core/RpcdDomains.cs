namespace RemotePCDiagnostics.Agent.Core;

/// <summary>
/// Single source of truth for canonical (<c>remotepcdiagnostics.com</c>) and legacy (<c>peakswc.com</c>)
/// portal, relay, update-feed, and support contacts during dual-domain operation.
/// </summary>
public static class RpcdDomains
{
    public const string PrimaryRootDomain = "remotepcdiagnostics.com";
    public const string LegacyRootDomain = "peakswc.com";

    public const string DefaultPortalOrigin = "https://remotepcdiagnostics.com";
    public const string LegacyPortalOrigin = "https://mcp.peakswc.com";

    public const string DefaultMcpOrigin = "https://mcp.remotepcdiagnostics.com";

    public const string DefaultRelayOrigin = "https://relay.remotepcdiagnostics.com:34544";
    public const string LegacyRelayOrigin = "https://relay.peakswc.com:34544";

    public const string DefaultUpdateFeedUrl = DefaultPortalOrigin + "/api/rpcd/latest";
    public const string DefaultPlansApiUrl = DefaultPortalOrigin + "/api/plans";
    public const string DefaultUpgradeUrl = DefaultPortalOrigin + "/upgrade";
    public const string DefaultPrivacyPolicyUrl = DefaultPortalOrigin + "/privacy#desktop-app";

    public const string DefaultSupportEmail = "support@remotepcdiagnostics.com";

    public static bool HostMatchesSuffix(string? host, string suffix)
    {
        if (string.IsNullOrWhiteSpace(host))
            return false;
        var clean = host.Trim().TrimEnd('.');
        return clean.Equals(suffix, StringComparison.OrdinalIgnoreCase)
            || (clean.Length > suffix.Length + 1
                && clean.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase));
    }

    public static string? ResolveKnownPortalOrigin(string? host)
    {
        if (HostMatchesSuffix(host, PrimaryRootDomain))
            return DefaultPortalOrigin;
        if (HostMatchesSuffix(host, LegacyRootDomain))
            return LegacyPortalOrigin;
        return null;
    }
}
