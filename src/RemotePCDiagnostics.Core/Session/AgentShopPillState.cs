namespace RemotePCDiagnostics.Core.Session;

using RemotePCDiagnostics.Agent.Core;

/// <summary>
/// State and formatting helper for the unified top-bar agent &amp; repair shop pill.
/// Replaces separate agent mode badges and shop connection buttons with a single interactive pill.
/// Linked to a shop but nobody has joined yet reads "Waiting for agent"; it reads "Agent connected" only once a
/// technician or AI agent has actually opened the session (a remote page is attached).
/// </summary>
public static class AgentShopPillState
{
    /// <summary>
    /// Only show the top-bar agent/shop pill when this app window actually has a remote relay session open.
    /// In <see cref="SessionMode.Local"/> (Store installs or desktop launches without a relay URL), nobody can
    /// remotely join this window even if the background Agent service is running, so showing "Waiting for agent" is misleading.
    /// </summary>
    public static bool ShouldShowPill(SessionMode sessionMode) =>
        sessionMode == SessionMode.Remote;

    /// <summary>This PC is linked to a repair shop (a remote session is up, or the agent service is connected).</summary>
    public static bool IsConnected(SessionMode sessionMode, AgentModeKind agentModeKind) =>
        sessionMode == SessionMode.Remote || agentModeKind == AgentModeKind.Connected;

    /// <summary>Linked to a shop and at least one technician or AI agent has joined the session.</summary>
    public static bool IsAgentJoined(SessionMode sessionMode, AgentModeKind agentModeKind, int remoteUserCount) =>
        IsConnected(sessionMode, agentModeKind) && remoteUserCount > 0;

    public static bool IsInstalledNotConnected(SessionMode sessionMode, AgentModeKind agentModeKind) =>
        !IsConnected(sessionMode, agentModeKind) && agentModeKind == AgentModeKind.InstalledNotConnected;

    /// <summary>
    /// No Agent on this PC: none is installed (<see cref="AgentModeKind.LocalOnly"/>) and none does admin work for the app. The Microsoft
    /// Store app on its own. Features that need the Agent are then hidden quietly instead of failing or warning. Null facts count as "don't know"
    /// (false), so nothing is hidden.
    /// </summary>
    public static bool NoAgent(IElevationContext? elevation, AgentModeKind? agentModeKind) =>
        elevation is { HasAdminCapabilities: false } && agentModeKind == AgentModeKind.LocalOnly;

    /// <summary><see cref="NoAgent(IElevationContext?, AgentModeKind?)"/> read live from the app's services, for checks built at start-up.</summary>
    public static Func<bool> NoAgent(IServiceProvider services) => () =>
        NoAgent(services.GetService(typeof(IElevationContext)) as IElevationContext,
            (services.GetService(typeof(AgentModeMonitor)) as AgentModeMonitor)?.Current.Kind);

    /// <summary>
    /// The top bar's Restricted Mode badge: only when an Agent is installed here but isn't doing admin work for the app (it stopped, or
    /// Admin Repair Mode is off). Without any Agent the app simply has fewer features and the badge isn't shown.
    /// </summary>
    public static bool ShowRestrictedBadge(IElevationContext? elevation, AgentModeKind agentModeKind) =>
        elevation is { HasAdminCapabilities: false } && agentModeKind != AgentModeKind.LocalOnly;

    public static string FormatLabel(SessionMode sessionMode, AgentModeKind agentModeKind, int remoteUserCount) =>
        IsAgentJoined(sessionMode, agentModeKind, remoteUserCount) ? "Agent connected" :
        IsConnected(sessionMode, agentModeKind) ? "Waiting for agent" :
        "Local only";

    public static string FormatCssClass(SessionMode sessionMode, AgentModeKind agentModeKind, int remoteUserCount) =>
        IsAgentJoined(sessionMode, agentModeKind, remoteUserCount) ? "agent-connected badge badge-remote" :
        IsConnected(sessionMode, agentModeKind) ? "agent-connected agent-waiting badge badge-remote" :
        IsInstalledNotConnected(sessionMode, agentModeKind) ? "agent-installed badge" :
        "agent-local badge badge-local";

    public static string FormatTooltip(
        SessionMode sessionMode,
        AgentModeKind agentModeKind,
        string? brandName,
        int remoteUserCount)
    {
        if (IsConnected(sessionMode, agentModeKind))
        {
            var label = FormatLabel(sessionMode, agentModeKind, remoteUserCount);
            var shop = string.IsNullOrWhiteSpace(brandName) ? "" : $" · {brandName.Trim()}";
            var users = remoteUserCount > 0 ? $" · {RemoteUsers.Label(remoteUserCount)} active" : "";
            var click = string.IsNullOrWhiteSpace(brandName)
                ? "Click for shop details."
                : "Click for shop details & contact info.";
            return $"{label}{shop}{users}. {click}";
        }

        if (IsInstalledNotConnected(sessionMode, agentModeKind))
        {
            return "Local only · Agent installed, not connected to a repair shop.";
        }

        return "Local only · Not connected to a repair shop.";
    }
}
