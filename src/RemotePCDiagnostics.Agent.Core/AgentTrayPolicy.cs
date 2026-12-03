namespace RemotePCDiagnostics.Agent.Core;

/// <summary>
/// Shared constants and formatting rules for the user-session notification-area (system tray) icon
/// shown while the agent service is connected to the relay.
/// </summary>
public static class AgentTrayPolicy
{
    public const string TrayMutexName = @"Local\RemotePCDiagnosticsAgentTray";
    public const string TrayWindowClass = "RemotePCDiagnosticsAgentTrayWindow";
    public const string NotifyReadyMessageName = "RemotePCDiagnosticsAgentTrayNotifyReady";
    public const string ReadyNotificationTitle = "Remote PC Diagnostics";
    public const int MaxTooltipLength = 127;

    /// <summary>How long the tray helper waits after disconnect before exiting so upgrades/uninstalls never hit a file lock.</summary>
    public static readonly TimeSpan DisconnectedExitDelay = TimeSpan.FromSeconds(6);

    /// <summary>Poll interval for reading <see cref="AgentLayout.StatusFileName"/>.</summary>
    public static readonly TimeSpan StatusPollInterval = TimeSpan.FromSeconds(2);

    /// <summary>How often the service checks for a signed-in user session while connected to ensure the tray icon is running.</summary>
    public static readonly TimeSpan ServiceEnsureInterval = TimeSpan.FromSeconds(15);

    public static bool ShouldShowIcon(AgentLinkStatus? status) => status?.Connected == true;

    public static string Tooltip(string? group)
    {
        var normalized = AgentLayout.NormalizeShopGroup(group);
        var text = normalized is null
            ? "Remote PC Diagnostics — Connected"
            : $"Remote PC Diagnostics — Connected ({normalized})";
        return text.Length > MaxTooltipLength ? text[..MaxTooltipLength] : text;
    }

    public static string ReadyNotificationText(string? group)
    {
        var normalized = AgentLayout.NormalizeShopGroup(group);
        return normalized is null
            ? "Remote support is ready."
            : $"Remote support is ready ({normalized}).";
    }

    public static string TrayCommandLine(string agentExePath, bool notifyReady)
    {
        var args = notifyReady ? "tray --notify-ready" : "tray";
        return $"\"{agentExePath}\" {args}";
    }
}
