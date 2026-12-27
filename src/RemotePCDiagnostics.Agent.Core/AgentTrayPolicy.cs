using System.Globalization;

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

    internal static string LangCode(CultureInfo? culture)
    {
        var c = culture ?? CultureInfo.CurrentUICulture;
        var name = c.Name;
        if (name.StartsWith("pt", StringComparison.OrdinalIgnoreCase)) return "pt";
        if (name.StartsWith("zh", StringComparison.OrdinalIgnoreCase)) return "zh";
        return c.TwoLetterISOLanguageName.ToLowerInvariant();
    }

    public static string Tooltip(string? group, CultureInfo? culture = null)
    {
        var normalized = AgentLayout.NormalizeShopGroup(group);
        var connected = LangCode(culture) switch
        {
            "de" => "Verbunden",
            "es" => "Conectado",
            "fr" => "Connecté",
            "pt" => "Conectado",
            "ja" => "接続済み",
            "zh" => "已连接",
            _ => "Connected",
        };
        var text = normalized is null
            ? $"Remote PC Diagnostics — {connected}"
            : $"Remote PC Diagnostics — {connected} ({normalized})";
        return text.Length > MaxTooltipLength ? text[..MaxTooltipLength] : text;
    }

    public static string ReadyNotificationText(string? group, CultureInfo? culture = null)
    {
        var normalized = AgentLayout.NormalizeShopGroup(group);
        return LangCode(culture) switch
        {
            "de" => normalized is null ? "Remote-Support ist bereit." : $"Remote-Support ist bereit ({normalized}).",
            "es" => normalized is null ? "El soporte remoto está listo." : $"El soporte remoto está listo ({normalized}).",
            "fr" => normalized is null ? "L'assistance à distance est prête." : $"L'assistance à distance est prête ({normalized}).",
            "pt" => normalized is null ? "O suporte remoto está pronto." : $"O suporte remoto está pronto ({normalized}).",
            "ja" => normalized is null ? "リモートサポートの準備ができました。" : $"リモートサポートの準備ができました ({normalized})。",
            "zh" => normalized is null ? "远程支持已就绪。" : $"远程支持已就绪 ({normalized})。",
            _ => normalized is null ? "Remote support is ready." : $"Remote support is ready ({normalized}).",
        };
    }

    public static string OpenAppMenuText(CultureInfo? culture = null) => LangCode(culture) switch
    {
        "de" => "Remote PC Diagnostics öffnen",
        "es" => "Abrir Remote PC Diagnostics",
        "fr" => "Ouvrir Remote PC Diagnostics",
        "pt" => "Abrir Remote PC Diagnostics",
        "ja" => "Remote PC Diagnostics を開く",
        "zh" => "打开 Remote PC Diagnostics",
        _ => "Open Remote PC Diagnostics",
    };

    public static string TrayCommandLine(string agentExePath, bool notifyReady)
    {
        var args = notifyReady ? "tray --notify-ready" : "tray";
        return $"\"{agentExePath}\" {args}";
    }
}
