namespace RemotePCDiagnostics.Agent.Core;

/// <summary>
/// Shared names for the agent install. The desktop app and the agent both use these so a status file written by the
/// service is the file the mode badge reads. The enrollment key stays in <c>agent.json</c> and is not one of the
/// files the desktop user is expected to read.
/// </summary>
public static class AgentLayout
{
    public const string ServiceName = "RemotePCDiagnosticsAgent";
    public const string InstallFolderName = "RemotePCDiagnosticsAgent";
    public const string AgentExeName = "RemotePCDiagnostics.Agent.exe";
    public const string HostExeName = "RemotePCDiagnostics.Host.exe";
    /// <summary>The Agent's file on this computer: <see cref="AgentExeName"/> on Windows, without ".exe" on Linux and macOS.</summary>
    public static string AgentFileName => FileNameOnThisOs(AgentExeName);
    /// <summary>The app's file on this computer: <see cref="HostExeName"/> on Windows, without ".exe" on Linux and macOS (Host.Unix).</summary>
    public static string HostFileName => FileNameOnThisOs(HostExeName);
    public static string FileNameOnThisOs(string exeName, bool? windows = null) =>
        windows ?? OperatingSystem.IsWindows() ? exeName : Path.GetFileNameWithoutExtension(exeName);
    public const string DataFolderName = "RemotePCDiagnostics";
    public const string ConfigFileName = "agent.json";
    /// <summary>The last remote update, beside <c>agent.json</c>. It is not an enrollment field.</summary>
    public const string LastUpdateFileName = "agent-last-update.json";
    /// <summary>The agent token kept across uninstall (see <see cref="AgentCredential"/>). Not one of the files uninstall removes.</summary>
    public const string CredentialFileName = "agent-credential.json";
    public const string StatusFileName = "agent-status.json";
    public const string HostWatchFileName = "agent-host.json";
    public const string SessionsFolderName = "sessions";
    public const string ActiveSessionFileName = "active-session.json";
    public const string AppCacheFolderName = "app";
    public const string AgentLogFileName = "RemotePCDiagnostics.Agent.log";
    /// <summary>Pid and version of the process that holds <c>Global\RemotePCDiagnostics.Agent</c>. Written for the copy that has to exit.</summary>
    public const string InstanceClaimFileName = "agent-instance.txt";
    /// <summary>One-time marker written on fresh install so the tray helper shows the "Remote support is ready" notification once on first connect.</summary>
    public const string ReadyNoticeFileName = "agent-ready-notice.pending";
    public const string ConfigPathEnvVar = "RPD_AGENT_CONFIG_PATH";

    /// <summary>Inno Setup AppId, without braces. The agent MSI upgrade code is a different id and must not match.</summary>
    public const string DesktopUninstallAppId = "8F6D4A2E-5C91-4B73-9E18-3A7C2D9F41B0";
    public const string AgentMsiUpgradeCode = "D4B8E7A2-91F3-4C65-8E12-7F3A9C5D21E4";

    /// <summary>Default Store identity from <c>msix/Build-Msix.ps1</c>. Partner Center may prefix it.</summary>
    public const string DefaultMsixPackageName = "BudCribar.RemotePCDiagnostics";


    /// <summary>
    /// One-shot task that runs Setup outside the service job. Not removed during upgrade: that cleanup runs while
    /// this task is still the installer. Uninstall deletes it by this name.
    /// </summary>
    public const string SetupTaskName = "Remote PC Diagnostics Setup";

    public static string ProgramDataDirectory()
    {
        var customConfig = Environment.GetEnvironmentVariable(ConfigPathEnvVar)?.Trim();
        if (!string.IsNullOrEmpty(customConfig))
        {
            var parent = Path.GetDirectoryName(Path.GetFullPath(customConfig));
            if (!string.IsNullOrEmpty(parent))
                return parent;
        }
        // Linux: .NET's CommonApplicationData is /usr/share, which belongs to packages. The real Linux Agent keeps its state where services do.
        if (OperatingSystem.IsLinux()) return LinuxDataDirectory;
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), DataFolderName);
    }

    /// <summary>The real Linux Agent's data folder (agent.json, its token copy, status, logs): root's, like %ProgramData% on Windows.</summary>
    public const string LinuxDataDirectory = "/var/lib/remotepcdiagnostics";

    public static string ConfigPath()
    {
        var custom = Environment.GetEnvironmentVariable(ConfigPathEnvVar)?.Trim();
        if (!string.IsNullOrEmpty(custom))
            return Path.GetFullPath(custom);
        return Path.Combine(ProgramDataDirectory(), ConfigFileName);
    }

    public static string CredentialPath() => Path.Combine(ProgramDataDirectory(), CredentialFileName);
    public static string LastUpdatePath() => Path.Combine(ProgramDataDirectory(), LastUpdateFileName);
    public static string StatusPath() => Path.Combine(ProgramDataDirectory(), StatusFileName);
    public static string HostWatchPath() => Path.Combine(ProgramDataDirectory(), HostWatchFileName);
    public static string SessionsDirectory() => Path.Combine(ProgramDataDirectory(), SessionsFolderName);
    public static string ActiveSessionPath() => Path.Combine(SessionsDirectory(), ActiveSessionFileName);
    public static string AppCacheDirectory() => Path.Combine(ProgramDataDirectory(), AppCacheFolderName);
    public static string AgentLogPath() => Path.Combine(ProgramDataDirectory(), "logs", AgentLogFileName);
    public static string InstanceClaimPath() => Path.Combine(ProgramDataDirectory(), InstanceClaimFileName);
    public static string ReadyNoticePath() => Path.Combine(ProgramDataDirectory(), ReadyNoticeFileName);

    public static string DefaultInstallDirectory() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), InstallFolderName);

    public static string DefaultAgentExe() => Path.Combine(DefaultInstallDirectory(), AgentExeName);

    /// <summary>Shop slug as stored and shown. Null when it is empty or not safe to put on the badge.</summary>
    public static string? NormalizeShopGroup(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var trimmed = value.Trim().Trim('"').Trim().ToLowerInvariant();
        if (trimmed.Length is 0 or > 64) return null;
        foreach (var ch in trimmed)
        {
            if (char.IsControl(ch) || ch is '"' or '\\' or '/' or '<' or '>') return null;
        }
        return trimmed;
    }
}
