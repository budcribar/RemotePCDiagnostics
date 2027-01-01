using System.IO.Compression;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// File-system layout, ACL-hardened <c>agent.json</c> persistence, installed <c>RemotePCDiagnostics.Host.exe</c> discovery,
/// and verified <see cref="AppCache"/> release management.
/// </summary>
public static class AgentPaths
{
    public const string ServiceName = AgentLayout.ServiceName;
    public const string ServiceDisplayName = "Remote PC Diagnostics Agent";
    public const string ServiceDescription = "Maintains an outbound diagnostic enrollment connection so authorized technicians can start Remote PC Diagnostics sessions.";
    public const string ConfigPathEnvVar = AgentLayout.ConfigPathEnvVar;
    public const string HostExeEnvVar = "RPD_AGENT_HOST_EXE";

    public static string GetAgentVersion()
    {
        var asm = typeof(AgentPaths).Assembly;
        var info = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(info))
        {
            var plus = info.IndexOf('+');
            return plus > 0 ? info[..plus] : info;
        }
        return asm.GetName().Version?.ToString(3) ?? "1.2.0";
    }

    public static string ProgramDataDir() => AgentLayout.ProgramDataDirectory();

    public static string ConfigPath() => AgentLayout.ConfigPath();

    public static string StatusPath() => AgentLayout.StatusPath();

    public static string ReadyNoticePath() => AgentLayout.ReadyNoticePath();

    public static string HostWatchPath() => AgentLayout.HostWatchPath();

    public static string AppCacheRootDir() => AgentLayout.AppCacheDirectory();

    public static string DefaultInstallDir() => AgentLayout.DefaultInstallDirectory();

    public static string DefaultInstalledAgentExe() => AgentLayout.DefaultAgentExe();

    /// <summary>
    /// Marks a fresh install so the tray helper shows the one-time "Remote support is ready" notification
    /// the first time the agent connects to the relay in an interactive user session.
    /// </summary>
    public static void WriteReadyNoticePending()
    {
        try
        {
            var path = ReadyNoticePath();
            var dir = Path.GetDirectoryName(path) ?? ProgramDataDir();
            Directory.CreateDirectory(dir);
            WriteNewFile(path, DateTimeOffset.UtcNow.ToString("O", System.Globalization.CultureInfo.InvariantCulture));
        }
        catch { }
    }

    /// <summary>
    /// Returns true and removes the pending marker if a fresh-install notification has not yet been delivered.
    /// </summary>
    public static bool TryConsumeReadyNoticePending()
    {
        try
        {
            var path = ReadyNoticePath();
            if (!File.Exists(path))
                return false;
            File.Delete(path);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static void DeleteReadyNoticeBestEffort()
    {
        try
        {
            var path = ReadyNoticePath();
            if (File.Exists(path))
                File.Delete(path);
        }
        catch { }
    }

    /// <summary>
    /// Writes <c>agent-status.json</c> so a standard user can read the link state. The file has no enrollment key.
    /// </summary>
    public static void WriteReadableStatus(AgentLinkStatus status) =>
        WriteUsersCanRead(StatusPath(), status.ToJson());

    public static void WriteHostWatch(AgentHostWatchState state) =>
        WriteUsersCanRead(HostWatchPath(), state.ToJson());

    public static AgentHostWatchState ReadHostWatch()
    {
        try
        {
            var path = HostWatchPath();
            if (!File.Exists(path)) return new AgentHostWatchState();
            return AgentHostWatchState.Parse(File.ReadAllText(path));
        }
        catch
        {
            return new AgentHostWatchState();
        }
    }

    private static void WriteUsersCanRead(string path, string contents)
    {
        var dir = Path.GetDirectoryName(path) ?? ProgramDataDir();
        Directory.CreateDirectory(dir);
        var tempPath = path + ".tmp";
        WriteNewFile(tempPath, contents);
        if (OperatingSystem.IsWindows())
            TryApplyUsersCanReadFileAcl(tempPath);
        try { RemotePCDiagnostics.Core.AtomicFile.MoveWithRetry(tempPath, path, overwrite: true); }
        finally { try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { } }
        if (OperatingSystem.IsWindows())
            TryApplyUsersCanReadFileAcl(path);
    }

    private static void TryApplyUsersCanReadFileAcl(string filePath)
    {
        try
        {
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var fileInfo = new FileInfo(filePath);
            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.Read, AccessControlType.Allow));
            fileInfo.SetAccessControl(security);
        }
        catch
        {
            // A non-Windows test, or a folder we cannot relabel, keeps the default ACL.
        }
    }

    public static AgentConfig? TryLoadConfig(out string? readError)
    {
        readError = null;
        var path = ConfigPath();
        if (!File.Exists(path))
            return null;

        try
        {
            var json = File.ReadAllText(path);
            var parsed = AgentConfig.Parse(json);
            if (parsed is null)
                readError = $"Configuration file '{path}' is invalid or damaged.";
            return parsed;
        }
        catch (UnauthorizedAccessException)
        {
            readError = $"Administrator rights are required to read '{path}'.";
            return null;
        }
        catch (Exception ex)
        {
            readError = $"Could not read '{path}': {ex.Message}";
            return null;
        }
    }

    /// <summary>
    /// The settings an earlier install left, for an install or repair to keep. On Windows at the default location they are kept only
    /// when the data folder already is the secured root and the file could only have been written by Administrators or SYSTEM: any user
    /// can create %ProgramData%\RemotePCDiagnostics before the first install, and settings planted there would otherwise choose the
    /// relay, the enrollment key and the consent rules of the elevated install. <paramref name="untrusted"/> says why they were ignored.
    /// </summary>
    public static AgentConfig? TryLoadTrustedConfig(out string? readError, out string? untrusted)
    {
        untrusted = null;
        readError = null;
        var path = ConfigPath();
        if (!File.Exists(path))
            return null;
        if (OperatingSystem.IsWindows() && string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(ConfigPathEnvVar)))
        {
            var dir = Path.GetDirectoryName(path) ?? ProgramDataDir();
            bool trusted;
            try
            {
                trusted = ProtectedStateFolder.IsSecuredRoot(dir) && ProtectedStateFolder.IsAdminOnlyFile(new FileInfo(path));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                trusted = false;
            }
            if (!trusted)
            {
                untrusted = $"'{path}' was not written by an administrator; its settings are ignored.";
                return null;
            }
        }
        return TryLoadConfig(out readError);
    }

    /// <summary>
    /// Writes <c>%ProgramData%\RemotePCDiagnostics\agent.json</c> with Administrators + SYSTEM write/read ACL protection.
    /// The parent <c>%ProgramData%\RemotePCDiagnostics</c> directory is taken over first (see <see cref="ProtectedStateFolder.SecureRoot"/>):
    /// owned by Administrators, <c>Users</c> ReadAndExecute so <c>RemotePCDiagnostics.Host.exe</c>'s <c>ProtectedStateFolder</c> check and
    /// cached-app execution both work. Never writes through a link: one at the folder refuses the write, one at the file or its temp file
    /// is removed first.
    /// </summary>
    public static void WriteSecuredConfig(AgentConfig config)
    {
        WriteAdminOnlyDataFile(ConfigPath(), config.ToJson());
        // Keep a copy of the token that survives uninstall, so a reinstall presents it again instead of being locked out.
        SaveCredentialBestEffort(config);
    }

    /// <summary>
    /// Writes <c>agent-last-update.json</c> beside <c>agent.json</c>, with the same Administrators + SYSTEM ACL.
    /// Enrollment fields in <c>agent.json</c> are not touched.
    /// </summary>
    public static void WriteLastUpdate(AgentLastUpdateRecord record) =>
        WriteAdminOnlyDataFile(AgentLayout.LastUpdatePath(), record.ToJson());

    /// <summary>
    /// The same JSON <see cref="WriteLastUpdate"/> stores, at an explicit path. The canonical data-folder file still
    /// goes through the admin-only writer. A test path does not take over that folder's permissions.
    /// </summary>
    internal static void WriteLastUpdateFile(string path, AgentLastUpdateRecord record)
    {
        var json = record.ToJson();
        if (string.Equals(Path.GetFullPath(path), Path.GetFullPath(AgentLayout.LastUpdatePath()), StringComparison.OrdinalIgnoreCase))
        {
            WriteAdminOnlyDataFile(path, json);
            return;
        }
        RemotePCDiagnostics.Core.AtomicFile.WriteAllText(path, json, createDirectory: true);
    }

    public static AgentLastUpdateRecord? TryLoadLastUpdate()
    {
        try
        {
            var path = AgentLayout.LastUpdatePath();
            return File.Exists(path) ? AgentLastUpdateRecord.Parse(File.ReadAllText(path)) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    internal static AgentLastUpdateRecord? ReadLastUpdateFile(string path)
    {
        try
        {
            return File.Exists(path) ? AgentLastUpdateRecord.Parse(File.ReadAllText(path)) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// Writes <c>agent-credential.json</c> (the token copy uninstall keeps) when <paramref name="config"/> has a token. Best effort:
    /// agent.json still holds the token, so a failure here only matters after an uninstall.
    /// </summary>
    public static void SaveCredentialBestEffort(AgentConfig config)
    {
        if (AgentCredential.From(config) is not { } credential)
            return;
        try
        {
            var path = AgentLayout.CredentialPath();
            if (File.Exists(path) && TryLoadTrustedCredential() is { } current
                && current.ToJson() == credential.ToJson())
                return;
            WriteAdminOnlyDataFile(path, credential.ToJson());
        }
        catch
        {
            // agent.json keeps the token; only a reinstall would miss this copy.
        }
    }

    /// <summary>
    /// The token copy an earlier install left, read with the same trust rule as <see cref="TryLoadTrustedConfig"/>: on Windows at the
    /// default location only when the data folder is the secured root and the file could only have been written by Administrators or
    /// SYSTEM. Null when it is missing, untrusted or damaged.
    /// </summary>
    public static AgentCredential? TryLoadTrustedCredential()
    {
        var path = AgentLayout.CredentialPath();
        try
        {
            if (!File.Exists(path))
                return null;
            if (OperatingSystem.IsWindows() && string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(ConfigPathEnvVar)))
            {
                var dir = Path.GetDirectoryName(path) ?? ProgramDataDir();
                if (!ProtectedStateFolder.IsSecuredRoot(dir) || !ProtectedStateFolder.IsAdminOnlyFile(new FileInfo(path)))
                    return null;
            }
            return AgentCredential.Parse(File.ReadAllText(path));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>An admin-only file in the data folder (agent.json, agent-credential.json): see <see cref="WriteSecuredConfig"/>.</summary>
    private static void WriteAdminOnlyDataFile(string path, string contents)
    {
        var dir = Path.GetDirectoryName(path) ?? ProgramDataDir();
        var defaultLocation = string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(ConfigPathEnvVar));

        if (OperatingSystem.IsWindows() && defaultLocation)
        {
            if (!ProtectedStateFolder.SecureRoot(dir, null))
                throw new IOException($"Not writing '{path}': '{dir}' could not be secured.");
            EnsureSessionsDirectory();
        }
        else
        {
            Directory.CreateDirectory(dir);
        }
        if (DataFolderGuard.IsLink(dir))
            throw new IOException($"Not writing '{path}': '{dir}' is a link.");
        // The real Linux Agent (root): the folder can be listed by everyone (the app reads the status file), the files only by root.
        if (OperatingSystem.IsLinux() && defaultLocation)
            File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        DataFolderGuard.RemoveLink(path);

        var tempPath = path + ".tmp";
        WriteNewFile(tempPath, "");
        if (OperatingSystem.IsWindows())
        {
            TryApplyAdminSystemOnlyFileAcl(tempPath);
        }
        else
        {
            // Holds the shop key and the agent token: the owner only (root for the real Agent, the person for a simulated PC's).
            File.SetUnixFileMode(tempPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        File.WriteAllText(tempPath, contents);
        try { RemotePCDiagnostics.Core.AtomicFile.MoveWithRetry(tempPath, path, overwrite: true); }
        finally { try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { } }

        if (OperatingSystem.IsWindows())
        {
            TryApplyAdminSystemOnlyFileAcl(path);
        }
    }

    /// <summary>Creates <paramref name="path"/> as a new file. Whatever was there (a file, a planted link) is removed first, never followed.</summary>
    private static void WriteNewFile(string path, string contents)
    {
        DataFolderGuard.ClearForNewFile(path);
        using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        using var writer = new StreamWriter(stream);
        writer.Write(contents);
    }

    public static string EnsureSessionsDirectory()
    {
        var dir = AgentLayout.SessionsDirectory();
        DataFolderGuard.RemoveLink(dir);
        Directory.CreateDirectory(dir);
        if (OperatingSystem.IsWindows() && string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(ConfigPathEnvVar)))
        {
            TryApplySessionsDirectoryAcl(dir);
        }
        return dir;
    }

    /// <summary>
    /// The sessions folder: every user may list it and create files in it, but not folders. Each file belongs to the user who created
    /// it (CREATOR OWNER): only that user, Administrators and SYSTEM can read, change or delete it, so one user can't read or tamper
    /// with another user's session file.
    /// </summary>
    public static void TryApplySessionsDirectoryAcl(string dirPath)
    {
        try
        {
            var dirInfo = new DirectoryInfo(dirPath);
            dirInfo.SetAccessControl(SessionsDirectorySecurity());
        }
        catch
        {
            // Non-elevated test directories or restricted filesystems keep default ACLs.
        }
    }

    internal static DirectorySecurity SessionsDirectorySecurity()
    {
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var creatorOwner = new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null);
        const InheritanceFlags all = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

        var security = new DirectorySecurity();
        security.SetOwner(admins);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
        // This folder only: list it and add files. No CreateDirectories, so no junctions can be made in it.
        security.AddAccessRule(new FileSystemAccessRule(users,
            FileSystemRights.ReadAndExecute | FileSystemRights.CreateFiles | FileSystemRights.Synchronize,
            InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(creatorOwner, FileSystemRights.FullControl,
            InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly, AccessControlType.Allow));
        return security;
    }

    private static void TryApplyAdminSystemOnlyFileAcl(string filePath)
    {
        try
        {
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);

            var fileInfo = new FileInfo(filePath);
            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, AccessControlType.Allow));
            fileInfo.SetAccessControl(security);
        }
        catch
        {
            // Best effort when running outside elevated Administrators/SYSTEM context in tests.
        }
    }

    /// <summary>
    /// Product version of the Host Setup just copied. The ProgramData app cache is not consulted: it can still name
    /// the build from before this install, which would leave an <c>installing</c> update from ever looking finished.
    /// </summary>
    public static string GetInstalledHostProductVersion()
    {
        var installed = TryFindLocalInstalledHostExe();
        return installed is null ? "" : ReadProductVersion(installed);
    }

    /// <summary>
    /// Version a remote update should compare and seal against. The installed Host wins over the ProgramData
    /// app cache, which can still name the build from before Setup copied the new files.
    /// </summary>
    public static string GetUpdateInstalledVersion()
    {
        var host = GetInstalledHostProductVersion();
        return string.IsNullOrWhiteSpace(host) ? GetInstalledOrCachedAppVersion() : host;
    }

    public static string GetInstalledOrCachedAppVersion()
    {
        var installed = TryFindLocalInstalledHostExe();
        if (installed is not null)
        {
            var version = ReadProductVersion(installed);
            if (!string.IsNullOrEmpty(version))
                return version;
        }

        var cached = GetCachedVersion(AppCacheRootDir());
        if (!string.IsNullOrEmpty(cached))
            return cached;

        // The Store package is checked last: the agent does not launch it, but its Host is the same CI build as the Setup exe's,
        // so its ProductVersion (1.2.0-ci.<run>.<attempt>+<commit>) lets Admin tell a Store PC about a newer build.
        var store = TryFindStoreHostExe();
        if (store is not null)
        {
            var version = ReadProductVersion(store);
            return string.IsNullOrEmpty(version) ? "installed" : version;
        }

        return installed is not null ? "installed" : "";
    }

    private static string ReadProductVersion(string path)
    {
        try
        {
            var info = System.Diagnostics.FileVersionInfo.GetVersionInfo(path);
            if (!string.IsNullOrWhiteSpace(info.ProductVersion))
            {
                var plus = info.ProductVersion.IndexOf('+');
                return plus > 0 ? info.ProductVersion[..plus] : info.ProductVersion;
            }
            if (!string.IsNullOrWhiteSpace(info.FileVersion))
                return info.FileVersion;
        }
        catch
        {
            // Ignore version inspection errors.
        }
        return "";
    }

    public static string GetCachedVersion(string appRoot)
    {
        if (!Directory.Exists(appRoot))
            return "";

        var folders = new List<CachedFolder>();
        try
        {
            foreach (var subDir in Directory.EnumerateDirectories(appRoot))
            {
                var name = Path.GetFileName(subDir);
                if (string.IsNullOrEmpty(name))
                    continue;

                var entryPath = Path.Combine(subDir, "RemotePCDiagnostics.Host.exe");
                var entryRecordPath = Path.Combine(subDir, AppCache.RecordFileName("RemotePCDiagnostics.Host.exe"));
                string? zipRecord = null;
                if (Directory.EnumerateFiles(subDir, "*.zip.sha256").FirstOrDefault() is { } shaFile)
                    zipRecord = SafeReadText(shaFile);
                var entryRecord = File.Exists(entryRecordPath) ? SafeReadText(entryRecordPath) : null;
                folders.Add(new CachedFolder(name, File.Exists(entryPath), zipRecord, entryRecord));
            }
        }
        catch
        {
            return "";
        }

        return AppCache.PickCachedVersion(folders);
    }

    public static string? TryFindLocalInstalledHostExe()
    {
#if DEBUG
        var overrideExe = Environment.GetEnvironmentVariable(HostExeEnvVar)?.Trim();
        if (!string.IsNullOrEmpty(overrideExe) && File.Exists(overrideExe))
            return Path.GetFullPath(overrideExe);
#endif

        var candidates = new List<string>
        {
            Path.Combine(AppContext.BaseDirectory, "RemotePCDiagnostics.Host.exe"),
        };

        var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrEmpty(pf))
        {
            candidates.Add(Path.Combine(pf, "RemotePCDiagnostics", "RemotePCDiagnostics.Host.exe"));
            candidates.Add(Path.Combine(pf, "Remote PC Diagnostics", "RemotePCDiagnostics.Host.exe"));
        }

        var pfx86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        if (!string.IsNullOrEmpty(pfx86))
        {
            candidates.Add(Path.Combine(pfx86, "RemotePCDiagnostics", "RemotePCDiagnostics.Host.exe"));
            candidates.Add(Path.Combine(pfx86, "Remote PC Diagnostics", "RemotePCDiagnostics.Host.exe"));
        }

        foreach (var candidate in candidates)
        {
            if (File.Exists(candidate))
                return candidate;
        }

        return null;
    }

    /// <summary>An installed Store edition of the app: its package family and where it is installed.</summary>
    public sealed record StoreAppPackage(string FamilyName, string AppsRoot, string InstallDir, string HostExe);

    /// <summary>
    /// The Store edition of the app installed for any user, found by its folder under <c>Program Files\WindowsApps</c> (a package
    /// installed for one user isn't in the HKLM package repository). Only RPCD's own package names count, and when this Agent was
    /// built with the Store publisher (<see cref="StorePublisherId"/>), only that publisher's package. Newest version wins. Null when
    /// there is none or anything fails.
    /// </summary>
    public static StoreAppPackage? TryFindStoreAppPackage()
    {
        if (!OperatingSystem.IsWindows())
            return null;
        try
        {
            var appsRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
            if (!Directory.Exists(appsRoot))
                return null;
            var pin = StorePublisherId;
            RemotePCDiagnostics.Core.Session.StorePackageIdentity.FullName? best = null;
            string? bestDir = null;
            foreach (var dir in Directory.EnumerateDirectories(appsRoot))
            {
                var folder = Path.GetFileName(dir);
                if (!AgentRemoval.IsDesktopMsixPackage(folder))
                    continue;
                var parsed = RemotePCDiagnostics.Core.Session.StorePackageIdentity.ParseFullName(folder);
                if (parsed is null || (pin is not null && !string.Equals(parsed.PublisherId, pin, StringComparison.OrdinalIgnoreCase)))
                    continue;
                if (!File.Exists(Path.Combine(dir, RemotePCDiagnostics.Core.Session.StorePackageIdentity.HostExeName)))
                    continue;
                if (best is null || parsed.Version > best.Version)
                {
                    best = parsed;
                    bestDir = dir;
                }
            }
            return best is null || bestDir is null
                ? null
                : new StoreAppPackage(best.FamilyName, appsRoot, bestDir, Path.Combine(bestDir, RemotePCDiagnostics.Core.Session.StorePackageIdentity.HostExeName));
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// The publisher ID of the Store package this Agent trusts, from the <c>RpcdStorePublisher</c> build property (the Partner Center
    /// Publisher, <c>CN=…</c>). Null when the build didn't set it: then any of RPCD's own package names in WindowsApps counts.
    /// </summary>
    public static string? StorePublisherId { get; } = ReadStorePublisherId();

    private static string? ReadStorePublisherId()
    {
        var publisher = typeof(AgentPaths).Assembly
            .GetCustomAttributes(typeof(System.Reflection.AssemblyMetadataAttribute), false)
            .OfType<System.Reflection.AssemblyMetadataAttribute>()
            .FirstOrDefault(a => a.Key == "RpcdStorePublisher")?.Value;
        return string.IsNullOrWhiteSpace(publisher) ? null : RemotePCDiagnostics.Core.Session.StorePackageIdentity.PublisherId(publisher.Trim());
    }

    /// <summary>
    /// <c>RemotePCDiagnostics.Host.exe</c> in the newest installed Store package (under <c>Program Files\WindowsApps</c>), found
    /// through the package repository in HKLM. Null when the Store app is not installed or anything fails.
    /// </summary>
    public static string? TryFindStoreHostExe()
    {
        if (!OperatingSystem.IsWindows())
            return null;
        try
        {
            using var baseKey = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64);
            using var packages = baseKey.OpenSubKey(DesktopInstallProbe.RepositoryPackagesKey);
            if (packages is null || AgentRemoval.NewestDesktopMsixPackage(packages.GetSubKeyNames()) is not { } package)
                return null;
            using var key = packages.OpenSubKey(package);
            if (key?.GetValue("PackageRootFolder") is not string root || string.IsNullOrWhiteSpace(root))
                return null;
            var exe = Path.Combine(root.Trim(), "RemotePCDiagnostics.Host.exe");
            return File.Exists(exe) ? exe : null;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Locates an already-installed <c>RemotePCDiagnostics.Host.exe</c>, a verified cached copy under
    /// <c>%ProgramData%\RemotePCDiagnostics\app\</c>, or downloads and verifies the latest signed GitHub release.
    /// </summary>
    public static async Task<(string? ExePath, string? Error)> ResolveOrDownloadHostAsync(
        HttpClient http,
        Func<PeakSWC.RemoteWebView.Agent.LaunchStage, string, int, Task> reportStageAsync,
        CancellationToken ct)
    {
        var localInstalled = TryFindLocalInstalledHostExe();
        if (localInstalled is not null)
            return (localInstalled, null);

        var appRoot = AppCacheRootDir();
        var existingCachedVersion = GetCachedVersion(appRoot);
        if (!string.IsNullOrEmpty(existingCachedVersion))
        {
            var cachedExe = Path.Combine(appRoot, existingCachedVersion, "RemotePCDiagnostics.Host.exe");
            if (VerifyEntryHash(cachedExe))
                return (cachedExe, null);
        }

        if (!ManifestSignature.IsKeyConfigured(ManifestKey.PublicKeyPem))
            return await InstallFromVerifiedGitHubSetupAsync(http, reportStageAsync, ct).ConfigureAwait(false);

        await reportStageAsync(PeakSWC.RemoteWebView.Agent.LaunchStage.StageVerifying, "Checking latest release manifest...", 0).ConfigureAwait(false);

        byte[] manifestBytes;
        string signatureText;
        try
        {
            manifestBytes = await FetchFollowingAllowedRedirectsAsync(http, new Uri(ReleaseUrls.ManifestUrl), ct).ConfigureAwait(false);
            var sigBytes = await FetchFollowingAllowedRedirectsAsync(http, new Uri(ReleaseUrls.SignatureUrl), ct).ConfigureAwait(false);
            signatureText = System.Text.Encoding.UTF8.GetString(sigBytes);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return (null, $"Could not fetch release manifest: {ex.Message}");
        }

        if (!ManifestSignature.Verify(manifestBytes, signatureText, ManifestKey.PublicKeyPem))
        {
            return (null, "Release manifest signature verification failed.");
        }

        var manifest = ReleaseManifest.Parse(manifestBytes, out var manifestError);
        if (manifest is null)
            return (null, manifestError);

        Directory.CreateDirectory(appRoot);
        var versionDir = Path.Combine(appRoot, manifest.Version);
        var entryPath = Path.Combine(versionDir, manifest.Entry);
        var zipRecordPath = Path.Combine(versionDir, AppCache.RecordFileName(manifest.File));
        var entryRecordPath = Path.Combine(versionDir, AppCache.RecordFileName(manifest.Entry));

        var folder = Directory.Exists(versionDir)
            ? new CachedFolder(
                manifest.Version,
                File.Exists(entryPath),
                SafeReadText(zipRecordPath),
                SafeReadText(entryRecordPath))
            : null;

        if (AppCache.IsUsable(manifest, folder) && VerifyEntryHash(entryPath))
            return (entryPath, null);

        var stagingDir = versionDir + AppCache.StagingSuffix;
        if (Directory.Exists(stagingDir))
            Directory.Delete(stagingDir, recursive: true);
        Directory.CreateDirectory(stagingDir);

        var tempZip = Path.Combine(stagingDir, AppCache.DownloadFileName);
        try
        {
            await DownloadToFileWithProgressAsync(
                http,
                new Uri(manifest.Url),
                tempZip,
                manifest.Size,
                async (done, total) =>
                {
                    var (text, pct) = AppCache.Progress(done, total);
                    await reportStageAsync(PeakSWC.RemoteWebView.Agent.LaunchStage.StageDownloading, text, pct).ConfigureAwait(false);
                },
                ct).ConfigureAwait(false);

            await reportStageAsync(PeakSWC.RemoteWebView.Agent.LaunchStage.StageVerifying, "Verifying SHA-256 checksum...", 100).ConfigureAwait(false);

            var actualZipHash = ComputeFileSha256Hex(tempZip);
            if (!string.Equals(actualZipHash, manifest.Sha256, StringComparison.OrdinalIgnoreCase))
                return (null, "Downloaded archive SHA-256 did not match the signed release manifest.");

            await ZipFile.ExtractToDirectoryAsync(tempZip, stagingDir, overwriteFiles: true, ct).ConfigureAwait(false);
            File.Delete(tempZip);

            var stagedEntry = Path.Combine(stagingDir, manifest.Entry);
            if (!File.Exists(stagedEntry))
                return (null, $"Extracted release did not contain '{manifest.Entry}'.");

            var entrySha = ComputeFileSha256Hex(stagedEntry);
            await File.WriteAllTextAsync(Path.Combine(stagingDir, AppCache.RecordFileName(manifest.File)), AppCache.FormatRecord(actualZipHash, manifest.File), ct).ConfigureAwait(false);
            await File.WriteAllTextAsync(Path.Combine(stagingDir, AppCache.RecordFileName(manifest.Entry)), AppCache.FormatRecord(entrySha, manifest.Entry), ct).ConfigureAwait(false);

            if (Directory.Exists(versionDir))
                Directory.Delete(versionDir, recursive: true);
            Directory.Move(stagingDir, versionDir);

            var siblings = Directory.GetDirectories(appRoot).Select(Path.GetFileName).Where(n => !string.IsNullOrEmpty(n)).Cast<string>();
            foreach (var obsolete in AppCache.FoldersToDelete(siblings, manifest.Version))
            {
                try { Directory.Delete(Path.Combine(appRoot, obsolete), recursive: true); } catch { }
            }

            return (entryPath, null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            try { if (Directory.Exists(stagingDir)) Directory.Delete(stagingDir, recursive: true); } catch { }
            return (null, $"Failed to download or verify Remote PC Diagnostics: {ex.Message}");
        }
    }

    private static bool VerifyEntryHash(string entryPath)
    {
        if (!File.Exists(entryPath))
            return false;
        var recordPath = entryPath + ".sha256";
        var expected = AppCache.ParseRecord(SafeReadText(recordPath), Path.GetFileName(entryPath));
        if (expected is null)
            return false;
        var actual = ComputeFileSha256Hex(entryPath);
        return string.Equals(expected, actual, StringComparison.OrdinalIgnoreCase);
    }

    private static string ComputeFileSha256Hex(string path)
    {
        using var stream = File.OpenRead(path);
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(stream, hash);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static async Task<byte[]> FetchFollowingAllowedRedirectsAsync(HttpClient http, Uri uri, CancellationToken ct)
    {
        var current = uri;
        for (var hop = 0; hop <= ReleaseUrls.MaxRedirects; hop++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, current);
            using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if ((int)resp.StatusCode is >= 300 and < 400)
            {
                var next = ReleaseUrls.ResolveRedirect(current, resp.Headers.Location)
                    ?? throw new InvalidOperationException("Release redirect pointed to an untrusted host.");
                current = next;
                continue;
            }
            resp.EnsureSuccessStatusCode();
            return await resp.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
        }
        throw new InvalidOperationException("Too many redirects while fetching release asset.");
    }

    private static async Task DownloadToFileWithProgressAsync(
        HttpClient http,
        Uri uri,
        string destinationFile,
        long expectedTotal,
        Func<long, long, Task> onProgress,
        CancellationToken ct)
    {
        var current = uri;
        for (var hop = 0; hop <= ReleaseUrls.MaxRedirects; hop++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, current);
            using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if ((int)resp.StatusCode is >= 300 and < 400)
            {
                var next = ReleaseUrls.ResolveRedirect(current, resp.Headers.Location)
                    ?? throw new InvalidOperationException("Download redirect pointed to an untrusted host.");
                current = next;
                continue;
            }

            resp.EnsureSuccessStatusCode();
            var total = resp.Content.Headers.ContentLength ?? expectedTotal;
            await using var src = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            await using var dst = File.Create(destinationFile);
            var buffer = new byte[65536];
            long done = 0;
            var lastReport = DateTime.UtcNow;

            while (true)
            {
                var read = await src.ReadAsync(buffer, ct).ConfigureAwait(false);
                if (read == 0)
                    break;
                if (done + read > ReleaseManifest.MaxSize)
                    throw new InvalidOperationException("Download exceeded maximum permitted size.");
                await dst.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                done += read;
                if ((DateTime.UtcNow - lastReport).TotalMilliseconds >= 500)
                {
                    lastReport = DateTime.UtcNow;
                    await onProgress(done, total).ConfigureAwait(false);
                }
            }

            await onProgress(done, total).ConfigureAwait(false);
            return;
        }

        throw new InvalidOperationException("Too many redirects while downloading release archive.");
    }

    private static async Task<(string? ExePath, string? Error)> InstallFromVerifiedGitHubSetupAsync(
        HttpClient http,
        Func<PeakSWC.RemoteWebView.Agent.LaunchStage, string, int, Task> reportStageAsync,
        CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            return (null, RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Update.WindowsOnly"));

        var channel = GetAgentVersion().Contains("-ci.", StringComparison.OrdinalIgnoreCase) ? "prerelease" : "stable";
        await reportStageAsync(PeakSWC.RemoteWebView.Agent.LaunchStage.StageVerifying, $"Checking latest {channel} RPCD release...", 0).ConfigureAwait(false);

        RpcdReleaseFetch release;
        try
        {
            release = await RpcdGitHubRelease.FetchAsync(http, channel, explicitVersion: null, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return (null, RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Update.CheckReleaseFailed", ex.Message));
        }

        if (release.Error is not null || release.Choice is null)
            return (null, release.Error ?? "No RPCD installer was published.");

        var target = release.Choice.Version;
        var stagingDir = AgentSelfUpdater.StagingDirectory();
        try
        {
            AgentSelfUpdater.PrepareStaging(stagingDir);
        }
        catch (Exception ex)
        {
            return (null, $"Could not prepare installer staging directory: {ex.Message}");
        }

        var packageDir = Path.Combine(stagingDir, Guid.NewGuid().ToString("N"));
        try
        {
            await reportStageAsync(PeakSWC.RemoteWebView.Agent.LaunchStage.StageDownloading, $"Downloading Remote PC Diagnostics {target}...", 0).ConfigureAwait(false);
            var lastReportedPct = -1;
            var installerPath = await AppUpdateInstaller.DownloadAndVerifyAsync(
                http,
                release.Choice.InstallerUrl,
                release.Choice.Sha256Url,
                packageDir,
                progress =>
                {
                    var pct = Math.Clamp(progress.Percent ?? 0, 0, 100);
                    if (pct != lastReportedPct && (pct == 100 || pct - lastReportedPct >= 5))
                    {
                        lastReportedPct = pct;
                        _ = reportStageAsync(PeakSWC.RemoteWebView.Agent.LaunchStage.StageDownloading, RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Update.DownloadingPercent", target, pct), pct);
                    }
                },
                ct).ConfigureAwait(false);

            await reportStageAsync(PeakSWC.RemoteWebView.Agent.LaunchStage.StageVerifying, "Verifying installer signature...", 100).ConfigureAwait(false);
            await UpdatePublisher.VerifyAsync(installerPath, ct).ConfigureAwait(false);

            var logPath = Path.Combine(stagingDir, RpcdSetupLog.FileName);
            try
            {
                if (File.Exists(logPath))
                    File.Delete(logPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

            // agentMsiPath: null keeps this running agent service alive so the launch stream stays connected.
            var arguments = AppUpdateInstaller.BuildSetupArguments(
                verySilent: true,
                agentMsiPath: null,
                relaunchArguments: null,
                preserveAgentSettings: true,
                logPath: logPath,
                forceCloseApplications: true);

            await reportStageAsync(PeakSWC.RemoteWebView.Agent.LaunchStage.StageStarting, $"Installing Remote PC Diagnostics {target}...", 100).ConfigureAwait(false);
            var exit = await AgentSelfUpdater.StartAndWaitAsync(installerPath, arguments, stagingDir, log: null, ct).ConfigureAwait(false);
            if (exit != 0)
            {
                var meaning = InnoSetupExitCodes.Describe(exit);
                return (null, RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Update.InstallerExitCode", exit, meaning));
            }

            var installed = TryFindLocalInstalledHostExe();
            return installed is not null
                ? (installed, null)
                : (null, RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Update.HostNotFoundAfterInstall"));
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return (null, RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Update.InstallFailed", ex.Message));
        }
        finally
        {
            try
            {
                if (Directory.Exists(packageDir))
                    Directory.Delete(packageDir, recursive: true);
            }
            catch { }
        }
    }

    private static string? SafeReadText(string path)
    {
        try { return File.Exists(path) ? File.ReadAllText(path) : null; }
        catch { return null; }
    }
}
