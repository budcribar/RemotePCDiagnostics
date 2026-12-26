using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using RemotePCDiagnostics.Core;

using ILogger = Microsoft.Extensions.Logging.ILogger;
using RemotePCDiagnostics.Logging;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// Secures %ProgramData%\RemotePCDiagnostics (everyone may read, only Administrators and SYSTEM may change) and its state folder
/// (Administrators and SYSTEM only), owned by Administrators. Windows lets any user create folders under %ProgramData%, so a folder
/// that already exists isn't trusted as is: one that is owned by someone else or grants more is taken back (owner and permissions
/// reset). A state folder that wasn't ours is set aside as state.untrusted-&lt;time&gt; and replaced, since anything in it could be forged.
/// </summary>
public static class ProtectedStateFolder
{
    private static readonly SecurityIdentifier Admins = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier LocalSystem = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);
    private const FileSystemRights ReadOnly = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;

    /// <summary>Returns false (after logging why) when either folder couldn't be secured.</summary>
    public static bool Ensure(ILogger? log) => Ensure(ProtectedState.AppDataFolder(), ProtectedState.Folder(), log);

    public static bool Ensure(string appFolder, string stateFolder, ILogger? log)
    {
        try
        {
            if (!SecureRoot(appFolder, log)) return false;
            ScrubOnce(appFolder, log);
            DataFolderGuard.RemoveLink(stateFolder, log);
            var state = new DirectoryInfo(stateFolder);
            state.Create(Wanted(readers: false)); // does nothing when it already exists
            if (TryIsSecure(state, readers: false)) return true;

            var aside = $"{stateFolder}.untrusted-{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..6]}";
            try
            {
                Directory.Move(stateFolder, aside);
                log.Warn($"Protected state: {stateFolder} wasn't created by this app or was opened up; moved it to {aside}");
                state = new DirectoryInfo(stateFolder);
                state.Create(Wanted(readers: false));
                if (TryIsSecure(state, readers: false)) return true;
                log.Warn($"Protected state: {stateFolder} is still not secure after replacing it");
                return false;
            }
            catch (Exception moveEx) when (moveEx is IOException or UnauthorizedAccessException)
            {
                // A file inside the folder (such as rpcd-update.lock or a log) may be open, preventing rename.
                // Take ownership, lock down the ACLs in place, and scrub any non-admin files or links inside it.
                log.Warn($"Protected state: couldn't move {stateFolder} aside ({moveEx.Message}); securing it in place");
                if (!SecureInPlace(stateFolder, readers: false, log)) return false;
                DataFolderGuard.Scrub(stateFolder, Path.Combine(appFolder, RemotePCDiagnostics.Agent.Core.AgentLayout.SessionsFolderName), log);
                return TryIsSecure(new DirectoryInfo(stateFolder), readers: false);
            }
        }
        catch (Exception ex)
        {
            log.Warn($"Protected state: couldn't secure {stateFolder}: {ex.Message}");
            return false;
        }
    }

    private static int _scrubbed;

    /// <summary>
    /// Removes a link at <paramref name="appFolder"/> (the link only: a junction there would make the reset below take over its
    /// target), then makes it ours: created if missing, owned by Administrators, everyone may read, only Administrators and SYSTEM may
    /// change. Returns false (after logging why) when it couldn't.
    /// </summary>
    public static bool SecureRoot(string appFolder, ILogger? log)
    {
        try
        {
            DataFolderGuard.RemoveLink(appFolder, log);
            return SecureInPlace(appFolder, readers: true, log);
        }
        catch (Exception ex)
        {
            log.Warn($"Protected state: couldn't secure {appFolder}: {ex.Message}");
            return false;
        }
    }

    /// <summary>Once per process (the app asks the Agent to prepare the machine every time it connects).</summary>
    private static void ScrubOnce(string appFolder, ILogger? log)
    {
        if (Interlocked.Exchange(ref _scrubbed, 1) == 1) return;
        try
        {
            DataFolderGuard.Scrub(appFolder, Path.Combine(appFolder, RemotePCDiagnostics.Agent.Core.AgentLayout.SessionsFolderName), log);
        }
        catch (Exception ex)
        {
            Interlocked.Exchange(ref _scrubbed, 0);
            log.Warn($"Protected state: couldn't check the contents of {appFolder}: {ex.Message}");
        }
    }

    private static bool SecureInPlace(string path, bool readers, ILogger? log)
    {
        var dir = new DirectoryInfo(path);
        dir.Create(Wanted(readers));
        if (TryIsSecure(dir, readers)) return true;
        log.Info($"Protected state: resetting the owner and permissions of {path}");
        using (Privileges.TryEnable("SeTakeOwnershipPrivilege", "SeRestorePrivilege"))
        {
            if (!TryIsOwnedByAdminOrSystem(dir))
            {
                var owner = new DirectorySecurity();
                owner.SetOwner(Admins);
                dir.SetAccessControl(owner); // owner only: needs SeTakeOwnership when someone else owns it
            }
            dir.SetAccessControl(Wanted(readers, setOwner: false));
        }
        if (TryIsSecure(dir, readers)) return true;
        log.Warn($"Protected state: {path} is still not secure after resetting it");
        return false;
    }

    private static DirectorySecurity Wanted(bool readers, bool setOwner = true)
    {
        const InheritanceFlags all = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        var s = new DirectorySecurity();
        if (setOwner) s.SetOwner(Admins);
        s.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        s.AddAccessRule(new FileSystemAccessRule(Admins, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
        s.AddAccessRule(new FileSystemAccessRule(LocalSystem, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
        if (readers) s.AddAccessRule(new FileSystemAccessRule(Users, FileSystemRights.ReadAndExecute, all, PropagationFlags.None, AccessControlType.Allow));
        return s;
    }

    private static bool TryIsSecure(DirectoryInfo dir, bool readers)
    {
        try { return IsSecure(dir, readers); }
        catch (UnauthorizedAccessException) { return false; }
    }

    private static bool TryIsOwnedByAdminOrSystem(DirectoryInfo dir)
    {
        try
        {
            var acl = dir.GetAccessControl(AccessControlSections.Owner);
            return acl.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner
                && (owner.Equals(Admins) || owner.Equals(LocalSystem));
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>Owned by Administrators or SYSTEM, no inherited permissions, no deny rules, and only Administrators and SYSTEM may change
    /// anything (with <paramref name="readers"/>, others may read; without it, others get nothing).</summary>
    internal static bool IsSecure(DirectoryInfo dir, bool readers)
    {
        var acl = dir.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
        if (acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !(owner.Equals(Admins) || owner.Equals(LocalSystem))) return false;
        if (!acl.AreAccessRulesProtected) return false;
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow) return false;
            var who = (SecurityIdentifier)rule.IdentityReference;
            if (who.Equals(Admins) || who.Equals(LocalSystem)) continue;
            if (!readers || (rule.FileSystemRights & ~ReadOnly) != 0) return false;
        }
        return true;
    }

    /// <summary>
    /// Whether <paramref name="file"/> could only have been written by Administrators or SYSTEM: owned by one of them, not a link,
    /// and nobody else is allowed to change it. Used before trusting settings left by an earlier install.
    /// </summary>
    internal static bool IsAdminOnlyFile(FileInfo file)
    {
        if ((file.Attributes & FileAttributes.ReparsePoint) != 0) return false;
        var acl = file.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
        if (acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !(owner.Equals(Admins) || owner.Equals(LocalSystem))) return false;
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow) continue;
            var who = (SecurityIdentifier)rule.IdentityReference;
            if (who.Equals(Admins) || who.Equals(LocalSystem)) continue;
            if ((rule.FileSystemRights & ~ReadOnly) != 0) return false;
        }
        return true;
    }

    /// <summary>Whether <paramref name="appFolder"/> already is the secured root (<see cref="SecureRoot"/>), checked without changing it.</summary>
    internal static bool IsSecuredRoot(string appFolder)
    {
        var dir = new DirectoryInfo(appFolder);
        return dir.Exists && (dir.Attributes & FileAttributes.ReparsePoint) == 0 && IsSecure(dir, readers: true);
    }

    /// <summary>Turns token privileges on for a block and puts them back as they were.</summary>
    private sealed class Privileges : IDisposable
    {
        private readonly SafeAccessTokenHandle _token;
        private readonly byte[] _previous;

        private Privileges(SafeAccessTokenHandle token, byte[] previous) { _token = token; _previous = previous; }

        public static Privileges? TryEnable(params string[] names)
        {
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out var token))
                return null;
            var luids = new List<long>(names.Length);
            for (var i = 0; i < names.Length; i++)
            {
                if (LookupPrivilegeValue(null, names[i], out var luid))
                    luids.Add(luid);
            }
            if (luids.Count == 0)
            {
                token.Dispose();
                return null;
            }
            var size = 4 + luids.Count * 12;
            var wanted = new byte[size];
            BitConverter.GetBytes(luids.Count).CopyTo(wanted, 0);
            for (var i = 0; i < luids.Count; i++)
            {
                BitConverter.GetBytes(luids[i]).CopyTo(wanted, 4 + i * 12);
                BitConverter.GetBytes(SE_PRIVILEGE_ENABLED).CopyTo(wanted, 4 + i * 12 + 8);
            }
            var previous = new byte[size];
            if (!AdjustTokenPrivileges(token, false, wanted, size, previous, out _))
            {
                token.Dispose();
                return null;
            }
            // ERROR_NOT_ALL_ASSIGNED (1300) is expected when the token lacks one of the requested privileges;
            // any privileges present in the token are still enabled and will be restored on Dispose.
            return new Privileges(token, previous);
        }

        public void Dispose()
        {
            AdjustTokenPrivileges(_token, false, _previous, 0, null, out _);
            _token.Dispose();
        }
    }

    private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020, TOKEN_QUERY = 0x0008, SE_PRIVILEGE_ENABLED = 0x2;

    [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValue(string? system, string name, out long luid);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token, bool disableAll, byte[] newState, int length, byte[]? previous, out int returnLength);
}
