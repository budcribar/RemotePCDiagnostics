using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace RemotePCDiagnostics.Agent.Grpc.Transport;

public sealed record PeerInfo(
    string Summary,
    int? ClientPid,
    uint? ClientUid,
    string? ClientExePath,
    bool? IsAdministrator,
    string TransportDetail,
    uint? ClientSessionId = null,
    string? ClientPackageFamilyName = null,
    bool IsRemotePipeClient = false);

/// <summary>
/// Zero-reflection peer identity helpers called directly by <see cref="IpcConnectionListenerFactory"/>
/// on the owned <see cref="NamedPipeServerStream"/> (Windows) or <see cref="Socket"/> (Linux).
/// Includes full UAC split-token administrator evaluation and session/package inspection.
/// </summary>
public static class PeerIdentity
{
    public static readonly object ContextItemKey = new();
    public static readonly object PeerAccessorKey = new();

    public const int TokenElevationTypeDefault = 1;
    public const int TokenElevationTypeFull = 2;
    public const int TokenElevationTypeLimited = 3;

    private const int TokenGroupsClass = 2;
    private const int TokenElevationTypeClass = 18;
    private const int TokenLinkedTokenClass = 19;
    private const uint SE_GROUP_ENABLED = 0x00000004;
    private const uint SE_GROUP_USE_FOR_DENY_ONLY = 0x00000010;

    /// <summary>
    /// Pure UAC split-token administrator evaluation:
    /// - Enabled <c>BUILTIN\Administrators</c> group on the current token => true.
    /// - Filtered split token (<see cref="TokenElevationTypeLimited"/>) => true ONLY when the linked elevated
    ///   token also has an enabled <c>BUILTIN\Administrators</c> group.
    /// - Otherwise => false (fail closed).
    /// </summary>
    public static bool EvaluateTokenIsAdministrator(
        bool currentTokenHasEnabledAdmin,
        int? elevationType,
        bool? linkedTokenHasEnabledAdmin)
    {
        if (currentTokenHasEnabledAdmin)
            return true;
        if (elevationType == TokenElevationTypeLimited)
            return linkedTokenHasEnabledAdmin == true;
        return false;
    }

    public static uint? GetActiveConsoleSessionId()
    {
        if (!OperatingSystem.IsWindows())
            return null;

        return WTSGetActiveConsoleSessionId();
    }

    public static PeerInfo InspectNamedPipeBasic(NamedPipeServerStream pipe)
    {
        if (!OperatingSystem.IsWindows())
            return new PeerInfo("non-windows", null, null, null, null, "windows-named-pipe");

        var isRemote = IsRemoteNamedPipeClient(pipe.SafePipeHandle);
        int? clientPid = null;
        string? exePath = null;
        uint? sessionId = null;
        string? packageFamilyName = null;

        if (GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid) && pid != 0)
        {
            clientPid = (int)pid;
            exePath = TryGetProcessExePath(pid);
            if (ProcessIdToSessionId(pid, out var pidSessionId))
                sessionId = pidSessionId;
            packageFamilyName = TryQueryProcessPackageFamilyName(pid);
        }

        if (sessionId is null && GetNamedPipeClientSessionId(pipe.SafePipeHandle, out var pipeSessionId))
            sessionId = pipeSessionId;

        var summary = $"pid={clientPid?.ToString() ?? "?"} session={sessionId?.ToString() ?? "?"} exe={exePath ?? "?"} pkg={packageFamilyName ?? "-"} remote={isRemote} user=? admin=?";
        return new PeerInfo(
            summary,
            clientPid,
            null,
            exePath,
            null,
            "windows-named-pipe",
            ClientSessionId: sessionId,
            ClientPackageFamilyName: packageFamilyName,
            IsRemotePipeClient: isRemote);
    }

    public static PeerInfo InspectNamedPipeWithImpersonation(NamedPipeServerStream pipe, PeerInfo basic)
    {
        if (!OperatingSystem.IsWindows())
            return basic;

        bool? isAdmin = null;
        string? userName = null;
        try
        {
            // Don't read id.Name while acting as the caller: .NET's getter keeps the caller's token in the ExecutionContext, and
            // everything the request starts afterwards (Task.Run, awaits) would run as the caller instead of as the Agent.
            SecurityIdentifier? user = null;
            pipe.RunAsClient(() =>
            {
                if (!OperatingSystem.IsWindows())
                    return;

                using var id = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
                user = id.User;
                isAdmin = TokenIsAdministrator(id);
            });
            userName = AccountName(user);
        }
        catch (Exception ex)
        {
            userName = $"impersonation-note: {ex.GetType().Name}: {ex.Message}";
            isAdmin = false; // fail closed
        }

        var summary = $"pid={basic.ClientPid?.ToString() ?? "?"} session={basic.ClientSessionId?.ToString() ?? "?"} exe={basic.ClientExePath ?? "?"} pkg={basic.ClientPackageFamilyName ?? "-"} remote={basic.IsRemotePipeClient} user={userName ?? "?"} admin={isAdmin?.ToString() ?? "?"}";
        return basic with { Summary = summary, IsAdministrator = isAdmin };
    }

    /// <summary>The account's name for the log, or its SID when Windows can't name it.</summary>
    [SupportedOSPlatform("windows")]
    private static string? AccountName(SecurityIdentifier? user)
    {
        try { return user?.Translate(typeof(NTAccount)).Value; }
        catch (SystemException) { return user?.Value; }
    }

    public static PeerInfo InspectUnixSocket(Socket socket)
    {
        if (!OperatingSystem.IsLinux())
            return new PeerInfo("non-linux", null, null, null, null, "linux-uds");

        try
        {
            var cred = new UCred();
            var size = Marshal.SizeOf<UCred>();
            var fd = (int)socket.Handle;
            var rc = getsockopt(fd, SOL_SOCKET, SO_PEERCRED, ref cred, ref size);
            if (rc != 0)
            {
                var err = Marshal.GetLastPInvokeError();
                return new PeerInfo($"SO_PEERCRED failed (errno={err})", null, null, null, null, "linux-uds");
            }

            var exePath = TryReadProcExe(cred.Pid);
            var isRoot = cred.Uid == 0;
            return new PeerInfo(
                Summary: $"pid={cred.Pid} uid={cred.Uid} gid={cred.Gid} exe={exePath ?? "?"} root={isRoot}",
                ClientPid: cred.Pid,
                ClientUid: cred.Uid,
                ClientExePath: exePath,
                IsAdministrator: isRoot,
                TransportDetail: "linux-uds");
        }
        catch (Exception ex)
        {
            return new PeerInfo($"SO_PEERCRED error: {ex.Message}", null, null, null, null, "linux-uds");
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool TokenIsAdministrator(WindowsIdentity identity)
    {
        var safeToken = identity.AccessToken;
        var currentHasAdmin = TokenHasEnabledAdministratorsGroup(safeToken);
        if (currentHasAdmin)
            return true;

        int? elevationType = GetTokenInformation(safeToken, TokenElevationTypeClass, out var elev, sizeof(int), out _)
            ? elev
            : null;

        bool? linkedHasAdmin = null;
        if (elevationType == TokenElevationTypeLimited)
            linkedHasAdmin = TryCheckLinkedTokenHasEnabledAdministratorsGroup(safeToken);

        return EvaluateTokenIsAdministrator(currentHasAdmin, elevationType, linkedHasAdmin);
    }

    [SupportedOSPlatform("windows")]
    private static bool? TryCheckLinkedTokenHasEnabledAdministratorsGroup(SafeAccessTokenHandle tokenHandle)
    {
        var size = IntPtr.Size;
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetTokenInformationPtr(tokenHandle, TokenLinkedTokenClass, buf, size, out _))
                return null;
            var linkedToken = Marshal.ReadIntPtr(buf);
            if (linkedToken == IntPtr.Zero)
                return null;
            using var linkedSafe = new SafeAccessTokenHandle(linkedToken);
            return TokenHasEnabledAdministratorsGroup(linkedSafe);
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool TokenHasEnabledAdministratorsGroup(SafeAccessTokenHandle tokenHandle)
    {
        GetTokenInformationPtr(tokenHandle, TokenGroupsClass, IntPtr.Zero, 0, out var needed);
        if (needed <= 0)
            return false;

        var buf = Marshal.AllocHGlobal(needed);
        try
        {
            if (!GetTokenInformationPtr(tokenHandle, TokenGroupsClass, buf, needed, out _))
                return false;

            var groupCount = Marshal.ReadInt32(buf);
            if (groupCount <= 0)
                return false;

            var entryOffset = IntPtr.Size;
            var entrySize = Marshal.SizeOf<SID_AND_ATTRIBUTES>();
            for (var i = 0; i < groupCount; i++)
            {
                var entryPtr = IntPtr.Add(buf, entryOffset + i * entrySize);
                var entry = Marshal.PtrToStructure<SID_AND_ATTRIBUTES>(entryPtr);
                if (entry.Sid == IntPtr.Zero)
                    continue;
                if ((entry.Attributes & SE_GROUP_ENABLED) == 0 || (entry.Attributes & SE_GROUP_USE_FOR_DENY_ONLY) != 0)
                    continue;
                if (new SecurityIdentifier(entry.Sid).IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
                    return true;
            }
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static bool IsRemoteNamedPipeClient(SafePipeHandle pipe)
    {
        var buffer = new char[256];
        if (!GetNamedPipeClientComputerName(pipe, buffer, (uint)buffer.Length))
            return false;

        var nullIdx = Array.IndexOf(buffer, '\0');
        var name = nullIdx >= 0 ? new string(buffer, 0, nullIdx) : new string(buffer);
        return !string.IsNullOrWhiteSpace(name);
    }

    public static string? TryGetProcessExePath(uint pid)
    {
        if (!OperatingSystem.IsWindows())
            return null;

        var hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProcess == IntPtr.Zero)
            return null;
        try
        {
            var buffer = new char[1024];
            var size = (uint)buffer.Length;
            return QueryFullProcessImageName(hProcess, 0, buffer, ref size) ? new string(buffer, 0, (int)size) : null;
        }
        finally
        {
            CloseHandle(hProcess);
        }
    }

    private static string? TryQueryProcessPackageFamilyName(uint pid)
    {
        var hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProcess == IntPtr.Zero)
            return null;
        try
        {
            uint length = 0;
            var rc = GetPackageFamilyName(hProcess, ref length, null);
            if (rc != ERROR_INSUFFICIENT_BUFFER || length == 0)
                return null;

            var buffer = new char[length];
            rc = GetPackageFamilyName(hProcess, ref length, buffer);
            if (rc != 0 || length == 0)
                return null;

            var chars = (int)length;
            if (chars > 0 && buffer[chars - 1] == '\0')
                chars--;
            return chars > 0 ? new string(buffer, 0, chars) : null;
        }
        catch
        {
            return null;
        }
        finally
        {
            CloseHandle(hProcess);
        }
    }

    private static string? TryReadProcExe(int pid)
    {
        try
        {
            var info = File.ResolveLinkTarget($"/proc/{pid}/exe", returnFinalTarget: true);
            return info?.FullName;
        }
        catch
        {
            return null;
        }
    }

    // ---- Windows P/Invoke ----
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const int ERROR_INSUFFICIENT_BUFFER = 122;

    [StructLayout(LayoutKind.Sequential)]
    private struct SID_AND_ATTRIBUTES
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafeHandle pipe, out uint clientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientSessionId(SafeHandle pipe, out uint clientSessionId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool GetNamedPipeClientComputerName(SafeHandle pipe, [Out] char[] clientComputerName, uint clientComputerNameLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr hProcess, uint dwFlags, [Out] char[] lpExeName, ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetPackageFamilyName(IntPtr hProcess, ref uint packageFamilyNameLength, [Out] char[]? packageFamilyName);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle tokenHandle, int tokenInformationClass,
        out int tokenInformation, int tokenInformationLength, out int returnLength);

    [DllImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    private static extern bool GetTokenInformationPtr(SafeAccessTokenHandle tokenHandle, int tokenInformationClass,
        IntPtr tokenInformation, int tokenInformationLength, out int returnLength);

    // ---- Linux P/Invoke ----
    private const int SOL_SOCKET = 1;
    private const int SO_PEERCRED = 17;

    [StructLayout(LayoutKind.Sequential)]
    private struct UCred
    {
        public int Pid;
        public uint Uid;
        public uint Gid;
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int getsockopt(int sockfd, int level, int optname, ref UCred optval, ref int optlen);
}
