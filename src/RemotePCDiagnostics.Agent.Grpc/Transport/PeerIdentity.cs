using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace RemotePCDiagnostics.Agent.Grpc.Transport;

public sealed record PeerInfo(
    string Summary,
    int? ClientPid,
    uint? ClientUid,
    string? ClientExePath,
    bool? IsAdministrator,
    string TransportDetail);

/// <summary>
/// Zero-reflection peer identity helpers called directly by <see cref="IpcConnectionListenerFactory"/>
/// on the owned <see cref="NamedPipeServerStream"/> (Windows) or <see cref="Socket"/> (Linux).
/// </summary>
public static class PeerIdentity
{
    public static readonly object ContextItemKey = new();
    public static readonly object PeerAccessorKey = new();

    public static PeerInfo InspectNamedPipeBasic(NamedPipeServerStream pipe)
    {
        if (!OperatingSystem.IsWindows())
            return new PeerInfo("non-windows", null, null, null, null, "windows-named-pipe");

        int? clientPid = null;
        string? exePath = null;
        if (GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid))
        {
            clientPid = (int)pid;
            exePath = TryGetProcessExePath(pid);
        }

        var summary = $"pid={clientPid?.ToString() ?? "?"} exe={exePath ?? "?"} user=? admin=?";
        return new PeerInfo(summary, clientPid, null, exePath, null, "windows-named-pipe");
    }

    public static PeerInfo InspectNamedPipeWithImpersonation(NamedPipeServerStream pipe, PeerInfo basic)
    {
        if (!OperatingSystem.IsWindows())
            return basic;

        bool? isAdmin = null;
        string? userName = null;
        try
        {
            pipe.RunAsClient(() =>
            {
                if (!OperatingSystem.IsWindows())
                    return;

                using var id = WindowsIdentity.GetCurrent();
                userName = id.Name;
                var principal = new WindowsPrincipal(id);
                isAdmin = principal.IsInRole(WindowsBuiltInRole.Administrator);
            });
        }
        catch (Exception ex)
        {
            userName = $"impersonation-note: {ex.GetType().Name}: {ex.Message}";
        }

        var summary = $"pid={basic.ClientPid?.ToString() ?? "?"} exe={basic.ClientExePath ?? "?"} user={userName ?? "?"} admin={isAdmin?.ToString() ?? "?"}";
        return basic with { Summary = summary, IsAdministrator = isAdmin };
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

    private static string? TryGetProcessExePath(uint pid)
    {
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

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafeHandle pipe, out uint clientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr hProcess, uint dwFlags, [Out] char[] lpExeName, ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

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
