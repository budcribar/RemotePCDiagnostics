using System.Collections.Frozen;
using System.IO.Pipes;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.AspNetCore.Connections;

namespace AgentGrpcSpike;

internal sealed record PeerInfo(
    string Summary,
    int? ClientPid,
    uint? ClientUid,
    string? ClientExePath,
    bool? IsAdministrator,
    string TransportDetail);

/// <summary>
/// Captures peer identity from a Kestrel named-pipe or Unix domain socket connection.
/// This is the key spike check: proving what Kestrel exposes on Windows and Linux.
/// </summary>
internal static class PeerIdentity
{
    public static readonly object ContextItemKey = new();

    public static PeerInfo InspectConnection(ConnectionContext context)
    {
        if (OperatingSystem.IsWindows())
            return InspectWindowsNamedPipe(context);
        if (OperatingSystem.IsLinux())
            return InspectLinuxUnixSocket(context);
        return new PeerInfo("unsupported OS", null, null, null, null, context.GetType().Name);
    }

    private static PeerInfo InspectWindowsNamedPipe(ConnectionContext context)
    {
        // Try to locate the underlying NamedPipeServerStream held by Kestrel's NamedPipeConnectionContext.
        // Kestrel does not publicly expose the raw NamedPipeServerStream handle on a documented interface
        // in all versions; this spike checks both ConnectionItems and transport reflection so we see
        // immediately what works on .NET 11.
        NamedPipeServerStream? pipe = TryFindNamedPipeStream(context);
        if (pipe is null)
        {
            return new PeerInfo(
                Summary: "windows-named-pipe (underlying stream NOT exposed via Kestrel ConnectionContext)",
                ClientPid: null,
                ClientUid: null,
                ClientExePath: null,
                IsAdministrator: null,
                TransportDetail: context.GetType().FullName ?? context.GetType().Name);
        }

        int? clientPid = null;
        string? exePath = null;
        if (GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid))
        {
            clientPid = (int)pid;
            exePath = TryGetProcessExePath(pid);
        }

        bool? isAdmin = null;
        string? userName = null;
        try
        {
            pipe.RunAsClient(() =>
            {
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

        var summary = $"pid={clientPid?.ToString() ?? "?"} exe={exePath ?? "?"} user={userName ?? "?"} admin={isAdmin?.ToString() ?? "?"}";
        return new PeerInfo(summary, clientPid, null, exePath, isAdmin, "windows-named-pipe");
    }

    private static NamedPipeServerStream? TryFindNamedPipeStream(object root)
    {
        // Check common feature/property/field names on Kestrel's NamedPipeConnectionContext.
        var visited = new HashSet<object>(ReferenceEqualityComparer.Instance);
        var queue = new Queue<(object Obj, int Depth)>();
        queue.Enqueue((root, 0));

        while (queue.Count > 0)
        {
            var (obj, depth) = queue.Dequeue();
            if (depth > 3 || !visited.Add(obj))
                continue;
            if (obj is NamedPipeServerStream nps)
                return nps;

            var type = obj.GetType();
            if (type.Namespace is null || !type.Namespace.StartsWith("Microsoft.AspNetCore.Server.Kestrel", StringComparison.Ordinal))
                continue;

            foreach (var prop in type.GetProperties(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
            {
                if (prop.GetIndexParameters().Length != 0)
                    continue;
                if (!prop.PropertyType.IsClass && !prop.PropertyType.IsInterface)
                    continue;
                try
                {
                    var val = prop.GetValue(obj);
                    if (val is not null)
                        queue.Enqueue((val, depth + 1));
                }
                catch { }
            }

            foreach (var field in type.GetFields(BindingFlags.Instance | BindingFlags.NonPublic))
            {
                if (!field.FieldType.IsClass && !field.FieldType.IsInterface)
                    continue;
                try
                {
                    var val = field.GetValue(obj);
                    if (val is not null)
                        queue.Enqueue((val, depth + 1));
                }
                catch { }
            }
        }

        return null;
    }

    private static PeerInfo InspectLinuxUnixSocket(ConnectionContext context)
    {
        var socket = TryFindSocket(context);
        if (socket is null)
        {
            return new PeerInfo(
                Summary: "linux-uds (underlying Socket NOT exposed via Kestrel ConnectionContext)",
                ClientPid: null,
                ClientUid: null,
                ClientExePath: null,
                IsAdministrator: null,
                TransportDetail: context.GetType().FullName ?? context.GetType().Name);
        }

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

    private static Socket? TryFindSocket(object root)
    {
        var visited = new HashSet<object>(ReferenceEqualityComparer.Instance);
        var queue = new Queue<(object Obj, int Depth)>();
        queue.Enqueue((root, 0));

        while (queue.Count > 0)
        {
            var (obj, depth) = queue.Dequeue();
            if (depth > 3 || !visited.Add(obj))
                continue;
            if (obj is Socket sock)
                return sock;

            var type = obj.GetType();
            if (type.Namespace is null || !type.Namespace.StartsWith("Microsoft.AspNetCore.Server.Kestrel", StringComparison.Ordinal))
                continue;

            foreach (var field in type.GetFields(BindingFlags.Instance | BindingFlags.NonPublic))
            {
                if (!field.FieldType.IsClass && !field.FieldType.IsInterface)
                    continue;
                try
                {
                    var val = field.GetValue(obj);
                    if (val is not null)
                        queue.Enqueue((val, depth + 1));
                }
                catch { }
            }
        }

        return null;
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
