using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace RemotePCDiagnostics.Core.Session;

/// <summary>
/// Who is on the other end of a Unix domain socket (SO_PEERCRED): the Linux Agent's service socket (docs/linux.md) checks the app that
/// connects, and the app checks that root is serving it. .NET's NamedPipe streams are Unix sockets on Linux, and their handle is the socket.
/// </summary>
[SupportedOSPlatform("linux")]
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("only reads who is on the other end of the Agent's socket; changes nothing")]
public static class UnixPeer
{
    public readonly record struct Credentials(int Pid, uint Uid, uint Gid);

    private const int SolSocket = 1, SoPeerCred = 17;

    [StructLayout(LayoutKind.Sequential)]
    private struct UCred
    {
        public int Pid;
        public uint Uid;
        public uint Gid;
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int getsockopt(int socket, int level, int option, ref UCred value, ref int length);

    /// <summary>The peer's process, user and group, or null when the handle is not a connected Unix socket.</summary>
    public static Credentials? Of(SafeHandle socket)
    {
        var added = false;
        try
        {
            socket.DangerousAddRef(ref added);
            var cred = default(UCred);
            var length = Marshal.SizeOf<UCred>();
            return getsockopt((int)socket.DangerousGetHandle(), SolSocket, SoPeerCred, ref cred, ref length) == 0
                ? new Credentials(cred.Pid, cred.Uid, cred.Gid)
                : null;
        }
        catch (Exception ex) when (ex is ObjectDisposedException or DllNotFoundException or EntryPointNotFoundException)
        {
            return null;
        }
        finally
        {
            if (added) socket.DangerousRelease();
        }
    }

    /// <summary>The executable a process runs (/proc/&lt;pid&gt;/exe), or null when it can't be read.</summary>
    public static string? ExecutableOf(int pid)
    {
        try { return new FileInfo($"/proc/{pid}/exe").ResolveLinkTarget(returnFinalTarget: true)?.FullName; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>
    /// Whether a user may administer the computer: a member of sudo (Debian, Ubuntu), admin (older Ubuntu) or wheel (Fedora), by
    /// /etc/group, or root. Fails closed.
    /// </summary>
    public static bool IsAdministrator(uint uid, string groupFile = "/etc/group", string passwdFile = "/etc/passwd")
    {
        if (uid == 0) return true;
        try
        {
            string? name = null;
            string? primaryGid = null;
            foreach (var line in File.ReadLines(passwdFile))
            {
                var f = line.Split(':');
                if (f.Length > 3 && f[2] == uid.ToString(System.Globalization.CultureInfo.InvariantCulture)) { name = f[0]; primaryGid = f[3]; break; }
            }
            if (name is null) return false;
            foreach (var line in File.ReadLines(groupFile))
            {
                var f = line.Split(':');
                if (f.Length < 4 || f[0] is not ("sudo" or "admin" or "wheel")) continue;
                if (f[2] == primaryGid || f[3].Split(',').Contains(name, StringComparer.Ordinal)) return true;
            }
            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
