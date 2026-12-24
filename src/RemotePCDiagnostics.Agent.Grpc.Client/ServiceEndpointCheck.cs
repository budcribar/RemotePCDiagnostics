using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Simulation;

namespace RemotePCDiagnostics.Agent.Grpc.Client;

/// <summary>
/// The Agent service's well-known endpoint must be served by the service itself (LocalSystem on Windows, root on Linux) before the
/// app uses it. Other endpoints have a random name that only their two ends know.
/// </summary>
[SimulationAllowed("only reads who is on the other end of the Agent's endpoint; changes nothing")]
internal static class ServiceEndpointCheck
{
    /// <summary>Why the app must not use this connection, or null when it may.</summary>
    public static string? Problem(string endpoint, NamedPipeClientStream pipe) =>
        ElevationService.IsServicePipe(endpoint) && OperatingSystem.IsWindows() ? VerifySystemPipeServer(pipe, endpoint) : null;

    /// <inheritdoc cref="Problem(string, NamedPipeClientStream)"/>
    public static string? Problem(string endpoint, Socket socket) =>
        ElevationService.IsServicePipe(endpoint) && OperatingSystem.IsLinux() && UnixPeer.Of(socket.SafeHandle) is not { Uid: 0 }
            ? "The Agent's socket is not served by root. Not connecting to it."
            : null;

    internal const string LocalSystemSidValue = "S-1-5-18";
    internal const string BuiltinAdministratorsSidValue = "S-1-5-32-544";

    /// <summary>
    /// The pipe object is owned by SYSTEM or Administrators, and the process serving it (<c>GetNamedPipeServerProcessId</c>)
    /// is the running Agent Windows service or a <c>LocalSystem</c> process.
    /// </summary>
    [SupportedOSPlatform("windows")]
    internal static string? VerifySystemPipeServer(NamedPipeClientStream pipe, string pipeName)
    {
        string? ownerSid;
        try
        {
            var owner = pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            ownerSid = owner?.Value;
        }
        catch (Exception ex)
        {
            return $"Could not check who owns the Agent pipe '{pipeName}': {ex.Message}";
        }

        uint? serverPid = null;
        string? pidError = null;
        if (GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid) && pid != 0)
            serverPid = pid;
        else
            pidError = $"Win32 error {Marshal.GetLastWin32Error()}";

        var agentServicePid = serverPid.HasValue ? TryQueryAgentServicePid() : null;
        var serverUserSid = serverPid.HasValue && agentServicePid != serverPid
            ? TryQueryProcessUserSid(serverPid.Value)
            : null;

        return VerifyPipeServerIdentity(pipeName, ownerSid, serverPid, agentServicePid, serverUserSid, pidError);
    }

    /// <summary>
    /// The decision of <see cref="VerifySystemPipeServer"/>, apart from the Windows calls so it can be tested on any OS.
    /// </summary>
    internal static string? VerifyPipeServerIdentity(
        string pipeName,
        string? pipeOwnerSid,
        uint? serverPid,
        uint? agentServicePid,
        string? serverProcessUserSid,
        string? pidLookupError = null)
    {
        var ownerTrusted = string.Equals(pipeOwnerSid, LocalSystemSidValue, StringComparison.OrdinalIgnoreCase)
            || string.Equals(pipeOwnerSid, BuiltinAdministratorsSidValue, StringComparison.OrdinalIgnoreCase);
        if (!ownerTrusted)
            return $"The pipe '{pipeName}' is owned by '{pipeOwnerSid ?? "nobody"}', not the Agent service.";

        if (serverPid is null or 0)
            return $"Could not identify the server process for pipe '{pipeName}'{(string.IsNullOrEmpty(pidLookupError) ? "." : $": {pidLookupError}.")}";

        if (agentServicePid is > 0 && agentServicePid == serverPid)
            return null;

        if (string.Equals(serverProcessUserSid, LocalSystemSidValue, StringComparison.OrdinalIgnoreCase))
            return null;

        if (!string.IsNullOrWhiteSpace(serverProcessUserSid))
            return $"The pipe '{pipeName}' server process (PID {serverPid}) is running as '{serverProcessUserSid}', not LocalSystem or the Agent service.";

        return $"The pipe '{pipeName}' server process (PID {serverPid}) could not be verified as LocalSystem or the Agent service{(agentServicePid is > 0 ? $" (Agent service PID is {agentServicePid})" : "")}.";
    }

    [SupportedOSPlatform("windows")]
    private static uint? TryQueryAgentServicePid()
    {
        var scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero) return null;
        try
        {
            var svc = OpenServiceW(scm, AgentLayout.ServiceName, SERVICE_QUERY_STATUS);
            if (svc == IntPtr.Zero) return null;
            try
            {
                var size = Marshal.SizeOf<SERVICE_STATUS_PROCESS>();
                var buf = Marshal.AllocHGlobal(size);
                try
                {
                    if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, buf, size, out _))
                        return null;
                    var status = Marshal.PtrToStructure<SERVICE_STATUS_PROCESS>(buf);
                    return status.dwCurrentState is SERVICE_RUNNING or SERVICE_START_PENDING && status.dwProcessId != 0
                        ? status.dwProcessId
                        : null;
                }
                finally
                {
                    Marshal.FreeHGlobal(buf);
                }
            }
            finally
            {
                CloseServiceHandle(svc);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    [SupportedOSPlatform("windows")]
    private static string? TryQueryProcessUserSid(uint processId)
    {
        var hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, processId);
        if (hProcess == IntPtr.Zero)
            return null;
        try
        {
            if (!OpenProcessToken(hProcess, TOKEN_QUERY, out var hToken) || hToken == IntPtr.Zero)
                return null;
            try
            {
                GetTokenInformation(hToken, TokenUserClass, IntPtr.Zero, 0, out var needed);
                if (needed <= 0)
                    return null;
                var buf = Marshal.AllocHGlobal(needed);
                try
                {
                    if (!GetTokenInformation(hToken, TokenUserClass, buf, needed, out _))
                        return null;
                    var sidPtr = Marshal.ReadIntPtr(buf);
                    return sidPtr == IntPtr.Zero ? null : new SecurityIdentifier(sidPtr).Value;
                }
                finally
                {
                    Marshal.FreeHGlobal(buf);
                }
            }
            finally
            {
                CloseHandle(hToken);
            }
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

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint TOKEN_QUERY = 0x0008;
    private const int TokenUserClass = 1;
    private const uint SC_MANAGER_CONNECT = 0x0001;
    private const uint SERVICE_QUERY_STATUS = 0x0004;
    private const int SC_STATUS_PROCESS_INFO = 0;
    private const uint SERVICE_START_PENDING = 0x00000002;
    private const uint SERVICE_RUNNING = 0x00000004;

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle Pipe, out uint ServerProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, IntPtr TokenInformation, int TokenInformationLength, out int ReturnLength);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(IntPtr hService, int InfoLevel, IntPtr lpBuffer, int cbBufSize, out int pcbBytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);
}
