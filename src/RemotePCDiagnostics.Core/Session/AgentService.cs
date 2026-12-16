using System.Runtime.InteropServices;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Simulation;

namespace RemotePCDiagnostics.Core.Session;

public enum AgentServiceState
{
    /// <summary>Windows couldn't be asked, or the service is between states (stopping).</summary>
    Unknown,
    NotInstalled,
    Stopped,
    /// <summary>Running, or on its way up.</summary>
    Running,
}

/// <summary>The Agent's Windows service, as the signed-in user sees it: its state, and starting it when it is stopped.</summary>
public interface IAgentService
{
    AgentServiceState State { get; }

    /// <summary>
    /// Asks Windows to start the service, as the signed-in user: never with a permission prompt. The Agent's installer lets people signed
    /// in at the PC start it (<see cref="AgentServiceControl.AllowSignedInUsersToStart"/>). False with the reason when Windows refuses.
    /// </summary>
    bool TryStart(out string? problem);
}

[SimulationAllowed("reads and starts RPCD's own Agent service; changes nothing else on the PC")]
public sealed class WindowsAgentService : IAgentService
{
    public AgentServiceState State
    {
        get
        {
            if (!OperatingSystem.IsWindows()) return AgentServiceState.Unknown;
            return WithService(ServiceQueryStatus, static (service, error) =>
            {
                if (service == IntPtr.Zero)
                    return error == ErrorServiceDoesNotExist ? AgentServiceState.NotInstalled : AgentServiceState.Unknown;
                return !QueryServiceStatus(service, out var status) ? AgentServiceState.Unknown : status.CurrentState switch
                {
                    StateStopped => AgentServiceState.Stopped,
                    StateStartPending or StateRunning => AgentServiceState.Running,
                    _ => AgentServiceState.Unknown,
                };
            });
        }
    }

    public bool TryStart(out string? problem)
    {
        if (!OperatingSystem.IsWindows())
        {
            problem = "not Windows";
            return false;
        }
        var code = WithService(ServiceStart, static (service, error) =>
            service == IntPtr.Zero ? error
            : StartService(service, 0, IntPtr.Zero) ? 0
            : Marshal.GetLastWin32Error());
        problem = code is 0 or ErrorServiceAlreadyRunning ? null : $"Windows error {code}";
        return problem is null;
    }

    private static T WithService<T>(uint access, Func<IntPtr, int, T> use)
    {
        var manager = OpenSCManager(null, null, ScManagerConnect);
        if (manager == IntPtr.Zero) return use(IntPtr.Zero, Marshal.GetLastWin32Error());
        try
        {
            var service = OpenService(manager, AgentLayout.ServiceName, access);
            if (service == IntPtr.Zero) return use(IntPtr.Zero, Marshal.GetLastWin32Error());
            try { return use(service, 0); }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }

    private const uint ScManagerConnect = 0x0001, ServiceQueryStatus = 0x0004, ServiceStart = 0x0010;
    private const uint StateStopped = 1, StateStartPending = 2, StateRunning = 4;
    private const int ErrorServiceAlreadyRunning = 1056, ErrorServiceDoesNotExist = 1060;

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint;
    }

    [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);

    [DllImport("advapi32.dll", EntryPoint = "OpenServiceW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenService(IntPtr manager, string name, uint access);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatus(IntPtr service, out ServiceStatus status);

    [DllImport("advapi32.dll", EntryPoint = "StartServiceW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool StartService(IntPtr service, int argumentCount, IntPtr arguments);

    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(IntPtr handle);
}
