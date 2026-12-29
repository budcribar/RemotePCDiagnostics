using System.Runtime.InteropServices;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// Subscribes to Windows suspend/resume power notifications (<c>PowerRegisterSuspendResumeNotification</c>,
/// <c>PBT_APMRESUMEAUTOMATIC</c> / <c>PBT_APMRESUMESUSPEND</c>) so console/helper Agent processes receive resume events
/// alongside <see cref="AgentWindowsService.OnPowerEvent"/>.
/// </summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("subscribes this Agent process to Windows suspend/resume notifications")]
internal sealed class AgentPowerEvents : IDisposable
{
    private const uint DeviceNotifyCallback = 2;
    private const uint PbtApmSuspend = 0x0004;
    private const uint PbtApmResumeSuspend = 0x0007;
    private const uint PbtApmResumeAutomatic = 0x0012;

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate uint DeviceNotifyCallbackRoutine(IntPtr context, uint type, IntPtr setting);

    [StructLayout(LayoutKind.Sequential)]
    private struct DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS
    {
        public IntPtr Callback;
        public IntPtr Context;
    }

    private readonly Action<TimeSpan?> _onResume;
    private readonly Action? _onSuspend;
    private readonly Action<string>? _log;
    private readonly DeviceNotifyCallbackRoutine? _callback;
    private readonly object _gate = new();
    private IntPtr _registration;
    private DateTimeOffset? _suspendedAtUtc;
    private bool _disposed;

    public AgentPowerEvents(Action<TimeSpan?> onResume, Action<string>? log = null, Action? onSuspend = null)
    {
        _onResume = onResume;
        _onSuspend = onSuspend;
        _log = log;
        if (!OperatingSystem.IsWindows())
            return;

        try
        {
            _callback = OnPowerNotification;
            var parameters = new DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS
            {
                Callback = Marshal.GetFunctionPointerForDelegate(_callback),
                Context = IntPtr.Zero,
            };
            var err = PowerRegisterSuspendResumeNotification(DeviceNotifyCallback, ref parameters, out _registration);
            if (err != 0)
            {
                _registration = IntPtr.Zero;
                _log?.Invoke($"[keep-awake] PowerRegisterSuspendResumeNotification returned {err}; relying on clock gap / SCM events.");
            }
        }
        catch (Exception ex)
        {
            _registration = IntPtr.Zero;
            _log?.Invoke($"[keep-awake] Could not register suspend/resume notifications: {ex.Message}");
        }
    }

    /// <summary>Invoked by <see cref="AgentWindowsService.OnPowerEvent"/> when running under SCM.</summary>
    public void HandleSuspend()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _suspendedAtUtc = DateTimeOffset.UtcNow;
        }
        try { _onSuspend?.Invoke(); }
        catch (Exception ex) { _log?.Invoke($"[keep-awake] Suspend notification error: {ex.Message}"); }
    }

    /// <summary>Invoked by <see cref="AgentWindowsService.OnPowerEvent"/> on <c>ResumeAutomatic</c> / <c>ResumeSuspend</c>.</summary>
    public void HandleResume()
    {
        DateTimeOffset? prev;
        lock (_gate)
        {
            if (_disposed) return;
            prev = _suspendedAtUtc;
            _suspendedAtUtc = null;
        }
        TimeSpan? slept = null;
        if (prev is { } s)
        {
            var diff = DateTimeOffset.UtcNow - s;
            if (diff > TimeSpan.Zero) slept = diff;
        }
        try { _onResume(slept); }
        catch (Exception ex) { _log?.Invoke($"[keep-awake] Resume notification error: {ex.Message}"); }
    }

    private uint OnPowerNotification(IntPtr context, uint type, IntPtr setting)
    {
        lock (_gate)
        {
            if (_disposed) return 0;
        }
        if (type == PbtApmSuspend)
            HandleSuspend();
        else if (type is PbtApmResumeAutomatic or PbtApmResumeSuspend)
            HandleResume();
        return 0;
    }

    public void Dispose()
    {
        IntPtr reg;
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            reg = _registration;
            _registration = IntPtr.Zero;
        }
        if (reg != IntPtr.Zero)
        {
            try { PowerUnregisterSuspendResumeNotification(reg); } catch { }
        }
    }

    [DllImport("powrprof.dll")]
    private static extern uint PowerRegisterSuspendResumeNotification(
        uint flags,
        ref DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS recipient,
        out IntPtr registrationHandle);

    [DllImport("powrprof.dll")]
    private static extern uint PowerUnregisterSuspendResumeNotification(IntPtr registrationHandle);
}
