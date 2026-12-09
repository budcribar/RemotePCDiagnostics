using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json.Serialization;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Logging;

namespace RemotePCDiagnostics.Core.Session;

/// <summary>Standardized work categories for <see cref="AwakeCoordinator"/> leases.</summary>
public static class AwakeWorkKinds
{
    public const string Check = "check";
    public const string Stress = "stress";
    public const string Benchmark = "benchmark";
    public const string Workflow = "workflow";
    public const string RpcdUpdate = "rpcd_update";
    public const string DriverInstall = "driver_install";
    public const string Fix = "fix";
    public const string Interactive = "interactive";
    public const string UnattendedSession = "unattended_session";
}

/// <summary>Current AC/battery state used to gate keep-awake leases.</summary>
public readonly record struct PowerSupplyStatus(bool OnAc, int? BatteryLifePercent)
{
    public static readonly PowerSupplyStatus Unknown = new(OnAc: true, BatteryLifePercent: null);

    /// <summary>True when on battery and battery charge is strictly below <paramref name="minPercent"/>.</summary>
    public bool IsLowBattery(int minPercent = AwakeCoordinator.MinBatteryPercent) =>
        !OnAc && BatteryLifePercent is int pct && pct < minPercent;
}

/// <summary>Reads wall-clock time and sleep-unbiased awake uptime (<c>QueryUnbiasedInterruptTime</c> on Windows).</summary>
public interface IAwakeClock
{
    DateTimeOffset UtcNow { get; }
    TimeSpan AwakeUptime { get; }
}

/// <summary>Production clock backed by <see cref="DateTimeOffset.UtcNow"/> and Windows <c>QueryUnbiasedInterruptTime</c>.</summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("read-only monotonic awake-time clock (excludes sleep)")]
public sealed class SystemAwakeClock : IAwakeClock
{
    public static readonly SystemAwakeClock Instance = new();

    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;

    public TimeSpan AwakeUptime
    {
        get
        {
            if (OperatingSystem.IsWindows() && QueryUnbiasedInterruptTime(out var ticks100ns))
                return TimeSpan.FromTicks((long)(ticks100ns & long.MaxValue));
            return TimeSpan.FromMilliseconds(Environment.TickCount64);
        }
    }

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryUnbiasedInterruptTime(out ulong unbiasedTime);
}

/// <summary>Reads the host PC's AC/battery state (<c>GetSystemPowerStatus</c> on Windows).</summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("read-only Windows AC/battery charge check for keep-awake policy")]
public static class WindowsPowerSupplyReader
{
    public static PowerSupplyStatus Read()
    {
        try
        {
            if (!OperatingSystem.IsWindows() || !GetSystemPowerStatus(out var s))
                return PowerSupplyStatus.Unknown;
            // BatteryFlag 128 = no system battery (desktop / AC only).
            if (s.BatteryFlag == 128)
                return new PowerSupplyStatus(OnAc: true, BatteryLifePercent: null);
            var onAc = s.ACLineStatus != 0;
            int? pct = s.BatteryLifePercent <= 100 ? s.BatteryLifePercent : null;
            return new PowerSupplyStatus(onAc, pct);
        }
        catch
        {
            return PowerSupplyStatus.Unknown;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_POWER_STATUS
    {
        public byte ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag;
        public int BatteryLifeTime, BatteryFullLifeTime;
    }

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSystemPowerStatus(out SYSTEM_POWER_STATUS status);
}

/// <summary>OS-level power request handle (<c>PowerCreateRequest</c> / <c>PowerSetRequest</c> / <c>PowerClearRequest</c>).</summary>
public interface IWindowsPowerRequest : IDisposable
{
    bool SystemHeld { get; }
    bool DisplayHeld { get; }
    string? CurrentReason { get; }

    /// <summary>Applies the desired system/display power request state and reason string (visible in <c>powercfg /requests</c>).</summary>
    bool Update(bool systemRequired, bool displayRequired, string? reason);
}

/// <summary>
/// Shared Win32 <c>PowerCreateRequest</c> wrapper supporting separate SYSTEM and DISPLAY requests with a live reason string
/// visible in <c>powercfg /requests</c>. Recreates the request handle when the reason changes so Windows always displays the
/// current work. Never modifies the user's power plan.
/// </summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("holds a temporary Windows power request while RPCD is running; never changes the PC's power plan and releases automatically on close")]
public sealed class WindowsPowerRequest : IWindowsPowerRequest
{
    private const int PowerRequestDisplayRequired = 0;
    private const int PowerRequestSystemRequired = 1;
    private const uint SimpleReasonStringFlag = 0x1;
    private static readonly IntPtr InvalidHandle = new(-1);

    private readonly object _gate = new();
    private IntPtr _handle = IntPtr.Zero;
    private bool _systemHeld;
    private bool _displayHeld;
    private string? _reason;

    public bool SystemHeld { get { lock (_gate) return _systemHeld; } }
    public bool DisplayHeld { get { lock (_gate) return _displayHeld; } }
    public string? CurrentReason { get { lock (_gate) return _reason; } }

    public bool Update(bool systemRequired, bool displayRequired, string? reason)
    {
        if (!OperatingSystem.IsWindows())
            return false;

        lock (_gate)
        {
            var wantAny = systemRequired || displayRequired;
            var normalizedReason = string.IsNullOrWhiteSpace(reason) ? "Remote PC Diagnostics: active work" : reason.Trim();

            if (!wantAny)
            {
                ReleaseHandleLocked();
                return true;
            }

            if (_handle != IntPtr.Zero && !string.Equals(_reason, normalizedReason, StringComparison.Ordinal))
            {
                // PowerCreateRequest binds its reason string at creation time; recreate atomically by acquiring the new handle first.
                var nextHandle = CreateHandle(normalizedReason);
                if (nextHandle != IntPtr.Zero)
                {
                    var okSys = !systemRequired || PowerSetRequest(nextHandle, PowerRequestSystemRequired);
                    var okDisp = !displayRequired || PowerSetRequest(nextHandle, PowerRequestDisplayRequired);
                    if (okSys && okDisp)
                    {
                        ReleaseHandleLocked();
                        _handle = nextHandle;
                        _systemHeld = systemRequired;
                        _displayHeld = displayRequired;
                        _reason = normalizedReason;
                        return true;
                    }
                    if (systemRequired && okSys) PowerClearRequest(nextHandle, PowerRequestSystemRequired);
                    if (displayRequired && okDisp) PowerClearRequest(nextHandle, PowerRequestDisplayRequired);
                    CloseHandle(nextHandle);
                    return false;
                }
            }

            if (_handle == IntPtr.Zero)
            {
                var created = CreateHandle(normalizedReason);
                if (created == IntPtr.Zero) return false;
                _handle = created;
                _reason = normalizedReason;
            }

            if (systemRequired != _systemHeld)
            {
                if (systemRequired)
                {
                    if (!PowerSetRequest(_handle, PowerRequestSystemRequired)) return false;
                    _systemHeld = true;
                }
                else
                {
                    PowerClearRequest(_handle, PowerRequestSystemRequired);
                    _systemHeld = false;
                }
            }

            if (displayRequired != _displayHeld)
            {
                if (displayRequired)
                {
                    if (!PowerSetRequest(_handle, PowerRequestDisplayRequired)) return false;
                    _displayHeld = true;
                }
                else
                {
                    PowerClearRequest(_handle, PowerRequestDisplayRequired);
                    _displayHeld = false;
                }
            }

            return true;
        }
    }

    public void Dispose()
    {
        lock (_gate)
            ReleaseHandleLocked();
    }

    private void ReleaseHandleLocked()
    {
        if (_handle == IntPtr.Zero) return;
        if (_displayHeld) PowerClearRequest(_handle, PowerRequestDisplayRequired);
        if (_systemHeld) PowerClearRequest(_handle, PowerRequestSystemRequired);
        CloseHandle(_handle);
        _handle = IntPtr.Zero;
        _systemHeld = false;
        _displayHeld = false;
        _reason = null;
    }

    private static IntPtr CreateHandle(string reason)
    {
        var context = new REASON_CONTEXT { Version = 0, Flags = SimpleReasonStringFlag, SimpleReasonString = reason };
        var handle = PowerCreateRequest(ref context);
        return handle == InvalidHandle ? IntPtr.Zero : handle;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct REASON_CONTEXT
    {
        public uint Version;
        public uint Flags;
        [MarshalAs(UnmanagedType.LPWStr)] public string SimpleReasonString;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr PowerCreateRequest(ref REASON_CONTEXT context);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PowerSetRequest(IntPtr powerRequest, int requestType);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PowerClearRequest(IntPtr powerRequest, int requestType);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);
}

/// <summary>Parameters for acquiring or refreshing a keep-awake lease on <see cref="AwakeCoordinator"/>.</summary>
public sealed record AwakeLeaseRequest(
    [property: JsonPropertyName("workId")] string WorkId,
    [property: JsonPropertyName("kind")] string Kind,
    [property: JsonPropertyName("reason")] string Reason,
    [property: JsonPropertyName("needsDisplay")] bool NeedsDisplay,
    [property: JsonPropertyName("expectedMaxSeconds")] int ExpectedMaxSeconds,
    [property: JsonPropertyName("ownerPid")] int? OwnerPid = null);

/// <summary>Snapshot of the coordinator's active keep-awake state for UI banners and <c>get_status kind=session</c> → <c>activity.keepAwake</c>.</summary>
public sealed record KeepAwakeSnapshot(
    [property: JsonPropertyName("held")] bool Held,
    [property: JsonPropertyName("display")] bool Display,
    [property: JsonPropertyName("reasons")] IReadOnlyList<string> Reasons,
    [property: JsonPropertyName("since")] DateTimeOffset? Since,
    [property: JsonPropertyName("capAt")] DateTimeOffset? CapAt,
    [property: JsonPropertyName("releasedBecause")] string? ReleasedBecause);

/// <summary>Policy rules deciding which checks/fixes hold keep-awake, whether display stays on, and safety caps.</summary>
public static class AwakePolicy
{
    public static readonly TimeSpan DefaultCap = TimeSpan.FromMinutes(60);
    public static readonly TimeSpan UpdateAndDriverCap = TimeSpan.FromMinutes(30);
    public static readonly TimeSpan StressMargin = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan UnattendedSessionCap = TimeSpan.FromHours(24);

    /// <summary>Checks that intentionally sleep, drain battery, or restart into an offline memory test must never hold a keep-awake lease.</summary>
    public static bool IsExcludedModule(string? moduleId)
    {
        if (string.IsNullOrWhiteSpace(moduleId)) return false;
        var id = moduleId.Trim();
        return id.Equals("SleepWake", StringComparison.OrdinalIgnoreCase)
            || id.Equals("BatteryDrain", StringComparison.OrdinalIgnoreCase)
            || id.Equals("StandbyDrain", StringComparison.OrdinalIgnoreCase)
            || id.Equals("MemoryTest", StringComparison.OrdinalIgnoreCase)
            || id.Equals("OfflineMemory", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Fixes that intentionally schedule or cancel a Windows restart must never hold a keep-awake lease.</summary>
    public static bool IsExcludedFix(RemediationKind kind) =>
        kind is RemediationKind.ScheduleCleanRestart or RemediationKind.CancelScheduledRestart;

    /// <summary>True for display or interactive tests where the screen must stay on while the user/technician inspects it.</summary>
    public static bool NeedsDisplayForModule(string? moduleId)
    {
        if (string.IsNullOrWhiteSpace(moduleId)) return false;
        var id = moduleId.Trim();
        return id.Contains("Display", StringComparison.OrdinalIgnoreCase)
            || id.Contains("Interactive", StringComparison.OrdinalIgnoreCase)
            || id.Contains("Keyboard", StringComparison.OrdinalIgnoreCase)
            || id.Contains("Pointer", StringComparison.OrdinalIgnoreCase)
            || id.Contains("Touch", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsStressModule(string? moduleId) =>
        !string.IsNullOrWhiteSpace(moduleId)
        && moduleId.Contains("Stress", StringComparison.OrdinalIgnoreCase);

    public static bool IsDriverFix(RemediationKind kind) =>
        kind is RemediationKind.CheckAndInstallDriverUpdates
            or RemediationKind.ReinstallVendorDriver
            or RemediationKind.InstallAllVendorDrivers;

    public static TimeSpan SafetyCapFor(string kind, TimeSpan? explicitDuration = null) => kind switch
    {
        AwakeWorkKinds.Stress => (explicitDuration is { Ticks: > 0 } d ? d : TimeSpan.FromMinutes(10)) + StressMargin,
        AwakeWorkKinds.RpcdUpdate or AwakeWorkKinds.DriverInstall => UpdateAndDriverCap,
        AwakeWorkKinds.UnattendedSession => UnattendedSessionCap,
        _ => explicitDuration is { Ticks: > 0 } other ? other + StressMargin : DefaultCap,
    };
}

/// <summary>
/// Single reference-counted keep-awake coordinator owned by the Agent (with an in-process fallback when the Agent isn't connected).
/// Holds at most one Windows <c>PowerCreateRequest</c> (SYSTEM, plus DISPLAY when any lease needs the screen), enforces
/// per-lease awake-time safety caps and the 15% battery floor, drops leases whose owner process exits, and notifies subscribers on sleep resume.
/// </summary>
public sealed class AwakeCoordinator : IDisposable
{
    public const int MinBatteryPercent = 15;
    public const string ReasonPrefix = "Remote PC Diagnostics: ";
    private static readonly TimeSpan DefaultTickInterval = TimeSpan.FromSeconds(15);

    private sealed record ActiveLease(
        string WorkId,
        string Kind,
        string Reason,
        bool NeedsDisplay,
        TimeSpan ExpectedMax,
        int? OwnerPid,
        DateTimeOffset AcquiredAtUtc,
        TimeSpan AcquiredAwakeUptime);

    private readonly IWindowsPowerRequest _powerRequest;
    private readonly Func<PowerSupplyStatus> _readPower;
    private readonly IAwakeClock _clock;
    private readonly Func<int, bool> _isPidAlive;
    private readonly Action<string>? _log;
    private readonly object _gate = new();
    private readonly Dictionary<string, ActiveLease> _leases = new(StringComparer.OrdinalIgnoreCase);
    private readonly Timer? _timer;
    private string? _releasedBecause;
    private DateTimeOffset? _releasedBecauseAtUtc;
    private DateTimeOffset _lastWallUtc;
    private TimeSpan _lastAwakeUptime;
    private bool _disposed;

    public event Action<TimeSpan>? ResumedFromSleep;
    public event Action<KeepAwakeSnapshot>? Changed;

    public AwakeCoordinator(
        IWindowsPowerRequest? powerRequest = null,
        Func<PowerSupplyStatus>? readPower = null,
        IAwakeClock? clock = null,
        Func<int, bool>? isPidAlive = null,
        Action<string>? log = null,
        bool startBackgroundTimer = true)
    {
        _powerRequest = powerRequest ?? new WindowsPowerRequest();
        _readPower = readPower ?? WindowsPowerSupplyReader.Read;
        _clock = clock ?? SystemAwakeClock.Instance;
        _isPidAlive = isPidAlive ?? DefaultIsPidAlive;
        _log = log;
        _lastWallUtc = _clock.UtcNow;
        _lastAwakeUptime = _clock.AwakeUptime;

        if (startBackgroundTimer)
            _timer = new Timer(_ => SafeEvaluate(), null, DefaultTickInterval, DefaultTickInterval);
    }

    public KeepAwakeSnapshot Acquire(AwakeLeaseRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.WorkId))
            return Snapshot();

        var workId = request.WorkId.Trim();
        var kind = string.IsNullOrWhiteSpace(request.Kind) ? AwakeWorkKinds.Check : request.Kind.Trim();
        var reason = string.IsNullOrWhiteSpace(request.Reason) ? kind : request.Reason.Trim();
        var cap = request.ExpectedMaxSeconds > 0
            ? TimeSpan.FromSeconds(Math.Clamp(request.ExpectedMaxSeconds, 1, (int)TimeSpan.FromHours(24).TotalSeconds))
            : AwakePolicy.SafetyCapFor(kind);

        KeepAwakeSnapshot snap;
        bool changed;
        lock (_gate)
        {
            if (_disposed) return EmptySnapshot();
            var power = SafeReadPower();
            if (power.IsLowBattery(MinBatteryPercent))
            {
                var pct = power.BatteryLifePercent!.Value;
                _log?.Invoke($"[keep-awake] not keeping PC awake: battery {pct}% (denied lease '{workId}': {reason})");
                _leases.Clear();
                _releasedBecause = $"low battery ({pct}%)";
                _releasedBecauseAtUtc = _clock.UtcNow;
                changed = ApplyPowerRequestLocked(power);
                snap = BuildSnapshotLocked();
            }
            else
            {
                var nowUtc = _clock.UtcNow;
                var nowAwake = _clock.AwakeUptime;
                if (_leases.TryGetValue(workId, out var existing))
                {
                    // Refresh reason/display/cap without resetting the original safety-cap clock unless cap grew.
                    _leases[workId] = existing with
                    {
                        Kind = kind,
                        Reason = reason,
                        NeedsDisplay = request.NeedsDisplay,
                        ExpectedMax = cap > existing.ExpectedMax ? cap : existing.ExpectedMax,
                        OwnerPid = request.OwnerPid ?? existing.OwnerPid,
                    };
                }
                else
                {
                    _leases[workId] = new ActiveLease(workId, kind, reason, request.NeedsDisplay, cap, request.OwnerPid, nowUtc, nowAwake);
                    _log?.Invoke($"[keep-awake] Acquired lease '{workId}' ({reason}, display={request.NeedsDisplay}, cap={cap.TotalMinutes:0.#}m).");
                }
                _releasedBecause = null;
                _releasedBecauseAtUtc = null;
                changed = ApplyPowerRequestLocked(power);
                snap = BuildSnapshotLocked();
            }
        }
        if (changed) RaiseChanged(snap);
        return snap;
    }

    public KeepAwakeSnapshot Release(string workId)
    {
        if (string.IsNullOrWhiteSpace(workId))
            return Snapshot();

        KeepAwakeSnapshot snap;
        bool changed;
        lock (_gate)
        {
            if (_disposed) return EmptySnapshot();
            var removed = _leases.Remove(workId.Trim(), out var old);
            if (removed && old is not null)
                _log?.Invoke($"[keep-awake] Released lease '{old.WorkId}' ({old.Reason}).");
            changed = ApplyPowerRequestLocked(SafeReadPower()) || removed;
            snap = BuildSnapshotLocked();
        }
        if (changed) RaiseChanged(snap);
        return snap;
    }

    /// <summary>Drops all leases owned by a disconnected or exited client process (leaving Agent-owned leases intact).</summary>
    public KeepAwakeSnapshot ReleaseForOwnerPid(int ownerPid)
    {
        if (ownerPid <= 0) return Snapshot();
        KeepAwakeSnapshot snap;
        bool changed;
        lock (_gate)
        {
            if (_disposed) return EmptySnapshot();
            var toRemove = _leases.Values.Where(l => l.OwnerPid == ownerPid).Select(l => l.WorkId).ToList();
            foreach (var id in toRemove)
                _leases.Remove(id);
            if (toRemove.Count > 0)
                _log?.Invoke($"[keep-awake] Released {toRemove.Count} lease(s) owned by exited process {ownerPid}.");
            changed = ApplyPowerRequestLocked(SafeReadPower()) || toRemove.Count > 0;
            snap = BuildSnapshotLocked();
        }
        if (changed) RaiseChanged(snap);
        return snap;
    }

    /// <summary>Re-evaluates battery floor, dead owner PIDs, awake-time safety caps, and sleep gaps.</summary>
    public KeepAwakeSnapshot Evaluate()
    {
        KeepAwakeSnapshot snap;
        bool changed;
        TimeSpan? detectedSleep = null;

        lock (_gate)
        {
            if (_disposed) return EmptySnapshot();
            var nowUtc = _clock.UtcNow;
            var nowAwake = _clock.AwakeUptime;
            var wallDelta = nowUtc - _lastWallUtc;
            var awakeDelta = nowAwake - _lastAwakeUptime;
            if (wallDelta > TimeSpan.FromSeconds(20) && wallDelta - awakeDelta > TimeSpan.FromSeconds(15))
                detectedSleep = wallDelta - awakeDelta;
            _lastWallUtc = nowUtc;
            _lastAwakeUptime = nowAwake;

            var anyRemoved = false;
            var deadIds = _leases.Values
                .Where(l => l.OwnerPid is int pid && pid > 0 && !_isPidAlive(pid))
                .Select(l => l.WorkId)
                .ToList();
            foreach (var id in deadIds)
            {
                if (_leases.Remove(id, out var dead))
                {
                    _log?.Invoke($"[keep-awake] Dropped lease '{id}' ({dead.Reason}): owner process {dead.OwnerPid} exited.");
                    anyRemoved = true;
                }
            }

            var cappedIds = _leases.Values
                .Where(l => nowAwake - l.AcquiredAwakeUptime >= l.ExpectedMax)
                .Select(l => l.WorkId)
                .ToList();
            foreach (var id in cappedIds)
            {
                if (_leases.Remove(id, out var capped))
                {
                    _log?.Invoke($"[keep-awake] Released lease '{id}' ({capped.Reason}): safety cap ({capped.ExpectedMax.TotalMinutes:0.#} min awake) reached.");
                    anyRemoved = true;
                    if (_leases.Count == 0)
                    {
                        _releasedBecause = $"safety cap reached ({capped.ExpectedMax.TotalMinutes:0.#} min)";
                        _releasedBecauseAtUtc = nowUtc;
                    }
                }
            }

            var power = SafeReadPower();
            if (_leases.Count > 0 && power.IsLowBattery(MinBatteryPercent))
            {
                var pct = power.BatteryLifePercent!.Value;
                _log?.Invoke($"[keep-awake] not keeping PC awake: battery {pct}% (releasing {_leases.Count} active lease(s))");
                _leases.Clear();
                _releasedBecause = $"low battery ({pct}%)";
                _releasedBecauseAtUtc = nowUtc;
                anyRemoved = true;
            }

            // Clear stale transient release notes after 2 minutes once nothing is held.
            if (_leases.Count == 0 && _releasedBecauseAtUtc is { } relAt && nowUtc - relAt > TimeSpan.FromMinutes(2))
            {
                _releasedBecause = null;
                _releasedBecauseAtUtc = null;
            }

            changed = ApplyPowerRequestLocked(power) || anyRemoved;
            snap = BuildSnapshotLocked();
        }

        if (detectedSleep is { } slept)
            NotifyResumeHandlers(slept);
        if (changed)
            RaiseChanged(snap);
        return snap;
    }

    /// <summary>Called when Windows notifies the Agent of resume from sleep/hibernation.</summary>
    public void NotifyPowerResume(TimeSpan? explicitSleepDuration = null)
    {
        TimeSpan slept;
        lock (_gate)
        {
            var nowUtc = _clock.UtcNow;
            var nowAwake = _clock.AwakeUptime;
            var inferred = (nowUtc - _lastWallUtc) - (nowAwake - _lastAwakeUptime);
            slept = explicitSleepDuration ?? (inferred > TimeSpan.Zero ? inferred : TimeSpan.Zero);
            _lastWallUtc = nowUtc;
            _lastAwakeUptime = nowAwake;
        }
        _log?.Invoke(slept >= TimeSpan.FromMinutes(1)
            ? $"[keep-awake] System resumed from sleep (slept {slept.TotalMinutes:0.#} min). Re-evaluating leases and work."
            : "[keep-awake] System resumed from sleep. Re-evaluating leases and work.");
        Evaluate();
        NotifyResumeHandlers(slept);
    }

    public KeepAwakeSnapshot Snapshot()
    {
        lock (_gate)
            return _disposed ? EmptySnapshot() : BuildSnapshotLocked();
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _leases.Clear();
            try { _powerRequest.Dispose(); } catch { }
        }
        try { _timer?.Dispose(); } catch { }
    }

    private bool ApplyPowerRequestLocked(PowerSupplyStatus power)
    {
        var wasSystem = _powerRequest.SystemHeld;
        var wasDisplay = _powerRequest.DisplayHeld;
        var wasReason = _powerRequest.CurrentReason;

        if (_leases.Count == 0 || power.IsLowBattery(MinBatteryPercent))
        {
            _powerRequest.Update(systemRequired: false, displayRequired: false, reason: null);
            return wasSystem || wasDisplay;
        }

        var reasons = _leases.Values
            .OrderBy(l => l.AcquiredAtUtc)
            .Select(l => l.Reason)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var combinedReason = ReasonPrefix + string.Join("; ", reasons);
        var needDisplay = _leases.Values.Any(l => l.NeedsDisplay);
        _powerRequest.Update(systemRequired: true, displayRequired: needDisplay, reason: combinedReason);
        return wasSystem != _powerRequest.SystemHeld
            || wasDisplay != _powerRequest.DisplayHeld
            || !string.Equals(wasReason, _powerRequest.CurrentReason, StringComparison.Ordinal);
    }

    private KeepAwakeSnapshot BuildSnapshotLocked()
    {
        if (_leases.Count == 0 || !_powerRequest.SystemHeld)
        {
            return new KeepAwakeSnapshot(
                Held: false,
                Display: false,
                Reasons: [],
                Since: null,
                CapAt: null,
                ReleasedBecause: _releasedBecause);
        }

        var ordered = _leases.Values.OrderBy(l => l.AcquiredAtUtc).ToList();
        var reasons = ordered.Select(l => l.Reason).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var since = ordered[0].AcquiredAtUtc;
        var nowUtc = _clock.UtcNow;
        var nowAwake = _clock.AwakeUptime;
        var maxRemaining = ordered.Max(l =>
        {
            var rem = l.ExpectedMax - (nowAwake - l.AcquiredAwakeUptime);
            return rem > TimeSpan.Zero ? rem : TimeSpan.Zero;
        });
        return new KeepAwakeSnapshot(
            Held: true,
            Display: _powerRequest.DisplayHeld,
            Reasons: reasons,
            Since: since,
            CapAt: nowUtc + maxRemaining,
            ReleasedBecause: null);
    }

    private static KeepAwakeSnapshot EmptySnapshot() => new(false, false, [], null, null, null);

    private PowerSupplyStatus SafeReadPower()
    {
        try { return _readPower(); }
        catch { return PowerSupplyStatus.Unknown; }
    }

    private void SafeEvaluate()
    {
        try { Evaluate(); }
        catch { }
    }

    private void NotifyResumeHandlers(TimeSpan slept)
    {
        try { ResumedFromSleep?.Invoke(slept); }
        catch (Exception ex) { _log?.Invoke($"[keep-awake] Resume handler error: {ex.Message}"); }
    }

    private void RaiseChanged(KeepAwakeSnapshot snap)
    {
        try { Changed?.Invoke(snap); }
        catch { }
    }

    private static bool DefaultIsPidAlive(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return !p.HasExited;
        }
        catch
        {
            return false;
        }
    }
}
