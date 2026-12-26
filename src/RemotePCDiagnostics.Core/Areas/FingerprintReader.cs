using System.Runtime.InteropServices;
using System.ServiceProcess;
using RemotePCDiagnostics.Core.Localization;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>One fingerprint sensor enumerated by the Windows Biometric Framework (<c>WinBioEnumBiometricUnits</c>).</summary>
/// <param name="UnitId">WinBio biometric unit id.</param>
/// <param name="Description">Human-readable sensor description (e.g., "Synaptics WBDI").</param>
/// <param name="Manufacturer">Sensor maker reported by WinBio.</param>
/// <param name="Model">Sensor model reported by WinBio.</param>
/// <param name="DeviceInstanceId">PnP device instance id (used to check Device Manager problem codes).</param>
/// <param name="ProblemCode">Device Manager <c>ConfigManagerErrorCode</c> (0 when healthy).</param>
/// <param name="Usable">False when only Device Manager lists the reader: Windows' biometric service doesn't offer it, so no touch can arrive.</param>
public sealed record FingerprintSensorInfo(
    uint UnitId,
    string Description,
    string Manufacturer,
    string Model,
    string DeviceInstanceId,
    int ProblemCode = 0,
    bool Usable = true)
{
    /// <summary>Best human-readable name for the sensor.</summary>
    public string DisplayName =>
        !string.IsNullOrWhiteSpace(Description) ? Description.Trim()
        : !string.IsNullOrWhiteSpace(Model) ? Model.Trim()
        : CoreText.L("Fingerprint.SensorNumber", UnitId);

    /// <summary>Friendly Device Manager error text when <see cref="ProblemCode"/> is non-zero, or null.</summary>
    public string? ProblemDescription =>
        ProblemCode == 0 ? null : new ProblemDevice(DisplayName, "Biometric", DeviceInstanceId, ProblemCode, "").FriendlyError;
}

/// <summary>A present device of Device Manager's Biometric devices class.</summary>
public sealed record BiometricDevice(string DeviceInstanceId, string? Name, string? Manufacturer, int ProblemCode);

/// <summary>State of the Windows Biometric Service (<c>WbioSrvc</c>).</summary>
/// <param name="Status">Service status (e.g., Running, Stopped, Not installed).</param>
/// <param name="StartType">Service startup mode (e.g., Manual, Automatic, Disabled), or null when unknown.</param>
public sealed record BiometricServiceState(string Status, string? StartType = null)
{
    public bool IsRunning => string.Equals(Status, "Running", StringComparison.OrdinalIgnoreCase);
    public bool IsStopped => string.Equals(Status, "Stopped", StringComparison.OrdinalIgnoreCase);
    public bool IsDisabled =>
        string.Equals(StartType, "Disabled", StringComparison.OrdinalIgnoreCase)
        || string.Equals(Status, "Disabled", StringComparison.OrdinalIgnoreCase);

    /// <summary>Short display string such as "Running (Manual)" or "Stopped (Disabled)".</summary>
    public string Summary => string.IsNullOrWhiteSpace(StartType) ? Status : $"{Status} ({StartType})";
}

/// <summary>Result of waiting for a finger touch via <c>WinBioLocateSensor</c>.</summary>
public sealed record FingerprintTouchAttempt(
    bool Succeeded,
    uint? UnitId,
    int HResult,
    string? ErrorMessage,
    bool TimedOut = false,
    bool Cancelled = false);

/// <summary>
/// Abstraction over the Windows Biometric Framework (<c>winbio.dll</c>) and <c>WbioSrvc</c> so the fingerprint reader test
/// can be unit-tested without physical hardware.
/// </summary>
public interface IFingerprintSensorSource
{
    /// <summary>
    /// Lists the fingerprint readers present on this PC, also those only Device Manager knows (<see cref="FingerprintSensorInfo.Usable"/> is
    /// false). Fast, side-effect free, never throws.
    /// </summary>
    IReadOnlyList<FingerprintSensorInfo> ListSensors();

    /// <summary>Reads the current status and startup type of the Windows Biometric Service (<c>WbioSrvc</c>).</summary>
    BiometricServiceState ReadServiceState();

    /// <summary>
    /// Waits up to <paramref name="timeout"/> for a finger to touch a fingerprint sensor.
    /// Needs no enrolled fingerprint and no administrator rights. Throws <see cref="OperationCanceledException"/> when <paramref name="ct"/> is cancelled.
    /// </summary>
    Task<FingerprintTouchAttempt> WaitForTouchAsync(TimeSpan timeout, CancellationToken ct);

    /// <summary>True when RPCD's window is the active one on this PC. Windows gives a touch only to that app.</summary>
    bool IsWindowInFront => true;

    /// <summary>Asks Windows to make RPCD's window the active one. False when it isn't: Windows can refuse while the person uses another app.</summary>
    bool BringWindowToFront() => true;
}

/// <summary>Outcome of the interactive fingerprint reader touch test.</summary>
public enum FingerprintOutcome
{
    /// <summary>A finger touch was registered by the sensor within the time limit.</summary>
    Passed,
    /// <summary>No finger touch registered before the time limit expired.</summary>
    TimedOut,
    /// <summary>The Windows Biometric Framework returned an error while waiting for a touch.</summary>
    Error,
    /// <summary>Something outside the sensor kept the test from running (reader in use, turned off by policy, service off, remote session): says nothing about the hardware.</summary>
    Blocked,
    /// <summary>No fingerprint reader was found on this PC.</summary>
    NoSensor,
    /// <summary>Windows Biometric Framework is not supported on this OS.</summary>
    NotSupported,
}

/// <summary>Structured report produced by <c>FingerprintReaderModule</c>.</summary>
public sealed record FingerprintReaderReport(
    FingerprintOutcome Outcome,
    IReadOnlyList<FingerprintSensorInfo> Sensors,
    BiometricServiceState Service,
    uint? TouchedUnitId = null,
    TimeSpan? TouchSeenAfter = null,
    int? HResult = null,
    string? ErrorMessage = null,
    AreaCheckLink? DeviceDriversLink = null) : IRunEnd
{
    public RunEnd RunEnd => Outcome is FingerprintOutcome.Blocked or FingerprintOutcome.NoSensor or FingerprintOutcome.NotSupported
        ? RunEnd.CouldNotRun
        : RunEnd.Finished;

    /// <summary>The sensor that registered the touch, or the first detected sensor.</summary>
    public FingerprintSensorInfo? PrimarySensor =>
        (TouchedUnitId is { } id ? Sensors.FirstOrDefault(s => s.UnitId == id) : null)
        ?? Sensors.FirstOrDefault();

    /// <summary>True when any enumerated fingerprint sensor has a non-zero Device Manager problem code.</summary>
    public bool HasProblemCode => Sensors.Any(s => s.ProblemCode != 0);
}

/// <summary>
/// Rules, constants, WinBio HRESULT explanations, and result builder for the interactive fingerprint reader touch test.
/// </summary>
public static class FingerprintReader
{
    /// <summary>How long the test waits for a finger touch before failing with a timeout.</summary>
    public static readonly TimeSpan TouchWindow = TimeSpan.FromSeconds(30);

    /// <summary>How long the test waits for the person to click RPCD's window when it isn't the active one.</summary>
    public static readonly TimeSpan FrontWindow = TimeSpan.FromSeconds(30);

    /// <summary>Guided instruction shown while waiting for the person to touch the sensor.</summary>
    public const string TouchPrompt = "Touch the fingerprint reader now.";

    /// <summary>Windows Biometric Service name.</summary>
    public const string WbioServiceName = "WbioSrvc";

    /// <summary><c>WINBIO_TYPE_FINGERPRINT</c>.</summary>
    public const uint WinBioTypeFingerprint = 0x00000008;

    // Common Windows Biometric Framework HRESULT codes (winbio_err.h) and Win32 service HRESULTs.
    public const int WinBioEUnsupportedFactor = unchecked((int)0x80098001);
    public const int WinBioEInvalidUnit = unchecked((int)0x80098002);
    public const int WinBioECanceled = unchecked((int)0x80098004);
    public const int WinBioECaptureAborted = unchecked((int)0x80098006);
    public const int WinBioEBadCapture = unchecked((int)0x80098008);
    public const int WinBioEInvalidDeviceState = unchecked((int)0x8009800F);
    public const int WinBioEDeviceBusy = unchecked((int)0x80098010);
    public const int WinBioENoCaptureData = unchecked((int)0x80098026);
    public const int WinBioESessionBusy = unchecked((int)0x8009802D);
    public const int WinBioEConfigurationFailure = unchecked((int)0x80098033);
    public const int WinBioESensorUnavailable = unchecked((int)0x80098034);
    public const int WinBioEDeviceFailure = unchecked((int)0x80098036);
    public const int WinBioENotActiveConsole = unchecked((int)0x80098038);
    public const int WinBioEDisabled = unchecked((int)0x80098032);
    public const int HResultAccessDenied = unchecked((int)0x80070005);
    public const int HResultServiceDisabled = unchecked((int)0x80070422);
    public const int HResultServiceNotActive = unchecked((int)0x80070426);
    public const int HResultRpcServerUnavailable = unchecked((int)0x800706BA);

    /// <summary>
    /// True when the error says Windows wouldn't let the test run, not that the sensor is bad: the result is "could not run", never a
    /// failed fingerprint reader on the QA certificate.
    /// </summary>
    public static bool IsBlocked(int hr) => hr is WinBioECanceled or WinBioEDeviceBusy or WinBioESessionBusy or WinBioEDisabled
        or WinBioENotActiveConsole or WinBioEUnsupportedFactor or HResultAccessDenied or HResultServiceDisabled
        or HResultServiceNotActive or HResultRpcServerUnavailable
        or 0; // winbio.dll missing: no Windows error came back

    /// <summary>
    /// The fingerprint readers among Device Manager's biometric devices, for when the biometric service lists none: it is stopped, or the
    /// reader's driver didn't start. Windows Hello's face device is software (ROOT or SWD), so it isn't taken for a reader.
    /// </summary>
    public static IReadOnlyList<FingerprintSensorInfo> ReadersFrom(IEnumerable<BiometricDevice> devices) =>
    [
        .. devices
            .Where(d => !IsSoftwareDevice(d.DeviceInstanceId) && !IsOtherBiometric(d.Name))
            .Select(d => new FingerprintSensorInfo(0, d.Name ?? CoreText.L("Fingerprint.DefaultSensor"), d.Manufacturer ?? "", "", d.DeviceInstanceId, d.ProblemCode, Usable: false)),
    ];

    private static bool IsSoftwareDevice(string id) =>
        id.StartsWith(@"ROOT\", StringComparison.OrdinalIgnoreCase) || id.StartsWith(@"SWD\", StringComparison.OrdinalIgnoreCase);

    private static bool IsOtherBiometric(string? name) =>
        name is not null && (name.Contains("facial", StringComparison.OrdinalIgnoreCase) || name.Contains("iris", StringComparison.OrdinalIgnoreCase));

    /// <summary>Human-readable explanation for common WinBio and service HRESULTs.</summary>
    public static string DescribeHResult(int hr) => hr switch
    {
        WinBioECanceled => CoreText.L("Fingerprint.Hr.Canceled"),
        WinBioENoCaptureData => CoreText.L("Fingerprint.Hr.NoCaptureData"),
        WinBioEUnsupportedFactor => CoreText.L("Fingerprint.Hr.UnsupportedFactor"),
        WinBioEInvalidUnit => CoreText.L("Fingerprint.Hr.InvalidUnit"),
        WinBioECaptureAborted => CoreText.L("Fingerprint.Hr.CaptureAborted"),
        WinBioEBadCapture => CoreText.L("Fingerprint.Hr.BadCapture"),
        WinBioEInvalidDeviceState => CoreText.L("Fingerprint.Hr.InvalidDeviceState"),
        WinBioEDeviceBusy => CoreText.L("Fingerprint.Hr.DeviceBusy"),
        WinBioESessionBusy => CoreText.L("Fingerprint.Hr.DeviceBusy"),
        WinBioEConfigurationFailure => CoreText.L("Fingerprint.Hr.ConfigurationFailure"),
        WinBioESensorUnavailable => CoreText.L("Fingerprint.Hr.SensorUnavailable"),
        WinBioEDeviceFailure => CoreText.L("Fingerprint.Hr.DeviceFailure"),
        WinBioENotActiveConsole => CoreText.L("Fingerprint.Hr.NotActiveConsole"),
        WinBioEDisabled => CoreText.L("Fingerprint.Hr.Disabled"),
        HResultServiceDisabled => CoreText.L("Fingerprint.Hr.ServiceDisabled"),
        HResultServiceNotActive => CoreText.L("Fingerprint.Hr.ServiceNotActive"),
        HResultRpcServerUnavailable => CoreText.L("Fingerprint.Hr.RpcUnavailable"),
        HResultAccessDenied => CoreText.L("Fingerprint.Hr.AccessDenied"),
        _ => CoreText.L("Fingerprint.Hr.Generic", $"0x{hr:X8}"),
    };

    /// <summary>
    /// Returns a link to Device Manager &amp; drivers when any biometric device has a problem code or <c>WbioSrvc</c> is stopped/disabled.
    /// </summary>
    public static AreaCheckLink? DeviceDriversLinkFor(IReadOnlyList<FingerprintSensorInfo> sensors, BiometricServiceState service)
    {
        var hasProblem = sensors.Any(s => s.ProblemCode != 0);
        if (hasProblem || service.IsDisabled || service.IsStopped)
            return new AreaCheckLink(ModuleSlugs.DeviceDrivers, CoreText.L("Fingerprint.CheckDeviceDrivers"));
        return null;
    }

    public static (DiagnosticStatus Status, string Message) Outcome(FingerprintReaderReport r)
    {
        var sensorName = r.PrimarySensor?.DisplayName ?? CoreText.L("Fingerprint.DefaultSensor");
        var problemSensor = r.Sensors.FirstOrDefault(s => s.ProblemCode != 0);
        var problemNote = problemSensor is not null
            ? " " + CoreText.L("Fingerprint.Note.DeviceManagerProblem", problemSensor.ProblemDescription)
            : r.Service.IsDisabled
                ? " " + CoreText.L("Fingerprint.Note.ServiceDisabled")
                : r.Service.IsStopped
                    ? " " + CoreText.L("Fingerprint.Note.ServiceStopped")
                    : "";

        return r.Outcome switch
        {
            FingerprintOutcome.Passed => (DiagnosticStatus.Ok,
                (r.TouchSeenAfter is { } t
                    ? CoreText.L("Fingerprint.Outcome.PassedTimed", sensorName, t.TotalSeconds.ToString("0.0"))
                    : CoreText.L("Fingerprint.Outcome.Passed", sensorName))
                + (problemSensor is not null ? problemNote : "")),

            FingerprintOutcome.TimedOut => (DiagnosticStatus.Error,
                CoreText.L("Fingerprint.Outcome.TimedOut", sensorName, TouchWindow.TotalSeconds.ToString("0")) + problemNote),

            FingerprintOutcome.Error => (DiagnosticStatus.Error,
                CoreText.L("Fingerprint.Outcome.Failed", sensorName,
                    !string.IsNullOrWhiteSpace(r.ErrorMessage) ? r.ErrorMessage : r.HResult is { } hr ? DescribeHResult(hr) : CoreText.L("Fingerprint.UnknownError"))
                + problemNote),

            // The note says it all, and what to do about it.
            FingerprintOutcome.Blocked when problemNote.Length > 0 => (DiagnosticStatus.Warning,
                CoreText.L("Fingerprint.Outcome.Blocked", sensorName, problemNote.Trim())),

            FingerprintOutcome.Blocked => (DiagnosticStatus.Warning,
                CoreText.L("Fingerprint.Outcome.Blocked", sensorName,
                    !string.IsNullOrWhiteSpace(r.ErrorMessage) ? r.ErrorMessage : DescribeHResult(r.HResult ?? 0))),

            FingerprintOutcome.NotSupported => (DiagnosticStatus.Warning,
                CoreText.L("Fingerprint.Outcome.NotSupported")),

            _ => (DiagnosticStatus.Warning,
                CoreText.L("Fingerprint.Outcome.NoSensor")),
        };
    }

    public static DiagnosticResult ToResult(FingerprintReaderReport r)
    {
        var (status, msg) = Outcome(r);
        return new DiagnosticResult<FingerprintReaderReport>(ModuleSlugs.FingerprintReader, status, msg, DateTimeOffset.Now, r);
    }
}

/// <summary>
/// Windows Biometric Framework (<c>winbio.dll</c>) implementation of <see cref="IFingerprintSensorSource"/>.
/// Runs in user mode with no enrolled fingerprint required. All P/Invoke calls are guarded with <see cref="OperatingSystem.IsWindows"/>.
/// </summary>
[Simulation.HardwareAccess]
public sealed class WindowsFingerprintSensorSource : IFingerprintSensorSource
{
    private const uint WinBioPoolSystem = 0x00000001;
    private const uint WinBioFlagDefault = 0x00000000;
    private static readonly IntPtr WinBioDbDefault = new(1);

    private const uint CmLocateDevNodeNormal = 0x00000000;
    private const uint DnHasProblem = 0x00000400;

    // devguid.h: GUID_DEVCLASS_BIOMETRIC.
    private const string BiometricClass = "{53D29EF7-377C-4D14-864B-EB3A85769359}";
    private const uint IdListPresent = 0x100;
    private const uint IdListClass = 0x200;

    public IReadOnlyList<FingerprintSensorInfo> ListSensors() =>
        ListUnits() is { Count: > 0 } units ? units : FingerprintReader.ReadersFrom(ListDevices());

    /// <summary>Device Manager's biometric devices. It lists them whatever state the biometric service is in.</summary>
    private static IReadOnlyList<BiometricDevice> ListDevices()
    {
        if (!OperatingSystem.IsWindows()) return [];
        try
        {
            if (CM_Get_Device_ID_List_SizeW(out var length, BiometricClass, IdListClass | IdListPresent) != 0) return [];
            // Room for a reader plugged in between the two calls.
            var buffer = new char[length + 1024];
            if (CM_Get_Device_ID_ListW(BiometricClass, buffer, (uint)buffer.Length, IdListClass | IdListPresent) != 0) return [];
            return
            [
                .. new string(buffer).Split('\0', StringSplitOptions.RemoveEmptyEntries)
                    .Select(id => new BiometricDevice(id, ReadText(id, FriendlyName) ?? ReadText(id, DeviceDesc), ReadText(id, Manufacturer), ReadPnpProblemCode(id))),
            ];
        }
        catch
        {
            return [];
        }
    }

    private static string? ReadText(string deviceInstanceId, DevPropKey key)
    {
        if (!OperatingSystem.IsWindows() || CM_Locate_DevNodeW(out var node, deviceInstanceId, CmLocateDevNodeNormal) != 0) return null;
        var bytes = new byte[1024];
        var size = (uint)bytes.Length;
        if (CM_Get_DevNode_PropertyW(node, in key, out _, bytes, ref size, 0) != 0) return null;
        var text = System.Text.Encoding.Unicode.GetString(bytes, 0, (int)size).TrimEnd('\0').Trim();
        return text.Length > 0 ? text : null;
    }

    // devpkey.h: DEVPKEY_Device_*.
    private static readonly Guid DeviceProperties = new("a45c254e-df1c-4efd-8020-67d146a850e0");
    private static readonly DevPropKey DeviceDesc = new(DeviceProperties, 2), Manufacturer = new(DeviceProperties, 13), FriendlyName = new(DeviceProperties, 14);

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct DevPropKey(Guid fmtid, uint pid)
    {
        public readonly Guid Fmtid = fmtid;
        public readonly uint Pid = pid;
    }

    /// <summary>The readers the biometric service offers: none when it is stopped.</summary>
    private static IReadOnlyList<FingerprintSensorInfo> ListUnits()
    {
        if (!OperatingSystem.IsWindows()) return [];
        IntPtr arrayPtr = IntPtr.Zero;
        try
        {
            var hr = WinBioEnumBiometricUnits(FingerprintReader.WinBioTypeFingerprint, out arrayPtr, out var count);
            if (hr < 0 || arrayPtr == IntPtr.Zero || count == 0) return [];

            var list = new List<FingerprintSensorInfo>((int)Math.Min(count, 64));
            var structSize = Marshal.SizeOf<WinBioUnitSchema>();
            for (nuint i = 0; i < count && i < 64; i++)
            {
                var itemPtr = IntPtr.Add(arrayPtr, (int)i * structSize);
                var schema = Marshal.PtrToStructure<WinBioUnitSchema>(itemPtr);
                var instanceId = (schema.DeviceInstanceId ?? "").Trim();
                var problemCode = ReadPnpProblemCode(instanceId);
                list.Add(new FingerprintSensorInfo(
                    schema.UnitId,
                    (schema.Description ?? "").Trim(),
                    (schema.Manufacturer ?? "").Trim(),
                    (schema.Model ?? "").Trim(),
                    instanceId,
                    problemCode));
            }
            return list;
        }
        catch
        {
            return [];
        }
        finally
        {
            if (arrayPtr != IntPtr.Zero)
            {
                try { _ = WinBioFree(arrayPtr); } catch { }
            }
        }
    }

    public bool IsWindowInFront
    {
        get
        {
            if (!OperatingSystem.IsWindows()) return false;
            _ = GetWindowThreadProcessId(GetForegroundWindow(), out var processId);
            return processId == (uint)Environment.ProcessId;
        }
    }

    public bool BringWindowToFront()
    {
        if (!OperatingSystem.IsWindows()) return false;
        if (IsWindowInFront) return true;
        using var process = System.Diagnostics.Process.GetCurrentProcess();
        var window = process.MainWindowHandle;
        if (window == IntPtr.Zero) return false;
        if (IsIconic(window)) _ = ShowWindow(window, SwRestore);
        // When Windows refuses, it flashes RPCD's taskbar button.
        _ = SetForegroundWindow(window);
        return IsWindowInFront;
    }

    public BiometricServiceState ReadServiceState()
    {
        if (!OperatingSystem.IsWindows()) return new BiometricServiceState("Not available");
        try
        {
            using var sc = new ServiceController(FingerprintReader.WbioServiceName);
            var status = sc.Status.ToString();
            string? startType = null;
            try { startType = sc.StartType.ToString(); } catch { }
            return new BiometricServiceState(status, startType);
        }
        catch (InvalidOperationException)
        {
            return new BiometricServiceState("Not installed");
        }
        catch
        {
            return new BiometricServiceState("Unknown");
        }
    }

    public async Task<FingerprintTouchAttempt> WaitForTouchAsync(TimeSpan timeout, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            return new FingerprintTouchAttempt(false, null, 0, "Windows Biometric Framework is only available on Windows.");

        ct.ThrowIfCancellationRequested();

        int openHr;
        uint rawSession;
        try
        {
            openHr = WinBioOpenSession(
                FingerprintReader.WinBioTypeFingerprint,
                WinBioPoolSystem,
                WinBioFlagDefault,
                IntPtr.Zero,
                0,
                WinBioDbDefault,
                out rawSession);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return new FingerprintTouchAttempt(false, null, 0, "Windows Biometric Framework (winbio.dll) is not available on this PC.");
        }

        if (openHr < 0 || rawSession == 0)
            return new FingerprintTouchAttempt(false, null, openHr, FingerprintReader.DescribeHResult(openHr));

        using var session = new SafeWinBioSessionHandle(rawSession);
        using var timeoutCts = new CancellationTokenSource(timeout);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);

        var locate = Task.Run(() =>
        {
            var hr = WinBioLocateSensor(session.RawHandle, out var id);
            return (hr, id);
        });
        try { await locate.WaitAsync(linkedCts.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (linkedCts.IsCancellationRequested)
        {
            // Asked again until the wait ends: a cancel that arrives just before WinBioLocateSensor starts waiting cancels nothing.
            while (!locate.IsCompleted)
            {
                _ = WinBioCancel(session.RawHandle);
                await Task.WhenAny(locate, Task.Delay(200)).ConfigureAwait(false);
            }
        }
        var (locateHr, unitId) = await locate.ConfigureAwait(false);

        if (locateHr >= 0)
            return new FingerprintTouchAttempt(true, unitId, locateHr, null);

        if (ct.IsCancellationRequested)
            throw new OperationCanceledException(ct);

        if (timeoutCts.IsCancellationRequested)
            return new FingerprintTouchAttempt(false, null, locateHr, null, TimedOut: true);

        return new FingerprintTouchAttempt(false, null, locateHr, FingerprintReader.DescribeHResult(locateHr));
    }

    private static int ReadPnpProblemCode(string deviceInstanceId)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(deviceInstanceId)) return 0;
        try
        {
            if (CM_Locate_DevNodeW(out var devInst, deviceInstanceId, CmLocateDevNodeNormal) != 0)
                return 0;
            if (CM_Get_DevNode_Status(out var status, out var problemNumber, devInst, 0) != 0)
                return 0;
            return (status & DnHasProblem) != 0 ? (int)problemNumber : 0;
        }
        catch
        {
            return 0;
        }
    }

    /// <summary>SafeHandle ensuring <c>WinBioCloseSession</c> is always called on an open WinBio session.</summary>
    private sealed class SafeWinBioSessionHandle : SafeHandle
    {
        public SafeWinBioSessionHandle(uint sessionHandle) : base(IntPtr.Zero, ownsHandle: true)
        {
            SetHandle((IntPtr)sessionHandle);
        }

        public uint RawHandle => (uint)(nuint)handle;

        public override bool IsInvalid => handle == IntPtr.Zero;

        protected override bool ReleaseHandle()
        {
            if (handle == IntPtr.Zero) return true;
            try { _ = WinBioCloseSession((uint)(nuint)handle); } catch { }
            SetHandle(IntPtr.Zero);
            return true;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinBioVersion
    {
        public uint MajorVersion;
        public uint MinorVersion;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinBioUnitSchema
    {
        public uint UnitId;
        public uint PoolType;
        public uint BiometricFactor;
        public uint SensorSubType;
        public uint Capabilities;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string DeviceInstanceId;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string Description;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string Manufacturer;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string Model;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string SerialNumber;

        public WinBioVersion FirmwareVersion;
    }

    private const int SwRestore = 9;

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsIconic(IntPtr window);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ShowWindow(IntPtr window, int command);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(IntPtr window);

    [DllImport("winbio.dll")]
    private static extern int WinBioEnumBiometricUnits(uint factor, out IntPtr unitSchemaArray, out nuint unitCount);

    [DllImport("winbio.dll")]
    private static extern int WinBioOpenSession(
        uint factor,
        uint poolType,
        uint flags,
        IntPtr unitArray,
        nuint unitCount,
        IntPtr databaseId,
        out uint sessionHandle);

    [DllImport("winbio.dll")]
    private static extern int WinBioCloseSession(uint sessionHandle);

    [DllImport("winbio.dll")]
    private static extern int WinBioLocateSensor(uint sessionHandle, out uint unitId);

    [DllImport("winbio.dll")]
    private static extern int WinBioCancel(uint sessionHandle);

    [DllImport("winbio.dll")]
    private static extern int WinBioFree(IntPtr address);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_Device_ID_List_SizeW(out uint length, string? filter, uint flags);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_Device_ID_ListW(string? filter, [Out] char[] buffer, uint bufferLength, uint flags);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_DevNode_PropertyW(uint node, in DevPropKey key, out uint type, [Out] byte[] buffer, ref uint size, uint flags);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Locate_DevNodeW(out uint devInst, string deviceId, uint flags);

    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Get_DevNode_Status(out uint status, out uint problemNumber, uint devInst, uint flags);
}
