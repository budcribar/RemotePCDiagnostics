using System.Diagnostics;
using RemotePCDiagnostics.Core.Localization;
using static RemotePCDiagnostics.Core.Areas.FingerprintReader;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>
/// Interactive fingerprint reader touch test (<see cref="FingerprintReader"/> has its rules).
/// Implements <see cref="IDetectableModule"/> so the test is shown only on PCs that have a fingerprint sensor.
/// Calls <c>WinBioLocateSensor</c> through <see cref="IFingerprintSensorSource"/> (no enrolled fingerprint or admin required).
/// </summary>
public sealed class FingerprintReaderModule(
    IFingerprintSensorSource source,
    ILogger? log = null,
    TimeSpan? touchWindow = null,
    Func<bool>? isWindows = null,
    TimeSpan? frontWindow = null) : OnDemandModuleBase(log), IDetectableModule
{
    private readonly TimeSpan _touchWindow = touchWindow ?? TouchWindow;
    private readonly TimeSpan _frontWindow = frontWindow ?? FrontWindow;
    private readonly Func<bool> _isWindows = isWindows ?? OperatingSystem.IsWindows;

    public override string Name => ModuleSlugs.FingerprintReader;
    public override Guid Id => ModuleIds.FingerprintReader;
    public override string DisplayName => "Fingerprint reader test";

    public Task<ModuleDetection> DetectAsync(CancellationToken ct = default)
    {
        if (!_isWindows())
            return Task.FromResult(ModuleDetection.NotApplicable(CoreText.L("Fingerprint.Detect.WindowsOnly")));

        try
        {
            var sensors = source.ListSensors();
            if (sensors.Count == 0)
                return Task.FromResult(ModuleDetection.NotApplicable(CoreText.L("Fingerprint.Detect.NoSensor")));

            var instances = sensors.Select(s => new ModuleInstance(
                InstanceKeys.From(!string.IsNullOrWhiteSpace(s.DeviceInstanceId) ? s.DeviceInstanceId : $"winbio-unit-{s.UnitId}"),
                s.DisplayName,
                string.IsNullOrWhiteSpace(s.Manufacturer) ? null : s.Manufacturer));
            return Task.FromResult(ModuleDetection.For(instances));
        }
        catch
        {
            return Task.FromResult(ModuleDetection.NotApplicable(CoreText.L("Fingerprint.Detect.QueryFailed")));
        }
    }

    protected override async Task<DiagnosticResult> RunCoreAsync(IProgress<string>? progress, CancellationToken ct)
    {
        var service = source.ReadServiceState();
        if (!_isWindows())
            return ToResult(new FingerprintReaderReport(FingerprintOutcome.NotSupported, [], service));

        var sensors = source.ListSensors();
        var link = DeviceDriversLinkFor(sensors, service);
        if (sensors.Count == 0)
            return ToResult(new FingerprintReaderReport(FingerprintOutcome.NoSensor, [], service, DeviceDriversLink: link));

        // No touch can arrive, so nobody is asked for one. A reader with a Device Manager problem fails; otherwise this says nothing about it.
        if (sensors.All(s => !s.Usable))
        {
            var broken = sensors.Any(s => s.ProblemCode != 0);
            LogWarn($"{Name}: Windows' biometric service doesn't offer the reader (WbioSrvc={service.Summary}, problem codes {string.Join(", ", sensors.Select(s => s.ProblemCode))})");
            return ToResult(new FingerprintReaderReport(
                broken ? FingerprintOutcome.Error : FingerprintOutcome.Blocked,
                sensors,
                service,
                ErrorMessage: CoreText.L(broken ? "Fingerprint.Hr.SensorUnavailable" : "Fingerprint.NotOffered"),
                DeviceDriversLink: link));
        }

        // Windows gives a touch only to the app whose window is active. A technician who starts the test from another PC doesn't make it so.
        if (!await WaitForFrontAsync(progress, ct).ConfigureAwait(false))
        {
            LogWarn($"{Name}: RPCD's window wasn't active on this PC, so no touch could arrive");
            return NotInFront(null);
        }

        progress?.Report(CoreText.L("Fingerprint.TouchPrompt"));
        var started = Stopwatch.GetTimestamp();
        var attempt = await source.WaitForTouchAsync(_touchWindow, ct).ConfigureAwait(false);
        var elapsed = Stopwatch.GetElapsedTime(started);

        // Re-read service state after the touch attempt (WbioSrvc is manual-start and may have started during the call).
        service = source.ReadServiceState();
        link = DeviceDriversLinkFor(sensors, service);

        if (attempt.Cancelled)
            throw new OperationCanceledException(ct);

        if (attempt.Succeeded)
        {
            Log($"{Name}: touch registered on unit {attempt.UnitId} after {elapsed.TotalSeconds:0.0} s (WbioSrvc={service.Summary})");
            return ToResult(new FingerprintReaderReport(
                FingerprintOutcome.Passed,
                sensors,
                service,
                TouchedUnitId: attempt.UnitId,
                TouchSeenAfter: elapsed,
                HResult: attempt.HResult,
                DeviceDriversLink: link));
        }

        if (attempt.TimedOut && !source.IsWindowInFront)
        {
            LogWarn($"{Name}: no touch registered, and RPCD's window was no longer active on this PC");
            return NotInFront(attempt.HResult);
        }

        if (attempt.TimedOut)
        {
            Log($"{Name}: no touch registered within {_touchWindow.TotalSeconds:0} s (WbioSrvc={service.Summary})");
            return ToResult(new FingerprintReaderReport(
                FingerprintOutcome.TimedOut,
                sensors,
                service,
                HResult: attempt.HResult,
                ErrorMessage: attempt.ErrorMessage,
                DeviceDriversLink: link));
        }

        var errText = !string.IsNullOrWhiteSpace(attempt.ErrorMessage) ? attempt.ErrorMessage : DescribeHResult(attempt.HResult);
        // A sensor Device Manager reports a problem for is a real failure, whatever WinBio says.
        var blocked = IsBlocked(attempt.HResult) && sensors.All(s => s.ProblemCode == 0);
        LogWarn($"{Name}: WinBio error 0x{attempt.HResult:X8} ({errText}, WbioSrvc={service.Summary})");
        return ToResult(new FingerprintReaderReport(
            blocked ? FingerprintOutcome.Blocked : FingerprintOutcome.Error,
            sensors,
            service,
            HResult: attempt.HResult,
            ErrorMessage: errText,
            DeviceDriversLink: link));

        DiagnosticResult NotInFront(int? hr) => ToResult(new FingerprintReaderReport(
            FingerprintOutcome.Blocked, sensors, service, HResult: hr, ErrorMessage: CoreText.L("Fingerprint.NotInFront"), DeviceDriversLink: link));
    }

    /// <summary>Makes RPCD's window the active one, or asks the person to click it when Windows doesn't allow that.</summary>
    private async Task<bool> WaitForFrontAsync(IProgress<string>? progress, CancellationToken ct)
    {
        if (source.BringWindowToFront()) return true;
        progress?.Report(CoreText.L("Fingerprint.FrontPrompt"));
        var started = Stopwatch.GetTimestamp();
        while (Stopwatch.GetElapsedTime(started) < _frontWindow)
        {
            await Task.Delay(100, ct).ConfigureAwait(false);
            if (source.IsWindowInFront) return true;
        }
        return false;
    }
}
