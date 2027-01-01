using System.Text.Json;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Tests;

public sealed class FingerprintReaderTests
{
    private static readonly FingerprintSensorInfo HealthySensor = new(
        UnitId: 1,
        Description: "Synaptics WBDI",
        Manufacturer: "Synaptics Incorporated",
        Model: "SYNA8008",
        DeviceInstanceId: @"USB\VID_06CB&PID_00BD\5&12345678&0&4",
        ProblemCode: 0);

    private static readonly BiometricServiceState RunningService = new("Running", "Manual");

    [Fact]
    public async Task DetectAsync_returns_applicable_with_stable_instance_keys_when_sensor_present()
    {
        var source = new FakeFingerprintSource([HealthySensor], RunningService);
        var module = new FingerprintReaderModule(source, isWindows: () => true);

        var detection = await module.DetectAsync(TestContext.Current.CancellationToken);

        Assert.True(detection.Applies);
        Assert.Null(detection.NotApplicableReason);
        var instance = Assert.Single(detection.Instances);
        Assert.Equal("Synaptics WBDI", instance.Label);
        Assert.Equal("Synaptics Incorporated", instance.Details);
        Assert.Equal(InstanceKeys.From(HealthySensor.DeviceInstanceId), instance.Key);
    }

    [Fact]
    public async Task DetectAsync_returns_not_applicable_when_no_sensor_present()
    {
        var source = new FakeFingerprintSource([], RunningService);
        var module = new FingerprintReaderModule(source, isWindows: () => true);

        var detection = await module.DetectAsync(TestContext.Current.CancellationToken);

        Assert.False(detection.Applies);
        Assert.Empty(detection.Instances);
        Assert.NotNull(detection.NotApplicableReason);
    }

    [Fact]
    public async Task DetectAsync_returns_not_applicable_on_non_windows()
    {
        var source = new FakeFingerprintSource([HealthySensor], RunningService);
        var module = new FingerprintReaderModule(source, isWindows: () => false);

        var detection = await module.DetectAsync(TestContext.Current.CancellationToken);

        Assert.False(detection.Applies);
        Assert.Contains("Windows", detection.NotApplicableReason);
    }

    [Fact]
    public async Task DetectAsync_never_throws_when_source_fails()
    {
        var source = new FakeFingerprintSource([], RunningService) { ThrowOnList = true };
        var module = new FingerprintReaderModule(source, isWindows: () => true);

        var detection = await module.DetectAsync(TestContext.Current.CancellationToken);

        Assert.False(detection.Applies);
    }

    [Fact]
    public async Task Hardware_gating_hides_module_when_absent_and_shows_when_present()
    {
        var absentStore = new ResultStore();
        var absentDiag = new DiagnosticsService(absentStore, [new FingerprintReaderModule(new FakeFingerprintSource([], RunningService), isWindows: () => true)]);
        await absentDiag.RedetectAsync();
        Assert.Equal(ModuleState.NotPresent, absentDiag.Catalog.StateOf(ModuleIds.FingerprintReader));

        var presentStore = new ResultStore();
        var presentDiag = new DiagnosticsService(presentStore, [new FingerprintReaderModule(new FakeFingerprintSource([HealthySensor], RunningService), isWindows: () => true)]);
        await presentDiag.RedetectAsync();
        Assert.Equal(ModuleState.Available, presentDiag.Catalog.StateOf(ModuleIds.FingerprintReader));
    }

    [Fact]
    public async Task Touch_pass_reports_sensor_maker_service_state_and_no_driver_link_when_healthy()
    {
        var source = new FakeFingerprintSource([HealthySensor], RunningService)
        {
            WaitHandler = (_, _) => Task.FromResult(new FingerprintTouchAttempt(true, 1, 0, null)),
        };
        var module = new FingerprintReaderModule(source, touchWindow: TimeSpan.FromSeconds(5), isWindows: () => true);
        var prompts = new List<string>();
        var progress = new SyncProgress(prompts.Add);

        var result = await module.RefreshAsync(progress, TestContext.Current.CancellationToken);

        Assert.Equal(DiagnosticStatus.Ok, result.Status);
        Assert.Contains(FingerprintReader.TouchPrompt, prompts);
        Assert.Contains("Passed", result.Message);
        Assert.Contains("Synaptics WBDI", result.Message);

        var report = Assert.IsType<FingerprintReaderReport>(result.Payload);
        Assert.Equal(FingerprintOutcome.Passed, report.Outcome);
        Assert.Equal(RunEnd.Finished, report.RunEnd);
        Assert.Equal(1u, report.TouchedUnitId);
        Assert.NotNull(report.TouchSeenAfter);
        Assert.Equal("Synaptics WBDI", report.PrimarySensor?.DisplayName);
        Assert.Equal("Synaptics Incorporated", report.PrimarySensor?.Manufacturer);
        Assert.Equal("Running (Manual)", report.Service.Summary);
        Assert.Null(report.DeviceDriversLink);
    }

    [Fact]
    public async Task Timeout_fails_with_clear_message()
    {
        var source = new FakeFingerprintSource([HealthySensor], RunningService)
        {
            WaitHandler = (_, _) => Task.FromResult(new FingerprintTouchAttempt(false, null, FingerprintReader.WinBioECanceled, null, TimedOut: true)),
        };
        var module = new FingerprintReaderModule(source, touchWindow: TimeSpan.FromSeconds(5), isWindows: () => true);

        var result = await module.RefreshAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(DiagnosticStatus.Error, result.Status);
        Assert.False(result.Cancelled);
        Assert.Contains("No finger touch registered", result.Message);
        Assert.Contains("Synaptics WBDI", result.Message);

        var report = Assert.IsType<FingerprintReaderReport>(result.Payload);
        Assert.Equal(FingerprintOutcome.TimedOut, report.Outcome);
        Assert.Equal(RunEnd.Finished, report.RunEnd);
    }

    [Theory]
    [InlineData(FingerprintReader.WinBioENoCaptureData, "No fingerprint data")]
    [InlineData(FingerprintReader.WinBioEDeviceFailure, "hardware failure")]
    [InlineData(unchecked((int)0x800980FF), "0x800980FF")]
    public async Task WinBio_error_fails_with_human_readable_message(int hresult, string expectedFragment)
    {
        var source = new FakeFingerprintSource([HealthySensor], RunningService)
        {
            WaitHandler = (_, _) => Task.FromResult(new FingerprintTouchAttempt(false, null, hresult, null)),
        };
        var module = new FingerprintReaderModule(source, isWindows: () => true);

        var result = await module.RefreshAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(DiagnosticStatus.Error, result.Status);
        Assert.Contains(expectedFragment, result.Message, StringComparison.OrdinalIgnoreCase);

        var report = Assert.IsType<FingerprintReaderReport>(result.Payload);
        Assert.Equal(FingerprintOutcome.Error, report.Outcome);
        Assert.Equal(hresult, report.HResult);
    }

    /// <summary>The numbers are from winbio_err.h in the Windows SDK, written out so a wrong constant fails here.</summary>
    [Theory]
    [InlineData(0x80098001u, "can't use this fingerprint reader")]
    [InlineData(0x80098004u, "cancelled")]
    [InlineData(0x80098010u, "busy")]
    [InlineData(0x8009802Du, "busy")]
    [InlineData(0x80098032u, "organization setting")]
    [InlineData(0x80098038u, "the person at the PC")]
    [InlineData(0x80070005u, "didn't allow access")]
    [InlineData(0x80070422u, "turned off")]
    [InlineData(0x80070426u, "isn't running")]
    [InlineData(0x800706BAu, "Couldn't reach")]
    public async Task Windows_not_letting_the_test_run_is_not_a_failed_reader(uint hresult, string expectedFragment)
    {
        var source = new FakeFingerprintSource([HealthySensor], RunningService)
        {
            WaitHandler = (_, _) => Task.FromResult(new FingerprintTouchAttempt(false, null, unchecked((int)hresult), null)),
        };

        var result = await new FingerprintReaderModule(source, isWindows: () => true).RefreshAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(DiagnosticStatus.Warning, result.Status);
        Assert.Contains(expectedFragment, result.Message, StringComparison.OrdinalIgnoreCase);
        var report = Assert.IsType<FingerprintReaderReport>(result.Payload);
        Assert.Equal(FingerprintOutcome.Blocked, report.Outcome);
        Assert.Equal(RunEnd.CouldNotRun, report.RunEnd);

        var store = new ResultStore();
        store.Set(result);
        var item = HardwareQaCertificate.Capture(store, "BENCH-01", DateTimeOffset.Now).Items.Single(i => i.Id == "fingerprint");
        Assert.Equal(DiagnosticStatus.NotRun, item.Status);
    }

    [Theory]
    [InlineData(0x80098006u, "stopped before it could read")]
    [InlineData(0x80098008u, "clear reading")]
    [InlineData(0x8009800Fu, "isn't ready")]
    [InlineData(0x80098026u, "No fingerprint data")]
    [InlineData(0x80098033u, "settings have a problem")]
    [InlineData(0x80098034u, "unavailable")]
    [InlineData(0x80098036u, "hardware failure")]
    public void Sensor_errors_match_the_Windows_SDK_numbers(uint hresult, string expectedFragment)
    {
        Assert.Contains(expectedFragment, FingerprintReader.DescribeHResult(unchecked((int)hresult)), StringComparison.OrdinalIgnoreCase);
        Assert.False(FingerprintReader.IsBlocked(unchecked((int)hresult)));
    }

    [Fact]
    public async Task A_sensor_with_a_Device_Manager_problem_fails_even_when_WinBio_is_blocked()
    {
        var source = new FakeFingerprintSource([HealthySensor with { ProblemCode = 43 }], RunningService)
        {
            WaitHandler = (_, _) => Task.FromResult(new FingerprintTouchAttempt(false, null, FingerprintReader.WinBioEDeviceBusy, null)),
        };
        var result = await new FingerprintReaderModule(source, isWindows: () => true).RefreshAsync(null, TestContext.Current.CancellationToken);
        Assert.Equal(DiagnosticStatus.Error, result.Status);
    }

    [Fact]
    public async Task Cancellation_via_token_or_Cancel_returns_cancelled_result()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var source = new FakeFingerprintSource([HealthySensor], RunningService)
        {
            WaitHandler = async (_, ct) =>
            {
                started.TrySetResult();
                await Task.Delay(TimeSpan.FromSeconds(30), ct);
                return new FingerprintTouchAttempt(true, 1, 0, null);
            },
        };
        var module = new FingerprintReaderModule(source, isWindows: () => true);

        var runTask = module.RefreshAsync(null, TestContext.Current.CancellationToken);
        await started.Task;
        module.Cancel();

        var result = await runTask;
        Assert.True(result.Cancelled);
        Assert.Equal(DiagnosticStatus.Warning, result.Status);
        Assert.Contains("cancelled", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Problem_code_on_biometric_device_links_to_DeviceDrivers()
    {
        var brokenSensor = HealthySensor with { ProblemCode = 43 };
        var source = new FakeFingerprintSource([brokenSensor], RunningService)
        {
            WaitHandler = (_, _) => Task.FromResult(new FingerprintTouchAttempt(false, null, FingerprintReader.WinBioEDeviceFailure, null)),
        };
        var module = new FingerprintReaderModule(source, isWindows: () => true);

        var result = await module.RefreshAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(DiagnosticStatus.Error, result.Status);
        Assert.Contains("Code 43", result.Message);
        Assert.Contains("Device Manager", result.Message);

        var report = Assert.IsType<FingerprintReaderReport>(result.Payload);
        Assert.True(report.HasProblemCode);
        Assert.NotNull(report.DeviceDriversLink);
        Assert.Equal(ModuleSlugs.DeviceDrivers, report.DeviceDriversLink!.CheckId);
    }

    [Theory]
    [InlineData("Stopped", "Manual")]
    [InlineData("Stopped", "Disabled")]
    public async Task Stopped_or_disabled_WbioSrvc_links_to_DeviceDrivers(string status, string startType)
    {
        var service = new BiometricServiceState(status, startType);
        var source = new FakeFingerprintSource([HealthySensor], service)
        {
            WaitHandler = (_, _) => Task.FromResult(new FingerprintTouchAttempt(false, null, FingerprintReader.HResultServiceNotActive, null)),
        };
        var module = new FingerprintReaderModule(source, isWindows: () => true);

        var result = await module.RefreshAsync(null, TestContext.Current.CancellationToken);

        var report = Assert.IsType<FingerprintReaderReport>(result.Payload);
        Assert.Equal($"{status} ({startType})", report.Service.Summary);
        Assert.NotNull(report.DeviceDriversLink);
        Assert.Equal(ModuleSlugs.DeviceDrivers, report.DeviceDriversLink!.CheckId);
        Assert.Contains("Device Manager", result.Message);
    }

    [Fact]
    public async Task NoSensor_and_NotSupported_report_CouldNotRun()
    {
        var noSensor = new FingerprintReaderModule(new FakeFingerprintSource([], RunningService), isWindows: () => true);
        var noSensorResult = await noSensor.RefreshAsync(null, TestContext.Current.CancellationToken);
        var noSensorReport = Assert.IsType<FingerprintReaderReport>(noSensorResult.Payload);
        Assert.Equal(FingerprintOutcome.NoSensor, noSensorReport.Outcome);
        Assert.Equal(RunEnd.CouldNotRun, noSensorReport.RunEnd);

        var nonWindows = new FingerprintReaderModule(new FakeFingerprintSource([HealthySensor], RunningService), isWindows: () => false);
        var nonWinResult = await nonWindows.RefreshAsync(null, TestContext.Current.CancellationToken);
        var nonWinReport = Assert.IsType<FingerprintReaderReport>(nonWinResult.Payload);
        Assert.Equal(FingerprintOutcome.NotSupported, nonWinReport.Outcome);
        Assert.Equal(RunEnd.CouldNotRun, nonWinReport.RunEnd);
    }

    [Fact]
    public void InteractiveExport_serializes_fingerprint_report_fields()
    {
        var report = new FingerprintReaderReport(
            FingerprintOutcome.Passed,
            [HealthySensor],
            RunningService,
            TouchedUnitId: 1,
            TouchSeenAfter: TimeSpan.FromSeconds(1.4));
        var result = FingerprintReader.ToResult(report);
        var page = new InteractiveExport.PageState("fingerprint", ["fingerprint"], false, false, false, false);
        static InteractiveExport.ModuleState NotRun(string slug) => new(DiagnosticResult.NotRun(slug), false);

        using var doc = JsonDocument.Parse(InteractiveExport.ToJson(
            page,
            new PhysicalBenchQaSnapshot(),
            NotRun(ModuleSlugs.Webcam),
            NotRun(ModuleSlugs.SpeakerToMic),
            NotRun(ModuleSlugs.MicToSpeaker),
            fingerprint: result));

        var fp = doc.RootElement.GetProperty("tests").EnumerateArray().Single(t => t.GetProperty("id").GetString() == "fingerprint");
        Assert.Equal("done", fp.GetProperty("state").GetString());
        Assert.Equal("passed", fp.GetProperty("result").GetString());
        Assert.True(fp.GetProperty("open").GetBoolean());
        var measured = fp.GetProperty("measured");
        Assert.Equal("Passed", measured.GetProperty("outcome").GetString());
        Assert.Equal("Running", measured.GetProperty("serviceStatus").GetString());
        Assert.Equal("Manual", measured.GetProperty("serviceStartType").GetString());
        Assert.Equal(1.4, measured.GetProperty("touchSeenAfterSeconds").GetDouble());
        var sensor = Assert.Single(measured.GetProperty("sensors").EnumerateArray());
        Assert.Equal("Synaptics WBDI", sensor.GetProperty("name").GetString());
        Assert.Equal("Synaptics Incorporated", sensor.GetProperty("manufacturer").GetString());

        // A PC without a reader: the page doesn't list the test, and neither does its data.
        using var hidden = JsonDocument.Parse(InteractiveExport.ToJson(page with { HiddenTestIds = ["fingerprint"] }, new PhysicalBenchQaSnapshot(),
            NotRun(ModuleSlugs.Webcam), NotRun(ModuleSlugs.SpeakerToMic), NotRun(ModuleSlugs.MicToSpeaker)));
        Assert.DoesNotContain(hidden.RootElement.GetProperty("tests").EnumerateArray(), t => t.GetProperty("id").GetString() == "fingerprint");
    }

    // HP ZBook, Dec 26: a reader without problems, and WbioSrvc stopped, so WinBio listed no reader and the test was hidden.
    private static readonly BiometricDevice ZBookReader = new(@"USB\VID_06CB&PID_00F0\C339B5BD8711", "Synaptics FS7605 Touch Fingerprint Sensor with PurePrint(TM)", "Synaptics", 0);
    private static readonly BiometricDevice FaceDevice = new(@"ROOT\WINDOWSHELLOFACESOFTWAREDRIVER\0000", "Gesichtserkennung (Windows Hello)", "Microsoft", 0);

    [Fact]
    public void Device_Manager_readers_leave_out_face_recognition()
    {
        var reader = Assert.Single(FingerprintReader.ReadersFrom(
            [FaceDevice, ZBookReader, new(@"USB\VID_1234&PID_0001\1", "Iris camera", null, 0)]));

        Assert.Equal(ZBookReader.DeviceInstanceId, reader.DeviceInstanceId);
        Assert.Equal(ZBookReader.Name, reader.DisplayName);
        Assert.False(reader.Usable);
        Assert.Empty(FingerprintReader.ReadersFrom([FaceDevice]));
    }

    [Theory]
    [InlineData("Stopped", 0, FingerprintOutcome.Blocked, "is stopped")]
    [InlineData("Running", 0, FingerprintOutcome.Blocked, "Restart the PC")]
    [InlineData("Stopped", 43, FingerprintOutcome.Error, "Device Manager reports")]
    public async Task A_reader_only_Device_Manager_lists_shows_the_test_and_asks_for_no_touch(string status, int problem, FingerprintOutcome expected, string fragment)
    {
        var source = new FakeFingerprintSource(FingerprintReader.ReadersFrom([ZBookReader with { ProblemCode = problem }]), new(status, "Automatic"))
        {
            WaitHandler = (_, _) => throw new InvalidOperationException("Asked for a touch that can't arrive."),
        };
        var module = new FingerprintReaderModule(source, isWindows: () => true);

        Assert.True((await module.DetectAsync(TestContext.Current.CancellationToken)).Applies);
        var result = await module.RefreshAsync(null, TestContext.Current.CancellationToken);

        var report = Assert.IsType<DiagnosticResult<FingerprintReaderReport>>(result).Data;
        Assert.NotNull(report);
        Assert.Equal(expected, report.Outcome);
        Assert.Contains(fragment, result.Message);
    }

    [Fact]
    public async Task A_window_that_never_becomes_active_is_not_a_failed_reader_and_asks_for_no_touch()
    {
        var source = new FakeFingerprintSource([HealthySensor], RunningService)
        {
            InFront = new([false]),
            WaitHandler = (_, _) => throw new InvalidOperationException("Asked for a touch that can't arrive."),
        };
        var prompts = new List<string>();
        var module = new FingerprintReaderModule(source, isWindows: () => true, frontWindow: TimeSpan.FromMilliseconds(150));

        var result = await module.RefreshAsync(new SyncProgress(prompts.Add), TestContext.Current.CancellationToken);

        var report = Assert.IsType<DiagnosticResult<FingerprintReaderReport>>(result).Data;
        Assert.NotNull(report);
        Assert.Equal(FingerprintOutcome.Blocked, report.Outcome);
        Assert.Contains("window", result.Message);
        Assert.Contains(prompts, p => p.Contains("Click the RPCD window"));
    }

    [Theory]
    [InlineData(new[] { false, false, true }, false, FingerprintOutcome.Passed)] // clicked while the test waits, then touched
    [InlineData(new[] { true, false }, true, FingerprintOutcome.Blocked)]        // another window became active during the wait
    [InlineData(new[] { true }, true, FingerprintOutcome.TimedOut)]
    public async Task A_missing_touch_fails_the_reader_only_when_the_window_was_active(bool[] inFront, bool timesOut, FingerprintOutcome expected)
    {
        var source = new FakeFingerprintSource([HealthySensor], RunningService)
        {
            InFront = new(inFront),
            WaitHandler = (_, _) => Task.FromResult(timesOut
                ? new FingerprintTouchAttempt(false, null, FingerprintReader.WinBioECanceled, null, TimedOut: true)
                : new FingerprintTouchAttempt(true, 1, 0, null)),
        };
        var module = new FingerprintReaderModule(source, isWindows: () => true);

        var result = await module.RefreshAsync(null, TestContext.Current.CancellationToken);

        var report = Assert.IsType<DiagnosticResult<FingerprintReaderReport>>(result).Data;
        Assert.NotNull(report);
        Assert.Equal(expected, report.Outcome);
    }

    [Fact]
    public async Task Closing_the_touch_window_ends_the_test_without_failing_the_reader()
    {
        var source = new FakeFingerprintSource([HealthySensor], RunningService)
        {
            WaitHandler = async (_, ct) =>
            {
                await Task.Delay(Timeout.Infinite, ct);
                throw new InvalidOperationException("Not reached.");
            },
        };
        var module = new FingerprintReaderModule(source, isWindows: () => true);

        var run = module.RefreshAsync(null, TestContext.Current.CancellationToken);
        source.WindowClosed.Cancel();
        var result = await run;

        var report = Assert.IsType<DiagnosticResult<FingerprintReaderReport>>(result).Data;
        Assert.NotNull(report);
        Assert.Equal(FingerprintOutcome.Blocked, report.Outcome);
        Assert.True(source.WindowDisposed);
    }

    private sealed class SyncProgress(Action<string> onReport) : IProgress<string>
    {
        public void Report(string value) => onReport(value);
    }

    private sealed class FakeFingerprintSource(IReadOnlyList<FingerprintSensorInfo> sensors, BiometricServiceState service) : IFingerprintSensorSource
    {
        private sealed class FakeWindow(FakeFingerprintSource source) : IFingerprintTouchWindow
        {
            public bool IsActive => source.InFront.Count > 1 ? source.InFront.Dequeue() : source.InFront.Peek();
            public CancellationToken Closed => source.WindowClosed.Token;
            public Task<bool> ActivateAsync() => Task.FromResult(IsActive);
            public Task<T> RunAsync<T>(Func<T> work) => Task.FromResult(work());
            public void Dispose() => source.WindowDisposed = true;
        }

        public bool ThrowOnList { get; init; }
        /// <summary>What each look at the window answers, in order; the last one repeats.</summary>
        public Queue<bool> InFront { get; init; } = new([true]);
        public CancellationTokenSource WindowClosed { get; } = new();
        public bool WindowDisposed { get; private set; }
        public Task<IFingerprintTouchWindow?> OpenWindowAsync() => Task.FromResult<IFingerprintTouchWindow?>(new FakeWindow(this));
        public Func<TimeSpan, CancellationToken, Task<FingerprintTouchAttempt>>? WaitHandler { get; init; }

        public IReadOnlyList<FingerprintSensorInfo> ListSensors()
        {
            if (ThrowOnList) throw new InvalidOperationException("WinBio failed");
            return sensors;
        }

        public BiometricServiceState ReadServiceState() => service;

        public Task<FingerprintTouchAttempt> WaitForTouchAsync(IFingerprintTouchWindow window, TimeSpan timeout, CancellationToken ct) =>
            WaitHandler is not null
                ? WaitHandler(timeout, ct)
                : Task.FromResult(new FingerprintTouchAttempt(true, sensors.FirstOrDefault()?.UnitId ?? 1, 0, null));
    }
}
