using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Audio;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.DeviceSensors;
using RemotePCDiagnostics.Core.Display;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Platform;
using RemotePCDiagnostics.Core.Usb;
using RemotePCDiagnostics.Modules.BiosFirmware;
using RemotePCDiagnostics.Modules.DeviceSensors;
using RemotePCDiagnostics.Modules.Displays;
using RemotePCDiagnostics.Modules.Sound;
using RemotePCDiagnostics.Modules.UsbPorts;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// Fault-injection tests verifying that simulated bad hardware readings, corrupt/extreme sensor values,
/// unreadable snapshots, and thrown hardware-source exceptions never crash a check and never silently pass as Ok.
/// </summary>
public sealed class BadHardwareErrorPropagationTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static SystemCommandRunner FailingCommands() =>
        new(new StubLauncher((_, _) => new ProcessResult(1, "", "Simulated command failure")), scripted: true);

    // ---- 1. Thrown exceptions from hardware sources: never crash, never pass as Ok ----

    [Fact]
    public async Task HardwareSourceExceptions_NeverCrashAndNeverPassAsOk()
    {
        var modules = new IDiagnosticModule[]
        {
            new DriveHealthModule(new ThrowingDriveSource(), volumes: () => []),
            new BatteryPowerModule(new ThrowingBatterySource(), delay: (_, _) => Task.CompletedTask),
            new DeviceDriversModule(new ThrowingDriverSource()),
            new NetworkModule(new ThrowingNetworkSource(), includeWifiAndIpConfig: true, offline: true),
            new DisplaysModule(new ThrowingDisplaySource(), FailingCommands(), new ThrowingWmiSource(), new ThrowingRegistrySource()),
            new UsbPortsModule(new ThrowingUsbSource(), FailingCommands(), new ThrowingWmiSource(), new ThrowingRegistrySource(), dropWatch: TimeSpan.Zero),
            new DeviceSensorsModule(new ThrowingDeviceSensorSource(), new ThrowingWmiSource()),
            new SoundModule(new ThrowingAudioStateSource(), new ThrowingServiceSource(), new ThrowingDriverSource(), new ThrowingWmiSource(), new ThrowingRegistrySource(), pendingRecheck: TimeSpan.Zero),
            new BiosFirmwareModule(new ThrowingBiosService()),
        };

        foreach (var module in modules)
        {
            var result = await module.RefreshAsync(null, Ct);
            Assert.NotNull(result);
            Assert.False(string.IsNullOrWhiteSpace(result.Message), $"{module.Name} returned an empty message on exception.");
            Assert.NotEqual(DiagnosticStatus.Ok, result.Status);
            Assert.True(
                result.Status is DiagnosticStatus.Error or DiagnosticStatus.Warning,
                $"{module.Name} returned unexpected status {result.Status} when its hardware source threw.");
        }
    }

    // ---- 2. Unreadable / null / error snapshots: never crash, never silently pass as Ok ----

    [Fact]
    public async Task UnreadableOrErrorSnapshots_PropagateNonOkStatus()
    {
        var modules = new IDiagnosticModule[]
        {
            new DriveHealthModule(new StubDriveSource(null), volumes: () => []),
            new BatteryPowerModule(new StubBatterySource(null, null), delay: (_, _) => Task.CompletedTask),
            new DeviceDriversModule(new StubDriverSource(null, null)),
            new NetworkModule(new StubNetworkSource(null), includeWifiAndIpConfig: true, offline: true),
            new DisplaysModule(new StubDisplaySource(DisplaySnapshot.Unavailable("DXGI adapter enumeration failed")), FailingCommands(), new FailingWmiSource(), new EmptyRegistrySource()),
            new UsbPortsModule(new StubUsbSource(UsbSnapshot.Unavailable("SetupAPI USB tree failed")), FailingCommands(), new FailingWmiSource(), new EmptyRegistrySource(), dropWatch: TimeSpan.Zero),
            new DeviceSensorsModule(new StubDeviceSensorSource(DeviceSensorSnapshot.Unavailable("Windows Sensor API failed")), new FailingWmiSource()),
            new SoundModule(new StubAudioStateSource(new AudioState([], [], Error: "Core Audio endpoint enumeration failed")), new StubServiceSource(null), new StubDriverSource(null, null), new FailingWmiSource(), new EmptyRegistrySource(), pendingRecheck: TimeSpan.Zero),
            new BiosFirmwareModule(new StubBiosService(new BiosLatestInfo(BiosCheckStatus.ProviderUnavailable, "hp", Message: "Catalog HTTP 503"))),
            new BiosFirmwareModule(new StubBiosService(BiosLatestInfo.Offline("hp", "No network"))),
            new DiskSpaceModule(source: new StubLargeFileScanSource(LargeFileScan.Failed("C:\\", "I/O device error reading volume"))),
        };

        foreach (var module in modules)
        {
            var result = await module.RefreshAsync(null, Ct);
            Assert.NotNull(result);
            Assert.False(string.IsNullOrWhiteSpace(result.Message), $"{module.Name} returned an empty message on unreadable snapshot.");
            Assert.NotEqual(DiagnosticStatus.Ok, result.Status);
        }
    }

    // ---- 3. Simulated BAD HARDWARE findings: must flag Warning/Error, never Ok ----

    [Fact]
    public async Task DriveHealth_FailingDriveAndCorruptReadings_PropagatesErrorAndDoesNotCrash()
    {
        var failing = new DriveHealth(
            Name: "NVMe Failing SSD", Serial: "BAD-001", MediaType: "SSD", BusType: "NVMe",
            Health: "Unhealthy", Operational: "Predictive Failure",
            SizeBytes: 512L * 1024 * 1024 * 1024, TemperatureC: 74, Wear: 96,
            ReadErrors: 128, WriteErrors: 12, PowerOnHours: 14000, Letters: "C");

        var module = new DriveHealthModule(new StubDriveSource(new DriveList([failing])), volumes: () => []);
        var result = await module.RefreshAsync(null, Ct);

        Assert.Equal(DiagnosticStatus.Error, result.Status);
        var report = Assert.IsType<AreaReport>(result.Report());
        Assert.Contains(report.Cards, c => c.Level == AreaLevel.Error);

        // Corrupt / out-of-range raw fields must sanitize cleanly without throwing.
        var corrupt = DriveHealth.FromRow(new Dictionary<string, string>
        {
            ["Name"] = "Corrupt Disk",
            ["Health"] = "Warning",
            ["Size"] = "-4096",
            ["Temperature"] = "-999",
            ["Wear"] = "999",
            ["ReadErrors"] = "-5",
            ["WriteErrors"] = "not-a-number",
            ["PowerOnHours"] = "-10",
        });
        Assert.Null(corrupt.SizeBytes);
        Assert.Null(corrupt.TemperatureC);
        Assert.Null(corrupt.Wear);
        Assert.Null(corrupt.ReadErrors);
        Assert.Equal(AreaLevel.Warning, corrupt.Level);
    }

    [Fact]
    public async Task BatteryPower_DegradedCriticalBatteryAndCorruptValues_PropagatesFailureWithoutCrashing()
    {
        var failingBattery = new BatteryStatus(
            Model: "BAD-BAT", Manufacturer: "OEM", Chemistry: "Li-ion", State: "Discharging",
            PercentRemaining: 12, DesignCapacity: 60_000, MaxCapacity: 18_000, CycleCount: 1200,
            PowerOnline: true, IsCharging: false, IsDischarging: true, DischargeRateMw: 15_000)
        {
            Critical = true,
            DeviceStatus = "Pred Fail",
        };

        var module = new BatteryPowerModule(
            new StubBatterySource([failingBattery], "Balanced"),
            delay: (_, _) => Task.CompletedTask);
        var result = await module.RefreshAsync(null, Ct);

        Assert.True(result.Status is DiagnosticStatus.Error or DiagnosticStatus.Warning,
            $"Expected Error/Warning for critical degraded battery, got {result.Status}: {result.Message}");

        // Corrupt extreme / NaN values must not crash Build or CollectAsync.
        var corruptBattery = new BatteryStatus(
            Model: "", Manufacturer: "", Chemistry: "", State: "",
            PercentRemaining: -5, DesignCapacity: -100, MaxCapacity: 0, CycleCount: -1,
            PowerOnline: true, IsCharging: false, IsDischarging: false)
        {
            TemperatureC = double.NaN,
            VoltageMv = -1,
            ReportedFullChargeMwh = 0,
        };
        var corruptModule = new BatteryPowerModule(
            new StubBatterySource([corruptBattery], "Balanced"),
            delay: (_, _) => Task.CompletedTask);
        var corruptResult = await corruptModule.RefreshAsync(null, Ct);
        Assert.NotNull(corruptResult);
    }

    [Fact]
    public async Task DeviceDrivers_Code43FaultingDevice_PropagatesErrorOrWarning()
    {
        var problem = new ProblemDevice("NVIDIA GeForce RTX", "Display", @"PCI\VEN_10DE&DEV_0001", 43, "Error");
        var module = new DeviceDriversModule(new StubDriverSource([problem], []));
        var result = await module.RefreshAsync(null, Ct);

        Assert.True(result.Status is DiagnosticStatus.Error or DiagnosticStatus.Warning,
            $"Expected Error/Warning for Code 43 device, got {result.Status}: {result.Message}");
    }

    [Fact]
    public async Task Displays_MissingEdidAndInactiveExternalMonitor_PropagatesWarning()
    {
        var outputs = new[]
        {
            new DisplayOutput("adapter-1", 1, OutputTechnology: 5 /* HDMI */, Available: true, Active: false,
                AdapterName: "Test GPU", MonitorName: "External Monitor", Edid: null),
        };
        var module = new DisplaysModule(
            new StubDisplaySource(new DisplaySnapshot(outputs)),
            FailingCommands(),
            new FailingWmiSource(),
            new EmptyRegistrySource());
        var result = await module.RefreshAsync(null, Ct);

        Assert.True(result.Status is DiagnosticStatus.Warning or DiagnosticStatus.Error,
            $"Expected Warning/Error for missing EDID + inactive external monitor, got {result.Status}: {result.Message}");
    }

    [Fact]
    public async Task UsbPorts_FaultingDevice_PropagatesWarningOrError()
    {
        var nodes = new[]
        {
            new UsbNode(@"PCI\ROOT_HUB", null, UsbNodeKind.RootHub, "USB Root Hub (USB 3.0)"),
            new UsbNode(@"USB\VID_1234&PID_5678\BAD", @"PCI\ROOT_HUB", UsbNodeKind.Device, "Unknown USB Device (Device Descriptor Request Failed)", ProblemCode: 43, Port: 2),
        };
        var module = new UsbPortsModule(
            new StubUsbSource(new UsbSnapshot(nodes)),
            FailingCommands(),
            new FailingWmiSource(),
            new EmptyRegistrySource(),
            dropWatch: TimeSpan.Zero);
        var result = await module.RefreshAsync(null, Ct);

        Assert.True(result.Status is DiagnosticStatus.Warning or DiagnosticStatus.Error,
            $"Expected Warning/Error for Code 43 USB device, got {result.Status}: {result.Message}");
    }

    [Fact]
    public async Task DeviceSensors_ErrorStateSensor_PropagatesWarningOrError()
    {
        var sensors = new[]
        {
            new DeviceSensor(
                Id: "{11111111-1111-1111-1111-111111111111}",
                TypeId: DeviceSensorTypes.Accelerometer3D,
                Name: "Faulty Accelerometer",
                State: DeviceSensorStatus.Error,
                ReadError: "Hardware sensor failed self-test"),
        };
        var module = new DeviceSensorsModule(new StubDeviceSensorSource(new DeviceSensorSnapshot(sensors)), new FailingWmiSource());
        var result = await module.RefreshAsync(null, Ct);

        Assert.True(result.Status is DiagnosticStatus.Warning or DiagnosticStatus.Error,
            $"Expected Warning/Error for sensor in Error state, got {result.Status}: {result.Message}");
    }

    [Fact]
    public async Task Sound_StoppedAudioServiceAndFaultingAudioDevice_PropagatesWarningOrError()
    {
        var services = new[]
        {
            new ServiceInfo(SoundModule.AudioSrv, "Windows Audio", "Stopped", "Auto", "LocalService", ""),
            new ServiceInfo(SoundModule.EndpointBuilder, "Windows Audio Endpoint Builder", "Running", "Auto", "LocalSystem", ""),
        };
        var problem = new ProblemDevice("Realtek Audio", "MEDIA", @"HDAUDIO\FUNC_01&VEN_10EC", 10, "Error");
        var module = new SoundModule(
            new StubAudioStateSource(new AudioState([], [])),
            new StubServiceSource(services),
            new StubDriverSource([problem], []),
            new FailingWmiSource(),
            new EmptyRegistrySource(),
            pendingRecheck: TimeSpan.Zero);
        var result = await module.RefreshAsync(null, Ct);

        Assert.True(result.Status is DiagnosticStatus.Warning or DiagnosticStatus.Error,
            $"Expected Warning/Error for stopped Audiosrv + Code 10 audio device, got {result.Status}: {result.Message}");
    }

    [Fact]
    public async Task Network_AdapterWithPacketErrors_PropagatesWarningOrError()
    {
        var adapter = new NetworkAdapter(
            Name: "Ethernet", Description: "Intel I225-V", Manufacturer: "Intel", Mac: "00:11:22:33:44:55",
            ConnectionStatus: "Connected", Enabled: true, Physical: true, SpeedBps: 1_000_000_000,
            PacketsIn: 1000, PacketsOut: 1000, ErrorsIn: 250, ErrorsOut: 50, DropsIn: 0, DropsOut: 0);
        var module = new NetworkModule(new StubNetworkSource([adapter]), includeWifiAndIpConfig: false, offline: true);
        var result = await module.RefreshAsync(null, Ct);

        Assert.True(result.Status is DiagnosticStatus.Warning or DiagnosticStatus.Error,
            $"Expected Warning/Error for NIC with 300 packet errors, got {result.Status}: {result.Message}");
    }

    // ---- 4. Partial-failure cases: one hardware reader fails while a secondary reader succeeds ----

    [Fact]
    public async Task PartialHardwareFailures_AreNeverSwallowedAsOk()
    {
        var runningAudioServices = new[]
        {
            new ServiceInfo(SoundModule.AudioSrv, "Windows Audio", "Running", "Auto", "LocalService", ""),
            new ServiceInfo(SoundModule.EndpointBuilder, "Windows Audio Endpoint Builder", "Running", "Auto", "LocalSystem", ""),
        };
        var okDriver = new DriverEntry("Intel Audio", "MEDIA", "Intel", "10.0.1", new DateOnly(2026, 1, 1), true);

        var cases = new (string Label, IDiagnosticModule Module)[]
        {
            ("DeviceDrivers: problems null while drivers succeeded",
                new DeviceDriversModule(new StubDriverSource(null, [okDriver]))),
            ("BatteryPower: batteries null while power plan succeeded",
                new BatteryPowerModule(new StubBatterySource(null, "Balanced"), delay: (_, _) => Task.CompletedTask)),
            ("Sound: Core Audio failed while Audiosrv is Running",
                new SoundModule(new StubAudioStateSource(new AudioState([], [], Error: "Core Audio unavailable")),
                    new StubServiceSource(runningAudioServices), new StubDriverSource([], []),
                    new FailingWmiSource(), new EmptyRegistrySource(), pendingRecheck: TimeSpan.Zero)),
            ("DeviceSensors: Sensor API failed while WMI succeeded empty",
                new DeviceSensorsModule(new StubDeviceSensorSource(DeviceSensorSnapshot.Unavailable("Sensor COM failed")),
                    new EmptyWmiSource())),
            ("Displays: monitors ok while System event log unreadable",
                new DisplaysModule(
                    new StubDisplaySource(new DisplaySnapshot([
                        new DisplayOutput("a1", 1, OutputTechnology: 0 /* Internal */, Available: true, Active: true,
                            AdapterName: "GPU", MonitorName: "Built-in", Width: 1920, Height: 1080, RefreshHz: 60)
                    ])),
                    FailingCommands(), new EmptyWmiSource(), new EmptyRegistrySource())),
            ("SleepWake: all powercfg + event queries failed",
                new SleepWakeModule(FailingCommands())),
        };

        var swallowed = new List<string>();
        foreach (var (label, module) in cases)
        {
            var result = await module.RefreshAsync(null, Ct);
            Assert.NotNull(result);
            Assert.False(string.IsNullOrWhiteSpace(result.Message), $"{label} returned empty message.");
            if (result.Status == DiagnosticStatus.Ok)
                swallowed.Add($"{label} => Status={result.Status}, Message='{result.Message}'");
        }

        Assert.True(swallowed.Count == 0,
            "Partial hardware failures were swallowed and reported as Ok:\n" + string.Join("\n", swallowed));
    }

    // ---- Stub & Fault-Injecting Hardware Sources ----

    private sealed class StubLauncher(Func<string, IReadOnlyList<string>, ProcessResult> handler) : IProcessLauncher
    {
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct) =>
            Task.FromResult(handler(fileName, arguments));
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? onOutputLine) =>
            Task.FromResult(handler(fileName, arguments));
    }

    private sealed class ThrowingDriveSource : IDriveSource
    {
        public Task<DriveList?> ReadDrivesAsync(CancellationToken ct) => throw new IOException("Simulated SMART/WMI I/O failure");
    }

    private sealed class StubDriveSource(DriveList? list) : IDriveSource
    {
        public Task<DriveList?> ReadDrivesAsync(CancellationToken ct) => Task.FromResult(list);
    }

    private sealed class ThrowingBatterySource : IBatteryPowerSource
    {
        public Task<IReadOnlyList<BatteryStatus>?> ReadBatteriesAsync(CancellationToken ct) => throw new InvalidOperationException("Simulated ACPI battery read crash");
        public Task<string?> ReadActivePlanAsync(CancellationToken ct) => throw new InvalidOperationException("Simulated power plan crash");
    }

    private sealed class StubBatterySource(IReadOnlyList<BatteryStatus>? batteries, string? plan) : IBatteryPowerSource
    {
        public Task<IReadOnlyList<BatteryStatus>?> ReadBatteriesAsync(CancellationToken ct) => Task.FromResult(batteries);
        public Task<string?> ReadActivePlanAsync(CancellationToken ct) => Task.FromResult(plan);
    }

    private sealed class ThrowingDriverSource : IDeviceDriverSource
    {
        public Task<IReadOnlyList<ProblemDevice>?> ReadProblemDevicesAsync(CancellationToken ct) => throw new UnauthorizedAccessException("Simulated WMI access denied");
        public Task<IReadOnlyList<DriverEntry>?> ReadDriversAsync(CancellationToken ct) => throw new UnauthorizedAccessException("Simulated WMI access denied");
    }

    private sealed class StubDriverSource(IReadOnlyList<ProblemDevice>? problems, IReadOnlyList<DriverEntry>? drivers) : IDeviceDriverSource
    {
        public Task<IReadOnlyList<ProblemDevice>?> ReadProblemDevicesAsync(CancellationToken ct) => Task.FromResult(problems);
        public Task<IReadOnlyList<DriverEntry>?> ReadDriversAsync(CancellationToken ct) => Task.FromResult(drivers);
    }

    private sealed class ThrowingNetworkSource : INetworkSource
    {
        public Task<IReadOnlyList<NetworkAdapter>?> ReadAdaptersAsync(CancellationToken ct) => throw new IOException("Simulated NIC query failure");
        public Task<IpConfigSnapshot?> ReadIpConfigAsync(CancellationToken ct) => throw new IOException("Simulated IP config failure");
    }

    private sealed class StubNetworkSource(IReadOnlyList<NetworkAdapter>? adapters) : INetworkSource
    {
        public Task<IReadOnlyList<NetworkAdapter>?> ReadAdaptersAsync(CancellationToken ct) => Task.FromResult(adapters);
        public Task<IpConfigSnapshot?> ReadIpConfigAsync(CancellationToken ct) => Task.FromResult<IpConfigSnapshot?>(null);
    }

    private sealed class ThrowingDisplaySource : IDisplaySource
    {
        public Task<DisplaySnapshot> ReadAsync(CancellationToken ct) => throw new InvalidOperationException("Simulated QueryDisplayConfig crash");
    }

    private sealed class StubDisplaySource(DisplaySnapshot snapshot) : IDisplaySource
    {
        public Task<DisplaySnapshot> ReadAsync(CancellationToken ct) => Task.FromResult(snapshot);
    }

    private sealed class ThrowingUsbSource : IUsbTreeSource
    {
        public Task<UsbSnapshot> ReadAsync(CancellationToken ct) => throw new InvalidOperationException("Simulated SetupAPI USB crash");
    }

    private sealed class StubUsbSource(UsbSnapshot snapshot) : IUsbTreeSource
    {
        public Task<UsbSnapshot> ReadAsync(CancellationToken ct) => Task.FromResult(snapshot);
    }

    private sealed class ThrowingDeviceSensorSource : IDeviceSensorSource
    {
        public Task<DeviceSensorSnapshot> ReadAsync(CancellationToken ct) => throw new InvalidOperationException("Simulated Sensor COM crash");
    }

    private sealed class StubDeviceSensorSource(DeviceSensorSnapshot snapshot) : IDeviceSensorSource
    {
        public Task<DeviceSensorSnapshot> ReadAsync(CancellationToken ct) => Task.FromResult(snapshot);
    }

    private sealed class ThrowingAudioStateSource : IAudioStateSource
    {
        public Task<AudioState> ReadAsync(CancellationToken ct) => throw new InvalidOperationException("Simulated Core Audio COM crash");
    }

    private sealed class StubAudioStateSource(AudioState state) : IAudioStateSource
    {
        public Task<AudioState> ReadAsync(CancellationToken ct) => Task.FromResult(state);
    }

    private sealed class ThrowingServiceSource : IServiceSource
    {
        public Task<IReadOnlyList<ServiceInfo>?> ReadServicesAsync(CancellationToken ct) => throw new UnauthorizedAccessException("Simulated SCM denied");
    }

    private sealed class StubServiceSource(IReadOnlyList<ServiceInfo>? services) : IServiceSource
    {
        public Task<IReadOnlyList<ServiceInfo>?> ReadServicesAsync(CancellationToken ct) => Task.FromResult(services);
    }

    private sealed class ThrowingWmiSource : IWmiSource
    {
        public Task<WmiQueryResult> QueryAsync(string wmiNamespace, string sql, CancellationToken ct) => throw new IOException("Simulated WMI transport crash");
    }

    private sealed class FailingWmiSource : IWmiSource
    {
        public Task<WmiQueryResult> QueryAsync(string wmiNamespace, string sql, CancellationToken ct) =>
            Task.FromResult(new WmiQueryResult(wmiNamespace, sql, null, "Simulated WMI query error"));
    }

    private sealed class EmptyWmiSource : IWmiSource
    {
        public Task<WmiQueryResult> QueryAsync(string wmiNamespace, string sql, CancellationToken ct) =>
            Task.FromResult(new WmiQueryResult(wmiNamespace, sql, []));
    }

    private sealed class ThrowingRegistrySource : IRegistrySource
    {
        public Task<WmiQueryResult> ReadAsync(RegistryRead read, CancellationToken ct = default) =>
            throw new UnauthorizedAccessException("Simulated registry access denied");
    }

    private sealed class EmptyRegistrySource : IRegistrySource
    {
        public Task<WmiQueryResult> ReadAsync(RegistryRead read, CancellationToken ct = default) =>
            Task.FromResult(new WmiQueryResult("registry", read.Path, null, "Simulated registry read error"));
    }

    private sealed class ThrowingBiosService : IBiosUpdateService
    {
        public IReadOnlyList<IBiosUpdateProvider> Providers => [];
        public IBiosUpdateProvider? ResolveProvider(BiosSystemIdentity system) => null;
        public Task<BiosCurrentInfo> GetCurrentVersionAsync(CancellationToken ct = default) =>
            throw new InvalidOperationException("Simulated SMBIOS probe crash");
        public Task<BiosUpdateCheckOutcome> CheckForUpdateAsync(CancellationToken ct = default) =>
            throw new InvalidOperationException("Simulated SMBIOS probe crash");
        public Task<BiosSafetyCheckResult> EvaluateInstallSafetyAsync(BiosInstallRequest request, CancellationToken ct = default) =>
            throw new InvalidOperationException("Simulated BIOS safety crash");
        public Task<BiosInstallResult> InstallUpdateAsync(BiosInstallRequest request, IProgress<BiosInstallProgress>? progress = null, CancellationToken ct = default) =>
            throw new InvalidOperationException("Simulated BIOS install crash");
    }

    private sealed class StubBiosService(BiosLatestInfo latest) : IBiosUpdateService
    {
        public IReadOnlyList<IBiosUpdateProvider> Providers => [];
        public IBiosUpdateProvider? ResolveProvider(BiosSystemIdentity system) => null;
        private static BiosSystemIdentity MakeIdentity() =>
            new("HP", "HP Test", "", "HP", "8CBE", "", "", "", "", new BiosCurrentInfo("HP", "F.10", null));
        public Task<BiosCurrentInfo> GetCurrentVersionAsync(CancellationToken ct = default) =>
            Task.FromResult(MakeIdentity().CurrentBios);
        public Task<BiosUpdateCheckOutcome> CheckForUpdateAsync(CancellationToken ct = default)
        {
            var id = MakeIdentity();
            return Task.FromResult(new BiosUpdateCheckOutcome(id, id.CurrentBios, latest, "hp", "HP"));
        }
        public Task<BiosSafetyCheckResult> EvaluateInstallSafetyAsync(BiosInstallRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<BiosInstallResult> InstallUpdateAsync(BiosInstallRequest request, IProgress<BiosInstallProgress>? progress = null, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class StubLargeFileScanSource(LargeFileScan scan) : ILargeFileScanSource
    {
        public LargeFileScan Scan(string root, long minSizeBytes, IReadOnlySet<string> ignoredPaths, IProgress<string>? progress, CancellationToken ct) => scan;
    }
}
