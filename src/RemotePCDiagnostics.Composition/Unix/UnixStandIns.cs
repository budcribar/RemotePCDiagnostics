using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Composition.Unix;

/// <summary>
/// The Windows-only seams on a computer that isn't Windows: each reads nothing and changes nothing, and says so. A simulated PC replaces
/// the ones it simulates (SimulationSetup.Apply); Linux readers and fixes replace the rest in later stages.
/// </summary>
public static class UnixStandIns
{
    public const string NotAvailable = "Not available on this computer yet.";

    /// <summary>No Agent: nothing elevated runs (a simulated PC brings its own Agent).</summary>
    public sealed class NoAgent : IElevationContext, IElevatedCommandBridge
    {
        public bool IsProcessElevated => false;
        public bool IsAdminHelperConnected => false;
        public bool CanStartHelper => false;
        public bool IsConnected => false;
        public event Action? Changed { add { } remove { } }
        public Task<ElevationResult> EnableAdminModeAsync(CancellationToken ct = default) => Task.FromResult(new ElevationResult(false, false, NotAvailable));
        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null) =>
            Task.FromResult<ProcessResult?>(null);
        public Task<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) =>
            Task.FromResult<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?>(null);
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DriveHealth>?>(null);
    }

    /// <summary>Unsigned modules run in a module host process, which this platform doesn't have yet.</summary>
    public sealed class NoModuleHost : IModuleHostLauncher
    {
        public IModuleHostConnection Start(UserModeModule module) => throw new PlatformNotSupportedException("Unsigned modules: " + NotAvailable);
    }

    /// <summary>The browser benchmark needs a browser on this computer.</summary>
    public sealed class NoSpeedometer : ISpeedometerRunner
    {
        public void CleanupOrphanedProfiles() { }
        public Task<SpeedometerResult> RunAsync(SpeedometerBrowser browser, string assetsRootDir, TimeSpan timeout, Microsoft.Extensions.Logging.ILogger? log, CancellationToken ct) =>
            Task.FromResult(new SpeedometerResult(null, browser.Engine, browser.DisplayName, browser.Version, Note: "Browser benchmark: " + NotAvailable));
    }

    public sealed class NoRetrimEvents : IWindowsRetrimEvents
    {
        public IReadOnlyList<(char Letter, DateTimeOffset When)> Read(TimeSpan window) => [];
    }

    public sealed class NoMemorySystem : IMemorySystem
    {
        public MemoryReading ReadMemory() => new(0, 0);
        public Task<MemorySnapshot> CaptureAsync(IReadOnlyList<ServiceInfo> services, CancellationToken ct) => Task.FromResult(new MemorySnapshot(ReadMemory(), []));
        public Task<ActionOutcome> CloseAppAsync(string processName, CancellationToken ct) => Task.FromResult(new ActionOutcome(false, NotAvailable));
        public Task<ActionOutcome> ForceCloseAppAsync(string processName, CancellationToken ct) => Task.FromResult(new ActionOutcome(false, NotAvailable));
        public Task<ActionOutcome> RunCommandAsync(string fileName, IReadOnlyList<string> args, CancellationToken ct) => Task.FromResult(new ActionOutcome(false, NotAvailable));
        public byte[]? GetStartupApproved(string name) => null;
        public void SetStartupApproved(string name, byte[]? value) => throw new PlatformNotSupportedException(NotAvailable);
        public void OpenUri(string uri) { }
        public string GetServiceStartType(string name) => "";
        public void SetServiceStartType(string name, string startType) => throw new PlatformNotSupportedException(NotAvailable);
        public bool IsBrowserRunning(BrowserKind kind) => false;
        public string? ReadBrowserLocalState(BrowserKind kind) => null;
        public void WriteBrowserLocalState(BrowserKind kind, string json) => throw new PlatformNotSupportedException(NotAvailable);
    }

    public sealed class NoServiceControl : IServiceControlBackend
    {
        public ServiceState GetState(string name) => ServiceState.Unknown;
        public bool IsDriver(string name) => false;
        public IReadOnlyList<DependentService> GetRunningDependents(string name) => [];
        public void Start(string name) => throw new PlatformNotSupportedException(NotAvailable);
        public void Stop(string name) => throw new PlatformNotSupportedException(NotAvailable);
        public Task<bool> WaitForStateAsync(string name, ServiceState target, TimeSpan timeout, CancellationToken ct) => Task.FromResult(false);
    }

    public sealed class NoSystemSettings : ISystemSettings
    {
        public int? GetFastStartup() => null;
        public void SetFastStartup(int value) => throw new PlatformNotSupportedException(NotAvailable);
        public int? GetUserProxyEnable() => null;
        public void SetUserProxyEnable(int value) => throw new PlatformNotSupportedException(NotAvailable);
        public string? GetAdapterDns(string alias) => null;
        public void SetAdapterDns(string alias, IReadOnlyList<string> servers) => throw new PlatformNotSupportedException(NotAvailable);
    }

    public sealed class NoBenchmarkProbes : IBenchmarkProbes
    {
        public BenchmarkConditions ReadConditions() => new(null, null);
        public Task<IdleSample?> SampleIdleAsync(TimeSpan duration, CancellationToken ct) => Task.FromResult<IdleSample?>(null);
        public Task<double?> StartProgramAsync(BuiltInProgram program, CancellationToken ct) => Task.FromResult<double?>(null);
        public Task<double?> DiskRandomReadIopsAsync(TimeSpan duration, CancellationToken ct) => Task.FromResult<double?>(null);
        public Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<WinEvent>>([]);
    }

    public sealed class NoDeveloperProbe : IDeveloperEnvironmentProbe
    {
        public Task<IReadOnlyList<DetectedToolchain>> DetectToolchainsAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DetectedToolchain>>([]);
        public string? FindHyperfine() => null;
        public double? ReadTempVolumeFreeGb() => null;
        public Task<DevDriveVolumeStatus> QueryDevDriveAsync(string? driveLetter = null, CancellationToken ct = default) =>
            Task.FromResult(new DevDriveVolumeStatus(false, false, false, RawSummary: NotAvailable));
        public Task<DefenderProbe.Status?> ReadDefenderAsync(CancellationToken ct = default) => Task.FromResult<DefenderProbe.Status?>(null);
        public BenchmarkConditions ReadConditions() => new(null, null);
        public (string? CpuName, int CoreCount) ReadCpuInfo() => (null, Environment.ProcessorCount);
        public (int Build, int Ubr) ReadWindowsBuild() => (0, 0);
        public string? ReadCurrentUserSid() => null;
        public bool IsAgentConnected => false;
    }

    /// <summary>Developer benchmark samples for this run only.</summary>
    public sealed class MemoryDeveloperSamples : IDeveloperSampleStore
    {
        private readonly List<DeveloperBenchmarkSample> _samples = [];
        private readonly Lock _gate = new();
        public DeveloperSampleHistory Load() { lock (_gate) return new(DeveloperSampleHistory.CurrentSchemaVersion, [.. _samples]); }
        public void Append(DeveloperBenchmarkSample sample) { lock (_gate) _samples.Add(sample); }
    }

    public sealed class NoUserEnvironment : IUserEnvironmentStore
    {
        public string? Read(string name) => null;
        public void Write(string name, string value) => throw new PlatformNotSupportedException(NotAvailable);
        public void Delete(string name) => throw new PlatformNotSupportedException(NotAvailable);
        public void EnsureDirectory(string path) => throw new PlatformNotSupportedException(NotAvailable);
    }

    public sealed class NoCapturePrivacy : RemotePCDiagnostics.Core.Audio.ICapturePrivacyStore
    {
        public string? Read(RemotePCDiagnostics.Core.DataSources.RegistryRoot root, string capability, bool nonPackaged) => null;
        public void Write(RemotePCDiagnostics.Core.DataSources.RegistryRoot root, string capability, bool nonPackaged, string? value) => throw new PlatformNotSupportedException(NotAvailable);
    }

    /// <summary>The Wi-Fi connect test changes this computer's Wi-Fi connection: not here yet.</summary>
    public sealed class NoWifiConnector : IWifiConnector
    {
        private const uint NotSupported = 50; // ERROR_NOT_SUPPORTED, as the WLAN API would answer
        public WifiLinkState? Read(string interfaceId) => null;
        public uint ConnectProfile(string interfaceId, string profileName) => NotSupported;
        public uint ConnectTemporary(string interfaceId, string profileXml) => NotSupported;
        public uint Disconnect(string interfaceId) => NotSupported;
        public string? Gateway(string interfaceId) => null;
    }

    /// <summary>The Ethernet port test sends from this computer's adapters: not here yet.</summary>
    public sealed class NoEthernetPort : IEthernetPortIo
    {
        public EthernetLink? Read(string adapter) => null;
        public int SendBroadcasts(System.Net.IPAddress from, System.Net.IPAddress mask, int count) => 0;
        public bool IsOnlyRoute(string adapter) => false;
    }

    /// <summary>
    /// The service workflow's restarts and sign-in on this computer: reports are saved in the data folder; restarting isn't wired up yet
    /// (stage 4: the simulated Agent restarts the computer), so a restart step says it couldn't restart.
    /// </summary>
    public sealed class UnixWorkflowSystem(UnixFolders folders) : IWorkflowSystem
    {
        private static readonly DateTimeOffset Started = DateTimeOffset.UtcNow;
        public Task<bool> RegisterResumeAsync(CancellationToken ct) => Task.FromResult(false);
        public Task<bool> RemoveResumeAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<bool> RestartAsync(TimeSpan delay, string message, CancellationToken ct) => Task.FromResult(false);
        public Task AbortRestartAsync(CancellationToken ct) => Task.CompletedTask;
        public TimeSpan Uptime => TimeSpan.FromMilliseconds(Environment.TickCount64);
        public RestartSignInStatus GetRestartSignIn() => new(false, null);
        public string ReportFile(DateTimeOffset when) => Path.Combine(folders.Reports, $"Service report {when.ToLocalTime():yyyy-MM-dd HHmmss}.html");
        public void SaveReport(string path, string html)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, html);
        }
    }
}
