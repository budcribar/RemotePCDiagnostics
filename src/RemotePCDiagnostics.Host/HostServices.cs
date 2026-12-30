using Microsoft.Extensions.DependencyInjection;
using PeakSWC.RemoteBlazorWebView;
using PeakSWC.RemoteWebView;
using RemotePCDiagnostics.Composition;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Platform;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.ModuleUi;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Host;

/// <summary>
/// The WPF app's composition root: RemoteBlazorWebView, the platform-neutral services (<see cref="RpcdComposition.AddRpcdApp"/>) and the
/// Windows classes (<see cref="WindowsPlatform"/>). Kept out of <see cref="MainWindow"/> so a test can build the same container
/// (ValidateOnBuild) and resolve everything.
/// </summary>
public static class HostServices
{
    /// <summary>Connects to the Agent over local gRPC IPC and verifies <c>contract_version</c>.</summary>
    internal static async Task<IElevatedCommandBridge> ConnectGrpcBridgeAsync(
        string endpoint,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var session = await RemotePCDiagnostics.Agent.Grpc.Client.GrpcBridgeFactory.ConnectAndVerifyAsync(
            endpoint,
            new RemotePCDiagnostics.Agent.Grpc.Client.IpcChannelOptions { ConnectTimeout = timeout },
            ct: ct).ConfigureAwait(false);
        return session.Bridge;
    }
    /// <summary>Registers RemoteBlazorWebView and everything the app needs. <paramref name="log"/> is the file log line writer, used for ILogger lines only when <paramref name="loggers"/> is null
    /// (<see cref="App.Log"/>); <paramref name="logEvent"/> writes a Windows Event Log entry (<see cref="App.Event"/>).
    /// <paramref name="modulesFolder"/> overrides where module DLLs are loaded from (tests pass an empty folder so the PC's installed modules don't matter).
    /// <paramref name="loggers"/> backs every class's ILogger (<see cref="App.Loggers"/>), one category per class.
    /// <paramref name="bundledModulesFolder"/> overrides where the modules that ship with the app are loaded from (default builtin-modules\ next to the exe).</summary>
    public static IServiceCollection AddRemotePCDiagnosticsHost(this IServiceCollection services, SessionContext session,
        Action<string> log, Action<int, RemotePCDiagnostics.Core.Logging.LogLevel, string> logEvent, string? modulesFolder = null,
        Microsoft.Extensions.Logging.ILoggerFactory? loggers = null, string? bundledModulesFolder = null)
    {
        services.AddRemoteWpfBlazorWebView();
        // RPCD_REPLAY (Debug builds): the checks read a recording instead of this PC. RPCD_LOG: they also record what they read.
#if DEBUG
        const bool allowReplay = true;
#else
        const bool allowReplay = false;
#endif
        return services.AddRpcdApp(new RpcdAppOptions
        {
            Session = session,
            Log = log,
            LogEvent = logEvent,
            Loggers = loggers,
            ModulesFolder = modulesFolder,
            BundledModulesFolder = bundledModulesFolder,
            AllowReplay = allowReplay,
            AppVersion = typeof(HostServices).Assembly.GetName().Version?.ToString() ?? "",
        }, new WindowsPlatform());
    }

    /// <summary>A logger whose category is the type's full name (shown as its short name on each line).</summary>
    public static ILogger For<T>(Microsoft.Extensions.Logging.ILoggerFactory loggers) => RpcdComposition.For<T>(loggers);

    /// <summary>The undo service for the headless --undo-all run (the window's comes from the container).</summary>
    public static UndoService CreateUndoService(IChangeJournal journal, SystemCommandRunner commands, IMemorySystem memory, IAdminSettingsBackend admin,
        ILogger? log, Action<int, RemotePCDiagnostics.Core.Logging.LogLevel, string> logEvent,
        RemotePCDiagnostics.Core.Areas.IUserEnvironmentStore? userEnv = null, RemotePCDiagnostics.Core.Audio.ICapturePrivacyStore? privacy = null) =>
        new(journal, commands, memory, new WindowsServiceControlBackend(admin), (level, text) => logEvent(RemotePCDiagnostics.Core.Logging.LogEventIds.Undo, level, text), log,
            new WindowsSystemSettings(log, admin), userEnv: userEnv, audio: CreateAudioFixes(commands, log, admin, privacy));

    /// <summary>The Sound fixes: Core Audio and IPolicyConfig in this (the user's) session, the per-account privacy switches here, the
    /// device-wide one through the Agent.</summary>
    public static RemotePCDiagnostics.Core.Audio.AudioFixService CreateAudioFixes(SystemCommandRunner commands, ILogger? log, IAdminSettingsBackend? admin = null,
        RemotePCDiagnostics.Core.Audio.ICapturePrivacyStore? privacy = null) =>
        new(new WasapiAudioEndpointControl(log), privacy ?? new RemotePCDiagnostics.Core.Audio.WindowsCapturePrivacyStore(),
            (script, ct) => commands.RunAgentScriptAsync(script, null, ct), log,
            admin is null ? null : new WindowsAudioServiceSettings(admin),
            new WasapiAudioStateSource(log).ReadAsync);
}

/// <summary>
/// The Windows classes: the Agent link, WMI, the registry and the other readers, sensors, audio, display, USB, the GPU and NPU tests,
/// fixes and undo, the BIOS updates, the Event Log history and the restricted module host. A simulated PC (<c>--simulate</c>) swaps
/// some of these afterwards (SimulationSetup.Apply).
/// </summary>
public sealed class WindowsPlatform : IRpcdPlatform
{
    public PlatformKind Kind => PlatformKind.Windows;

    public IModuleHostLauncher CreateModuleHostLauncher(Func<IElevatedCommandBridge?> agent, Microsoft.Extensions.Logging.ILoggerFactory loggers) =>
        new RestrictedModuleHostLauncher(RpcdComposition.For<RestrictedModuleHostLauncher>(loggers), agent: agent);

    public void ExitForUpdate() =>
        System.Windows.Application.Current?.Dispatcher.BeginInvoke(() => System.Windows.Application.Current.Shutdown());

    public void AddPlatformServices(IServiceCollection services, RpcdPlatformContext context)
    {
        var session = context.Session;
        var loggerFactory = context.Loggers;
        ILogger L<T>() => context.For<T>();
#if RPCD_STORE
        // The Store package never runs anything as administrator (no allowElevation): it only connects to a separately installed Agent.
        services.AddSingleton<ElevationService>(sp => new ElevationService(
            sp.GetRequiredService<ISessionContext>(),
            L<ElevationService>(),
            canStartHelper: false,
            bridgeConnector: HostServices.ConnectGrpcBridgeAsync));
#else
        services.AddSingleton<ElevationService>(sp => new ElevationService(
            sp.GetRequiredService<ISessionContext>(),
            L<ElevationService>(),
            bridgeConnector: HostServices.ConnectGrpcBridgeAsync));
#endif
        services.AddSingleton<IElevationContext>(sp => sp.GetRequiredService<ElevationService>());
        services.AddSingleton<IElevatedCommandBridge>(sp => sp.GetRequiredService<ElevationService>());
        services.AddSingleton<IAgentDomainReadSource>(sp => sp.GetRequiredService<ElevationService>());
        // Startup apps, services, hibernation, Fast Startup and DNS changes that need administrator rights: made by the Agent.
        services.AddSingleton<IAdminSettingsBackend>(sp => new AgentAdminSettings(sp.GetRequiredService<IElevatedCommandBridge>()));
        // HKLM policy values, extension blocklists, the page file and Defender exclusions: made by the Agent too.
        services.AddSingleton<IMachineTweaks>(sp => new AgentMachineTweaks(sp.GetRequiredService<IElevatedCommandBridge>(), L<AgentMachineTweaks>()));
        services.AddSingleton(_ => AgentModeHost.CreateMonitor()); // Local only / agent link, separate from the session badge
        if (session.Mode == SessionMode.Local) services.AddSingleton<ICopilotHandoff, CopilotHandoff>();
        // Save As on this PC's screen (the QA certificate). A remote technician's browser downloads instead.
        services.AddSingleton<IFileSaveDialog, WpfFileSaveDialog>();
#if RPCD_STORE
        // The Store edition may have no Agent: domain snapshots go to the Agent over gRPC while connected (zero WQL on the wire),
        // else standard-user local WMI so checks without a legacy reader still read what a standard user can.
        services.AddSingleton<RemotePCDiagnostics.Core.DataSources.IWmiSource>(sp => new RemotePCDiagnostics.Core.DataSources.NotingWmiSource(
            new RemotePCDiagnostics.Core.DataSources.AgentOrLocalWmiSource(
                sp.GetRequiredService<IElevatedCommandBridge>(),
                new RemotePCDiagnostics.Core.DataSources.SystemWmiSource(L<RemotePCDiagnostics.Core.DataSources.SystemWmiSource>()),
                new RemotePCDiagnostics.Core.DataSources.DomainSnapshotWmiAdapter(sp.GetRequiredService<IAgentDomainReadSource>()))));
#else
        // WMI-based checks read through the Agent's OS-neutral domain snapshot RPCs (zero WQL on the wire), failing fast when disconnected.
        services.AddSingleton<RemotePCDiagnostics.Core.DataSources.IWmiSource>(sp => new RemotePCDiagnostics.Core.DataSources.NotingWmiSource(
            new RemotePCDiagnostics.Core.DataSources.DomainSnapshotWmiAdapter(sp.GetRequiredService<IAgentDomainReadSource>())));
#endif
        // The registry keys checks read need no administrator rights, so the app reads them itself.
        services.AddSingleton<RemotePCDiagnostics.Core.DataSources.IRegistrySource>(_ => new RemotePCDiagnostics.Core.DataSources.SystemRegistrySource(L<RemotePCDiagnostics.Core.DataSources.SystemRegistrySource>()));
        services.AddSingleton<RemotePCDiagnostics.Core.DataSources.IPackageSource>(_ => new RemotePCDiagnostics.Host.Platform.SystemPackageSource(L<RemotePCDiagnostics.Host.Platform.SystemPackageSource>()));
        // The browsers' own settings files, in the signed-in user's profile: no administrator rights needed.
        services.AddSingleton<RemotePCDiagnostics.Core.DataSources.IBrowserSource>(_ => new RemotePCDiagnostics.Core.DataSources.WindowsBrowserSource(
            new RemotePCDiagnostics.Core.DataSources.SystemRegistrySource(L<RemotePCDiagnostics.Core.DataSources.SystemRegistrySource>()), log: L<RemotePCDiagnostics.Core.DataSources.WindowsBrowserSource>()));
        services.AddSingleton<RemotePCDiagnostics.Core.Security.IAntivirusProductSource>(_ => new WindowsAntivirusProductSource(L<WindowsAntivirusProductSource>()));
        services.AddSingleton<RemotePCDiagnostics.Core.Areas.IClockHttpsProber>(_ => new RemotePCDiagnostics.Core.Areas.StrictHttpsClockProber());
        services.AddReaders();
#if RPCD_STORE
        // The Store edition may have no Agent: then it reads as a standard user, with the legacy readers.
        services.AddSingleton<OsqueryRunner>(sp => new OsqueryRunner(options: new OsqueryOptions { Log = L<OsqueryRunner>() }, launcher: sp.GetRequiredService<IProcessLauncher>()));
        RemotePCDiagnostics.Legacy.LegacyReaders.AddLegacyFallbacks(services);
#endif
        // Read-only EC fan diagnostic, active only on Lenovo IdeaPad 1 15ALC7 (82R4) with PawnIO installed.
        services.AddSingleton<IEcFanSource>(_ => LenovoEcFanSource.Create(loggerFactory.CreateLogger(typeof(LenovoEcFanSource).FullName!)));
        services.AddSingleton<ISensorProvider>(sp => new LhmSensorProvider(
            sp.GetRequiredService<IEcFanSource>(),
            sp.GetService<IElevatedCommandBridge>(),
            L<LhmSensorProvider>(),
            isLocalProcessElevated: () => false,
            driveTemperatures: new IoctlDriveTemperatureSource(),
            // The app never loads LibreHardwareMonitor: its native code can crash the process in ways .NET can't catch, and without
            // admin it read nothing our own readers don't. With the Agent connected, the Agent's readings are used instead.
            useLibreHardwareMonitor: false));
        // Cooling test: the same sensors as Temperatures & fans, Windows' CPU times, and the Agent for thermal modes. Registered here so
        // RPCD_LOG / RPCD_REPLAY can record and replay it.
        services.AddSingleton<RemotePCDiagnostics.Core.Cooling.ICoolingSource>(sp => new RemotePCDiagnostics.Core.Cooling.CoolingSource(
            sp.GetRequiredService<ISensorProvider>(), new RemotePCDiagnostics.Core.Cooling.WindowsCpuLoadSource(), sp.GetRequiredService<SystemCommandRunner>(),
            L<RemotePCDiagnostics.Core.Cooling.CoolingSource>()));
        // The real process launcher and browser benchmark; a simulated PC (SimulationSetup.Apply) registers its own in their place.
        services.AddSingleton<IProcessLauncher>(_ => new SystemProcessLauncher());
        services.AddSingleton<IMachineEnvironment>(_ => new LocalMachineEnvironment());
        services.AddSingleton<RemotePCDiagnostics.Core.Benchmarks.ISpeedometerRunner>(_ => new RemotePCDiagnostics.Core.Benchmarks.SystemSpeedometerRunner());
        // One Windows memory/startup adapter for the whole app (undo and memory suggestions share it).
        services.AddSingleton<IMemorySystem>(sp => new WindowsMemorySystem(L<WindowsMemorySystem>(), sp.GetRequiredService<IAdminSettingsBackend>(),
            sp.GetRequiredService<IMachineTweaks>(), sp.GetRequiredService<IElevatedCommandBridge>()));
        // Its role interfaces resolve to the same instance, so a consumer can take only the part it uses.
        services.AddSingleton<IMemoryProbe>(sp => sp.GetRequiredService<IMemorySystem>());
        services.AddSingleton<IAppControl>(sp => sp.GetRequiredService<IMemorySystem>());
        services.AddSingleton<IServiceConfig>(sp => sp.GetRequiredService<IMemorySystem>());
        services.AddSingleton<IBrowserSettings>(sp => sp.GetRequiredService<IMemorySystem>());
        services.AddSingleton<IRegistryTweaks>(sp => sp.GetRequiredService<IMemorySystem>());
        services.AddSingleton<IPowerConfig>(sp => sp.GetRequiredService<IMemorySystem>());
        services.AddSingleton<IStorageCleanupSystem>(sp => sp.GetRequiredService<IMemorySystem>());
        services.AddSingleton<IDefenderConfig>(sp => sp.GetRequiredService<IMemorySystem>());
        services.AddSingleton<IAppManagementSystem>(sp => sp.GetRequiredService<IMemorySystem>());
        // Drive self-test: every request goes to the Agent (raw disk access). Registered here so RPCD_LOG / RPCD_REPLAY can record and replay it.
        services.AddSingleton<RemotePCDiagnostics.Core.Storage.IDriveSelfTestSource>(sp => new RemotePCDiagnostics.Core.Storage.AgentDriveSelfTestSource(sp.GetRequiredService<SystemCommandRunner>()));
        // Windows boot memory test: every request goes to the Agent (bcdedit). Registered here so RPCD_LOG / RPCD_REPLAY can record and replay it.
        services.AddSingleton<RemotePCDiagnostics.Core.Stress.IMemoryDiagnosticSource>(sp => new RemotePCDiagnostics.Core.Stress.AgentMemoryDiagnosticSource(sp.GetRequiredService<SystemCommandRunner>()));
        // Windows' Defrag event 258: the last retrim per SSD volume, with the app's own record (RetrimHistory).
        services.AddSingleton<IWindowsRetrimEvents>(_ => new WindowsRetrimEvents(L<WindowsRetrimEvents>()));
        // Start, stop and startup type from the Services page (the Agent for administrator-only changes).
        services.AddSingleton<IServiceControlBackend>(sp => new WindowsServiceControlBackend(sp.GetRequiredService<IAdminSettingsBackend>()));
        // Registry and WMI settings the fixes and undo change (Fast Startup and adapter DNS through the Agent, the signed-in user's proxy here).
        services.AddSingleton<ISystemSettings>(sp => new WindowsSystemSettings(L<WindowsSystemSettings>(), sp.GetRequiredService<IAdminSettingsBackend>()));
        // The real stores; a simulated PC (SimulationSetup.Apply) registers its own in their place.
        services.AddSingleton<IUserEnvironmentStore>(_ => new WindowsUserEnvironmentStore());
        services.AddSingleton<RemotePCDiagnostics.Core.Audio.ICapturePrivacyStore>(_ => new RemotePCDiagnostics.Core.Audio.WindowsCapturePrivacyStore());
        // The Sound fixes (and their undo).
        services.AddSingleton(sp => HostServices.CreateAudioFixes(sp.GetRequiredService<SystemCommandRunner>(), L<RemotePCDiagnostics.Core.Audio.AudioFixService>(),
            sp.GetRequiredService<IAdminSettingsBackend>(), sp.GetRequiredService<RemotePCDiagnostics.Core.Audio.ICapturePrivacyStore>()));
        // Audio tests (speaker→mic, mic→speaker): on-demand only, own pages, not part of Run All or the stress run.
        services.AddSingleton<RemotePCDiagnostics.Core.Audio.IAudioIo>(_ => new WasapiAudioIo(L<WasapiAudioIo>()));
        // The Wi-Fi connect test changes the app's own Wi-Fi connection and reads the Interactive tests page's picks, so it runs in the app.
        services.AddSingleton<IWifiConnector>(_ => new WlanConnector());
        // The Ethernet port test reads the Interactive tests page's picks (port, cable or loopback plug), so it runs in the app.
        services.AddSingleton<IEthernetPortIo>(_ => new SystemEthernetPortIo());
        services.AddSingleton<RemotePCDiagnostics.Core.Audio.IAudioStateSource>(_ => new WasapiAudioStateSource(L<WasapiAudioStateSource>()));
        // Disk surface scan: the Agent reads the raw disk (admin); the app only asks it to start, report and stop.
        services.AddSingleton<RemotePCDiagnostics.Core.Storage.IDiskScanSource>(sp => new RemotePCDiagnostics.Core.Storage.AgentDiskScanSource(sp.GetRequiredService<SystemCommandRunner>()));
        // The USB tree (configuration manager and the hub driver), read in the app: no administrator rights needed.
        services.AddSingleton<RemotePCDiagnostics.Core.Usb.IUsbTreeSource>(_ => new RemotePCDiagnostics.Core.Usb.WindowsUsbTreeSource(L<RemotePCDiagnostics.Core.Usb.WindowsUsbTreeSource>()));
        // The display configuration (QueryDisplayConfig, the monitors' EDID), read in the app: no administrator rights needed.
        services.AddSingleton<RemotePCDiagnostics.Core.Display.IDisplaySource>(_ => new RemotePCDiagnostics.Core.Display.WindowsDisplaySource(L<RemotePCDiagnostics.Core.Display.WindowsDisplaySource>()));
        // The Startup folders, Store apps' sign-in tasks and who signed the startup programs, read in the app: no administrator rights needed.
        services.AddSingleton<RemotePCDiagnostics.Core.Startup.IStartupFilesSource>(_ => new RemotePCDiagnostics.Core.Startup.WindowsStartupFilesSource(L<RemotePCDiagnostics.Core.Startup.WindowsStartupFilesSource>()));
        // Motion, light and presence sensors (the Windows Sensor API), read in the app: no administrator rights needed. The Sensor test on
        // the Interactive tests page polls them only while it runs.
        services.AddSingleton<RemotePCDiagnostics.Core.DeviceSensors.IDeviceSensorSource>(_ => new RemotePCDiagnostics.Core.DeviceSensors.WindowsDeviceSensorSource(L<RemotePCDiagnostics.Core.DeviceSensors.WindowsDeviceSensorSource>()));
        // NPU test: on-demand only, own page, not part of Run All or the stress run.
        services.AddSingleton<RemotePCDiagnostics.Core.Npu.INpuIo>(_ => new WindowsNpuIo(L<WindowsNpuIo>()));
        // GPU stress test: Direct3D 11 compute devices.
        services.AddSingleton<IGpuDeviceFactory>(_ => new RemotePCDiagnostics.Host.Gpu.D3D11GpuDeviceFactory(L<RemotePCDiagnostics.Host.Gpu.D3D11GpuDeviceFactory>()));
        // Graphics memory (VRAM) test: Direct3D 11 compute over the graphics chips' memory. Registered here so RPCD_LOG / RPCD_REPLAY can record and replay it.
        services.AddSingleton<RemotePCDiagnostics.Core.GpuMemory.IGpuMemorySource>(_ => new RemotePCDiagnostics.Host.Gpu.D3D11GpuMemorySource(L<RemotePCDiagnostics.Host.Gpu.D3D11GpuMemorySource>()));
        // Video playback test: Media Foundation decoders on the bundled clip, GPU engine counters and media sessions. Registered here so RPCD_LOG / RPCD_REPLAY can record and replay it.
        services.AddSingleton<RemotePCDiagnostics.Core.VideoPlayback.IVideoPlaybackSource>(_ => new RemotePCDiagnostics.Host.Video.MediaFoundationVideoSource(L<RemotePCDiagnostics.Host.Video.MediaFoundationVideoSource>()));
        // Wi-Fi scan: ask Windows for location access first, so a Store install gets the prompt instead of a silent refusal.
        var locationLog = L<LocationAccess>();
        WlanRadioSource.RequestLocationAccess = () => LocationAccess.RequestAsync(locationLog);
        // Webcam test: cameras through Windows MediaCapture. The preview is a window on the PC's own screen in both modes: the person
        // there answers "Did you see yourself?", and the picture never goes to a remote technician (it isn't part of the mirrored page).
        services.AddSingleton<RemotePCDiagnostics.Core.Webcam.IWebcamIo>(_ => new MediaCaptureWebcamIo(L<MediaCaptureWebcamIo>(), showPreview: true));
        // Fingerprint reader test: the touch goes to a plain window of its own (FingerprintTouchWindow says why).
        services.AddSingleton<RemotePCDiagnostics.Core.Areas.IFingerprintSensorSource>(_ =>
            new RemotePCDiagnostics.Core.Areas.WindowsFingerprintSensorSource(FingerprintTouchWindow.OpenAsync));
        // Vendor-independent BIOS update orchestrator, probes, and all 9 built-in vendor providers (additional providers register via AddBiosUpdateProvider<T>).
        services.AddBiosUpdates();
        services.AddBuiltInBiosUpdateProviders();
        // "Newer from HP / Lenovo / Dell" rows on the Drivers check's driver-updates card (read only).
        RemotePCDiagnostics.Core.Drivers.VendorDriverServiceCollectionExtensions.AddVendorDriverUpdates(services);
        // Modules' own UIs that run in the module UI host, framed on the module page: through a relay in the app in Local mode, through
        // the session's relay in Remote mode (modules that ship with the app only).
        if (session.Mode == SessionMode.Local || session.ServerUri is not null)
            services.AddSingleton<IModuleUiFrames>(sp =>
            {
                var frames = new ModuleUiFrames(L<ModuleUiFrames>(), remoteRelay: session.Mode == SessionMode.Remote ? session.ServerUri : null);
                EventHandler onExit = (_, _) => frames.Dispose(); // the UI processes never outlive the app
                AppDomain.CurrentDomain.ProcessExit += onExit;
                frames.OnDisposed = () => AppDomain.CurrentDomain.ProcessExit -= onExit;
                return frames;
            });
        // Developer setup check & developer clean-build benchmarks (Phase 1 & 2).
        services.AddSingleton<RemotePCDiagnostics.Core.Benchmarks.IDeveloperSampleStore>(sp => new AgentDeveloperSampleStore(
            sp.GetRequiredService<IElevatedCommandBridge>(), L<AgentDeveloperSampleStore>()));
        services.AddSingleton<RemotePCDiagnostics.Core.Benchmarks.IDeveloperEnvironmentProbe>(sp =>
        {
            var probesForCond = new WindowsBenchmarkProbes(sp.GetRequiredService<SystemCommandRunner>(), sp.GetRequiredService<ISensorProvider>(), L<WindowsBenchmarkProbes>());
            return new WindowsDeveloperEnvironmentProbe(
                sp.GetRequiredService<SystemCommandRunner>(),
                sp.GetRequiredService<IMachineTweaks>(),
                sp.GetRequiredService<IElevatedCommandBridge>(),
                probesForCond.ReadConditions,
                L<WindowsDeveloperEnvironmentProbe>());
        });
        services.AddSingleton<RemotePCDiagnostics.Core.Benchmarks.IAiTokensBenchmarkRunner>(sp => new WindowsMlAiTokensRunner(
            sp.GetRequiredService<RemotePCDiagnostics.Core.Npu.INpuIo>(), L<WindowsMlAiTokensRunner>()));
        // The before/after benchmark's probes (the developer build, Speedometer, and AI tokens/sec passes included).
        services.AddSingleton<RemotePCDiagnostics.Core.Benchmarks.IBenchmarkProbes>(sp => new WindowsBenchmarkProbes(sp.GetRequiredService<SystemCommandRunner>(),
            sp.GetRequiredService<ISensorProvider>(), L<WindowsBenchmarkProbes>(), sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.DeveloperBuildRunner>(),
            sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.ISpeedometerRunner>(),
            sp.GetService<RemotePCDiagnostics.Core.Benchmarks.IAiTokensBenchmarkRunner>()));
        // The service workflow's restarts and sign-in tasks.
        services.AddSingleton<RemotePCDiagnostics.Core.Workflow.IWorkflowSystem>(sp => new WindowsWorkflowSystem(sp.GetRequiredService<SystemCommandRunner>(),
            sp.GetRequiredService<ISessionContext>(), L<WindowsWorkflowSystem>(), sp.GetRequiredService<IElevatedCommandBridge>()));
        // Windows' own view of keyboard, mouse and touch input: interactive tests count only input from this PC's hardware.
        services.AddSingleton<RemotePCDiagnostics.Core.Input.IPhysicalInputMonitor>(_ => new WindowsRawInputMonitor(L<WindowsRawInputMonitor>()));
        // The display test's screens (each monitor) and its screen off and on check: the app's own window, no administrator rights.
        services.AddSingleton<RemotePCDiagnostics.Core.Display.IScreenControl>(_ => new WindowsScreenControl(L<WindowsScreenControl>()));
        services.AddSingleton<IStoreUpdateBackend>(_ => new StoreAppUpdateBackend(L<StoreAppUpdateBackend>()));
        // History page reads past results (event 1100) back from the Windows Event Log.
        services.AddSingleton<RemotePCDiagnostics.Core.History.IHistoryStore>(_ => EventLogHistorySource.Create(loggerFactory.CreateLogger(typeof(EventLogHistorySource).FullName!)));
    }
}
