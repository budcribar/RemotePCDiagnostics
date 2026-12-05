using Microsoft.Extensions.DependencyInjection;
using PeakSWC.RemoteBlazorWebView;
using PeakSWC.RemoteWebView;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Checks;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.ModuleUi;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Host;

/// <summary>
/// The app's composition root: every module, service and Windows adapter the window and the Blazor pages use.
/// Kept out of <see cref="MainWindow"/> so a test can build the same container (ValidateOnBuild) and resolve everything.
/// </summary>
public static class HostServices
{
    /// <summary>Registers RemoteBlazorWebView and everything the app needs. <paramref name="log"/> is the file log line writer, used for ILogger lines only when <paramref name="loggers"/> is null
    /// (<see cref="App.Log"/>); <paramref name="logEvent"/> writes a Windows Event Log entry (<see cref="App.Event"/>).
    /// <paramref name="modulesFolder"/> overrides where module DLLs are loaded from (tests pass an empty folder so the PC's installed modules don't matter).
    /// <paramref name="loggers"/> backs every class's ILogger (<see cref="App.Loggers"/>), one category per class.
    /// <paramref name="bundledModulesFolder"/> overrides where the modules that ship with the app are loaded from (default builtin-modules\ next to the exe).
    /// <paramref name="checksFolder"/> overrides where custom JSON checks are loaded from.</summary>
    public static IServiceCollection AddRemotePCDiagnosticsHost(this IServiceCollection services, SessionContext session,
        Action<string> log, Action<int, RemotePCDiagnostics.Core.Logging.LogLevel, string> logEvent, string? modulesFolder = null,
        Microsoft.Extensions.Logging.ILoggerFactory? loggers = null, string? bundledModulesFolder = null, string? checksFolder = null)
    {
        services.AddRemoteWpfBlazorWebView();
        // ILogger<T> over the app's file and Event Log sinks (after the WebView's own logging registration, so this one wins).
        var loggerFactory = loggers ?? RemotePCDiagnostics.Core.Logging.AppLoggerFactory.From(log);
        services.AddSingleton(loggerFactory);
        services.AddSingleton(typeof(Microsoft.Extensions.Logging.ILogger<>), typeof(Microsoft.Extensions.Logging.Logger<>));
        ILogger L<T>() => For<T>(loggerFactory); // each class logs under its own category
        services.AddSingleton<ISessionContext>(session);
#if RPCD_STORE
        // The Store package never runs anything as administrator (no allowElevation): it only connects to a separately installed Agent.
        services.AddSingleton<ElevationService>(sp => new ElevationService(sp.GetRequiredService<ISessionContext>(), L<ElevationService>(), canStartHelper: false));
#else
        services.AddSingleton<ElevationService>(sp => new ElevationService(sp.GetRequiredService<ISessionContext>(), L<ElevationService>()));
#endif
        services.AddSingleton<IElevationContext>(sp => sp.GetRequiredService<ElevationService>());
        services.AddSingleton<IElevatedCommandBridge>(sp => sp.GetRequiredService<ElevationService>());
        // Startup apps, services, hibernation, Fast Startup and DNS changes that need administrator rights: made by the Agent.
        services.AddSingleton<IAdminSettingsBackend>(sp => new AgentAdminSettings(sp.GetRequiredService<IElevatedCommandBridge>()));
        // HKLM policy values, extension blocklists, the page file and Defender exclusions: made by the Agent too.
        services.AddSingleton<IMachineTweaks>(sp => new AgentMachineTweaks(sp.GetRequiredService<IElevatedCommandBridge>(), L<AgentMachineTweaks>()));
        services.AddSingleton<RemoteUsers>(); // the top bar's "N Remote Users" badge
        services.AddSingleton(_ => AgentModeHost.CreateMonitor()); // Local only / agent link, separate from the session badge
        if (session.Mode == SessionMode.Local) services.AddSingleton<ICopilotHandoff, CopilotHandoff>();
        services.AddSingleton<ResultStore>();
#if RPCD_STORE
        // The Store edition may have no Agent: WMI goes to the Agent when it is connected, else the app reads it as the signed-in user, so
        // checks without a legacy reader (Sound, Sleep & wake, Windows maintenance) still read what a standard user can.
        services.AddSingleton<RemotePCDiagnostics.Core.DataSources.IWmiSource>(sp => new RemotePCDiagnostics.Core.DataSources.NotingWmiSource(
            new RemotePCDiagnostics.Core.DataSources.AgentOrLocalWmiSource(sp.GetRequiredService<IElevatedCommandBridge>(),
                new RemotePCDiagnostics.Core.DataSources.SystemWmiSource(L<RemotePCDiagnostics.Core.DataSources.SystemWmiSource>()))));
#else
        // WMI is read by the Agent, never by the app (it has the rights some classes need).
        services.AddSingleton<RemotePCDiagnostics.Core.DataSources.IWmiSource>(sp => new RemotePCDiagnostics.Core.DataSources.NotingWmiSource(
            new RemotePCDiagnostics.Core.DataSources.AgentWmiSource(sp.GetRequiredService<IElevatedCommandBridge>())));
#endif
        // The registry keys checks read need no administrator rights, so the app reads them itself.
        services.AddSingleton<RemotePCDiagnostics.Core.DataSources.IRegistrySource>(_ => new RemotePCDiagnostics.Core.DataSources.SystemRegistrySource(L<RemotePCDiagnostics.Core.DataSources.SystemRegistrySource>()));
        services.AddSingleton<RemotePCDiagnostics.Core.DataSources.IPackageSource>(_ => new RemotePCDiagnostics.Host.Platform.SystemPackageSource(L<RemotePCDiagnostics.Host.Platform.SystemPackageSource>()));
        services.AddSingleton<RemotePCDiagnostics.Core.Security.IAntivirusProductSource>(_ => new WindowsAntivirusProductSource(L<WindowsAntivirusProductSource>()));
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
        services.AddSingleton<RemotePCDiagnostics.Core.Platform.IMachineEnvironment>(_ => new RemotePCDiagnostics.Core.Platform.LocalMachineEnvironment());
        services.AddSingleton<RemotePCDiagnostics.Core.Benchmarks.ISpeedometerRunner>(_ => new RemotePCDiagnostics.Core.Benchmarks.SystemSpeedometerRunner());
        services.AddSingleton(sp => new SystemCommandRunner(
            launcher: sp.GetRequiredService<IProcessLauncher>(),
            log: L<SystemCommandRunner>(),
            elevatedBridge: sp.GetRequiredService<IElevatedCommandBridge>(),
            isProcessElevated: () => false));
        // One Windows memory/startup adapter for the whole app (undo and memory suggestions share it).
        services.AddSingleton<IMemorySystem>(sp => new WindowsMemorySystem(L<WindowsMemorySystem>(), sp.GetRequiredService<IAdminSettingsBackend>(),
            sp.GetRequiredService<IMachineTweaks>(), sp.GetRequiredService<IElevatedCommandBridge>()));
        // Its role interfaces resolve to the same instance, so a consumer can take only the part it uses.
        services.AddSingleton<RemotePCDiagnostics.Core.Optimizations.IMemoryProbe>(sp => sp.GetRequiredService<IMemorySystem>());
        services.AddSingleton<RemotePCDiagnostics.Core.Optimizations.IAppControl>(sp => sp.GetRequiredService<IMemorySystem>());
        services.AddSingleton<RemotePCDiagnostics.Core.Optimizations.IServiceConfig>(sp => sp.GetRequiredService<IMemorySystem>());
        services.AddSingleton<RemotePCDiagnostics.Core.Optimizations.IBrowserSettings>(sp => sp.GetRequiredService<IMemorySystem>());
        services.AddSingleton<RemotePCDiagnostics.Core.Optimizations.IRegistryTweaks>(sp => sp.GetRequiredService<IMemorySystem>());
        services.AddSingleton<RemotePCDiagnostics.Core.Optimizations.IPowerConfig>(sp => sp.GetRequiredService<IMemorySystem>());
        services.AddSingleton<RemotePCDiagnostics.Core.Optimizations.IStorageCleanupSystem>(sp => sp.GetRequiredService<IMemorySystem>());
        services.AddSingleton<RemotePCDiagnostics.Core.Optimizations.IDefenderConfig>(sp => sp.GetRequiredService<IMemorySystem>());
        services.AddSingleton<RemotePCDiagnostics.Core.Optimizations.IAppManagementSystem>(sp => sp.GetRequiredService<IMemorySystem>());
        // Last retrim per SSD volume: Windows' Defrag event 258 plus this app's own record (retrim.json), so Drive health only offers it when needed.
        // Drive self-test: every request goes to the Agent (raw disk access). Registered here so RPCD_LOG / RPCD_REPLAY can record and replay it.
        services.AddSingleton<RemotePCDiagnostics.Core.Storage.IDriveSelfTestSource>(sp => new RemotePCDiagnostics.Core.Storage.AgentDriveSelfTestSource(sp.GetRequiredService<SystemCommandRunner>()));
        // Windows boot memory test: every request goes to the Agent (bcdedit). Registered here so RPCD_LOG / RPCD_REPLAY can record and replay it.
        services.AddSingleton<RemotePCDiagnostics.Core.Stress.IMemoryDiagnosticSource>(sp => new RemotePCDiagnostics.Core.Stress.AgentMemoryDiagnosticSource(sp.GetRequiredService<SystemCommandRunner>()));
        services.AddSingleton(_ => new RetrimLog(RetrimLog.DefaultPath(), L<RetrimLog>()));
        services.AddSingleton<IRetrimHistory>(sp => new RetrimHistory(sp.GetRequiredService<RetrimLog>(), new WindowsRetrimEvents(L<WindowsRetrimEvents>()), L<RetrimHistory>()));
        services.AddSingleton<RemotePCDiagnostics.Core.Areas.IDriveHealthHistoryStore>(_ => new RemotePCDiagnostics.Core.Areas.DriveHealthHistoryStore(RemotePCDiagnostics.Core.Areas.DriveHealthHistoryStore.DefaultPath(), L<RemotePCDiagnostics.Core.Areas.DriveHealthHistoryStore>()));
        services.AddSingleton(sp => new ServicesModule(sp.GetRequiredService<IServiceSource>(), L<ServicesModule>()));
        // Reversible changes (with their "before" values) for "Undo all changes" / --undo-all; survives restarts.
        // The app isn't elevated, so the Agent reads and saves it (the state folder is for administrators only).
        services.AddSingleton<RemotePCDiagnostics.Core.Changes.IChangeJournal>(sp => new RemotePCDiagnostics.Core.Changes.AgentChangeJournal(
            sp.GetRequiredService<IElevatedCommandBridge>(), sp.GetService<IElevationContext>(), RemotePCDiagnostics.Core.Changes.FileChangeJournal.DefaultPath(),
            L<RemotePCDiagnostics.Core.Changes.AgentChangeJournal>(), RemotePCDiagnostics.Core.Changes.FileChangeJournal.UserDefaultPath()));
        services.AddSingleton(sp => new ServiceActionService(new WindowsServiceControlBackend(sp.GetRequiredService<IAdminSettingsBackend>()), sp.GetRequiredService<ISessionContext>(), L<ServiceActionService>(),
            journal: sp.GetRequiredService<RemotePCDiagnostics.Core.Changes.IChangeJournal>()));
        services.AddSingleton(sp => new RebootResumeCoordinator(sp.GetRequiredService<SystemCommandRunner>(), RebootResumeCoordinator.DefaultStateFilePath(), log: L<RebootResumeCoordinator>()));
        // Registry and WMI settings the fixes and undo change (Fast Startup and adapter DNS through the Agent, the signed-in user's proxy here).
        services.AddSingleton<ISystemSettings>(sp => new WindowsSystemSettings(L<WindowsSystemSettings>(), sp.GetRequiredService<IAdminSettingsBackend>()));
        // The real stores; a simulated PC (SimulationSetup.Apply) registers its own in their place.
        services.AddSingleton<RemotePCDiagnostics.Core.Areas.IUserEnvironmentStore>(_ => new RemotePCDiagnostics.Core.Areas.WindowsUserEnvironmentStore());
        services.AddSingleton<RemotePCDiagnostics.Core.Audio.ICapturePrivacyStore>(_ => new RemotePCDiagnostics.Core.Audio.WindowsCapturePrivacyStore());
        services.AddSingleton(sp => new RemediationService(sp.GetRequiredService<SystemCommandRunner>(), sp.GetRequiredService<ISessionContext>(), L<RemediationService>(), sp.GetRequiredService<RebootResumeCoordinator>(),
            sp.GetRequiredService<RemotePCDiagnostics.Core.Changes.IChangeJournal>(), sp.GetRequiredService<RetrimLog>(), sp.GetRequiredService<ISystemSettings>(),
            sp.GetService<IBiosUpdateService>(), openUri: sp.GetRequiredService<IMemorySystem>().OpenUri,
            registryTweaks: sp.GetService<RemotePCDiagnostics.Core.Optimizations.IRegistryTweaks>(),
            audio: CreateAudioFixes(sp.GetRequiredService<SystemCommandRunner>(), L<RemotePCDiagnostics.Core.Audio.AudioFixService>(), sp.GetRequiredService<IAdminSettingsBackend>(),
                sp.GetRequiredService<RemotePCDiagnostics.Core.Audio.ICapturePrivacyStore>()),
            userEnv: sp.GetRequiredService<RemotePCDiagnostics.Core.Areas.IUserEnvironmentStore>()));
        services.AddSingleton(sp => CreateUndoService(sp.GetRequiredService<RemotePCDiagnostics.Core.Changes.IChangeJournal>(), sp.GetRequiredService<SystemCommandRunner>(),
            sp.GetRequiredService<IMemorySystem>(), sp.GetRequiredService<IAdminSettingsBackend>(), L<UndoService>(), logEvent,
            sp.GetRequiredService<RemotePCDiagnostics.Core.Areas.IUserEnvironmentStore>(), sp.GetRequiredService<RemotePCDiagnostics.Core.Audio.ICapturePrivacyStore>()));
        // Audio tests (speaker→mic, mic→speaker): on-demand only, own pages, not part of Run All or the stress run.
        services.AddSingleton<RemotePCDiagnostics.Core.Audio.IAudioIo>(_ => new WasapiAudioIo(L<WasapiAudioIo>()));
        // The Wi-Fi connect test changes the app's own Wi-Fi connection and reads the Interactive tests page's picks, so it runs in the app.
        services.AddSingleton<RemotePCDiagnostics.Core.Areas.IWifiConnector>(_ => new RemotePCDiagnostics.Core.Areas.WlanConnector());
        // The Ethernet port test reads the Interactive tests page's picks (port, cable or loopback plug), so it runs in the app.
        services.AddSingleton<RemotePCDiagnostics.Core.Areas.IEthernetPortIo>(_ => new RemotePCDiagnostics.Core.Areas.SystemEthernetPortIo());
        services.AddSingleton<RemotePCDiagnostics.Core.Audio.IAudioStateSource>(_ => new WasapiAudioStateSource(L<WasapiAudioStateSource>()));
        // Disk surface scan: the Agent reads the raw disk (admin); the app only asks it to start, report and stop.
        services.AddSingleton<RemotePCDiagnostics.Core.Storage.IDiskScanSource>(sp => new RemotePCDiagnostics.Core.Storage.AgentDiskScanSource(sp.GetRequiredService<SystemCommandRunner>()));
        // The USB tree (configuration manager and the hub driver), read in the app: no administrator rights needed.
        services.AddSingleton<RemotePCDiagnostics.Core.Usb.IUsbTreeSource>(_ => new RemotePCDiagnostics.Core.Usb.WindowsUsbTreeSource(L<RemotePCDiagnostics.Core.Usb.WindowsUsbTreeSource>()));
        // The display configuration (QueryDisplayConfig, the monitors' EDID), read in the app: no administrator rights needed.
        services.AddSingleton<RemotePCDiagnostics.Core.Display.IDisplaySource>(_ => new RemotePCDiagnostics.Core.Display.WindowsDisplaySource(L<RemotePCDiagnostics.Core.Display.WindowsDisplaySource>()));
        // Motion, light and presence sensors (the Windows Sensor API), read in the app: no administrator rights needed. The Sensor test on
        // the Interactive tests page polls them only while it runs.
        services.AddSingleton<RemotePCDiagnostics.Core.DeviceSensors.IDeviceSensorSource>(_ => new RemotePCDiagnostics.Core.DeviceSensors.WindowsDeviceSensorSource(L<RemotePCDiagnostics.Core.DeviceSensors.WindowsDeviceSensorSource>()));
        services.AddSingleton(sp => new RemotePCDiagnostics.Core.DeviceSensors.DeviceSensorTestService(sp.GetService<RemotePCDiagnostics.Core.DeviceSensors.IDeviceSensorSource>()));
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
        RemotePCDiagnostics.Core.Areas.WlanRadioSource.RequestLocationAccess = () => LocationAccess.RequestAsync(locationLog);
        // Webcam test: cameras through Windows MediaCapture (a preview window only at the PC itself).
        services.AddSingleton<RemotePCDiagnostics.Core.Webcam.IWebcamIo>(_ => new MediaCaptureWebcamIo(L<MediaCaptureWebcamIo>(), showPreview: session.Mode == SessionMode.Local));
        // Vendor-independent BIOS update orchestrator, probes, and all 9 built-in vendor providers (additional providers register via AddBiosUpdateProvider<T>).
        services.AddBiosUpdates();
        services.AddBuiltInBiosUpdateProviders();
        // "Newer from HP / Lenovo / Dell" rows on the Drivers check's driver-updates card (read only).
        RemotePCDiagnostics.Core.Drivers.VendorDriverServiceCollectionExtensions.AddVendorDriverUpdates(services);
        var prefs = new RemotePCDiagnostics.Core.Preferences.PreferencesService(
            new RemotePCDiagnostics.Core.Preferences.FilePreferencesStore(RemotePCDiagnostics.Core.Preferences.FilePreferencesStore.DefaultPath(), L<RemotePCDiagnostics.Core.Preferences.FilePreferencesStore>()));
        RemotePCDiagnostics.Core.Localization.SupportedLanguages.Apply(prefs.Current.Language);
        prefs.Changed += () => RemotePCDiagnostics.Core.Localization.SupportedLanguages.Apply(prefs.Current.Language);
        services.AddSingleton(prefs);
        // Every built-in module goes through the same registration path a plugin uses.
        var plugins = new PluginRegistrar(session, HostVersion(), L<PluginRegistrar>());
        services.AddSingleton(plugins);
        plugins.Register(services, new BuiltInModulesPlugin(), BuiltInModulesPlugin.Id, ModuleSource.BuiltIn);
        var effectiveModulesFolder = modulesFolder ?? ModuleLoaderOptions.DefaultModulesFolder();
        var disabledModules = prefs.Current.DisabledModules is { Count: > 0 } dm
            ? new HashSet<string>(dm, StringComparer.OrdinalIgnoreCase)
            : null;
        services.AddSingleton(LoadModulePlugins(services, plugins, logEvent, loggerFactory, new ModuleLoaderOptions
        {
            HostVersion = HostVersion(),
            ModulesFolder = effectiveModulesFolder,
            BundledFolder = bundledModulesFolder ?? ModuleLoaderOptions.DefaultBundledFolder(),
            ChecksFolder = checksFolder ?? (modulesFolder is not null ? System.IO.Path.Combine(modulesFolder, "checks") : null),
            // Only the person at the PC can turn unsigned modules on (a marker in the admin-only modules folder); never in a remote session.
            AllowUnsigned = session.Mode == SessionMode.Local && UnsignedModulesSetting.IsOn(modulesFolder),
            // All test modules run in-process in user mode (privileged actions run via Agent helper).
            ProcessModes = new ModuleProcessModeSetting { All = ModuleProcessMode.InProcess },
            DisabledModules = disabledModules,
        }));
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
        services.AddSingleton(sp => new CheckSettingsService(
            new AgentCheckSettingsStore(sp.GetRequiredService<IElevatedCommandBridge>(), L<AgentCheckSettingsStore>())));
        services.AddSingleton(sp =>
        {
            sp.GetService<HostQueryBackendSlot>()?.Bind(sp);
            var diag = new DiagnosticsService(sp.GetRequiredService<ResultStore>(), sp.GetServices<IDiagnosticModule>(),
                checks: sp.GetRequiredService<CheckSettingsService>());
            diag.Log = L<DiagnosticsService>();
            sp.GetRequiredService<PluginRegistrar>().ApplyTo(diag.Catalog); // where each module came from, its details UI
            diag.RejectDependencyCycles(); // now that plugin DependsOn / RunAfter are known
            return diag;
        });
        services.AddSingleton(sp => new ChecksScreenState(sp.GetRequiredService<DiagnosticsService>(), sp.GetRequiredService<ResultStore>(),
            sp.GetRequiredService<RemotePCDiagnostics.Core.Preferences.PreferencesService>(),
            sp.GetRequiredService<RemotePCDiagnostics.Core.Optimizations.MemorySuggestionService>())
        {
            HasAgent = () => sp.GetService<IElevationContext>() is not { HasAdminCapabilities: false },
            NoAgentInstalled = AgentShopPillState.NoAgent(sp),
        });
        services.AddSingleton(sp => new RemotePCDiagnostics.Core.Optimizations.MemorySuggestionService(
            sp.GetRequiredService<IMemorySystem>(), sp.GetRequiredService<ServicesModule>(), sp.GetRequiredService<ServiceActionService>(),
            sp.GetRequiredService<ISessionContext>(), (level, text) => logEvent(RemotePCDiagnostics.Core.Logging.LogEventIds.MemorySuggestion, level, text), L<RemotePCDiagnostics.Core.Optimizations.MemorySuggestionService>(),
            remediation: sp.GetRequiredService<RemediationService>(), journal: sp.GetRequiredService<RemotePCDiagnostics.Core.Changes.IChangeJournal>()));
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
        services.AddSingleton(sp => new RemotePCDiagnostics.Core.Benchmarks.DeveloperBuildRunner(
            sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.IDeveloperEnvironmentProbe>(),
            machineTweaks: sp.GetRequiredService<IMachineTweaks>(),
            sampleStore: sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.IDeveloperSampleStore>(),
            log: L<RemotePCDiagnostics.Core.Benchmarks.DeveloperBuildRunner>(),
            launcher: sp.GetRequiredService<IProcessLauncher>()));
        // Before/after performance benchmarks (state saved so the "before" survives a restart; event 1500).
        services.AddSingleton(sp => new RemotePCDiagnostics.Core.Benchmarks.BenchmarkService(
            new RemotePCDiagnostics.Core.Benchmarks.BenchmarkRunner(
                new WindowsBenchmarkProbes(sp.GetRequiredService<SystemCommandRunner>(), sp.GetRequiredService<ISensorProvider>(), L<WindowsBenchmarkProbes>(), sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.DeveloperBuildRunner>(),
                    sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.ISpeedometerRunner>()),
                L<RemotePCDiagnostics.Core.Benchmarks.BenchmarkRunner>()),
            new AgentBenchmarkStore(sp.GetRequiredService<IElevatedCommandBridge>(), L<AgentBenchmarkStore>()),
            sp.GetRequiredService<RemediationService>(), sp.GetRequiredService<ISessionContext>(),
            (level, text) => logEvent(RemotePCDiagnostics.Core.Logging.LogEventIds.Benchmark, level, text), L<RemotePCDiagnostics.Core.Benchmarks.BenchmarkService>(),
            devRunner: sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.DeveloperBuildRunner>(),
            devEnv: sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.IDeveloperEnvironmentProbe>(),
            launcher: sp.GetRequiredService<IProcessLauncher>())
        {
            HasAgent = () => sp.GetService<IElevationContext>() is not { HasAdminCapabilities: false },
        });
        // Service workflow: checks → tech review → restart → before benchmark → fixes → restart → after benchmark → report.
        services.AddSingleton(sp => new RemotePCDiagnostics.Core.Workflow.WorkflowService(
            sp.GetRequiredService<DiagnosticsService>(), sp.GetRequiredService<ResultStore>(), sp.GetRequiredService<RemediationService>(),
            sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.BenchmarkService>(),
            new WindowsWorkflowSystem(sp.GetRequiredService<SystemCommandRunner>(), sp.GetRequiredService<ISessionContext>(), L<WindowsWorkflowSystem>(), sp.GetRequiredService<IElevatedCommandBridge>()),
            new AgentWorkflowStore(sp.GetRequiredService<IElevatedCommandBridge>(), L<AgentWorkflowStore>()),
            sp.GetRequiredService<RemotePCDiagnostics.Core.Optimizations.MemorySuggestionService>(), sp.GetRequiredService<ISessionContext>(),
            (level, text) => logEvent(RemotePCDiagnostics.Core.Logging.LogEventIds.Workflow, level, text), L<RemotePCDiagnostics.Core.Workflow.WorkflowService>(),
            journal: sp.GetRequiredService<RemotePCDiagnostics.Core.Changes.IChangeJournal>(),
            prefs: sp.GetRequiredService<RemotePCDiagnostics.Core.Preferences.PreferencesService>(),
            machineEnvironment: sp.GetRequiredService<RemotePCDiagnostics.Core.Platform.IMachineEnvironment>()));
        services.AddSingleton<RemotePCDiagnostics.Core.Workflow.PhysicalBenchQaService>();
        // Windows' own view of keyboard, mouse and touch input: interactive tests count only input from this PC's hardware.
        services.AddSingleton<RemotePCDiagnostics.Core.Input.IPhysicalInputMonitor, RemotePCDiagnostics.Core.Platform.WindowsRawInputMonitor>();
        services.AddSingleton(sp => new RemotePCDiagnostics.Core.Input.PointerTestService(sp.GetService<RemotePCDiagnostics.Core.Input.IPhysicalInputMonitor>()));
        services.AddSingleton(sp => new RemotePCDiagnostics.Core.Workflow.BenchQaRunner(
            sp.GetRequiredService<DiagnosticsService>(),
            sp.GetRequiredService<ResultStore>(),
            sp.GetService<RemotePCDiagnostics.Core.Workflow.WorkflowService>(),
            sp.GetService<RemotePCDiagnostics.Core.Preferences.PreferencesService>(),
            sp.GetService<RemotePCDiagnostics.Core.Workflow.PhysicalBenchQaService>(),
            L<RemotePCDiagnostics.Core.Workflow.BenchQaRunner>(),
            sp.GetService<RemotePCDiagnostics.Core.Input.PointerTestService>()));
        services.AddSingleton(_ => new RemotePCDiagnostics.Core.Workflow.ShopRelayClient(log: L<RemotePCDiagnostics.Core.Workflow.ShopRelayClient>()));
        services.AddSingleton<RemoteSessionHealth>();
        services.AddSingleton(sp => new DesktopSessionRelauncher(sp.GetRequiredService<ISessionContext>(), L<DesktopSessionRelauncher>()));
        services.AddSingleton<ISessionRelauncher>(sp => sp.GetRequiredService<DesktopSessionRelauncher>());
        services.AddSingleton<IFullscreenService, FullscreenService>();
        // The display test's screens (each monitor) and its screen off and on check: the app's own window, no administrator rights.
        services.AddSingleton<RemotePCDiagnostics.Core.Display.IScreenControl>(_ => new WindowsScreenControl(L<WindowsScreenControl>()));
        services.AddSingleton<IStoreUpdateBackend>(_ => new StoreAppUpdateBackend(L<StoreAppUpdateBackend>()));
        services.AddSingleton<IAppUpdateService>(sp => new AppUpdateService(
            installedVersion: AppBuildInfo.Version,
            channel: AppVersionComparer.DefaultChannelFor(AppBuildInfo.Version),
            storeBackend: sp.GetService<IStoreUpdateBackend>(),
            getElevatedBridge: () => sp.GetService<IElevatedCommandBridge>(),
            onExitForUpdate: () =>
            {
                try
                {
                    System.Windows.Application.Current?.Dispatcher.BeginInvoke(() => System.Windows.Application.Current.Shutdown());
                }
                catch { }
            },
            log: L<AppUpdateService>(),
            // Setup starts the app again with this once the update is installed: the same relay, session id and group, so the
            // remote user's page reconnects instead of waiting for a session that never comes back.
            getRelaunchArguments: () => session.Mode == SessionMode.Remote && session.ServerUri is not null && session.SessionId != Guid.Empty
                ? SessionLaunchOptions.RestartArguments(session.ServerUri, session.SessionId, session.Unattended, session.Voice, session.Group, session.Admin, session.RemoteUserHadControl, session.RemoteUserName)
                : [SessionLaunchOptions.RestartedArg],
            elevation: sp.GetRequiredService<IElevationContext>()));
        // Uploads each finished benchmark pass to the shop's comparison. MainLayout injects it, so it listens from the first page on.
        services.AddSingleton(sp => new RemotePCDiagnostics.UI.BenchmarkUploader(
            sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.BenchmarkService>(),
            sp.GetRequiredService<RemotePCDiagnostics.UI.AppServices>(),
            sp.GetRequiredService<ISessionContext>()));
        // The optional host services pages may use (instead of injecting IServiceProvider).
        services.AddSingleton(sp => new RemotePCDiagnostics.UI.AppServices(sp.GetService<RemediationService>(), sp.GetService<ServiceActionService>(),
            sp.GetService<RemotePCDiagnostics.Core.Optimizations.MemorySuggestionService>(), sp.GetService<RemotePCDiagnostics.Core.Areas.ICopilotHandoff>(),
            sp.GetService<RemotePCDiagnostics.Core.Preferences.PreferencesService>(), sp.GetService<RemotePCDiagnostics.Core.Workflow.WorkflowService>(),
            sp.GetService<PluginRegistrar>(), sp.GetService<IModuleUiFrames>(),
            new SupportDiagnostics(sp.GetRequiredService<IProcessLauncher>()),
            sp.GetService<RemotePCDiagnostics.Core.Workflow.PhysicalBenchQaService>(),
            sp.GetService<RemotePCDiagnostics.Core.Workflow.BenchQaRunner>(),
            sp.GetService<RemotePCDiagnostics.Core.Workflow.ShopRelayClient>(),
            sp.GetService<ISessionRelauncher>(),
            sp.GetService<RemoteSessionHealth>(),
            sp.GetService<IElevationContext>(),
            sp.GetService<IFullscreenService>(),
            sp.GetService<IAppUpdateService>(),
            sp.GetService<SystemCommandRunner>(),
            sp.GetService<CheckSettingsService>(),
            sp.GetService<IBiosUpdateService>(),
            sp.GetService<RemotePCDiagnostics.Agent.Core.AgentModeMonitor>(),
            sp.GetService<RemotePCDiagnostics.Core.Input.IPhysicalInputMonitor>(),
            sp.GetService<RemotePCDiagnostics.Core.Input.PointerTestService>(),
            sp.GetService<RemotePCDiagnostics.Core.Display.IScreenControl>(),
            SensorTest: sp.GetService<RemotePCDiagnostics.Core.DeviceSensors.DeviceSensorTestService>(),
            Machine: sp.GetService<RemotePCDiagnostics.Core.Platform.IMachineEnvironment>()));
        // History page reads past results (event 1100) back from the Windows Event Log.
        services.AddSingleton<RemotePCDiagnostics.Core.History.IHistoryStore>(_ => EventLogHistorySource.Create(loggerFactory.CreateLogger(typeof(EventLogHistorySource).FullName!)));
        // RPCD_REPLAY (Debug builds): the checks read a recording instead of this PC. RPCD_LOG: they also record what they read.
#if DEBUG
        const bool allowReplay = true;
#else
        const bool allowReplay = false;
#endif
        // --simulate (every build, docs/simulation.md): every hardware read and fix answers from a simulated PC; RPCD_REPLAY/RPCD_LOG are ignored.
        if (RemotePCDiagnostics.Core.Simulation.SimulationOptions.FromArgs(Environment.GetCommandLineArgs()) is { } simulate)
            log(RemotePCDiagnostics.Core.Simulation.SimulationSetup.Apply(services, simulate));
        else if (RemotePCDiagnostics.Core.Recording.RecordReplaySwitches.Apply(services, allowReplay,
                typeof(HostServices).Assembly.GetName().Version?.ToString() ?? "") is { } switched)
            log(switched);
        return services;
    }

    /// <summary>Discovers, verifies and registers module plugins. Never throws: a broken modules folder leaves only the built-ins.</summary>
    public static ModuleLoader LoadModulePlugins(IServiceCollection services, PluginRegistrar plugins,
        Action<int, RemotePCDiagnostics.Core.Logging.LogLevel, string> logEvent, Microsoft.Extensions.Logging.ILoggerFactory loggers,
        ModuleLoaderOptions? options = null)
    {
        var log = For<ModuleLoader>(loggers);
        // Host queries: what a module in user mode asks the app for. The answers come from the app's own services, so they bind when the
        // container builds the diagnostics service (HostQueryBackendSlot.Bind). The Agent's connection binds then too: it runs the modules
        // that need administrator.
        var backend = new HostQueryBackendSlot();
        var launcher = new RestrictedModuleHostLauncher(For<RestrictedModuleHostLauncher>(loggers), agent: () => backend.Agent);
        services.AddSingleton(backend);
        var hostQueries = new HostQueryServer(() => backend.Value, For<HostQueryServer>(loggers));
        var loader = new ModuleLoader(options ?? new ModuleLoaderOptions { HostVersion = HostVersion() }, plugins, log,
            um => PerDeviceModuleProxy.For(new UserModeModuleProxy(um, launcher, For<UserModeModuleProxy>(loggers), hostQueries)));
        var before = plugins.Records.Count;
        try { loader.LoadBundled(services); }
        catch (Exception ex) { log.Error($"Modules: loading the built-in module DLLs failed: {ex.GetType().Name}: {ex.Message}"); }
        try { loader.LoadAll(services); }
        catch (Exception ex) { log.Error($"Modules: loading plugins failed: {ex.GetType().Name}: {ex.Message}"); }
#if RPCD_STORE
        // Checks written as data run osquery SQL, and only the Store edition ships osquery.
        LoadJsonChecks(services, plugins, For<RemotePCDiagnostics.Core.Checks.JsonCheckModule>(loggers), options?.ChecksFolder);
#endif
        foreach (var r in plugins.Records.Skip(before))
        {
            if (r.Source == ModuleSource.BuiltIn && r.State == PluginState.Loaded) continue; // shipped with the app: only a failure is news
            var text = $"Module plugin: {r.PluginId}{Environment.NewLine}Module id: {r.ModuleId}{Environment.NewLine}Version: {r.Version}{Environment.NewLine}" +
                $"Signature: {r.Signature}{Environment.NewLine}State: {r.State}{(r.Reason is null ? "" : Environment.NewLine + "Reason: " + r.Reason)}{Environment.NewLine}Path: {r.Path}";
            try { logEvent(RemotePCDiagnostics.Core.Logging.LogEventIds.ModulePlugin,
                r.State == PluginState.Loaded || r.UserMode ? RemotePCDiagnostics.Core.Logging.LogLevel.Information : RemotePCDiagnostics.Core.Logging.LogLevel.Warning, text); }
            catch { }
        }
        return loader;
    }

    /// <summary>Whether this edition loads checks written as data (only the Store edition, which ships osquery).</summary>
    public static readonly bool LoadsJsonChecks =
#if RPCD_STORE
        true;
#else
        false;
#endif

    /// <summary>Checks written as data (%ProgramFiles%\RemotePCDiagnostics\checks\*.json): read-only osquery, no code, so they run unsigned.
/// Store edition only: the Setup edition doesn't ship osquery and ignores the folder.</summary>
    public static void LoadJsonChecks(IServiceCollection services, PluginRegistrar plugins, ILogger? log, string? folder = null)
    {
        try
        {
            var ids = BuiltInModules.Descriptors.ToDictionary(d => d.Id, d => d.Slug);
            var slugs = new HashSet<string>(BuiltInModules.Descriptors.Select(d => d.Slug), StringComparer.OrdinalIgnoreCase);
            foreach (var r in plugins.Records)
            {
                if (r.ModuleId is { } id)
                {
                    ids[id] = r.PluginId;
                }
                slugs.Add(r.PluginId);
            }
            var problems = new List<(string File, string Problem)>();
            foreach (var c in RemotePCDiagnostics.Core.Checks.JsonCheckModule.LoadFolder(folder ?? RemotePCDiagnostics.Core.Checks.JsonCheckModule.DefaultFolder(), ids, slugs, problems))
            {
                var record = new PluginRecord(c.Slug, ModuleSource.Plugin, PluginState.Loaded)
                    { ModuleId = c.Id, DisplayName = c.DisplayName, Signature = "Check (no code)", Version = "check" };
                plugins.Register(services, new RemotePCDiagnostics.Core.Checks.JsonCheckPlugin(c, log), c.Slug, ModuleSource.Plugin, c.Id, record, c.ToDescriptor());
            }
            foreach (var (file, problem) in problems)
                plugins.RecordDisabled(new PluginRecord(System.IO.Path.GetFileNameWithoutExtension(file), ModuleSource.Plugin, PluginState.Disabled, problem) { Path = file, Signature = "Check (no code)" });
        }
        catch (Exception ex) { log.Warn($"Checks: loading JSON checks failed: {ex.Message}"); }
    }

    /// <summary>A logger whose category is the type's full name (shown as its short name on each line).</summary>
    public static ILogger For<T>(Microsoft.Extensions.Logging.ILoggerFactory loggers) => loggers.CreateLogger(typeof(T).FullName ?? typeof(T).Name);

    /// <summary>The app's version as a <see cref="Version"/> (for a plugin's minHost check).</summary>
    public static Version HostVersion() => Version.TryParse(AppBuildInfo.Release, out var v) ? v : new Version(0, 0);

    /// <summary>The undo service, shared by the window (via the container) and the headless --undo-all run.</summary>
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

/// <summary>The app's services that answer host queries (<see cref="HostQueryServer"/>), bound once the container exists.</summary>
public sealed class HostQueryBackendSlot
{
    public HostQueryBackend? Value { get; private set; }

    /// <summary>The Agent's connection (Admin Repair Mode or the agent service), for the module host it runs.</summary>
    public RemotePCDiagnostics.Core.Session.IElevatedCommandBridge? Agent { get; private set; }

    public void Bind(IServiceProvider sp)
    {
        Agent ??= sp.GetService<RemotePCDiagnostics.Core.Session.IElevatedCommandBridge>();
        Value ??= new HostQueryBackend
        {
            Sensors = sp.GetService<ISensorProvider>(), Commands = sp.GetService<SystemCommandRunner>(),
            Retrims = sp.GetService<IRetrimHistory>(), Drives = sp.GetService<IDriveSource>(),
            Wmi = sp.GetService<RemotePCDiagnostics.Core.DataSources.IWmiSource>(),
            Packages = sp.GetService<RemotePCDiagnostics.Core.DataSources.IPackageSource>(),
            Audio = sp.GetService<RemotePCDiagnostics.Core.Audio.IAudioStateSource>(),
            Usb = sp.GetService<RemotePCDiagnostics.Core.Usb.IUsbTreeSource>(),
            Display = sp.GetService<RemotePCDiagnostics.Core.Display.IDisplaySource>(),
            DeviceSensors = sp.GetService<RemotePCDiagnostics.Core.DeviceSensors.IDeviceSensorSource>(),
        };
    }
}
