using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Checks;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.ModuleUi;

namespace RemotePCDiagnostics.Composition;

/// <summary>
/// The app's platform-neutral composition root: the services the pages, checks, fixes, workflow and benchmarks use, whichever OS the app
/// runs on. The OS's own classes come from an <see cref="IRpcdPlatform"/> (the WPF Host's <c>WindowsPlatform</c>), registered first, so
/// every neutral service here resolves them by interface. Kept free of any Windows TFM so it builds, and its container is tested, on Linux.
/// </summary>
public static class RpcdComposition
{
    /// <summary>Registers everything the app needs on top of the host's UI (the host registers its WebView first).</summary>
    public static IServiceCollection AddRpcdApp(this IServiceCollection services, RpcdAppOptions options, IRpcdPlatform platform)
    {
        var session = options.Session;
        var logEvent = options.LogEvent;
        // --simulate (every build, docs/simulation.md): read first, so the simulated PC's name is the one the top bar, reports and uploads
        // use (never the host's). Its classes go in at the end, after the platform's.
        var simulate = RemotePCDiagnostics.Core.Simulation.SimulationOptions.FromArgs(options.CommandLine);
        if (simulate is not null) session.MachineName = simulate.ComputerName;
        // ILogger<T> over the app's file and event log sinks (after the WebView's own logging registration, so this one wins).
        var loggerFactory = options.Loggers ?? RemotePCDiagnostics.Core.Logging.AppLoggerFactory.From(options.Log);
        services.AddSingleton(loggerFactory);
        services.AddSingleton(typeof(Microsoft.Extensions.Logging.ILogger<>), typeof(Microsoft.Extensions.Logging.Logger<>));
        ILogger L<T>() => For<T>(loggerFactory); // each class logs under its own category
        services.AddSingleton<ISessionContext>(session);
        services.AddSingleton(platform);

        // The OS's own classes: readers, fixes, stores, the Agent link (RpcdPlatformContract.Required at least).
        // A simulated PC or a replay reads a recording (Windows' answers): the platform then leaves its own readers out.
        var readsRecording = simulate is not null || (options.AllowReplay
            && !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(RemotePCDiagnostics.Core.Recording.RecordReplaySwitches.ReplayVariable)));
        platform.AddPlatformServices(services, new RpcdPlatformContext(session, loggerFactory, logEvent) { ReadsRecording = readsRecording });

        services.AddSingleton<RemoteUsers>(); // the top bar's "N Remote Users" badge
        services.AddSingleton(sp =>
        {
            var store = new ResultStore();
            if (!readsRecording)
                _ = new ResultStorePersistence(ResultStorePersistence.DefaultPath(), L<ResultStorePersistence>()).AttachInBackground(store);
            return store;
        });
        services.AddSingleton(sp => new SystemCommandRunner(
            launcher: sp.GetRequiredService<IProcessLauncher>(),
            log: L<SystemCommandRunner>(),
            elevatedBridge: sp.GetRequiredService<IElevatedCommandBridge>(),
            isProcessElevated: () => false));
        // Last retrim per SSD volume: the OS's own record plus this app's (retrim.json), so Drive health only offers it when needed.
        services.AddSingleton(_ => new RetrimLog(RetrimLog.DefaultPath(), L<RetrimLog>()));
        services.AddSingleton<IRetrimHistory>(sp => new RetrimHistory(sp.GetRequiredService<RetrimLog>(), sp.GetRequiredService<IWindowsRetrimEvents>(), L<RetrimHistory>()));
        services.AddSingleton<IDriveHealthHistoryStore>(_ => new DriveHealthHistoryStore(DriveHealthHistoryStore.DefaultPath(), L<DriveHealthHistoryStore>()));
        services.AddSingleton(sp => new ServicesModule(sp.GetRequiredService<IServiceSource>(), L<ServicesModule>()));
        // Reversible changes (with their "before" values) for "Undo all changes" / --undo-all; survives restarts.
        // The app isn't elevated, so the Agent reads and saves it (the state folder is for administrators only).
        services.AddSingleton<IChangeJournal>(sp => new AgentChangeJournal(
            sp.GetRequiredService<IElevatedCommandBridge>(), sp.GetService<IElevationContext>(), FileChangeJournal.DefaultPath(),
            L<AgentChangeJournal>(), FileChangeJournal.UserDefaultPath()));
        services.AddSingleton(sp => new ServiceActionService(sp.GetRequiredService<IServiceControlBackend>(), sp.GetRequiredService<ISessionContext>(), L<ServiceActionService>(),
            journal: sp.GetRequiredService<IChangeJournal>())
        { ForgetCachedReads = () => sp.GetService<RemotePCDiagnostics.Core.DataSources.IWmiSource>()?.Invalidate() });
        services.AddSingleton(sp => new RebootResumeCoordinator(sp.GetRequiredService<SystemCommandRunner>(), RebootResumeCoordinator.DefaultStateFilePath(), log: L<RebootResumeCoordinator>(),
            agentState: new AgentStateFile(sp.GetRequiredService<IElevatedCommandBridge>(), ProtectedState.PendingRebootFile, RebootResumeCoordinator.DefaultStateFilePath(), L<RebootResumeCoordinator>())));
        // Large files & folders: this computer's folders (a recording or a simulated PC registers its own in their place).
        services.AddSingleton<ILargeFileScanSource>(_ => new LocalLargeFileScanSource());
        services.AddSingleton<RemotePCDiagnostics.Core.Office.IOutlookDataFileSource>(_ => new RemotePCDiagnostics.Core.Office.LocalOutlookDataFileSource());
        services.AddSingleton<ILargeFileStore>(_ => new LocalLargeFileStore());
        services.AddSingleton(_ => new RemotePCDiagnostics.Core.Drivers.VendorDriverInstallLog(
            RemotePCDiagnostics.Core.Drivers.VendorDriverInstallLog.DefaultPath(),
            L<RemotePCDiagnostics.Core.Drivers.VendorDriverInstallLog>()));
        services.AddSingleton<ILastFixRunStore>(_ => new FileLastFixRunStore(FileLastFixRunStore.DefaultPath(), L<FileLastFixRunStore>()));
        services.AddSingleton(sp => new RemediationService(sp.GetRequiredService<SystemCommandRunner>(), sp.GetRequiredService<ISessionContext>(), L<RemediationService>(), sp.GetRequiredService<RebootResumeCoordinator>(),
            sp.GetRequiredService<IChangeJournal>(), sp.GetRequiredService<RetrimLog>(), sp.GetRequiredService<ISystemSettings>(),
            sp.GetService<IBiosUpdateService>(), openUri: sp.GetRequiredService<IMemorySystem>().OpenUri,
            registryTweaks: sp.GetService<IRegistryTweaks>(),
            audio: sp.GetRequiredService<RemotePCDiagnostics.Core.Audio.AudioFixService>(),
            userEnv: sp.GetRequiredService<IUserEnvironmentStore>(),
            largeFiles: sp.GetRequiredService<ILargeFileStore>(),
            vendorDrivers: sp.GetService<RemotePCDiagnostics.Core.Drivers.VendorDriverUpdates>(),
            vendorInstalls: sp.GetRequiredService<RemotePCDiagnostics.Core.Drivers.VendorDriverInstallLog>(),
            driverInventory: sp.GetService<RemotePCDiagnostics.Core.Drivers.IDriverInventory>(),
            lastRunStore: sp.GetRequiredService<ILastFixRunStore>(),
            memory: sp.GetRequiredService<IMemorySystem>())
        { ForgetCachedReads = () => sp.GetService<RemotePCDiagnostics.Core.DataSources.IWmiSource>()?.Invalidate() });
        services.AddSingleton(sp =>
        {
            var undo = new UndoService(sp.GetRequiredService<IChangeJournal>(), sp.GetRequiredService<SystemCommandRunner>(),
                sp.GetRequiredService<IMemorySystem>(), sp.GetRequiredService<IServiceControlBackend>(),
                (level, text) => logEvent(RemotePCDiagnostics.Core.Logging.LogEventIds.Undo, level, text), L<UndoService>(),
                sp.GetRequiredService<ISystemSettings>(), userEnv: sp.GetRequiredService<IUserEnvironmentStore>(),
                audio: sp.GetRequiredService<RemotePCDiagnostics.Core.Audio.AudioFixService>())
            { ForgetCachedReads = () => sp.GetService<RemotePCDiagnostics.Core.DataSources.IWmiSource>()?.Invalidate() };
            undo.Undone += sp.GetRequiredService<RemediationService>().NoteUndone;
            undo.ChangesUndone += changes => sp.GetRequiredService<MemorySuggestionService>().ForgetUndone(changes);
            undo.ChangesUndone += changes => sp.GetRequiredService<UndoRechecks>().NoteUndone(changes);
            return undo;
        });
        services.AddSingleton(sp =>
        {
            var svc = new RemotePCDiagnostics.Core.DeviceSensors.DeviceSensorTestService(sp.GetService<RemotePCDiagnostics.Core.DeviceSensors.IDeviceSensorSource>());
            var store = sp.GetRequiredService<ResultStore>();
            void Sync()
            {
                if (RemotePCDiagnostics.Core.DeviceSensors.DeviceSensorAnalysis.ApplyInteractiveTest(store.Get(ModuleSlugs.DeviceSensors), svc.Current) is { } updated)
                    store.Set(updated);
            }
            svc.Changed += Sync;
            store.Changed += (_, r) =>
            {
                if (string.Equals(r.ModuleName, ModuleSlugs.DeviceSensors, StringComparison.OrdinalIgnoreCase))
                    Sync();
            };
            return svc;
        });
        var prefs = new RemotePCDiagnostics.Core.Preferences.PreferencesService(
            new RemotePCDiagnostics.Core.Preferences.FilePreferencesStore(RemotePCDiagnostics.Core.Preferences.FilePreferencesStore.DefaultPath(), L<RemotePCDiagnostics.Core.Preferences.FilePreferencesStore>()));
        RemotePCDiagnostics.Core.Localization.SupportedLanguages.Apply(prefs.Current.Language);
        prefs.Changed += () => RemotePCDiagnostics.Core.Localization.SupportedLanguages.Apply(prefs.Current.Language);
        services.AddSingleton(prefs);
        // Every built-in module goes through the same registration path a plugin uses.
        var plugins = new PluginRegistrar(session, HostVersion(), L<PluginRegistrar>());
        // The checks this OS doesn't run (yet) say so, without building them.
        plugins.StandIn = id => platform.StandInFor(id, readsRecording);
        services.AddSingleton(plugins);
        var notOnThisOs = platform.Kind == RemotePCDiagnostics.Core.Platform.PlatformKind.Linux && !readsRecording ? Linux.Checks.LinuxChecks.WindowsOnlyModuleIds : null;
        plugins.Register(services, new BuiltInModulesPlugin(notOnThisOs), BuiltInModulesPlugin.Id, ModuleSource.BuiltIn);
        var modulesFolder = options.ModulesFolder;
        var disabledModules = prefs.Current.DisabledModules is { Count: > 0 } dm
            ? new HashSet<string>(dm, StringComparer.OrdinalIgnoreCase)
            : null;
        services.AddSingleton(LoadModulePlugins(services, plugins, logEvent, loggerFactory, platform, new ModuleLoaderOptions
        {
            HostVersion = HostVersion(),
            ModulesFolder = modulesFolder ?? ModuleLoaderOptions.DefaultModulesFolder(),
            BundledFolder = options.BundledModulesFolder ?? ModuleLoaderOptions.DefaultBundledFolder(),
            // Only the person at the PC can turn unsigned modules on (a marker in the admin-only modules folder); never in a remote session.
            AllowUnsigned = session.Mode == SessionMode.Local && UnsignedModulesSetting.IsOn(modulesFolder),
            // All test modules run in-process in user mode (privileged actions run via Agent helper).
            ProcessModes = new ModuleProcessModeSetting { All = ModuleProcessMode.InProcess },
            DisabledModules = disabledModules,
            SkipBundledModuleIds = notOnThisOs,
        }));
        services.AddSingleton(sp =>
        {
            var tests = new TestSettingsService(
                new AgentTestSettingsStore(sp.GetRequiredService<IElevatedCommandBridge>(), L<AgentTestSettingsStore>()),
                loadInBackground: true);
            // The Agent saves the shop's new test list every 15 minutes with the app closed or open: show it without a restart.
            tests.StartWatching(TimeSpan.FromMinutes(1));
            if (OperatingSystem.IsWindows() && sp.GetService<RemotePCDiagnostics.Core.DataSources.IWmiSource>() is { } wmi)
                PcKindReader.Start(tests, wmi, sp.GetService<IElevationContext>(), L<TestSettingsService>());
            return tests;
        });
        services.AddSingleton(sp =>
        {
            sp.GetService<HostQueryBackendSlot>()?.Bind(sp);
            var diag = new DiagnosticsService(sp.GetRequiredService<ResultStore>(), sp.GetServices<IDiagnosticModule>(),
                checks: sp.GetRequiredService<TestSettingsService>());
            diag.Log = L<DiagnosticsService>();
            sp.GetRequiredService<PluginRegistrar>().ApplyTo(diag.Catalog); // where each module came from, its details UI
            if (sp.GetService<IElevationContext>() is { } agent) agent.Changed += diag.RefreshPresence; // tests that need the Agent come and go with it
            diag.RejectDependencyCycles(); // now that plugin DependsOn / RunAfter are known
            return diag;
        });
        // Which plan this PC is on (the free Store app, the $9 plan, or a shop's plan): one place decides what each page offers.
        services.TryAddSingleton<RemotePCDiagnostics.Core.Plans.IPlanLicenseStore>(_ => RemotePCDiagnostics.Core.Plans.PlanLicenseFile.Default());
        // Buying the $9 plan from the Plans page: the Portal's checkout link, then the signed license saved where the line below reads it.
        services.TryAddSingleton(sp => RemotePCDiagnostics.Core.Plans.PlanPurchase.Default(
            sp.GetRequiredService<RemotePCDiagnostics.Core.Plans.IPlanLicenseStore>(),
            () => RemotePCDiagnostics.Core.Benchmarks.MachineIdentity.Read(Environment.MachineName)));
        services.TryAddSingleton(sp => new RemotePCDiagnostics.Core.Plans.PlanEntitlements(
            storeApp: () => sp.GetService<IStoreUpdateBackend>() is { IsPackagedStoreApp: true },
            shopConnected: () => sp.GetService<RemotePCDiagnostics.Agent.Core.AgentModeMonitor>()?.Current.Kind == RemotePCDiagnostics.Agent.Core.AgentModeKind.Connected,
            licenses: sp.GetRequiredService<RemotePCDiagnostics.Core.Plans.IPlanLicenseStore>(),
            machineId: () => RemotePCDiagnostics.Core.Benchmarks.MachineIdentity.Read(Environment.MachineName),
            overrideTier: PlanOverride()));
        services.AddSingleton(sp => new ChecksScreenState(sp.GetRequiredService<DiagnosticsService>(), sp.GetRequiredService<ResultStore>(),
            sp.GetRequiredService<RemotePCDiagnostics.Core.Preferences.PreferencesService>())
        {
            HasAgent = () => sp.GetService<IElevationContext>() is not { HasAdminCapabilities: false },
            NoAgentRunning = () => sp.GetService<IElevationContext>() is { AgentReady: false },
            Tests = sp.GetService<TestSettingsService>(),
            Plans = sp.GetService<RemotePCDiagnostics.Core.Plans.PlanEntitlements>(),
        });
        services.AddSingleton(sp =>
        {
            var suggestions = new MemorySuggestionService(
            sp.GetRequiredService<IMemorySystem>(), sp.GetRequiredService<ServicesModule>(), sp.GetRequiredService<ServiceActionService>(),
            sp.GetRequiredService<ISessionContext>(), (level, text) => logEvent(RemotePCDiagnostics.Core.Logging.LogEventIds.MemorySuggestion, level, text), L<MemorySuggestionService>(),
            remediation: sp.GetRequiredService<RemediationService>(), journal: sp.GetRequiredService<IChangeJournal>());
            // It reads its own list again after an undo.
            suggestions.ChangesUndone += changes => sp.GetRequiredService<UndoRechecks>().NoteUndone(changes, rescanSuggestions: false);
            return suggestions;
        });
        services.AddSingleton(sp =>
        {
            var suggestions = sp.GetRequiredService<MemorySuggestionService>();
            return new UndoRechecks(sp.GetRequiredService<DiagnosticsService>(), sp.GetRequiredService<ResultStore>(),
                // Only when the suggestions have been looked at: the first look is the panel's to start.
                ct => suggestions.Snapshot is null ? Task.CompletedTask : suggestions.ScanAsync(ct), L<UndoRechecks>());
        });
        services.AddSingleton(sp => new RemotePCDiagnostics.Core.Benchmarks.DeveloperBuildRunner(
            sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.IDeveloperEnvironmentProbe>(),
            machineTweaks: sp.GetRequiredService<IMachineTweaks>(),
            sampleStore: sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.IDeveloperSampleStore>(),
            log: L<RemotePCDiagnostics.Core.Benchmarks.DeveloperBuildRunner>(),
            launcher: sp.GetRequiredService<IProcessLauncher>()));
        // Before/after performance benchmarks (state saved so the "before" survives a restart; event 1500).
        services.AddSingleton(sp => new RemotePCDiagnostics.Core.Benchmarks.BenchmarkService(
            new RemotePCDiagnostics.Core.Benchmarks.BenchmarkRunner(sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.IBenchmarkProbes>(),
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
        services.AddSingleton(sp =>
        {
            var flow = new RemotePCDiagnostics.Core.Workflow.WorkflowService(
                sp.GetRequiredService<DiagnosticsService>(), sp.GetRequiredService<ResultStore>(), sp.GetRequiredService<RemediationService>(),
                sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.BenchmarkService>(),
                sp.GetRequiredService<RemotePCDiagnostics.Core.Workflow.IWorkflowSystem>(),
                new AgentWorkflowStore(sp.GetRequiredService<IElevatedCommandBridge>(), L<AgentWorkflowStore>()),
                sp.GetRequiredService<MemorySuggestionService>(), sp.GetRequiredService<ISessionContext>(),
                (level, text) => logEvent(RemotePCDiagnostics.Core.Logging.LogEventIds.Workflow, level, text), L<RemotePCDiagnostics.Core.Workflow.WorkflowService>(),
                journal: sp.GetRequiredService<IChangeJournal>(),
                prefs: sp.GetRequiredService<RemotePCDiagnostics.Core.Preferences.PreferencesService>(),
                machineEnvironment: sp.GetRequiredService<RemotePCDiagnostics.Core.Platform.IMachineEnvironment>())
            {
                Tests = sp.GetService<TestSettingsService>(),
                PhysicalQa = sp.GetRequiredService<RemotePCDiagnostics.Core.Workflow.PhysicalBenchQaService>(),
                // Looked up when a check starts: the runner is made from this service.
                RunTests = (tests, stress, ct) => sp.GetRequiredService<RemotePCDiagnostics.Core.Workflow.BenchQaRunner>().RunForServiceAsync(tests, stress, ct),
                CompareDns = async ct =>
                {
                    if (sp.GetService<INetworkSource>() is not { } network || await network.ReadIpConfigAsync(ct).ConfigureAwait(false) is not { } ip
                        || WifiConfigModule.PrimaryAdapter(ip) is not { } adapter || DnsSpeedTest.IsPublicAlready(adapter.Dns)) return null;
                    var times = await new DnsSpeedTest(log: L<DnsSpeedTest>()).CompareAsync(adapter.Dns, ct).ConfigureAwait(false);
                    return times is null ? null : new(adapter.Alias, adapter.Dns, times);
                },
            };
            sp.GetRequiredService<UndoService>().Undone += flow.NoteUndone;
            return flow;
        });
        services.AddSingleton<RemotePCDiagnostics.Core.Workflow.PhysicalBenchQaService>();
        services.AddSingleton(sp => new RemotePCDiagnostics.Core.Input.PointerTestService(sp.GetService<RemotePCDiagnostics.Core.Input.IPhysicalInputMonitor>()));
        services.AddSingleton(sp => new RemotePCDiagnostics.Core.Workflow.BenchQaRunner(
            sp.GetRequiredService<DiagnosticsService>(),
            sp.GetRequiredService<ResultStore>(),
            sp.GetService<RemotePCDiagnostics.Core.Workflow.WorkflowService>(),
            sp.GetService<RemotePCDiagnostics.Core.Preferences.PreferencesService>(),
            sp.GetService<RemotePCDiagnostics.Core.Workflow.PhysicalBenchQaService>(),
            L<RemotePCDiagnostics.Core.Workflow.BenchQaRunner>(),
            sp.GetService<RemotePCDiagnostics.Core.Input.PointerTestService>(),
            benchmarks: sp.GetService<RemotePCDiagnostics.Core.Benchmarks.BenchmarkService>(),
            draftStore: RemotePCDiagnostics.Core.Workflow.QaDraftStore.Default)
        {
            Tests = sp.GetService<TestSettingsService>(),
        });
        services.AddSingleton(_ => new RemotePCDiagnostics.Core.Workflow.ShopRelayClient(log: L<RemotePCDiagnostics.Core.Workflow.ShopRelayClient>()));
        services.AddSingleton<RemoteSessionHealth>();
        services.AddSingleton(sp => new DesktopSessionRelauncher(sp.GetRequiredService<ISessionContext>(), L<DesktopSessionRelauncher>()));
        services.AddSingleton<ISessionRelauncher>(sp => sp.GetRequiredService<DesktopSessionRelauncher>());
        services.AddSingleton<IFullscreenService, FullscreenService>();
        services.AddSingleton<IAppUpdateService>(sp => new AppUpdateService(
            installedVersion: AppBuildInfo.Version,
            channel: AppVersionComparer.DefaultChannelFor(AppBuildInfo.Version),
            storeBackend: sp.GetService<IStoreUpdateBackend>(),
            getElevatedBridge: () => sp.GetService<IElevatedCommandBridge>(),
            onExitForUpdate: () =>
            {
                try { platform.ExitForUpdate(); }
                catch { }
            },
            log: L<AppUpdateService>(),
            // Setup starts the app again with this once the update is installed: the same relay, session id and group, so the
            // remote user's page reconnects instead of waiting for a session that never comes back.
            getRelaunchArguments: () => session.Mode == SessionMode.Remote && session.ServerUri is not null && session.SessionId != Guid.Empty
                ? SessionLaunchOptions.RestartArguments(session.ServerUri, session.SessionId, session.Unattended, session.Voice, session.Group, session.Admin, session.RemoteUserHadControl, session.RemoteUserName)
                : [SessionLaunchOptions.RestartedArg],
            elevation: sp.GetRequiredService<IElevationContext>()));
        // "Record the checks" (Admin): records what Run all reads and uploads it. No recorder on a simulated PC or in a replay.
        services.AddSingleton(sp => new RemotePCDiagnostics.Core.Recording.RecordChecksRun(
            sp.GetService<RemotePCDiagnostics.Core.Recording.ChecksRecording>(), sp.GetRequiredService<ChecksScreenState>(), sp.GetRequiredService<ResultStore>()));
        // Uploads each finished benchmark pass to the shop's comparison. MainLayout injects it, so it listens from the first page on.
        services.AddSingleton(sp => new RemotePCDiagnostics.UI.BenchmarkUploader(
            sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.BenchmarkService>(),
            sp.GetRequiredService<RemotePCDiagnostics.UI.AppServices>(),
            sp.GetRequiredService<ISessionContext>(),
            sp.GetService<IElevatedCommandBridge>()));
        // Typed app messages from Admin over the relay (checks.run, checks.status, ...): the hosts map this on their web view
        // (webView.AppMessages.MapChecksCommands), so Admin runs and reads checks without driving the Checks page.
        services.AddSingleton<RemotePCDiagnostics.Commands.IChecksCommands>(sp => new RemotePCDiagnostics.Commands.ChecksCommands(
            sp.GetRequiredService<DiagnosticsService>(), sp.GetRequiredService<ResultStore>(), sp.GetRequiredService<ChecksScreenState>(),
            sp.GetService<TestSettingsService>(),
            report =>
            {
                var app = sp.GetRequiredService<RemotePCDiagnostics.UI.AppServices>();
                return FixAccess.WithoutAgentHints(FixAccess.Offerable(report, app.AgentFixes), app.NoAgent);
            },
            () => AgentExports.Activity(RemotePCDiagnostics.UI.AppActivity.Snapshot(sp.GetRequiredService<DiagnosticsService>(),
                sp.GetRequiredService<ChecksScreenState>(), sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.BenchmarkService>(),
                sp.GetRequiredService<RemotePCDiagnostics.UI.AppServices>())),
            sp.GetService<RemotePCDiagnostics.Core.Recording.RecordChecksRun>(),
            () => PageBusyReason(sp, RemotePCDiagnostics.Core.Workflow.RunKind.Checks)));
        services.AddSingleton<RemotePCDiagnostics.Commands.IBenchmarkCommands>(sp => new RemotePCDiagnostics.Commands.BenchmarkCommands(
            sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.BenchmarkService>(), sp.GetService<RemotePCDiagnostics.UI.BenchmarkUploader>()));
        services.AddSingleton<RemotePCDiagnostics.Commands.IWorkflowCommands>(sp => new RemotePCDiagnostics.Commands.WorkflowCommands(
            sp.GetRequiredService<RemotePCDiagnostics.Core.Workflow.WorkflowService>(), sp.GetRequiredService<ChecksScreenState>(),
            sp.GetRequiredService<DiagnosticsService>(), sp.GetRequiredService<ResultStore>(),
            sp.GetService<RemotePCDiagnostics.Core.Benchmarks.BenchmarkService>(), sp.GetRequiredService<RemotePCDiagnostics.UI.AppServices>(),
            sp.GetRequiredService<ISessionContext>(), sp.GetService<UndoService>()));
        services.AddSingleton<RemotePCDiagnostics.Commands.IAuditCommands>(sp => new RemotePCDiagnostics.Commands.AuditCommands(
            sp.GetRequiredService<DiagnosticsService>(), sp.GetRequiredService<ResultStore>(), sp.GetService<RemotePCDiagnostics.Core.Changes.IChangeJournal>(),
            sp.GetService<UndoService>(), sp.GetRequiredService<ISessionContext>()));
        services.AddSingleton<RemotePCDiagnostics.Commands.IPcInfoCommands>(sp => new RemotePCDiagnostics.Commands.PcInfoCommands(
            sp.GetRequiredService<DiagnosticsService>(), sp.GetRequiredService<RemotePCDiagnostics.Core.History.IHistoryStore>(),
            sp.GetRequiredService<RemotePCDiagnostics.UI.AppServices>(), sp.GetRequiredService<ISessionContext>(),
            sp.GetService<RemotePCDiagnostics.Agent.Core.AgentModeMonitor>()));
        services.TryAddSingleton<RemotePCDiagnostics.Commands.IDiagnosticsQueryCommands>(sp =>
            simulate is not null || platform.Kind == RemotePCDiagnostics.Core.Platform.PlatformKind.Windows
                ? new RemotePCDiagnostics.Commands.WindowsDiagnosticsQueryCommands(
                    sp.GetRequiredService<SystemCommandRunner>(),
                    sp.GetService<RemotePCDiagnostics.Core.Drivers.VendorDriverUpdates>(),
                    vendorInstalls: sp.GetService<RemotePCDiagnostics.Core.Drivers.VendorDriverInstallLog>())
                : platform.Kind == RemotePCDiagnostics.Core.Platform.PlatformKind.Linux
                    ? new RemotePCDiagnostics.Commands.LinuxDiagnosticsQueryCommands(sp.GetRequiredService<SystemCommandRunner>())
                    : new RemotePCDiagnostics.Commands.UnsupportedDiagnosticsQueryCommands(platform.Kind));
        services.AddSingleton<RemotePCDiagnostics.Commands.IStressCommands>(sp => new RemotePCDiagnostics.Commands.StressCommands(
            sp.GetRequiredService<DiagnosticsService>(), sp.GetRequiredService<ResultStore>(), sp.GetRequiredService<ChecksScreenState>(),
            () => PageBusyReason(sp, RemotePCDiagnostics.Core.Workflow.RunKind.Stress)));
        services.AddSingleton<RemotePCDiagnostics.Commands.IFixCommands>(sp => new RemotePCDiagnostics.Commands.FixCommands(
            sp.GetRequiredService<DiagnosticsService>(), sp.GetRequiredService<ResultStore>(), sp.GetRequiredService<ChecksScreenState>(),
            sp.GetService<RemediationService>(),
            report =>
            {
                var app = sp.GetRequiredService<RemotePCDiagnostics.UI.AppServices>();
                return FixAccess.WithoutAgentHints(FixAccess.Offerable(report, app.AgentFixes), app.NoAgent);
            },
            sp.GetService<MemorySuggestionService>(), sp.GetService<ServiceActionService>()));
        services.TryAddSingleton(sp =>
        {
            var elevationBridge = sp.GetService<IElevationContext>() as IElevatedCommandBridge;
            return new AppKeepAwakeService(
                bridge: () => elevationBridge,
                log: options.Log,
                startBackgroundPoll: simulate is null);
        });
        // The optional host services pages may use (instead of injecting IServiceProvider).
        services.AddSingleton(sp => new RemotePCDiagnostics.UI.AppServices(sp.GetService<RemediationService>(), sp.GetService<ServiceActionService>(),
            sp.GetService<MemorySuggestionService>(), sp.GetService<ICopilotHandoff>(),
            sp.GetService<RemotePCDiagnostics.Core.Preferences.PreferencesService>(), sp.GetService<RemotePCDiagnostics.Core.Workflow.WorkflowService>(),
            sp.GetService<PluginRegistrar>(), sp.GetService<IModuleUiFrames>(),
            new SupportDiagnostics(sp.GetRequiredService<IProcessLauncher>(), sp.GetService<SystemCommandRunner>()),
            sp.GetService<RemotePCDiagnostics.Core.Workflow.PhysicalBenchQaService>(),
            sp.GetService<RemotePCDiagnostics.Core.Workflow.BenchQaRunner>(),
            sp.GetService<RemotePCDiagnostics.Core.Workflow.ShopRelayClient>(),
            sp.GetService<ISessionRelauncher>(),
            sp.GetService<RemoteSessionHealth>(),
            sp.GetService<IElevationContext>(),
            sp.GetService<IFullscreenService>(),
            sp.GetService<IAppUpdateService>(),
            sp.GetService<SystemCommandRunner>(),
            sp.GetService<TestSettingsService>(),
            sp.GetService<IBiosUpdateService>(),
            sp.GetService<RemotePCDiagnostics.Agent.Core.AgentModeMonitor>(),
            sp.GetService<RemotePCDiagnostics.Core.Input.IPhysicalInputMonitor>(),
            sp.GetService<RemotePCDiagnostics.Core.Input.PointerTestService>(),
            sp.GetService<RemotePCDiagnostics.Core.Display.IScreenControl>(),
            SensorTest: sp.GetService<RemotePCDiagnostics.Core.DeviceSensors.DeviceSensorTestService>(),
            Machine: sp.GetService<RemotePCDiagnostics.Core.Platform.IMachineEnvironment>(),
            Benchmarks: sp.GetService<RemotePCDiagnostics.Core.Benchmarks.BenchmarkService>(),
            KeepAwake: sp.GetService<AppKeepAwakeService>(),
            SaveDialog: sp.GetService<IFileSaveDialog>(),
            Plans: sp.GetService<RemotePCDiagnostics.Core.Plans.PlanEntitlements>()));
        // --simulate: every hardware read and fix answers from a simulated PC; RPCD_REPLAY/RPCD_LOG are ignored.
        // RPCD_REPLAY (Debug builds): the checks read a recording instead of this PC. RPCD_LOG: they also record what they read.
        if (simulate is not null)
            options.Log(RemotePCDiagnostics.Core.Simulation.SimulationSetup.Apply(services, simulate));
        else if (RemotePCDiagnostics.Core.Recording.RecordReplaySwitches.Apply(services, options.AllowReplay, options.AppVersion) is { } switched)
            options.Log(switched);
        return services;
    }

    /// <summary>Discovers, verifies and registers module plugins. Never throws: a broken modules folder leaves only the built-ins.</summary>
    /// <summary>
    /// Debug builds only: <c>RPCD_PLAN=free|home|bench|shop|pro|msp</c> puts the app on that plan, to try each plan's pages without a
    /// license. Release builds ignore it, so it can't unlock anything for a customer.
    /// </summary>
    private static RemotePCDiagnostics.Core.Plans.PlanTier? PlanOverride()
    {
#if DEBUG
        return RemotePCDiagnostics.Core.Plans.PlanTiers.Parse(Environment.GetEnvironmentVariable("RPCD_PLAN"));
#else
        return null;
#endif
    }

    public static ModuleLoader LoadModulePlugins(IServiceCollection services, PluginRegistrar plugins,
        Action<int, RemotePCDiagnostics.Core.Logging.LogLevel, string> logEvent, Microsoft.Extensions.Logging.ILoggerFactory loggers,
        IRpcdPlatform platform, ModuleLoaderOptions? options = null)
    {
        var log = For<ModuleLoader>(loggers);
        // Host queries: what a module in user mode asks the app for. The answers come from the app's own services, so they bind when the
        // container builds the diagnostics service (HostQueryBackendSlot.Bind). The Agent's connection binds then too: it runs the modules
        // that need administrator.
        var backend = new HostQueryBackendSlot();
        var launcher = platform.CreateModuleHostLauncher(() => backend.Agent, loggers);
        services.AddSingleton(backend);
        var hostQueries = new HostQueryServer(() => backend.Value, For<HostQueryServer>(loggers));
        var loader = new ModuleLoader(options ?? new ModuleLoaderOptions { HostVersion = HostVersion() }, plugins, log,
            um => PerDeviceModuleProxy.For(new UserModeModuleProxy(um, launcher, For<UserModeModuleProxy>(loggers), hostQueries)));
        var before = plugins.Records.Count;
        try { loader.LoadBundled(services); }
        catch (Exception ex) { log.Error($"Modules: loading the built-in module DLLs failed: {ex.GetType().Name}: {ex.Message}"); }
        try { loader.LoadAll(services); }
        catch (Exception ex) { log.Error($"Modules: loading plugins failed: {ex.GetType().Name}: {ex.Message}"); }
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

    /// <summary>What disables Run on the Checks or Stress tests page now (<see cref="RemotePCDiagnostics.Core.Workflow.RunGate"/>), for the portal's start requests.</summary>
    private static string? PageBusyReason(IServiceProvider sp, RemotePCDiagnostics.Core.Workflow.RunKind kind)
    {
        var app = sp.GetRequiredService<RemotePCDiagnostics.UI.AppServices>();
        return RemotePCDiagnostics.Core.Workflow.RunGate.BusyReason(kind, sp.GetRequiredService<ChecksScreenState>(), sp.GetRequiredService<DiagnosticsService>(),
            app.BenchQa, app.Workflow, app.Benchmarks);
    }

    /// <summary>A logger whose category is the type's full name (shown as its short name on each line).</summary>
    public static ILogger For<T>(Microsoft.Extensions.Logging.ILoggerFactory loggers) => loggers.CreateLogger(typeof(T).FullName ?? typeof(T).Name);

    /// <summary>The app's version as a <see cref="Version"/> (for a plugin's minHost check).</summary>
    public static Version HostVersion() => Version.TryParse(AppBuildInfo.Release, out var v) ? v : new Version(0, 0);
}
