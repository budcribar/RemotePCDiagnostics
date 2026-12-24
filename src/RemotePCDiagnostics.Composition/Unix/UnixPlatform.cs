using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Platform;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Composition.Unix;

/// <summary>
/// The app's platform on Linux and macOS (shared non-Windows code is "Unix"). Stage 3 of the Linux plan: it hosts a simulated PC
/// (<c>--simulate</c>), whose classes SimulationSetup puts in afterwards; there are no Linux readers or fixes yet. What it registers itself:
/// the Agent-backed classes every platform shares (settings, tweaks, readers), and for the Windows-only seams the simulation doesn't
/// cover, classes that read nothing and answer "not available on this computer" (<see cref="UnixStandIns"/>).
/// </summary>
public sealed class UnixPlatform(UnixFolders folders, Action? exitForUpdate = null) : IRpcdPlatform
{
    /// <summary>Linux or macOS, for this process.</summary>
    public static PlatformKind CurrentKind => OperatingSystem.IsMacOS() ? PlatformKind.MacOS : PlatformKind.Linux;

    public PlatformKind Kind { get; } = CurrentKind;

    public UnixFolders Folders { get; } = folders;

    public IModuleHostLauncher CreateModuleHostLauncher(Func<IElevatedCommandBridge?> agent, Microsoft.Extensions.Logging.ILoggerFactory loggers) =>
        new UnixStandIns.NoModuleHost();

    public void ExitForUpdate() => exitForUpdate?.Invoke();

    public static string NotOnLinuxYet(string check) => $"{check} isn't available on Linux yet. This computer runs Linux; the check is Windows-only for now.";

    /// <summary>On a real Linux PC, Linux's version of each check (<see cref="Linux.Checks.LinuxChecks"/>). A simulated PC runs every check from its recording.</summary>
    public Func<IServiceProvider, IDiagnosticModule>? StandInFor(Guid moduleId, bool readsRecording) =>
        readsRecording || Kind != PlatformKind.Linux ? null : Linux.Checks.LinuxChecks.For(moduleId);

    public void AddPlatformServices(IServiceCollection services, RpcdPlatformContext context)
    {
        ILogger L<T>() => context.For<T>();
        services.AddSingleton(Folders);
        // A Linux PC: the root Agent service's socket (docs/linux.md), the same client as Windows' service pipe; the app never starts
        // a helper of its own. macOS has no Agent yet. A simulated PC replaces both with its own (SimulatedAgentBridge).
        services.AddSingleton<UnixStandIns.NoAgent>();
        if (Kind == PlatformKind.Linux)
        {
            services.AddSingleton<ElevationService>(sp => new ElevationService(
                sp.GetRequiredService<ISessionContext>(),
                L<ElevationService>(),
                canStartHelper: false,
                bridgeConnector: static async (endpoint, timeout, ct) =>
                    (await RemotePCDiagnostics.Agent.Grpc.Client.GrpcBridgeFactory.ConnectAndVerifyAsync(
                        endpoint,
                        new RemotePCDiagnostics.Agent.Grpc.Client.IpcChannelOptions { ConnectTimeout = timeout },
                        ct: ct).ConfigureAwait(false)).Bridge));
            services.AddSingleton<IElevationContext>(sp => sp.GetRequiredService<ElevationService>());
            services.AddSingleton<IElevatedCommandBridge>(sp => sp.GetRequiredService<ElevationService>());
            if (RemotePCDiagnostics.Agent.Grpc.Client.GrpcBridgeFactory.ResolveEndpoint() is { } agentGrpcEndpoint)
                services.AddSingleton<IAgentDomainReadSource>(_ => RemotePCDiagnostics.Agent.Grpc.Client.GrpcDomainReadSource.Create(agentGrpcEndpoint));
        }
        else
        {
            services.AddSingleton<IElevationContext>(sp => sp.GetRequiredService<UnixStandIns.NoAgent>());
            services.AddSingleton<IElevatedCommandBridge>(sp => sp.GetRequiredService<UnixStandIns.NoAgent>());
        }
        // Changes that need administrator rights go through the Agent on every platform.
        services.AddSingleton<IAdminSettingsBackend>(sp => new AgentAdminSettings(sp.GetRequiredService<IElevatedCommandBridge>()));
        services.AddSingleton<IMachineTweaks>(sp => new AgentMachineTweaks(sp.GetRequiredService<IElevatedCommandBridge>(), L<AgentMachineTweaks>()));
        // The checks' readers (WMI-shaped questions, which a simulated PC answers from its recording) and the Agent's WMI.
        services.AddSingleton<RemotePCDiagnostics.Core.DataSources.IWmiSource>(sp => new RemotePCDiagnostics.Core.DataSources.NotingWmiSource(
            new RemotePCDiagnostics.Core.DataSources.AgentWmiSource(sp.GetRequiredService<IElevatedCommandBridge>())));
        services.AddReaders();
        services.AddSingleton(_ => new RemotePCDiagnostics.Agent.Core.AgentModeMonitor(_ => RemotePCDiagnostics.Agent.Core.AgentModeSnapshot.LocalOnly, startLoop: false));
        services.AddSingleton<IProcessLauncher>(_ => new SystemProcessLauncher());
        services.AddSingleton<IMachineEnvironment>(_ => new LocalMachineEnvironment());
        services.AddSingleton<RemotePCDiagnostics.Core.Benchmarks.ISpeedometerRunner, UnixStandIns.NoSpeedometer>();
        services.AddSingleton<IWindowsRetrimEvents, UnixStandIns.NoRetrimEvents>();
        services.AddSingleton<RemotePCDiagnostics.Core.Optimizations.IMemorySystem, UnixStandIns.NoMemorySystem>();
        services.AddSingleton<IServiceControlBackend, UnixStandIns.NoServiceControl>();
        services.AddSingleton<ISystemSettings, UnixStandIns.NoSystemSettings>();
        services.AddSingleton<IUserEnvironmentStore, UnixStandIns.NoUserEnvironment>();
        services.AddSingleton<RemotePCDiagnostics.Core.Audio.ICapturePrivacyStore, UnixStandIns.NoCapturePrivacy>();
        // The Sound fixes: nothing to change here; a device-wide switch would go through the Agent.
        services.AddSingleton(sp => new RemotePCDiagnostics.Core.Audio.AudioFixService(null, sp.GetRequiredService<RemotePCDiagnostics.Core.Audio.ICapturePrivacyStore>(),
            (script, ct) => sp.GetRequiredService<SystemCommandRunner>().RunAgentScriptAsync(script, null, ct), L<RemotePCDiagnostics.Core.Audio.AudioFixService>()));
        services.AddSingleton<RemotePCDiagnostics.Core.Benchmarks.IBenchmarkProbes, UnixStandIns.NoBenchmarkProbes>();
        services.AddSingleton<RemotePCDiagnostics.Core.Benchmarks.IDeveloperEnvironmentProbe, UnixStandIns.NoDeveloperProbe>();
        services.AddSingleton<RemotePCDiagnostics.Core.Benchmarks.IDeveloperSampleStore, UnixStandIns.MemoryDeveloperSamples>();
        services.AddSingleton<RemotePCDiagnostics.Core.Workflow.IWorkflowSystem>(sp =>
        {
            var log = L<UnixWorkflowSystem>();
            return new UnixWorkflowSystem(Folders, context.Session, m => log.Info(m), bridge: sp.GetRequiredService<IElevatedCommandBridge>());
        });
        services.AddSingleton<RemotePCDiagnostics.Core.History.IHistoryStore>(_ => new RemotePCDiagnostics.Core.History.FileHistoryStore(
            Folders.State,
            additionalReadFolders: Kind == PlatformKind.Linux
                ? [Path.Combine(RemotePCDiagnostics.Agent.Core.AgentLayout.LinuxDataDirectory, "state")]
                : null));
        // What the modules take: sensors through the Agent only (a simulated PC's come from its recording), the interactive tests' devices.
        services.AddSingleton<RemotePCDiagnostics.Core.Sensors.IEcFanSource, RemotePCDiagnostics.Core.Sensors.NoEcFanSource>();
        services.AddSingleton<RemotePCDiagnostics.Core.Sensors.ISensorProvider>(sp => new RemotePCDiagnostics.Core.Sensors.LhmSensorProvider(
            sp.GetRequiredService<RemotePCDiagnostics.Core.Sensors.IEcFanSource>(), sp.GetService<IElevatedCommandBridge>(),
            L<RemotePCDiagnostics.Core.Sensors.LhmSensorProvider>(), isLocalProcessElevated: () => false, useLibreHardwareMonitor: false));
        services.AddSingleton<RemotePCDiagnostics.Core.Audio.IAudioIo, RemotePCDiagnostics.Core.Audio.NullAudioIo>();
        services.AddSingleton<RemotePCDiagnostics.Core.Webcam.IWebcamIo, RemotePCDiagnostics.Core.Webcam.NullWebcamIo>();
        services.AddSingleton<IWifiConnector, UnixStandIns.NoWifiConnector>();
        services.AddSingleton<IEthernetPortIo, UnixStandIns.NoEthernetPort>();
        services.AddSingleton<RemotePCDiagnostics.Core.Npu.INpuIo, RemotePCDiagnostics.Core.Npu.NullNpuIo>();
        // A real Linux PC: the checks read this computer through the Linux readers. A simulated PC reads its recording (WMI) instead.
        if (Kind == PlatformKind.Linux && !context.ReadsRecording)
            Linux.LinuxReaders.AddLinuxReaders(services);
    }
}
