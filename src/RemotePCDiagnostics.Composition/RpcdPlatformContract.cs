namespace RemotePCDiagnostics.Composition;

/// <summary>
/// The services <see cref="RpcdComposition.AddRpcdApp"/> resolves from the platform (<see cref="IRpcdPlatform"/>): every platform
/// registers each of these, with its own class or a stand-in that answers "not on this OS". A platform may register more (sensors, audio,
/// display, the BIOS updates...): the pages and modules that use them take them as optional.
/// </summary>
public static class RpcdPlatformContract
{
    public static IReadOnlyList<Type> Required { get; } =
    [
        // The Agent link (elevated helper or agent service) and what goes through it.
        typeof(RemotePCDiagnostics.Core.Session.IElevatedCommandBridge),
        typeof(RemotePCDiagnostics.Core.Session.IElevationContext),
        typeof(RemotePCDiagnostics.Core.Session.IAdminSettingsBackend),
        typeof(RemotePCDiagnostics.Core.Session.IMachineTweaks),
        // Processes, the computer's identity, the browser benchmark.
        typeof(RemotePCDiagnostics.Core.Osquery.IProcessLauncher),
        typeof(RemotePCDiagnostics.Core.Platform.IMachineEnvironment),
        typeof(RemotePCDiagnostics.Core.Benchmarks.ISpeedometerRunner),
        // Readers the neutral services wrap.
        typeof(RemotePCDiagnostics.Core.Areas.IServiceSource),
        typeof(RemotePCDiagnostics.Core.Areas.IWindowsRetrimEvents),
        // Fixes and undo.
        typeof(RemotePCDiagnostics.Core.Optimizations.IMemorySystem),
        typeof(RemotePCDiagnostics.Core.Areas.IServiceControlBackend),
        typeof(RemotePCDiagnostics.Core.Areas.ISystemSettings),
        typeof(RemotePCDiagnostics.Core.Areas.IUserEnvironmentStore),
        typeof(RemotePCDiagnostics.Core.Audio.ICapturePrivacyStore),
        typeof(RemotePCDiagnostics.Core.Audio.AudioFixService),
        // Benchmarks and the service workflow.
        typeof(RemotePCDiagnostics.Core.Benchmarks.IBenchmarkProbes),
        typeof(RemotePCDiagnostics.Core.Benchmarks.IDeveloperEnvironmentProbe),
        typeof(RemotePCDiagnostics.Core.Benchmarks.IDeveloperSampleStore),
        typeof(RemotePCDiagnostics.Core.Workflow.IWorkflowSystem),
        // The History page.
        typeof(RemotePCDiagnostics.Core.History.IHistoryStore),
    ];
}
