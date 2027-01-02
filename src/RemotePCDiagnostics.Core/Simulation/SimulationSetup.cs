using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Cooling;
using RemotePCDiagnostics.Core.Recording;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Core.Simulation;

/// <summary>How the app was asked to simulate a PC: from <c>--simulate</c> on its command line (docs/simulation.md).</summary>
/// <param name="ComputerName">The simulated computer's name in Admin, such as "BUDSLAPTOP (simulated)".</param>
/// <param name="RecordingFolder">The recording of a real PC the checks read.</param>
/// <param name="StateFolder">The simulated copy's own folder: the changes fixes made, the Agent's state files.</param>
/// <param name="FixEffectFiles">fix-effects.json files, in order; missing files are skipped.</param>
public sealed record SimulationOptions(string ComputerName, string RecordingFolder, string StateFolder, IReadOnlyList<string> FixEffectFiles)
{
    public const string Switch = Agent.Core.AgentSimulation.SimulateSwitch;
    public const string NameSwitch = Agent.Core.AgentSimulation.NameSwitch;
    public const string RecordingSwitch = Agent.Core.AgentSimulation.RecordingSwitch;
    public const string StateSwitch = Agent.Core.AgentSimulation.StateSwitch;
    public const string FixEffectsFile = "fix-effects.json";

    /// <summary>
    /// Reads <c>--simulate --simulate-recording &lt;folder&gt; [--simulate-name &lt;name&gt;] [--simulate-state &lt;folder&gt;]</c>.
    /// Null when <c>--simulate</c> isn't there. Throws when it is there but the recording is missing, so the app never starts as a real PC
    /// by mistake when a simulation was asked for.
    /// </summary>
    public static SimulationOptions? FromArgs(IReadOnlyList<string> args)
    {
        if (!args.Contains(Switch, StringComparer.OrdinalIgnoreCase)) return null;
        var recording = Value(args, RecordingSwitch)
            ?? throw new ArgumentException($"{Switch} needs {RecordingSwitch} <recording folder>.");
        if (!MachineRecording.IsRecording(recording))
            throw new ArgumentException($"{RecordingSwitch}: {recording} is not a recording folder (no {MachineRecording.CallsFile}).");
        var name = Value(args, NameSwitch) is { Length: > 0 } n ? n : $"{Environment.MachineName} (simulated)";
        var state = Value(args, StateSwitch) ?? DefaultStateFolder(name);
        return new SimulationOptions(name, Path.GetFullPath(recording), Path.GetFullPath(state),
            [Path.Combine(recording, FixEffectsFile), Path.Combine(state, FixEffectsFile)]);
    }

    /// <summary>%LOCALAPPDATA%\RemotePCDiagnostics\Simulated\&lt;name&gt; (the same folder the simulated Agent uses).</summary>
    public static string DefaultStateFolder(string computerName) => Agent.Core.AgentSimulation.DefaultState(computerName);

    private static string? Value(IReadOnlyList<string> args, string name)
    {
        for (var i = 0; i < args.Count - 1; i++)
            if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase)) return args[i + 1];
        return null;
    }
}

/// <summary>Puts the simulated PC behind every seam the app's services use (after the app's own registrations).</summary>
public static class SimulationSetup
{
    /// <summary>
    /// Turns <see cref="SimulationMode"/> on and replaces: what the checks read (the recording, with the fixes' changes on top), the commands
    /// fixes run (<see cref="SimulatedProcessLauncher"/>), the Agent (<see cref="SimulatedAgentBridge"/>), and the stress loads (no real work).
    /// Returns what to tell the log.
    /// </summary>
    public static string Apply(IServiceCollection services, SimulationOptions options, Func<DateTimeOffset>? now = null)
    {
        SimulationMode.TurnOn(options.ComputerName);
        Directory.CreateDirectory(options.StateFolder);
        // The Agent's files the app reads (its status for the top bar, sessions) are the simulated PC's Agent's, never the real Agent's.
        Environment.SetEnvironmentVariable(Agent.Core.AgentLayout.ConfigPathEnvVar, Agent.Core.AgentSimulation.ConfigPath(options.StateFolder));
        // Custom benign event rules live in the simulated PC's state folder, never the real user's %LOCALAPPDATA%.
        Environment.SetEnvironmentVariable(BenignEventCatalog.CustomFileEnvVar, Path.Combine(options.StateFolder, "benign-events.shop.json"));

        var recording = MachineRecording.Load(options.RecordingFolder);
        var replay = new RecordingReplay(recording);
        var state = new SimulationState(options.StateFolder);
        // The recorded PC's name placeholder reads as the simulated PC's name, then the fixes' changes go on top.
        replay.AnswerTransform = (key, call) => state.Transform(key, SimulatedPcName.Apply(call, options.ComputerName));
        var effects = FixEffectCatalog.Load([.. options.FixEffectFiles]);
        var gaps = new SimulationGaps();
        var launcher = new SimulatedProcessLauncher(effects, state, replay.Launcher, gaps, now);
        var bridge = new SimulatedAgentBridge(launcher, replay.Wmi, options.StateFolder);

        services.AddSingleton(options);
        services.AddSingleton(state);
        services.AddSingleton(effects);
        services.AddSingleton(gaps);
        RecordReplaySwitches.UseReplay(services, replay);
        // Every process the app starts goes to the simulated launcher (fixes, osquery, the security audit, toolchain probes).
        RecordReplaySwitches.Replace<Osquery.IProcessLauncher>(services, _ => launcher);
        RecordReplaySwitches.Replace<Benchmarks.ISpeedometerRunner>(services, _ => new SimulatedSpeedometerRunner());
        RecordReplaySwitches.Replace<Benchmarks.IAiTokensBenchmarkRunner>(services, _ => new SimulatedAiTokensRunner());
        RecordReplaySwitches.Replace<IFingerprintSensorSource>(services, _ => new SimulatedFingerprintSensorSource());
        RecordReplaySwitches.Replace<Input.IPhysicalInputMonitor>(services, _ => new Input.UnavailablePhysicalInputMonitor("Not simulated on this PC."));
        // The display test uses the app's own screen; Screen off and on says it can't run instead of turning this computer's screens off.
        RecordReplaySwitches.Replace<Display.IScreenControl>(services, _ => new Display.NullScreenControl());
        RecordReplaySwitches.Replace<ICopilotHandoff>(services, _ => new SimulatedCopilotHandoff());
        // Reports, the QA certificate and the top bar show the simulated PC, stamped Simulated.
        RecordReplaySwitches.Replace<Platform.IMachineEnvironment>(services, _ => new SimulatedMachineEnvironment(options.ComputerName,
            SimulatedMachineEnvironment.OperatingSystemOf(recording.Machine)));
        RecordReplaySwitches.Replace<IElevatedCommandBridge>(services, _ => bridge);
        RecordReplaySwitches.Replace<IElevationContext>(services, _ => new SimulatedElevation());
        RecordReplaySwitches.Replace<DataSources.IWmiSource>(services, _ => replay.Wmi);
        RecordReplaySwitches.Replace<ICpuWorkload>(services, _ => new SimulatedCpuWorkload());
        RecordReplaySwitches.Replace<IGpuDeviceFactory>(services, _ => new SimulatedGpuDeviceFactory());
        RecordReplaySwitches.Replace<ICoolingLoad>(services, _ => new SimulatedCoolingLoad());
        RecordReplaySwitches.Replace<IMemTestHelperLauncher>(services, _ => new SimulatedMemTestHelperLauncher());
        RecordReplaySwitches.Replace<IWindowsMemoryDiagnosticLauncher>(services, _ => new SimulatedMemoryDiagnosticLauncher(gaps));
        RecordReplaySwitches.Replace<IDiskTestFileSystem>(services, _ => new SimulatedDiskTestFileSystem());
        RecordReplaySwitches.Replace<Battery.IBatteryDrainLoad>(services, _ => new SimulatedBatteryDrainLoad());
        // Not simulated yet: these tests say there is nothing to test instead of using the real graphics chip or NPU.
        RecordReplaySwitches.Replace<GpuMemory.IGpuMemorySource>(services, _ => new GpuMemory.NoGpuMemorySource());
        RecordReplaySwitches.Replace<VideoPlayback.IVideoPlaybackSource>(services, _ => new VideoPlayback.NoVideoPlaybackSource());
        RecordReplaySwitches.Replace<Npu.INpuIo>(services, _ => new Npu.NullNpuIo());
        // Large files & folders replays the recorded PC's scan, and its deletes only take files off that list. A recording without a scan, and
        // Duplicate files, would read this computer's own disk: they say they aren't simulated (their plugins take these first).
        if (replay.HasLargeFileScan)
        {
            var largeFiles = new SimulatedLargeFiles(replay.LargeFiles, options.StateFolder);
            RecordReplaySwitches.Replace<Areas.ILargeFileScanSource>(services, _ => largeFiles);
            RecordReplaySwitches.Replace<Areas.ILargeFileStore>(services, _ => largeFiles);
        }
        else
            services.AddKeyedSingleton<IDiagnosticModule>(Areas.DiskSpaceModule.ModuleName, new NotSimulatedModule(
                Areas.DiskSpaceModule.ModuleName, ModuleIds.DiskSpace, "Large files & folders", NotSimulatedModule.FileScanReason));
        services.AddKeyedSingleton<IDiagnosticModule>(Areas.DuplicateFilesModule.ModuleName, new NotSimulatedModule(
            Areas.DuplicateFilesModule.ModuleName, ModuleIds.DuplicateFiles, "Duplicate files", NotSimulatedModule.FileScanReason));
        // History reads the simulated PC's own event log (the app writes its events there too), never the real Windows Event Log.
        RecordReplaySwitches.Replace<History.IHistoryStore>(services, _ => SimulatedEventLog.For(options.StateFolder));
        // Settings the fixes change in the signed-in user's registry: kept in the state folder instead.
        RecordReplaySwitches.Replace<Areas.IUserEnvironmentStore>(services, _ => new SimulatedUserEnvironmentStore(options.StateFolder));
        RecordReplaySwitches.Replace<Audio.ICapturePrivacyStore>(services, _ => new SimulatedCapturePrivacyStore(options.StateFolder));
        RecordReplaySwitches.Decorate<SystemCommandRunner>(services, (_, c) =>
            new SystemCommandRunner(launcher, c.Log, c.Timeout, bridge, () => false, nativeOps: null, scripted: true));

        return $"{SimulationOptions.Switch}: simulating \"{options.ComputerName}\" from the recording of {recording.Machine.ProductId} " +
               $"({recording.CapturedAt:yyyy-MM-dd HH:mm}); {state.Applied.Count} simulated change(s) kept in {options.StateFolder}; " +
               $"{effects.Effects.Count} fix effect(s).";
    }

    /// <summary>The simulated app has the Agent, but never administrator rights of its own.</summary>
    private sealed class SimulatedElevation : IElevationContext
    {
        public bool IsProcessElevated => false;
        public bool IsAdminHelperConnected => true;
        public bool CanStartHelper => false;
        public event Action? Changed { add { } remove { } }

        public Task<ElevationResult> EnableAdminModeAsync(CancellationToken ct = default) =>
            Task.FromResult(new ElevationResult(true, false, "Simulated PC: the simulated Agent is connected."));
    }

    /// <summary>Never probes running AI apps or launches browsers on the host PC while simulating.</summary>
    private sealed class SimulatedCopilotHandoff : ICopilotHandoff
    {
        public Task<bool> TrySendAsync(string prompt) => Task.FromResult(false);
        public IReadOnlyList<DetectedAiAssistant> DetectAvailable() => [];
    }
}
