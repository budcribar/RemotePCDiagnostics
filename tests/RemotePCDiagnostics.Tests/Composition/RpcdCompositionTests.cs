using System.Reflection;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Composition;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Platform;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Recording;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Simulation;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Tests.Replay;

namespace RemotePCDiagnostics.Tests.Composition;

/// <summary>
/// Builds the app's platform-neutral container (<see cref="RpcdComposition.AddRpcdApp"/>) on Linux with a stand-in platform that registers
/// only <see cref="RpcdPlatformContract.Required"/>. If a neutral service starts needing a Windows class that isn't in the contract,
/// this fails here instead of on the first Linux or Mac host. (The real Windows container is HostServicesTests, on Windows.)
/// </summary>
[Collection(nameof(Simulation.HardwareCallScannerTests))] // SimulationMode is process-wide
public class RpcdCompositionTests
{
    private static readonly string EmptyFolder = Directory.CreateTempSubdirectory("rpcd-composition-").FullName;

    private static (ServiceProvider Provider, IServiceCollection Services, ContractOnlyPlatform Platform) Build(SessionContext session, IReadOnlyList<string>? commandLine = null)
    {
        var platform = new ContractOnlyPlatform();
        var services = new ServiceCollection().AddRpcdApp(new RpcdAppOptions
        {
            Session = session,
            Log = _ => { },
            LogEvent = (_, _, _) => { },
            ModulesFolder = EmptyFolder,
            BundledModulesFolder = EmptyFolder,
            CommandLine = commandLine ?? [],
        }, platform);
        return (services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true }), services, platform);
    }

    private static SessionContext Session(SessionMode mode) => mode == SessionMode.Remote
        ? new SessionContext(SessionMode.Remote, new Uri("https://relay.invalid"))
        : new SessionContext(SessionMode.Local);

    [Theory]
    [InlineData(SessionMode.Local)]
    [InlineData(SessionMode.Remote)]
    public void Every_app_service_resolves_with_only_the_platform_contract(SessionMode mode)
    {
        var (provider, services, platform) = Build(Session(mode));
        using (provider)
        {
            Assert.Equal(RpcdPlatformContract.Required.Count, platform.Registered.Count);
            var appTypes = services
                .Select(d => d.ServiceType)
                .Where(t => !t.IsGenericTypeDefinition && t.Namespace?.StartsWith("RemotePCDiagnostics", StringComparison.Ordinal) == true)
                .Distinct()
                .ToList();
            var failures = new List<string>();
            foreach (var type in appTypes)
            {
                try
                {
                    if (!provider.GetServices(type).Any(s => s is not null)) failures.Add($"{type.FullName}: resolved nothing");
                }
                catch (Exception ex) { failures.Add($"{type.FullName}: {ex.GetType().Name}: {ex.Message}"); }
            }
            Assert.True(failures.Count == 0, "Services that failed to resolve:\n" + string.Join("\n", failures));
            // The pages' and checks' main services are there.
            Assert.NotNull(provider.GetRequiredService<DiagnosticsService>());
            Assert.NotNull(provider.GetRequiredService<RemotePCDiagnostics.UI.AppServices>());
            Assert.NotNull(provider.GetRequiredService<RemotePCDiagnostics.Core.Workflow.WorkflowService>());
            Assert.Same(platform, provider.GetRequiredService<IRpcdPlatform>());
            // Everything that changes the PC lets go of the reads kept from before the change.
            Assert.NotNull(provider.GetRequiredService<RemediationService>().ForgetCachedReads);
            Assert.NotNull(provider.GetRequiredService<ServiceActionService>().ForgetCachedReads);
            Assert.NotNull(provider.GetRequiredService<RemotePCDiagnostics.Core.Changes.UndoService>().ForgetCachedReads);
        }
    }

    [Fact]
    public void The_platform_registers_before_the_app_so_the_app_resolves_its_classes()
    {
        var (provider, _, _) = Build(Session(SessionMode.Local));
        using (provider)
        {
            var runner = provider.GetRequiredService<SystemCommandRunner>();
            // The app wraps the platform's launcher with its (off) recorder, so "Record the checks" can turn it on.
            var recording = Assert.IsType<RecordingProcessLauncher>(runner.Launcher);
            Assert.IsNotType<RecordingProcessLauncher>(recording.Inner);
            Assert.False(provider.GetRequiredService<ChecksRecording>().IsRecording);
            Assert.Equal(PlatformKind.Linux, provider.GetRequiredService<IRpcdPlatform>().Kind);
        }
    }

    [Fact]
    public void A_simulated_pc_shows_its_own_name_and_windows_version_never_the_hosts()
    {
        var state = Directory.CreateTempSubdirectory("rpcd-composition-sim-").FullName;
        var config = Environment.GetEnvironmentVariable(RemotePCDiagnostics.Agent.Core.AgentLayout.ConfigPathEnvVar);
        try
        {
            var recording = RecordingLibrary.All()["sample/sample-laptop"];
            var session = Session(SessionMode.Local);
            var (provider, _, _) = Build(session,
                [SimulationOptions.Switch, SimulationOptions.RecordingSwitch, recording, SimulationOptions.NameSwitch, "LAB-2 (simulated)", SimulationOptions.StateSwitch, state]);
            using (provider)
            {
                Assert.Equal("LAB-2 (simulated)", session.MachineName); // top bar, Dashboard, QA certificate, report and benchmark uploads
                Assert.Equal("LAB-2 (simulated)", provider.GetRequiredService<ISessionContext>().MachineName);
                var machine = provider.GetRequiredService<RemotePCDiagnostics.UI.AppServices>().Machine!;
                Assert.True(machine.Simulated);
                Assert.Equal("LAB-2 (simulated)", machine.ComputerName);
                var recorded = MachineRecording.Load(recording).Machine;
                Assert.Equal(SimulatedMachineEnvironment.OperatingSystemOf(recorded) ?? "Windows", machine.OperatingSystem);
                Assert.StartsWith("Microsoft Windows", machine.OperatingSystem, StringComparison.Ordinal);
                Assert.IsType<SimulatedProcessLauncher>(provider.GetRequiredService<SystemCommandRunner>().Launcher);
            }
        }
        finally
        {
            SimulationMode.ResetForTests();
            Environment.SetEnvironmentVariable(RemotePCDiagnostics.Agent.Core.AgentLayout.ConfigPathEnvVar, config);
            Directory.Delete(state, recursive: true);
        }
    }

    [Theory]
    [InlineData("10.0.26100", "26100", "Microsoft Windows 10.0.26100")]
    [InlineData("10.0", "22631", "Microsoft Windows 10.0.22631")]
    [InlineData("", "19045", "Microsoft Windows (build 19045)")]
    [InlineData("", "", null)]
    public void The_simulated_windows_version_comes_from_the_recording(string version, string build, string? expected) =>
        Assert.Equal(expected, SimulatedMachineEnvironment.OperatingSystemOf(new RecordedMachine { WindowsVersion = version, WindowsBuild = build }));

    /// <summary>A Linux "platform" that registers each contract type with a stand-in answering defaults, and nothing else.</summary>
    private sealed class ContractOnlyPlatform : IRpcdPlatform
    {
        public List<Type> Registered { get; } = [];

        public PlatformKind Kind => PlatformKind.Linux;

        public void AddPlatformServices(IServiceCollection services, RpcdPlatformContext context)
        {
            foreach (var type in RpcdPlatformContract.Required)
            {
                Registered.Add(type);
                if (type == typeof(RemotePCDiagnostics.Core.Audio.AudioFixService))
                    services.AddSingleton(_ => new RemotePCDiagnostics.Core.Audio.AudioFixService(null, null));
                else
                    services.AddSingleton(type, _ => StandIn.Create(type));
            }
        }

        public IModuleHostLauncher CreateModuleHostLauncher(Func<IElevatedCommandBridge?> agent, Microsoft.Extensions.Logging.ILoggerFactory loggers) =>
            (IModuleHostLauncher)StandIn.Create(typeof(IModuleHostLauncher));

        public void ExitForUpdate() { }
    }

    /// <summary>Implements any interface: completed tasks, empty sequences, false, zero and null.</summary>
    public class StandIn : DispatchProxy
    {
        private static readonly MethodInfo CreateMethod = typeof(DispatchProxy).GetMethods()
            .Single(m => m.Name == nameof(DispatchProxy.Create) && m.IsGenericMethodDefinition && m.GetGenericArguments().Length == 2);

        public static object Create(Type interfaceType) => CreateMethod.MakeGenericMethod(interfaceType, typeof(StandIn)).Invoke(null, null)!;

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => targetMethod is null ? null : DefaultOf(targetMethod.ReturnType);

        private static object? DefaultOf(Type type)
        {
            if (type == typeof(void)) return null;
            if (type == typeof(Task)) return Task.CompletedTask;
            if (type == typeof(ValueTask)) return ValueTask.CompletedTask;
            if (type == typeof(string)) return "";
            if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(Task<>))
                return typeof(Task).GetMethod(nameof(Task.FromResult))!.MakeGenericMethod(type.GetGenericArguments()[0])
                    .Invoke(null, [DefaultOf(type.GetGenericArguments()[0])]);
            if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(ValueTask<>))
                return Activator.CreateInstance(type, DefaultOf(type.GetGenericArguments()[0]));
            if (type.IsArray) return Array.CreateInstance(type.GetElementType()!, 0);
            if (type.IsInterface && type.IsGenericType && type.GetGenericArguments().Length == 1
                && typeof(System.Collections.IEnumerable).IsAssignableFrom(type))
            {
                var empty = Array.CreateInstance(type.GetGenericArguments()[0], 0);
                if (type.IsInstanceOfType(empty)) return empty;
            }
            return type.IsValueType ? Activator.CreateInstance(type) : null;
        }
    }
}
