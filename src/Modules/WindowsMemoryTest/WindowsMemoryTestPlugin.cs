using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Modules.WindowsMemoryTest;

/// <summary>Windows Memory Diagnostic (pre-boot full-RAM test) as its own Windows-only on-demand test on the Stress tests page.</summary>
public sealed class WindowsMemoryTestPlugin : IModulePlugin
{
    public void Register(IServiceCollection services, IPluginContext context) =>
        services.AddModule(context, sp =>
        {
            var isWindowsOrSim = OperatingSystem.IsWindows() || RemotePCDiagnostics.Core.Simulation.SimulationMode.IsOn;
            var windowsDiag = sp.GetService<IWindowsMemoryDiagnosticLauncher>()
                ?? (isWindowsOrSim ? new MdschedLauncher(sp.LoggerFor<MdschedLauncher>()) : null);
            return new WindowsMemoryTestModule(
                offline: isWindowsOrSim ? Offline(sp) : null,
                windowsDiagnostic: windowsDiag,
                log: sp.LoggerFor<WindowsMemoryTestModule>(),
                present: RemotePCDiagnostics.Core.Simulation.SimulationMode.IsOn || (OperatingSystem.IsWindows() && BootMemoryTestFiles.Exist()));
        }, ModuleIds.WindowsMemoryTest, typeof(WindowsMemoryTestPage));

    private static OfflineMemoryDiagnostic? Offline(IServiceProvider sp)
    {
        if (sp.GetService<SystemCommandRunner>() is not { } commands) return null;
        var source = sp.GetService<IMemoryDiagnosticSource>() ?? new AgentMemoryDiagnosticSource(commands);
        return new OfflineMemoryDiagnostic(source, new WindowsEventLog(commands), () => sp.GetService<RemediationService>(), sp.LoggerFor<OfflineMemoryDiagnostic>());
    }
}
