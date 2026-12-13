using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Modules.MemoryTest;

/// <summary>Live RAM stress test (RemotePCDiagnostics.MemTest.exe next to the app's exe), with its own page.</summary>
public sealed class MemoryTestPlugin : IModulePlugin
{
    public void Register(IServiceCollection services, IPluginContext context) =>
        services.AddModule(context, sp =>
            new MemoryTestModule(new SystemMemoryInfo(),
                sp.GetService<IMemTestHelperLauncher>() ?? new ProcessMemTestHelperLauncher(log: sp.LoggerFor<ProcessMemTestHelperLauncher>()),
                sp.GetRequiredService<ISensorProvider>(), windowsDiagnostic: null, sp.LoggerFor<MemoryTestModule>(),
                offline: null),
            ModuleIds.MemoryTest, typeof(MemoryTestPage));
}
