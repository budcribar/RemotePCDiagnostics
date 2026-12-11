using RemotePCDiagnostics.Core.Cooling;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Modules.CpuStress;

/// <summary>CPU stress test, with its own page. On demand only: not auto-run and not in Run All; runs when Start is pressed on its page.</summary>
public sealed class CpuStressPlugin : IModulePlugin
{
    public void Register(IServiceCollection services, IPluginContext context) =>
        services.AddModule(context, sp => new CpuStressModule(sp.GetRequiredService<ISensorProvider>(), sp.LoggerFor<CpuStressModule>(), workload: sp.GetService<ICpuWorkload>(), ecFan: sp.GetRequiredService<IEcFanSource>(), cpuLoad: sp.GetService<ICpuLoadSource>()),
            ModuleIds.CpuStress, typeof(CpuStressPage));
}

