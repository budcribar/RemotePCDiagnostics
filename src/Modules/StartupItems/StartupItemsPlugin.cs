using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Startup;

namespace RemotePCDiagnostics.Modules.StartupItems;

/// <summary>Startup apps &amp; bloatware.</summary>
public sealed class StartupItemsPlugin : IModulePlugin
{
    public void Register(IServiceCollection services, IPluginContext context) =>
        services.AddModule(context, sp => new StartupItemsModule(sp.GetRequiredService<IRegistrySource>(), sp.GetRequiredService<IWmiSource>(),
            sp.GetService<IStartupFilesSource>() ?? new WindowsStartupFilesSource(context.Log), context.Log));
}
