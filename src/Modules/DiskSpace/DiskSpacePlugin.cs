using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Modules.DiskSpace;

/// <summary>Large-file and largest-folder finder.</summary>
public sealed class DiskSpacePlugin : IModulePlugin
{
    // A simulated PC registers a stand-in under the check's name (SimulationSetup): it never scans this computer's disk.
    public void Register(IServiceCollection services, IPluginContext context) =>
        services.AddModule(context, sp => sp.GetKeyedService<IDiagnosticModule>(DiskSpaceModule.ModuleName) ?? sp.GetService<DiskSpaceModule>() ?? new DiskSpaceModule(sp.GetService<ILogger>(), source: sp.GetService<ILargeFileScanSource>()));
}
