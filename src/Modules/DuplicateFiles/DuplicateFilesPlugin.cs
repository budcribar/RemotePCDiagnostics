using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Modules.DuplicateFiles;

/// <summary>Duplicate file finder.</summary>
public sealed class DuplicateFilesPlugin : IModulePlugin
{
    // A simulated PC registers a stand-in under the check's name (SimulationSetup): it never scans this computer's disk.
    public void Register(IServiceCollection services, IPluginContext context) =>
        services.AddModule(context, sp => sp.GetKeyedService<IDiagnosticModule>(DuplicateFilesModule.ModuleName) ?? sp.GetService<DuplicateFilesModule>() ?? new DuplicateFilesModule(sp.GetService<ILogger>()));
}
