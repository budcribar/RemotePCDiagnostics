using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Office;

namespace RemotePCDiagnostics.Modules.OfficeAddins;

/// <summary>Slow COM add-ins in Outlook, Word, Excel and PowerPoint, Outlook's data file sizes and its offline settings.</summary>
public sealed class OfficeAddinsPlugin : IModulePlugin
{
    public void Register(IServiceCollection services, IPluginContext context) =>
        services.AddModule(context, sp => new OfficeAddinsModule(
            sp.GetRequiredService<IRegistrySource>(),
            sp.GetService<IOutlookDataFileSource>() ?? new LocalOutlookDataFileSource(),
            log: sp.LoggerFor<OfficeAddinsModule>()),
            ModuleIds.OfficeAddins);
}
