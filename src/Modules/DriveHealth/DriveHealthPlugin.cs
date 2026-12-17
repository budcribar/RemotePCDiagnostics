using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Modules.DriveHealth;

/// <summary>Drive health (SMART, reliability counters, retrim). In user mode (the module host) the reads that need administrator
/// rights come from the app (<c>storage.drives</c>, <c>storage.retrims</c>).</summary>
public sealed class DriveHealthPlugin : IModulePlugin
{
    public void Register(IServiceCollection services, IPluginContext context) =>
        services.AddModule(context, sp =>
        {
            var host = sp.GetService<RemotePCDiagnostics.Core.Plugins.IHostQueries>();
            var retrims = host is not null ? new RemotePCDiagnostics.Core.Plugins.HostRetrimHistory(host)
                : sp.GetService<IRetrimHistory>() ?? new RetrimHistory(new RetrimLog(RetrimLog.DefaultPath()));
            IDriveSource drives = host is not null ? new HostDriveSource(host, DriveHealthModule.ModuleName, context.Log) : sp.GetRequiredService<IDriveSource>();
            return new DriveHealthModule(
                drives,
                retrims,
                historyStore: sp.GetService<IDriveHealthHistoryStore>(),
                log: context.Log,
                registry: sp.GetService<RemotePCDiagnostics.Core.DataSources.IRegistrySource>())
            {
                // Early drive wear is a tech-plan reading (Bench and up). Out of process, with no plan service, it is shown.
                ShowEarlyWear = () => sp.GetService<RemotePCDiagnostics.Core.Plans.PlanEntitlements>() is not { } plans
                    || plans.Has(RemotePCDiagnostics.Core.Plans.PlanFeature.DriveWear),
            };
        });
}

