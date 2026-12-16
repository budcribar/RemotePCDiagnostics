using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Modules.SecurityAudit;

/// <summary>
/// Security audit (bundled HardeningKitty, read-only): one of the checks, with its own details. Needs administrator, so it runs in the Agent (the elevated
/// helper, or the agent service); the app never runs as administrator and never asks for it. With neither running it isn't offered.
/// </summary>
public sealed class SecurityAuditPlugin : IModulePlugin
{
    public void Register(IServiceCollection services, IPluginContext context) =>
        services.AddModule(context, sp =>
        {
            var elevation = sp.GetService<IElevationContext>();
            return new SecurityAuditModule(new SecurityAuditOptions
            {
                Log = context.Log,
                ElevatedBridge = sp.GetService<IElevatedCommandBridge>(),
                AgentReady = elevation is null ? null : () => elevation.AgentReady,
                Essentials = sp.GetService<ResultStore>() is { } results ? () => results.Get(ModuleSlugs.SecurityEssentials) : null,
            }, sp.GetService<RemotePCDiagnostics.Core.Osquery.IProcessLauncher>());
        }, RemotePCDiagnostics.Core.ModuleIds.SecurityAudit, typeof(SecurityAuditPage));
}
