using Microsoft.Extensions.DependencyInjection;
using PeakSWC.RemoteWebView;

namespace RemotePCDiagnostics.Commands;

/// <summary>
/// The typed app messages this app answers, mapped on a host's web view (WPF BlazorWebView, Photino window). Each host calls
/// <see cref="MapRpcdCommands"/> once, before the remote session starts, so a message never arrives before its handler.
/// </summary>
public static class RpcdAppMessages
{
    public static void MapRpcdCommands(this AppMessageHandlers handlers, IServiceProvider services)
    {
        handlers.MapChecksCommands(services.GetRequiredService<IChecksCommands>());
        handlers.MapFixCommands(services.GetRequiredService<IFixCommands>());
        handlers.MapStressCommands(services.GetRequiredService<IStressCommands>());
        handlers.MapWorkflowCommands(services.GetRequiredService<IWorkflowCommands>());
        handlers.MapBenchmarkCommands(services.GetRequiredService<IBenchmarkCommands>());
        handlers.MapAuditCommands(services.GetRequiredService<IAuditCommands>());
        handlers.MapPcInfoCommands(services.GetRequiredService<IPcInfoCommands>());
        if (services.GetService<IDiagnosticsQueryCommands>() is { } queries)
            handlers.MapDiagnosticsQueryCommands(queries);
    }
}
