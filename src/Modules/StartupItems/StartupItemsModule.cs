using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Localization;
using RemotePCDiagnostics.Core.Startup;

namespace RemotePCDiagnostics.Modules.StartupItems;

/// <summary>
/// Startup apps &amp; bloatware: everything that starts by itself (Run and RunOnce keys, Startup folders, Store apps, scheduled tasks and
/// added services), whether it's on, who made it and what it costs in memory, with preinstalled trials and PC makers' extras flagged. The
/// registry and the Startup folders are read in the app; tasks, services and processes come from the Agent. Nothing is changed.
/// </summary>
public sealed class StartupItemsModule(IRegistrySource registry, IWmiSource wmi, IStartupFilesSource files, ILogger? log = null) : AreaModuleBase(log)
{
    public override string Name => ModuleSlugs.StartupItems;
    public override Guid Id => ModuleIds.StartupItems;
    public override string DisplayName => CoreText.ModuleName(Name, "Startup apps & bloatware");
    protected override string FailedMessage => CoreText.L("Failure.StartupItems");

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        var readings = await new StartupReader(registry, wmi, files).ReadAsync(progress, ct).ConfigureAwait(false);
        foreach (var part in readings.Unreadable) LogWarn($"{Name}: couldn't read {part}");
        if (readings.TasksError is { } err) LogWarn($"{Name}: scheduled tasks unreadable: {err}");
        return StartupAnalysis.Build(readings);
    }
}
