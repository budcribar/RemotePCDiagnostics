using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Localization;
using RemotePCDiagnostics.Core.Office;

namespace RemotePCDiagnostics.Modules.OfficeAddins;

/// <summary>
/// Why Outlook or another Office app opens slowly: each COM add-in with the load times Office recorded for it (a slow one can be turned off
/// for this account, and back on with Undo), the size of Outlook's data files, and the offline settings that make them grow. Classic
/// Office 16 apps only: the new Outlook has no COM add-ins and no data files. Reads the registry and file sizes as the signed-in user; no
/// mail, account names or addresses are read.
/// </summary>
public sealed class OfficeAddinsModule(IRegistrySource registry, IOutlookDataFileSource files, TimeProvider? clock = null, ILogger? log = null) : AreaModuleBase(log)
{
    public const string ModuleName = ModuleSlugs.OfficeAddins;
    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.OfficeAddins;
    public override string DisplayName => CoreText.ModuleName(Name, "Outlook & Office add-ins");
    protected override string FailedMessage => CoreText.L("Failure.OfficeAddins");

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress.ReportStep(1, 2, CoreText.L("Progress.OfficeAddins.Addins"));
        var reading = await Core.Office.OfficeAddins.ReadAsync(registry, ct).ConfigureAwait(false);
        if (reading.Error is { } error) LogWarn($"{Name}: registry unreadable: {error}");
        else Log($"{Name}: {reading.Apps.Count} Office apps, {reading.Addins.Count} add-ins, {reading.Addins.Count(a => a.IsSlow)} slow");

        var data = new OutlookDataFiles([]);
        if (reading.Apps.Contains(Core.Office.OfficeAddins.Outlook))
        {
            progress.ReportStep(2, 2, CoreText.L("Progress.OfficeAddins.Files"));
            data = await Task.Run(() => files.Read(ct), ct).ConfigureAwait(false);
            if (data.Error is { } e) LogWarn($"{Name}: Outlook data files not fully listed: {e}");
        }
        return OfficeAddinReport.Build(reading, data, (clock ?? TimeProvider.System).GetUtcNow());
    }
}
