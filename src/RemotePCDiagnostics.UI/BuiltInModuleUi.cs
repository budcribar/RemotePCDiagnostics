using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.UI.Pages;
using RemotePCDiagnostics.UI.Shared;

namespace RemotePCDiagnostics.UI;

/// <summary>The details UI of each built-in module whose options/chart sit above the generic AreaPage report.</summary>
public static class BuiltInModuleUi
{
    public static IReadOnlyDictionary<Guid, Type> Components { get; } = new Dictionary<Guid, Type>
    {
        [ModuleIds.DriveSelfTest] = typeof(DriveSelfTestDetails),
        [ModuleIds.GpuMemory] = typeof(GpuMemoryDetails),
        [ModuleIds.VideoPlayback] = typeof(VideoPlaybackDetails),
    };

    /// <summary>Hosting metadata for built-in UI components that sit above <see cref="AreaPage"/> rather than replacing it.</summary>
    public static ModuleHosting AboveReportHosting { get; } = new()
    {
        HasUi = true,
        DetailsReplaceReport = false,
    };

    public static void Register(ModuleCatalog catalog)
    {
        foreach (var (id, type) in Components) catalog.SetDetailsComponent(id, type);
    }
}
