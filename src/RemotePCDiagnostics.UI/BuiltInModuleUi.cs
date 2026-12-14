using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.UI.Pages;
using RemotePCDiagnostics.UI.Shared;

namespace RemotePCDiagnostics.UI;

/// <summary>A details view that stays on screen while its scan runs, so a fix dialog is not torn down mid-run.</summary>
public interface IMountedWhileScanRuns { }

/// <summary>The details UI of each built-in module whose options/chart sit above the generic AreaPage report.</summary>
public static class BuiltInModuleUi
{
    public static IReadOnlyDictionary<Guid, Type> Components { get; } = new Dictionary<Guid, Type>
    {
        [ModuleIds.DriveSelfTest] = typeof(DriveSelfTestDetails),
        [ModuleIds.GpuMemory] = typeof(GpuMemoryDetails),
        [ModuleIds.VideoPlayback] = typeof(VideoPlaybackDetails),
        [ModuleIds.DiskSpace] = typeof(DiskSpaceDetails),
        [ModuleIds.DismScanHealth] = typeof(WindowsIntegrityDetails),
        [ModuleIds.SfcVerifyOnly] = typeof(WindowsIntegrityDetails),
    };

    /// <summary>Built-in details that replace the generic report (DISM and SFC draw their own result).</summary>
    public static IReadOnlySet<Guid> ReplacesReport { get; } = new HashSet<Guid>
    {
        ModuleIds.DismScanHealth,
        ModuleIds.SfcVerifyOnly,
    };

    /// <summary>App panels drawn above a module's own UI. The component takes no module parameter.</summary>
    public static IReadOnlyDictionary<Guid, Type> CompanionPanels { get; } = new Dictionary<Guid, Type>
    {
        [ModuleIds.Programs] = typeof(AppDiagnosis),
    };

    /// <summary>True when this module shows the support-diagnostics panel, and only when the app has one.</summary>
    public static bool ShowsSupportChecks(Guid id) => id == ModuleIds.Network || id == ModuleIds.DeviceDrivers;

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
