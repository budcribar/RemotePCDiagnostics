namespace RemotePCDiagnostics.Core.Changes;

/// <summary>A user-facing category used to organize undoable changes in a tree.</summary>
public sealed record UndoChangeCategory(string Key, string Title, string Description, int Order);

/// <summary>One branch in the Undo changes tree containing all matching journal entries (newest first).</summary>
public sealed record UndoChangeGroup(string Key, string Title, string Description, IReadOnlyList<ChangeRecord> Items);

/// <summary>
/// Organizes <see cref="ChangeRecord"/> entries into logical categories (removed Store apps, Defender exclusions,
/// startup/services, Dev Drive, browsers, power/sleep, network, security/privacy, audio/devices, system settings)
/// so users can inspect and select whole groups at once.
/// </summary>
public static class UndoChangeGroups
{
    public static UndoChangeCategory RemovedApps => new(
        "removed-apps", "Removed programs & Store apps",
        Localization.CoreText.L("Core.Undo.GroupRemovedAppsDesc"), 10);

    public static UndoChangeCategory DefenderExclusions => new(
        "defender-exclusions", "Windows Defender exclusions",
        Localization.CoreText.L("Core.Undo.GroupDefenderDesc"), 20);

    public static UndoChangeCategory StartupAndServices => new(
        "startup-services", "Startup apps, services & tasks",
        Localization.CoreText.L("Core.Undo.GroupStartupDesc"), 30);

    public static UndoChangeCategory DevDriveAndCaches => new(
        "dev-drive", "Dev Drive & package caches",
        Localization.CoreText.L("Core.Undo.GroupDevDriveDesc"), 40);

    public static UndoChangeCategory Browsers => new(
        "browsers", "Browsers & extensions",
        Localization.CoreText.L("Core.Undo.GroupBrowsersDesc"), 50);

    public static UndoChangeCategory PowerAndSleep => new(
        "power-sleep", "Power, sleep & wake",
        Localization.CoreText.L("Core.Undo.GroupPowerDesc"), 60);

    public static UndoChangeCategory Network => new(
        "network", "Network & DNS",
        Localization.CoreText.L("Core.Undo.GroupNetworkDesc"), 70);

    public static UndoChangeCategory SecurityAndPrivacy => new(
        "security-privacy", "Security & privacy",
        Localization.CoreText.L("Core.Undo.GroupSecurityDesc"), 80);

    public static UndoChangeCategory AudioAndDevices => new(
        "audio-devices", "Audio & devices",
        Localization.CoreText.L("Core.Undo.GroupAudioDesc"), 90);

    public static UndoChangeCategory SystemSettings => new(
        "system-settings", "Windows & system settings",
        Localization.CoreText.L("Core.Undo.GroupSystemDesc"), 100);

    public static readonly UndoChangeCategory Permanent = new(
        "permanent", "Permanent changes",
        "Cannot be undone automatically", 999);

    public static UndoChangeCategory CategoryFor(ChangeKind kind) => kind switch
    {
        ChangeKind.StoreReinstall => RemovedApps,
        ChangeKind.DefenderExclusion => DefenderExclusions,
        ChangeKind.StartupApp or ChangeKind.ScheduledTask or ChangeKind.ServiceStartType or ChangeKind.ServiceRunning => StartupAndServices,
        ChangeKind.PersistentDevDrive or ChangeKind.UserEnvironmentVariable => DevDriveAndCaches,
        ChangeKind.BrowserSettings or ChangeKind.BrowserLocalStateValue or ChangeKind.ExtensionBlock => Browsers,
        ChangeKind.PowerPlan or ChangeKind.PowerSetting or ChangeKind.FastStartup or ChangeKind.HiberFileType or ChangeKind.DeviceWake or ChangeKind.WakeTimer
            or ChangeKind.HpBiosSetting => PowerAndSleep,
        ChangeKind.AdapterDns or ChangeKind.SystemProxy => Network,
        ChangeKind.SecuritySetting or ChangeKind.CapturePrivacy => SecurityAndPrivacy,
        ChangeKind.AudioEndpoint or ChangeKind.AudioSession or ChangeKind.DefaultPrinter => AudioAndDevices,
        ChangeKind.RegistryValue or ChangeKind.Transparency or ChangeKind.PageFile or ChangeKind.SystemProtection
            or ChangeKind.ShadowStorage => SystemSettings,
        ChangeKind.TempFiles or ChangeKind.NotUndoable => Permanent,
        _ => SystemSettings,
    };

    /// <summary>Groups <paramref name="records"/> by category in deterministic order, keeping items newest-first inside each group.</summary>
    public static IReadOnlyList<UndoChangeGroup> Group(IEnumerable<ChangeRecord> records) =>
        records
            .Select(r => (Record: r, Category: CategoryFor(r.Kind)))
            .GroupBy(x => x.Category.Key, StringComparer.Ordinal)
            .Select(g =>
            {
                var cat = g.First().Category;
                var items = g.Select(x => x.Record).OrderByDescending(r => r.TimeUtc).ToList();
                return (cat.Order, Group: new UndoChangeGroup(cat.Key, cat.Title, cat.Description, items));
            })
            .OrderBy(x => x.Order)
            .Select(x => x.Group)
            .ToList();
}
