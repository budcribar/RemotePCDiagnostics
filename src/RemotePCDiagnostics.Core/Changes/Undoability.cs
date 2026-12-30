using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Optimizations;

namespace RemotePCDiagnostics.Core.Changes;

/// <summary>What "Undo all" can do for a fix.</summary>
public enum UndoSupport
{
    /// <summary>The previous setting is journaled and put back exactly.</summary>
    Full,
    /// <summary>Leaves no lasting change (flush DNS, re-trim, rescan devices), so there's nothing to put back.</summary>
    NothingToUndo,
    /// <summary>Legacy serialized value retained for compatibility; treated as permanent.</summary>
    PlaceholdersOnly,
    /// <summary>Permanent: installed updates, removed apps, uninstalled programs. Journaled so "Undo all" reports it as skipped.</summary>
    None,
    /// <summary>
    /// Undo reinstalls it from the Microsoft Store (needs internet): removed Store apps whose every package has a verified Store id
    /// (<see cref="StoreReinstall"/>). For the account signed in when undo runs; the app's settings and data aren't restored.
    /// </summary>
    Reinstall,
}

public static class Undoability
{
    public static UndoSupport Of(RemediationKind k) => k switch
    {
        RemediationKind.SetBalancedPowerPlan or RemediationKind.DisableFastStartup or RemediationKind.DisableSystemProxy
            or RemediationKind.SetPublicDns or RemediationKind.ResetDhcpDns or RemediationKind.ApplySecuritySetting
            or RemediationKind.DisableDeviceWake or RemediationKind.DisableWakeTimer
            or RemediationKind.EnableStorageSense or RemediationKind.ResetMaxProcessorState
            or RemediationKind.MovePackageCacheToDevDrive or RemediationKind.CreatePersistentDevDrive
            or RemediationKind.UnmuteAudioEndpoint or RemediationKind.RaiseAudioVolume or RemediationKind.SetDefaultAudioEndpoint
            or RemediationKind.EnableAudioEndpoint or RemediationKind.ResetAudioFormat or RemediationKind.ToggleAudioEnhancements
            or RemediationKind.UnmuteAudioSession or RemediationKind.AllowCapturePrivacy or RemediationKind.EvenAudioBalance
            or RemediationKind.SetHpBatteryChargeLimit or RemediationKind.EnableSystemProtection
            or RemediationKind.EnlargeRestorePointStorage or RemediationKind.DisableStartupItem or RemediationKind.DisableOfficeAddin => UndoSupport.Full,
        RemediationKind.CloseAudioHolder => UndoSupport.None, // a closed app isn't reopened
        RemediationKind.UninstallProgram => UndoSupport.None, // reinstalled from its maker, not by undo
        RemediationKind.SetAudioServicesAutomatic => UndoSupport.Full, // the start type is journaled; the started services stay running
        // Brings Windows Audio back to its normal running state: nothing to put back (stopping sound again would be no undo).
        RemediationKind.StartAudioServices or RemediationKind.RestartAudioServices or RemediationKind.CreateRestorePoint => UndoSupport.NothingToUndo,
        RemediationKind.CleanTempFiles or RemediationKind.DeleteDuplicateFiles or RemediationKind.DeleteLargeFile => UndoSupport.None,
        RemediationKind.RepairComponentStore or RemediationKind.RepairSystemFiles or RemediationKind.RepairComponentStoreFromImage
            or RemediationKind.CleanUpComponentStore or RemediationKind.RepairWindowsSystemFiles => UndoSupport.None, // repaired or removed Windows files aren't put back
        RemediationKind.CheckAndInstallDriverUpdates or RemediationKind.CheckAndInstallWindowsUpdates or RemediationKind.InstallUpdate
            or RemediationKind.InstallBiosUpdate or RemediationKind.EnableDevice or RemediationKind.InstallDotNetSdk
            or RemediationKind.ReinstallVendorDriver or RemediationKind.InstallAllVendorDrivers or RemediationKind.EnableLinuxFirewall or RemediationKind.InstallLinuxDrivers or RemediationKind.InstallLinuxTool or RemediationKind.InstallLinuxFirmware or RemediationKind.InstallLinuxUpdates or RemediationKind.ApplyLinuxSysctl or RemediationKind.RebootToUefiSetup or RemediationKind.EnableLinuxAutoUpdates or RemediationKind.ApplyLinuxSshSetting => UndoSupport.None,
        _ => UndoSupport.NothingToUndo,
    };

    /// <summary>Memory actions that change a setting journal its previous value; the rest leave nothing lasting.</summary>
    public static UndoSupport Of(MemoryActionType t) => t switch
    {
        MemoryActionType.DisableStartup or MemoryActionType.EnableBrowserMemorySaver or MemoryActionType.SetServiceManual
            or MemoryActionType.SetServiceDisabled or MemoryActionType.StopService
            or MemoryActionType.DisableTransparency or MemoryActionType.AutoManagePageFile or MemoryActionType.IncreasePageFile or MemoryActionType.DisableFastStartup
            or MemoryActionType.DisableWidgets or MemoryActionType.DisableSearchHighlights or MemoryActionType.ReduceHibernateFile
            or MemoryActionType.SkipOfficeStartScreen or MemoryActionType.SetPdfDefaultPrinter or MemoryActionType.DisableOfficeOptionalExperiences or MemoryActionType.BlockBrowserExtension or MemoryActionType.StopBrowserBackground or MemoryActionType.StopSilentAppInstalls => UndoSupport.Full,
        // By action type, removed apps can't be put back (their scheduled tasks, Game DVR and Xbox service settings can; undo restores those).
        // Cards whose every app has a verified Store id say so themselves (MemorySuggestion.Undo = Reinstall).
        MemoryActionType.RemoveApp or MemoryActionType.RemoveXboxApps or MemoryActionType.RemoveNarratorAddons => UndoSupport.None,
        MemoryActionType.CleanStorage => UndoSupport.None, // deleted caches don't come back
        _ => UndoSupport.NothingToUndo, // closing apps, ending build servers, restarting, opening Settings
    };

    /// <summary>Short chip text for the fix list; null when undo puts it back exactly (or there's nothing to put back).</summary>
    public static string? Chip(UndoSupport u) => u switch
    {
        UndoSupport.None => "can't be undone",
        UndoSupport.PlaceholdersOnly => "can't be undone",
        UndoSupport.Reinstall => AppRemoval.StoreChip,
        _ => null,
    };

    /// <summary>What undo does for one journaled change (for the client report).</summary>
    public static UndoSupport Of(ChangeRecord c) => c.Kind switch
    {
        ChangeKind.NotUndoable => UndoSupport.None,
        ChangeKind.StoreReinstall => UndoSupport.Reinstall,
        ChangeKind.TempFiles => UndoSupport.None, // deleted files can't come back
        _ => UndoSupport.Full,
    };

    /// <summary>The journal label plus, where the journal keeps it in readable form, what the setting was before ("DNS … (was automatic)").</summary>
    public static string Describe(ChangeRecord c)
    {
        var was = c.Kind switch
        {
            ChangeKind.PowerPlan => PlanName(c.Previous),
            ChangeKind.AdapterDns => string.IsNullOrWhiteSpace(c.Previous)
                ? Localization.CoreText.L("Change.WasAutomatic")
                : string.Join(", ", c.Previous.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)),
            ChangeKind.ServiceStartType => MemorySuggestionService.LocalizeStartType(c.Previous),
            ChangeKind.HpBiosSetting => c.Previous,
            ChangeKind.SystemProtection => string.Equals(c.Previous, "off", StringComparison.OrdinalIgnoreCase)
                ? Localization.CoreText.L("Change.WasOff")
                : string.Equals(c.Previous, "on", StringComparison.OrdinalIgnoreCase)
                    ? Localization.CoreText.L("Change.WasOn")
                    : c.Previous,
            ChangeKind.ServiceRunning => c.Previous?.ToLowerInvariant(),
            ChangeKind.FastStartup or ChangeKind.SystemProxy or ChangeKind.Transparency => c.Previous == "0"
                ? Localization.CoreText.L("Change.WasOff")
                : Localization.CoreText.L("Change.WasOn"),
            ChangeKind.PageFile => string.Equals(c.Previous, Session.PageFileSettings.AutoMarker, StringComparison.OrdinalIgnoreCase)
                ? Localization.CoreText.L("Change.WasManagedByWindows")
                : Localization.CoreText.L("Change.WasCustomSize"),
            _ => null,
        };
        if (string.IsNullOrWhiteSpace(was)) return c.Label;
        if (c.Label.Contains("(was ", StringComparison.Ordinal) || c.Label.Contains($"({was})", StringComparison.Ordinal))
            return c.Label;
        var localizedWithPrev = Localization.CoreText.L("Change.LabelWithPrevious", "", was).Trim();
        if (localizedWithPrev.Length > 0 && c.Label.Contains(localizedWithPrev, StringComparison.Ordinal))
            return c.Label;
        return Localization.CoreText.L("Change.LabelWithPrevious", c.Label, was);
    }

    private static string PlanName(string? guid) => guid?.ToLowerInvariant() switch
    {
        null or "" => "",
        "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" => Localization.CoreText.L("Change.PlanHighPerf"),
        "a1841308-3541-4fab-bc81-f71556f20b4a" => Localization.CoreText.L("Change.PlanPowerSaver"),
        "e9a42b02-d5df-448d-aa00-03f14749eb61" => Localization.CoreText.L("Change.PlanUltimatePerf"),
        "381b4222-f694-41f0-9685-ff5bb260df2e" => Localization.CoreText.L("Change.PlanBalanced"),
        _ => Localization.CoreText.L("Change.PlanCustom"),
    };

    /// <summary>Journal record for a permanent change, so "Undo all" lists it as skipped instead of silently ignoring it.</summary>
    public static ChangeRecord Permanent(string target, string label, string actor, bool needsRestart = false, string? detail = null) =>
        ChangeRecord.New(ChangeKind.NotUndoable, target, detail, label, actor, needsRestart);
}
