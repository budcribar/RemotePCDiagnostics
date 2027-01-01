using RemotePCDiagnostics.Core.Optimizations;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>
/// Which fixes need the Agent: they run with administrator rights (which the app itself never has) or write Windows registry keys
/// (which MSIX packages virtualize into a private container hive, preventing Windows from seeing the change or cleanly undoing it).
/// Without a connected Agent (the Microsoft Store app with no Agent installed) those buttons are left out, so the PC only offers fixes
/// that apply and undo cleanly on real Windows state (Sound Core Audio devices, Power plan / processor state, Settings links).
/// </summary>
public static class FixAccess
{
    /// <summary>True when <paramref name="kind"/> needs the Agent (admin rights or registry writes virtualized under MSIX).</summary>
    public static bool NeedsAgent(RemediationKind kind) => kind is
        RemediationKind.CheckAndInstallDriverUpdates or RemediationKind.CheckAndInstallWindowsUpdates or RemediationKind.InstallUpdate
        or RemediationKind.ReinstallVendorDriver or RemediationKind.InstallAllVendorDrivers
        or RemediationKind.RestartDevice or RemediationKind.EnableDevice or RemediationKind.ScanHardwareChanges
        or RemediationKind.DisableFastStartup or RemediationKind.SetPublicDns or RemediationKind.ResetDhcpDns
        or RemediationKind.EndProcessGroup or RemediationKind.CloseAudioHolder
        or RemediationKind.CleanTempFiles or RemediationKind.OptimizeSsd
        or RemediationKind.RepairComponentStore or RemediationKind.RepairSystemFiles or RemediationKind.AnalyzeComponentStore
        or RemediationKind.CleanUpComponentStore or RemediationKind.RepairComponentStoreFromImage or RemediationKind.RepairWindowsSystemFiles
        or RemediationKind.ApplySecuritySetting
        or RemediationKind.DisableDeviceWake or RemediationKind.DisableWakeTimer
        or RemediationKind.InstallBiosUpdate or RemediationKind.CreatePersistentDevDrive or RemediationKind.InstallDotNetSdk
        or RemediationKind.StartAudioServices or RemediationKind.RestartAudioServices or RemediationKind.SetAudioServicesAutomatic
        or RemediationKind.SetHpBatteryChargeLimit
        or RemediationKind.EnableSystemProtection or RemediationKind.CreateRestorePoint or RemediationKind.EnlargeRestorePointStorage
        or RemediationKind.DisableStartupItem or RemediationKind.UninstallProgram
        or RemediationKind.RestartLinuxService or RemediationKind.ResetFailedLinuxService or RemediationKind.EnableLinuxFirewall or RemediationKind.InstallLinuxDrivers or RemediationKind.InstallLinuxTool or RemediationKind.InstallLinuxFirmware or RemediationKind.InstallLinuxUpdates or RemediationKind.ApplyLinuxSysctl or RemediationKind.RebootToUefiSetup or RemediationKind.EnableLinuxAutoUpdates or RemediationKind.ApplyLinuxSshSetting
        or RemediationKind.SyncSystemClock
        // HKCU registry / user-environment writers: virtualized in MSIX without an unvirtualized Agent, so gated in Store no-Agent mode.
        or RemediationKind.DisableSystemProxy or RemediationKind.EnableStorageSense
        or RemediationKind.DisableOfficeAddin
        or RemediationKind.MovePackageCacheToDevDrive or RemediationKind.AllowCapturePrivacy;

    /// <summary>True when <paramref name="type"/> needs the Agent (admin rights or HKCU/HKLM registry writes virtualized under MSIX).</summary>
    public static bool NeedsAgent(MemoryActionType type) => type is
        MemoryActionType.StopService or MemoryActionType.SetServiceManual or MemoryActionType.SetServiceDisabled
        or MemoryActionType.DisableFastStartup or MemoryActionType.AutoManagePageFile or MemoryActionType.IncreasePageFile
        or MemoryActionType.ReduceHibernateFile or MemoryActionType.DisableWidgets or MemoryActionType.BlockBrowserExtension
        or MemoryActionType.RemoveApp or MemoryActionType.RemoveXboxApps or MemoryActionType.RemoveNarratorAddons
        // HKCU / mixed registry writers (virtualized under MSIX):
        or MemoryActionType.DisableStartup or MemoryActionType.DisableTransparency or MemoryActionType.DisableSearchHighlights
        or MemoryActionType.SkipOfficeStartScreen or MemoryActionType.SetPdfDefaultPrinter or MemoryActionType.DisableOfficeOptionalExperiences
        or MemoryActionType.StopSilentAppInstalls or MemoryActionType.StopBrowserBackground;

    public static bool CanOffer(AreaAction action, bool agent) => agent || !NeedsAgent(action.Kind);

    public static bool CanOffer(MemoryAction action, bool agent) => agent || !NeedsAgent(action.Type);

    /// <summary><paramref name="actions"/> without the ones that need the Agent when it isn't there; null when none are left.</summary>
    public static IReadOnlyList<AreaAction>? Offerable(IReadOnlyList<AreaAction>? actions, bool agent)
    {
        if (agent || actions is null || !actions.Any(a => NeedsAgent(a.Kind))) return actions;
        var left = actions.Where(a => !NeedsAgent(a.Kind)).ToList();
        return left.Count == 0 ? null : left;
    }

    /// <summary><paramref name="actions"/> without memory actions that need the Agent (admin or registry writes) when it isn't there.</summary>
    public static IReadOnlyList<MemoryAction> Offerable(IReadOnlyList<MemoryAction> actions, bool agent) =>
        agent || !actions.Any(a => NeedsAgent(a.Type)) ? actions : actions.Where(a => !NeedsAgent(a.Type)).ToList();

    /// <summary>
    /// <paramref name="report"/> with every card's and row's fixes that need the Agent left out when it isn't there. The same report
    /// (no copy) when nothing changes.
    /// </summary>
    public static AreaReport? Offerable(AreaReport? report, bool agent)
    {
        if (agent || report is null || !report.Cards.Any(HasAgentOnly)) return report;
        return report with { Cards = report.Cards.Select(c => Offerable(c, agent)).ToList() };
    }

    public static AreaCard Offerable(AreaCard card, bool agent)
    {
        if (agent || !HasAgentOnly(card)) return card;
        return card with
        {
            Actions = Offerable(card.Actions, agent),
            Rows = card.Rows.Select(r => r.Actions is { Count: > 0 } ? r with { Actions = Offerable(r.Actions, agent) } : r).ToList(),
        };
    }

    /// <summary>
    /// <paramref name="report"/> for an install with no Agent (the Microsoft Store app without the companion Agent): omits cards and rows
    /// whose only content is "Needs the Agent", and drops "Turn on Admin Repair Mode" hints everywhere. The same report when nothing changes.
    /// </summary>
    public static AreaReport? WithoutAgentHints(AreaReport? report, bool noAgent)
    {
        if (!noAgent || report is null || !report.Cards.Any(NeedsCleanup)) return report;
        var cards = new List<AreaCard>(report.Cards.Count);
        foreach (var c in report.Cards)
        {
            if (IsAgentOnlyCard(c)) continue;
            cards.Add(NeedsCleanup(c) ? CleanCard(c) : c);
        }
        return report with { Cards = cards };
    }

    private static bool NeedsCleanup(AreaCard card) =>
        IsAgentOnlyCard(card) || HasHint(card) || card.Rows.Any(r => IsAgentOnlyRow(r) || RowHasHint(r));

    private static readonly string[] NeedsAgentKeys =
    [
        "Core.Cool.NeedsAgent", "Core.Sensor.NeedsAgent", "Core.Storage.SelfTestNeedsAgent", "Core.Usb.BiosNeedsAgent",
    ];

    private static readonly string[] NeedsAgentEmptyKeys = ["Mod.WinMaint.RestoreNeedsAgent", "Mod.WinMemTest.NeedsAgent", "Core.Cool.InstallAgentToSwitch"];

    private static bool SaysNeedsAgent(string? text) => Localization.CoreText.SaysAny(text, NeedsAgentKeys);

    private static bool IsAgentOnlyCard(AreaCard card) =>
        card.Headline.StartsWith("Needs the Agent", StringComparison.OrdinalIgnoreCase)
        || card.Headline.StartsWith("Skipped: Needs the Agent", StringComparison.OrdinalIgnoreCase)
        || SaysNeedsAgent(card.Headline) || Localization.CoreText.SaysAny(card.Headline, "Mod.WinMaint.RestoreNeedsAgent", "Mod.WinMemTest.NeedsAgent")
        || (card.Rows.Count == 0 && (card.EmptyText?.StartsWith("Needs the Agent", StringComparison.OrdinalIgnoreCase) == true
            || card.EmptyText?.StartsWith("Install the Agent", StringComparison.OrdinalIgnoreCase) == true
            || SaysNeedsAgent(card.EmptyText) || Localization.CoreText.SaysAny(card.EmptyText, NeedsAgentEmptyKeys)
            || card.ErrorText?.Contains(Session.ElevationService.AdminRepairHint, StringComparison.Ordinal) == true));

    private static bool IsAgentOnlyRow(AreaRow row) =>
        row.Values.Any(v => v.Equals("Needs the Agent", StringComparison.OrdinalIgnoreCase)
            || v.StartsWith("Needs the Agent:", StringComparison.OrdinalIgnoreCase)
            || SaysNeedsAgent(v));

    private static bool RowHasHint(AreaRow row) =>
        row.Values.Any(v => v.Contains(Session.ElevationService.AdminRepairHint, StringComparison.Ordinal));

    private static bool HasHint(AreaCard card) =>
        card.Meta.Contains(Session.ElevationService.AdminRepairHint, StringComparison.Ordinal)
        || card.Note?.Contains(Session.ElevationService.AdminRepairHint, StringComparison.Ordinal) == true
        || card.EmptyText?.Contains(Session.ElevationService.AdminRepairHint, StringComparison.Ordinal) == true;

    private static AreaCard CleanCard(AreaCard card)
    {
        var rows = card.Rows.Where(r => !IsAgentOnlyRow(r))
            .Select(r => RowHasHint(r) ? r with { Values = r.Values.Select(v => Strip(v)!).ToList() } : r)
            .ToList();
        return card with
        {
            Meta = Strip(card.Meta)!,
            Note = Strip(card.Note),
            EmptyText = Strip(card.EmptyText),
            Rows = rows,
        };
    }

    private static string? Strip(string? text) =>
        text?.Replace(Session.ElevationService.AdminRepairHint, "", StringComparison.Ordinal).Trim() is { Length: > 0 } t ? t
        : text is null ? null : "";

    private static bool HasAgentOnly(AreaCard card) =>
        card.Actions?.Any(a => NeedsAgent(a.Kind)) == true || card.Rows.Any(r => r.Actions?.Any(a => NeedsAgent(a.Kind)) == true);
}
