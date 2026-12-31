using System.Globalization;
using System.Text.Json;
using RemotePCDiagnostics.Core.Optimizations;

namespace RemotePCDiagnostics.Core.Changes;

public enum RegistryRoot { LocalMachine, CurrentUser }

/// <summary>One registry DWORD this app may change. <see cref="Target"/> is how the change journal names it.</summary>
public sealed record RegistrySetting(RegistryRoot Root, string Key, string Name)
{
    /// <summary>"HKLM\SOFTWARE\Policies\Microsoft\Dsh|AllowNewsAndInterests".</summary>
    public string Target => $"{(Root == RegistryRoot.LocalMachine ? "HKLM" : "HKCU")}\\{Key}|{Name}";
}

/// <summary>
/// The exact registry values this app may write, delete or restore. Applying a fix and undoing a journal record
/// (<see cref="ChangeKind.RegistryValue"/>) both go through <see cref="Find"/>, so a path read from the journal file
/// that isn't listed here is never touched.
/// </summary>
public static class RegistryAllowlist
{
    /// <summary>Windows 11 Widgets machine policy (#16): 0 = Widgets off for everyone.</summary>
    public static readonly RegistrySetting WidgetsPolicy = new(RegistryRoot.LocalMachine, @"SOFTWARE\Policies\Microsoft\Dsh", "AllowNewsAndInterests");

    /// <summary>Search highlights machine policy (#17): 0 = no Bing pictures / trending searches in the Search box.</summary>
    public static readonly RegistrySetting SearchHighlightsPolicy = new(RegistryRoot.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "EnableDynamicContentInWSB");

    /// <summary>The per-account Settings toggle for Search highlights (Settings > Privacy & security > Search permissions).</summary>
    public static readonly RegistrySetting SearchHighlightsToggle = new(RegistryRoot.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\SearchSettings", "IsDynamicSearchBoxEnabled");

    /// <summary>Office start screen (#23), per account: 1 = Word opens straight to a blank document. The value its Options checkbox
    /// ("Show the Start screen when this application starts") writes; never the Group Policy key under Software\Policies, which would lock it.</summary>
    public static readonly RegistrySetting WordStartScreen = new(RegistryRoot.CurrentUser, @"Software\Microsoft\Office\16.0\Word\Options", "DisableBootToOfficeStart");

    /// <summary>Same for Excel (opens straight to a blank workbook).</summary>
    public static readonly RegistrySetting ExcelStartScreen = new(RegistryRoot.CurrentUser, @"Software\Microsoft\Office\16.0\Excel\Options", "DisableBootToOfficeStart");

    /// <summary>Same for PowerPoint (opens straight to a blank presentation).</summary>
    public static readonly RegistrySetting PowerPointStartScreen = new(RegistryRoot.CurrentUser, @"Software\Microsoft\Office\16.0\PowerPoint\Options", "DisableBootToOfficeStart");

    /// <summary>Default printer (#24), per account: 1 = the user picks the default printer; 0 or absent = "Let Windows manage my default printer"
    /// (Settings > Bluetooth &amp; devices > Printers &amp; scanners), which keeps switching it to the last printer used.</summary>
    public static readonly RegistrySetting LegacyDefaultPrinterMode = new(RegistryRoot.CurrentUser, @"Software\Microsoft\Windows NT\CurrentVersion\Windows", "LegacyDefaultPrinterMode");

    /// <summary>Office 16.x "Turn on optional connected experiences" (#18), per-account user preference: 2 = disabled.
    /// Never DisconnectedState (that turns off all connected experiences, including co-authoring and OneDrive/SharePoint files).</summary>
    public static readonly RegistrySetting OfficeOptionalConnectedExperiences = new(RegistryRoot.CurrentUser, @"Software\Microsoft\Office\16.0\Common\Privacy", "ControllerConnectedServicesEnabled");

    /// <summary>Edge Startup Boost machine policy (#19): 0 = Edge doesn't start in the background at sign-in or keep running after it's closed.
    /// Only written when Edge isn't the default browser. Like any Edge policy, Edge then shows "Managed by your organization".</summary>
    public static readonly RegistrySetting EdgeStartupBoostPolicy = new(RegistryRoot.LocalMachine, @"SOFTWARE\Policies\Microsoft\Edge", "StartupBoostEnabled");

    private const string ContentDeliveryKey = @"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager";

    /// <summary>#3 (per account): 0 = Windows stops silently installing promoted Store apps and games.</summary>
    public static readonly RegistrySetting SilentInstalledApps = new(RegistryRoot.CurrentUser, ContentDeliveryKey, "SilentInstalledAppsEnabled");
    /// <summary>#3: 0 = no PC-maker (OEM) pre-installed app suggestions.</summary>
    public static readonly RegistrySetting OemPreInstalledApps = new(RegistryRoot.CurrentUser, ContentDeliveryKey, "OemPreInstalledAppsEnabled");
    /// <summary>#3: 0 = no Microsoft pre-installed app suggestions.</summary>
    public static readonly RegistrySetting PreInstalledApps = new(RegistryRoot.CurrentUser, ContentDeliveryKey, "PreInstalledAppsEnabled");
    /// <summary>#3: 0 = no "tips, tricks and suggestions" pop-ups.</summary>
    public static readonly RegistrySetting SoftLanding = new(RegistryRoot.CurrentUser, ContentDeliveryKey, "SoftLandingEnabled");
    /// <summary>#3: 0 = no suggested apps in Start.</summary>
    public static readonly RegistrySetting SystemPaneSuggestions = new(RegistryRoot.CurrentUser, ContentDeliveryKey, "SystemPaneSuggestionsEnabled");
    /// <summary>#8 (per account): 0 = Game DVR off.</summary>
    public static readonly RegistrySetting GameDvrEnabled = new(RegistryRoot.CurrentUser, @"System\GameConfigStore", "GameDVR_Enabled");
    /// <summary>#8 (per account): 0 = no background game capture.</summary>
    public static readonly RegistrySetting AppCaptureEnabled = new(RegistryRoot.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled");

    /// <summary>#3 Narrator (per account): 0 = Win+Ctrl+Enter no longer starts Narrator by accident.</summary>
    public static readonly RegistrySetting NarratorWinEnterLaunch = new(RegistryRoot.CurrentUser, @"Software\Microsoft\Narrator\NoRoam", "WinEnterLaunchEnabled");

    /// <summary>Windows Storage Sense master toggle (per account): 1 = Storage Sense on (preserves existing cadence and cleanup choices).</summary>
    public static readonly RegistrySetting StorageSenseEnabled = new(RegistryRoot.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy", "01");

    /// <summary>
    /// Ticks Windows' "Previous Windows installation(s)" Disk Cleanup handler for this app's own cleanup set (2 = selected), only while
    /// <see cref="Storage.PreviousWindowsCleanup"/> runs <c>cleanmgr /sagerun</c> on that set; it's deleted again right after.
    /// </summary>
    public static readonly RegistrySetting PreviousInstallationsCleanup = new(RegistryRoot.LocalMachine, Storage.PreviousWindowsCleanup.HandlerKey, "StateFlags4317");

    public static readonly IReadOnlyList<RegistrySetting> All =
        [NarratorWinEnterLaunch, StorageSenseEnabled, WidgetsPolicy, SearchHighlightsPolicy, SearchHighlightsToggle, WordStartScreen, ExcelStartScreen, PowerPointStartScreen, LegacyDefaultPrinterMode, OfficeOptionalConnectedExperiences, EdgeStartupBoostPolicy, SilentInstalledApps, OemPreInstalledApps, PreInstalledApps, SoftLanding, SystemPaneSuggestions, GameDvrEnabled, AppCaptureEnabled, PreviousInstallationsCleanup];

    /// <summary>The allowlisted setting with this target (case-insensitive), or null. Besides <see cref="All"/>, an Office add-in's per-account
    /// LoadBehavior (<see cref="Office.OfficeAddins.FindSetting"/>), whose key is named after the add-in.</summary>
    public static RegistrySetting? Find(string? target) =>
        target is null ? null : All.FirstOrDefault(s => s.Target.Equals(target, StringComparison.OrdinalIgnoreCase)) ?? Office.OfficeAddins.FindSetting(target);

    /// <summary>Journal form of a DWORD: decimal text, or null when the value didn't exist.</summary>
    public static string? Encode(int? value) => value?.ToString(CultureInfo.InvariantCulture);

    /// <summary>null = the value was absent (undo deletes it). False when the text isn't a recorded DWORD.</summary>
    public static bool TryDecode(string? previous, out int? value)
    {
        value = null;
        if (previous is null) return true;
        if (!int.TryParse(previous, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v)) return false;
        value = v;
        return true;
    }

    /// <summary>"not set" / "set to 1", for journal labels.</summary>
    public static string Describe(int? value) => value is { } v
        ? Localization.CoreText.L("Change.RegSetTo", v.ToString(CultureInfo.InvariantCulture))
        : Localization.CoreText.L("Change.RegNotSet");

    /// <summary>
    /// Puts a journaled value back (writes the old DWORD, or deletes it when it was absent) and reads it back.
    /// Refuses targets that aren't on the allowlist. May throw (access denied).
    /// </summary>
    /// <param name="createdKey">The topmost key the original write created (<see cref="ChangeRecord.CreatedKey"/>): once the value is gone, that key and
    /// the ones below it are deleted again while they're empty (<see cref="RegistryKeyCleanup.Remove"/>; best effort, never fails the undo).</param>
    public static (bool Ok, string Message) Restore(IRegistryTweaks sys, string target, string? previous, string? createdKey = null, ILogger? log = null)
    {
        if (Find(target) is not { } s) return (false, "That registry value isn't one this app changes, so it was left as is.");
        if (!TryDecode(previous, out var v)) return (false, "The original value wasn't recorded.");
        if (v is { } old) sys.WriteDword(s, old); else sys.DeleteDword(s);
        if (sys.ReadDword(s) != v) return (false, "Windows didn't keep the original value (administrator rights needed, or your organization manages it).");
        if (v is null) RegistryKeyCleanup.Remove(sys, s.Root, s.Key, createdKey, log);
        return (true, v is null ? Localization.CoreText.L("Undo.SettingRemoved") : Localization.CoreText.L("Undo.SettingBackTo", v));
    }
}

/// <summary>Several registry values changed by one click, saved with its per-item undo entry.</summary>
public static class RegistryUndo
{
    /// <param name="CreatedKey">Topmost key the write created (<see cref="ChangeRecord.CreatedKey"/>); null = none, or recorded before this existed.</param>
    /// <param name="Extra">Side-effect values recorded before the change (<see cref="ChangeRecord.PreviousExtra"/>), e.g. a service's DelayedAutostart.</param>
    public sealed record Item(string Target, string? Previous, string? CreatedKey = null, string? Extra = null);

    public static string Encode(IReadOnlyList<Item> items) => JsonSerializer.Serialize(items);

    public static IReadOnlyList<Item> Decode(string? json)
    {
        try { return string.IsNullOrEmpty(json) ? [] : JsonSerializer.Deserialize<List<Item>>(json) ?? []; }
        catch (JsonException) { return []; }
    }
}
