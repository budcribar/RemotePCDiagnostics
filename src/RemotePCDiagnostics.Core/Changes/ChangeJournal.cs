using System.Text.Json;
using System.Text.Json.Serialization;

namespace RemotePCDiagnostics.Core.Changes;

/// <summary>Kinds of reversible changes. Each record keeps what was there before, so "Undo all" can put it back.</summary>
/// <remarks>Written by name everywhere (the journal file and the admin pipe), so adding a kind never shifts the others.</remarks>
[JsonConverter(typeof(JsonStringEnumConverter<ChangeKind>))]
public enum ChangeKind
{
    StartupApp,          // Target = Run-key name; Previous = StartupApproved bytes (base64) or null (value absent)
    ServiceStartType,    // Target = service name; Previous = "Automatic" | "AutomaticDelayed" | "Manual" | "Disabled"
    ServiceRunning,      // Target = service name; Previous = "Running" | "Stopped"
    BrowserSettings,     // Target = BrowserKind; Previous = the browser's Local State JSON
    Transparency,        // Previous = "1" | "0"
    FastStartup,         // Previous = HiberbootEnabled value ("1")
    PowerPlan,           // Previous = scheme GUID
    SystemProxy,         // Previous = ProxyEnable value ("1")
    AdapterDns,          // Target = adapter alias; Previous = "" (automatic/DHCP) or "1.1.1.1,8.8.8.8"
    PageFile,            // Previous = base64 JSON of the custom page file settings
    TempFiles,           // Previous = "files:bytes" removed by the cleanup; permanent; undo reports it as skipped
    DefenderExclusion,   // Target = "path|C:\src\app" or "process|C:\...\MSBuild.exe"; added by this app, undo removes it
    HiberFileType,       // Previous = "full": hiberfil.sys was shrunk with powercfg /h /type reduced; undo runs /type full
    RegistryValue,       // Target = "HKLM\SOFTWARE\Policies\Microsoft\Dsh|AllowNewsAndInterests" (must be on RegistryAllowlist); Previous = old DWORD or null (absent: undo deletes it)
    DefaultPrinter,      // Target = "HKCU|DefaultPrinter" (DefaultPrinter.JournalTarget only); Previous = the old default printer's name (must pass DefaultPrinter.IsSafeName)
    NotUndoable,         // A permanent change (installed updates, removed apps); "Undo all" reports it as skipped, then forgets it
    ExtensionBlock,      // Target = "Chrome|<extension id>" (must be on BrowserExtensions.Allowlist); Previous = the blocklist value name this app added ("3"); undo deletes only that value
    BrowserLocalStateValue, // Target = "Edge|background_mode.enabled" (BrowserBackground.Target only); Previous = "true" | "false" | null (not set: undo removes it)
    ScheduledTask,       // Target = task path on ScheduledTaskAllowlist ("\Microsoft\XblGameSave\XblGameSaveTask"); Previous = "Enabled"; undo enables it again
    StoreReinstall,      // A removed Store app undo can reinstall. Target = package family name on AppRemoval.Packages ("Microsoft.BingWeather_8wekyb3d8bbwe"); Previous = its Store id ("9WZDNCRFJ3Q2"); undo runs winget for the allowlist's id, never the journal's alone
    SecuritySetting,     // Target = a SecurityFixes key ("pua", "network-protection", "asr", "llmnr", "autorun"); Previous = its value before (SecurityFixes.ParsePrevious validates it); undo runs AgentSecuritySettings.Restore in the Agent
    DeviceWake,          // Target = device name as powercfg /devicequery wake_armed listed it (DeviceWake.IsSafeName); Previous = "armed"; undo runs powercfg /deviceenablewake
    WakeTimer,           // Target = scheduled task full path (DeviceWake.IsSafeTaskPath); Previous = "true"; undo turns Settings.WakeToRun back on
    PowerSetting,        // Target = "schemeGuid|subgroupGuid|settingGuid|AC" (allowlisted PROCTHROTTLEMAX only); Previous = old AC value (0..100); undo writes it back without switching plans
    UserEnvironmentVariable, // Target = user env var name on DevDrivePackageCaches.Allowlist; Previous = old HKCU\Environment value or null (absent: undo deletes it)
    PersistentDevDrive, // Target = persistent VHDX path (DevDriveRules.IsRpcdPersistentDevDriveVhdx); Previous = mounted drive letter (e.g. "D")
    AudioEndpoint,       // Target = "{endpointId}|mute" | "|volume" | "|default:Console" (Multimedia, Communications) | "|state" | "|format" | "|sysfx" (AudioTargets); Previous = "true"/"false", "0.050", the old default's id (or null), "Disabled", base64 WAVEFORMATEX, "true"/"false"
    AudioSession,        // Target = "{endpointId}|{process name}"; Previous = "true" (it was muted); undo mutes it again while the app still runs
    CapturePrivacy,      // Target = "HKCU|microphone", "HKCU|microphone|NonPackaged", "HKLM|microphone" (or webcam; CapturePrivacy.TryParseJournalTarget); Previous = "Allow" | "Deny" | null (absent: undo deletes it); HKLM through the Agent
    HpBiosSetting,       // Target = an HP battery charging BIOS setting (HpBatteryCharge.IsSetting); Previous = its value before; undo sets it back through the Agent (which checks the setting lists it)
    SystemProtection,    // Target = single drive letter ("C"); Previous = "off"; undo turns System Protection back off through the Agent
    ShadowStorage,       // Target = single drive letter ("C"); Previous = the old restore point storage limit in bytes (18446744073709551615 = no limit); undo sets it back through the Agent
}

/// <param name="Label">Friendly, e.g. "Spotify won't start with Windows".</param>
/// <param name="NeedsRestart">Undo fully applies only after a restart (Fast Startup, page file).</param>
/// <param name="CreatedKey">
/// <see cref="ChangeKind.RegistryValue"/> / <see cref="ChangeKind.ExtensionBlock"/>: the topmost registry key in the value's path that didn't exist
/// before this app wrote it (e.g. "SOFTWARE\Policies\Google" for the Chrome blocklist), so undo can remove the keys it created once they're empty
/// (<see cref="RegistryKeyCleanup"/>). Null = every key already existed, or a journal written before this was recorded.
/// </param>
/// <param name="PreviousExtra">
/// Other values the change touches as a side effect, as <see cref="PreviousDwords"/> JSON (a null value = it didn't exist), so undo puts them back
/// exactly: DelayedAutostart for <see cref="ChangeKind.ServiceStartType"/>, HiberFileType / HibernateEnabled for <see cref="ChangeKind.HiberFileType"/>.
/// Null = not recorded (older journal): undo leaves them as they are.
/// </param>
public sealed record ChangeRecord(Guid Id, DateTimeOffset TimeUtc, ChangeKind Kind, string Target, string? Previous, string Label, string Actor, bool NeedsRestart = false,
    string? CreatedKey = null, string? PreviousExtra = null)
{
    public static ChangeRecord New(ChangeKind kind, string target, string? previous, string label, string actor, bool needsRestart = false,
        string? createdKey = null, string? previousExtra = null) =>
        new(Guid.NewGuid(), DateTimeOffset.UtcNow, kind, target, previous, label, actor, needsRestart, createdKey, previousExtra);
}

/// <summary>Changes made by this app that can be reverted, kept across restarts.</summary>
public interface IChangeJournal
{
    IReadOnlyList<ChangeRecord> All { get; }
    void Add(ChangeRecord r);
    void Remove(Guid id);
    /// <summary>Removes the newest record of this kind and target (after a per-item undo elsewhere in the app).</summary>
    void RemoveLatest(ChangeKind kind, string target);
    event Action? Changed;
    /// <summary>False while the saved journal couldn't be read yet (the Agent isn't connected): <see cref="All"/> then lists only this run's changes.</summary>
    bool IsLoaded => true;
}

/// <summary>In-memory journal (tests, or when no file can be written).</summary>
public class MemoryChangeJournal : IChangeJournal
{
    protected readonly object Gate = new();
    protected readonly List<ChangeRecord> Items = [];
    private System.Collections.Immutable.ImmutableArray<ChangeRecord> _snapshot = [];
    public event Action? Changed;
    public IReadOnlyList<ChangeRecord> All { get { lock (Gate) return _snapshot; } }

    protected void RefreshSnapshot() => _snapshot = [.. Items];

    public void Add(ChangeRecord r)
    {
        lock (Gate)
        {
            // Only the oldest "before" matters for a target: undoing must return to the state before this app touched it.
            if (Items.Any(x => x.Kind == r.Kind && string.Equals(x.Target, r.Target, StringComparison.OrdinalIgnoreCase))) return;
            Items.Add(r);
            RefreshSnapshot();
            Persist();
        }
        Raise();
    }

    public void Remove(Guid id) { lock (Gate) { Items.RemoveAll(x => x.Id == id); RefreshSnapshot(); Persist(); } Raise(); }

    public void RemoveLatest(ChangeKind kind, string target)
    {
        lock (Gate)
        {
            var i = Items.FindLastIndex(x => x.Kind == kind && string.Equals(x.Target, target, StringComparison.OrdinalIgnoreCase));
            if (i < 0) return;
            Items.RemoveAt(i);
            RefreshSnapshot();
            Persist();
        }
        Raise();
    }

    public static DateTimeOffset CurrentBootUtc() => DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
    protected virtual void Persist() { }
    private void Raise() { try { Changed?.Invoke(); } catch { } }
}

/// <summary>Journal saved as JSON in %ProgramData%\RemotePCDiagnostics\state\changes.json (survives restarts; only administrators can change it).</summary>
public sealed class FileChangeJournal : MemoryChangeJournal
{
    internal static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
    private readonly string _path;
    private readonly ILogger? _log;
    private bool _unread;

    /// <summary>Why the file doesn't hold what this journal holds: it couldn't be read, or the last save failed. Null when it does.</summary>
    public string? Problem { get; private set; }

    public static string DefaultPath() =>
        ProtectedState.PathFor(ProtectedState.ChangesFile);

    /// <summary>Per-user undo journal (%LocalAppData%\RemotePCDiagnostics\changes.json) used when no Agent is installed (e.g. Microsoft Store edition).</summary>
    public static string UserDefaultPath() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "RemotePCDiagnostics", ProtectedState.ChangesFile);

    public FileChangeJournal(string path, ILogger? log = null)
    {
        _path = path; _log = log;
        try
        {
            if (AtomicFile.ReadAllTextOrNull(path) is { } text && JsonSerializer.Deserialize<List<ChangeRecord>>(text, Json) is { } loaded)
            {
                var bootCutoff = CurrentBootUtc().AddMinutes(-1);
                var kept = loaded.Where(x => !(x.Kind == ChangeKind.ServiceRunning && x.TimeUtc < bootCutoff)).ToList();
                var upgraded = UpgradeLegacyStoreRemovals(kept);
                Items.AddRange(upgraded.Records);
                RefreshSnapshot();
                if (kept.Count != loaded.Count || upgraded.Changed) Persist();
            }
        }
        catch (JsonException ex)
        {
            // Its undo records may still be readable by hand, so a new journal never replaces it.
            if (AtomicFile.SetAside(path)) log.Warn($"Change journal is damaged; kept as {Path.GetFileName(path)}.bad, starting a new one: {ex.Message}");
            else MarkUnread(ex);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { MarkUnread(ex); }

        void MarkUnread(Exception ex)
        {
            _unread = true;
            Problem = Localization.CoreText.L("Core.Undo.JournalUnread", ex.Message);
            log.Warn($"Change journal read failed: {ex.Message}");
        }
    }

    // Temporary pre-release migration: upgrades legacy NotUndoable "appx|<family>|<guid>" records
    // for apps that now have verified Store IDs (e.g. Get Help, Game Bar, Xbox Identity Provider) into
    // ChangeKind.StoreReinstall. Safe to revert once all test systems have launched once.
    private static (List<ChangeRecord> Records, bool Changed) UpgradeLegacyStoreRemovals(List<ChangeRecord> records)
    {
        const string oldSuffix = "reinstall from the Microsoft Store to get it back";
        const string newSuffix = "undo reinstalls it from the Microsoft Store for the signed-in account; its settings and data aren't restored";
        var changed = false;
        var result = new List<ChangeRecord>(records.Count);
        foreach (var r in records)
        {
            if (r.Kind == ChangeKind.NotUndoable && r.Target.StartsWith("appx|", StringComparison.OrdinalIgnoreCase))
            {
                var parts = r.Target.Split('|');
                if (parts.Length >= 2 && Optimizations.StoreReinstall.FindByFamily(parts[1]) is { } app)
                {
                    var label = r.Label.Replace(oldSuffix, newSuffix, StringComparison.Ordinal);
                    result.Add(r with { Kind = ChangeKind.StoreReinstall, Target = app.FamilyName, Previous = app.StoreId, Label = label });
                    changed = true;
                    continue;
                }
            }
            result.Add(r);
        }
        return (result, changed);
    }

    protected override void Persist()
    {
        if (_unread)
        {
            _log.Warn("Change journal not saved: the saved one couldn't be read, and saving would replace its records.");
            return;
        }
        try
        {
            AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(Items, Json), createDirectory: true, flushToDisk: true);
            Problem = null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Problem = Localization.CoreText.L("Core.Undo.JournalSaveFailed", ex.Message);
            _log.Warn($"Change journal write failed: {ex.Message}");
        }
    }
}
