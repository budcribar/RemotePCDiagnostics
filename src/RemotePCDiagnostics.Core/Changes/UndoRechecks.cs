using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Audio;
using RemotePCDiagnostics.Core.Logging;
using RemotePCDiagnostics.Core.Security;

namespace RemotePCDiagnostics.Core.Changes;

/// <summary>
/// Runs the checks a put-back change belongs to again, quietly, as a fix does (their results would otherwise still describe the PC before
/// the undo). Only checks that already have a result run again: an undo never starts one nobody asked for. One at a time, and each once
/// however many changes were undone together.
/// </summary>
public sealed class UndoRechecks(DiagnosticsService diagnostics, ResultStore store, Func<CancellationToken, Task>? scanSuggestions = null, ILogger? log = null)
{
    private readonly object _gate = new();
    private readonly List<string> _waiting = [];
    private readonly HashSet<string> _auditIds = new(StringComparer.OrdinalIgnoreCase);
    private bool _rescan;
    private Task _worker = Task.CompletedTask;

    /// <summary>Done once everything noted so far has run again (tests).</summary>
    public Task Idle { get { lock (_gate) return _worker; } }

    /// <summary>The checks whose result shows what this change set. Empty for a change no check reads (only the suggestion list shows it).</summary>
    public static IReadOnlyList<string> ChecksFor(ChangeKind kind, string target) => kind switch
    {
        ChangeKind.StartupApp or ChangeKind.ScheduledTask => [ModuleSlugs.StartupItems],
        ChangeKind.ServiceStartType or ChangeKind.ServiceRunning => AudioServices.Names.Contains(target, StringComparer.OrdinalIgnoreCase)
            ? [ModuleSlugs.Services, ModuleSlugs.Sound] : [ModuleSlugs.Services],
        ChangeKind.StoreReinstall => [ModuleSlugs.Programs, ModuleSlugs.StartupItems],
        ChangeKind.ExtensionBlock or ChangeKind.BrowserSettings or ChangeKind.BrowserLocalStateValue => [ModuleSlugs.Programs],
        ChangeKind.FastStartup or ChangeKind.PageFile => [ModuleSlugs.ResourceHogs],
        ChangeKind.HiberFileType => [ModuleSlugs.DriveHealth, ModuleSlugs.SleepWake],
        ChangeKind.PowerPlan => [ModuleSlugs.BatteryPower, ModuleSlugs.DeveloperSetup],
        ChangeKind.PowerSetting or ChangeKind.HpBiosSetting => [ModuleSlugs.BatteryPower],
        ChangeKind.SystemProxy or ChangeKind.AdapterDns => [ModuleSlugs.WifiConfig, ModuleSlugs.Network],
        ChangeKind.DefenderExclusion or ChangeKind.UserEnvironmentVariable or ChangeKind.PersistentDevDrive => [ModuleSlugs.DeveloperSetup],
        ChangeKind.SecuritySetting => [ModuleSlugs.SecurityEssentials, ModuleSlugs.SecurityAudit],
        ChangeKind.DeviceWake or ChangeKind.WakeTimer => [ModuleSlugs.SleepWake],
        ChangeKind.AudioEndpoint or ChangeKind.AudioSession => [ModuleSlugs.Sound],
        ChangeKind.CapturePrivacy => target.Contains("webcam", StringComparison.OrdinalIgnoreCase) ? [] : [ModuleSlugs.Sound], // the webcam test turns the camera on
        ChangeKind.SystemProtection or ChangeKind.ShadowStorage => [ModuleSlugs.WindowsMaintenance],
        ChangeKind.RegistryValue when RegistryAllowlist.Find(target) == RegistryAllowlist.StorageSenseEnabled => [ModuleSlugs.DriveHealth],
        ChangeKind.RegistryValue when Office.OfficeAddins.FindSetting(target) is not null => [ModuleSlugs.OfficeAddins],
        _ => [],
    };

    /// <summary>These changes were put back. Returns at once; the checks run in the background.</summary>
    public void NoteUndone(IReadOnlyCollection<ChangeRecord> changes, bool rescanSuggestions = true)
    {
        if (changes.Count == 0) return;
        lock (_gate)
        {
            _rescan |= rescanSuggestions;
            foreach (var c in changes)
            {
                foreach (var check in ChecksFor(c.Kind, c.Target))
                {
                    if (!HasResult(check) || _waiting.Contains(check, StringComparer.OrdinalIgnoreCase)) continue;
                    _waiting.Add(check);
                }
                if (c.Kind == ChangeKind.SecuritySetting) _auditIds.UnionWith(SecurityAuditFixes.FindingIdsOf(c.Target));
            }
            if (_worker.IsCompleted) _worker = Task.Run(RunAsync);
        }
    }

    private bool HasResult(string check) => diagnostics.IsRunning(check) || store.Get(check).Status != DiagnosticStatus.NotRun;

    private async Task RunAsync()
    {
        while (true)
        {
            string? check;
            string[] ids = [];
            lock (_gate)
            {
                check = _waiting.FirstOrDefault();
                if (check is not null) _waiting.RemoveAt(0);
                else if (!_rescan) { _worker = Task.CompletedTask; return; }
                else _rescan = false;
                if (check == ModuleSlugs.SecurityAudit) { ids = [.. _auditIds]; _auditIds.Clear(); }
            }
            try
            {
                if (check is null) { if (scanSuggestions is not null) await scanSuggestions(CancellationToken.None).ConfigureAwait(false); }
                else await RunAgainAsync(check, ids).ConfigureAwait(false);
            }
            catch (Exception ex) { log.Warn($"[undo] {check ?? "suggestions"} not read again: {ex.Message}"); }
        }
    }

    private async Task RunAgainAsync(string check, string[] auditIds)
    {
        if (diagnostics.Modules.FirstOrDefault(m => string.Equals(m.Name, check, StringComparison.OrdinalIgnoreCase)) is not { } module) return;
        // A run that was already going may have read the PC before the undo: let it end, then run once more.
        if (diagnostics.IsRunning(check)) await diagnostics.RefreshQuietlyAsync(check).ConfigureAwait(false);
        if (module is SecurityAuditModule audit)
        {
            if (auditIds.Length == 0) return; // no setting of the audit's was put back
            audit.RecheckOnNextRun(auditIds);
        }
        log.Info($"[undo] running {check} again");
        await diagnostics.RefreshQuietlyAsync(check).ConfigureAwait(false);
    }
}
