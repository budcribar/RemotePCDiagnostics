using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Startup;

/// <summary>How <c>IMemorySystem.SetStartupApproved</c> names a Startup folder's file: these prefixes, then the file's name.</summary>
public static class StartupFolderName
{
    public const string User = "folder:";
    public const string AllUsers = "hklmfolder:";

    /// <summary>The file's name after <paramref name="prefix"/>, or null when it's another kind of entry.</summary>
    public static string? FileOf(string name, string prefix) => name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ? name[prefix.Length..] : null;

    /// <summary>A plain file name, so it can't point outside the Startup folder.</summary>
    public static bool IsSafeFile(string? file) =>
        !string.IsNullOrWhiteSpace(file) && file.Length <= 255 && file.IndexOfAny(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) < 0
        && !file.Any(char.IsControl) && file is not ("." or "..");
}

/// <summary>The target of <see cref="RemediationKind.DisableStartupItem"/>: <c>app:</c> and the StartupApproved name, <c>service:</c> and a
/// service's name, or <c>task:</c> and a task's path.</summary>
public static class StartupFixTarget
{
    private const string AppPrefix = "app:", ServicePrefix = "service:", TaskPrefix = "task:";

    public static string App(string approvedName) => AppPrefix + approvedName;
    public static string Service(string name) => ServicePrefix + name;
    public static string Task(string path) => TaskPrefix + path;

    /// <summary>Only the known extras' own services, never a protected one, so a request can't stop just any service from starting.</summary>
    public static bool CanChangeService(string name) =>
        AdminSettingsRules.IsServiceName(name) && StartupBloatware.ForService(name) is { Security: false } && !ServiceProtection.ProtectsStartType(name);

    /// <summary>The Agent makes this change: it's for everyone on the PC, a service or a task.</summary>
    public static bool NeedsAdmin(string? target) => Parse(target) is { } t && (t.Kind != ChangeKind.StartupApp || AdminSettingsRules.MachineStartupName(t.Name) is not null);

    /// <summary>The journal kind and target a fix target changes, or null when it isn't one this app may change.</summary>
    public static (ChangeKind Kind, string Name)? Parse(string? target)
    {
        if (target is null) return null;
        if (target.StartsWith(ServicePrefix, StringComparison.Ordinal))
            return target[ServicePrefix.Length..] is var s && CanChangeService(s) ? (ChangeKind.ServiceStartType, s) : null;
        if (target.StartsWith(TaskPrefix, StringComparison.Ordinal))
            return target[TaskPrefix.Length..] is var t && ScheduledTaskAllowlist.IsAllowed(t) ? (ChangeKind.ScheduledTask, t) : null;
        if (!target.StartsWith(AppPrefix, StringComparison.Ordinal)) return null;
        var name = target[AppPrefix.Length..];
        if (!AdminSettingsRules.IsStartupName(name)) return null;
        if ((StartupFolderName.FileOf(name, StartupFolderName.User) ?? StartupFolderName.FileOf(name, StartupFolderName.AllUsers)) is { } file && !StartupFolderName.IsSafeFile(file)) return null;
        if (name.StartsWith("uwp:", StringComparison.OrdinalIgnoreCase) && name.Count(c => c == '\\') != 1) return null; // package\task
        var raw = AdminSettingsRules.MachineStartupName(name) ?? name;
        return StartupList.IsOwnOrWindowsSecurity(raw, "") ? null : (ChangeKind.StartupApp, name);
    }
}

/// <summary>
/// Turns one startup entry off the way Task Manager does (its StartupApproved switch; nothing is deleted), sets a known extra's service to
/// Manual, or turns an allowlisted task off. Everything it changes can be undone from the journal.
/// </summary>
public static class StartupFix
{
    public const string NotAllowed = "This isn't a startup entry this app can change.";

    public static RemediationPlan Plan(AreaAction action, string label, string? adminNote)
    {
        if (StartupFixTarget.Parse(action.Target) is not { } t) return new(action, action.ButtonText, "", NotAllowed, NotAllowed, Allowed: false);
        var (what, does) = t.Kind switch
        {
            ChangeKind.ServiceStartType => ($"The service '{t.Name}' starts with Windows on every start.",
                "Sets the service to Manual, so it starts only when its app needs it. Nothing is uninstalled. Undo sets the old start type back."),
            ChangeKind.ScheduledTask => ($"The scheduled task '{t.Name}' starts it at sign-in or when Windows starts.",
                "Turns the scheduled task off. The task isn't deleted. Undo turns it back on."),
            _ => ($"{label} starts by itself when {(StartupFixTarget.NeedsAdmin(action.Target) ? "anyone signs in" : "you sign in")}.",
                "Turns it off in Windows' startup apps list, as Task Manager does. Nothing is deleted or uninstalled, and it still works when you open it. Undo turns it back on."),
        };
        return new(action, Localization.CoreText.L("Fix.Title.StopStartup", label), what, does,
            StartupFixTarget.NeedsAdmin(action.Target) ? adminNote : null, true);
    }

    /// <summary>What it is now, for undo; null when it's already off (then nothing changes).</summary>
    public static async Task<ChangeRecord?> CaptureAsync(IMemorySystem sys, string target, string label, string actor, ILogger? log, CancellationToken ct)
    {
        if (StartupFixTarget.Parse(target) is not { } t) return null;
        var text = Localization.CoreText.L("Change.WontStartWithWindows", label);
        switch (t.Kind)
        {
            case ChangeKind.ServiceStartType:
                var start = sys.GetServiceStartType(t.Name);
                return start is "Manual" or "Disabled" ? null : ChangeRecord.New(t.Kind, t.Name, start, text, actor, previousExtra: ServiceDelayedStart.Record(sys, t.Name, log));
            case ChangeKind.ScheduledTask:
                return ScheduledTaskAllowlist.IsEnabledState(await sys.GetScheduledTaskStateAsync(t.Name, ct).ConfigureAwait(false))
                    ? ChangeRecord.New(t.Kind, t.Name, "Enabled", text, actor) : null;
            default:
                var before = sys.GetStartupApproved(t.Name);
                return IsOff(t.Name, before) ? null : ChangeRecord.New(t.Kind, t.Name, before is null ? null : Convert.ToBase64String(before), text, actor);
        }
    }

    public static async Task<RemediationResult> RunAsync(IMemorySystem? sys, string target, string label, CancellationToken ct, DateTime? utcNow = null)
    {
        if (StartupFixTarget.Parse(target) is not { } t) return new(false, NotAllowed);
        if (sys is null) return new(false, "Startup apps can't be changed here.");
        try
        {
            var off = t.Kind switch
            {
                ChangeKind.ServiceStartType => await Task.Run(() => SetManual(sys, t.Name), ct).ConfigureAwait(false),
                ChangeKind.ScheduledTask => await sys.SetScheduledTaskEnabledAsync(t.Name, false, ct).ConfigureAwait(false) == "Disabled",
                _ => await Task.Run(() => SwitchOff(sys, t.Name, utcNow ?? DateTime.UtcNow), ct).ConfigureAwait(false),
            };
            return off ? new(true, Localization.CoreText.L("Fix.Outcome.StartupDisabled", label))
                : new(false, $"Windows didn't keep the change, so {label} still starts with Windows.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new(false, AdminRequiredException.MessageOr(ex, $"Couldn't stop {label} from starting with Windows: {ex.Message}"));
        }
    }

    private static bool SetManual(IMemorySystem sys, string service)
    {
        if (sys.GetServiceStartType(service) is not ("Manual" or "Disabled")) sys.SetServiceStartType(service, "Manual");
        return sys.GetServiceStartType(service) is "Manual" or "Disabled";
    }

    private static bool SwitchOff(IMemorySystem sys, string name, DateTime utcNow)
    {
        if (!IsOff(name, sys.GetStartupApproved(name))) sys.SetStartupApproved(name, StartupParsing.DisabledValue(utcNow));
        return IsOff(name, sys.GetStartupApproved(name));
    }

    /// <summary>A Store app's value is its State (2 = on); the others are Task Manager's 12 bytes.</summary>
    private static bool IsOff(string name, byte[]? value) =>
        name.StartsWith("uwp:", StringComparison.OrdinalIgnoreCase) ? value is [not 2, ..] : !StartupParsing.IsEnabled(value);
}
