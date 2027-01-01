using System.Text.Json;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;
using static RemotePCDiagnostics.Core.Localization.CoreText;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>Hard-coded list of Windows and self processes that <see cref="RemediationService"/> never terminates.</summary>
public static class ProcessProtection
{
    public static readonly IReadOnlySet<string> ProtectedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Idle", "Registry", "Memory Compression",
        "smss", "smss.exe", "csrss", "csrss.exe", "wininit", "wininit.exe",
        "services", "services.exe", "lsass", "lsass.exe", "svchost", "svchost.exe",
        "winlogon", "winlogon.exe", "explorer", "explorer.exe", "dwm", "dwm.exe",
        "fontdrvhost", "fontdrvhost.exe", "spoolsv", "spoolsv.exe", "taskhostw", "taskhostw.exe",
        "sihost", "sihost.exe", "RuntimeBroker", "RuntimeBroker.exe", "SearchIndexer", "SearchIndexer.exe",
        "MsMpEng", "MsMpEng.exe", "SecurityHealthService", "SecurityHealthService.exe",
        "audiodg", "audiodg.exe", "conhost", "conhost.exe", "dllhost", "dllhost.exe",
        "WmiPrvSE", "WmiPrvSE.exe", "ctfmon", "ctfmon.exe",
        // Installing or removing Windows files right now (ending it can damage the component store), and the sign-in screen.
        "TiWorker", "TiWorker.exe", "TrustedInstaller", "TrustedInstaller.exe", "LogonUI", "LogonUI.exe",
        // The rest of Windows' own parts: ending one stops an update or repair halfway, locks the person out, or pulls the plug on a virtual machine.
        "poqexec", "Dism", "DismHost", "sfc", "msiexec", "UsoClient", "MoUsoCoreWorker", "wuauclt", "wuaucltcore",
        "consent", "CredentialUIBroker", "userinit", "LockAppHost", "NgcIso", "SgrmBroker", "MpCmdRun", "sppsvc", "SppExtComObj",
        "AggregatorHost", "backgroundTaskHost", "ShellHost", "SearchProtocolHost", "SearchFilterHost", "WmiApSrv", "Secure System",
        "vmms", "vmcompute", "vmwp",
        // .NET compiling its libraries in the background after an update; it stops by itself.
        "mscorsvw", "ngen", "ngentask",
        // Service-hosting collector: use its Manual-only service recommendation, never generic End task.
        "StandardCollector.Service", "StandardCollector.Service.exe",
        // Linux / macOS core system and session processes
        "systemd", "init", "launchd", "kthreadd",
        "dbus-daemon", "dbus-broker", "polkitd", "sshd", "sshd-session", "NetworkManager",
        "gdm", "gdm3", "lightdm", "sddm", "gnome-shell", "Xorg", "Xwayland",
        "systemd-journald", "systemd-journal", "systemd-udevd", "systemd-logind",
        "systemd-resolved", "systemd-resolve", "systemd-oomd",
        "pipewire", "wireplumber", "snapd",
    };

    public static bool IsProtected(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return true;
        var trimmed = name.Trim();
        if (ProtectedNames.Contains(trimmed)) return true;
        var noExt = Path.GetFileNameWithoutExtension(trimmed);
        if (ProtectedNames.Contains(noExt)) return true;
        // Same list the Memory page uses ("this app and its web view", security, shell), so End task can't kill them either.
        if (Optimizations.ProtectedProcesses.Names.Contains(trimmed) || Optimizations.ProtectedProcesses.Names.Contains(noExt)) return true;
        return ServiceProtection.IsSelfComponent(trimmed);
    }
}

public sealed record RemediationPlan(
    AreaAction Action,
    string Title,
    string WhatItIs,
    string WhatWillHappen,
    string? Warning,
    bool Allowed)
{
    /// <summary><see cref="Title"/> as a label for lists and reports, without its question marks (？ in Japanese and Chinese, ¿…? in Spanish, " ?" in French).</summary>
    public string Label() => WithoutQuestion(Title);

    /// <summary>A confirmation question ("Stop X?") as a plain title, in any of the app's languages.</summary>
    public static string WithoutQuestion(string title) => title.TrimEnd('?', '\uFF1F', ' ', '\u00A0', '\u202F').TrimStart('\u00BF');
}

/// <summary>Structured per-package outcome for vendor driver install fixes, exposed on <see cref="FixRunResult"/> without text truncation.</summary>
public sealed record VendorPackageRunSummary(
    string PackageId,
    string Title,
    string Outcome,
    int ExitCode,
    bool RebootRequired,
    string Reason,
    IReadOnlyList<string> RebootComponents,
    IReadOnlyList<Drivers.VendorInfInstallResult> InfResults);

public sealed record RemediationResult(
    bool Success,
    string Message,
    long FreedDiskBytes = 0,
    int RemovedFiles = 0,
    long FreedMemoryBytes = 0,
    int UpdatesInstalled = 0,
    bool RestartNeeded = false,
    string? CreatedDriveRoot = null,
    IReadOnlyList<VendorPackageRunSummary>? Packages = null,
    bool Skipped = false);

/// <summary>A fix that is running now (started from a page or by a remote agent). It keeps running when its page is left.</summary>
public sealed record FixRun(AreaAction Action, string Title, string Origin, DateTimeOffset StartedUtc, string? Progress = null)
{
    /// <summary>When <see cref="Progress"/> last changed, so a slow fix can be told from a stuck one. Null until it reports any.</summary>
    public DateTimeOffset? ProgressUtc { get; init; }
}

/// <summary>How the last fix started with <see cref="RemediationService.RunTrackedAsync"/> ended. <see cref="Seq"/> grows with every result.</summary>
public sealed record FixRunResult(int Seq, AreaAction Action, string Origin, bool Success, string Message, bool RestartNeeded, DateTimeOffset FinishedUtc,
    IReadOnlyList<VendorPackageRunSummary>? Packages = null)
{
    /// <summary>The journaled changes it made that are still in place.</summary>
    public IReadOnlyList<Guid>? ChangeIds { get; init; }
    /// <summary>True once every change it made has been undone.</summary>
    public bool Undone { get; init; }
}

public sealed record RemediationRecord(
    DateTime When,
    string Actor,
    RemediationKind Kind,
    string Target,
    bool Success,
    string Message,
    long FreedDiskBytes = 0,
    int RemovedFiles = 0,
    long FreedMemoryBytes = 0,
    int UpdatesInstalled = 0,
    string Origin = "",
    bool Skipped = false);

/// <summary>
/// Plans, executes, and audits one-click automated fixes across the 4 diagnostic remediation areas:
/// (1) Drivers &amp; Windows Updates, (2) Performance/Power/Uptime, (3) Network/Proxy/DNS, and (4) Storage/Temp Cleanup.
/// </summary>
public sealed class RemediationService(
    SystemCommandRunner commands,
    ISessionContext? session = null,
    ILogger? log = null,
    RebootResumeCoordinator? rebootResume = null,
    Changes.IChangeJournal? journal = null,
    RetrimLog? retrimLog = null,
    ISystemSettings? settings = null,
    Bios.IBiosUpdateService? bios = null,
    IRecycleBinDeleter? recycleBin = null,
    Action<string>? openUri = null,
    Optimizations.IRegistryTweaks? registryTweaks = null,
    IPowerSettingController? powerSettings = null,
    IUserEnvironmentStore? userEnv = null,
    IMachineTweaks? machineTweaks = null,
    Audio.AudioFixService? audio = null,
    ILargeFileStore? largeFiles = null,
    Drivers.VendorDriverUpdates? vendorDrivers = null,
    Drivers.VendorDriverInstallLog? vendorInstalls = null,
    Func<CancellationToken, Task<Drivers.VendorDriverScan?>>? scanVendorDrivers = null,
    Func<IReadOnlyList<string>?>? readPendingRestartSignals = null,
    Drivers.IDriverInventory? driverInventory = null,
    ILastFixRunStore? lastRunStore = null,
    Func<Workflow.RestartSignInStatus>? readRestartSignIn = null,
    Optimizations.IMemorySystem? memory = null)
{
    /// <summary>Called after a change (also a failed or cancelled one, which may have changed something), so the next check reads the PC again
    /// instead of an answer kept from before it (<see cref="DataSources.IWmiSource.Invalidate"/>).</summary>
    public Action? ForgetCachedReads { get; init; }

    private void ForgetReads()
    {
        try { ForgetCachedReads?.Invoke(); }
        catch (Exception ex) { LogError($"forgetting cached reads failed: {ex}"); }
    }

    private Func<CancellationToken, Task<Drivers.VendorDriverScan?>>? EffectiveVendorScanner =>
        scanVendorDrivers ?? (vendorDrivers is null ? null : vendorDrivers.ScanAsync);

    private Func<IReadOnlyList<string>?>? EffectivePendingRestartReader =>
        readPendingRestartSignals ?? (!commands.IsScripted && OperatingSystem.IsWindows() ? () => Alerts.PendingRestartSignals.Read() : null);

    /// <summary>The files Large files &amp; folders deletes: this PC's, or a simulated PC's recorded ones.</summary>
    private ILargeFileStore LargeFiles => largeFiles ?? new LocalLargeFileStore(recycleBin);

    /// <summary>This app's record of successful retrims (so Drive health stops offering it right away).</summary>
    public RetrimLog? RetrimLog => retrimLog;

    public const int MaxRecent = 50;
    public const string BalancedPlanGuid = "381b4222-f694-41f0-9685-ff5bb260df2e";
    public static readonly TimeSpan CleanRestartDuration = TimeSpan.FromSeconds(60);

    private readonly List<RemediationRecord> _recent = [];
    private volatile IReadOnlyList<RemediationRecord> _recentSnapshot = [];
    private readonly object _gate = new();

    public TimeProvider Clock { get; init; } = TimeProvider.System;

    /// <summary>Active 60-second Windows restart countdown initiated by <see cref="RemediationKind.ScheduleCleanRestart"/> (cleared on cancel).</summary>
    public Workflow.PendingRestartCountdown? PendingRestart { get; private set; }

    public RebootResumeCoordinator RebootResume { get; } = rebootResume ?? new RebootResumeCoordinator(commands, log: log);

    public event Action<RemediationRecord>? ActionCompleted;

    public IReadOnlyList<RemediationRecord> Recent => _recentSnapshot;

    public string Actor => ServiceActor.From(session);

    /// <summary>True when the app is running inside a remote support session.</summary>
    public bool IsRemoteSession => session?.Mode == SessionMode.Remote;

    private void Log(string m) => (log ?? commands.Log).Info("[remediation] " + m);
    private void LogWarn(string m) => (log ?? commands.Log).Warn("[remediation] " + m);
    private void LogError(string m) => (log ?? commands.Log).Error("[remediation] " + m);

    private string? AdminNote(string? extra = null) =>
        commands.HasAdminRights
            ? extra
            : string.IsNullOrEmpty(extra) ? L("Fix.Note.AdminRequired") : L("Fix.Note.AdminRequiredWith", extra);

    public RemediationPlan Plan(AreaAction action, bool remoteDisplay = false)
    {
        var label = string.IsNullOrWhiteSpace(action.TargetLabel) ? action.Target : action.TargetLabel;
        return PlanCore(action, label)
            ?? PlanStorageAndRepair(action, label)
            ?? PlanSettingsAndDev(action, label, remoteDisplay)
            ?? (IsAudioKind(action.Kind) ? PlanAudio(action, label) : new(action, action.ButtonText, "", "", null, true));
    }

    private RemediationPlan? PlanCore(AreaAction action, string label) => action.Kind switch
    {
        RemediationKind.CheckAndInstallDriverUpdates => new(action, L("Fix.Title.CheckDriverUpdates"),
            L("Fix.Why.CheckDriverUpdates"),
            L("Fix.How.CheckDriverUpdates"),
            L("Fix.Warn.DriverDisplayNetwork"), true),
        RemediationKind.ReinstallVendorDriver => Drivers.VendorDriverInstaller.TryParseTarget(action.Target, out var drvVendor, out var drvPkgId, out _)
            ? new(action,
                action.ButtonText.StartsWith("Install ", StringComparison.OrdinalIgnoreCase) ? L("Fix.Title.DownloadInstall", label)
                    : action.ButtonText.StartsWith("Update ", StringComparison.OrdinalIgnoreCase) ? L("Fix.Title.DownloadUpdate", label)
                    : L("Fix.Title.DownloadReinstall", label),
                action.ButtonText.StartsWith("Install ", StringComparison.OrdinalIgnoreCase) ? L("Fix.Why.ReinstallVendorDriverInstall", drvPkgId, drvVendor)
                    : action.ButtonText.StartsWith("Update ", StringComparison.OrdinalIgnoreCase) ? L("Fix.Why.ReinstallVendorDriverUpdate", drvPkgId, drvVendor)
                    : L("Fix.Why.ReinstallVendorDriverReinstall", drvPkgId, drvVendor),
                L("Fix.How.ReinstallVendorDriver"),
                AdminNote(L("Fix.Warn.VendorDriver")), true)
            : new(action, L("Fix.Title.ReinstallVendorDriver"), "", "", L("Fix.Err.UnsupportedVendorDriver"), false),
        RemediationKind.InstallAllVendorDrivers => Drivers.VendorDriverInstaller.TryParseBatchTarget(action.Target, out var batchVendor, out var batchPkgIds)
            ? new(action,
                batchPkgIds.Count == 1
                    ? L("Fix.Title.InstallVendorDriverBatchOne", batchVendor)
                    : L("Fix.Title.InstallVendorDriverBatchMany", batchPkgIds.Count, batchVendor),
                batchPkgIds.Count == 1
                    ? L("Fix.Why.InstallVendorDriverBatchOne", batchVendor, string.IsNullOrWhiteSpace(action.TargetLabel) ? string.Join(", ", batchPkgIds) : action.TargetLabel)
                    : L("Fix.Why.InstallVendorDriverBatchMany", batchPkgIds.Count, batchVendor, string.IsNullOrWhiteSpace(action.TargetLabel) ? string.Join(", ", batchPkgIds) : action.TargetLabel),
                L("Fix.How.InstallVendorDriverBatch"),
                AdminNote(L("Fix.Warn.VendorDriver")), true)
            : new(action, L("Fix.Title.InstallVendorDrivers"), "", "", L("Fix.Err.UnsupportedVendorDriverBatch"), false),
        RemediationKind.CheckAndInstallWindowsUpdates => PendingUpdates.TryParseCloseAndUpdateTarget(action.Target, out var closeProcs)
            ? new(action, L("Fix.Title.CloseAndRetryWindowsUpdates"),
                L("Fix.Why.CloseAndRetryWindowsUpdates", string.Join(", ", closeProcs)),
                L("Fix.How.CloseAndRetryWindowsUpdates"),
                L("Fix.Warn.CloseAndRetryWindowsUpdates"), true)
            : new(action, L("Fix.Title.CheckWindowsUpdates"),
                L("Fix.Why.CheckWindowsUpdates"),
                L("Fix.How.CheckWindowsUpdates"),
                L("Fix.Warn.WindowsUpdatesRestart"), true),
        RemediationKind.RestartDevice => new(action, L("Fix.Title.RestartDevice", label),
            L("Fix.Why.RestartDevice", label),
            L("Fix.How.RestartDevice"),
            AdminNote(L("Fix.Warn.RestartDevice")),
            !string.IsNullOrWhiteSpace(action.Target)),
        RemediationKind.EnableDevice => new(action, L("Fix.Title.EnableDevice", label),
            L("Fix.Why.EnableDevice", label),
            L("Fix.How.EnableDevice"), AdminNote(),
            !string.IsNullOrWhiteSpace(action.Target)),
        RemediationKind.ScanHardwareChanges => new(action, L("Fix.Title.ScanHardwareChanges"),
            L("Fix.Why.ScanHardwareChanges"),
            L("Fix.How.ScanHardwareChanges"), null, true),
        RemediationKind.SetBalancedPowerPlan => new(action, L("Fix.Title.SetBalancedPowerPlan"),
            L("Fix.Why.SetBalancedPowerPlan"),
            L("Fix.How.SetBalancedPowerPlan"), null, true),
        RemediationKind.DisableFastStartup => new(action, L("Fix.Title.DisableFastStartup"),
            L("Fix.Why.DisableFastStartup"),
            L("Fix.How.DisableFastStartup"), AdminNote(), true),
        RemediationKind.SetHpBatteryChargeLimit => Battery.HpBatteryCharge.TryParseTarget(action.Target, out var hpName, out var hpValue)
            ? new(action, L("Fix.Title.LimitBatteryCharge"),
                L("Fix.Why.LimitBatteryCharge"),
                L("Fix.How.LimitBatteryCharge", hpName, hpValue),
                L("Fix.Warn.LimitBatteryCharge"), true)
            : new(action, action.ButtonText, "", L("Fix.Err.NotHpBatterySetting"), L("Fix.Err.NotHpBatterySetting"), Allowed: false),
        RemediationKind.ScheduleCleanRestart => PlanScheduleCleanRestart(action),
        RemediationKind.CancelScheduledRestart => new(action, L("Fix.Title.CancelScheduledRestart"),
            L("Fix.Why.CancelScheduledRestart"),
            L("Fix.How.CancelScheduledRestart"), null, true),
        RemediationKind.EndProcessGroup => PlanEndProcess(action, label),
        RemediationKind.DisableDeviceWake => PlanDisableDeviceWake(action, label),
        RemediationKind.DisableWakeTimer => new(action, L("Fix.Title.StopWaking", label),
            L("Fix.Why.DisableWakeTimer", action.Target),
            L("Fix.How.DisableTaskWake", action.Target),
            DeviceWake.IsSafeTaskPath(action.Target) ? AdminNote() : L("Fix.Err.NotWakeTimerTask"),
            DeviceWake.IsSafeTaskPath(action.Target)),
        RemediationKind.DisableSystemProxy => new(action, L("Fix.Title.DisableSystemProxy"),
            L("Fix.Why.DisableSystemProxy"),
            L("Fix.How.DisableSystemProxy"),
            L("Fix.Warn.DisableSystemProxy"), true),
        RemediationKind.FlushDnsAndRenewIp => new(action, L("Fix.Title.FlushDnsAndRenewIp"),
            L("Fix.Why.FlushDnsAndRenewIp"),
            L("Fix.How.FlushDnsAndRenewIp"),
            session?.Mode == SessionMode.Remote ? L("Fix.Warn.FlushDnsRemote") : null, true),
        RemediationKind.SetPublicDns => new(action, L("Fix.Title.SetPublicDns", label),
            L("Fix.Why.SetPublicDns", label),
            L("Fix.How.SetPublicDns"), AdminNote(), !string.IsNullOrWhiteSpace(action.Target)),
        RemediationKind.ResetDhcpDns => new(action, L("Fix.Title.ResetDhcpDns", label),
            (action.CurrentSetting is { Length: > 0 } dns ? L("Fix.Why.ResetDhcpDnsCurrent", label, DnsSpeedTest.FormatServers(dns)) : "")
            + L("Fix.Why.ResetDhcpDns", label),
            L("Fix.How.ResetDhcpDns"),
            AdminNote(), !string.IsNullOrWhiteSpace(action.Target)),
        _ => null,
    };

    private RemediationPlan PlanScheduleCleanRestart(AreaAction action)
    {
        var remote = session?.Mode == SessionMode.Remote;
        return new(
            action,
            remote ? L("Fix.Title.ScheduleCleanRestartRemote") : L("Fix.Title.ScheduleCleanRestart"),
            L("Fix.How.RebootPc"),
            remote ? L("Fix.How.ScheduleCleanRestartRemote") : L("Fix.How.ScheduleCleanRestartLocal"),
            remote ? L("Fix.Warn.ScheduleCleanRestartRemote") : L("Fix.Warn.ScheduleCleanRestartLocal"),
            true);
    }

    private RemediationPlan PlanDisableDeviceWake(AreaAction action, string label)
    {
        var warning = DeviceWake.IsProtectedBusOrHub(action.Target)
            ? L("Fix.Note.WakeHub")
            : DeviceWake.IsSafeName(action.Target) ? AdminNote() : L("Fix.Err.NotWakeDevice");
        return new(
            action,
            L("Fix.Title.StopWaking", label),
            L("Fix.Why.DisableDeviceWake", label),
            L("Fix.How.DisableDeviceWake"),
            warning,
            DeviceWake.CanDisableWake(action.Target));
    }

    private static bool IsRealLinux => OperatingSystem.IsLinux() && !Simulation.SimulationMode.IsOn;

    private RemediationPlan? PlanStorageAndRepair(AreaAction action, string label) => action.Kind switch
    {
        RemediationKind.CleanTempFiles => IsRealLinux
            ? new(action, L("Fix.Title.CleanTempTrash"),
                L("Fix.Why.CleanTempLinux"),
                L("Fix.How.CleanTemp"), null, true)
            : new(action, L("Fix.Title.CleanTempRecycleBin"),
                L("Fix.Why.CleanTempWindows"),
                L("Fix.How.CleanTemp"), null, true),
        RemediationKind.DeleteDuplicateFiles => PlanDeleteDuplicates(action),
        RemediationKind.DeleteLargeFile => PlanDeleteLargeFile(action),
        RemediationKind.OptimizeSsd => PlanOptimizeSsd(action, label),
        RemediationKind.RepairComponentStore => new(action, L("Fix.Title.RepairComponentStore"),
            L("Fix.Why.RepairComponentStore")
            + (action.Target == "needs-source" ? L("Fix.Why.RepairComponentStoreNeedsSource") : ""),
            L("Fix.How.RepairComponentStore"), AdminNote(), true),
        RemediationKind.RepairSystemFiles => new(action, L("Fix.Title.RepairSystemFiles"),
            L("Fix.Why.RepairSystemFiles"),
            L("Fix.How.RepairSystemFiles"), AdminNote(), true),
        RemediationKind.RestartLinuxService => new(action, L("Fix.Title.RestartLinuxService", action.Target),
            L("Fix.Why.RestartLinuxService", action.Target),
            L("Fix.How.RestartLinuxService", action.Target), AdminNote(),
            OperatingSystem.IsLinux() && AdminCommandAllowlist.IsServiceUnitName(action.Target)),
        RemediationKind.ResetFailedLinuxService => new(action, L("Fix.Title.ResetFailedLinuxService", action.Target),
            L("Fix.Why.ResetFailedLinuxService"),
            L("Fix.How.ResetFailedLinuxService", action.Target), AdminNote(),
            OperatingSystem.IsLinux() && AdminCommandAllowlist.IsServiceUnitName(action.Target)),
        RemediationKind.EnableLinuxFirewall => new(action, L("Fix.Title.EnableLinuxFirewall"),
            L("Fix.Why.EnableLinuxFirewall"),
            L("Fix.How.EnableLinuxFirewall"),
            AdminNote(), OperatingSystem.IsLinux()),
        RemediationKind.SyncSystemClock => new(action, L("Fix.Title.SyncSystemClock"),
            L("Fix.Why.SyncSystemClock"),
            OperatingSystem.IsLinux() ? L("Fix.How.SyncSystemClockLinux") : L("Fix.How.SyncSystemClockWindows"),
            AdminNote(), Allowed: true),
        RemediationKind.InstallLinuxDrivers => new(action, L("Fix.Title.InstallLinuxDrivers"),
            L("Fix.Why.InstallLinuxDrivers"),
            L("Fix.How.InstallLinuxDrivers"),
            AdminNote(L("Fix.Warn.RestartMayBeNeeded")), OperatingSystem.IsLinux()),
        RemediationKind.InstallLinuxTool => AdminCommandAllowlist.IsAllowedLinuxToolPackage(action.Target)
            ? new(action, L("Fix.Title.InstallItem", label),
                L("Fix.Why.InstallLinuxTool", action.Target),
                L("Fix.How.InstallLinuxTool", action.Target),
                AdminNote(), OperatingSystem.IsLinux())
            : new(action, action.ButtonText, "", L("Fix.Err.NotAllowedLinuxTool"), L("Fix.Err.NotAllowedLinuxTool"), Allowed: false),
        RemediationKind.InstallLinuxFirmware => new(action, L("Fix.Title.InstallLinuxFirmware"),
            L("Fix.Why.InstallLinuxFirmware"),
            L("Fix.How.InstallLinuxFirmware"),
            AdminNote(L("Fix.Warn.InstallLinuxFirmware")),
            OperatingSystem.IsLinux()),
        RemediationKind.InstallLinuxUpdates => new(action, L("Fix.Title.InstallLinuxUpdates"),
            L("Fix.Why.InstallLinuxUpdates"),
            L("Fix.How.InstallLinuxUpdates"),
            AdminNote(L("Fix.Warn.RestartMayBeNeeded")), OperatingSystem.IsLinux()),
        RemediationKind.ApplyLinuxSysctl => Security.LinuxSysctlFixes.Find(action.Target) is { } lx
            ? new(action, $"{lx.ButtonText}?", lx.WhatItIs, lx.WhatChanges, AdminNote(), OperatingSystem.IsLinux())
            : new(action, action.ButtonText, "", L("Fix.Err.NotAllowedSetting"), L("Fix.Err.NotAllowedSetting"), Allowed: false),
        RemediationKind.RebootToUefiSetup => new(action, L("Fix.Title.RebootToUefiSetup"),
            L("Fix.Why.RebootToUefiSetup"),
            L("Fix.How.RebootToUefiSetup"),
            AdminNote(L("Fix.Warn.RebootToUefiSetup")),
            OperatingSystem.IsLinux()),
        RemediationKind.EnableLinuxAutoUpdates => new(action, L("Fix.Title.EnableLinuxAutoUpdates"),
            L("Fix.Why.EnableLinuxAutoUpdates"),
            L("Fix.How.EnableLinuxAutoUpdates"),
            AdminNote(), OperatingSystem.IsLinux()),
        RemediationKind.ApplyLinuxSshSetting => Security.LinuxSshFixes.Find(action.Target) is { } ssh
            ? new(action, $"{ssh.ButtonText}?", ssh.WhatItIs, ssh.WhatWillHappen, AdminNote(), OperatingSystem.IsLinux())
            : new(action, action.ButtonText, "", L("Fix.Err.NotAllowedSshSetting"), L("Fix.Err.NotAllowedSshSetting"), Allowed: false),
        RemediationKind.RepairWindowsSystemFiles => new(action, L("Fix.Title.RepairWindowsSystemFiles"),
            L("Fix.Why.RepairWindowsSystemFiles"),
            L("Fix.How.RepairWindowsSystemFiles"),
            AdminNote(L("Fix.Warn.MayNeedRestart")), true),
        RemediationKind.AnalyzeComponentStore => new(action, L("Fix.Title.AnalyzeComponentStore"),
            L("Fix.Why.AnalyzeComponentStore"),
            L("Fix.How.AnalyzeComponentStore"), AdminNote(), true),
        RemediationKind.CleanUpComponentStore => new(action, L("Fix.Title.CleanUpComponentStore"),
            L("Fix.Why.CleanUpComponentStore"),
            L("Fix.How.CleanUpComponentStore"),
            AdminNote(L("Fix.Warn.CleanUpComponentStore")), true),
        RemediationKind.RepairComponentStoreFromImage => new(action, L("Fix.Title.RepairComponentStoreFromImage"),
            L("Fix.Why.RepairComponentStoreFromImage", label),
            L("Fix.How.RepairComponentStoreFromImage"),
            WindowsRepair.IsImagePath(action.Target)
                ? AdminNote(L("Fix.Warn.RepairComponentStoreFromImage"))
                : L("Fix.Err.NotWindowsImage"),
            WindowsRepair.IsImagePath(action.Target)),
        RemediationKind.InstallUpdate => new(action, L("Fix.Title.InstallItem", label),
            L("Fix.Why.InstallUpdate"),
            L("Fix.How.InstallUpdate"),
            Guid.TryParse(action.Target, out _) ? L("Fix.Warn.InstallUpdate")
                : L("Fix.Err.NoUpdateId"),
            Guid.TryParse(action.Target, out _)),
        _ => null,
    };

    private RemediationPlan PlanOptimizeSsd(AreaAction action, string label)
    {
        var dl = DriveLetters(action.Target);
        var hasLetters = dl.Length > 0;
        return new(action, L("Fix.Title.OptimizeSsd", label),
            L("Fix.Why.OptimizeSsd"),
            hasLetters ? L("Fix.How.OptimizeSsd", string.Join(",", dl.ToCharArray())) : L("Fix.How.NothingWillRun"),
            hasLetters ? AdminNote() : L("Fix.Err.NoDriveLetterToOptimize"),
            hasLetters);
    }

    private RemediationPlan? PlanSettingsAndDev(AreaAction action, string label, bool remoteDisplay) => action.Kind switch
    {
        RemediationKind.ApplySecuritySetting => Security.SecurityFixes.Find(action.Target) is { } sf
            ? new(action, $"{sf.ButtonText}?", sf.WhatItIs, sf.WhatHappens, sf.Caveat, true)
            : new(action, action.ButtonText, "", L("Fix.Err.NotAllowedSetting"), L("Fix.Err.NotAllowedSetting"), Allowed: false),
        RemediationKind.InstallBiosUpdate => PlanInstallBiosUpdate(action, label),
        RemediationKind.OpenSettings => PlanOpenSettings(action, label, remoteDisplay),
        RemediationKind.EnableStorageSense => new(action, L("Fix.Title.EnableStorageSense"),
            L("Fix.Why.EnableStorageSense"),
            string.IsNullOrWhiteSpace(action.Target)
                ? L("Fix.How.EnableStorageSense")
                : L("Fix.How.EnableStorageSenseTarget", action.Target),
            L("Fix.Warn.EnableStorageSense"), true),
        RemediationKind.DisableOfficeAddin => Office.OfficeAddins.TryParseTarget(action.Target, out var officeApp, out _)
            ? new(action, L("Fix.Title.DisableOfficeAddin", label),
                L("Fix.Why.DisableOfficeAddin", officeApp),
                L("Fix.How.DisableOfficeAddin", officeApp),
                L("Fix.Warn.DisableOfficeAddin"), true)
            : new(action, action.ButtonText, "", L("Fix.Err.NotOfficeAddin"), L("Fix.Err.NotOfficeAddin"), Allowed: false),
        RemediationKind.ResetMaxProcessorState => new(action, L("Fix.Title.ResetMaxProcessorState"),
            L("Fix.Why.ResetMaxProcessorState"),
            L("Fix.How.ResetMaxProcessorState"),
            null, true),
        RemediationKind.MovePackageCacheToDevDrive => DevDrivePackageCaches.TryParseActionTarget(action.Target, out var cacheSpec, out var cacheFolder)
            ? new(action, L("Fix.Title.MovePackageCache", cacheSpec.ToolName),
                L("Fix.Why.MovePackageCache", cacheSpec.EnvVar, cacheFolder),
                L("Fix.How.MovePackageCache", cacheSpec.EnvVar, cacheFolder),
                null, true)
            : new(action, action.ButtonText, "", L("Fix.Err.CacheNotAllowed"), L("Fix.Err.CacheNotAllowed"), Allowed: false),
        RemediationKind.CreatePersistentDevDrive => new(action, L("Fix.Title.CreateDevDrive"),
            L("Fix.Why.CreateDevDrive"),
            L("Fix.How.CreateDevDrive"),
            AdminNote(L("Fix.Warn.CreateDevDrive")), true),
        RemediationKind.InstallDotNetSdk => IsAllowedDotNetSdkPackage(action.Target)
            ? new(action, L("Fix.Title.InstallDotNetSdk", DotNetSdkDisplayName(action.Target)),
                L("Fix.Why.InstallDotNetSdk", DotNetSdkDisplayName(action.Target), action.Target),
                L("Fix.How.InstallDotNetSdk"),
                L("Fix.Warn.InstallDotNetSdk"), true)
            : new(action, action.ButtonText, "", L("Fix.Err.DotNetSdkNotAllowed"), L("Fix.Err.DotNetSdkNotAllowed"), Allowed: false),
        RemediationKind.EnableSystemProtection => DriveLetters(action.Target) is { Length: 1 } spDrive
            ? new(action, L("Fix.Title.EnableSystemProtection", spDrive),
                L("Fix.Why.EnableSystemProtection"),
                L("Fix.How.EnableSystemProtection", spDrive),
                AdminNote(L("Fix.Warn.EnableSystemProtection")), true)
            : new(action, action.ButtonText, "", L("Fix.Err.InvalidDriveLetter"), L("Fix.Err.InvalidDriveLetter"), Allowed: false),
        RemediationKind.DisableStartupItem => Startup.StartupFix.Plan(action, label, AdminNote()),
        RemediationKind.UninstallProgram => Startup.StartupUninstall.Plan(action, AdminNote()),
        RemediationKind.EnlargeRestorePointStorage => DriveLetters(action.Target) is { Length: 1 } ssDrive
            ? new(action, L("Fix.Title.EnlargeRestorePointStorage", ssDrive),
                L("Fix.Why.EnlargeRestorePointStorage", ssDrive),
                L("Fix.How.ResizeShadowStorage", ShadowStorageSize.TargetPercent, ssDrive),
                AdminNote(L("Fix.Warn.FilesUntouched")), true)
            : new(action, action.ButtonText, "", L("Fix.Err.InvalidDriveLetter"), L("Fix.Err.InvalidDriveLetter"), Allowed: false),
        RemediationKind.CreateRestorePoint => DriveLetters(action.Target) is { Length: 1 } rpDrive
            ? new(action, L("Fix.Title.CreateRestorePoint", rpDrive),
                L("Fix.Why.CreateRestorePoint"),
                L("Fix.How.CreateRestorePoint", rpDrive),
                AdminNote(L("Fix.Warn.CreateRestorePoint")), true)
            : new(action, action.ButtonText, "", L("Fix.Err.InvalidDriveLetter"), L("Fix.Err.InvalidDriveLetter"), Allowed: false),
        _ => null,
    };

    private RemediationPlan PlanInstallBiosUpdate(AreaAction action, string label)
    {
        var title = string.IsNullOrWhiteSpace(label)
            ? L("Fix.Title.UpdateBiosLatest")
            : L("Fix.Title.UpdateBiosVersion", label.StartsWith("BIOS ", StringComparison.OrdinalIgnoreCase) ? label[5..].Trim() : label);
        var warning = bios is null
            ? L("Fix.Err.BiosUnavailable")
            : AdminNote(L("Fix.Warn.InstallBiosUpdate"));
        return new(action, title,
            L("Fix.Why.InstallBiosUpdate"),
            L("Fix.How.InstallBiosUpdate"),
            warning, bios is not null);
    }

    private RemediationPlan PlanOpenSettings(AreaAction action, string label, bool remoteDisplay = false)
    {
        var allowedUri = Optimizations.MemoryCommandAllowlist.IsAllowedSettingsUri(action.Target);
        var remote = IsRemoteSession || remoteDisplay;
        var warning = openUri is null
            ? L("Fix.Err.SettingsUnavailable")
            : !allowedUri ? L("Fix.Err.SettingsLinkNotAllowed")
            : remote ? L("Fix.Warn.OpenSettingsRemote")
            : null;
        return new(action,
            remote ? L("Fix.Title.OpenSettingsRemote", label) : L("Fix.Title.OpenSettingsLocal", label),
            L("Fix.Why.OpenSettings"),
            remote ? L("Fix.How.OpenSettingsRemote", label) : L("Fix.How.OpenSettingsLocal", label),
            warning, openUri is not null && allowedUri);
    }

    private static bool IsAudioKind(RemediationKind kind) => kind is
        RemediationKind.UnmuteAudioEndpoint or RemediationKind.RaiseAudioVolume or RemediationKind.SetDefaultAudioEndpoint
        or RemediationKind.EnableAudioEndpoint or RemediationKind.ResetAudioFormat or RemediationKind.ToggleAudioEnhancements
        or RemediationKind.UnmuteAudioSession or RemediationKind.AllowCapturePrivacy or RemediationKind.CloseAudioHolder
        or RemediationKind.StartAudioServices or RemediationKind.RestartAudioServices or RemediationKind.SetAudioServicesAutomatic
        or RemediationKind.EvenAudioBalance;

    /// <summary>The Sound fixes. A dialog fix's Target before the choice ("output", or the busy device) is allowed: Go waits for the choice.</summary>
    private RemediationPlan PlanAudio(AreaAction action, string label)
    {
        var unavailable = GetAudioUnavailableReason(action.Kind);
        var t = action.Target;
        var device = Audio.AudioTargets.TrySplit(t, out var id, out var rest);
        return PlanAudioEndpoint(action, label, unavailable, t, device, id, rest)
            ?? PlanAudioServiceOrApp(action, label, unavailable, t, device, rest)
            ?? new(action, action.ButtonText, "", "", null, false);
    }

    private string? GetAudioUnavailableReason(RemediationKind kind)
    {
        // The Windows Audio service fixes go through the Agent only; the rest need the sound devices.
        if (audio is null || (!audio.Available && !Audio.AudioFixService.IsServiceFix(kind)))
            return L("Fix.Err.AudioUnavailable");
        if (Audio.AudioFixService.NeedsPolicyConfig(kind) && !audio.CanChangeSettings)
            return L("Fix.Err.AudioPolicyUnavailable");
        return null;
    }

    private static RemediationPlan BuildAudioPlan(AreaAction action, string? unavailable, string title, string what, string happens, string? warning, bool valid) =>
        new(action, title, what, happens, unavailable ?? (valid ? warning : L("Fix.Err.NotAudioDevice")), unavailable is null && valid);

    private RemediationPlan? PlanAudioEndpoint(AreaAction action, string label, string? unavailable, string t, bool device, string id, string rest) => action.Kind switch
    {
        RemediationKind.UnmuteAudioEndpoint => BuildAudioPlan(action, unavailable, L("Fix.Title.UnmuteAudio", label),
            Audio.AudioTargets.FlowOf(id) == Audio.AudioFlow.Input ? L("Fix.Why.UnmuteAudioInput", label) : L("Fix.Why.UnmuteAudioOutput", label),
            L("Fix.How.UnmuteAudio"), null, device && rest.Length == 0),
        RemediationKind.RaiseAudioVolume => PlanRaiseAudioVolume(action, label, unavailable, device, id, rest),
        RemediationKind.EvenAudioBalance => BuildAudioPlan(action, unavailable, L("Fix.Title.EvenAudioBalance", label),
            L("Fix.Why.EvenAudioBalance", label),
            L("Fix.How.EvenAudioBalance"), null, device && rest.Length == 0),
        RemediationKind.SetDefaultAudioEndpoint => PlanSetDefaultAudioEndpoint(action, label, unavailable, t),
        RemediationKind.EnableAudioEndpoint => BuildAudioPlan(action, unavailable, L("Fix.Title.EnableAudio", label),
            L("Fix.Why.EnableAudio", label),
            L("Fix.How.EnableAudio"), null, device && rest.Length == 0),
        RemediationKind.ResetAudioFormat => BuildAudioPlan(action, unavailable, L("Fix.Title.ResetAudioFormat", label),
            L("Fix.Why.ResetAudioFormat", label),
            L("Fix.How.ResetAudioFormat"), null, device && rest.Length == 0),
        RemediationKind.ToggleAudioEnhancements => PlanToggleAudioEnhancements(action, label, unavailable, device, rest),
        _ => null,
    };

    private static RemediationPlan PlanRaiseAudioVolume(AreaAction action, string label, string? unavailable, bool device, string id, string rest)
    {
        var input = Audio.AudioTargets.FlowOf(id) == Audio.AudioFlow.Input;
        return BuildAudioPlan(action, unavailable,
            input ? L("Fix.Title.RaiseMicLevel", label) : L("Fix.Title.RaiseVolume", label),
            input ? L("Fix.Why.RaiseMicLevel", label) : L("Fix.Why.RaiseVolume", label),
            L("Fix.How.RaiseAudioLevel", input ? "80" : "50"), null, device && rest.Length == 0);
    }

    private static RemediationPlan PlanSetDefaultAudioEndpoint(AreaAction action, string label, string? unavailable, string t)
    {
        if (t is Audio.AudioTargets.Output or Audio.AudioTargets.Input)
        {
            var isInput = t == Audio.AudioTargets.Input;
            return BuildAudioPlan(action, unavailable,
                isInput ? L("Fix.Title.ChooseMic") : L("Fix.Title.ChooseOutput"),
                isInput ? L("Fix.Why.ChooseMic") : L("Fix.Why.ChooseOutput"),
                L("Fix.How.ChooseDefaultAudio"), null, true);
        }
        var calls = t.EndsWith(Audio.AudioTargets.CallsSuffix, StringComparison.Ordinal);
        var deviceId = calls ? t[..^Audio.AudioTargets.CallsSuffix.Length] : t;
        var isInputDevice = Audio.AudioTargets.FlowOf(deviceId) == Audio.AudioFlow.Input;
        var why = (isInputDevice, calls) switch
        {
            (true, true) => L("Fix.Why.MakeDefaultInputCalls", label),
            (true, false) => L("Fix.Why.MakeDefaultInput", label),
            (false, true) => L("Fix.Why.MakeDefaultOutputCalls", label),
            (false, false) => L("Fix.Why.MakeDefaultOutput", label),
        };
        return BuildAudioPlan(action, unavailable, L("Fix.Title.MakeDefaultAudio", label),
            why,
            L("Fix.How.MakeDefaultAudio"), null, Audio.AudioTargets.IsEndpointId(deviceId));
    }

    private static RemediationPlan PlanToggleAudioEnhancements(AreaAction action, string label, string? unavailable, bool device, string rest)
    {
        var off = rest == Audio.AudioTargets.Off;
        return BuildAudioPlan(action, unavailable,
            off ? L("Fix.Title.AudioEnhancementsOff", label) : L("Fix.Title.AudioEnhancementsOn", label),
            off ? L("Fix.Why.AudioEnhancementsOff", label) : L("Fix.Why.AudioEnhancementsOn", label),
            off ? L("Fix.How.AudioEnhancementsOff") : L("Fix.How.AudioEnhancementsOn"),
            L("Fix.Warn.AudioEnhancements"),
            device && rest is Audio.AudioTargets.Off or Audio.AudioTargets.On);
    }

    private RemediationPlan? PlanAudioServiceOrApp(AreaAction action, string label, string? unavailable, string t, bool device, string rest) => action.Kind switch
    {
        RemediationKind.UnmuteAudioSession => BuildAudioPlan(action, unavailable, L("Fix.Title.UnmuteAudioSession", rest),
            L("Fix.Why.UnmuteAudioSession", rest),
            L("Fix.How.UnmuteAudioSession"), null, device && Session.AgentScripts.IsProcessName(rest)),
        RemediationKind.AllowCapturePrivacy => PlanAllowCapturePrivacy(action, unavailable, t),
        RemediationKind.StartAudioServices => BuildAudioPlan(action, unavailable, L("Fix.Title.StartAudioServices"),
            L("Fix.Why.StartAudioServices"),
            L("Fix.How.StartAudioServices"), AdminNote(), t.Length == 0),
        RemediationKind.RestartAudioServices => BuildAudioPlan(action, unavailable, L("Fix.Title.RestartAudioServices"),
            L("Fix.Why.RestartAudioServices"),
            L("Fix.How.RestartAudioServices"),
            AdminNote(L("Fix.Warn.RestartAudioServices")), t.Length == 0),
        RemediationKind.SetAudioServicesAutomatic => BuildAudioPlan(action, unavailable, L("Fix.Title.SetAudioServicesAutomatic"),
            L("Fix.Why.SetAudioServicesAutomatic"),
            L("Fix.How.SetAudioServicesAutomatic"),
            AdminNote(), t.Length == 0),
        RemediationKind.CloseAudioHolder => PlanCloseAudioHolder(action, label, unavailable, device, rest),
        _ => null,
    };

    private static RemediationPlan PlanAllowCapturePrivacy(AreaAction action, string? unavailable, string t)
    {
        var isCamera = Audio.CapturePrivacy.IsCapability(t) && string.Equals(Audio.CapturePrivacy.Thing(t), "Camera", StringComparison.OrdinalIgnoreCase);
        return BuildAudioPlan(action, unavailable,
            isCamera ? L("Fix.Title.AllowCameraAccess") : L("Fix.Title.AllowMicAccess"),
            isCamera ? L("Fix.Why.AllowCameraAccess") : L("Fix.Why.AllowMicAccess"),
            isCamera ? L("Fix.How.AllowCameraAccess") : L("Fix.How.AllowMicAccess"),
            L("Fix.Warn.AllowCapturePrivacy"), Audio.CapturePrivacy.IsCapability(t));
    }

    private static RemediationPlan PlanCloseAudioHolder(AreaAction action, string label, string? unavailable, bool device, string rest)
    {
        if (device && rest.Length == 0)
            return BuildAudioPlan(action, unavailable, L("Fix.Title.CloseAudioHolderPick"), L("Fix.Why.CloseAudioHolderPick", label),
                L("Fix.How.CloseAudioHolderPick"), L("Fix.Warn.CloseAudioHolderPick"), true);
        if (!device || !Session.AgentScripts.IsProcessName(rest) || ProcessProtection.IsProtected(rest))
            return new(action, L("Fix.Title.CloseApp", rest), "", L("Fix.How.AppCannotBeClosed"), L("Fix.Warn.AppProtected", rest), false);
        var holder = new AreaAction(RemediationKind.EndProcessGroup, action.ButtonText, rest, rest);
        return BuildAudioPlan(action, unavailable, L("Fix.Title.CloseApp", rest), L("Fix.Why.CloseAudioHolder", rest, label),
            L("Fix.How.CloseAudioHolder", PlanEndProcess(holder, rest).WhatWillHappen), L("Fix.Warn.UnsavedWorkLost"), true);
    }

    private static RemediationPlan PlanEndProcess(AreaAction action, string label)
    {
        if (ProcessProtection.IsProtected(action.Target))
        {
            return new(
                action,
                L("Fix.Title.EndProcess", label),
                L("Fix.Why.ProtectedProcess", label),
                L("Fix.How.ProtectedProcess"),
                L("Fix.Warn.ProtectedProcess", label),
                Allowed: false);
        }

        return new(
            action,
            L("Fix.Title.EndProcess", label),
            L("Fix.Why.EndProcess", action.Target),
            L("Fix.How.EndProcess"),
            L("Fix.Warn.UnsavedWorkLost"),
            Allowed: true);
    }

    public async Task<RemediationResult> ExecuteAsync(AreaAction action, CancellationToken ct = default, string origin = "")
    {
        var actor = Actor;
        var plan = Plan(action);
        Log($"{actor} requested {action.Kind} target='{action.Target}'");

        var result = plan.Allowed
            ? await ExecutePlannedActionAsync(action, plan, actor, ct).ConfigureAwait(false)
            : new(false, plan.Warning ?? L("Fix.Err.ActionNotAllowed"));

        if (action.Kind == RemediationKind.OptimizeSsd && result.Success)
            TryRecordRetrim(action.Target);

        RecordCompleted(
            actor,
            action.Kind,
            action.TargetLabel.Length > 0 ? action.TargetLabel : action.Target,
            result.Success,
            result.Message,
            result.FreedDiskBytes,
            result.RemovedFiles,
            result.FreedMemoryBytes,
            result.UpdatesInstalled,
            origin,
            result.Skipped);
        return result;
    }

    private async Task<RemediationResult> ExecutePlannedActionAsync(AreaAction action, RemediationPlan plan, string actor, CancellationToken ct)
    {
        try
        {
            var before = await CaptureBeforeAsync(action, ct).ConfigureAwait(false);
            var result = await RunActionAsync(action, ct).ConfigureAwait(false);
            if (result.Success)
                RecordExecutionJournal(action, plan, actor, before, result);
            return result;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return new(false, L("Fix.Outcome.Cancelled"));
        }
        catch (Exception ex)
        {
            LogError($"{action.Kind} failed: {ex}");
            return new(false, L("Fix.Fail.CouldNotCompleteWithHint", action.ButtonText, ElevationService.AdminRepairHint));
        }
        finally
        {
            if (!IsReadOnly(action.Kind)) ForgetReads();
        }
    }

    private void RecordExecutionJournal(AreaAction action, RemediationPlan plan, string actor, Changes.ChangeRecord? before, RemediationResult result)
    {
        if (before is not null)
            TryAddJournalRecord(before);
        if (ShouldJournalPermanent(action.Kind, result))
            TryAddJournalRecord(Changes.Undoability.Permanent($"{action.Kind}:{action.Target}:{Guid.NewGuid():N}", $"{plan.Label()}: {result.Message}", actor, needsRestart: result.RestartNeeded));
    }

    private static bool ShouldJournalPermanent(RemediationKind kind, RemediationResult result)
    {
        // Permanent changes are journaled too, so "Undo all" can say what it left as is. Update checks that installed nothing changed nothing.
        // Temp cleanup writes its own TempFiles record (with the amount freed), and InstallAllVendorDrivers writes one permanent record per installed package.
        if (Changes.Undoability.Of(kind) != Changes.UndoSupport.None
            || kind is RemediationKind.CleanTempFiles or RemediationKind.InstallAllVendorDrivers)
            return false;
        var isUpdateKind = kind is RemediationKind.CheckAndInstallWindowsUpdates or RemediationKind.CheckAndInstallDriverUpdates
            or RemediationKind.InstallUpdate or RemediationKind.InstallBiosUpdate or RemediationKind.InstallLinuxFirmware or RemediationKind.ReinstallVendorDriver;
        return !isUpdateKind || result.UpdatesInstalled > 0;
    }

    private void TryAddJournalRecord(Changes.ChangeRecord record)
    {
        try { journal?.Add(record); }
        catch (Exception ex) { Log($"journal: {ex.Message}"); }
    }

    private void TryRecordRetrim(string target)
    {
        try { retrimLog?.Record(target, DateTimeOffset.Now); }
        catch (Exception ex) { Log($"retrim log: {ex.Message}"); }
    }

    /// <summary>Records a completed remediation (including post-reboot verification) and notifies <see cref="ActionCompleted"/> listeners.</summary>
    public RemediationRecord RecordCompleted(
        string actor,
        RemediationKind kind,
        string target,
        bool success,
        string message,
        long freedDiskBytes = 0,
        int removedFiles = 0,
        long freedMemoryBytes = 0,
        int updatesInstalled = 0,
        string origin = "",
        bool skipped = false)
    {
        var rec = new RemediationRecord(
            DateTime.Now,
            actor,
            kind,
            target,
            success,
            message,
            freedDiskBytes,
            removedFiles,
            freedMemoryBytes,
            updatesInstalled,
            origin,
            skipped);
        lock (_gate)
        {
            _recent.Insert(0, rec);
            if (_recent.Count > MaxRecent) _recent.RemoveAt(_recent.Count - 1);
            _recentSnapshot = _recent.ToArray();
        }
        Log($"AUDIT when={rec.When:O} actor='{actor}' kind={kind} target='{target}' success={success} skipped={skipped} freedDisk={freedDiskBytes} freedMem={freedMemoryBytes} message='{message}'");
        try { ActionCompleted?.Invoke(rec); } catch (Exception ex) { LogError($"ActionCompleted handler failed: {ex}"); }
        return rec;
    }

    private async Task<RemediationResult> RunActionAsync(AreaAction action, CancellationToken ct) => action.Kind switch
    {
        RemediationKind.CheckAndInstallDriverUpdates => await RunWindowsUpdateAsync(driversOnly: true, ct).ConfigureAwait(false),
        RemediationKind.ReinstallVendorDriver => await RunReinstallVendorDriverAsync(action, ct).ConfigureAwait(false),
        RemediationKind.InstallAllVendorDrivers => await RunInstallAllVendorDriversAsync(action, ct).ConfigureAwait(false),
        RemediationKind.CheckAndInstallWindowsUpdates => PendingUpdates.TryParseCloseAndUpdateTarget(action.Target, out var closeProcs)
            ? await RunCloseAndWindowsUpdateAsync(closeProcs, ct).ConfigureAwait(false)
            : await RunWindowsUpdateAsync(driversOnly: false, ct).ConfigureAwait(false),
        RemediationKind.RestartDevice => await RunPnpUtilAsync(["/restart-device", action.Target], L("Fix.Outcome.RestartedDevice", Display(action)), L("Fix.Fail.RestartDeviceAdmin", Display(action)), ct, L("Fix.Fail.RestartDevice", Display(action))).ConfigureAwait(false),
        RemediationKind.EnableDevice => await RunPnpUtilAsync(["/enable-device", action.Target], L("Fix.Outcome.EnabledDevice", Display(action)), L("Fix.Fail.EnableDeviceAdmin", Display(action)), ct, L("Fix.Fail.EnableDevice", Display(action))).ConfigureAwait(false),
        RemediationKind.ScanHardwareChanges => await RunPnpUtilAsync(["/scan-devices"], L("Fix.Outcome.ScannedHardware"), L("Fix.Fail.ScanHardwareChanges"), ct).ConfigureAwait(false),

        RemediationKind.SetBalancedPowerPlan => OperatingSystem.IsWindows()
            ? await RunSimpleAsync(
                SystemCommandRunner.SystemTool("powercfg.exe"),
                ["/setactive", BalancedPlanGuid],
                L("Fix.Outcome.PowerPlanBalanced"),
                L("Fix.Fail.PowerPlan"),
                ct).ConfigureAwait(false)
            : await RunSimpleAsync(
                "powerprofilesctl",
                ["set", "balanced"],
                L("Fix.Outcome.PowerProfileBalanced"),
                L("Fix.Fail.PowerProfile"),
                ct).ConfigureAwait(false),

        RemediationKind.DisableFastStartup => Apply(s => s.SetFastStartup(0),
            L("Fix.Outcome.FastStartupOff"),
            L("Fix.Fail.DisableFastStartup")),

        RemediationKind.SetHpBatteryChargeLimit => Battery.HpBatteryCharge.TryParseTarget(action.Target, out var hpSetName, out var hpSetValue)
            ? await RunAgentScriptAsync(AgentScripts.Of(AgentScripts.HpBatterySet, hpSetName, hpSetValue),
                L("Fix.Outcome.HpBatteryLimited", hpSetName, hpSetValue),
                L("Fix.Fail.HpBattery"), ct).ConfigureAwait(false)
            : new(false, L("Fix.Err.NotHpBatterySetting")),

        RemediationKind.ScheduleCleanRestart => await RunScheduleCleanRestartAsync(action, ct).ConfigureAwait(false),

        RemediationKind.CancelScheduledRestart => await RunCancelScheduledRestartAsync(ct).ConfigureAwait(false),

        RemediationKind.EndProcessGroup => await RunEndProcessAsync(action, ct).ConfigureAwait(false),

        RemediationKind.DisableSystemProxy => Apply(s => s.SetUserProxyEnable(0),
            L("Fix.Outcome.SystemProxyOff"),
            L("Fix.Fail.DisableSystemProxy")),

        RemediationKind.FlushDnsAndRenewIp => await RunFlushAndRenewAsync(ct).ConfigureAwait(false),

        RemediationKind.SetPublicDns => Apply(s => s.SetAdapterDns(AdapterName(action.Target), PublicDns),
            L("Fix.Outcome.ConfiguredPublicDns", Display(action)),
            L("Fix.Fail.SetPublicDns", Display(action))),

        RemediationKind.ResetDhcpDns => Apply(s => s.SetAdapterDns(AdapterName(action.Target), []),
            L("Fix.Outcome.ResetDhcpDns", Display(action)),
            L("Fix.Fail.ResetDhcpDns", Display(action))),

        RemediationKind.CleanTempFiles => await RunCleanTempFilesAsync(ct).ConfigureAwait(false),

        RemediationKind.DeleteDuplicateFiles => await RunDeleteDuplicateFilesAsync(action, ct).ConfigureAwait(false),

        RemediationKind.DeleteLargeFile => await RunDeleteLargeFileAsync(action, ct).ConfigureAwait(false),

        RemediationKind.ApplySecuritySetting => Security.SecurityFixes.Find(action.Target) is { } sf
            ? await RunSecurityFixAsync(sf, ct).ConfigureAwait(false)
            : new(false, L("Fix.Err.NotAllowedSetting")),

        RemediationKind.RepairComponentStore or RemediationKind.RepairSystemFiles or RemediationKind.AnalyzeComponentStore
            or RemediationKind.CleanUpComponentStore or RemediationKind.RepairComponentStoreFromImage
            or RemediationKind.RepairWindowsSystemFiles
            => ToResult(LastRepair = await RepairAsync(action, RepairProgress, ct).ConfigureAwait(false)),

        RemediationKind.InstallUpdate => await RunInstallUpdateAsync(action, ct).ConfigureAwait(false),

        RemediationKind.RestartLinuxService => AdminCommandAllowlist.IsServiceUnitName(action.Target)
            ? await RunRestartLinuxServiceAsync(action.Target!, ct).ConfigureAwait(false)
            : new(false, L("Fix.Err.NotServiceName")),

        RemediationKind.ResetFailedLinuxService => AdminCommandAllowlist.IsServiceUnitName(action.Target)
            ? await RunAdminSimpleAsync("systemctl", ["reset-failed", "--", action.Target!],
                L("Fix.Outcome.ClearedFailedService", action.Target),
                L("Fix.Fail.ClearFailedService", action.Target), ct).ConfigureAwait(false)
            : new(false, L("Fix.Err.NotServiceName")),

        RemediationKind.EnableLinuxFirewall => await RunAdminSimpleAsync("ufw", ["--force", "enable"], L("Fix.Outcome.FirewallEnabled"),
            L("Fix.Fail.FirewallEnable"), ct).ConfigureAwait(false),

        RemediationKind.SyncSystemClock => OperatingSystem.IsLinux()
            ? await RunAdminSimpleAsync("timedatectl", ["set-ntp", "true"], L("Fix.Outcome.ClockSyncLinux"),
                L("Fix.Fail.ClockSyncLinux"), ct).ConfigureAwait(false)
            : await RunAdminSimpleAsync("w32tm.exe", ["/resync", "/force"], L("Fix.Outcome.ClockSyncWindows"),
                L("Fix.Fail.ClockSyncWindows"), ct).ConfigureAwait(false),

        RemediationKind.InstallLinuxDrivers => await RunInstallLinuxDriversAsync(ct).ConfigureAwait(false),

        RemediationKind.InstallLinuxTool => await RunInstallLinuxToolAsync(action, ct).ConfigureAwait(false),

        RemediationKind.InstallLinuxFirmware => await RunInstallLinuxFirmwareAsync(ct).ConfigureAwait(false),
        RemediationKind.InstallLinuxUpdates => await RunInstallLinuxUpdatesAsync(ct).ConfigureAwait(false),

        RemediationKind.ApplyLinuxSysctl => Security.LinuxSysctlFixes.Find(action.Target) is { } lx
            ? await RunAgentScriptAsync(AgentScripts.Of(AgentScripts.LinuxSysctl, lx.Key), lx.Done,
                L("Fix.Fail.LinuxSysctl", lx.Label), ct).ConfigureAwait(false)
            : new(false, L("Fix.Err.NotLinuxSysctl")),

        RemediationKind.RebootToUefiSetup => await RunRebootToUefiSetupAsync(ct).ConfigureAwait(false),
        RemediationKind.EnableLinuxAutoUpdates => await RunEnableLinuxAutoUpdatesAsync(ct).ConfigureAwait(false),
        RemediationKind.ApplyLinuxSshSetting => await RunApplyLinuxSshSettingAsync(action, ct).ConfigureAwait(false),

        RemediationKind.DisableDeviceWake => await RunDisableDeviceWakeAsync(action, ct).ConfigureAwait(false),

        RemediationKind.DisableWakeTimer => DeviceWake.IsSafeTaskPath(action.Target)
            ? await RunAgentScriptAsync(
                AgentScripts.Of(AgentScripts.TaskWakeToRun, action.Target, "false"),
                L("Fix.Outcome.WakeTimerStopped", Display(action)),
                L("Fix.Fail.WakeTimer", action.Target),
                ct).ConfigureAwait(false)
            : new(false, L("Fix.Err.NotWakeTimerTask")),

        RemediationKind.InstallBiosUpdate => await RunInstallBiosUpdateAsync(action, ct).ConfigureAwait(false),

        RemediationKind.OptimizeSsd => await RunAgentScriptAsync(
            AgentScripts.Of(AgentScripts.OptimizeVolume, DriveLetters(action.Target)),
            L("Fix.Outcome.OptimizedSsd", Display(action)),
            L("Fix.Fail.OptimizeSsd", Display(action)),
            ct, OptimizeTimeout).ConfigureAwait(false),

        RemediationKind.OpenSettings => RunOpenSettings(action),

        RemediationKind.EnableStorageSense => RunEnableStorageSense(action),
        RemediationKind.DisableOfficeAddin => RunDisableOfficeAddin(action),

        RemediationKind.EnableSystemProtection => DriveLetters(action.Target) is { Length: 1 } spDrive
            ? await RunAgentScriptAsync(
                AgentScripts.Of(AgentScripts.SystemProtection, "enable", spDrive),
                L("Fix.Outcome.SystemProtectionOn", spDrive),
                L("Fix.Fail.EnableSystemProtection", spDrive),
                ct).ConfigureAwait(false)
            : new(false, L("Fix.Err.InvalidDriveLetter")),

        RemediationKind.CreateRestorePoint => await RunCreateRestorePointAsync(action, ct).ConfigureAwait(false),

        RemediationKind.DisableStartupItem => await Startup.StartupFix.RunAsync(memory, action.Target, StartupLabel(action), ct).ConfigureAwait(false),
        RemediationKind.UninstallProgram => await Startup.StartupUninstall.RunAsync(memory, action.Target, Log, ct).ConfigureAwait(false),

        RemediationKind.EnlargeRestorePointStorage => await RunEnlargeRestorePointStorageAsync(action, ct).ConfigureAwait(false),

        RemediationKind.ResetMaxProcessorState => await RunResetMaxProcessorStateAsync(action, ct).ConfigureAwait(false),

        RemediationKind.MovePackageCacheToDevDrive => RunMovePackageCacheToDevDrive(action),

        RemediationKind.CreatePersistentDevDrive => await RunCreatePersistentDevDriveAsync(action, ct).ConfigureAwait(false),

        RemediationKind.InstallDotNetSdk => await RunInstallDotNetSdkAsync(action, ct).ConfigureAwait(false),

        RemediationKind.CloseAudioHolder => await RunCloseAudioHolderAsync(action, ct).ConfigureAwait(false),

        RemediationKind.UnmuteAudioEndpoint or RemediationKind.RaiseAudioVolume or RemediationKind.SetDefaultAudioEndpoint
            or RemediationKind.EnableAudioEndpoint or RemediationKind.ResetAudioFormat or RemediationKind.ToggleAudioEnhancements
            or RemediationKind.UnmuteAudioSession or RemediationKind.AllowCapturePrivacy
            or RemediationKind.StartAudioServices or RemediationKind.RestartAudioServices or RemediationKind.SetAudioServicesAutomatic
            or RemediationKind.EvenAudioBalance => await RunAudioAsync(action, ct).ConfigureAwait(false),

        _ => new(false, L("Fix.Err.UnsupportedAction")),
    };

    /// <summary>A Sound fix: the service journals each value it changed (a picker change can change up to three roles).</summary>
    private async Task<RemediationResult> RunAudioAsync(AreaAction action, CancellationToken ct)
    {
        if (audio is null) return new(false, L("Fix.Err.AudioUnavailable"));
        var o = await audio.RunAsync(action, Actor, ct).ConfigureAwait(false);
        foreach (var c in o.Changes)
            try { journal?.Add(c); } catch (Exception ex) { Log($"journal: {ex.Message}"); }
        return new(o.Success, o.Message);
    }

    private async Task<RemediationResult> RunCreateRestorePointAsync(AreaAction action, CancellationToken ct)
    {
        var drive = DriveLetters(action.Target);
        if (drive.Length != 1)
            return new(false, L("Fix.Err.InvalidDriveLetter"));
        var pr = await commands.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.SystemProtection, "checkpoint", drive), null, ct).ConfigureAwait(false);
        if (pr is not { ExitCode: 0 })
            return new(false, Failure(pr, L("Fix.Fail.CreateRestorePoint", drive)));
        if (!string.IsNullOrWhiteSpace(pr.StdOut))
        {
            try
            {
                using var doc = System.Text.Json.JsonDocument.Parse(pr.StdOut);
                if (doc.RootElement.TryGetProperty("Created", out var createdProp) && createdProp.ValueKind == System.Text.Json.JsonValueKind.False)
                    return new(true, L("Fix.Outcome.RestorePointSkipped"), Skipped: true);
            }
            catch { /* plain success */ }
        }
        return new(true, L("Fix.Outcome.RestorePointCreated", drive));
    }

    private async Task<RemediationResult> RunEnlargeRestorePointStorageAsync(AreaAction action, CancellationToken ct)
    {
        var drive = DriveLetters(action.Target);
        if (drive.Length != 1)
            return new(false, L("Fix.Err.InvalidDriveLetter"));
        var pr = await commands.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.ShadowStorage, "grow", drive), null, ct).ConfigureAwait(false);
        if (pr is not { ExitCode: 0 })
            return new(false, Failure(pr, L("Fix.Fail.EnlargeRestorePointStorage", drive)));
        return ReadShadowStorageAnswer(pr.StdOut) is { } a
            ? a.Changed
                ? new(true, L("Fix.Outcome.RestorePointStorageGrown", drive, ShadowStorageSize.Describe(a.AfterBytes, a.CapacityBytes), ShadowStorageSize.Describe(a.BeforeBytes, a.CapacityBytes)))
                : new(true, L("Fix.Outcome.RestorePointStorageAlreadyLarge", drive, ShadowStorageSize.Describe(a.BeforeBytes, a.CapacityBytes)))
            : new(true, L("Fix.Outcome.RestorePointStorageGrownSimple", drive));
    }

    /// <summary>The Agent's <see cref="AgentScripts.ShadowStorage"/> answer, or null when it isn't one.</summary>
    public static ShadowStorageAnswer? ReadShadowStorageAnswer(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try { return JsonSerializer.Deserialize<ShadowStorageAnswer>(json); }
        catch (JsonException) { return null; }
    }

    /// <summary>Device busy: closes the chosen app, only while it still has a session on that device, through the End task path.</summary>
    private async Task<RemediationResult> RunCloseAudioHolderAsync(AreaAction action, CancellationToken ct)
    {
        if (!Audio.AudioTargets.TrySplit(action.Target, out var id, out var process) || process.Length == 0) return new(false, L("Fix.Err.PickAppToCloseFirst"));
        if (!Session.AgentScripts.IsProcessName(process) || ProcessProtection.IsProtected(process)) return new(false, L("Fix.Err.ProcessProtectedCannotClose", process));
        if (audio?.SessionsOn(id) is { } sessions && !sessions.Any(x => string.Equals(x.ProcessName, process, StringComparison.OrdinalIgnoreCase)))
            return new(false, L("Fix.Err.ProcessNotUsingAudio", process));
        return await RunEndProcessAsync(new AreaAction(RemediationKind.EndProcessGroup, action.ButtonText, process, process), ct).ConfigureAwait(false);
    }

    public const string DotNet10SdkPackageId = "Microsoft.DotNet.SDK.10";
    public const string DotNet11SdkPackageId = "Microsoft.DotNet.SDK.11";

    public static bool IsAllowedDotNetSdkPackage(string? id) =>
        string.Equals(id?.Trim(), DotNet10SdkPackageId, StringComparison.OrdinalIgnoreCase)
        || string.Equals(id?.Trim(), DotNet11SdkPackageId, StringComparison.OrdinalIgnoreCase);

    private static string DotNetSdkDisplayName(string? id) =>
        string.Equals(id?.Trim(), DotNet11SdkPackageId, StringComparison.OrdinalIgnoreCase)
            ? ".NET 11 SDK"
            : ".NET 10 LTS SDK";

    private async Task<RemediationResult> RunInstallDotNetSdkAsync(AreaAction action, CancellationToken ct)
    {
        if (!IsAllowedDotNetSdkPackage(action.Target))
            return new(false, L("Fix.Err.DotNetSdkOnly10And11"));

        var is11 = string.Equals(action.Target.Trim(), DotNet11SdkPackageId, StringComparison.OrdinalIgnoreCase);
        var pkgId = is11 ? DotNet11SdkPackageId : DotNet10SdkPackageId;
        var majorStr = is11 ? "11" : "10";

        var pr = await commands.RunAgentScriptAsync(
            AgentScripts.Of(AgentScripts.InstallDotNetSdk, majorStr),
            OptimizeTimeout,
            ct).ConfigureAwait(false);

        if (pr is { ExitCode: 0 })
        {
            string? installedVer = null;
            try
            {
                if (!string.IsNullOrWhiteSpace(pr.StdOut))
                {
                    using var doc = System.Text.Json.JsonDocument.Parse(pr.StdOut);
                    if (doc.RootElement.TryGetProperty("SdkVersion", out var sv))
                        installedVer = sv.GetString();
                }
            }
            catch { }
            var verNote = string.IsNullOrWhiteSpace(installedVer) ? pkgId : installedVer;
            return new(true, L("Fix.Outcome.DotNetSdkInstalled", DotNetSdkDisplayName(pkgId), verNote));
        }

        if (SystemCommandRunner.AgentFailure(pr) is { } agentWhy)
            return new(false, agentWhy);
        var detail = FirstUsefulLine(pr?.StdErr) ?? FirstUsefulLine(pr?.StdOut);
        var failMsg = L("Fix.Fail.DotNetSdkInstall", DotNetSdkDisplayName(pkgId));
        return new(false, detail is not null ? $"{failMsg} ({detail})" : Failure(pr, failMsg));
    }

    private async Task<RemediationResult> RunCreatePersistentDevDriveAsync(AreaAction action, CancellationToken ct)
    {
        var tweaks = machineTweaks ?? (commands.ElevatedBridge is { } b ? new AgentMachineTweaks(b, log) : null);
        if (tweaks is null)
            return new(false, L("Fix.Err.DevDriveAdminRequired"));

        var sizeGb = int.TryParse(action.Target, out var parsed) && parsed >= DevDriveRules.MinSizeGb && parsed <= DevDriveRules.MaxSizeGb
            ? parsed
            : DevDriveRules.DefaultSizeGb;

        string? userSid = null;
        if (OperatingSystem.IsWindows())
        {
            try { userSid = System.Security.Principal.WindowsIdentity.GetCurrent().User?.Value; }
            catch { }
        }

        var mounted = await tweaks.CreatePersistentDevDriveAsync(sizeGb, userSid, ct).ConfigureAwait(false);
        if (!mounted.Ok || string.IsNullOrWhiteSpace(mounted.VhdxPath) || string.IsNullOrWhiteSpace(mounted.DriveLetter))
            return new(false, mounted.Error ?? L("Fix.Fail.DevDriveCreate"));

        var driveRoot = $"{mounted.DriveLetter.TrimEnd(':', '\\').ToUpperInvariant()}:\\";
        journal?.Add(Changes.ChangeRecord.New(
            Changes.ChangeKind.PersistentDevDrive,
            mounted.VhdxPath,
            driveRoot,
            L("Change.CreatedDevDrive", driveRoot),
            Actor));

        return new(true, L("Fix.Outcome.DevDriveCreated", driveRoot, sizeGb), CreatedDriveRoot: driveRoot);
    }

    private RemediationResult RunEnableStorageSense(AreaAction action)
    {
        if (registryTweaks is null)
            return new(false, L("Fix.Err.RegistryUnavailable"));

        var setting = Changes.RegistryAllowlist.StorageSenseEnabled;
        try
        {
            var prev = registryTweaks.ReadDword(setting);
            var createdKey = Changes.RegistryKeyCleanup.TopmostMissing(setting.Key, path => registryTweaks.RegistryKeyExists(setting.Root, path));
            registryTweaks.WriteDword(setting, 1);
            var verified = registryTweaks.ReadDword(setting);
            if (verified != 1)
                return new(false, L("Fix.Fail.StorageSenseVerify"));

            journal?.Add(Changes.ChangeRecord.New(
                Changes.ChangeKind.RegistryValue,
                setting.Target,
                Changes.RegistryAllowlist.Encode(prev),
                L("Change.StorageSenseOn"),
                Actor,
                createdKey: createdKey));
            return new(true, L("Fix.Outcome.StorageSenseOn"));
        }
        catch (Exception ex)
        {
            return new(false, L("Fix.Fail.StorageSenseEnable", ex.Message));
        }
    }

    private RemediationResult RunDisableOfficeAddin(AreaAction action)
    {
        if (registryTweaks is null)
            return new(false, L("Fix.Err.RegistryUnavailable"));
        if (!Office.OfficeAddins.TryParseTarget(action.Target, out var app, out var progId))
            return new(false, L("Fix.Err.NotOfficeAddin"));

        var name = string.IsNullOrWhiteSpace(action.TargetLabel) ? $"{progId} in {app}" : action.TargetLabel;
        var setting = Office.OfficeAddins.Setting(app, progId);
        try
        {
            var prev = registryTweaks.ReadDword(setting);
            if (prev == Office.OfficeAddins.Off) return new(true, L("Fix.Outcome.OfficeAddinAlreadyOff", name));
            var createdKey = Changes.RegistryKeyCleanup.TopmostMissing(registryTweaks, setting.Root, setting.Key, log);
            registryTweaks.WriteDword(setting, Office.OfficeAddins.Off);
            if (registryTweaks.ReadDword(setting) != Office.OfficeAddins.Off)
                return new(false, L("Fix.Fail.OfficeAddinNotKept", name));

            journal?.Add(Changes.ChangeRecord.New(Changes.ChangeKind.RegistryValue, setting.Target, Changes.RegistryAllowlist.Encode(prev),
                L("Change.OfficeAddinOff", name), Actor, createdKey: createdKey));
            return new(true, L("Fix.Outcome.OfficeAddinOff", name, app));
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException or InvalidOperationException or PlatformNotSupportedException)
        {
            log.Warn($"Turning off {setting.Target} failed: {ex.Message}");
            return new(false, L("Fix.Fail.OfficeAddinOff", name, ex.Message));
        }
    }

    private async Task<RemediationResult> RunResetMaxProcessorStateAsync(AreaAction action, CancellationToken ct)
    {
        var ctrl = powerSettings ?? new WindowsPowerSettingController(commands.ElevatedBridge, log);
        if (ctrl.IsAcMaxProcessorStateEditable() == false)
            return new(false, L("Fix.Err.MaxProcessorLocked"));

        var scheme = ctrl.ReadActiveSchemeGuid();
        if (scheme is null)
            return new(false, L("Fix.Err.ActivePowerSchemeUnknown"));

        var res = await ctrl.WriteAcMaxProcessorStateAsync(scheme.Value, 100, activateIfActive: true, ct).ConfigureAwait(false);
        if (res.Success && res.Target is { } target && res.PreviousValue is { } prev)
        {
            journal?.Add(Changes.ChangeRecord.New(
                Changes.ChangeKind.PowerSetting,
                target.Encode(),
                prev.ToString(System.Globalization.CultureInfo.InvariantCulture),
                L("Change.MaxProcessorStateReset", prev),
                Actor));
            return new(true, res.Message);
        }

        // If activation failed and rollback also failed, journal the original value as a partial result so Undo can still restore it.
        if (res.PartialChange && res.Target is { } partialTarget && res.PreviousValue is { } partialPrev)
        {
            journal?.Add(Changes.ChangeRecord.New(
                Changes.ChangeKind.PowerSetting,
                partialTarget.Encode(),
                partialPrev.ToString(System.Globalization.CultureInfo.InvariantCulture),
                L("Change.MaxProcessorStatePartial", partialPrev, res.ObservedValueAfter?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "unknown"),
                Actor));
        }

        return new(false, res.Message);
    }

    private RemediationResult RunMovePackageCacheToDevDrive(AreaAction action)
    {
        if (!DevDrivePackageCaches.TryParseActionTarget(action.Target, out var spec, out var folder))
            return new(false, L("Fix.Err.PackageCacheNotAllowed"));

        var store = userEnv ?? new WindowsUserEnvironmentStore();
        try
        {
            store.EnsureDirectory(folder);
            var prev = store.Read(spec.EnvVar);
            store.Write(spec.EnvVar, folder);
            var verified = store.Read(spec.EnvVar);
            if (!string.Equals(verified, folder, StringComparison.OrdinalIgnoreCase))
                return new(false, L("Fix.Fail.EnvVarVerify", spec.EnvVar));

            journal?.Add(Changes.ChangeRecord.New(
                Changes.ChangeKind.UserEnvironmentVariable,
                spec.EnvVar,
                prev,
                L("Change.EnvVarSet", spec.EnvVar, folder),
                Actor));
            return new(true, L("Fix.Outcome.PackageCacheMoved", spec.EnvVar, folder));
        }
        catch (Exception ex)
        {
            return new(false, L("Fix.Fail.EnvVarUpdate", spec.EnvVar, ex.Message));
        }
    }

    private RemediationResult RunOpenSettings(AreaAction action)
    {
        if (openUri is null)
            return new(false, L("Fix.Err.SettingsUnavailable"));
        if (!Optimizations.MemoryCommandAllowlist.IsAllowedSettingsUri(action.Target))
            return new(false, L("Fix.Err.SettingsLinkNotAllowed"));
        openUri(action.Target);
        return new(true, IsRemoteSession
            ? L("Fix.Outcome.OpenedSettingsRemote", Display(action))
            : L("Fix.Outcome.OpenedSettingsLocal", Display(action)));
    }

    private async Task<RemediationResult> RunInstallBiosUpdateAsync(AreaAction action, CancellationToken ct)
    {
        if (bios is null)
            return new(false, L("Fix.Err.BiosUnavailable"));

        RepairProgress?.Report(L("Fix.Progress.CheckingBios"));
        var outcome = await bios.CheckForUpdateAsync(forceRefresh: true, ct).ConfigureAwait(false);
        if (TryShortCircuitBiosCheck(action, outcome) is { } early)
            return early;

        var request = new Bios.BiosInstallRequest(
            System: outcome.System,
            Current: outcome.Current,
            Target: outcome.Latest,
            Approved: true,
            ApprovedBy: Actor,
            AllowReboot: false,
            SuspendBitLocker: true);

        var install = await bios.InstallUpdateAsync(request, CreateBiosProgress(), ct).ConfigureAwait(false);
        return FormatBiosInstallResult(install);
    }

    private static RemediationResult? TryShortCircuitBiosCheck(AreaAction action, Bios.BiosUpdateCheckOutcome outcome)
    {
        if (outcome.Latest.Status == Bios.BiosCheckStatus.UpToDate)
            return new(true, string.IsNullOrWhiteSpace(outcome.Latest.Message) ? L("Fix.Outcome.BiosUpToDate") : outcome.Latest.Message);
        if (outcome.Latest.Status != Bios.BiosCheckStatus.UpdateAvailable)
            return new(false, outcome.Latest.Message ?? L("Fix.Err.NoBiosUpdate"));

        // Install only the version the technician approved on the card. If the vendor catalog moved on since the check,
        // stop and let them look at the new version first.
        if (BiosVersionChanged(action.Target, outcome.Latest.LatestVersion))
            return new(false, L("Fix.Err.BiosVersionChanged", action.Target, outcome.Latest.LatestVersion ?? "an unknown version"));
        return null;
    }

    private IProgress<Bios.BiosInstallProgress>? CreateBiosProgress() =>
        RepairProgress is { } rp
            ? new Progress<Bios.BiosInstallProgress>(p =>
            {
                var msg = string.IsNullOrWhiteSpace(p.Detail) ? p.Stage.ToString() : p.Detail;
                rp.Report(p.Percent is > 0 and < 100 ? $"{msg} ({p.Percent}%)" : msg);
            })
            : null;

    private static RemediationResult FormatBiosInstallResult(Bios.BiosInstallResult install)
    {
        var message = string.IsNullOrWhiteSpace(install.Message)
            ? (install.Succeeded ? L("Fix.Outcome.BiosStaged", install.TargetVersion) : L("Fix.Fail.BiosFailed"))
            : install.Message;
        var installedCount = install.Succeeded && install.Status != Bios.BiosInstallStatus.AlreadyUpToDate ? 1 : 0;
        return new(install.Succeeded, message, UpdatesInstalled: installedCount, RestartNeeded: install.RequiresReboot);
    }

    /// <summary>
    /// True when the card's approved version (<paramref name="approved"/>, the fix's target) is a real version and differs from
    /// <paramref name="offeredNow"/>. "latest" (the card had no version to show) and an empty target approve whatever is offered.
    /// </summary>
    internal static bool BiosVersionChanged(string? approved, string? offeredNow)
    {
        var a = approved?.Trim();
        if (string.IsNullOrEmpty(a) || string.Equals(a, BiosFirmwareLatestTarget, StringComparison.OrdinalIgnoreCase))
            return false;
        return !string.Equals(a, offeredNow?.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The fix target the BIOS & firmware card uses when the catalog gave no version number.</summary>
    public const string BiosFirmwareLatestTarget = "latest";

    /// <summary>
    /// After a BIOS update is staged, restart through the same path as "Restart PC in 60s": BitLocker stays suspended for that one
    /// restart, the firmware flashes during it, and the app (and a remote session) comes back by itself after sign-in, so the
    /// technician doesn't have to come back and press Restart.
    /// </summary>
    private async Task<RemediationResult> FinishBiosUpdateWithRestartAsync(RemediationResult staged, CancellationToken ct)
    {
        RepairProgress?.Report(L("Fix.Progress.BiosStagedSchedulingRestart"));
        var restart = await ExecuteAsync(
            new AreaAction(RemediationKind.ScheduleCleanRestart, L("Fix.Title.RestartForBios"), "", L("Fix.Title.RestartForBios")),
            ct).ConfigureAwait(false);
        if (!restart.Success)
            return staged with { Message = L("Fix.Outcome.BiosRestartScheduleFailed", staged.Message.TrimEnd(), restart.Message.TrimEnd('.')) };
        if (PendingRestart is { } pr)
        {
            PendingRestart = pr with { CanCancel = false };
            RaiseRunChanged();
        }
        var after = session?.Mode == SessionMode.Remote
            ? L("Fix.Outcome.BiosRemoteReconnect")
            : L("Fix.Outcome.BiosLocalReopen");
        return staged with { Message = L("Fix.Outcome.BiosRestartScheduled", staged.Message.TrimEnd(), after) };
    }

    /// <summary>Only a device Windows lists as wake-armed right now, by the name Windows gives it.</summary>
    private async Task<RemediationResult> RunDisableDeviceWakeAsync(AreaAction action, CancellationToken ct)
    {
        if (!DeviceWake.CanDisableWake(action.Target))
            return new(false, L("Fix.Err.WakeHubNotAllowed"));
        var armed = await DeviceWake.QueryArmedAsync(commands, ct).ConfigureAwait(false);
        if (armed is null) return new(false, L("Fix.Fail.ReadWakeDevices"));
        if (DeviceWake.FindArmed(armed, action.Target) is not { } device)
            return new(true, L("Fix.Outcome.DeviceAlreadyCantWake", Display(action)));
        return await RunAdminSimpleAsync(DeviceWake.PowerCfg, ["/devicedisablewake", device],
            L("Fix.Outcome.DeviceWakeDisabled", Display(action)),
            L("Fix.Fail.DisableDeviceWake", Display(action)), ct).ConfigureAwait(false);
    }

    private static RemediationResult ToResult(RepairResult r) => new(r.Success, r.Summary, RestartNeeded: r.RebootRequired);

    /// <summary>The repair step a fix kind runs; null for kinds that aren't Windows repair steps.</summary>
    public static RepairStep? StepOf(RemediationKind kind) => kind switch
    {
        RemediationKind.AnalyzeComponentStore => RepairStep.AnalyzeStore,
        RemediationKind.CleanUpComponentStore => RepairStep.CleanUpStore,
        RemediationKind.RepairComponentStore => RepairStep.RestoreHealth,
        RemediationKind.RepairComponentStoreFromImage => RepairStep.RestoreHealthFromImage,
        RemediationKind.RepairSystemFiles => RepairStep.SfcScanNow,
        _ => null,
    };

    /// <summary>True for a fix that only reads or opens a Windows settings page (it leaves nothing to verify immediately, so its check isn't run again automatically).</summary>
    public static bool IsReadOnly(RemediationKind kind) => kind is RemediationKind.AnalyzeComponentStore or RemediationKind.OpenSettings;

    // ---- One fix at a time, kept running when its page is left ------------------------------------------------------------

    private FixRun? _running;

    /// <summary>The update lock a fix holds. Tests pass their own.</summary>
    public RemotePCDiagnostics.Agent.Core.UpdateBusyHold UpdateLock { get; init; } = RemotePCDiagnostics.Agent.Core.UpdateBusyHold.App;
    private FixRunResult? _lastRun = LoadInitialLastRun(lastRunStore, TimeProvider.System);
    private CancellationTokenSource? _runCts;
    private int _runSeq;

    internal static bool IsStaleAfterReboot(FixRunResult result, DateTimeOffset bootUtc) =>
        result.Action.Kind == RemediationKind.ScheduleCleanRestart && result.FinishedUtc < bootUtc;

    private static FixRunResult? LoadInitialLastRun(ILastFixRunStore? store, TimeProvider timeProvider)
    {
        var loaded = store?.Load();
        if (loaded is null) return null;
        var bootUtc = timeProvider.GetUtcNow() - TimeSpan.FromMilliseconds(Environment.TickCount64);
        if (IsStaleAfterReboot(loaded, bootUtc))
        {
            store!.Clear();
            return null;
        }
        return loaded;
    }

    /// <summary>The fix running now, if any.</summary>
    public FixRun? Running { get { lock (_gate) return _running; } }
    /// <summary>How the last tracked fix ended.</summary>
    public FixRunResult? LastRun { get { lock (_gate) return _lastRun; } }
    /// <summary>Raised when a tracked fix starts, reports progress or ends.</summary>
    public event Action? RunChanged;

    private void RaiseRunChanged()
    {
        try { RunChanged?.Invoke(); } catch (Exception ex) { LogError($"RunChanged handler failed: {ex}"); }
    }

    /// <summary>
    /// Runs a fix to its end whatever happens to the page that started it (a repair takes up to half an hour; leaving the page must not
    /// cut it off). One at a time: a second request while one runs is refused. <paramref name="origin"/> is the check the fix belongs to.
    /// </summary>
    public async Task<RemediationResult> RunTrackedAsync(AreaAction action, string origin)
    {
        // Holds the update lock for the whole fix, and refuses when an RPCD update already holds it: Setup would close the app mid-fix.
        using var updateLock = UpdateLock.TryEnter();
        if (updateLock is null)
            return new(false, RemotePCDiagnostics.Agent.Core.UpdateBusyHold.UpdateStartingMessage);
        using var cts = new CancellationTokenSource();
        lock (_gate)
        {
            if (_running is not null) return new(false, L("Fix.Err.StillRunning", _running.Title));
            _runCts = cts;
            _running = new(action, Plan(action).Label(), origin, DateTimeOffset.UtcNow);
        }
        var ownsProgress = RepairProgress is null;
        if (ownsProgress)
            RepairProgress = new InlineRunProgress(p =>
            {
                lock (_gate) { if (_running is not null) _running = _running.Progress == p ? _running : _running with { Progress = p, ProgressUtc = DateTimeOffset.UtcNow }; }
                RaiseRunChanged();
            });
        RaiseRunChanged();
        RemediationResult result;
        var changesBefore = ChangeIds();
        try
        {
            result = await Task.Run(() => ExecuteAsync(action, cts.Token, origin), cts.Token).ConfigureAwait(false);
            // A fix started from its card (the app or Admin's apply_fix) finishes a BIOS update with the restart that applies it.
            // The service workflow runs fixes through ExecuteAsync and restarts the PC itself after all of them.
            if (action.Kind == RemediationKind.InstallBiosUpdate && result is { Success: true, RestartNeeded: true, UpdatesInstalled: > 0 })
                result = await FinishBiosUpdateWithRestartAsync(result, cts.Token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            LogError($"{action.Kind} failed: {ex}");
            result = new(false, L("Fix.Fail.CouldNotComplete", action.ButtonText));
        }
        finally
        {
            if (ownsProgress) RepairProgress = null;
        }
        FixRunResult completed;
        lock (_gate)
        {
            _runSeq = Math.Max(_runSeq, _lastRun?.Seq ?? 0) + 1;
            completed = new(_runSeq, action, origin, result.Success, result.Message, result.RestartNeeded, DateTimeOffset.UtcNow, result.Packages)
            {
                ChangeIds = ChangeIds().Except(changesBefore).ToList() is { Count: > 0 } made ? made : null,
            };
            _lastRun = completed;
            _running = null;
            _runCts = null;
        }
        lastRunStore?.Save(completed);
        RaiseRunChanged();
        return result;
    }

    private HashSet<Guid> ChangeIds()
    {
        try { return journal?.All.Select(c => c.Id).ToHashSet() ?? []; }
        catch (Exception ex) { LogError($"reading the change journal failed: {ex}"); return []; }
    }

    /// <summary>Changes were put back (<see cref="Changes.UndoService.Undone"/>): the last fix counts as undone once none of its changes is left.</summary>
    public void NoteUndone(IReadOnlyCollection<Guid> ids)
    {
        FixRunResult updated;
        lock (_gate)
        {
            if (_lastRun is not { ChangeIds: { Count: > 0 } made } last || !made.Any(ids.Contains)) return;
            var left = made.Where(id => !ids.Contains(id)).ToList();
            _lastRun = updated = last with { ChangeIds = left.Count > 0 ? left : null, Undone = left.Count == 0 };
        }
        lastRunStore?.Save(updated);
        RaiseRunChanged();
    }

    /// <summary>Asks the running fix to stop. Windows may still finish what it started.</summary>
    public void CancelRunning()
    {
        lock (_gate)
        {
            try { _runCts?.Cancel(); } catch (ObjectDisposedException) { }
        }
    }

    private sealed class InlineRunProgress(Action<string> report) : IProgress<string>
    {
        public void Report(string value) => report(value);
    }

    /// <summary>Full result of the last DISM/SFC repair run through <see cref="ExecuteAsync"/> (for the workflow report).</summary>
    public RepairResult? LastRepair { get; private set; }
    /// <summary>Receives "Repair 45% complete" while a DISM/SFC repair runs through <see cref="ExecuteAsync"/>.</summary>
    public IProgress<string>? RepairProgress { get; set; }

    /// <summary>DISM RestoreHealth, SFC /scannow, or both in sequence with the full finding (output, exit code, log excerpts, restart needed).</summary>
    public Task<RepairResult> RepairAsync(AreaAction action, IProgress<string>? progress, CancellationToken ct) =>
        action.Kind == RemediationKind.RepairWindowsSystemFiles
            ? WindowsRepair.RunCombinedRepairAsync(commands, progress, ct)
            : WindowsRepair.RunStepAsync(commands, StepOf(action.Kind) ?? RepairStep.SfcScanNow,
                action.Kind == RemediationKind.RepairComponentStoreFromImage ? action.Target : null, progress, ct);

    private async Task<RemediationResult> RunSecurityFixAsync(Security.SecurityFix sf, CancellationToken ct)
    {
        var res = await RunAgentScriptAsync(AgentScripts.Of(AgentScripts.SecurityApply, sf.Key), sf.Done,
            L("Fix.Fail.SecurityFix", sf.Label.ToLowerInvariant()), ct).ConfigureAwait(false);
        return res.Success && sf.RestartNeeded ? res with { RestartNeeded = true } : res;
    }

    private async Task<RemediationResult> RunRestartLinuxServiceAsync(string unit, CancellationToken ct)
    {
        // Clear start-limit-hit / failed state first so oneshot services (e.g. apport-autoreport.service) can restart cleanly.
        _ = await commands.RunAsync("systemctl", ["reset-failed", "--", unit], ct).ConfigureAwait(false);
        return await RunAdminSimpleAsync("systemctl", ["restart", "--", unit], L("Fix.Outcome.RestartedLinuxService", unit),
            L("Fix.Fail.RestartLinuxService", unit), ct).ConfigureAwait(false);
    }

    private async Task<RemediationResult> RunScheduleCleanRestartAsync(AreaAction action, CancellationToken ct)
    {
        var state = await RebootResume.PrepareForRebootAsync(Actor, session, action.Target, ct).ConfigureAwait(false);
        var comment = L("Fix.Outcome.CleanRestartComment");
        ProcessResult? pr;
        var signInNote = "";
        if (OperatingSystem.IsLinux())
        {
            pr = await commands.RunAsync("shutdown", ["-r", "+1", comment], ct).ConfigureAwait(false);
        }
        else
        {
            var restart = await WindowsRestart.RequestAsync(commands, 60, comment, ct, readRestartSignIn).ConfigureAwait(false);
            pr = restart.Result;
            if (restart.Accepted)
                signInNote = " " + WindowsRestart.SignInNote(restart, readRestartSignIn?.Invoke() ?? WindowsRestart.ReadSignIn());
        }

        if (pr is not { ExitCode: 0 })
        {
            await RebootResume.CancelPendingRebootAsync(ct).ConfigureAwait(false);
            var toolName = OperatingSystem.IsLinux() ? "shutdown" : "shutdown.exe";
            var detail = Failure(pr, pr is null ? L("Fix.Fail.ToolDidNotRun", toolName) : L("Fix.Fail.ToolExitCode", toolName, pr.ExitCode));
            return new(false, detail);
        }

        PendingRestart = new Workflow.PendingRestartCountdown(
            Clock.GetUtcNow(),
            CleanRestartDuration,
            !string.IsNullOrWhiteSpace(action.TargetLabel) ? action.TargetLabel : action.ButtonText);
        RaiseRunChanged();

        var baselineNote = state.PreUsedMemoryBytes > 0
            ? L("Fix.Outcome.CleanRestartBaseline", HardwareInventory.FormatBytes(state.PreUsedMemoryBytes), state.PreProcessCount)
            : L("Fix.Outcome.CleanRestartRelaunch");
        return new(true, L("Fix.Outcome.CleanRestartScheduled") + signInNote + baselineNote);
    }

    private async Task<RemediationResult> RunCancelScheduledRestartAsync(CancellationToken ct)
    {
        var pr = OperatingSystem.IsLinux()
            ? await commands.RunAsync("shutdown", ["-c"], ct).ConfigureAwait(false)
            : await WindowsRestart.CancelAsync(commands, ct).ConfigureAwait(false);
        await RebootResume.CancelPendingRebootAsync(ct).ConfigureAwait(false);
        PendingRestart = null;
        RaiseRunChanged();
        return pr is { ExitCode: 0 }
            ? new(true, L("Fix.Outcome.CancelRestartOk"))
            : new(false, SystemCommandRunner.AgentFailure(pr) ?? L("Fix.Fail.CancelRestartNone"));
    }

    private static string Display(AreaAction a) =>
        !string.IsNullOrWhiteSpace(a.TargetLabel) ? a.TargetLabel : !string.IsNullOrWhiteSpace(a.Target) ? a.Target : "item";


    /// <summary>The DNS servers "Use public DNS" sets: Cloudflare, then Google.</summary>
    public static readonly IReadOnlyList<string> PublicDns = ["1.1.1.1", "8.8.8.8"];

    private static string AdapterName(string? target) =>
        SystemSettingsRules.IsAdapterName(target) ? target! : throw new ArgumentException("Invalid network adapter name.");

    /// <summary>Runs an in-process settings change; any refusal from Windows is the fix's failure message.</summary>
    internal RemediationResult RestoreFastStartup(int value) => Apply(
        s => s.SetFastStartup(value),
        L("Undo.FastStartupRestored"),
        L("Fix.Fail.RestoreFastStartup"));

    private RemediationResult Apply(Action<ISystemSettings> change, string okMsg, string failMsg)
    {
        if (settings is null) return new(false, failMsg);
        try { change(settings); return new(true, okMsg); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogWarn($"{failMsg} {ex.GetType().Name}: {ex.Message}");
            return new(false, AdminRequiredException.MessageOr(ex, failMsg));
        }
    }

    /// <summary>Volume letters of an OptimizeSsd target ("C", "DE", "C:"), upper-cased and de-duplicated; empty when anything else is in it.</summary>
    public static string DriveLetters(string? target)
    {
        var t = (target ?? "").Replace(":", "").Replace(",", "").Trim().ToUpperInvariant();
        return t.Length > 0 && t.All(c => c is >= 'A' and <= 'Z') ? new string(t.Distinct().ToArray()) : "";
    }

    private async Task<RemediationResult> RunSimpleAsync(string exe, IReadOnlyList<string> args, string okMsg, string failMsg, CancellationToken ct)
    {
        var pr = await commands.RunAsync(exe, args, ct).ConfigureAwait(false);
        return pr is { ExitCode: 0 } ? new(true, okMsg) : new(false, Failure(pr, failMsg));
    }

    private async Task<RemediationResult> RunAdminSimpleAsync(string exe, IReadOnlyList<string> args, string okMsg, string failMsg, CancellationToken ct)
    {
        var pr = await commands.RunAdminToolAsync(exe, args, ct).ConfigureAwait(false);
        return pr is { ExitCode: 0 } ? new(true, okMsg) : new(false, Failure(pr, failMsg));
    }

    /// <summary>
    /// The failure text: what the Agent said when it couldn't run the command (<see cref="SystemCommandRunner.AgentFailure"/>), else
    /// <paramref name="failMsg"/>, plus <see cref="ElevationService.AdminRepairHint"/> when the Agent wasn't there to run it.
    /// </summary>
    private string Failure(ProcessResult? pr, string failMsg) =>
        SystemCommandRunner.AgentFailure(pr)
        ?? (commands.ElevatedBridge is { IsConnected: true } || commands.IsScripted ? failMsg : failMsg + " " + ElevationService.AdminRepairHint);

    private async Task<RemediationResult> RunPnpUtilAsync(IReadOnlyList<string> args, string okMsg, string failMsg, CancellationToken ct, string? cleanFailMsg = null)
    {
        var pr = await commands.RunAdminToolAsync(SystemCommandRunner.SystemTool("pnputil.exe"), args, ct).ConfigureAwait(false);
        if (pr is { ExitCode: 0 }) return new(true, okMsg);
        // ERROR_SUCCESS_REBOOT_REQUIRED (3010): pnputil succeeded, Windows needs a restart to finish.
        if (pr is { ExitCode: 3010 }) return new(true, L("Fix.Outcome.PnpUtilReboot", okMsg), RestartNeeded: true);
        if (SystemCommandRunner.AgentFailure(pr) is { } agentWhy) return new(false, agentWhy);
        if (pr is not null && commands.HasAdminRights)
        {
            var detail = FirstUsefulLine(pr.StdErr) ?? FirstUsefulLine(pr.StdOut);
            var cleanFail = cleanFailMsg ?? failMsg;
            return new(false, detail is not null ? $"{cleanFail} ({detail})" : L("Fix.Fail.PnpUtilExit", cleanFail, pr.ExitCode));
        }
        return new(false, Failure(pr, failMsg));
    }

    private static string? FirstUsefulLine(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return null;
        var lines = output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var match = lines.LastOrDefault(l => !l.StartsWith("Microsoft PnP Utility", StringComparison.OrdinalIgnoreCase)
            && !l.StartsWith("Instance ID:", StringComparison.OrdinalIgnoreCase));
        return string.IsNullOrWhiteSpace(match) ? null : AreaReportExport.Text(match, 200);
    }

    /// <summary>Time limits for fixes that legitimately take minutes (the default limit is 60 s).</summary>
    public static readonly TimeSpan CleanupTimeout = TimeSpan.FromMinutes(10), UpdateTimeout = TimeSpan.FromMinutes(45), OptimizeTimeout = TimeSpan.FromMinutes(15);

    /// <summary>A named script the Agent builds and runs with administrator rights (<see cref="AgentScripts"/>).</summary>
    private async Task<RemediationResult> RunAgentScriptAsync(AdminPipeScript script, string okMsg, string failMsg, CancellationToken ct, TimeSpan? timeout = null)
    {
        var pr = await commands.RunAgentScriptAsync(script, timeout, ct).ConfigureAwait(false);
        return pr is { ExitCode: 0 } ? new(true, okMsg) : new(false, Failure(pr, failMsg));
    }

    private async Task<RemediationResult> RunEndProcessAsync(AreaAction action, CancellationToken ct)
    {
        if (ProcessProtection.IsProtected(action.Target))
            return new(false, L("Fix.Warn.ProtectedProcess", Display(action)));

        var procName = Path.GetFileNameWithoutExtension(action.Target.Trim());
        // Through the Agent (an elevated process can only be ended with administrator rights); it checks the name again.
        var pr = await commands.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.StopProcess, procName), null, ct).ConfigureAwait(false);
        if (pr is not { ExitCode: 0 })
            return new(false, SystemCommandRunner.AgentFailure(pr) ?? L("Fix.Fail.EndProcess", Display(action)));

        long freedMem = 0;
        if (!string.IsNullOrWhiteSpace(pr.StdOut))
        {
            try
            {
                using var doc = JsonDocument.Parse(pr.StdOut);
                if (doc.RootElement.TryGetProperty("FreedMemoryBytes", out var m) && m.TryGetInt64(out var mb))
                    freedMem = Math.Max(0, mb);
            }
            catch { }
        }
        var msg = freedMem > 0
            ? L("Fix.Outcome.ClosedProcessFreed", Display(action), HardwareInventory.FormatBytes(freedMem))
            : L("Fix.Outcome.ClosedProcess", Display(action));
        return new(true, msg, FreedMemoryBytes: freedMem);
    }

    private async Task<RemediationResult> RunFlushAndRenewAsync(CancellationToken ct)
    {
        var ipconfig = SystemCommandRunner.SystemTool("ipconfig.exe");
        var flush = await commands.RunAsync(ipconfig, ["/flushdns"], ct).ConfigureAwait(false);
        var renew = await commands.RunAsync(ipconfig, ["/renew"], ct).ConfigureAwait(false);
        if (flush is { ExitCode: 0 } && renew is { ExitCode: 0 })
            return new(true, L("Fix.Outcome.FlushedDnsRenewed"));
        if (flush is { ExitCode: 0 })
            return new(true, L("Fix.Outcome.FlushedDnsOnly"));
        return new(false, Failure(flush, L("Fix.Fail.FlushDns")));
    }

    private async Task<RemediationResult> RunCloseAndWindowsUpdateAsync(IReadOnlyList<string> processes, CancellationToken ct)
    {
        var closed = new List<string>();
        long freedMem = 0;
        foreach (var proc in processes)
        {
            if (ProcessProtection.IsProtected(proc)) continue;
            var stop = await RunEndProcessAsync(new AreaAction(RemediationKind.EndProcessGroup, $"Close {proc}", proc, proc), ct).ConfigureAwait(false);
            if (stop.Success)
            {
                closed.Add(proc);
                freedMem += stop.FreedMemoryBytes;
            }
        }
        var update = await RunWindowsUpdateAsync(driversOnly: false, ct).ConfigureAwait(false);
        var prefix = closed.Count > 0 ? L("Fix.Outcome.ClosedProcessesPrefix", string.Join(", ", closed)) : "";
        return update with
        {
            Message = prefix + update.Message,
            FreedMemoryBytes = update.FreedMemoryBytes + freedMem
        };
    }

    private sealed record VendorPackageOutcome(
        string OutcomeKind,
        bool Installed,
        bool Skipped,
        bool RebootRequired,
        IReadOnlyList<string> RebootComponents,
        int ExitCode,
        string Message,
        string ShortReason,
        string VersionSummary,
        string? Detail = null,
        Drivers.VendorDriverScan? LatestScan = null,
        IReadOnlyList<Drivers.VendorInfInstallResult>? InfResults = null);

    private async Task<RemediationResult> RunReinstallVendorDriverAsync(AreaAction action, CancellationToken ct)
    {
        if (!Drivers.VendorDriverInstaller.TryParseTarget(action.Target, out var vendor, out var packageId, out var downloadUrl, out var deviceInstanceId))
            return new(false, L("Fix.Err.VendorUrlNotAllowed"));

        var label = string.IsNullOrWhiteSpace(action.TargetLabel) ? packageId : action.TargetLabel;
        var outcome = await InstallSingleVendorPackageAsync(
            vendor, packageId, downloadUrl, deviceInstanceId, label,
            preScan: null, catalogUpdateOverride: null, progressPrefix: "", ct).ConfigureAwait(false);

        VendorPackageRunSummary[] packages =
        [
            new(packageId, label, outcome.OutcomeKind, outcome.ExitCode, outcome.RebootRequired,
                outcome.ShortReason, outcome.RebootComponents, outcome.InfResults ?? []),
        ];

        // StagedNoDevice still added oem*.inf files to the driver store, so record it in the change journal.
        if (outcome.OutcomeKind == Drivers.VendorDriverOutcomes.StagedNoDevice)
        {
            TryAddJournalRecord(Changes.Undoability.Permanent(
                $"ReinstallVendorDriver:{action.Target}:{Guid.NewGuid():N}",
                $"Download & install {label}: {FormatJournalOutcomeLabel(outcome)}",
                Actor,
                needsRestart: outcome.RebootRequired,
                detail: FormatJournalOutcomeDetail(outcome)));
        }

        if (outcome.Installed)
        {
            PendingUpdates.Invalidate();
            return new(true, outcome.Message, UpdatesInstalled: 1, RestartNeeded: outcome.RebootRequired, Packages: packages);
        }
        if (outcome.Skipped)
            return new(true, outcome.Message, UpdatesInstalled: 0, RestartNeeded: false, Packages: packages);
        return new(false, outcome.Message, UpdatesInstalled: 0, RestartNeeded: outcome.RebootRequired, Packages: packages);
    }

    private async Task<RemediationResult> RunInstallAllVendorDriversAsync(AreaAction action, CancellationToken ct)
    {
        if (!Drivers.VendorDriverInstaller.TryParseBatchTarget(action.Target, out var vendor, out var packageIds))
            return new(false, L("Fix.Err.UnsupportedVendorDriverBatch"));

        var scanner = EffectiveVendorScanner;
        if (scanner is null)
            return new(false, L("Fix.Fail.VendorCatalogVerify", vendor));

        RepairProgress?.Report(L("Fix.Progress.VendorCatalogCheckingBatch", vendor, packageIds.Count));
        Drivers.VendorDriverScan? currentScan;
        try { currentScan = await scanner(ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            LogWarn($"InstallAllVendorDrivers {vendor}: catalog pre-check failed: {ex.Message}");
            currentScan = null;
        }

        if (currentScan is null || currentScan.Problem is not null)
            return new(false, currentScan?.Problem is { Length: > 0 } p
                ? L("Fix.Fail.VendorCatalogVerifyBeforeWithWhy", vendor, p)
                : L("Fix.Fail.VendorCatalogReadBefore", vendor));

        if (!string.Equals(Drivers.VendorDriverInstaller.NormalizeVendor(currentScan.Vendor), vendor, StringComparison.OrdinalIgnoreCase))
            return new(false, L("Fix.Fail.VendorCatalogWrongVendor", currentScan.Vendor, vendor));

        var updatedCount = 0;
        var partialCount = 0;
        var alreadyCurrentCount = 0;
        var stagedNoDeviceCount = 0;
        var unknownCount = 0;
        var failedCount = 0;
        var skippedCount = 0;
        var anyReboot = false;
        var rebootComponents = new List<string>();
        var items = new List<string>(packageIds.Count);
        var packageSummaries = new List<VendorPackageRunSummary>(packageIds.Count);

        for (var i = 0; i < packageIds.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            var pkgId = packageIds[i];
            var prefix = $"[{i + 1}/{packageIds.Count}] ";

            var catalogUpdate = currentScan.Updates.FirstOrDefault(u => string.Equals(u.PackageId, pkgId, StringComparison.OrdinalIgnoreCase));
            if (catalogUpdate is null)
            {
                var knownPkg = currentScan.AllPackages?.FirstOrDefault(u => string.Equals(u.PackageId, pkgId, StringComparison.OrdinalIgnoreCase));
                skippedCount++;
                var skipReason = knownPkg is { HardwarePresent: false }
                    ? "not applicable: hardware not present"
                    : knownPkg is not null && !Drivers.VendorDriverInstaller.IsFirmwareOrBiosPackage(knownPkg)
                        ? "already up to date"
                        : $"no longer in {vendor}'s catalog";
                items.Add($"{pkgId}: skipped ({skipReason})");
                packageSummaries.Add(new(pkgId, knownPkg?.Title ?? pkgId, "skipped", 0, false, skipReason, [], []));
                TryAddJournalRecord(Changes.Undoability.Permanent(
                    $"ReinstallVendorDriver:{vendor}|{pkgId}:{Guid.NewGuid():N}",
                    $"Download & install {knownPkg?.Title ?? pkgId} ({pkgId}): skipped ({skipReason})",
                    Actor,
                    needsRestart: false,
                    detail: $"Skipped {pkgId}: {skipReason}."));
                continue;
            }

            if (catalogUpdate.HardwarePresent == false)
            {
                skippedCount++;
                items.Add($"{pkgId}: skipped (not applicable: hardware not present)");
                packageSummaries.Add(new(pkgId, catalogUpdate.Title, "skipped", 0, false, "not applicable: hardware not present", [], []));
                TryAddJournalRecord(Changes.Undoability.Permanent(
                    $"ReinstallVendorDriver:{vendor}|{pkgId}:{Guid.NewGuid():N}",
                    $"Download & install {catalogUpdate.Title} ({pkgId}): skipped (hardware not present)",
                    Actor,
                    needsRestart: false,
                    detail: $"Skipped {catalogUpdate.Title} ({pkgId}): hardware not present."));
                continue;
            }

            if (Drivers.VendorDriverInstaller.IsFirmwareOrBiosPackage(catalogUpdate))
            {
                skippedCount++;
                items.Add($"{pkgId}: skipped (BIOS/firmware — use BIOS update flow)");
                packageSummaries.Add(new(pkgId, catalogUpdate.Title, "skipped", 0, false, "BIOS/firmware — use BIOS update flow", [], []));
                TryAddJournalRecord(Changes.Undoability.Permanent(
                    $"ReinstallVendorDriver:{vendor}|{pkgId}:{Guid.NewGuid():N}",
                    $"Download & install {catalogUpdate.Title} ({pkgId}): skipped (BIOS/firmware)",
                    Actor,
                    needsRestart: false,
                    detail: $"Skipped {catalogUpdate.Title} ({pkgId}): BIOS/firmware — use BIOS update flow."));
                continue;
            }

            if (Drivers.VendorDriverInstaller.FormatTarget(vendor, catalogUpdate.PackageId, catalogUpdate.DownloadUrl) is not { } pkgTarget
                || !Drivers.VendorDriverInstaller.TryParseTarget(pkgTarget, out _, out _, out var validatedUrl))
            {
                failedCount++;
                items.Add($"{pkgId}: failed (download URL rejected by allowlist)");
                packageSummaries.Add(new(pkgId, catalogUpdate.Title, Drivers.VendorDriverOutcomes.Failed, 1, false, "download URL rejected by allowlist", [], []));
                TryAddJournalRecord(Changes.Undoability.Permanent(
                    $"ReinstallVendorDriver:{vendor}|{pkgId}:{Guid.NewGuid():N}",
                    $"Download & install {catalogUpdate.Title} ({pkgId}): failed (download URL rejected by allowlist)",
                    Actor,
                    needsRestart: false,
                    detail: $"Failed {catalogUpdate.Title} ({pkgId}): download URL rejected by allowlist."));
                continue;
            }

            var pkgLabel = $"{catalogUpdate.Title} ({catalogUpdate.PackageId})";
            var outcome = await InstallSingleVendorPackageAsync(
                vendor, catalogUpdate.PackageId, validatedUrl, deviceInstanceId: null, pkgLabel,
                preScan: currentScan, catalogUpdateOverride: catalogUpdate, progressPrefix: prefix, ct).ConfigureAwait(false);

            if (outcome.LatestScan is { Problem: null } refreshedScan)
                currentScan = refreshedScan;

            if (outcome.RebootRequired)
            {
                anyReboot = true;
                foreach (var comp in outcome.RebootComponents)
                {
                    if (!rebootComponents.Contains(comp, StringComparer.OrdinalIgnoreCase))
                        rebootComponents.Add(comp);
                }
            }

            var restartTag = outcome.RebootRequired
                ? (outcome.RebootComponents.Count > 0 ? $", restart required ({string.Join(", ", outcome.RebootComponents)})" : ", restart required")
                : "";

            var compactReason = FormatCompactBatchReason(outcome);

            if (outcome.Installed)
            {
                PendingUpdates.Invalidate();
                if (outcome.OutcomeKind == Drivers.VendorDriverOutcomes.Partial)
                {
                    partialCount++;
                    items.Add($"{pkgId}: partial ({compactReason}, exit {outcome.ExitCode}{restartTag})");
                }
                else
                {
                    updatedCount++;
                    var verPart = string.IsNullOrWhiteSpace(outcome.VersionSummary) ? "" : $"{outcome.VersionSummary}, ";
                    items.Add($"{pkgId}: updated ({verPart}exit {outcome.ExitCode}{restartTag})");
                }
            }
            else if (outcome.OutcomeKind == Drivers.VendorDriverOutcomes.AlreadyCurrent)
            {
                alreadyCurrentCount++;
                items.Add($"{pkgId}: already_current ({compactReason})");
            }
            else if (outcome.OutcomeKind == Drivers.VendorDriverOutcomes.StagedNoDevice)
            {
                stagedNoDeviceCount++;
                items.Add($"{pkgId}: staged_no_device ({compactReason})");
            }
            else if (outcome.OutcomeKind == Drivers.VendorDriverOutcomes.Unknown)
            {
                unknownCount++;
                items.Add($"{pkgId}: unknown ({compactReason})");
            }
            else if (outcome.Skipped)
            {
                skippedCount++;
                items.Add($"{pkgId}: skipped ({compactReason})");
            }
            else
            {
                failedCount++;
                items.Add($"{pkgId}: failed ({compactReason})");
            }

            packageSummaries.Add(new(
                catalogUpdate.PackageId,
                catalogUpdate.Title,
                outcome.OutcomeKind,
                outcome.ExitCode,
                outcome.RebootRequired,
                outcome.ShortReason,
                outcome.RebootComponents,
                outcome.InfResults ?? []));

            // Record every package attempted in the batch so list_changes has a full audit trail
            // (including already_current and staged_no_device with its added oem*.inf files).
            TryAddJournalRecord(Changes.Undoability.Permanent(
                $"ReinstallVendorDriver:{pkgTarget}:{Guid.NewGuid():N}",
                $"Download & install {pkgLabel}: {FormatJournalOutcomeLabel(outcome)}",
                Actor,
                needsRestart: outcome.RebootRequired,
                detail: FormatJournalOutcomeDetail(outcome)));
        }

        var installedTotal = updatedCount + partialCount;
        var summaryParts = new List<string>();
        if (updatedCount > 0) summaryParts.Add($"{updatedCount} of {packageIds.Count} updated");
        if (partialCount > 0) summaryParts.Add($"{partialCount} partial");
        if (alreadyCurrentCount > 0) summaryParts.Add($"{alreadyCurrentCount} already current");
        if (stagedNoDeviceCount > 0) summaryParts.Add($"{stagedNoDeviceCount} no matching device");
        if (unknownCount > 0) summaryParts.Add($"{unknownCount} unknown");
        if (failedCount > 0) summaryParts.Add($"{failedCount} failed");
        if (skippedCount > 0) summaryParts.Add($"{skippedCount} skipped");

        var header = $"{vendor} driver updates ({string.Join(", ", summaryParts)}): ";
        var footer = anyReboot
            ? (rebootComponents.Count > 0
                ? $" Restart required ({string.Join(", ", rebootComponents)})."
                : " Restart Windows to finish applying installed drivers.")
            : "";
        var message = BuildBoundedBatchMessage(header, items, footer, AreaReportExport.MaxTextLength);

        // Batch succeeds only when every requested package updated (or partially updated) with no failures/no-ops/unknowns.
        var allChanged = packageIds.Count > 0
            && failedCount == 0
            && alreadyCurrentCount == 0
            && stagedNoDeviceCount == 0
            && unknownCount == 0
            && skippedCount == 0
            && installedTotal == packageIds.Count;
        return new(allChanged, message, UpdatesInstalled: installedTotal, RestartNeeded: anyReboot, Packages: packageSummaries);
    }

    private static string FormatCompactBatchReason(VendorPackageOutcome outcome)
    {
        var infs = outcome.InfResults;
        if (outcome.OutcomeKind == Drivers.VendorDriverOutcomes.StagedNoDevice && infs is { Count: > 0 })
        {
            var stagedCount = infs.Count(i => string.Equals(i.ImportOutcome, "Imported", StringComparison.OrdinalIgnoreCase));
            var count = stagedCount > 0 ? stagedCount : infs.Count;
            return $"{count} INF{(count == 1 ? "" : "s")} staged, none used by a present device";
        }
        if (outcome.OutcomeKind == Drivers.VendorDriverOutcomes.Partial && infs is { Count: > 0 })
        {
            var upd = infs.Count(i => i.DeviceUpdated);
            var unch = infs.Count(i => i.NoDevicesUpdated && !i.DeviceUpdated);
            if (upd > 0 || unch > 0)
                return $"{upd} updated, {unch} unchanged";
        }
        if (outcome.ShortReason.Length <= 110)
            return outcome.ShortReason;
        return AreaReportExport.Text(outcome.ShortReason, 110) ?? outcome.ShortReason[..110];
    }

    private static string BuildBoundedBatchMessage(string header, IReadOnlyList<string> items, string footer, int maxChars)
    {
        var full = header + string.Join("; ", items) + "." + footer;
        if (full.Length <= maxChars)
            return full;

        // Cut cleanly between packages so no package ID or INF name is ever sliced mid-token.
        var sb = new System.Text.StringBuilder(header);
        var included = 0;
        for (var i = 0; i < items.Count; i++)
        {
            var remainingAfter = items.Count - (i + 1);
            var omitTail = remainingAfter > 0 ? $"; +{remainingAfter} more (see installRecords)" : "";
            var sep = included > 0 ? "; " : "";
            if (sb.Length + sep.Length + items[i].Length + omitTail.Length + 1 + footer.Length > maxChars)
            {
                var omitted = items.Count - included;
                if (omitted > 0)
                    sb.Append(included > 0 ? $"; +{omitted} more (see installRecords)" : $"{omitted} package(s) (see installRecords)");
                break;
            }
            sb.Append(sep);
            sb.Append(items[i]);
            included++;
        }
        sb.Append('.');
        sb.Append(footer);
        return sb.ToString();
    }

    private static string FormatJournalOutcomeLabel(VendorPackageOutcome outcome) =>
        outcome.Installed ? outcome.Message : $"{outcome.OutcomeKind}: {FormatCompactBatchReason(outcome)}";

    private static string FormatJournalOutcomeDetail(VendorPackageOutcome outcome)
    {
        if (outcome.OutcomeKind == Drivers.VendorDriverOutcomes.StagedNoDevice && outcome.InfResults is { Count: > 0 } infs)
        {
            var staged = infs.Where(i => string.Equals(i.ImportOutcome, "Imported", StringComparison.OrdinalIgnoreCase)).ToList();
            var list = staged.Count > 0 ? staged : [.. infs];
            var oemList = string.Join(", ", list.Select(i => i.PublishedInf is not null ? $"{i.PublishedInf} ({i.InfName})" : i.InfName));
            return $"Staged to driver store (no matching present device): {oemList}.";
        }
        return outcome.Detail ?? outcome.Message;
    }

    private async Task<VendorPackageOutcome> InstallSingleVendorPackageAsync(
        string vendor,
        string packageId,
        string downloadUrl,
        string? deviceInstanceId,
        string label,
        Drivers.VendorDriverScan? preScan,
        Drivers.VendorDriverUpdate? catalogUpdateOverride,
        string progressPrefix,
        CancellationToken ct)
    {
        var scanner = EffectiveVendorScanner;
        var catalogUpdate = catalogUpdateOverride;

        // Re-check live catalog at apply time for pending-update installs (rows without a specific Device Manager device).
        if (deviceInstanceId is null && catalogUpdate is null && scanner is not null)
        {
            RepairProgress?.Report(L("Fix.Progress.VendorCatalogCheckingPkg", progressPrefix, vendor, packageId));
            var beforeScan = preScan;
            if (beforeScan is null)
            {
                try { beforeScan = await scanner(ct).ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (Exception ex)
                {
                    LogWarn($"ReinstallVendorDriver {vendor}/{packageId}: catalog pre-check failed: {ex.Message}");
                    beforeScan = null;
                }
            }
            if (beforeScan is null || beforeScan.Problem is not null)
            {
                var err = beforeScan?.Problem is { Length: > 0 } p
                    ? L("Fix.Fail.VendorCatalogVerifyPkgWithWhy", packageId, vendor, p)
                    : L("Fix.Fail.VendorCatalogVerifyPkg", packageId, vendor);
                return new(Drivers.VendorDriverOutcomes.Failed, false, false, false, [], 1, err, "catalog check failed", "");
            }
            if (!string.Equals(Drivers.VendorDriverInstaller.NormalizeVendor(beforeScan.Vendor), vendor, StringComparison.OrdinalIgnoreCase))
            {
                var err = L("Fix.Fail.VendorCatalogWrongVendorPkg", beforeScan.Vendor, vendor);
                return new(Drivers.VendorDriverOutcomes.Failed, false, false, false, [], 1, err, "vendor mismatch", "");
            }

            catalogUpdate = beforeScan.Updates.FirstOrDefault(u => string.Equals(u.PackageId, packageId, StringComparison.OrdinalIgnoreCase));
            if (catalogUpdate is null)
            {
                var known = beforeScan.AllPackages?.FirstOrDefault(u => string.Equals(u.PackageId, packageId, StringComparison.OrdinalIgnoreCase));
                if (known is { HardwarePresent: false })
                {
                    var noHw = L("Fix.Outcome.VendorSkippedNoHw", label, packageId);
                    return new("skipped", false, true, false, [], 0, noHw, "hardware not present", "", LatestScan: beforeScan);
                }
                if (known is not null && !Drivers.VendorDriverInstaller.IsFirmwareOrBiosPackage(known))
                {
                    var upToDate = L("Fix.Outcome.VendorAlreadyUpToDate", label, vendor, known.InstalledVersion);
                    return new("skipped", false, true, false, [], 0, upToDate, "already up to date", "", LatestScan: beforeScan);
                }
                var missing = L("Fix.Fail.VendorNoLongerOffered", packageId, vendor);
                return new(Drivers.VendorDriverOutcomes.Failed, false, false, false, [], 1, missing, "no longer in catalog", "", LatestScan: beforeScan);
            }
            if (catalogUpdate.HardwarePresent == false)
            {
                var noHw = L("Fix.Outcome.VendorSkippedNoHw", label, packageId);
                return new("skipped", false, true, false, [], 0, noHw, "hardware not present", "", LatestScan: beforeScan);
            }
            if (Drivers.VendorDriverInstaller.IsFirmwareOrBiosPackage(catalogUpdate))
            {
                var fwMsg = L("Fix.Outcome.VendorSkippedFirmware", label);
                return new("skipped", false, true, false, [], 0, fwMsg, "BIOS/firmware package", "", LatestScan: beforeScan);
            }
            if (!string.Equals(catalogUpdate.DownloadUrl.Trim(), downloadUrl.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                var urlMsg = L("Driver.NotInVendorList", vendor);
                return new(Drivers.VendorDriverOutcomes.Failed, false, false, false, [], 1, urlMsg, "catalog URL mismatch", "", LatestScan: beforeScan);
            }
        }

        IReadOnlyList<Drivers.InstalledDriver>? beforeDrivers = null;
        if (driverInventory is not null)
        {
            try { beforeDrivers = await driverInventory.ReadDriversAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch { }
        }

        var boundInfBefore = catalogUpdate?.BoundDriverInf;
        var boundVerBefore = catalogUpdate?.BoundDriverVersion;
        var pkgVersion = catalogUpdate?.PackageVersion;

        RepairProgress?.Report(L("Fix.Progress.VendorDownloading", progressPrefix, label, vendor));
        var stagePr = await commands.RunAgentScriptAsync(
            AgentScripts.Of(AgentScripts.InstallVendorDriver, "stage", vendor, packageId, downloadUrl),
            UpdateTimeout, ct).ConfigureAwait(false);
        if (stagePr is not { ExitCode: 0 } || string.IsNullOrWhiteSpace(stagePr.StdOut))
        {
            var err = SystemCommandRunner.AgentFailure(stagePr)
                ?? (stagePr?.StdErr.Trim() is { Length: > 0 } e ? (AreaReportExport.Text(e, 300) ?? e) : L("Fix.Fail.VendorDownload", packageId, vendor));
            var sigFailed = err.Contains("signature", StringComparison.OrdinalIgnoreCase);
            vendorInstalls?.RecordAudit(new Drivers.VendorDriverInstallRecord(
                DateTimeOffset.UtcNow, vendor, packageId, label, downloadUrl,
                DownloadOk: sigFailed, StagedBytes: 0, SignatureVerified: false, Sha256: null, HashVerified: false,
                SoftPaqExitCode: null, Method: null, Outcome: Drivers.VendorDriverOutcomes.Failed, OutcomeReason: err,
                RebootRequired: false, RebootComponents: [], PnpUtilCalls: [], InfResults: [], BoundChanges: [],
                boundInfBefore, boundVerBefore, pkgVersion));
            return new(Drivers.VendorDriverOutcomes.Failed, false, false, false, [], stagePr?.ExitCode ?? 1, err, err, "");
        }

        string? sha256 = null;
        long stagedBytes = 0;
        try
        {
            using var doc = JsonDocument.Parse(stagePr.StdOut);
            if (doc.RootElement.TryGetProperty("sha256", out var sEl)) sha256 = sEl.GetString();
            if (doc.RootElement.TryGetProperty("stagedBytes", out var bEl) && bEl.TryGetInt64(out var b)) stagedBytes = b;
        }
        catch { }
        if (string.IsNullOrWhiteSpace(sha256))
            return new(Drivers.VendorDriverOutcomes.Failed, false, false, false, [], 1, L("Fix.Fail.VendorStagingRead", packageId), "invalid staging output", "");

        var sizeText = stagedBytes > 0 ? $" ({stagedBytes / (1024.0 * 1024.0):F1} MB)" : "";
        RepairProgress?.Report(L("Fix.Progress.VendorVerifiedInstalling", progressPrefix, vendor, sizeText));

        var installPr = await commands.RunAgentScriptAsync(
            deviceInstanceId is null
                ? AgentScripts.Of(AgentScripts.InstallVendorDriver, "install", vendor, packageId, sha256)
                : AgentScripts.Of(AgentScripts.InstallVendorDriver, "install", vendor, packageId, sha256, deviceInstanceId),
            UpdateTimeout, ct).ConfigureAwait(false);

        var rebootRequired = false;
        var installerExitCode = installPr?.ExitCode ?? 1;
        string? method = null;
        string? forceDiagnostic = null;
        var setupApiInspected = false;
        string? agentOutcome = null;
        string? agentOutcomeReason = null;
        var agentRebootComponents = new List<string>();
        var infResults = new List<Drivers.VendorInfInstallResult>();
        var pnpCalls = new List<Drivers.VendorPnpUtilCall>();
        try
        {
            if (!string.IsNullOrWhiteSpace(installPr?.StdOut))
            {
                using var doc = JsonDocument.Parse(installPr.StdOut);
                var root = doc.RootElement;
                if (root.TryGetProperty("rebootRequired", out var rEl) && rEl.ValueKind == JsonValueKind.True)
                    rebootRequired = true;
                if (root.TryGetProperty("exitCode", out var eEl) && eEl.TryGetInt32(out var ec))
                    installerExitCode = ec;
                if (root.TryGetProperty("method", out var mEl) && mEl.ValueKind == JsonValueKind.String)
                    method = mEl.GetString();
                if (root.TryGetProperty("forceDiagnostic", out var dEl) && dEl.ValueKind == JsonValueKind.String)
                    forceDiagnostic = dEl.GetString();
                if (root.TryGetProperty("setupApiInspected", out var sEl) && sEl.ValueKind == JsonValueKind.True)
                    setupApiInspected = true;
                if (root.TryGetProperty("outcome", out var oEl) && oEl.ValueKind == JsonValueKind.String)
                    agentOutcome = oEl.GetString();
                if (root.TryGetProperty("outcomeReason", out var orEl) && orEl.ValueKind == JsonValueKind.String)
                    agentOutcomeReason = orEl.GetString();
                if (root.TryGetProperty("rebootComponents", out var rcEl) && rcEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var c in rcEl.EnumerateArray())
                        if (c.ValueKind == JsonValueKind.String && c.GetString() is { Length: > 0 } cs)
                            agentRebootComponents.Add(cs);
                }
                if (root.TryGetProperty("infResults", out var irEl) && irEl.ValueKind == JsonValueKind.Array)
                {
                    var parsedInfs = JsonSerializer.Deserialize<List<Drivers.VendorInfInstallResult>>(irEl.GetRawText(),
                        new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                    if (parsedInfs is not null) infResults.AddRange(parsedInfs);
                }
                if (root.TryGetProperty("pnputilCalls", out var pcEl) && pcEl.ValueKind == JsonValueKind.Array)
                {
                    var parsedCalls = JsonSerializer.Deserialize<List<Drivers.VendorPnpUtilCall>>(pcEl.GetRawText(),
                        new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                    if (parsedCalls is not null) pnpCalls.AddRange(parsedCalls);
                }
            }
        }
        catch { }

        if (installPr is not { ExitCode: 0 })
        {
            LogWarn($"ReinstallVendorDriver {vendor}/{packageId} (device={deviceInstanceId ?? "none"}): failed exit={installerExitCode} method={method ?? "unknown"}"
                + (string.IsNullOrWhiteSpace(forceDiagnostic) ? "" : $"; force={forceDiagnostic}")
                + (string.IsNullOrWhiteSpace(installPr?.StdErr) ? "" : $"; err={installPr.StdErr.Trim()}"));
            var why = SystemCommandRunner.AgentFailure(installPr)
                ?? (installPr?.StdErr.Trim() is { Length: > 0 } e ? (AreaReportExport.Text(e, 300) ?? e) : L("Fix.Fail.VendorInstallerExit", vendor, packageId, installerExitCode));
            var hashFailed = Localization.CoreText.Says(why, "Driver.HashMismatch");
            var sigFailed = why.Contains("signature", StringComparison.OrdinalIgnoreCase);
            vendorInstalls?.RecordAudit(new Drivers.VendorDriverInstallRecord(
                DateTimeOffset.UtcNow, vendor, packageId, label, downloadUrl,
                DownloadOk: true, StagedBytes: stagedBytes, SignatureVerified: !sigFailed, Sha256: sha256, HashVerified: !hashFailed,
                SoftPaqExitCode: installerExitCode, Method: method, Outcome: Drivers.VendorDriverOutcomes.Failed, OutcomeReason: why,
                RebootRequired: rebootRequired, RebootComponents: agentRebootComponents, PnpUtilCalls: pnpCalls, InfResults: infResults, BoundChanges: [],
                boundInfBefore, boundVerBefore, pkgVersion));
            return new(Drivers.VendorDriverOutcomes.Failed, false, false, rebootRequired, agentRebootComponents, installerExitCode, why, why, "");
        }

        // Defense-in-depth: also check Windows pending-restart registry markers here in case the installer set them.
        var pendingRegistryReboot = false;
        if (!rebootRequired && EffectivePendingRestartReader is { } pendingReader)
        {
            try
            {
                if (pendingReader() is { Count: > 0 } reasons)
                {
                    rebootRequired = true;
                    pendingRegistryReboot = true;
                    Log($"ReinstallVendorDriver {vendor}/{packageId}: Windows pending restart markers detected ({string.Join(", ", reasons)}).");
                }
            }
            catch { }
        }

        Log($"ReinstallVendorDriver {vendor}/{packageId} (device={deviceInstanceId ?? "none"}): installer exit={installerExitCode}, method={method ?? "unknown"}, reboot={rebootRequired}, setupApiInspected={setupApiInspected}, infs={infResults.Count}"
            + (string.IsNullOrWhiteSpace(forceDiagnostic) ? "" : $"; force={forceDiagnostic}"));

        if (method == "alreadyInstalled" && catalogUpdate is null && !setupApiInspected && infResults.Count == 0)
            return new("skipped", false, true, false, [], installerExitCode, L("Fix.Outcome.VendorAlreadyInstalled", label, vendor), "already installed", "");

        RepairProgress?.Report(L("Fix.Progress.VendorRescanning", progressPrefix));
        var rescanPr = await RunPnpUtilAsync(["/scan-devices"], L("Fix.Outcome.ScannedHardware"), L("Fix.Fail.ScanHardwareChanges"), ct).ConfigureAwait(false);
        pnpCalls.Add(new("/scan-devices", rescanPr.Success ? 0 : 1));

        // The list read before the install may still be kept for reuse; compared with itself it would say nothing changed.
        ForgetReads();
        IReadOnlyList<Drivers.InstalledDriver>? afterDrivers = null;
        if (driverInventory is not null)
        {
            try { afterDrivers = await driverInventory.ReadDriversAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch { }
        }
        var boundChanges = Drivers.VendorDriverSetupApiAnalyzer.DiffBoundDrivers(beforeDrivers, afterDrivers);

        // When per-INF setupapi analysis or bound-driver diffing was performed, classify honestly from real OS evidence.
        if (setupApiInspected || infResults.Count > 0 || boundChanges.Count > 0 || !string.IsNullOrWhiteSpace(agentOutcome))
        {
            var exitCodeReboot = Drivers.VendorDriverInstaller.IsSuccessExitCode(vendor, installerExitCode, out var ecReboot) && ecReboot;
            var verified = Drivers.VendorDriverSetupApiAnalyzer.Classify(
                infResults, boundChanges, installerExitCode, exitCodeReboot || rebootRequired, pendingRegistryReboot, installerSucceeded: true,
                presentDrivers: afterDrivers ?? beforeDrivers, boundDriverInfBefore: boundInfBefore);

            // Preserve explicit reboot components reported by the Agent if setupapi wasn't re-parsed here.
            var finalRebootComponents = verified.RebootComponents.Count > 0 ? verified.RebootComponents : agentRebootComponents;
            var finalReboot = verified.RebootRequired || rebootRequired;
            var finalOutcome = verified.Outcome;
            var finalReason = verified.Reason;

            // If Agent explicitly reported an outcome (e.g. from unit test fixture) without raw infResults, honor it when no boundChanges occurred.
            if (infResults.Count == 0 && boundChanges.Count == 0 && !string.IsNullOrWhiteSpace(agentOutcome))
            {
                finalOutcome = agentOutcome;
                if (!string.IsNullOrWhiteSpace(agentOutcomeReason)) finalReason = agentOutcomeReason;
            }

            var rebootSuffix = finalReboot
                ? (finalRebootComponents.Count > 0
                    ? $" Restart required ({string.Join(", ", finalRebootComponents)})."
                    : " Restart Windows to finish applying the driver.")
                : "";

            var versionLabels = FormatBoundAndPackageVersions(vendor, boundInfBefore, boundVerBefore, pkgVersion ?? catalogUpdate?.AvailableVersion, boundChanges);

            vendorInstalls?.RecordAudit(new Drivers.VendorDriverInstallRecord(
                DateTimeOffset.UtcNow, vendor, packageId, label, downloadUrl,
                DownloadOk: true, StagedBytes: stagedBytes, SignatureVerified: true, Sha256: sha256, HashVerified: true,
                SoftPaqExitCode: installerExitCode, Method: method, Outcome: finalOutcome, OutcomeReason: finalReason,
                RebootRequired: finalReboot, RebootComponents: finalRebootComponents, PnpUtilCalls: pnpCalls,
                InfResults: verified.InfResults, BoundChanges: boundChanges,
                boundInfBefore, boundVerBefore, pkgVersion ?? catalogUpdate?.AvailableVersion));

            if (finalOutcome is Drivers.VendorDriverOutcomes.AlreadyCurrent or Drivers.VendorDriverOutcomes.StagedNoDevice or Drivers.VendorDriverOutcomes.Unknown)
            {
                if (finalOutcome is Drivers.VendorDriverOutcomes.AlreadyCurrent or Drivers.VendorDriverOutcomes.StagedNoDevice)
                {
                    vendorInstalls?.Record(new Drivers.VendorDriverInstallOutcome(
                        vendor, packageId, boundVerBefore ?? catalogUpdate?.InstalledVersion ?? "",
                        pkgVersion ?? catalogUpdate?.AvailableVersion ?? "", installerExitCode, finalReboot, DateTimeOffset.UtcNow,
                        finalOutcome, finalRebootComponents));
                }
                var prefixWord = finalOutcome switch
                {
                    Drivers.VendorDriverOutcomes.AlreadyCurrent => "Already current",
                    Drivers.VendorDriverOutcomes.StagedNoDevice => "Staged to driver store (no matching device)",
                    _ => "Outcome unknown",
                };
                var versionClause = string.IsNullOrWhiteSpace(versionLabels) ? "" : $" [{versionLabels}]";
                var honestMsg = $"{prefixWord} ({finalOutcome}) for {label}{versionClause}: {finalReason}.{rebootSuffix}";
                return new(finalOutcome, false, false, finalReboot, finalRebootComponents, installerExitCode, honestMsg, finalReason, versionLabels, Detail: honestMsg, InfResults: verified.InfResults);
            }

            // Updated or Partial: real driver change confirmed!
            var isPartial = finalOutcome == Drivers.VendorDriverOutcomes.Partial;
            vendorInstalls?.Record(new Drivers.VendorDriverInstallOutcome(
                vendor, packageId, boundVerBefore ?? catalogUpdate?.InstalledVersion ?? "",
                pkgVersion ?? catalogUpdate?.AvailableVersion ?? "", installerExitCode, finalReboot, DateTimeOffset.UtcNow,
                finalOutcome, finalRebootComponents));

            var versionPart = string.IsNullOrWhiteSpace(versionLabels) ? $"exit {installerExitCode}" : $"{versionLabels}, exit {installerExitCode}";
            var okMsg = isPartial
                ? $"Partially updated {label} ({versionPart}): {finalReason}.{rebootSuffix}"
                : $"Updated {label} ({versionPart}): {finalReason}.{rebootSuffix}";
            return new(finalOutcome, true, false, finalReboot, finalRebootComponents, installerExitCode, okMsg, finalReason, versionLabels, Detail: okMsg, InfResults: verified.InfResults);
        }

        // Fallback verification path when Agent did not report setupapi inspection (e.g. scripted unit tests without setupapi log).
        Drivers.VendorDriverScan? afterScan = null;
        var oldVersion = catalogUpdate?.BoundDriverVersion ?? catalogUpdate?.InstalledVersion ?? "";
        var targetVersion = catalogUpdate?.AvailableVersion ?? "";
        var reportedNewVersion = targetVersion;

        if (catalogUpdate is not null && scanner is not null)
        {
            RepairProgress?.Report(L("Fix.Progress.VendorVerifyingVersion", progressPrefix, packageId));
            try { afterScan = await scanner(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) { LogWarn($"ReinstallVendorDriver {vendor}/{packageId}: post-install catalog check failed: {ex.Message}"); }

            if (afterScan is { Problem: null })
            {
                var stillPending = afterScan.Updates.FirstOrDefault(u => string.Equals(u.PackageId, packageId, StringComparison.OrdinalIgnoreCase));
                var afterPkg = afterScan.AllPackages?.FirstOrDefault(u => string.Equals(u.PackageId, packageId, StringComparison.OrdinalIgnoreCase));
                var reachedTarget = stillPending is null
                    || (afterPkg is not null && HasInstalledVersionReachedTarget(afterPkg.InstalledVersion, targetVersion));

                if (reachedTarget)
                {
                    if (afterPkg is not null && !string.IsNullOrWhiteSpace(afterPkg.InstalledVersion)
                        && HasInstalledVersionReachedTarget(afterPkg.InstalledVersion, targetVersion))
                    {
                        reportedNewVersion = afterPkg.InstalledVersion;
                    }
                }
                else if (!rebootRequired)
                {
                    var currentVer = !string.IsNullOrWhiteSpace(stillPending!.InstalledVersion) ? stillPending.InstalledVersion : oldVersion;
                    var unchangedMsg = L("Fix.Fail.VendorVersionUnchanged", label, installerExitCode, currentVer, targetVersion);
                    vendorInstalls?.RecordAudit(new Drivers.VendorDriverInstallRecord(
                        DateTimeOffset.UtcNow, vendor, packageId, label, downloadUrl,
                        DownloadOk: true, StagedBytes: stagedBytes, SignatureVerified: true, Sha256: sha256, HashVerified: true,
                        SoftPaqExitCode: installerExitCode, Method: method, Outcome: Drivers.VendorDriverOutcomes.Failed, OutcomeReason: unchangedMsg,
                        RebootRequired: false, RebootComponents: [], PnpUtilCalls: pnpCalls, InfResults: [], BoundChanges: [],
                        boundInfBefore, boundVerBefore, pkgVersion));
                    return new(Drivers.VendorDriverOutcomes.Failed, false, false, false, [], installerExitCode, unchangedMsg, $"exit {installerExitCode}, version unchanged ({currentVer})", "", LatestScan: afterScan);
                }
            }
        }

        var versionSummary = !string.IsNullOrWhiteSpace(oldVersion) && !string.IsNullOrWhiteSpace(reportedNewVersion)
            ? $"{oldVersion} → {reportedNewVersion}"
            : reportedNewVersion;

        vendorInstalls?.Record(new Drivers.VendorDriverInstallOutcome(
            vendor, packageId, oldVersion, reportedNewVersion, installerExitCode, rebootRequired, DateTimeOffset.UtcNow,
            Drivers.VendorDriverOutcomes.Updated, agentRebootComponents));
        vendorInstalls?.RecordAudit(new Drivers.VendorDriverInstallRecord(
            DateTimeOffset.UtcNow, vendor, packageId, label, downloadUrl,
            DownloadOk: true, StagedBytes: stagedBytes, SignatureVerified: true, Sha256: sha256, HashVerified: true,
            SoftPaqExitCode: installerExitCode, Method: method, Outcome: Drivers.VendorDriverOutcomes.Updated,
            OutcomeReason: versionSummary.Length > 0 ? versionSummary : $"exit {installerExitCode}",
            RebootRequired: rebootRequired, RebootComponents: agentRebootComponents, PnpUtilCalls: pnpCalls,
            InfResults: infResults, BoundChanges: boundChanges,
            boundInfBefore, boundVerBefore, pkgVersion ?? targetVersion));

        string msg;
        if (!string.IsNullOrWhiteSpace(versionSummary))
        {
            msg = rebootRequired
                ? L("Fix.Outcome.VendorInstalledVerReboot", label, versionSummary, installerExitCode, vendor)
                : L("Fix.Outcome.VendorInstalledVerNoReboot", label, versionSummary, installerExitCode, vendor);
        }
        else
        {
            msg = rebootRequired
                ? L("Fix.Outcome.VendorInstalledReboot", label, installerExitCode, vendor)
                : L("Fix.Outcome.VendorInstalledNoReboot", label, installerExitCode, vendor);
        }

        return new(Drivers.VendorDriverOutcomes.Updated, true, false, rebootRequired, agentRebootComponents, installerExitCode, msg,
            rebootRequired ? "updated (restart required)" : "updated", versionSummary, Detail: msg, LatestScan: afterScan);
    }

    private static string FormatBoundAndPackageVersions(
        string vendor,
        string? boundInfBefore,
        string? boundVerBefore,
        string? packageVersion,
        IReadOnlyList<Drivers.BoundDriverChange> boundChanges)
    {
        var parts = new List<string>();
        if (boundChanges.Count > 0)
        {
            var c = boundChanges[0];
            var before = string.Join(" ", new[] { c.PreviousInf, c.PreviousVersion }.Where(s => !string.IsNullOrWhiteSpace(s)));
            var after = string.Join(" ", new[] { c.NewInf, c.NewVersion }.Where(s => !string.IsNullOrWhiteSpace(s)));
            parts.Add(before.Length > 0 && after.Length > 0 ? $"Device driver: {before} → {after}" : $"Device driver: {after}");
        }
        else if (!string.IsNullOrWhiteSpace(boundInfBefore) || !string.IsNullOrWhiteSpace(boundVerBefore))
        {
            parts.Add($"Device driver: {string.Join(" ", new[] { boundInfBefore, boundVerBefore }.Where(s => !string.IsNullOrWhiteSpace(s)))}");
        }
        if (!string.IsNullOrWhiteSpace(packageVersion))
            parts.Add($"{vendor} package: {packageVersion}");
        return string.Join(" · ", parts);
    }

    private static bool HasInstalledVersionReachedTarget(string? installedVersion, string? targetVersion)
    {
        var inst = Drivers.DriverVersion.Parse(installedVersion);
        var target = Drivers.DriverVersion.Parse(targetVersion);
        if (inst is not null && target is not null)
            return Drivers.DriverVersion.Normalize(inst) >= Drivers.DriverVersion.Normalize(target);
        return !string.IsNullOrWhiteSpace(installedVersion)
            && !string.IsNullOrWhiteSpace(targetVersion)
            && string.Equals(installedVersion.Trim(), targetVersion.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    private async Task<RemediationResult> RunWindowsUpdateAsync(bool driversOnly, CancellationToken ct)
    {
        var kindWord = driversOnly ? "driver" : "Windows";
        var pr = await commands.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.WindowsUpdate, driversOnly ? "drivers" : "software"), UpdateTimeout, ct).ConfigureAwait(false);
        PendingUpdates.Invalidate();
        if (pr is not { ExitCode: 0 } || string.IsNullOrWhiteSpace(pr.StdOut))
            return new(false, FormatWindowsUpdateCommandFailure(pr, kindWord));

        try
        {
            using var doc = JsonDocument.Parse(pr.StdOut);
            return FormatWindowsUpdateResult(doc.RootElement, driversOnly, kindWord);
        }
        catch
        {
            return new(false, L("Fix.Fail.WindowsUpdateRead", kindWord));
        }
    }

    private static string FormatWindowsUpdateCommandFailure(ProcessResult? pr, string kindWord)
    {
        if (SystemCommandRunner.AgentFailure(pr) is { } agentErr) return agentErr;
        return pr?.StdErr.Trim() is { Length: > 0 } why
            ? L("Fix.Fail.WindowsUpdateCheckWithWhy", kindWord, AreaReportExport.Text(why, 300))
            : L("Fix.Fail.WindowsUpdateCheck", kindWord);
    }

    private static RemediationResult FormatWindowsUpdateResult(JsonElement root, bool driversOnly, string kindWord)
    {
        var count = JsonInt(root, "Count", 0);
        if (count == 0)
            return new(true, L(driversOnly ? "Fix.Outcome.AllDriversUpToDate" : "Fix.Outcome.WindowsUpToDate"));

        var installed = JsonInt(root, "Installed", 0);
        // IUpdateInstaller ResultCode: 2 succeeded, 3 succeeded with errors, 4 failed, 5 aborted; -1/absent = no install attempted.
        var installResult = JsonInt(root, "InstallResult", -1);
        var restart = JsonBool(root, "RebootRequired");
        var titles = ReadJsonTitles(root);

        // Installed updates are permanent, so name them all (up to 10) for the record; otherwise a short sample.
        var shown = installed > 0 ? 10 : 2;
        var sample = string.Join(", ", titles.Take(shown)) + (titles.Count > shown ? " " + L("Fix.Outcome.MoreUpdatesCount", titles.Count - shown) : "");
        if (installed > 0)
            return new(true, L(driversOnly ? "Fix.Outcome.InstalledDriverUpdates" : "Fix.Outcome.InstalledWindowsUpdates", installed, count, sample)
                + (restart ? " " + L("Fix.Outcome.RestartToFinish") : ""),
                UpdatesInstalled: installed, RestartNeeded: restart);
        if (installResult is 4 or 5)
        {
            var why = JsonNonEmptyString(root, "Error") is { } e ? $" ({AreaReportExport.Text(e, 300)})" : "";
            return new(false, L("Fix.Fail.WindowsUpdateFoundFailed", count, kindWord, sample, why));
        }
        return new(true, L("Fix.Outcome.WindowsUpdateTriggered", count, kindWord, sample));
    }

    private static List<string> ReadJsonTitles(JsonElement root)
    {
        var titles = new List<string>();
        if (!root.TryGetProperty("Titles", out var tEl)) return titles;
        if (tEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var x in tEl.EnumerateArray())
                if (x.GetString() is { Length: > 0 } s) titles.Add(s);
        }
        else if (tEl.ValueKind == JsonValueKind.String && tEl.GetString() is { Length: > 0 } single)
        {
            titles.Add(single);
        }
        return titles;
    }

    private static bool JsonBool(JsonElement root, string name) =>
        root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;

    private static int JsonInt(JsonElement root, string name, int fallback) =>
        root.TryGetProperty(name, out var v) && v.TryGetInt32(out var i) ? i : fallback;

    private static string? JsonNonEmptyString(JsonElement root, string name) =>
        root.TryGetProperty(name, out var v) && v.GetString() is { Length: > 0 } s ? s : null;

    private async Task<RemediationResult> RunInstallUpdateAsync(AreaAction action, CancellationToken ct)
    {
        if (!Guid.TryParse(action.Target, out var updateId)) return new(false, L("Fix.Err.NoUpdateId"));
        var pr = await commands.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.InstallUpdate, updateId.ToString("D")), UpdateTimeout, ct).ConfigureAwait(false);
        PendingUpdates.Invalidate();
        return ParseInstallUpdate(pr is { ExitCode: 0 } ? pr.StdOut : null, Display(action));
    }

    /// <summary>The install script's JSON → the fix result. <paramref name="label"/> names the update when the script couldn't.</summary>
    public static RemediationResult ParseInstallUpdate(string? json, string label)
    {
        if (string.IsNullOrWhiteSpace(json)) return new(false, L("Fix.Fail.InstallUpdateAsk", label));
        try
        {
            using var doc = JsonDocument.Parse(json);
            return InterpretInstallUpdateJson(doc.RootElement, label);
        }
        catch (JsonException)
        {
            return new(false, L("Fix.Fail.InstallUpdateRead", label));
        }
    }

    private static RemediationResult InterpretInstallUpdateJson(JsonElement root, string label)
    {
        var title = JsonNonEmptyString(root, "Title") ?? label;
        if (JsonNonEmptyString(root, "Error") is { } error)
            return new(false, L("Fix.Fail.InstallUpdateError", title, AreaReportExport.Text(error, 300)));
        if (!JsonBool(root, "Found"))
            return new(false, L("Fix.Fail.InstallUpdateGone", title));

        var restart = JsonBool(root, "RebootRequired");
        if (JsonBool(root, "Installed"))
            return new(true, L("Fix.Outcome.InstalledSingleUpdate", title) + (restart ? " " + L("Fix.Outcome.RestartToFinish") : ""), UpdatesInstalled: 1, RestartNeeded: restart);

        // IUpdateInstaller ResultCode: 2 succeeded, 3 succeeded with errors, 4 failed, 5 aborted; -1 = nothing was installed.
        if (JsonInt(root, "ResultCode", -1) is 4 or 5)
        {
            var hr = JsonInt(root, "HResult", -1);
            var hrSuffix = hr is not (0 or -1) ? $" (0x{unchecked((uint)hr):X8})." : ".";
            return new(false, L("Fix.Fail.InstallUpdateFailed", title, hrSuffix), RestartNeeded: restart);
        }
        return new(false, L("Fix.Fail.InstallUpdateDownload", title));
    }

    private async Task<RemediationResult> RunInstallLinuxDriversAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
            return new(false, L("Fix.Err.LinuxDriversOnlyLinux"));

        var steps = new List<string>();
        var anySucceeded = false;
        var hasUbuntuDrivers = File.Exists("/usr/bin/ubuntu-drivers") || File.Exists("/bin/ubuntu-drivers");
        if (hasUbuntuDrivers)
        {
            var drv = await commands.RunAsync("ubuntu-drivers", ["install"], TimeSpan.FromMinutes(10), ct).ConfigureAwait(false);
            if (drv is { ExitCode: 0 })
            {
                anySucceeded = true;
                var detail = FirstLine(drv.StdOut) ?? "completed";
                steps.Add($"ubuntu-drivers install: {detail}");
            }
            else
            {
                var err = FirstLine(drv?.StdErr) ?? FirstLine(drv?.StdOut) ?? "failed";
                steps.Add($"ubuntu-drivers install did not succeed ({err})");
            }
        }

        var hasApt = File.Exists("/usr/bin/apt-get") || File.Exists("/bin/apt-get");
        if (hasApt)
        {
            _ = await commands.RunAsync("apt-get", ["update"], TimeSpan.FromMinutes(3), ct).ConfigureAwait(false);
            var fw = await commands.RunAsync("apt-get", ["install", "-y", "linux-firmware"], TimeSpan.FromMinutes(10), ct).ConfigureAwait(false);
            if (fw is { ExitCode: 0 })
            {
                anySucceeded = true;
                steps.Add("linux-firmware is installed and up to date");
            }
            else
            {
                var err = FirstLine(fw?.StdErr) ?? FirstLine(fw?.StdOut) ?? "failed";
                steps.Add($"linux-firmware update did not succeed ({err})");
            }
        }

        if (!hasUbuntuDrivers && !hasApt)
            return new(false, L("Fix.Fail.LinuxDriversNoTool"));

        var nomodeset = false;
        try { nomodeset = File.Exists("/proc/cmdline") && File.ReadAllText("/proc/cmdline").Contains("nomodeset", StringComparison.Ordinal); }
        catch { }

        var summary = string.Join(". ", steps) + ".";
        if (nomodeset)
            summary += L("Fix.Outcome.LinuxDriversNomodeset");

        if (!anySucceeded)
            return new(false, summary);

        return new(true, summary + L("Fix.Outcome.LinuxDriversRestart"), RestartNeeded: true);

        static string? FirstLine(string? text) =>
            text?.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()).FirstOrDefault(s => s.Length > 0);
    }

    private async Task<RemediationResult> RunInstallLinuxToolAsync(AreaAction action, CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
            return new(false, L("Fix.Err.LinuxToolOnlyLinux"));
        var pkg = action.Target.Trim();
        if (!AdminCommandAllowlist.IsAllowedLinuxToolPackage(pkg))
            return new(false, L("Fix.Err.LinuxToolNotAllowed", pkg));

        if (File.Exists("/usr/bin/apt-get") || File.Exists("/bin/apt-get"))
        {
            _ = await commands.RunAdminToolAsync("apt-get", ["update"], AptListRefreshTimeout, ct).ConfigureAwait(false);
            var pr = await commands.RunAdminToolAsync("apt-get", ["install", "-y", pkg], CleanupTimeout, ct).ConfigureAwait(false);
            return pr is { ExitCode: 0 }
                ? new(true, L("Fix.Outcome.LinuxToolInstalled", pkg))
                : new(false, PackageManagerFailure(pr, "apt-get", L("Fix.Fail.LinuxToolInstallVia", pkg, "apt-get")));
        }
        if (File.Exists("/usr/bin/dnf") || File.Exists("/bin/dnf"))
        {
            var pr = await commands.RunAdminToolAsync("dnf", ["install", "-y", pkg], CleanupTimeout, ct).ConfigureAwait(false);
            return pr is { ExitCode: 0 }
                ? new(true, L("Fix.Outcome.LinuxToolInstalled", pkg))
                : new(false, PackageManagerFailure(pr, "dnf", L("Fix.Fail.LinuxToolInstallVia", pkg, "dnf")));
        }
        if (File.Exists("/usr/bin/pacman") || File.Exists("/bin/pacman"))
        {
            var pr = await commands.RunAdminToolAsync("pacman", ["-S", "--noconfirm", pkg], CleanupTimeout, ct).ConfigureAwait(false);
            return pr is { ExitCode: 0 }
                ? new(true, L("Fix.Outcome.LinuxToolInstalled", pkg))
                : new(false, PackageManagerFailure(pr, "pacman", L("Fix.Fail.LinuxToolInstallVia", pkg, "pacman")));
        }
        if (File.Exists("/usr/bin/zypper") || File.Exists("/bin/zypper"))
        {
            var pr = await commands.RunAdminToolAsync("zypper", ["--non-interactive", "install", pkg], CleanupTimeout, ct).ConfigureAwait(false);
            return pr is { ExitCode: 0 }
                ? new(true, L("Fix.Outcome.LinuxToolInstalled", pkg))
                : new(false, PackageManagerFailure(pr, "zypper", L("Fix.Fail.LinuxToolInstallVia", pkg, "zypper")));
        }

        return new(false, L("Fix.Fail.LinuxNoPackageManager", pkg));
    }

    private async Task<RemediationResult> RunInstallLinuxFirmwareAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
            return new(false, L("Fix.Err.LinuxFirmwareOnlyLinux"));

        if (!File.Exists("/usr/bin/fwupdmgr") && !File.Exists("/bin/fwupdmgr"))
            return new(false, L("Fix.Err.FwupdmgrNotInstalled"));

        if (!commands.HasAdminRights && !commands.IsScripted)
            return new(false, L("Fix.Fail.AgentNotConnected", ElevationService.AdminRepairHint));

        var pr = await commands.RunAsync("fwupdmgr", ["update", "--assume-yes", "--no-reboot-check"], TimeSpan.FromMinutes(15), ct).ConfigureAwait(false);
        if (pr is null)
            return new(false, L("Fix.Fail.FirmwareTimedOut"));
        if (SystemCommandRunner.AgentFailure(pr) is { } agentErr)
            return new(false, agentErr);

        return InterpretFwupdUpdateOutput(pr.ExitCode, pr.StdOut, pr.StdErr);
    }

    internal static RemediationResult InterpretFwupdUpdateOutput(int exitCode, string? stdOut, string? stdErr)
    {
        if (exitCode == 2)
            return new(true, L("Fix.Outcome.FirmwareUpToDate"));

        var combined = $"{stdOut}\n{stdErr}";
        var detail = ExtractFwupdDetail(stdOut, stdErr);

        if (exitCode != 0)
            return new(false, L("Fix.Fail.FirmwareFailed", detail ?? $"exit code {exitCode}"));

        // fwupdmgr often exits 0 even when one or more devices were skipped or failed (e.g. UEFI dbx with Secure Boot off or ESP full).
        bool reportedFailure =
            combined.Contains("not updated correctly", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("failed to", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("could not", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("cannot update", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("no updates were installed", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("updates have not been installed", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("not enough space", StringComparison.OrdinalIgnoreCase);

        if (reportedFailure)
            return new(false, detail is not null
                ? L("Fix.Fail.FirmwareDidNotCompleteWithDetail", detail)
                : L("Fix.Fail.FirmwareDidNotComplete"));

        var needsRestart = combined.Contains("reboot", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("restart", StringComparison.OrdinalIgnoreCase);
        if (needsRestart)
            return new(true, L("Fix.Outcome.FirmwareStaged"), RestartNeeded: true, UpdatesInstalled: 1);

        bool confirmedSuccess =
            combined.Contains("successfully installed", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("successfully updated", StringComparison.OrdinalIgnoreCase);
        if (confirmedSuccess)
            return new(true, L("Fix.Outcome.FirmwareInstalled"), RestartNeeded: false, UpdatesInstalled: 1);

        if (combined.Contains("no updates available", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("latest available firmware", StringComparison.OrdinalIgnoreCase))
            return new(true, L("Fix.Outcome.FirmwareUpToDate"));

        return detail is not null
            ? new(false, L("Fix.Fail.FirmwareNotApplied", detail))
            : new(false, L("Fix.Fail.FirmwareNoConfirmation"));
    }

    private static string? ExtractFwupdDetail(string? stdOut, string? stdErr)
    {
        // Strip ANSI CSI sequences and carriage-return progress spinner fragments, then keep meaningful lines.
        var lines = new List<string>();
        foreach (var raw in new[] { stdErr, stdOut })
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var cleaned = System.Text.RegularExpressions.Regex.Replace(raw, @"\x1B\[[0-9;?]*[ -/]*[@-~]", "");
            foreach (var line in cleaned.Split('\n'))
            {
                var segment = line.Contains('\r') ? line[(line.LastIndexOf('\r') + 1)..] : line;
                var trimmed = segment.Trim();
                if (trimmed.Length == 0) continue;
                if (trimmed.All(c => c is '[' or ']' or '*' or '-' or ' ' or '.' or '═' or '─')) continue;
                trimmed = trimmed.TrimStart('•', '·', '▪', '◦').TrimStart();
                if (trimmed.Length == 0) continue;
                if (trimmed.StartsWith("Devices with no available firmware", StringComparison.OrdinalIgnoreCase)) continue;
                if (trimmed.StartsWith("Devices with the latest available firmware", StringComparison.OrdinalIgnoreCase)) continue;
                lines.Add(trimmed);
            }
        }
        if (lines.Count == 0) return null;

        // Prefer lines after "Devices that were not updated correctly" or lines mentioning error/failed/skipped/UEFI.
        var notUpdatedIdx = lines.FindIndex(l => l.Contains("not updated correctly", StringComparison.OrdinalIgnoreCase));
        if (notUpdatedIdx >= 0)
        {
            var tail = lines.Skip(notUpdatedIdx + 1).Take(3).ToList();
            if (tail.Count > 0) return Truncate(string.Join(" — ", tail), 240);
        }

        var interesting = lines.Where(l =>
            l.Contains("fail", StringComparison.OrdinalIgnoreCase)
            || l.Contains("error", StringComparison.OrdinalIgnoreCase)
            || l.Contains("cannot", StringComparison.OrdinalIgnoreCase)
            || l.Contains("could not", StringComparison.OrdinalIgnoreCase)
            || l.Contains("not ", StringComparison.OrdinalIgnoreCase)
            || l.Contains("require", StringComparison.OrdinalIgnoreCase)
            || l.Contains("skip", StringComparison.OrdinalIgnoreCase)
            || l.Contains("denied", StringComparison.OrdinalIgnoreCase)).Take(3).ToList();
        if (interesting.Count > 0)
            return Truncate(string.Join(" — ", interesting), 240);

        return Truncate(string.Join(" — ", lines.TakeLast(2)), 240);

        static string Truncate(string s, int max) => s.Length <= max ? s : s[..(max - 1)] + "…";
    }

    private async Task<RemediationResult> RunInstallLinuxUpdatesAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
            return new(false, L("Fix.Err.LinuxUpdatesOnlyLinux"));

        if (File.Exists("/usr/bin/apt-get") || File.Exists("/bin/apt-get"))
        {
            var refresh = await commands.RunAdminToolAsync("env", ["LC_ALL=C", "apt-get", "update"], AptListRefreshTimeout, ct).ConfigureAwait(false);
            var pr = await commands.RunAdminToolAsync("env", ["LC_ALL=C", "apt-get", .. AdminCommandAllowlist.AptUpgradeArgs], UpdateTimeout, ct).ConfigureAwait(false);
            var skippedMissing = IsAptFetchFailure(pr);
            if (pr is not { ExitCode: 0 } && IsAptFetchFailure(pr))
            {
                // Stale lists point at package builds the mirror has replaced (404). Refresh and retry, skipping what is still missing.
                refresh = await commands.RunAdminToolAsync("env", ["LC_ALL=C", "apt-get", "update"], AptListRefreshTimeout, ct).ConfigureAwait(false);
                pr = await commands.RunAdminToolAsync("env", ["LC_ALL=C", "apt-get", .. AdminCommandAllowlist.AptUpgradeFixMissingArgs], UpdateTimeout, ct).ConfigureAwait(false);
            }
            if (pr is { ExitCode: 0 })
            {
                var restart = File.Exists("/var/run/reboot-required");
                var partial = AptRetryNote(skippedMissing, pr);
                return new(true, AptUpgradeSummary(pr.StdOut) + partial + (restart ? L("Fix.Outcome.LinuxUpdatesRestartKernel") : ""), RestartNeeded: restart);
            }
            if (refresh is not { ExitCode: 0 } && IsAptFetchFailure(pr))
                return new(false, PackageManagerFailure(refresh, "apt-get", L("Fix.Fail.AptRefresh")));
            return new(false, PackageManagerFailure(pr, "apt-get", L("Fix.Fail.AptUpgrade")));
        }

        if (File.Exists("/usr/bin/dnf") || File.Exists("/bin/dnf"))
        {
            var pr = await commands.RunAdminToolAsync("dnf", ["-y", "upgrade"], UpdateTimeout, ct).ConfigureAwait(false);
            if (pr is { ExitCode: 0 })
            {
                var restart = File.Exists("/var/run/reboot-required");
                return new(true, L("Fix.Outcome.DnfUpgraded") + (restart ? L("Fix.Outcome.LinuxUpdatesRestart") : ""), RestartNeeded: restart);
            }
            return new(false, PackageManagerFailure(pr, "dnf", L("Fix.Fail.DnfUpgrade")));
        }

        return new(false, L("Fix.Fail.NoAptOrDnf"));
    }

    private async Task<RemediationResult> RunRebootToUefiSetupAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
            return new(false, L("Fix.Err.UefiRebootOnlyLinux"));
        var pr = await commands.RunAdminToolAsync("systemctl", ["reboot", "--firmware-setup"], ct).ConfigureAwait(false);
        if (pr is { ExitCode: 0 })
            return new(true, L("Fix.Outcome.UefiRebooting"), RestartNeeded: true);
        return new(false, PackageManagerFailure(pr, "systemctl", L("Fix.Fail.UefiReboot")));
    }

    private async Task<RemediationResult> RunEnableLinuxAutoUpdatesAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
            return new(false, L("Fix.Err.LinuxAutoUpdatesOnlyLinux"));

        if (File.Exists("/usr/bin/apt-get") || File.Exists("/bin/apt-get"))
        {
            if (!File.Exists("/usr/bin/unattended-upgrade"))
            {
                _ = await commands.RunAdminToolAsync("apt-get", ["update"], AptListRefreshTimeout, ct).ConfigureAwait(false);
                var install = await commands.RunAdminToolAsync("apt-get", ["install", "-y", "unattended-upgrades"], CleanupTimeout, ct).ConfigureAwait(false);
                if (install is not { ExitCode: 0 })
                    return new(false, PackageManagerFailure(install, "apt-get", L("Fix.Fail.InstallUnattendedUpgrades")));
            }
            return await RunAgentScriptAsync(
                AgentScripts.Of(AgentScripts.LinuxAptAutoUpgrades),
                L("Fix.Outcome.EnabledUnattendedUpgrades"),
                L("Fix.Fail.EnableAutoUpdates"),
                ct).ConfigureAwait(false);
        }

        if (File.Exists("/usr/bin/dnf") || File.Exists("/bin/dnf"))
        {
            var install = await commands.RunAdminToolAsync("dnf", ["install", "-y", "dnf-automatic"], CleanupTimeout, ct).ConfigureAwait(false);
            if (install is not { ExitCode: 0 })
                return new(false, PackageManagerFailure(install, "dnf", L("Fix.Fail.InstallDnfAutomatic")));
            var enable = await commands.RunAdminToolAsync("systemctl", ["enable", "--now", "dnf-automatic.timer"], ct).ConfigureAwait(false);
            return enable is { ExitCode: 0 }
                ? new(true, L("Fix.Outcome.EnabledDnfAutomatic"))
                : new(false, PackageManagerFailure(enable, "systemctl", L("Fix.Fail.EnableDnfTimer")));
        }

        return new(false, L("Fix.Fail.NoAptOrDnf"));
    }

    private async Task<RemediationResult> RunApplyLinuxSshSettingAsync(AreaAction action, CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
            return new(false, L("Fix.Err.LinuxSshOnlyLinux"));
        if (Security.LinuxSshFixes.Find(action.Target) is not { } ssh)
            return new(false, L("Fix.Err.NotLinuxSshSetting"));

        var write = await RunAgentScriptAsync(
            AgentScripts.Of(AgentScripts.LinuxSshSetting, ssh.Key),
            ssh.DoneMessage,
            L("Fix.Fail.LinuxSshApply", ssh.Label),
            ct).ConfigureAwait(false);
        if (!write.Success) return write;

        // Reload only a running sshd. A missing or stopped service still has the setting on disk; it applies when sshd starts.
        const string sshUnit = "ssh.service";
        const string sshdUnit = "sshd.service";
        var sshState = await commands.RunAdminToolAsync("systemctl", ["is-active", "--", sshUnit], ct).ConfigureAwait(false);
        var sshdState = await commands.RunAdminToolAsync("systemctl", ["is-active", "--", sshdUnit], ct).ConfigureAwait(false);
        var runningUnit = SshdServiceIsRunning(sshState) ? sshUnit : SshdServiceIsRunning(sshdState) ? sshdUnit : null;
        if (runningUnit is not null)
        {
            var reload = await commands.RunAdminToolAsync("systemctl", ["reload-or-restart", "--", runningUnit], ct).ConfigureAwait(false);
            return SshdReloadResult(write, sshdRunning: true, reload);
        }
        if (SshdServiceIsAbsentOrInactive(sshState) && SshdServiceIsAbsentOrInactive(sshdState))
            return SshdReloadResult(write, sshdRunning: false, reload: null);

        // is-active didn't say. Try the reload, and treat "unit not found" / "not active" as the service not running.
        ProcessResult? lastReload = null;
        var sawRealFailure = false;
        foreach (var unit in new[] { sshUnit, sshdUnit })
        {
            var reload = await commands.RunAdminToolAsync("systemctl", ["reload-or-restart", "--", unit], ct).ConfigureAwait(false);
            lastReload = reload;
            if (reload is { ExitCode: 0 }) return write;
            if (!SshdReloadSaysNotRunning(reload)) sawRealFailure = true;
        }
        return SshdReloadResult(write, sshdRunning: sawRealFailure, lastReload);
    }

    /// <summary><c>systemctl is-active</c> exit 0, or stdout <c>active</c>/<c>reloading</c>.</summary>
    internal static bool SshdServiceIsRunning(ProcessResult? state)
    {
        if (state is { ExitCode: 0 }) return true;
        var word = FirstLineWord(state?.StdOut);
        return word.Equals("active", StringComparison.OrdinalIgnoreCase)
            || word.Equals("reloading", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The unit is missing, stopped, or systemd itself isn't running. Not a failed reload of a live sshd.</summary>
    internal static bool SshdServiceIsAbsentOrInactive(ProcessResult? state)
    {
        if (state is null || SshdServiceIsRunning(state)) return false;
        var word = FirstLineWord(state.StdOut);
        if (word.Equals("inactive", StringComparison.OrdinalIgnoreCase)
            || word.Equals("unknown", StringComparison.OrdinalIgnoreCase)
            || word.Equals("failed", StringComparison.OrdinalIgnoreCase)
            || word.Equals("activating", StringComparison.OrdinalIgnoreCase)
            || word.Equals("deactivating", StringComparison.OrdinalIgnoreCase)
            || word.Equals("dead", StringComparison.OrdinalIgnoreCase))
            return true;
        if (state.ExitCode is 3 or 4) return true;
        return SshdReloadSaysNotRunning(state);
    }

    internal static bool SshdReloadSaysNotRunning(ProcessResult? state)
    {
        if (state is null) return false;
        var text = state.StdOut + "\n" + state.StdErr;
        return text.Contains("not found", StringComparison.OrdinalIgnoreCase)
            || text.Contains("not-found", StringComparison.OrdinalIgnoreCase)
            || text.Contains("not active", StringComparison.OrdinalIgnoreCase)
            || text.Contains("not been booted with systemd", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Failed to connect to bus", StringComparison.Ordinal);
    }

    /// <summary>
    /// A written SSH setting whose daemon isn't running is still a success (it applies on the next start).
    /// A reload that fails while sshd is running is reported.
    /// </summary>
    internal static RemediationResult SshdReloadResult(RemediationResult write, bool sshdRunning, ProcessResult? reload)
    {
        if (!sshdRunning)
            return new(true, L("Fix.Outcome.SshSavedForStart", write.Message));
        if (reload is { ExitCode: 0 }) return write;
        var detail = reload?.StdErr;
        if (string.IsNullOrWhiteSpace(detail)) detail = reload?.StdOut;
        if (string.IsNullOrWhiteSpace(detail)) detail = "no response from systemctl";
        return new(false, L("Fix.Fail.SshReload", write.Message, detail.Trim()));
    }

    private static string FirstLineWord(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return "";
        var line = text.Trim().Split('\n', '\r')[0].Trim();
        var space = line.IndexOf(' ');
        return space < 0 ? line : line[..space];
    }

    private static readonly TimeSpan AptListRefreshTimeout = TimeSpan.FromMinutes(5);

    /// <summary>"Installed 37 updates. 6 are held back by Ubuntu's gradual rollout …" from an apt upgrade's output.</summary>
    internal static string AptUpgradeSummary(string? output)
    {
        var upgraded = AptOutput.Upgraded(output);
        var held = AptOutput.Held(output);
        var phased = held.Count(h => h.Value == AptHold.Phased);
        var keptBack = held.Count(h => h.Value == AptHold.KeptBack);
        var text = upgraded switch
        {
            null => L("Fix.Outcome.AptUpgradedGeneric"),
            0 when held.Count == 0 => L("Fix.Outcome.EverythingUpToDate"),
            0 => L("Fix.Outcome.NoUpdatesInstalledYet"),
            _ => $"Installed {AreaModuleBase.Plural(upgraded.Value, "update")}.",
        };
        if (phased > 0)
            text += $" {AreaModuleBase.Plural(phased, "update")} {(phased == 1 ? "is" : "are")} still in the distribution's gradual (phased) rollout and will install once released to this PC.";
        if (keptBack > 0)
            text += $" {AreaModuleBase.Plural(keptBack, "update")} {(keptBack == 1 ? "was" : "were")} held back because installing would remove other packages (sudo apt full-upgrade).";
        return text;
    }

    /// <summary>apt could not download a package (typically a 404 because the lists name a build the mirror replaced).</summary>
    internal static bool IsAptFetchFailure(ProcessResult? pr) =>
        pr is not null
        && (pr.StdErr.Contains("Failed to fetch", StringComparison.Ordinal)
            || pr.StdOut.Contains("Failed to fetch", StringComparison.Ordinal));

    /// <summary>
    /// Shown only when the <c>--fix-missing</c> retry still left packages un-upgraded (a fetch error on that retry,
    /// or a "not upgraded" count above the packages apt held for phasing or dependency changes). A retry that
    /// installed everything after the list refresh stays quiet.
    /// </summary>
    internal static string AptRetryNote(bool firstAttemptHadFetchFailure, ProcessResult? retry) =>
        firstAttemptHadFetchFailure && retry is { ExitCode: 0 } && RetrySkippedPackages(retry)
            ? L("Fix.Outcome.AptRetrySkipped")
            : "";

    private static bool RetrySkippedPackages(ProcessResult retry)
    {
        if (IsAptFetchFailure(retry)) return true;
        var notUpgraded = AptOutput.NotUpgraded(retry.StdOut);
        if (notUpgraded is not > 0) return false;
        return notUpgraded.Value > AptOutput.Held(retry.StdOut).Count;
    }

    private string PackageManagerFailure(ProcessResult? pr, string tool, string prefix)
    {
        if (SystemCommandRunner.AgentFailure(pr) is { } agentWhy) return agentWhy;
        if (pr is { TimedOut: true }) return $"{prefix}: {tool} timed out.";
        if (pr is not null)
        {
            var detail = ExtractPackageManagerError(pr.StdErr) ?? ExtractPackageManagerError(pr.StdOut);
            if (detail is not null) return $"{prefix}: {detail}";
            return $"{prefix} ({tool} exit code {pr.ExitCode}).";
        }
        return Failure(pr, prefix + ".");
    }

    private static string? ExtractPackageManagerError(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return null;
        var lines = output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var aptErrors = lines
            .Where(l => l.StartsWith("E:", StringComparison.Ordinal) || l.StartsWith("Error:", StringComparison.OrdinalIgnoreCase))
            .Select(l => l.StartsWith("E:", StringComparison.Ordinal) ? l[2..].Trim() : l)
            .Where(l => l.Length > 0)
            .Take(2)
            .ToList();
        if (aptErrors.Count > 0)
            return AreaReportExport.Text(string.Join(" — ", aptErrors), 240);
        return FirstUsefulLine(output);
    }

    private async Task<RemediationResult> RunCleanTempFilesAsync(CancellationToken ct)
    {
        if (IsRealLinux)
        {
            var (tempFiles, tempBytes) = await Task.Run(() => TempFileCleaner.Clean(TempFileCleaner.DefaultRoots(), DateTime.Now - TempFileCleaner.MinAge, ct), ct).ConfigureAwait(false);
            var (trashFiles, trashBytes) = await Task.Run(() => TempFileCleaner.CleanLinuxTrash(ct: ct), ct).ConfigureAwait(false);
            var totalFiles = tempFiles + trashFiles;
            var totalBytes = tempBytes + trashBytes;
            if (totalBytes > 0) try { journal?.Add(Changes.ChangeRecord.New(Changes.ChangeKind.TempFiles, Guid.NewGuid().ToString("N"), $"{totalFiles}:{totalBytes}", Localization.CoreText.L("Change.TempFilesTrashCleaned", HardwareInventory.FormatBytes(totalBytes)), Actor)); } catch { }
            return new(
                true,
                Localization.CoreText.L("Fix.Outcome.CleanedTempTrash", totalFiles, HardwareInventory.FormatBytes(totalBytes)),
                FreedDiskBytes: Math.Max(0, totalBytes),
                RemovedFiles: Math.Max(0, totalFiles));
        }

        var pr = await commands.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.CleanTemp), CleanupTimeout, ct).ConfigureAwait(false);
        if (pr is not { ExitCode: 0 } || string.IsNullOrWhiteSpace(pr.StdOut))
            return new(false, L("Fix.Fail.CleanTemp"));

        try
        {
            using var doc = JsonDocument.Parse(pr.StdOut);
            var root = doc.RootElement;
            var count = root.TryGetProperty("RemovedFiles", out var c) && c.TryGetInt32(out var ci) ? ci : 0;
            var bytes = root.TryGetProperty("FreedBytes", out var b) && b.TryGetInt64(out var bi) ? bi : 0L;
            if (bytes > 0) try { journal?.Add(Changes.ChangeRecord.New(Changes.ChangeKind.TempFiles, Guid.NewGuid().ToString("N"), $"{count}:{bytes}", Localization.CoreText.L("Change.TempFilesCleaned", HardwareInventory.FormatBytes(bytes)), Actor)); } catch { }
            return new(
                true,
                Localization.CoreText.L("Fix.Outcome.CleanedTempRecycleBin", count, HardwareInventory.FormatBytes(bytes)),
                FreedDiskBytes: Math.Max(0, bytes),
                RemovedFiles: Math.Max(0, count));
        }
        catch
        {
            return new(true, Localization.CoreText.L("Fix.Outcome.CleanedTempSimple"));
        }
    }

    private static RemediationPlan PlanDeleteDuplicates(AreaAction action)
    {
        if (!DuplicateFilesModule.TryParseDeletionSets(action.Target, out var sets))
        {
            return new(action, L("Fix.Title.DeleteDuplicates"), L("Fix.Err.NoValidDuplicateSet"), L("Fix.How.NothingWillBeDeleted"), L("Fix.Warn.RescanDuplicates"), false);
        }
        int totalFiles = sets.Sum(s => s.Delete.Count);
        string title = totalFiles == 1
            ? L("Fix.Title.RecycleDuplicateOne")
            : L("Fix.Title.RecycleDuplicateMany", totalFiles);
        string whatItIs = sets.Count == 1
            ? L("Fix.Why.RecycleDuplicateOneSet", sets[0].Keep, string.Join(", ", sets[0].Delete))
            : L("Fix.Why.RecycleDuplicateManySets", totalFiles, sets.Count);
        return new(
            action,
            title,
            whatItIs,
            L("Fix.How.RecycleDuplicateFiles"),
            L("Fix.Warn.RecycleBinNote"),
            true);
    }

    private async Task<RemediationResult> RunDeleteDuplicateFilesAsync(AreaAction action, CancellationToken ct)
    {
        if (!DuplicateFilesModule.TryParseDeletionSets(action.Target, out var sets))
            return new(false, L("Fix.Err.NoValidDuplicates"));
        var module = new DuplicateFilesModule(log, recycleBin);
        var (ok, message, freedBytes, removedFiles) = await Task.Run(() => module.DeleteDuplicates(sets, ct), ct).ConfigureAwait(false);
        return new(ok, message, FreedDiskBytes: freedBytes, RemovedFiles: removedFiles);
    }

    private RemediationPlan PlanDeleteLargeFile(AreaAction action)
    {
        var path = action.Target?.Trim() ?? "";
        if (string.IsNullOrWhiteSpace(path) || !IsRootedFilePath(path))
            return new(action, L("Fix.Title.DeleteFileGeneric"), L("Fix.Err.NoValidFilePath"), "", L("Fix.How.NothingWillBeDeleted"), false);

        var name = string.IsNullOrWhiteSpace(action.TargetLabel) ? FileNameOf(path) : action.TargetLabel;
        if (DiskSpaceModule.IsIgnoredLargeFileExtension(Path.GetExtension(path))
            || DiskSpaceModule.IsSystemFilePath(path, windowsDir: DiskSpaceModule.GetWindowsDirectory()))
        {
            return new(action, L("Fix.Title.DeleteFile", name), L("Fix.Why.RefusedSystemFile", path), "", L("Fix.Warn.FileCannotBeDeleted"), false);
        }
        if (DiskSpaceModule.IsProgramFilePath(path))
            return new(action, L("Fix.Title.DeleteFile", name), L("Fix.Why.RefusedProgramFile", path), "", L("Fix.Warn.UninstallProgramInstead"), false);

        var files = LargeFiles;
        if (!files.Exists(path))
            return new(action, L("Fix.Title.DeleteFile", name), L("Fix.Why.FileNoLongerExists", path), "", L("Fix.How.NothingWillBeDeleted"), false);

        var bytes = files.DiskBytes(path);
        var sizeNote = bytes > 0 ? $" ({HardwareInventory.FormatBytes(bytes)})" : "";

        return new(
            action,
            L("Fix.Title.DeleteFile", name),
            L("Fix.Why.RecycleLargeFile", path, sizeNote),
            L("Fix.How.RecycleLargeFile"),
            L("Fix.Warn.RecycleBinNote"),
            true);
    }

    private async Task<RemediationResult> RunDeleteLargeFileAsync(AreaAction action, CancellationToken ct)
    {
        var path = action.Target?.Trim() ?? "";
        if (string.IsNullOrWhiteSpace(path) || !IsRootedFilePath(path))
            return new(false, L("Fix.Err.NoValidFilePath"));
        if (DiskSpaceModule.IsIgnoredLargeFileExtension(Path.GetExtension(path))
            || DiskSpaceModule.IsSystemFilePath(path, windowsDir: DiskSpaceModule.GetWindowsDirectory()))
        {
            return new(false, L("Fix.Err.ProtectedSystemFile"));
        }
        if (DiskSpaceModule.IsProgramFilePath(path))
            return new(false, L("Fix.Err.InstalledProgramFile"));
        var files = LargeFiles;
        if (!files.Exists(path))
            return new(false, L("Fix.Err.FileNoLongerExists", path));

        var name = FileNameOf(path);
        var size = files.DiskBytes(path);
        var (ok, err) = await Task.Run(() =>
        {
            ct.ThrowIfCancellationRequested();
            var deleted = files.SendToRecycleBin(path, out var error);
            return (deleted, error);
        }, ct).ConfigureAwait(false);

        if (!ok)
            return new(false, string.IsNullOrWhiteSpace(err) ? L("Fix.Fail.DeleteLargeFile", name) : L("Fix.Fail.DeleteLargeFileWithErr", name, err));

        return new(true, L("Fix.Outcome.RecycledLargeFile", name, HardwareInventory.FormatBytes(size)), FreedDiskBytes: size, RemovedFiles: 1);
    }

    // Windows paths on any host too: a simulated PC on Linux deletes its recorded C:\ files.
    private static bool IsRootedFilePath(string path) =>
        Path.IsPathRooted(path) || (path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] is '\\' or '/');

    private static string FileNameOf(string path) => path[(path.LastIndexOfAny(['\\', '/']) + 1)..];

    // ---- Undo support: what a setting was before a reversible fix changes it ----


    private async Task<Changes.ChangeRecord?> CaptureBeforeAsync(AreaAction action, CancellationToken ct)
    {
        if (journal is null) return null;
        try
        {
            return action.Kind switch
            {
                RemediationKind.SetBalancedPowerPlan => await CapturePowerPlanBeforeAsync(ct).ConfigureAwait(false),
                RemediationKind.DisableFastStartup => settings?.GetFastStartup() == 1
                    ? NewChangeRecord(Changes.ChangeKind.FastStartup, "", "1", Localization.CoreText.L("Change.FastStartupOff"), restart: true) : null,
                RemediationKind.DisableSystemProxy => settings?.GetUserProxyEnable() == 1
                    ? NewChangeRecord(Changes.ChangeKind.SystemProxy, "", "1", Localization.CoreText.L("Change.SystemProxyOff")) : null,
                RemediationKind.ApplySecuritySetting => await CaptureSecuritySettingBeforeAsync(action.Target, ct).ConfigureAwait(false),
                RemediationKind.DisableDeviceWake => await CaptureDeviceWakeBeforeAsync(action.Target, ct).ConfigureAwait(false),
                RemediationKind.DisableWakeTimer => DeviceWake.IsSafeTaskPath(action.Target)
                    ? NewChangeRecord(Changes.ChangeKind.WakeTimer, action.Target, "true", Localization.CoreText.L("Change.CantWakePc", DeviceWake.ShortTaskName(action.Target))) : null,
                RemediationKind.SetPublicDns or RemediationKind.ResetDhcpDns => CaptureAdapterDnsBefore(action),
                RemediationKind.SetHpBatteryChargeLimit => await CaptureHpBatteryBeforeAsync(action.Target, ct).ConfigureAwait(false),
                RemediationKind.EnableSystemProtection => DriveLetters(action.Target) is { Length: 1 } spDrive
                    ? NewChangeRecord(Changes.ChangeKind.SystemProtection, spDrive, "off", Localization.CoreText.L("Change.SystemProtectionOn", spDrive))
                    : null,
                RemediationKind.DisableStartupItem => memory is null ? null
                    : await Startup.StartupFix.CaptureAsync(memory, action.Target, StartupLabel(action), Actor, log ?? commands.Log, ct).ConfigureAwait(false),
                RemediationKind.EnlargeRestorePointStorage => await CaptureShadowStorageBeforeAsync(action.Target, ct).ConfigureAwait(false),
                _ => null,
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogWarn($"Couldn't record the previous setting for {action.Kind}: {ex.Message}");
            return null;
        }
    }

    private static string StartupLabel(AreaAction action) => string.IsNullOrWhiteSpace(action.TargetLabel) ? action.Target : action.TargetLabel;

    private Changes.ChangeRecord NewChangeRecord(Changes.ChangeKind k, string target, string? prev, string label, bool restart = false) =>
        Changes.ChangeRecord.New(k, target, prev, label, Actor, restart);

    private async Task<Changes.ChangeRecord?> CapturePowerPlanBeforeAsync(CancellationToken ct)
    {
        var pr = await commands.RunAsync(SystemCommandRunner.SystemTool("powercfg.exe"), ["/getactivescheme"], ct).ConfigureAwait(false);
        return Changes.UndoService.ParseSchemeGuid(pr?.StdOut) is { } g && !g.Equals(BalancedPlanGuid, StringComparison.OrdinalIgnoreCase)
            ? NewChangeRecord(Changes.ChangeKind.PowerPlan, "", g, Localization.CoreText.L("Change.PowerPlanBalanced")) : null;
    }

    private async Task<Changes.ChangeRecord?> CaptureSecuritySettingBeforeAsync(string target, CancellationToken ct)
    {
        if (Security.SecurityFixes.Find(target) is not { } sf) return null;
        var cur = await commands.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.SecurityRead, sf.Key), null, ct).ConfigureAwait(false);
        var prev = cur is { ExitCode: 0 } ? cur.StdOut.Trim() : null;
        return prev is not null && Security.SecurityFixes.ParsePrevious(sf.Key, prev) is not null
            ? NewChangeRecord(Changes.ChangeKind.SecuritySetting, sf.Key, prev, sf.Done.TrimEnd('.'), restart: sf.RestartNeeded) : null;
    }

    /// <summary>The drive's restore point storage limit before it grows, journaled only when the fix will raise it.</summary>
    private async Task<Changes.ChangeRecord?> CaptureShadowStorageBeforeAsync(string target, CancellationToken ct)
    {
        var drive = DriveLetters(target);
        if (drive.Length != 1) return null;
        var pr = await commands.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.ShadowStorage, "read", drive), null, ct).ConfigureAwait(false);
        if (pr is not { ExitCode: 0 } || ReadShadowStorageAnswer(pr.StdOut) is not { Found: true } a) return null;
        if (ShadowStorageSize.AlreadyLargeEnough(new(a.BeforeBytes, a.UsedBytes, a.CapacityBytes))) return null;
        return NewChangeRecord(Changes.ChangeKind.ShadowStorage, drive, a.BeforeBytes.ToString(System.Globalization.CultureInfo.InvariantCulture),
            L("Change.RestorePointStorageGrown", drive, ShadowStorageSize.TargetPercent, ShadowStorageSize.Describe(a.BeforeBytes, a.CapacityBytes)));
    }

    private async Task<Changes.ChangeRecord?> CaptureHpBatteryBeforeAsync(string target, CancellationToken ct)
    {
        if (!Battery.HpBatteryCharge.TryParseTarget(target, out var name, out var value)) return null;
        var cur = await commands.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.HpBatteryRead, name), null, ct).ConfigureAwait(false);
        var prev = cur is { ExitCode: 0 } ? cur.StdOut.Trim() : null;
        return Battery.HpBatteryCharge.IsValue(prev) && prev != value
            ? NewChangeRecord(Changes.ChangeKind.HpBiosSetting, name, prev, Localization.CoreText.L("Change.BatteryChargeLimited"), restart: true) : null;
    }

    private async Task<Changes.ChangeRecord?> CaptureDeviceWakeBeforeAsync(string target, CancellationToken ct)
    {
        // Journaled only when the device is armed now, under Windows' own spelling of its name.
        var armed = await DeviceWake.QueryArmedAsync(commands, ct).ConfigureAwait(false);
        return armed is not null && DeviceWake.FindArmed(armed, target) is { } device
            ? NewChangeRecord(Changes.ChangeKind.DeviceWake, device, "armed", Localization.CoreText.L("Change.CantWakePc", device)) : null;
    }

    private Changes.ChangeRecord? CaptureAdapterDnsBefore(AreaAction action)
    {
        if (!SystemSettingsRules.IsAdapterName(action.Target)) return null;
        var dns = settings?.GetAdapterDns(action.Target);
        if (dns is null) return null;
        var label = action.Kind == RemediationKind.SetPublicDns
            ? Localization.CoreText.L("Change.PublicDnsSet", Display(action))
            : Localization.CoreText.L("Change.DhcpDnsReset", Display(action));
        return NewChangeRecord(Changes.ChangeKind.AdapterDns, action.Target, dns, label);
    }
}
