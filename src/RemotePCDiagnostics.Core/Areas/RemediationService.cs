using System.Text.Json;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;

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
            : string.IsNullOrEmpty(extra) ? "Requires administrator privileges." : "Requires administrator privileges. " + extra;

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
        RemediationKind.CheckAndInstallDriverUpdates => new(action, Localization.CoreText.L("Fix.Title.CheckDriverUpdates"),
            "Searches Windows Update for pending hardware driver updates for this PC.",
            "If driver updates are available, Windows will download and install them (or open Optional Driver Updates if confirmation is needed).",
            "Installing display or network drivers may briefly flicker the screen or reconnect the network.", true),
        RemediationKind.ReinstallVendorDriver => Drivers.VendorDriverInstaller.TryParseTarget(action.Target, out var drvVendor, out var drvPkgId, out _)
            ? new(action,
                action.ButtonText.StartsWith("Install ", StringComparison.OrdinalIgnoreCase) ? $"Download & install {label}?"
                    : action.ButtonText.StartsWith("Update ", StringComparison.OrdinalIgnoreCase) ? $"Download & update {label}?"
                    : $"Download & reinstall {label}?",
                $"Downloads official driver package {drvPkgId} from {drvVendor}, verifies its digital signature in the elevated Agent, runs a silent {(action.ButtonText.StartsWith("Install ", StringComparison.OrdinalIgnoreCase) ? "install" : action.ButtonText.StartsWith("Update ", StringComparison.OrdinalIgnoreCase) ? "update" : "reinstall")}, and rescans hardware.",
                "Replaces missing, outdated, or half-installed driver files with a clean copy from the PC maker. Never restarts the PC automatically.",
                AdminNote("Installing display, network, or input drivers may briefly flicker or reconnect. A restart may be required to finish."), true)
            : new(action, "Reinstall vendor driver?", "", "", "Unsupported vendor driver package.", false),
        RemediationKind.InstallAllVendorDrivers => Drivers.VendorDriverInstaller.TryParseBatchTarget(action.Target, out var batchVendor, out var batchPkgIds)
            ? new(action,
                $"Install all {batchPkgIds.Count} driver update{(batchPkgIds.Count == 1 ? "" : "s")} from {batchVendor}?",
                $"Downloads, verifies, and silently installs {batchPkgIds.Count} {batchVendor} driver package{(batchPkgIds.Count == 1 ? "" : "s")} one at a time: {(string.IsNullOrWhiteSpace(action.TargetLabel) ? string.Join(", ", batchPkgIds) : action.TargetLabel)}.",
                "Installs each package in order through the elevated Agent, verifies its Authenticode signature and SHA-256 hash, rescans hardware, and checks that each driver updated. A failure on one package does not skip the rest. Never restarts the PC automatically.",
                AdminNote("Installing display, network, or input drivers may briefly flicker or reconnect. A restart may be required to finish."), true)
            : new(action, "Install vendor drivers?", "", "", "Unsupported vendor driver batch target.", false),
        RemediationKind.CheckAndInstallWindowsUpdates => PendingUpdates.TryParseCloseAndUpdateTarget(action.Target, out var closeProcs)
            ? new(action, Localization.CoreText.L("Fix.Title.CloseAndRetryWindowsUpdates"),
                $"Closes {string.Join(", ", closeProcs)} before scanning and installing Windows updates.",
                "Stops the running app(s) that may be holding the failed update open, then runs Windows Update.",
                "Save any open work in those apps before continuing. Some updates may still require a restart.", true)
            : new(action, Localization.CoreText.L("Fix.Title.CheckWindowsUpdates"),
                "Searches Windows Update for pending security and quality updates.",
                "Windows will scan for pending updates and start downloading and installing them.",
                "Some updates may require a restart after installation finishes.", true),
        RemediationKind.RestartDevice => new(action, Localization.CoreText.L("Fix.Title.RestartDevice", label),
            $"Resets hardware device '{label}' in Device Manager via pnputil.",
            "Windows will stop and restart the device driver without rebooting the PC.",
            AdminNote("If this is a network or display device, it may briefly disconnect or flicker."),
            !string.IsNullOrWhiteSpace(action.Target)),
        RemediationKind.EnableDevice => new(action, Localization.CoreText.L("Fix.Title.EnableDevice", label),
            $"Re-enables disabled device '{label}' in Device Manager via pnputil.",
            "Windows will enable the device and load its driver.", AdminNote(),
            !string.IsNullOrWhiteSpace(action.Target)),
        RemediationKind.ScanHardwareChanges => new(action, Localization.CoreText.L("Fix.Title.ScanHardwareChanges"),
            "Triggers a Plug and Play device rescan across the system.",
            "Windows will check all buses for newly connected or reset hardware devices.", null, true),
        RemediationKind.SetBalancedPowerPlan => new(action, Localization.CoreText.L("Fix.Title.SetBalancedPowerPlan"),
            "The PC is currently using a Power Saver scheme that caps CPU clock speeds.",
            "Windows will activate the standard Balanced power plan immediately so the processor can boost to full speed when needed.", null, true),
        RemediationKind.DisableFastStartup => new(action, Localization.CoreText.L("Fix.Title.DisableFastStartup"),
            "Fast Startup (Hiberboot) saves kernel state to disk on Shut Down instead of performing a full reset, which can cause multi-week uptimes and driver quirks.",
            "Sets HiberbootEnabled = 0 in the Windows registry so every Shut Down performs a clean boot.", AdminNote(), true),
        RemediationKind.SetHpBatteryChargeLimit => Battery.HpBatteryCharge.TryParseTarget(action.Target, out var hpName, out var hpValue)
            ? new(action, Localization.CoreText.L("Fix.Title.LimitBatteryCharge"),
                "This PC stays plugged in at 100% charge, which wears its battery out faster. HP's BIOS can stop charging at about 80%.",
                $"Sets the HP BIOS setting \"{hpName}\" to \"{hpValue}\". It takes effect after the next restart; undo sets the old value back.",
                "Not possible when a BIOS setup password is set: change it in BIOS setup (F10 at startup) instead.", true)
            : new(action, action.ButtonText, "", "This isn't an HP battery setting this app changes.", "This isn't an HP battery setting this app changes.", Allowed: false),
        RemediationKind.ScheduleCleanRestart => PlanScheduleCleanRestart(action),
        RemediationKind.CancelScheduledRestart => new(action, "Cancel scheduled restart?",
            "Aborts a pending timed Windows shutdown or restart and clears the post-reboot auto-resume entry.",
            "Runs 'shutdown /a' and removes the pending sign-in task so the PC stays on.", null, true),
        RemediationKind.EndProcessGroup => PlanEndProcess(action, label),
        RemediationKind.DisableDeviceWake => PlanDisableDeviceWake(action, label),
        RemediationKind.DisableWakeTimer => new(action, Localization.CoreText.L("Fix.Title.StopWaking", label),
            $"Scheduled task '{action.Target}' has a wake timer set so it can wake this PC from sleep.",
            $"Turns off 'Wake the computer to run this task' (WakeToRun) on '{action.Target}'. The task still runs normally when the PC is awake. Undo turns WakeToRun back on.",
            DeviceWake.IsSafeTaskPath(action.Target) ? AdminNote() : "This isn't a scheduled task path this app can change.",
            DeviceWake.IsSafeTaskPath(action.Target)),
        RemediationKind.DisableSystemProxy => new(action, Localization.CoreText.L("Fix.Title.DisableSystemProxy"),
            "A system-wide proxy is currently enabled in Windows Internet Settings.",
            "Turns off ProxyEnable for the current Windows user so browsers and apps connect directly to the internet.",
            "If this PC is on a corporate network that requires a proxy server, disabling it may block web access.", true),
        RemediationKind.FlushDnsAndRenewIp => new(action, Localization.CoreText.L("Fix.Title.FlushDnsAndRenewIp"),
            "Clears stale DNS records and refreshes the DHCP lease on active network adapters.",
            "Runs 'ipconfig /flushdns' and 'ipconfig /renew'.",
            session?.Mode == SessionMode.Remote ? "Running in Remote mode: renewing the IP lease may briefly pause this remote session for a few seconds." : null, true),
        RemediationKind.SetPublicDns => new(action, Localization.CoreText.L("Fix.Title.SetPublicDns", label),
            $"Configures adapter '{label}' to use fast, reliable public DNS servers (1.1.1.1 and 8.8.8.8).",
            "Updates the IPv4 DNS server addresses on this adapter.", AdminNote(), !string.IsNullOrWhiteSpace(action.Target)),
        RemediationKind.ResetDhcpDns => new(action, Localization.CoreText.L("Fix.Title.ResetDhcpDns", label),
            (action.CurrentSetting is { Length: > 0 } dns ? $"Current DNS servers on {label} at last check: {DnsSpeedTest.FormatServers(dns)}. " : "")
            + $"Restores automatic DNS settings on adapter '{label}'.",
            "Clears custom static DNS server addresses so Windows uses the DNS provided by the router/DHCP.",
            AdminNote(), !string.IsNullOrWhiteSpace(action.Target)),
        _ => null,
    };

    private RemediationPlan PlanScheduleCleanRestart(AreaAction action)
    {
        var remote = session?.Mode == SessionMode.Remote;
        return new(
            action,
            remote ? "Schedule a clean PC restart in 60 seconds (and auto-resume this remote session)?" : "Schedule a clean PC restart in 60 seconds?",
            "Records current memory and process usage, registers a sign-in task to relaunch Remote PC Diagnostics into the same session, and restarts the PC in 60 seconds. Where Windows allows it, the same user is signed back in automatically with the screen locked.",
            remote
                ? "After the PC reboots and signs back in, Remote PC Diagnostics will automatically reconnect to this exact remote session link, re-measure running resources, and log the RAM/process reduction in History."
                : "After the PC reboots and signs back in, Remote PC Diagnostics will automatically relaunch, re-measure running resources, and log the RAM/process reduction in History.",
            remote
                ? "Remote mode: the connection will pause while Windows restarts and automatically resume once the user signs back in. Make sure any unsaved documents are saved."
                : "Make sure any unsaved documents are saved before restarting.",
            true);
    }

    private RemediationPlan PlanDisableDeviceWake(AreaAction action, string label)
    {
        var warning = DeviceWake.IsProtectedBusOrHub(action.Target)
            ? "Stopping wake on a USB hub, controller, or composite device can disconnect keyboards, mice, or docks plugged into it (Code 43). Disable wake on an individual device instead."
            : DeviceWake.IsSafeName(action.Target) ? AdminNote() : "This isn't a device name this app can change.";
        return new(
            action,
            Localization.CoreText.L("Fix.Title.StopWaking", label),
            $"'{label}' is allowed to wake this PC from sleep. A mouse nudged in a bag or a network adapter often wakes a PC by itself and drains the battery.",
            $"Runs 'powercfg /devicedisablewake' for this one device. The PC then stays asleep when the device is used; the power button (and the lid, on a laptop) still wake it. Undo lets the device wake the PC again.",
            warning,
            DeviceWake.CanDisableWake(action.Target));
    }

    private static bool IsRealLinux => OperatingSystem.IsLinux() && !Simulation.SimulationMode.IsOn;

    private RemediationPlan? PlanStorageAndRepair(AreaAction action, string label) => action.Kind switch
    {
        RemediationKind.CleanTempFiles => IsRealLinux
            ? new(action, Localization.CoreText.L("Fix.Title.CleanTempTrash"),
                "Removes unlocked temporary files in /tmp and /var/tmp (older than 24 hours), and empties the Trash (~/.local/share/Trash).",
                "Frees disk space without touching personal documents, downloads, or active app files.", null, true)
            : new(action, Localization.CoreText.L("Fix.Title.CleanTempRecycleBin"),
                "Removes unlocked temporary files in %TEMP%, C:\\Windows\\Temp (older than 24 hours), and empties the Recycle Bin.",
                "Frees disk space without touching personal documents, downloads, or active app files.", null, true),
        RemediationKind.DeleteDuplicateFiles => PlanDeleteDuplicates(action),
        RemediationKind.DeleteLargeFile => PlanDeleteLargeFile(action),
        RemediationKind.OptimizeSsd => PlanOptimizeSsd(action, label),
        RemediationKind.RepairComponentStore => new(action, Localization.CoreText.L("Fix.Title.RepairComponentStore"),
            "Repairs corruption DISM found in the Windows component store (the copies Windows uses to fix its own files)."
            + (action.Target == "needs-source" ? " DISM reported the store cannot be repaired from local files: this needs Windows Update (internet) or a matching installation source." : ""),
            "Runs 'dism.exe /English /Online /Cleanup-Image /RestoreHealth' (10–30 minutes; may download files from Windows Update). Not undoable.", AdminNote(), true),
        RemediationKind.RepairSystemFiles => new(action, Localization.CoreText.L("Fix.Title.RepairSystemFiles"),
            "Replaces corrupt or changed protected Windows files with good copies from the component store.",
            "Runs 'sfc.exe /scannow' (10–20 minutes), after DISM RestoreHealth when both run. Not undoable.", AdminNote(), true),
        RemediationKind.RestartLinuxService => new(action, $"Restart {action.Target}?",
            "Starts a service that failed again. If it fails at once, the journal says why (journalctl -u " + action.Target + " -b).",
            $"The Agent runs 'systemctl restart -- {action.Target}'. Nothing to undo.", AdminNote(),
            OperatingSystem.IsLinux() && AdminCommandAllowlist.IsServiceUnitName(action.Target)),
        RemediationKind.ResetFailedLinuxService => new(action, $"Clear failed state of {action.Target}?",
            "Clears systemd's failed status for this service without restarting it. Useful for oneshot or crash-report services whose previous run failed.",
            $"The Agent runs 'systemctl reset-failed -- {action.Target}'. Nothing to undo.", AdminNote(),
            OperatingSystem.IsLinux() && AdminCommandAllowlist.IsServiceUnitName(action.Target)),
        RemediationKind.EnableLinuxFirewall => new(action, "Turn on the firewall (ufw)?",
            "Blocks connections from other computers that nothing on this PC asked for. Programs on this PC can still reach the internet.",
            "The Agent runs 'ufw --force enable'. A remote session over ssh to this PC would need 'sudo ufw allow ssh'. Not undoable here: 'sudo ufw disable' turns it off.",
            AdminNote(), OperatingSystem.IsLinux()),
        RemediationKind.SyncSystemClock => new(action, "Sync the PC clock now?",
            "Resyncs the system clock with the OS time server so HTTPS sites, 2FA codes, Windows Update, and sign-in work reliably.",
            OperatingSystem.IsLinux()
                ? "The Agent runs 'timedatectl set-ntp true'. Nothing to undo."
                : "The Agent runs 'w32tm.exe /resync /force'. Nothing to undo.",
            AdminNote(), Allowed: true),
        RemediationKind.InstallLinuxDrivers => new(action, "Install recommended Linux drivers & firmware?",
            "Installs recommended hardware drivers via ubuntu-drivers (when available) and updates the linux-firmware package so missing device drivers and firmware can load.",
            "The Agent runs 'ubuntu-drivers install' (if installed) and 'apt-get update' + 'apt-get install -y linux-firmware'. Not undoable. A restart is usually needed for newly installed kernel drivers to load.",
            AdminNote("A restart may be needed afterwards."), OperatingSystem.IsLinux()),
        RemediationKind.InstallLinuxTool => AdminCommandAllowlist.IsAllowedLinuxToolPackage(action.Target)
            ? new(action, $"Install {label}?",
                $"Installs the '{action.Target}' diagnostic package so this Linux check can read hardware telemetry.",
                $"The root Agent installs '{action.Target}' using the system package manager (apt-get, dnf, pacman, or zypper). Not undoable here.",
                AdminNote(), OperatingSystem.IsLinux())
            : new(action, action.ButtonText, "", "This package isn't on the allowed diagnostic tool list.", "This package isn't on the allowed diagnostic tool list.", Allowed: false),
        RemediationKind.InstallLinuxFirmware => new(action, "Install pending firmware updates (fwupd)?",
            "Installs available UEFI/BIOS and device firmware updates from the Linux Vendor Firmware Service (LVFS) using fwupdmgr.",
            "The Agent runs 'fwupdmgr update --assume-yes --no-reboot-check'. Firmware updates cannot be undone.",
            AdminNote("Keep the computer plugged in to AC power until the update finishes. Some firmware updates need a restart to finish installing."),
            OperatingSystem.IsLinux()),
        RemediationKind.InstallLinuxUpdates => new(action, "Install waiting Linux system updates?",
            "Installs waiting package and security updates using the system package manager (apt-get or dnf).",
            "The root Agent runs 'apt-get update' + non-interactive 'apt-get upgrade' (keeping existing config files) or 'dnf -y upgrade'. Not undoable. A restart may be needed afterwards.",
            AdminNote("A restart may be needed afterwards."), OperatingSystem.IsLinux()),
        RemediationKind.ApplyLinuxSysctl => Security.LinuxSysctlFixes.Find(action.Target) is { } lx
            ? new(action, $"{lx.ButtonText}?", lx.WhatItIs, lx.WhatChanges, AdminNote(), OperatingSystem.IsLinux())
            : new(action, action.ButtonText, "", "This setting isn't one this app changes.", "This setting isn't one this app changes.", Allowed: false),
        RemediationKind.RebootToUefiSetup => new(action, "Reboot into UEFI / BIOS setup now?",
            "Restarts this computer directly into its firmware setup screen so you can enable UEFI Secure Boot.",
            "The root Agent runs 'systemctl reboot --firmware-setup'. The computer will restart immediately and your remote session will disconnect until it boots back into Linux.",
            AdminNote("Save any open work before continuing. Enable Secure Boot in the firmware Security/Boot menu, then save and exit."),
            OperatingSystem.IsLinux()),
        RemediationKind.EnableLinuxAutoUpdates => new(action, "Enable automatic security updates?",
            "Installs and turns on automatic background security updates (unattended-upgrades on Ubuntu/Debian or dnf-automatic on Fedora/RHEL).",
            "The root Agent installs the automatic updates package if missing and enables daily security updates.",
            AdminNote(), OperatingSystem.IsLinux()),
        RemediationKind.ApplyLinuxSshSetting => Security.LinuxSshFixes.Find(action.Target) is { } ssh
            ? new(action, $"{ssh.ButtonText}?", ssh.WhatItIs, ssh.WhatWillHappen, AdminNote(), OperatingSystem.IsLinux())
            : new(action, action.ButtonText, "", "This SSH setting isn't one this app changes.", "This SSH setting isn't one this app changes.", Allowed: false),
        RemediationKind.RepairWindowsSystemFiles => new(action, Localization.CoreText.L("Fix.Title.RepairWindowsSystemFiles"),
            "Repairs the Windows component store first, then scans and replaces corrupt or changed protected Windows system files.",
            "Runs 'dism.exe /English /Online /Cleanup-Image /RestoreHealth' (10–30 minutes; may download files from Windows Update), then 'sfc.exe /scannow' (10–20 minutes). Not undoable.",
            AdminNote("May need a restart to finish."), true),
        RemediationKind.AnalyzeComponentStore => new(action, "Analyze the Windows component store?",
            "Measures the component store (WinSxS) and reports whether a cleanup is recommended.",
            "Runs 'dism.exe /English /Online /Cleanup-Image /AnalyzeComponentStore' (a few minutes). Changes nothing on the PC.", AdminNote(), true),
        RemediationKind.CleanUpComponentStore => new(action, Localization.CoreText.L("Fix.Title.CleanUpComponentStore"),
            "Removes older versions of Windows components that newer updates have replaced.",
            "Runs 'dism.exe /English /Online /Cleanup-Image /StartComponentCleanup' (10–30 minutes). Installed updates can still be uninstalled afterwards. On some PCs Windows finds damaged files in the store after it: RPCD checks for that when the cleanup ends, and 'Repair system files' puts them back. Not undoable.",
            AdminNote("Restart the PC afterwards, before repairing the store again."), true),
        RemediationKind.RepairComponentStoreFromImage => new(action, "Repair the Windows component store from a Windows image?",
            $"Repairs the component store from '{label}' instead of Windows Update, for when Windows Update doesn't have the files.",
            "Finds the image of this PC's Windows edition, then runs 'dism.exe /English /Online /Cleanup-Image /RestoreHealth /Source:… /LimitAccess' (10–30 minutes). Not undoable.",
            WindowsRepair.IsImagePath(action.Target)
                ? AdminNote("The image must be the same Windows version and edition as this PC; another version usually fails.")
                : "This isn't a Windows image file (.wim or .esd) this app can use.",
            WindowsRepair.IsImagePath(action.Target)),
        RemediationKind.InstallUpdate => new(action, $"Install {label}?",
            "Installs this one update from Windows Update and leaves the other pending updates alone.",
            "Windows downloads the update if needed and installs it. Not undoable from here.",
            Guid.TryParse(action.Target, out _) ? "The update may need a restart to finish. A display or network driver may briefly flicker the screen or reconnect the network."
                : "This update has no Windows Update ID.",
            Guid.TryParse(action.Target, out _)),
        _ => null,
    };

    private RemediationPlan PlanOptimizeSsd(AreaAction action, string label)
    {
        var dl = DriveLetters(action.Target);
        var hasLetters = dl.Length > 0;
        return new(action, Localization.CoreText.L("Fix.Title.OptimizeSsd", label),
            "Sends TRIM / ReTrim optimization commands to the solid-state drive so it can maintain peak write speeds.",
            hasLetters ? $"Runs 'Optimize-Volume -DriveLetter {string.Join(",", dl.ToCharArray())} -ReTrim'." : "Nothing will run.",
            hasLetters ? AdminNote() : "This drive has no drive letter to optimize.",
            hasLetters);
    }

    private RemediationPlan? PlanSettingsAndDev(AreaAction action, string label, bool remoteDisplay) => action.Kind switch
    {
        RemediationKind.ApplySecuritySetting => Security.SecurityFixes.Find(action.Target) is { } sf
            ? new(action, $"{sf.ButtonText}?", sf.WhatItIs, sf.WhatHappens, sf.Caveat, true)
            : new(action, action.ButtonText, "", "This setting isn't one this app changes.", "This setting isn't one this app changes.", Allowed: false),
        RemediationKind.InstallBiosUpdate => PlanInstallBiosUpdate(action, label),
        RemediationKind.OpenSettings => PlanOpenSettings(action, label, remoteDisplay),
        RemediationKind.EnableStorageSense => new(action, Localization.CoreText.L("Fix.Title.EnableStorageSense"),
            "Windows Storage Sense automatically cleans temporary files and old Recycle Bin items so the system drive doesn't silently fill up.",
            string.IsNullOrWhiteSpace(action.Target)
                ? "Sets HKCU StoragePolicy\\01 = 1 while preserving your existing schedule and retention choices (Windows defaults apply to unset values). Undo restores the setting, but cannot recover files Windows has already deleted."
                : $"Sets HKCU StoragePolicy\\01 = 1. {action.Target}",
            "Undo restores the Storage Sense setting, but cannot recover files Windows has already deleted.", true),
        RemediationKind.DisableOfficeAddin => Office.OfficeAddins.TryParseTarget(action.Target, out var officeApp, out _)
            ? new(action, Localization.CoreText.L("Fix.Title.DisableOfficeAddin", label),
                $"{officeApp} loads this add-in every time it opens, and it is slow to load.",
                $"{officeApp} stops loading it for this Windows account, starting the next time {officeApp} opens. Its buttons and features disappear from {officeApp} until you undo this. The program it belongs to stays installed.",
                "Check first that the person using this PC doesn't need it.", true)
            : new(action, action.ButtonText, "", "That isn't an Office add-in this app can turn off.", "That isn't an Office add-in this app can turn off.", Allowed: false),
        RemediationKind.ResetMaxProcessorState => new(action, Localization.CoreText.L("Fix.Title.ResetMaxProcessorState"),
            "The active power scheme currently limits maximum processor state on AC below 100%.",
            "Sets the active scheme's AC Maximum processor state (PROCTHROTTLEMAX) to 100% and reapplies it if still active. Undo puts the previous value back on that scheme without switching plans.",
            null, true),
        RemediationKind.MovePackageCacheToDevDrive => DevDrivePackageCaches.TryParseActionTarget(action.Target, out var cacheSpec, out var cacheFolder)
            ? new(action, $"Use Dev Drive for {cacheSpec.ToolName} cache?",
                $"Redirects {cacheSpec.EnvVar} to your Dev Drive ({cacheFolder}) so package restores benefit from Dev Drive performance mode.",
                $"Sets your user environment variable {cacheSpec.EnvVar} to {cacheFolder} and creates the folder. The existing cache stays on C: (use Storage cleanup to reclaim it if desired). Restart any open terminals and IDEs for the new path to take effect. Undo restores or removes the environment variable.",
                null, true)
            : new(action, action.ButtonText, "", "This cache target isn't on the allowlist.", "This cache target isn't on the allowlist.", Allowed: false),
        RemediationKind.CreatePersistentDevDrive => new(action, "Create persistent Dev Drive (50 GB ReFS)?",
            "Creates a dynamically expanding 50 GB ReFS Dev Drive VHDX with Defender Performance Mode so builds and package caches run faster.",
            "Mounts a persistent Dev Drive via the elevated Agent and grants your account modify permissions. Undo detaches and removes the VHDX.",
            AdminNote("Requires Windows 11 with Dev Drive support and at least 50 GB free on the system drive."), true),
        RemediationKind.InstallDotNetSdk => IsAllowedDotNetSdkPackage(action.Target)
            ? new(action, $"Install {DotNetSdkDisplayName(action.Target)} (side-by-side)?",
                $"Installs {DotNetSdkDisplayName(action.Target)} alongside your existing SDKs via winget ({action.Target}).",
                "Runs winget install silently for the official Microsoft package. Existing SDKs remain installed and global.json-pinned repos stay on their pinned version.",
                "Requires internet access and winget (App Installer). Can be uninstalled later from Windows Installed Apps.", true)
            : new(action, action.ButtonText, "", "This .NET SDK package isn't on the allowlist.", "This .NET SDK package isn't on the allowlist.", Allowed: false),
        RemediationKind.EnableSystemProtection => DriveLetters(action.Target) is { Length: 1 } spDrive
            ? new(action, Localization.CoreText.L("Fix.Title.EnableSystemProtection", spDrive),
                "Windows System Protection lets Windows save restore points before major updates, driver installs, or repairs so you can roll back if something goes wrong.",
                $"Enables System Protection on {spDrive}: through the elevated Agent using Windows' default storage cap. Undo turns System Protection back off on {spDrive}:.",
                AdminNote("Windows allocates a small percentage of drive space for restore points automatically."), true)
            : new(action, action.ButtonText, "", "That isn't a valid drive letter.", "That isn't a valid drive letter.", Allowed: false),
        RemediationKind.DisableStartupItem => Startup.StartupFix.Plan(action, label, AdminNote()),
        RemediationKind.UninstallProgram => Startup.StartupUninstall.Plan(action, AdminNote()),
        RemediationKind.EnlargeRestorePointStorage => DriveLetters(action.Target) is { Length: 1 } ssDrive
            ? new(action, Localization.CoreText.L("Fix.Title.EnlargeRestorePointStorage", ssDrive),
                $"Windows deleted or skipped restore points on {ssDrive}: because the space set aside for them was full. More room keeps them from being thrown away.",
                $"Raises the most space restore points may use on {ssDrive}: to {ShadowStorageSize.TargetPercent}% of the drive through the elevated Agent (vssadmin resize shadowstorage). It never lowers a larger limit, and the space is only used as restore points need it. Undo sets the old limit back.",
                AdminNote("Files and apps are untouched."), true)
            : new(action, action.ButtonText, "", "That isn't a valid drive letter.", "That isn't a valid drive letter.", Allowed: false),
        RemediationKind.CreateRestorePoint => DriveLetters(action.Target) is { Length: 1 } rpDrive
            ? new(action, Localization.CoreText.L("Fix.Title.CreateRestorePoint", rpDrive),
                "Creates a Windows System Restore snapshot (\"Remote PC Diagnostics\") of system files and settings before making changes.",
                $"Calls Windows System Restore through the elevated Agent to record a restore point on {rpDrive}:. Leaves user documents untouched.",
                AdminNote("Windows skips creating another restore point if one was already created within the last 24 hours."), true)
            : new(action, action.ButtonText, "", "That isn't a valid drive letter.", "That isn't a valid drive letter.", Allowed: false),
        _ => null,
    };

    private RemediationPlan PlanInstallBiosUpdate(AreaAction action, string label)
    {
        var title = string.IsNullOrWhiteSpace(label)
            ? "Update BIOS to latest version?"
            : $"Update BIOS to {(label.StartsWith("BIOS ", StringComparison.OrdinalIgnoreCase) ? label[5..].Trim() : label)}?";
        var warning = bios is null
            ? "BIOS update service is not available in this session."
            : AdminNote("Requires AC power. Save open work first: the PC restarts by itself to flash the firmware. Do not turn off or unplug the PC while the BIOS update is applying.");
        return new(action, title,
            "Downloads, verifies, and stages the official vendor BIOS/UEFI firmware update for this PC.",
            "Checks AC power, battery level, and BitLocker prerequisites, suspends BitLocker for one reboot if active, verifies the signed vendor package, stages the BIOS update, then restarts the PC in 60 seconds to apply it. The app (and a remote session) reconnects after Windows signs back in. Not undoable.",
            warning, bios is not null);
    }

    private RemediationPlan PlanOpenSettings(AreaAction action, string label, bool remoteDisplay = false)
    {
        var allowedUri = Optimizations.MemoryCommandAllowlist.IsAllowedSettingsUri(action.Target);
        var remote = IsRemoteSession || remoteDisplay;
        var warning = openUri is null
            ? "Opening Windows settings is not available in this session."
            : !allowedUri ? "This settings link isn't allowed."
            : remote ? $"Opens on the remote PC's screen (not in this browser) and needs someone at the PC to finish."
            : null;
        return new(action,
            remote ? $"Open {label} on the PC's screen?" : $"Open {label}?",
            "Windows requires changing this setting directly in its own settings screen.",
            remote
                ? $"Opens {label} on the remote PC's desktop so someone at the PC can make the change (and accept any administrator prompt), then re-run this check to verify."
                : $"Opens {label} on this PC. Make the change there, then re-run this check to verify.",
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
            return "Sound devices can't be changed in this session.";
        if (Audio.AudioFixService.NeedsPolicyConfig(kind) && !audio.CanChangeSettings)
            return "Windows doesn't let this app change that sound setting on this PC. Use Sound settings instead.";
        return null;
    }

    private static RemediationPlan BuildAudioPlan(AreaAction action, string? unavailable, string title, string what, string happens, string? warning, bool valid) =>
        new(action, title, what, happens, unavailable ?? (valid ? warning : "This isn't a sound device this app can change."), unavailable is null && valid);

    private RemediationPlan? PlanAudioEndpoint(AreaAction action, string label, string? unavailable, string t, bool device, string id, string rest) => action.Kind switch
    {
        RemediationKind.UnmuteAudioEndpoint => BuildAudioPlan(action, unavailable, $"Unmute {label}?",
            $"{label} is muted, so nothing {(Audio.AudioTargets.FlowOf(id) == Audio.AudioFlow.Input ? "you say is heard" : "plays")}.",
            "Turns mute off on this device, as the speaker icon in the taskbar does. Undo mutes it again.", null, device && rest.Length == 0),
        RemediationKind.RaiseAudioVolume => PlanRaiseAudioVolume(action, label, unavailable, device, id, rest),
        RemediationKind.EvenAudioBalance => BuildAudioPlan(action, unavailable, $"Even out the balance of {label}?",
            $"One side of {label} is much quieter than the other, so it may sound like one speaker is dead.",
            "Sets the left and right levels to the louder of the two, as the balance sliders in Sound settings do. Undo puts the old levels back.", null, device && rest.Length == 0),
        RemediationKind.SetDefaultAudioEndpoint => PlanSetDefaultAudioEndpoint(action, label, unavailable, t),
        RemediationKind.EnableAudioEndpoint => BuildAudioPlan(action, unavailable, $"Turn on {label}?",
            $"{label} is disabled in Windows' Sound settings, so apps can't use it.",
            "Turns the device back on, as Enable in the Sound control panel does. Undo turns it off again.", null, device && rest.Length == 0),
        RemediationKind.ResetAudioFormat => BuildAudioPlan(action, unavailable, $"Reset the sound format of {label}?",
            $"The format of {label} was changed from the driver's default, which can stop it playing or recording.",
            "Puts the driver's default format back (the Sound control panel's Advanced tab). Undo puts the old format back.", null, device && rest.Length == 0),
        RemediationKind.ToggleAudioEnhancements => PlanToggleAudioEnhancements(action, label, unavailable, device, rest),
        _ => null,
    };

    private static RemediationPlan PlanRaiseAudioVolume(AreaAction action, string label, string? unavailable, bool device, string id, string rest)
    {
        var input = Audio.AudioTargets.FlowOf(id) == Audio.AudioFlow.Input;
        return BuildAudioPlan(action, unavailable, $"Raise the {(input ? "microphone level" : "volume")} of {label}?",
            input ? $"{label} is set so low that others may not hear you." : $"{label} is so quiet it may sound silent.",
            $"Sets the level to {(input ? "80" : "50")}%. Undo puts the old level back.", null, device && rest.Length == 0);
    }

    private static RemediationPlan PlanSetDefaultAudioEndpoint(AreaAction action, string label, string? unavailable, string t)
    {
        if (t is Audio.AudioTargets.Output or Audio.AudioTargets.Input)
        {
            var isInput = t == Audio.AudioTargets.Input;
            return BuildAudioPlan(action, unavailable,
                isInput ? "Choose the microphone" : "Choose where sound plays",
                isInput ? "Pick the microphone apps should use." : "Pick the speakers or headphones apps should play to.",
                "Makes the device you pick the Windows default. Undo makes the previous device the default again.", null, true);
        }
        var calls = t.EndsWith(Audio.AudioTargets.CallsSuffix, StringComparison.Ordinal);
        var deviceId = calls ? t[..^Audio.AudioTargets.CallsSuffix.Length] : t;
        var flowVerb = Audio.AudioTargets.FlowOf(deviceId) == Audio.AudioFlow.Input ? "record from" : "play sound on";
        return BuildAudioPlan(action, unavailable, $"Make {label} the default?",
            $"Apps will {flowVerb} {label}{(calls ? ", calls included" : "")}.",
            "Changes the Windows default device. Undo makes the previous device the default again.", null, Audio.AudioTargets.IsEndpointId(deviceId));
    }

    private static RemediationPlan PlanToggleAudioEnhancements(AreaAction action, string label, string? unavailable, bool device, string rest)
    {
        var off = rest == Audio.AudioTargets.Off;
        return BuildAudioPlan(action, unavailable, $"Turn audio enhancements {(off ? "off" : "on")} for {label}?",
            off ? $"Sound makers' enhancements (equalizers, virtual surround) can stop {label} from working." : $"Audio enhancements are off for {label}.",
            $"Turns the device's \"Audio enhancements\" switch {(off ? "off" : "on")}. Undo puts it back.",
            "Some devices sound different with enhancements off.",
            device && rest is Audio.AudioTargets.Off or Audio.AudioTargets.On);
    }

    private RemediationPlan? PlanAudioServiceOrApp(AreaAction action, string label, string? unavailable, string t, bool device, string rest) => action.Kind switch
    {
        RemediationKind.UnmuteAudioSession => BuildAudioPlan(action, unavailable, $"Unmute {rest} in the Volume mixer?",
            $"{rest} is muted in the Volume mixer, so it makes no sound.",
            "Unmutes that app only. Undo mutes it again while it's still running.", null, device && Session.AgentScripts.IsProcessName(rest)),
        RemediationKind.AllowCapturePrivacy => PlanAllowCapturePrivacy(action, unavailable, t),
        RemediationKind.StartAudioServices => BuildAudioPlan(action, unavailable, "Start Windows Audio?",
            "Windows Audio isn't running, so no sound can play or be recorded.",
            "Starts Windows Audio Endpoint Builder, then Windows Audio, through the Agent, and checks they're running.", AdminNote(), t.Length == 0),
        RemediationKind.RestartAudioServices => BuildAudioPlan(action, unavailable, "Restart Windows Audio?",
            "Windows Audio isn't answering, so sound devices can't be opened.",
            "Restarts Windows Audio through the Agent. If the sound devices still don't answer, restarts Windows Audio Endpoint Builder too.",
            AdminNote("Sound will stop for a few seconds, and apps playing audio (calls, music) may need to be restarted."), t.Length == 0),
        RemediationKind.SetAudioServicesAutomatic => BuildAudioPlan(action, unavailable, "Turn Windows Audio back on?",
            "A Windows Audio service is disabled, so no sound can play.",
            "Sets the disabled Windows Audio services to Automatic and starts them, through the Agent. Undo puts the start-up type back.",
            AdminNote(), t.Length == 0),
        RemediationKind.CloseAudioHolder => PlanCloseAudioHolder(action, label, unavailable, device, rest),
        _ => null,
    };

    private static RemediationPlan PlanAllowCapturePrivacy(AreaAction action, string? unavailable, string t)
    {
        var thing = (Audio.CapturePrivacy.IsCapability(t) ? Audio.CapturePrivacy.Thing(t) : "Microphone").ToLowerInvariant();
        return BuildAudioPlan(action, unavailable, $"Turn on {thing} access?",
            $"Windows privacy settings stop apps from using the {thing}.",
            $"Turns on the {thing} switches that are off: the per-account ones here, the device-wide one through the Agent. Undo turns them off again.",
            "Apps that are already open may need to be restarted.", Audio.CapturePrivacy.IsCapability(t));
    }

    private static RemediationPlan PlanCloseAudioHolder(AreaAction action, string label, string? unavailable, bool device, string rest)
    {
        if (device && rest.Length == 0)
            return BuildAudioPlan(action, unavailable, "Close the app holding the device?", $"An app has taken over {label}, so other apps can't use it.",
                "Pick the app to close. It's closed right away, like End task.", "Unsaved work in that app may be lost.", true);
        if (!device || !Session.AgentScripts.IsProcessName(rest) || ProcessProtection.IsProtected(rest))
            return new(action, $"Close {rest}?", "", "This app can't be closed from here.", $"{rest} is protected or isn't an app this app can close.", false);
        var holder = new AreaAction(RemediationKind.EndProcessGroup, action.ButtonText, rest, rest);
        return BuildAudioPlan(action, unavailable, $"Close {rest}?", $"{rest} is using {label} so other apps can't.",
            PlanEndProcess(holder, rest).WhatWillHappen + " Not undoable.", "Any unsaved work inside that app will be lost.", true);
    }

    private static RemediationPlan PlanEndProcess(AreaAction action, string label)
    {
        if (ProcessProtection.IsProtected(action.Target))
        {
            return new(
                action,
                $"End {label}?",
                $"{label} is a core Windows or diagnostics process.",
                "This process cannot be terminated from here.",
                $"{label} is protected by Windows and cannot be stopped.",
                Allowed: false);
        }

        return new(
            action,
            $"End {label}?",
            $"Closes all running instances of '{action.Target}'.",
            "Windows will terminate the process immediately to free its memory and CPU usage.",
            "Any unsaved work inside that app will be lost.",
            Allowed: true);
    }

    public async Task<RemediationResult> ExecuteAsync(AreaAction action, CancellationToken ct = default, string origin = "")
    {
        var actor = Actor;
        var plan = Plan(action);
        Log($"{actor} requested {action.Kind} target='{action.Target}'");

        var result = plan.Allowed
            ? await ExecutePlannedActionAsync(action, plan, actor, ct).ConfigureAwait(false)
            : new(false, plan.Warning ?? "This action is not allowed.");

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
            return new(false, "Cancelled. Windows may still finish the operation in the background.");
        }
        catch (Exception ex)
        {
            LogError($"{action.Kind} failed: {ex}");
            return new(false, $"Couldn't complete '{action.ButtonText}'. " + ElevationService.AdminRepairHint);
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
        RemediationKind.RestartDevice => await RunPnpUtilAsync(["/restart-device", action.Target], $"Restarted {Display(action)}", $"Couldn't restart {Display(action)} (administrator rights required).", ct).ConfigureAwait(false),
        RemediationKind.EnableDevice => await RunPnpUtilAsync(["/enable-device", action.Target], $"Enabled {Display(action)}", $"Couldn't enable {Display(action)} (administrator rights required).", ct).ConfigureAwait(false),
        RemediationKind.ScanHardwareChanges => await RunPnpUtilAsync(["/scan-devices"], Localization.CoreText.L("Fix.Outcome.ScannedHardware"), "Couldn't scan for hardware changes.", ct).ConfigureAwait(false),

        RemediationKind.SetBalancedPowerPlan => OperatingSystem.IsWindows()
            ? await RunSimpleAsync(
                SystemCommandRunner.SystemTool("powercfg.exe"),
                ["/setactive", BalancedPlanGuid],
                Localization.CoreText.L("Fix.Outcome.PowerPlanBalanced"),
                "Couldn't switch the power plan.",
                ct).ConfigureAwait(false)
            : await RunSimpleAsync(
                "powerprofilesctl",
                ["set", "balanced"],
                "Switched active power profile to Balanced.",
                "Couldn't switch the power profile (power-profiles-daemon may not be installed).",
                ct).ConfigureAwait(false),

        RemediationKind.DisableFastStartup => Apply(s => s.SetFastStartup(0),
            Localization.CoreText.L("Fix.Outcome.FastStartupOff"),
            "Couldn't turn off Fast Startup (administrator rights required)."),

        RemediationKind.SetHpBatteryChargeLimit => Battery.HpBatteryCharge.TryParseTarget(action.Target, out var hpSetName, out var hpSetValue)
            ? await RunAgentScriptAsync(AgentScripts.Of(AgentScripts.HpBatterySet, hpSetName, hpSetValue),
                $"Battery charging limited (\"{hpSetName}\" set to \"{hpSetValue}\"). Restart the PC for it to take effect.",
                "Couldn't change HP's battery setting.", ct).ConfigureAwait(false)
            : new(false, "This isn't an HP battery setting this app changes."),

        RemediationKind.ScheduleCleanRestart => await RunScheduleCleanRestartAsync(action, ct).ConfigureAwait(false),

        RemediationKind.CancelScheduledRestart => await RunCancelScheduledRestartAsync(ct).ConfigureAwait(false),

        RemediationKind.EndProcessGroup => await RunEndProcessAsync(action, ct).ConfigureAwait(false),

        RemediationKind.DisableSystemProxy => Apply(s => s.SetUserProxyEnable(0),
            Localization.CoreText.L("Fix.Outcome.SystemProxyOff"),
            "Couldn't disable the system proxy."),

        RemediationKind.FlushDnsAndRenewIp => await RunFlushAndRenewAsync(ct).ConfigureAwait(false),

        RemediationKind.SetPublicDns => Apply(s => s.SetAdapterDns(AdapterName(action.Target), PublicDns),
            Localization.CoreText.L("Fix.Outcome.ConfiguredPublicDns", Display(action)),
            $"Couldn't set DNS on {Display(action)} (administrator rights required)."),

        RemediationKind.ResetDhcpDns => Apply(s => s.SetAdapterDns(AdapterName(action.Target), []),
            Localization.CoreText.L("Fix.Outcome.ResetDhcpDns", Display(action)),
            $"Couldn't reset DNS on {Display(action)} (administrator rights required)."),

        RemediationKind.CleanTempFiles => await RunCleanTempFilesAsync(ct).ConfigureAwait(false),

        RemediationKind.DeleteDuplicateFiles => await RunDeleteDuplicateFilesAsync(action, ct).ConfigureAwait(false),

        RemediationKind.DeleteLargeFile => await RunDeleteLargeFileAsync(action, ct).ConfigureAwait(false),

        RemediationKind.ApplySecuritySetting => Security.SecurityFixes.Find(action.Target) is { } sf
            ? await RunSecurityFixAsync(sf, ct).ConfigureAwait(false)
            : new(false, "This setting isn't one this app changes."),

        RemediationKind.RepairComponentStore or RemediationKind.RepairSystemFiles or RemediationKind.AnalyzeComponentStore
            or RemediationKind.CleanUpComponentStore or RemediationKind.RepairComponentStoreFromImage
            or RemediationKind.RepairWindowsSystemFiles
            => ToResult(LastRepair = await RepairAsync(action, RepairProgress, ct).ConfigureAwait(false)),

        RemediationKind.InstallUpdate => await RunInstallUpdateAsync(action, ct).ConfigureAwait(false),

        RemediationKind.RestartLinuxService => AdminCommandAllowlist.IsServiceUnitName(action.Target)
            ? await RunRestartLinuxServiceAsync(action.Target!, ct).ConfigureAwait(false)
            : new(false, "That isn't a service name."),

        RemediationKind.ResetFailedLinuxService => AdminCommandAllowlist.IsServiceUnitName(action.Target)
            ? await RunAdminSimpleAsync("systemctl", ["reset-failed", "--", action.Target!],
                $"Cleared failed state for {action.Target}.",
                $"Could not clear failed state for {action.Target}.", ct).ConfigureAwait(false)
            : new(false, "That isn't a service name."),

        RemediationKind.EnableLinuxFirewall => await RunAdminSimpleAsync("ufw", ["--force", "enable"], "Turned on the firewall.",
            "The firewall (ufw) didn't turn on.", ct).ConfigureAwait(false),

        RemediationKind.SyncSystemClock => OperatingSystem.IsLinux()
            ? await RunAdminSimpleAsync("timedatectl", ["set-ntp", "true"], "Enabled NTP clock sync.",
                "Couldn't enable NTP clock sync.", ct).ConfigureAwait(false)
            : await RunAdminSimpleAsync("w32tm.exe", ["/resync", "/force"], "Synced the Windows clock.",
                "Couldn't sync the Windows clock.", ct).ConfigureAwait(false),

        RemediationKind.InstallLinuxDrivers => await RunInstallLinuxDriversAsync(ct).ConfigureAwait(false),

        RemediationKind.InstallLinuxTool => await RunInstallLinuxToolAsync(action, ct).ConfigureAwait(false),

        RemediationKind.InstallLinuxFirmware => await RunInstallLinuxFirmwareAsync(ct).ConfigureAwait(false),
        RemediationKind.InstallLinuxUpdates => await RunInstallLinuxUpdatesAsync(ct).ConfigureAwait(false),

        RemediationKind.ApplyLinuxSysctl => Security.LinuxSysctlFixes.Find(action.Target) is { } lx
            ? await RunAgentScriptAsync(AgentScripts.Of(AgentScripts.LinuxSysctl, lx.Key), lx.Done,
                $"Couldn't apply {lx.Label} (root Agent required).", ct).ConfigureAwait(false)
            : new(false, "That isn't a Linux sysctl setting this app changes."),

        RemediationKind.RebootToUefiSetup => await RunRebootToUefiSetupAsync(ct).ConfigureAwait(false),
        RemediationKind.EnableLinuxAutoUpdates => await RunEnableLinuxAutoUpdatesAsync(ct).ConfigureAwait(false),
        RemediationKind.ApplyLinuxSshSetting => await RunApplyLinuxSshSettingAsync(action, ct).ConfigureAwait(false),

        RemediationKind.DisableDeviceWake => await RunDisableDeviceWakeAsync(action, ct).ConfigureAwait(false),

        RemediationKind.DisableWakeTimer => DeviceWake.IsSafeTaskPath(action.Target)
            ? await RunAgentScriptAsync(
                AgentScripts.Of(AgentScripts.TaskWakeToRun, action.Target, "false"),
                Localization.CoreText.L("Fix.Outcome.WakeTimerStopped", Display(action)),
                $"Couldn't update scheduled task '{action.Target}' (administrator rights required).",
                ct).ConfigureAwait(false)
            : new(false, "This isn't a scheduled task path this app can change."),

        RemediationKind.InstallBiosUpdate => await RunInstallBiosUpdateAsync(action, ct).ConfigureAwait(false),

        RemediationKind.OptimizeSsd => await RunAgentScriptAsync(
            AgentScripts.Of(AgentScripts.OptimizeVolume, DriveLetters(action.Target)),
            Localization.CoreText.L("Fix.Outcome.OptimizedSsd", Display(action)),
            $"Couldn't optimize {Display(action)} (administrator rights required).",
            ct, OptimizeTimeout).ConfigureAwait(false),

        RemediationKind.OpenSettings => RunOpenSettings(action),

        RemediationKind.EnableStorageSense => RunEnableStorageSense(action),
        RemediationKind.DisableOfficeAddin => RunDisableOfficeAddin(action),

        RemediationKind.EnableSystemProtection => DriveLetters(action.Target) is { Length: 1 } spDrive
            ? await RunAgentScriptAsync(
                AgentScripts.Of(AgentScripts.SystemProtection, "enable", spDrive),
                Localization.CoreText.L("Fix.Outcome.SystemProtectionOn", spDrive),
                $"Couldn't turn on System Protection on {spDrive}: (administrator rights required).",
                ct).ConfigureAwait(false)
            : new(false, "That isn't a valid drive letter."),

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

        _ => new(false, "Unsupported action."),
    };

    /// <summary>A Sound fix: the service journals each value it changed (a picker change can change up to three roles).</summary>
    private async Task<RemediationResult> RunAudioAsync(AreaAction action, CancellationToken ct)
    {
        if (audio is null) return new(false, "Sound devices can't be changed in this session.");
        var o = await audio.RunAsync(action, Actor, ct).ConfigureAwait(false);
        foreach (var c in o.Changes)
            try { journal?.Add(c); } catch (Exception ex) { Log($"journal: {ex.Message}"); }
        return new(o.Success, o.Message);
    }

    private async Task<RemediationResult> RunCreateRestorePointAsync(AreaAction action, CancellationToken ct)
    {
        var drive = DriveLetters(action.Target);
        if (drive.Length != 1)
            return new(false, "That isn't a valid drive letter.");
        var pr = await commands.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.SystemProtection, "checkpoint", drive), null, ct).ConfigureAwait(false);
        if (pr is not { ExitCode: 0 })
            return new(false, Failure(pr, $"Couldn't create a restore point on {drive}: (administrator rights required)."));
        if (!string.IsNullOrWhiteSpace(pr.StdOut))
        {
            try
            {
                using var doc = System.Text.Json.JsonDocument.Parse(pr.StdOut);
                if (doc.RootElement.TryGetProperty("Created", out var createdProp) && createdProp.ValueKind == System.Text.Json.JsonValueKind.False)
                    return new(true, "Windows skipped creating a new restore point (a point may already have been created within the last 24 hours, or the restore storage cap may be full).", Skipped: true);
            }
            catch { /* plain success */ }
        }
        return new(true, $"Created a System Restore point on {drive}: (\"Remote PC Diagnostics\").");
    }

    private async Task<RemediationResult> RunEnlargeRestorePointStorageAsync(AreaAction action, CancellationToken ct)
    {
        var drive = DriveLetters(action.Target);
        if (drive.Length != 1)
            return new(false, "That isn't a valid drive letter.");
        var pr = await commands.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.ShadowStorage, "grow", drive), null, ct).ConfigureAwait(false);
        if (pr is not { ExitCode: 0 })
            return new(false, Failure(pr, $"Couldn't give restore points more room on {drive}: (administrator rights required)."));
        return ReadShadowStorageAnswer(pr.StdOut) is { } a
            ? a.Changed
                ? new(true, $"Restore points on {drive}: can now use up to {ShadowStorageSize.Describe(a.AfterBytes, a.CapacityBytes)} (was {ShadowStorageSize.Describe(a.BeforeBytes, a.CapacityBytes)}).")
                : new(true, $"Restore points on {drive}: can already use {ShadowStorageSize.Describe(a.BeforeBytes, a.CapacityBytes)}, so nothing changed. If Windows still deletes them, the drive was too busy for the storage to grow in time, or it is nearly full.")
            : new(true, $"Gave restore points more room on {drive}:.");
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
        if (!Audio.AudioTargets.TrySplit(action.Target, out var id, out var process) || process.Length == 0) return new(false, "Pick the app to close first.");
        if (!Session.AgentScripts.IsProcessName(process) || ProcessProtection.IsProtected(process)) return new(false, $"{process} is protected and cannot be closed.");
        if (audio?.SessionsOn(id) is { } sessions && !sessions.Any(x => string.Equals(x.ProcessName, process, StringComparison.OrdinalIgnoreCase)))
            return new(false, $"{process} isn't using the sound device anymore, so it was left open. Run Sound again.");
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
            return new(false, "Only Microsoft.DotNet.SDK.10 and Microsoft.DotNet.SDK.11 are allowed.");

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
            return new(true, $"{DotNetSdkDisplayName(pkgId)} installed silently side-by-side ({verNote}).");
        }

        if (SystemCommandRunner.AgentFailure(pr) is { } agentWhy)
            return new(false, agentWhy);
        var detail = FirstUsefulLine(pr?.StdErr) ?? FirstUsefulLine(pr?.StdOut);
        var failMsg = $"Could not install {DotNetSdkDisplayName(pkgId)} silently via the Agent.";
        return new(false, detail is not null ? $"{failMsg} ({detail})" : Failure(pr, failMsg));
    }

    private async Task<RemediationResult> RunCreatePersistentDevDriveAsync(AreaAction action, CancellationToken ct)
    {
        var tweaks = machineTweaks ?? (commands.ElevatedBridge is { } b ? new AgentMachineTweaks(b, log) : null);
        if (tweaks is null)
            return new(false, "Administrator Agent is required to create a persistent Dev Drive.");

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
            return new(false, mounted.Error ?? "Could not create persistent Dev Drive.");

        var driveRoot = $"{mounted.DriveLetter.TrimEnd(':', '\\').ToUpperInvariant()}:\\";
        journal?.Add(Changes.ChangeRecord.New(
            Changes.ChangeKind.PersistentDevDrive,
            mounted.VhdxPath,
            driveRoot,
            $"Created persistent Dev Drive ({driveRoot})",
            Actor));

        return new(true, $"Created and mounted persistent Dev Drive on {driveRoot} ({sizeGb} GB expandable ReFS).", CreatedDriveRoot: driveRoot);
    }

    private RemediationResult RunEnableStorageSense(AreaAction action)
    {
        if (registryTweaks is null)
            return new(false, "Registry settings are not available in this session.");

        var setting = Changes.RegistryAllowlist.StorageSenseEnabled;
        try
        {
            var prev = registryTweaks.ReadDword(setting);
            var createdKey = Changes.RegistryKeyCleanup.TopmostMissing(setting.Key, path => registryTweaks.RegistryKeyExists(setting.Root, path));
            registryTweaks.WriteDword(setting, 1);
            var verified = registryTweaks.ReadDword(setting);
            if (verified != 1)
                return new(false, "Windows Storage Sense setting did not verify after writing.");

            journal?.Add(Changes.ChangeRecord.New(
                Changes.ChangeKind.RegistryValue,
                setting.Target,
                Changes.RegistryAllowlist.Encode(prev),
                "Turned on Windows Storage Sense",
                Actor,
                createdKey: createdKey));
            return new(true, "Windows Storage Sense is now on (existing schedule and cleanup choices preserved).");
        }
        catch (Exception ex)
        {
            return new(false, $"Couldn't enable Storage Sense: {ex.Message}");
        }
    }

    private RemediationResult RunDisableOfficeAddin(AreaAction action)
    {
        if (registryTweaks is null)
            return new(false, "Registry settings are not available in this session.");
        if (!Office.OfficeAddins.TryParseTarget(action.Target, out var app, out var progId))
            return new(false, "That isn't an Office add-in this app can turn off.");

        var name = string.IsNullOrWhiteSpace(action.TargetLabel) ? $"{progId} in {app}" : action.TargetLabel;
        var setting = Office.OfficeAddins.Setting(app, progId);
        try
        {
            var prev = registryTweaks.ReadDword(setting);
            if (prev == Office.OfficeAddins.Off) return new(true, $"{name} is already off.");
            var createdKey = Changes.RegistryKeyCleanup.TopmostMissing(registryTweaks, setting.Root, setting.Key, log);
            registryTweaks.WriteDword(setting, Office.OfficeAddins.Off);
            if (registryTweaks.ReadDword(setting) != Office.OfficeAddins.Off)
                return new(false, $"Windows didn't keep the setting, so {name} is still on (your organization may manage Office add-ins).");

            journal?.Add(Changes.ChangeRecord.New(Changes.ChangeKind.RegistryValue, setting.Target, Changes.RegistryAllowlist.Encode(prev),
                $"Turned off {name} for this account", Actor, createdKey: createdKey));
            return new(true, $"{name} is off for this account. Close and reopen {app} to see the difference. Undo turns it back on.");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException or InvalidOperationException or PlatformNotSupportedException)
        {
            log.Warn($"Turning off {setting.Target} failed: {ex.Message}");
            return new(false, $"Couldn't turn off {name}: {ex.Message}");
        }
    }

    private async Task<RemediationResult> RunResetMaxProcessorStateAsync(AreaAction action, CancellationToken ct)
    {
        var ctrl = powerSettings ?? new WindowsPowerSettingController(commands.ElevatedBridge, log);
        if (ctrl.IsAcMaxProcessorStateEditable() == false)
            return new(false, "Maximum processor state is locked by Group Policy and cannot be changed.");

        var scheme = ctrl.ReadActiveSchemeGuid();
        if (scheme is null)
            return new(false, "Couldn't determine the active Windows power scheme.");

        var res = await ctrl.WriteAcMaxProcessorStateAsync(scheme.Value, 100, activateIfActive: true, ct).ConfigureAwait(false);
        if (res.Success && res.Target is { } target && res.PreviousValue is { } prev)
        {
            journal?.Add(Changes.ChangeRecord.New(
                Changes.ChangeKind.PowerSetting,
                target.Encode(),
                prev.ToString(System.Globalization.CultureInfo.InvariantCulture),
                $"Set AC maximum processor state to 100% (was {prev}%)",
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
                $"Partial AC maximum processor state change (was {partialPrev}%, observed {res.ObservedValueAfter?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "unknown"}%)",
                Actor));
        }

        return new(false, res.Message);
    }

    private RemediationResult RunMovePackageCacheToDevDrive(AreaAction action)
    {
        if (!DevDrivePackageCaches.TryParseActionTarget(action.Target, out var spec, out var folder))
            return new(false, "This package cache target isn't on the allowlist.");

        var store = userEnv ?? new WindowsUserEnvironmentStore();
        try
        {
            store.EnsureDirectory(folder);
            var prev = store.Read(spec.EnvVar);
            store.Write(spec.EnvVar, folder);
            var verified = store.Read(spec.EnvVar);
            if (!string.Equals(verified, folder, StringComparison.OrdinalIgnoreCase))
                return new(false, $"Couldn't verify {spec.EnvVar} after writing.");

            journal?.Add(Changes.ChangeRecord.New(
                Changes.ChangeKind.UserEnvironmentVariable,
                spec.EnvVar,
                prev,
                $"Set {spec.EnvVar} to {folder}",
                Actor));
            return new(true, $"Set {spec.EnvVar} to {folder}. Restart any open terminals and IDEs for the new cache path to take effect.");
        }
        catch (Exception ex)
        {
            return new(false, $"Couldn't update {spec.EnvVar}: {ex.Message}");
        }
    }

    private RemediationResult RunOpenSettings(AreaAction action)
    {
        if (openUri is null)
            return new(false, "Opening Windows settings is not available in this session.");
        if (!Optimizations.MemoryCommandAllowlist.IsAllowedSettingsUri(action.Target))
            return new(false, "This settings link isn't allowed.");
        openUri(action.Target);
        return new(true, IsRemoteSession
            ? $"Opened {Display(action)} on the remote PC's screen. Have someone at the PC make the change there, then re-run this check to verify."
            : $"Opened {Display(action)} on this PC. Make the change there, then re-run this check to verify.");
    }

    private async Task<RemediationResult> RunInstallBiosUpdateAsync(AreaAction action, CancellationToken ct)
    {
        if (bios is null)
            return new(false, "BIOS update service is not available in this session.");

        RepairProgress?.Report("Checking current BIOS version and vendor catalog…");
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
            return new(true, string.IsNullOrWhiteSpace(outcome.Latest.Message) ? "BIOS is already up to date." : outcome.Latest.Message);
        if (outcome.Latest.Status != Bios.BiosCheckStatus.UpdateAvailable)
            return new(false, outcome.Latest.Message ?? "No installable BIOS update is available.");

        // Install only the version the technician approved on the card. If the vendor catalog moved on since the check,
        // stop and let them look at the new version first.
        if (BiosVersionChanged(action.Target, outcome.Latest.LatestVersion))
            return new(false, $"The BIOS update offered changed from {action.Target} to {outcome.Latest.LatestVersion ?? "an unknown version"} since the check ran. Nothing was installed. Run BIOS & firmware again and approve the new version.");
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
            ? (install.Succeeded ? $"BIOS update to {install.TargetVersion} staged." : "BIOS update failed.")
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
        RepairProgress?.Report("BIOS update staged. Scheduling the restart that applies it…");
        var restart = await ExecuteAsync(
            new AreaAction(RemediationKind.ScheduleCleanRestart, "Restart to finish the BIOS update", "", "Restart to finish the BIOS update"),
            ct).ConfigureAwait(false);
        if (!restart.Success)
            return staged with { Message = $"{staged.Message.TrimEnd()} Couldn't schedule the restart ({restart.Message.TrimEnd('.')}). Restart the PC to finish the BIOS update." };
        if (PendingRestart is { } pr)
        {
            PendingRestart = pr with { CanCancel = false };
            RaiseRunChanged();
        }
        var after = session?.Mode == SessionMode.Remote
            ? "This remote session reconnects by itself once Windows signs back in."
            : "Remote PC Diagnostics opens again after sign-in.";
        return staged with { Message = $"{staged.Message.TrimEnd()} The PC restarts in 60 seconds to apply it. Don't turn it off or unplug it. {after}" };
    }

    /// <summary>Only a device Windows lists as wake-armed right now, by the name Windows gives it.</summary>
    private async Task<RemediationResult> RunDisableDeviceWakeAsync(AreaAction action, CancellationToken ct)
    {
        if (!DeviceWake.CanDisableWake(action.Target))
            return new(false, "Stopping wake on a USB hub, controller, or composite device isn't allowed.");
        var armed = await DeviceWake.QueryArmedAsync(commands, ct).ConfigureAwait(false);
        if (armed is null) return new(false, "Couldn't read which devices can wake this PC.");
        if (DeviceWake.FindArmed(armed, action.Target) is not { } device)
            return new(true, $"{Display(action)} already can't wake the PC.");
        return await RunAdminSimpleAsync(DeviceWake.PowerCfg, ["/devicedisablewake", device],
            $"{Display(action)} no longer wakes the PC from sleep.",
            $"Couldn't stop {Display(action)} from waking the PC (administrator rights required).", ct).ConfigureAwait(false);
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
            if (_running is not null) return new(false, $"{_running.Title} is still running. Wait for it to finish, or cancel it.");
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
            result = new(false, $"Couldn't complete '{action.ButtonText}'.");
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
            $"Couldn't change {sf.Label.ToLowerInvariant()} (Windows refused the change; Tamper Protection or an organization policy may be blocking it).", ct).ConfigureAwait(false);
        return res.Success && sf.RestartNeeded ? res with { RestartNeeded = true } : res;
    }

    private async Task<RemediationResult> RunRestartLinuxServiceAsync(string unit, CancellationToken ct)
    {
        // Clear start-limit-hit / failed state first so oneshot services (e.g. apport-autoreport.service) can restart cleanly.
        _ = await commands.RunAsync("systemctl", ["reset-failed", "--", unit], ct).ConfigureAwait(false);
        return await RunAdminSimpleAsync("systemctl", ["restart", "--", unit], $"Restarted {unit}.",
            $"{unit} didn't start. See why: journalctl -u {unit} -b", ct).ConfigureAwait(false);
    }

    private async Task<RemediationResult> RunScheduleCleanRestartAsync(AreaAction action, CancellationToken ct)
    {
        var state = await RebootResume.PrepareForRebootAsync(Actor, session, action.Target, ct).ConfigureAwait(false);
        const string comment = "Remote PC Diagnostics: clean restart scheduled in 60 seconds. Session will automatically resume after sign-in.";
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
            var detail = Failure(pr, pr is null ? $"{toolName} did not run." : $"{toolName} exited with code {pr.ExitCode}.");
            return new(false, detail);
        }

        PendingRestart = new Workflow.PendingRestartCountdown(
            Clock.GetUtcNow(),
            CleanRestartDuration,
            !string.IsNullOrWhiteSpace(action.TargetLabel) ? action.TargetLabel : action.ButtonText);
        RaiseRunChanged();

        var baselineNote = state.PreUsedMemoryBytes > 0
            ? $" Recorded pre-reboot baseline ({HardwareInventory.FormatBytes(state.PreUsedMemoryBytes)} across {state.PreProcessCount} processes); Remote PC Diagnostics will automatically relaunch after sign-in and log the resource reduction in History."
            : " Remote PC Diagnostics will automatically relaunch onto the same session after sign-in and log the resource reduction in History.";
        return new(true, "Clean restart scheduled for 60 seconds from now." + signInNote + baselineNote);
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
            ? new(true, "Cancelled the scheduled restart and cleared the post-reboot auto-resume entry.")
            : new(false, SystemCommandRunner.AgentFailure(pr) ?? "No scheduled restart was active to cancel.");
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
        Localization.CoreText.L("Undo.FastStartupRestored"),
        "Couldn't restore Fast Startup (administrator rights required).");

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

    private async Task<RemediationResult> RunPnpUtilAsync(IReadOnlyList<string> args, string okMsg, string failMsg, CancellationToken ct)
    {
        var pr = await commands.RunAdminToolAsync(SystemCommandRunner.SystemTool("pnputil.exe"), args, ct).ConfigureAwait(false);
        if (pr is { ExitCode: 0 }) return new(true, okMsg);
        // ERROR_SUCCESS_REBOOT_REQUIRED (3010): pnputil succeeded, Windows needs a restart to finish.
        if (pr is { ExitCode: 3010 }) return new(true, $"{okMsg} Restart the PC to finish.", RestartNeeded: true);
        if (SystemCommandRunner.AgentFailure(pr) is { } agentWhy) return new(false, agentWhy);
        if (pr is not null && commands.HasAdminRights)
        {
            var detail = FirstUsefulLine(pr.StdErr) ?? FirstUsefulLine(pr.StdOut);
            var cleanFail = failMsg.Replace(" (administrator rights required).", ".").Replace(" (administrator rights required)", "");
            return new(false, detail is not null ? $"{cleanFail} ({detail})" : $"{cleanFail} (pnputil exit code {pr.ExitCode}).");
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
            return new(false, $"{Display(action)} is protected by Windows and cannot be stopped.");

        var procName = Path.GetFileNameWithoutExtension(action.Target.Trim());
        // Through the Agent (an elevated process can only be ended with administrator rights); it checks the name again.
        var pr = await commands.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.StopProcess, procName), null, ct).ConfigureAwait(false);
        if (pr is not { ExitCode: 0 })
            return new(false, SystemCommandRunner.AgentFailure(pr) ?? $"Couldn't close {Display(action)} (it may have already exited, or it runs as administrator and the Agent isn't connected).");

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
            ? $"Closed {Display(action)} ({HardwareInventory.FormatBytes(freedMem)} RAM freed)."
            : $"Closed {Display(action)}.";
        return new(true, msg, FreedMemoryBytes: freedMem);
    }

    private async Task<RemediationResult> RunFlushAndRenewAsync(CancellationToken ct)
    {
        var ipconfig = SystemCommandRunner.SystemTool("ipconfig.exe");
        var flush = await commands.RunAsync(ipconfig, ["/flushdns"], ct).ConfigureAwait(false);
        var renew = await commands.RunAsync(ipconfig, ["/renew"], ct).ConfigureAwait(false);
        if (flush is { ExitCode: 0 } && renew is { ExitCode: 0 })
            return new(true, Localization.CoreText.L("Fix.Outcome.FlushedDnsRenewed"));
        if (flush is { ExitCode: 0 })
            return new(true, Localization.CoreText.L("Fix.Outcome.FlushedDnsOnly"));
        return new(false, Failure(flush, "Couldn't flush DNS cache or renew IP configuration."));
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
        var prefix = closed.Count > 0 ? $"Closed {string.Join(", ", closed)}. " : "";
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
            return new(false, "This vendor driver package URL is not from an allowlisted manufacturer.");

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
            return new(false, "Unsupported vendor driver batch target.");

        var scanner = EffectiveVendorScanner;
        if (scanner is null)
            return new(false, $"Couldn't verify {vendor}'s driver catalog on this PC; nothing was installed.");

        RepairProgress?.Report($"Checking {vendor}'s driver catalog before installing {packageIds.Count} package(s)…");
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
                ? $"Couldn't verify {vendor}'s driver catalog before installing ({p}); nothing was installed."
                : $"Couldn't read {vendor}'s driver catalog before installing; nothing was installed.");

        if (!string.Equals(Drivers.VendorDriverInstaller.NormalizeVendor(currentScan.Vendor), vendor, StringComparison.OrdinalIgnoreCase))
            return new(false, $"This PC's driver catalog is for {currentScan.Vendor}, not {vendor}; nothing was installed.");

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
            RepairProgress?.Report($"{progressPrefix}Checking {vendor}'s catalog for {packageId}…");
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
                    ? $"Couldn't verify {packageId} in {vendor}'s catalog ({p}); nothing was installed."
                    : $"Couldn't verify {packageId} in {vendor}'s catalog; nothing was installed.";
                return new(Drivers.VendorDriverOutcomes.Failed, false, false, false, [], 1, err, "catalog check failed", "");
            }
            if (!string.Equals(Drivers.VendorDriverInstaller.NormalizeVendor(beforeScan.Vendor), vendor, StringComparison.OrdinalIgnoreCase))
            {
                var err = $"This PC's catalog is for {beforeScan.Vendor}, not {vendor}; nothing was installed.";
                return new(Drivers.VendorDriverOutcomes.Failed, false, false, false, [], 1, err, "vendor mismatch", "");
            }

            catalogUpdate = beforeScan.Updates.FirstOrDefault(u => string.Equals(u.PackageId, packageId, StringComparison.OrdinalIgnoreCase));
            if (catalogUpdate is null)
            {
                var known = beforeScan.AllPackages?.FirstOrDefault(u => string.Equals(u.PackageId, packageId, StringComparison.OrdinalIgnoreCase));
                if (known is { HardwarePresent: false })
                {
                    var noHw = $"Skipped {label}: hardware for {packageId} is not present on this PC; nothing was installed.";
                    return new("skipped", false, true, false, [], 0, noHw, "hardware not present", "", LatestScan: beforeScan);
                }
                if (known is not null && !Drivers.VendorDriverInstaller.IsFirmwareOrBiosPackage(known))
                {
                    var upToDate = $"{label} from {vendor} is already up to date (installed {known.InstalledVersion}); nothing was installed.";
                    return new("skipped", false, true, false, [], 0, upToDate, "already up to date", "", LatestScan: beforeScan);
                }
                var missing = $"Package {packageId} is no longer offered as a newer update in {vendor}'s catalog for this model; nothing was installed.";
                return new(Drivers.VendorDriverOutcomes.Failed, false, false, false, [], 1, missing, "no longer in catalog", "", LatestScan: beforeScan);
            }
            if (catalogUpdate.HardwarePresent == false)
            {
                var noHw = $"Skipped {label}: hardware for {packageId} is not present on this PC; nothing was installed.";
                return new("skipped", false, true, false, [], 0, noHw, "hardware not present", "", LatestScan: beforeScan);
            }
            if (Drivers.VendorDriverInstaller.IsFirmwareOrBiosPackage(catalogUpdate))
            {
                var fwMsg = $"Skipped {label}: firmware and BIOS packages must be installed from the BIOS update flow.";
                return new("skipped", false, true, false, [], 0, fwMsg, "BIOS/firmware package", "", LatestScan: beforeScan);
            }
            if (!string.Equals(catalogUpdate.DownloadUrl.Trim(), downloadUrl.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                var urlMsg = $"Package {packageId} download URL does not match {vendor}'s live catalog for this model; refresh Device drivers and try again.";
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

        RepairProgress?.Report($"{progressPrefix}Downloading & verifying {label} from {vendor}…");
        var stagePr = await commands.RunAgentScriptAsync(
            AgentScripts.Of(AgentScripts.InstallVendorDriver, "stage", vendor, packageId, downloadUrl),
            UpdateTimeout, ct).ConfigureAwait(false);
        if (stagePr is not { ExitCode: 0 } || string.IsNullOrWhiteSpace(stagePr.StdOut))
        {
            var err = SystemCommandRunner.AgentFailure(stagePr)
                ?? (stagePr?.StdErr.Trim() is { Length: > 0 } e ? (AreaReportExport.Text(e, 300) ?? e) : $"Couldn't download or verify {packageId} from {vendor}.");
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
            return new(Drivers.VendorDriverOutcomes.Failed, false, false, false, [], 1, $"Couldn't read staging verification result for {packageId}.", "invalid staging output", "");

        var sizeText = stagedBytes > 0 ? $" ({stagedBytes / (1024.0 * 1024.0):F1} MB)" : "";
        RepairProgress?.Report($"{progressPrefix}Verified {vendor} signature{sizeText}. Running silent installer…");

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
                ?? (installPr?.StdErr.Trim() is { Length: > 0 } e ? (AreaReportExport.Text(e, 300) ?? e) : $"{vendor} driver installer failed for {packageId} (exit {installerExitCode}).");
            var hashFailed = why.Contains("hash mismatch", StringComparison.OrdinalIgnoreCase);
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
            return new("skipped", false, true, false, [], installerExitCode, $"{label} from {vendor} is already installed; Windows kept the current driver.", "already installed", "");

        RepairProgress?.Report($"{progressPrefix}Rescanning hardware changes…");
        var rescanPr = await RunPnpUtilAsync(["/scan-devices"], "Scanned for hardware changes.", "Couldn't scan for hardware changes.", ct).ConfigureAwait(false);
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
            RepairProgress?.Report($"{progressPrefix}Verifying installed driver version for {packageId}…");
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
                    var unchangedMsg = $"Installer for {label} exited {installerExitCode}, but installed version remained {currentVer} (expected {targetVersion}).";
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
                ? $"Installed {label} ({versionSummary}, exit {installerExitCode}) from {vendor}. Restart Windows to finish applying the driver."
                : $"Installed {label} ({versionSummary}, exit {installerExitCode}) from {vendor} and rescanned hardware (no restart required).";
        }
        else
        {
            msg = rebootRequired
                ? $"Installed {label} (exit {installerExitCode}) from {vendor}. Restart Windows to finish applying the driver."
                : $"Installed {label} (exit {installerExitCode}) from {vendor} and rescanned hardware.";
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
            return new(false, $"Couldn't read Windows Update results for {kindWord} updates.");
        }
    }

    private static string FormatWindowsUpdateCommandFailure(ProcessResult? pr, string kindWord)
    {
        if (SystemCommandRunner.AgentFailure(pr) is { } agentErr) return agentErr;
        return pr?.StdErr.Trim() is { Length: > 0 } why
            ? $"Couldn't check Windows Update for {kindWord} updates: {AreaReportExport.Text(why, 300)}"
            : $"Couldn't check Windows Update for {kindWord} updates.";
    }

    private static RemediationResult FormatWindowsUpdateResult(JsonElement root, bool driversOnly, string kindWord)
    {
        var count = JsonInt(root, "Count", 0);
        if (count == 0)
            return new(true, Localization.CoreText.L(driversOnly ? "Fix.Outcome.AllDriversUpToDate" : "Fix.Outcome.WindowsUpToDate"));

        var installed = JsonInt(root, "Installed", 0);
        // IUpdateInstaller ResultCode: 2 succeeded, 3 succeeded with errors, 4 failed, 5 aborted; -1/absent = no install attempted.
        var installResult = JsonInt(root, "InstallResult", -1);
        var restart = JsonBool(root, "RebootRequired");
        var titles = ReadJsonTitles(root);

        // Installed updates are permanent, so name them all (up to 10) for the record; otherwise a short sample.
        var shown = installed > 0 ? 10 : 2;
        var sample = string.Join(", ", titles.Take(shown)) + (titles.Count > shown ? " " + Localization.CoreText.L("Fix.Outcome.MoreUpdatesCount", titles.Count - shown) : "");
        if (installed > 0)
            return new(true, Localization.CoreText.L(driversOnly ? "Fix.Outcome.InstalledDriverUpdates" : "Fix.Outcome.InstalledWindowsUpdates", installed, count, sample)
                + (restart ? " " + Localization.CoreText.L("Fix.Outcome.RestartToFinish") : ""),
                UpdatesInstalled: installed, RestartNeeded: restart);
        if (installResult is 4 or 5)
        {
            var why = JsonNonEmptyString(root, "Error") is { } e ? $" ({AreaReportExport.Text(e, 300)})" : "";
            return new(false, $"Found {count} {kindWord} update(s) ({sample}) but Windows couldn't install them{why}. Try again from Settings > Windows Update.");
        }
        return new(true, $"Found {count} available {kindWord} update(s) ({sample}) and triggered Windows Update scan/download.");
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
        if (!Guid.TryParse(action.Target, out var updateId)) return new(false, "This update has no Windows Update ID.");
        var pr = await commands.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.InstallUpdate, updateId.ToString("D")), UpdateTimeout, ct).ConfigureAwait(false);
        PendingUpdates.Invalidate();
        return ParseInstallUpdate(pr is { ExitCode: 0 } ? pr.StdOut : null, Display(action));
    }

    /// <summary>The install script's JSON → the fix result. <paramref name="label"/> names the update when the script couldn't.</summary>
    public static RemediationResult ParseInstallUpdate(string? json, string label)
    {
        if (string.IsNullOrWhiteSpace(json)) return new(false, $"Couldn't ask Windows Update to install {label}.");
        try
        {
            using var doc = JsonDocument.Parse(json);
            return InterpretInstallUpdateJson(doc.RootElement, label);
        }
        catch (JsonException)
        {
            return new(false, $"Couldn't read Windows Update's answer for {label}.");
        }
    }

    private static RemediationResult InterpretInstallUpdateJson(JsonElement root, string label)
    {
        var title = JsonNonEmptyString(root, "Title") ?? label;
        if (JsonNonEmptyString(root, "Error") is { } error)
            return new(false, $"Windows Update couldn't install {title}: {AreaReportExport.Text(error, 300)}");
        if (!JsonBool(root, "Found"))
            return new(false, $"Windows Update no longer offers {title}. It may be installed already, or replaced by a newer update. Run the check again.");

        var restart = JsonBool(root, "RebootRequired");
        if (JsonBool(root, "Installed"))
            return new(true, $"Installed {title}." + (restart ? " Restart the PC to finish." : ""), UpdatesInstalled: 1, RestartNeeded: restart);

        // IUpdateInstaller ResultCode: 2 succeeded, 3 succeeded with errors, 4 failed, 5 aborted; -1 = nothing was installed.
        if (JsonInt(root, "ResultCode", -1) is 4 or 5)
        {
            var hr = JsonInt(root, "HResult", -1);
            var hrSuffix = hr is not (0 or -1) ? $" (0x{unchecked((uint)hr):X8})." : ".";
            return new(false, $"Windows couldn't install {title}{hrSuffix} Try again from Settings > Windows Update.", RestartNeeded: restart);
        }
        return new(false, $"Windows couldn't download {title}. Check the internet connection and try again.");
    }

    private async Task<RemediationResult> RunInstallLinuxDriversAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
            return new(false, "Linux driver installation is only available on Linux.");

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
            return new(false, "Neither ubuntu-drivers nor apt-get was found on this computer.");

        var nomodeset = false;
        try { nomodeset = File.Exists("/proc/cmdline") && File.ReadAllText("/proc/cmdline").Contains("nomodeset", StringComparison.Ordinal); }
        catch { }

        var summary = string.Join(". ", steps) + ".";
        if (nomodeset)
            summary += " Note: this PC booted with 'nomodeset', which prevents the Intel/AMD/NVIDIA graphics driver from loading until removed from GRUB (/etc/default/grub).";

        if (!anySucceeded)
            return new(false, summary);

        return new(true, summary + " Restart the PC so any newly installed drivers or firmware can load.", RestartNeeded: true);

        static string? FirstLine(string? text) =>
            text?.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()).FirstOrDefault(s => s.Length > 0);
    }

    private async Task<RemediationResult> RunInstallLinuxToolAsync(AreaAction action, CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
            return new(false, "Linux tool installation is only available on Linux.");
        var pkg = action.Target.Trim();
        if (!AdminCommandAllowlist.IsAllowedLinuxToolPackage(pkg))
            return new(false, $"Package '{pkg}' is not on the allowed diagnostic tool list.");

        if (File.Exists("/usr/bin/apt-get") || File.Exists("/bin/apt-get"))
        {
            _ = await commands.RunAdminToolAsync("apt-get", ["update"], AptListRefreshTimeout, ct).ConfigureAwait(false);
            var pr = await commands.RunAdminToolAsync("apt-get", ["install", "-y", pkg], CleanupTimeout, ct).ConfigureAwait(false);
            return pr is { ExitCode: 0 }
                ? new(true, $"Installed {pkg}. Re-run the check to read drive self-tests.")
                : new(false, PackageManagerFailure(pr, "apt-get", $"Could not install {pkg} via apt-get"));
        }
        if (File.Exists("/usr/bin/dnf") || File.Exists("/bin/dnf"))
        {
            var pr = await commands.RunAdminToolAsync("dnf", ["install", "-y", pkg], CleanupTimeout, ct).ConfigureAwait(false);
            return pr is { ExitCode: 0 }
                ? new(true, $"Installed {pkg}. Re-run the check to read drive self-tests.")
                : new(false, PackageManagerFailure(pr, "dnf", $"Could not install {pkg} via dnf"));
        }
        if (File.Exists("/usr/bin/pacman") || File.Exists("/bin/pacman"))
        {
            var pr = await commands.RunAdminToolAsync("pacman", ["-S", "--noconfirm", pkg], CleanupTimeout, ct).ConfigureAwait(false);
            return pr is { ExitCode: 0 }
                ? new(true, $"Installed {pkg}. Re-run the check to read drive self-tests.")
                : new(false, PackageManagerFailure(pr, "pacman", $"Could not install {pkg} via pacman"));
        }
        if (File.Exists("/usr/bin/zypper") || File.Exists("/bin/zypper"))
        {
            var pr = await commands.RunAdminToolAsync("zypper", ["--non-interactive", "install", pkg], CleanupTimeout, ct).ConfigureAwait(false);
            return pr is { ExitCode: 0 }
                ? new(true, $"Installed {pkg}. Re-run the check to read drive self-tests.")
                : new(false, PackageManagerFailure(pr, "zypper", $"Could not install {pkg} via zypper"));
        }

        return new(false, $"No supported Linux package manager (apt-get, dnf, pacman, zypper) was found to install {pkg}.");
    }

    private async Task<RemediationResult> RunInstallLinuxFirmwareAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
            return new(false, "Linux firmware updates (fwupd) are only available on Linux.");

        if (!File.Exists("/usr/bin/fwupdmgr") && !File.Exists("/bin/fwupdmgr"))
            return new(false, "fwupdmgr is not installed on this computer.");

        if (!commands.HasAdminRights && !commands.IsScripted)
            return new(false, "The Agent isn't connected. " + ElevationService.AdminRepairHint);

        var pr = await commands.RunAsync("fwupdmgr", ["update", "--assume-yes", "--no-reboot-check"], TimeSpan.FromMinutes(15), ct).ConfigureAwait(false);
        if (pr is null)
            return new(false, "The firmware update timed out or couldn't start.");
        if (SystemCommandRunner.AgentFailure(pr) is { } agentErr)
            return new(false, agentErr);

        return InterpretFwupdUpdateOutput(pr.ExitCode, pr.StdOut, pr.StdErr);
    }

    internal static RemediationResult InterpretFwupdUpdateOutput(int exitCode, string? stdOut, string? stdErr)
    {
        if (exitCode == 2)
            return new(true, "Firmware is already up to date.");

        var combined = $"{stdOut}\n{stdErr}";
        var detail = ExtractFwupdDetail(stdOut, stdErr);

        if (exitCode != 0)
            return new(false, $"Firmware update failed ({detail ?? $"exit code {exitCode}"}).");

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
                ? $"Firmware update did not complete: {detail}"
                : "Firmware update did not complete (fwupdmgr reported an error).");

        var needsRestart = combined.Contains("reboot", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("restart", StringComparison.OrdinalIgnoreCase);
        if (needsRestart)
            return new(true, "Firmware update staged via fwupd. Restart the computer while plugged in to AC power to finish installing.", RestartNeeded: true, UpdatesInstalled: 1);

        bool confirmedSuccess =
            combined.Contains("successfully installed", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("successfully updated", StringComparison.OrdinalIgnoreCase);
        if (confirmedSuccess)
            return new(true, "Firmware update installed via fwupd.", RestartNeeded: false, UpdatesInstalled: 1);

        if (combined.Contains("no updates available", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("latest available firmware", StringComparison.OrdinalIgnoreCase))
            return new(true, "Firmware is already up to date.");

        return detail is not null
            ? new(false, $"Firmware update was not applied by fwupdmgr: {detail}")
            : new(false, "fwupdmgr exited without confirming any firmware update was installed.");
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
            return new(false, "Linux system updates are only available on Linux.");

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
                return new(true, AptUpgradeSummary(pr.StdOut) + partial + (restart ? " Restart the PC to finish applying kernel/system updates." : ""), RestartNeeded: restart);
            }
            if (refresh is not { ExitCode: 0 } && IsAptFetchFailure(pr))
                return new(false, PackageManagerFailure(refresh, "apt-get", "Could not refresh the package lists (apt-get update)"));
            return new(false, PackageManagerFailure(pr, "apt-get", "Could not install waiting updates via apt-get"));
        }

        if (File.Exists("/usr/bin/dnf") || File.Exists("/bin/dnf"))
        {
            var pr = await commands.RunAdminToolAsync("dnf", ["-y", "upgrade"], UpdateTimeout, ct).ConfigureAwait(false);
            if (pr is { ExitCode: 0 })
            {
                var restart = File.Exists("/var/run/reboot-required");
                return new(true, "Installed waiting dnf updates." + (restart ? " Restart the PC to finish applying updates." : ""), RestartNeeded: restart);
            }
            return new(false, PackageManagerFailure(pr, "dnf", "Could not install waiting updates via dnf"));
        }

        return new(false, "Neither apt-get nor dnf was found on this computer.");
    }

    private async Task<RemediationResult> RunRebootToUefiSetupAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
            return new(false, "Rebooting to UEFI setup via systemctl is only available on Linux.");
        var pr = await commands.RunAdminToolAsync("systemctl", ["reboot", "--firmware-setup"], ct).ConfigureAwait(false);
        if (pr is { ExitCode: 0 })
            return new(true, "Rebooting into UEFI / BIOS firmware setup. Enable Secure Boot, then save and exit.", RestartNeeded: true);
        return new(false, PackageManagerFailure(pr, "systemctl", "Could not reboot into UEFI setup (firmware may not support OsIndications)"));
    }

    private async Task<RemediationResult> RunEnableLinuxAutoUpdatesAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
            return new(false, "Linux automatic security updates are only available on Linux.");

        if (File.Exists("/usr/bin/apt-get") || File.Exists("/bin/apt-get"))
        {
            if (!File.Exists("/usr/bin/unattended-upgrade"))
            {
                _ = await commands.RunAdminToolAsync("apt-get", ["update"], AptListRefreshTimeout, ct).ConfigureAwait(false);
                var install = await commands.RunAdminToolAsync("apt-get", ["install", "-y", "unattended-upgrades"], CleanupTimeout, ct).ConfigureAwait(false);
                if (install is not { ExitCode: 0 })
                    return new(false, PackageManagerFailure(install, "apt-get", "Could not install unattended-upgrades via apt-get"));
            }
            return await RunAgentScriptAsync(
                AgentScripts.Of(AgentScripts.LinuxAptAutoUpgrades),
                "Enabled automatic security updates (unattended-upgrades).",
                "Could not enable automatic security updates (root Agent required).",
                ct).ConfigureAwait(false);
        }

        if (File.Exists("/usr/bin/dnf") || File.Exists("/bin/dnf"))
        {
            var install = await commands.RunAdminToolAsync("dnf", ["install", "-y", "dnf-automatic"], CleanupTimeout, ct).ConfigureAwait(false);
            if (install is not { ExitCode: 0 })
                return new(false, PackageManagerFailure(install, "dnf", "Could not install dnf-automatic via dnf"));
            var enable = await commands.RunAdminToolAsync("systemctl", ["enable", "--now", "dnf-automatic.timer"], ct).ConfigureAwait(false);
            return enable is { ExitCode: 0 }
                ? new(true, "Enabled automatic security updates (dnf-automatic).")
                : new(false, PackageManagerFailure(enable, "systemctl", "Could not enable dnf-automatic.timer"));
        }

        return new(false, "Neither apt-get nor dnf was found on this computer.");
    }

    private async Task<RemediationResult> RunApplyLinuxSshSettingAsync(AreaAction action, CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
            return new(false, "Linux SSH hardening is only available on Linux.");
        if (Security.LinuxSshFixes.Find(action.Target) is not { } ssh)
            return new(false, "That isn't an SSH setting this app changes.");

        var write = await RunAgentScriptAsync(
            AgentScripts.Of(AgentScripts.LinuxSshSetting, ssh.Key),
            ssh.DoneMessage,
            $"Couldn't apply {ssh.Label} (root Agent required).",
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
            return new(true, write.Message + " The setting is saved and takes effect when the SSH service starts.");
        if (reload is { ExitCode: 0 }) return write;
        var detail = reload?.StdErr;
        if (string.IsNullOrWhiteSpace(detail)) detail = reload?.StdOut;
        if (string.IsNullOrWhiteSpace(detail)) detail = "no response from systemctl";
        return new(false, $"{write.Message} SSH settings were written, but sshd could not be reloaded: {detail.Trim()}");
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
            null => "Installed waiting apt updates.",
            0 when held.Count == 0 => "Everything is already up to date.",
            0 => "No updates could be installed yet.",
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
            ? " Some packages were not available from the update server yet and were skipped - try again later."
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
            return new(false, "Couldn't clean temporary files.");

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
            return new(action, "Delete duplicate files?", "No valid duplicate file set was provided.", "Nothing will be deleted.", "Rescan Duplicate files and try again.", false);
        }
        int totalFiles = sets.Sum(s => s.Delete.Count);
        string title = totalFiles == 1
            ? "Move 1 duplicate file to the Recycle Bin?"
            : $"Move {totalFiles} duplicate files to the Recycle Bin?";
        string whatItIs = sets.Count == 1
            ? $"Keeping: {sets[0].Keep}. Moving to Recycle Bin: {string.Join(", ", sets[0].Delete)}."
            : $"Moves {totalFiles} extra copies across {sets.Count} duplicate sets to the Recycle Bin while keeping 1 original copy in each set.";
        return new(
            action,
            title,
            whatItIs,
            "Each file is re-verified by SHA-256 hash against the kept copy immediately before moving it to the Recycle Bin.",
            "Files are sent to the Recycle Bin where supported by the drive; drives or folders that bypass the Recycle Bin may delete them permanently.",
            true);
    }

    private async Task<RemediationResult> RunDeleteDuplicateFilesAsync(AreaAction action, CancellationToken ct)
    {
        if (!DuplicateFilesModule.TryParseDeletionSets(action.Target, out var sets))
            return new(false, "No valid duplicate files were specified.");
        var module = new DuplicateFilesModule(log, recycleBin);
        var (ok, message, freedBytes, removedFiles) = await Task.Run(() => module.DeleteDuplicates(sets, ct), ct).ConfigureAwait(false);
        return new(ok, message, FreedDiskBytes: freedBytes, RemovedFiles: removedFiles);
    }

    private RemediationPlan PlanDeleteLargeFile(AreaAction action)
    {
        var path = action.Target?.Trim() ?? "";
        if (string.IsNullOrWhiteSpace(path) || !IsRootedFilePath(path))
            return new(action, "Delete file?", "No valid file path was specified.", "", "Nothing will be deleted.", false);

        var name = string.IsNullOrWhiteSpace(action.TargetLabel) ? FileNameOf(path) : action.TargetLabel;
        if (DiskSpaceModule.IsIgnoredLargeFileExtension(Path.GetExtension(path))
            || DiskSpaceModule.IsSystemFilePath(path, windowsDir: DiskSpaceModule.GetWindowsDirectory()))
        {
            return new(action, $"Delete {name}?", $"Refused: {path} is a protected system or virtual disk file.", "", "This file cannot be deleted from here.", false);
        }
        if (DiskSpaceModule.IsProgramFilePath(path))
            return new(action, $"Delete {name}?", $"Refused: {path} belongs to an installed program.", "", "Uninstall the program instead.", false);

        var files = LargeFiles;
        if (!files.Exists(path))
            return new(action, $"Delete {name}?", $"{path} no longer exists.", "", "Nothing will be deleted.", false);

        var bytes = files.DiskBytes(path);
        var sizeNote = bytes > 0 ? $" ({HardwareInventory.FormatBytes(bytes)})" : "";

        return new(
            action,
            $"Delete {name}?",
            $"Moves {path}{sizeNote} to the Recycle Bin.",
            "Frees disk space immediately. You can restore the file from the Recycle Bin if needed.",
            "Files are sent to the Recycle Bin where supported by the drive; drives or folders that bypass the Recycle Bin may delete them permanently.",
            true);
    }

    private async Task<RemediationResult> RunDeleteLargeFileAsync(AreaAction action, CancellationToken ct)
    {
        var path = action.Target?.Trim() ?? "";
        if (string.IsNullOrWhiteSpace(path) || !IsRootedFilePath(path))
            return new(false, "No valid file path was specified.");
        if (DiskSpaceModule.IsIgnoredLargeFileExtension(Path.GetExtension(path))
            || DiskSpaceModule.IsSystemFilePath(path, windowsDir: DiskSpaceModule.GetWindowsDirectory()))
        {
            return new(false, "Protected system and virtual disk (.vhdx) files cannot be deleted from here.");
        }
        if (DiskSpaceModule.IsProgramFilePath(path))
            return new(false, "This file belongs to an installed program. Uninstall the program instead.");
        var files = LargeFiles;
        if (!files.Exists(path))
            return new(false, $"File no longer exists: {path}");

        var name = FileNameOf(path);
        var size = files.DiskBytes(path);
        var (ok, err) = await Task.Run(() =>
        {
            ct.ThrowIfCancellationRequested();
            var deleted = files.SendToRecycleBin(path, out var error);
            return (deleted, error);
        }, ct).ConfigureAwait(false);

        if (!ok)
            return new(false, string.IsNullOrWhiteSpace(err) ? $"Couldn't delete {name}." : $"Couldn't delete {name}: {err}");

        return new(true, $"Moved {name} to the Recycle Bin ({HardwareInventory.FormatBytes(size)} freed).", FreedDiskBytes: size, RemovedFiles: 1);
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
            $"Restore points on {drive}: can use up to {ShadowStorageSize.TargetPercent}% of the drive (was {ShadowStorageSize.Describe(a.BeforeBytes, a.CapacityBytes)})");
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
