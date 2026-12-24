using System.Globalization;
using System.Text.Json.Serialization;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Core.Session;

/// <summary>
/// One <c>RunAgentScript</c> request sent over <c>GrpcElevatedCommandBridge</c>: which change (<see cref="Name"/>) and its arguments. The app never sends
/// PowerShell to the Agent: the Agent builds the script itself from <see cref="AgentScripts"/>, after checking the arguments.
/// </summary>
public sealed record AdminPipeScript(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("args")] IReadOnlyList<string>? Args = null);

/// <summary>
/// What the Agent does with administrator rights for the app, by name. Each entry checks its arguments, then either builds PowerShell from
/// this app's own code or names a change the Agent makes in C# (<see cref="AgentNativeAction"/>); anything else is refused. Replaces
/// sending scripts through <c>run_command</c>.
/// </summary>
public static class AgentScripts
{
    /// <summary>Args: the <see cref="SecurityFixes"/> key. Prints the current value (journaled before the change).</summary>
    public const string SecurityRead = "security_read";
    /// <summary>Args: the key. Makes the change and reads it back (exit 3 when Windows didn't keep it).</summary>
    public const string SecurityApply = "security_apply";
    /// <summary>Args: the key and the journaled previous value (<see cref="SecurityFixes.ParsePrevious"/>).</summary>
    public const string SecurityRestore = "security_restore";
    /// <summary>Args: drive letters ("C", "DE").</summary>
    public const string OptimizeVolume = "optimize_volume";
    /// <summary>Args: the Windows Update ID (a GUID).</summary>
    public const string InstallUpdate = "install_update";
    /// <summary>Args: "drivers" or "software".</summary>
    public const string WindowsUpdate = "windows_update";
    public const string CleanTemp = "clean_temp";
    /// <summary>Args: an allowlisted Linux sysctl hardening key (<see cref="Security.LinuxSysctlFixes"/>).</summary>
    public const string LinuxSysctl = "linux_sysctl";
    /// <summary>Args: an allowlisted Linux SSH hardening directive (<see cref="Security.LinuxSshFixes"/>).</summary>
    public const string LinuxSshSetting = "linux_ssh_setting";
    /// <summary>Args: none. Writes <c>/etc/apt/apt.conf.d/20auto-upgrades</c> to enable unattended security upgrades.</summary>
    public const string LinuxAptAutoUpgrades = "linux_apt_auto_upgrades";
    /// <summary>Args: a process name (not protected, no wildcards). Prints the memory it freed.</summary>
    public const string StopProcess = "stop_process";
    /// <summary>Args: <see cref="RebootTask"/> or <see cref="WorkflowTask"/>, the user (DOMAIN\name), then the app's launch arguments.</summary>
    public const string ResumeTaskRegister = "resume_task_register";
    /// <summary>Args: <see cref="RebootTask"/> or <see cref="WorkflowTask"/>. Fails only when the task is still there afterwards.</summary>
    public const string ResumeTaskRemove = "resume_task_remove";
    /// <summary>Args: full Task Scheduler path (e.g. <c>\Folder\Task</c>) and <c>"false"</c> or <c>"true"</c>.</summary>
    public const string TaskWakeToRun = "task_wake_to_run";
    /// <summary>Args: allowlisted system dump path under <c>%SystemRoot%\Minidump</c>, <c>LiveKernelReports</c>, or <c>MEMORY.DMP</c>.</summary>
    public const string AnalyzeCrashDump = "analyze_crash_dump";
    /// <summary>Args: "microphone" or "webcam", then "Allow", "Deny" or "" (delete). The device-wide (HKLM) ConsentStore switch only.</summary>
    public const string CapturePrivacySet = "capture_privacy_set";
    /// <summary>Args: "start", "restart" (Windows Audio) or "restart_all" (the Endpoint Builder too). Only the two Windows Audio services.</summary>
    public const string AudioServices = "audio_services";
    /// <summary>Silently installs an allowlisted .NET SDK (10 or 11) side-by-side into Program Files\dotnet via the elevated Agent.</summary>
    public const string InstallDotNetSdk = "install_dotnet_sdk";
    /// <summary>Args: an HP battery charging BIOS setting's name (<see cref="Battery.HpBatteryCharge.IsSetting"/>). Prints its value.</summary>
    public const string HpBatteryRead = "hp_battery_read";
    /// <summary>Args: the setting's name and the value to set (the Agent checks the setting lists it).</summary>
    public const string HpBatterySet = "hp_battery_set";
    /// <summary>
    /// Args: "status", "cancel" or "clear"; or "schedule" and "standard" or "extended". The Windows boot memory test
    /// (<see cref="Stress.AgentMemoryDiagnostic"/>); prints <see cref="Stress.MemoryDiagnosticAnswer"/> JSON.
    /// </summary>
    public const string MemoryDiagnostic = "memory_diagnostic";
    /// <summary>
    /// Args: "start", disk number, "quick" or "full", time limit in minutes (0 for none); or "status"/"stop" and the disk number. The
    /// read-only surface scan of one physical disk (<see cref="Storage.AgentDiskScans"/>). Prints the scan's status as JSON.
    /// </summary>
    public const string DiskReadScan = "disk_read_scan";
    /// <summary>
    /// Args: "list"; "status" or "abort" and a disk number; or "start", a disk number and "short" or "extended". The drive's own
    /// self-test (<see cref="Storage.AgentDriveSelfTest"/>); prints <see cref="Storage.SelfTestAnswer"/> JSON.
    /// </summary>
    public const string DriveSelfTest = "drive_selftest";
    /// <summary>Args: "list"; "set", "windows" or "maker" and the mode's id; or "restore". Windows' power mode and the PC maker's thermal
    /// profile for the cooling test (<see cref="Cooling.AgentCoolingModes"/>); prints <see cref="Cooling.CoolingModesAnswer"/> JSON.</summary>
    public const string CoolingModes = "cooling_modes";
    /// <summary>
    /// Args: "apply", "renew", "restore", "shutdown" or "status". The battery drain test's power settings and its shutdown at 5 %
    /// (<see cref="Battery.AgentBatteryDrainPower"/>); prints <see cref="Battery.BatteryDrainPowerAnswer"/> JSON.
    /// </summary>
    public const string BatteryDrainPower = "battery_drain_power";
    /// <summary>No args. Runs <c>powercfg /sleepstudy</c> (administrator only) and prints <see cref="Areas.SleepStudyAnswer"/> JSON: what
    /// was most active while a Modern Standby PC slept on battery (<see cref="Areas.AgentSleepStudy"/>).</summary>
    public const string SleepStudy = "sleep_study";

    /// <summary>Args: "true" or "false" (includeFrameworks). Read-only elevated <c>Get-AppxPackage -AllUsers</c> JSON for <c>packages.list@1</c>.</summary>
    public const string ListAllUsersPackages = "list_all_users_packages";
    /// <summary>Args: ("stage", vendor, packageId, downloadUrl) or ("install", vendor, packageId, sha256[, deviceInstanceId]). Downloads/verifies/installs an allowlisted OEM driver package.</summary>
    public const string InstallVendorDriver = "install_vendor_driver";
    /// <summary>Args: ("enable" | "disable" | "checkpoint", driveLetter). Turns Windows System Protection on/off or creates a restore point via WMI root\default:SystemRestore.</summary>
    public const string SystemProtection = "system_protection";
    /// <summary>Args: ("read" | "grow", driveLetter) or ("set", driveLetter, bytes). Restore point storage limit (<see cref="AgentShadowStorage"/>);
    /// prints <see cref="ShadowStorageAnswer"/> JSON.</summary>
    public const string ShadowStorage = "shadow_storage";

    public const string RebootTask = "reboot";
    public const string WorkflowTask = "workflow";

    public static AdminPipeScript Of(string name, params string[] args) => new(name, args);

    /// <summary>
    /// What the Agent does for <paramref name="request"/>: PowerShell, or a change it makes in C#. Null with <paramref name="refusal"/>
    /// saying why when it isn't done.
    /// </summary>
    /// <param name="appFolder">The installed app's folder: the resume task runs the Agent launcher from there (never a path the app sent).</param>
    public static AgentPlan? Plan(AdminPipeScript request, string? appFolder, out string? refusal, DateTimeOffset? now = null)
    {
        string? why = null;
        var plan = Plan(request, appFolder, now, r => why = r);
        refusal = plan is null ? why ?? "That change isn't allowed." : null;
        return plan;
    }

    /// <summary>The PowerShell for <paramref name="request"/>, or null with <paramref name="refusal"/> (also for a change the Agent makes in C#).</summary>
    public static string? Build(AdminPipeScript request, string? appFolder, out string? refusal, DateTimeOffset? now = null)
    {
        var plan = Plan(request, appFolder, out refusal, now);
        if (plan is { Script: null }) refusal = "The Agent makes this change itself, without PowerShell.";
        return plan?.Script;
    }

    private static AgentPlan? Plan(AdminPipeScript request, string? appFolder, DateTimeOffset? now, Action<string> refused)
    {
        var a = request.Args ?? [];
        string? Arg(int i) => i < a.Count ? a[i] : null;
        AgentPlan? Refuse(string why) { refused(why); return null; }
        static AgentPlan Native(AgentNativeAction action) => new(null, action);

        switch (request.Name)
        {
            case SecurityRead or SecurityApply:
                if (a.Count != 1 || SecurityFixes.Find(Arg(0)) is not { } fix) return Refuse("That isn't a security setting this app changes.");
                return Native(request.Name == SecurityRead ? new SecurityReadAction(fix.Key) : new SecurityApplyAction(fix.Key));

            case SecurityRestore:
                if (a.Count != 2 || SecurityFixes.Find(Arg(0)) is not { } restore) return Refuse("That isn't a security setting this app changes.");
                return SecurityFixes.ParsePrevious(restore.Key, Arg(1)) is { } previous
                    ? Native(new SecurityRestoreAction(restore.Key, previous)) : Refuse("The original setting wasn't recorded in a form this app wrote.");

            case OptimizeVolume:
                var letters = a.Count == 1 ? RemediationService.DriveLetters(Arg(0)) : "";
                if (letters.Length == 0) return Refuse("That isn't a drive letter.");
                return Native(new OptimizeVolumeAction(letters));

            case InstallUpdate:
                return a.Count == 1 && Guid.TryParse(Arg(0), out var updateId) ? Native(new InstallUpdateAction(updateId)) : Refuse("That isn't a Windows Update ID.");

            case WindowsUpdate:
                return a.Count == 1 && Arg(0) is "drivers" or "software"
                    ? Native(new WindowsUpdateAction(Arg(0) == "drivers")) : Refuse("Only driver or software updates.");

            case CleanTemp:
                return a.Count == 0 ? Native(new CleanTempAction()) : Refuse("Cleaning temporary files takes no arguments.");

            case LinuxSysctl:
                if (a.Count != 1 || Security.LinuxSysctlFixes.Find(Arg(0)) is not { } sysctlFix)
                    return Refuse("That isn't a Linux sysctl setting this app changes.");
                return Native(new ApplyLinuxSysctlAction(sysctlFix.Key));

            case LinuxSshSetting:
                if (a.Count != 1 || Security.LinuxSshFixes.Find(Arg(0)) is not { } sshFix)
                    return Refuse("That isn't an SSH setting this app changes.");
                return Native(new ApplyLinuxSshSettingAction(sshFix.Key));

            case LinuxAptAutoUpgrades:
                return a.Count == 0
                    ? Native(new EnableLinuxAptAutoUpgradesAction())
                    : Refuse("Enabling apt automatic upgrades takes no arguments.");

            case StopProcess:
                var name = a.Count == 1 ? Arg(0)?.Trim() : null;
                if (!IsProcessName(name) || ProcessProtection.IsProtected(name!)) return Refuse("That process is protected or isn't a process name.");
                return Native(new StopProcessAction(name!));

            case ResumeTaskRegister:
                if (a.Count < 3 || TaskName(Arg(0)) is not { } task) return Refuse("That isn't a sign-in task this app creates.");
                if (!IsAccountName(Arg(1))) return Refuse("That isn't a Windows account name.");
                var launch = a.Skip(2).ToList();
                if (!launch.All(IsLaunchArgument)) return Refuse("Those aren't arguments the app starts with.");
                if (string.IsNullOrEmpty(appFolder)) return Refuse("The app's folder isn't known.");
                // A Windows path, joined the same way wherever this runs (the task is for Task Scheduler).
                appFolder = appFolder.TrimEnd('\\', '/');
                var agent = appFolder + "\\" + ElevationService.AdminHelperExeName;
                // The reboot task stops firing once the saved restart state would have expired; the workflow's runs until the workflow removes it.
                DateTimeOffset? end = Arg(0) == RebootTask ? (now ?? DateTimeOffset.Now).Add(SessionLaunchOptions.PendingRebootMaxAge) : null;
                return Native(new RegisterTaskAction(task, Arg(1)!,
                    ResumeTaskXml.Build(agent, "--launch " + string.Join(' ', launch), appFolder, Arg(1)!, end, highest: true)));

            case ResumeTaskRemove:
                return a.Count == 1 && TaskName(Arg(0)) is { } remove ? Native(new RemoveTaskAction(remove)) : Refuse("That isn't a sign-in task this app creates.");

            case TaskWakeToRun:
                if (a.Count != 2 || !Areas.DeviceWake.IsSafeTaskPath(Arg(0)) || Arg(1) is not ("true" or "false"))
                    return Refuse("That isn't a valid scheduled task wake setting.");
                return Native(new SetTaskWakeToRunAction(Arg(0)!, Arg(1) == "true"));

            case AnalyzeCrashDump:
                if (a.Count != 1 || !Areas.CrashDumpDebugger.IsAllowedSystemDumpPath(Arg(0)))
                    return Refuse("That dump path isn't in a Windows system dump folder.");
                return Native(new AnalyzeCrashDumpAction(Arg(0)!.Trim()));

            case CapturePrivacySet:
                if (a.Count != 2 || !Audio.CapturePrivacy.IsCapability(Arg(0)) || !Audio.CapturePrivacy.IsValue(Arg(1)))
                    return Refuse("That isn't a privacy switch this app changes.");
                return Native(new SetCapturePrivacyAction(Arg(0)!, Arg(1) is { Length: > 0 } v ? v : null));

            case AudioServices:
                if (a.Count != 1 || !Audio.AudioServices.IsVerb(Arg(0))) return Refuse("That isn't something this app does to Windows Audio.");
                return Native(new AudioServicesAction(Arg(0)!));

            case InstallDotNetSdk:
                if (a.Count != 1 || !int.TryParse(Arg(0), out var sdkMajor) || !AgentDotNetSdkInstaller.IsAllowedMajor(sdkMajor))
                    return Refuse("Only .NET 10 and .NET 11 SDKs can be installed.");
                return Native(new InstallDotNetSdkAction(sdkMajor));

            case HpBatteryRead:
                return a.Count == 1 && Battery.HpBatteryCharge.IsSetting(Arg(0))
                    ? Native(new Battery.HpBatteryReadAction(Arg(0)!)) : Refuse("That isn't an HP battery setting this app changes.");

            case HpBatterySet:
                return a.Count == 2 && Battery.HpBatteryCharge.IsSetting(Arg(0)) && Battery.HpBatteryCharge.IsValue(Arg(1))
                    ? Native(new Battery.HpBatterySetAction(Arg(0)!, Arg(1)!)) : Refuse("That isn't an HP battery setting this app changes.");

            case MemoryDiagnostic:
                if (a.Count == 0 || !Stress.AgentMemoryDiagnostic.IsVerb(Arg(0))) return Refuse("That isn't a memory test request.");
                if (Arg(0) == "schedule")
                    return a.Count == 2 && Stress.AgentMemoryDiagnostic.ParseMix(Arg(1)) is { } mix
                        ? Native(new Stress.MemoryDiagnosticAction("schedule", mix)) : Refuse("Choose the standard or extended test.");
                return a.Count == 1 ? Native(new Stress.MemoryDiagnosticAction(Arg(0)!, null)) : Refuse("That isn't a memory test request.");
            case DiskReadScan:
                return Storage.DiskReadScanAction.Parse(a) is { } scan ? Native(scan) : Refuse("That isn't a disk surface scan this app runs.");

            case DriveSelfTest:
                return DriveSelfTestPlan(a) is { } selfTest ? Native(selfTest) : Refuse("That isn't a drive self-test request.");
            case CoolingModes:
                return Cooling.CoolingModesAction.Parse(a) is { } cooling ? Native(cooling) : Refuse("That isn't a thermal mode request this app sends.");

            case BatteryDrainPower:
                return a.Count == 1 && Battery.BatteryDrainPowerAction.IsVerb(Arg(0))
                    ? Native(new Battery.BatteryDrainPowerAction(Arg(0)!)) : Refuse("That isn't a battery drain test request.");

            case SleepStudy:
                return a.Count == 0 ? Native(new Areas.SleepStudyAction()) : Refuse("Sleep Study takes no arguments.");

            case ListAllUsersPackages:
                if (a.Count != 1 || Arg(0) is not ("true" or "false"))
                    return Refuse("Pass 'true' or 'false' for includeFrameworks.");
                var includeFwPs = Arg(0) == "true" ? "$true" : "$false";
                return new($$"""
                    $ErrorActionPreference = 'SilentlyContinue'
                    $includeFw = {{includeFwPs}}
                    $pkgs = New-Object System.Collections.Generic.List[object]
                    foreach ($p in @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue)) {
                        if (-not $includeFw -and $p.IsFramework) { continue }
                        $pkgs.Add([pscustomobject]@{
                            name = [string]$p.Name
                            displayName = [string]$p.Name
                            packageFullName = [string]$p.PackageFullName
                            version = [string]$p.Version
                            publisher = [string]$p.Publisher
                            architecture = [string]$p.Architecture
                            isFramework = [bool]$p.IsFramework
                            installLocation = [string]$p.InstallLocation
                            installedForUsers = if ($p.PackageUserInformation) { @($p.PackageUserInformation).Count } else { 1 }
                        })
                    }
                    [pscustomobject]@{ packages = $pkgs } | ConvertTo-Json -Depth 4 -Compress
                    """, null);

            case InstallVendorDriver:
                if (a.Count is not (4 or 5)) return Refuse("Invalid vendor driver install request.");
                var phase = Arg(0)?.Trim().ToLowerInvariant();
                var vendor = Drivers.VendorDriverInstaller.NormalizeVendor(Arg(1));
                var pkgId = Arg(2)?.Trim();
                var arg3 = Arg(3)?.Trim();
                if (vendor is null || !Drivers.VendorDriverInstaller.IsSafePackageId(pkgId) || string.IsNullOrWhiteSpace(arg3))
                    return Refuse("Unsupported vendor or package identifier.");
                if (phase == "stage")
                {
                    if (a.Count != 4) return Refuse("Invalid vendor driver stage request.");
                    if (!Drivers.VendorDriverInstaller.IsValidDownloadUrl(vendor, arg3, out var validUri))
                        return Refuse("Download URL is not an allowlisted vendor HTTPS executable.");
                    return Native(new InstallVendorDriverAction("stage", vendor, pkgId!, validUri!.AbsoluteUri));
                }
                if (phase == "install")
                {
                    if (arg3.Length != 64 || !arg3.All(char.IsAsciiHexDigit))
                        return Refuse("Invalid staged package SHA-256 hash.");
                    var device = a.Count == 5 ? Arg(4)?.Trim() : null;
                    if (device is not null && !Drivers.VendorDriverInstaller.IsSafeDeviceInstanceId(device))
                        return Refuse("Invalid device instance ID.");
                    return Native(new InstallVendorDriverAction("install", vendor, pkgId!, arg3.ToLowerInvariant(), device));
                }
                return Refuse("Phase must be 'stage' or 'install'.");

            case SystemProtection:
                if (a.Count != 2) return Refuse("System Protection expects a verb and drive letter.");
                var spVerb = Arg(0)?.Trim().ToLowerInvariant();
                if (spVerb is not ("enable" or "disable" or "checkpoint"))
                    return Refuse("System Protection verb must be 'enable', 'disable', or 'checkpoint'.");
                var spDrive = RemediationService.DriveLetters(Arg(1));
                if (spDrive.Length != 1)
                    return Refuse("System Protection expects a single drive letter (e.g. C).");
                return Native(new SystemProtectionAction(spVerb, spDrive));

            case ShadowStorage:
                var ssVerb = Arg(0)?.Trim().ToLowerInvariant();
                if (!(ssVerb is "read" or "grow" ? a.Count == 2 : ssVerb == "set" && a.Count == 3))
                    return Refuse("Shadow storage expects 'read' or 'grow' and a drive letter, or 'set', a drive letter and a size in bytes.");
                var ssDrive = RemediationService.DriveLetters(Arg(1));
                if (ssDrive.Length != 1)
                    return Refuse("Shadow storage expects a single drive letter (e.g. C).");
                ulong? ssBytes = null;
                if (ssVerb == "set")
                {
                    if (!ulong.TryParse(Arg(2), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var parsed)
                        || parsed < ShadowStorageSize.MinimumBytes)
                        return Refuse("Shadow storage size must be a whole number of bytes, at least 320 MB.");
                    ssBytes = parsed;
                }
                return Native(new ShadowStorageAction(ssVerb!, ssDrive, ssBytes));

            default:
                return Refuse($"Unknown script '{request.Name}'.");
        }
    }

    /// <summary>The self-test request in <paramref name="a"/>, or null when it isn't exactly one this app sends.</summary>
    private static Storage.DriveSelfTestAction? DriveSelfTestPlan(IReadOnlyList<string> a)
    {
        if (a.Count == 0 || !Storage.AgentDriveSelfTest.IsVerb(a[0])) return null;
        var verb = a[0];
        if (verb == "list") return a.Count == 1 ? new(verb, null, null) : null;
        if (a.Count < 2 || !Storage.AgentDriveSelfTest.IsDisk(a[1], out var disk)) return null;
        if (verb == "start")
            return a.Count == 3 && Storage.AgentDriveSelfTest.ParseKind(a[2]) is { } kind ? new(verb, disk, kind) : null;
        return a.Count == 2 ? new(verb, disk, null) : null;
    }

    public static string? TaskName(string? kind) => kind switch
    {
        RebootTask => RebootResumeCoordinator.ResumeTaskName,
        WorkflowTask => WorkflowService.ResumeTaskName,
        _ => null,
    };

    /// <summary>A process name as Task Manager shows it: no path, no wildcards, no quotes.</summary>
    public static bool IsProcessName(string? name) =>
        name is { Length: > 0 and <= 128 } && name.All(c => char.IsLetterOrDigit(c) || c is ' ' or '.' or '-' or '_' or '(' or ')' or '+');

    /// <summary>DOMAIN\name (or a local name), as Windows writes a sign-in task's user.</summary>
    public static bool IsAccountName(string? user)
    {
        if (user is not { Length: > 0 and <= 256 } || user.Any(c => char.IsControl(c) || c is '"' or '/' or '[' or ']' or ':' or ';' or '|' or '=' or ',' or '+' or '*' or '?' or '<' or '>' or '@'))
            return false;
        var parts = user.Split('\\');
        return parts.Length is 1 or 2 && parts.All(p => p.Trim().Length > 0);
    }

    /// <summary>One argument <see cref="SessionLaunchOptions.BuildResumeCommandLine"/> writes (plus the workflow's), and nothing else.</summary>
    public static bool IsLaunchArgument(string? arg)
    {
        if (string.IsNullOrEmpty(arg)) return false;
        if (arg is SessionLaunchOptions.PostRebootArg or SessionLaunchOptions.WorkflowArg or SessionLaunchOptions.UnattendedArg
            or SessionLaunchOptions.VoiceArg or SessionLaunchOptions.AdminArg or "--no-admin")
            return true;
        if (arg.StartsWith("-u=", StringComparison.Ordinal))
            return Uri.TryCreate(arg[3..], UriKind.Absolute, out var u) && u.Scheme is "https" or "http" && arg.All(c => c > ' ' && c is not ('"' or '\'' or '`'));
        if (arg.StartsWith("-i=", StringComparison.Ordinal)) return Guid.TryParseExact(arg[3..], "D", out _);
        if (arg.StartsWith("-g=", StringComparison.Ordinal))
            return arg.Length is > 3 and <= 67 && arg[3..].All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');
        // The technician's name, escaped (Uri.EscapeDataString): nothing in it can end the argument or start another.
        const string requester = SessionLaunchOptions.RequesterArg + "=";
        if (arg.StartsWith(requester, StringComparison.Ordinal))
            return arg.Length > requester.Length && arg.Length <= 260
                && arg[requester.Length..].All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '~' or '%');
        return false;
    }
}

/// <summary>The "continue after the restart" sign-in tasks (the restart fix and benchmark, and the service workflow).</summary>
public static class ResumeTaskScript
{
    private static string Q(string s) => s.Replace("'", "''");

    /// <summary>
    /// The arguments of <paramref name="commandLine"/> (<see cref="SessionLaunchOptions.BuildResumeCommandLine"/>: the quoted
    /// <paramref name="executablePath"/>, then arguments without spaces), one by one, as the Agent checks them.
    /// </summary>
    public static IReadOnlyList<string> LaunchArguments(string executablePath, string commandLine)
    {
        var quotedExe = $"\"{executablePath.Trim('"')}\"";
        var rest = commandLine.StartsWith(quotedExe, StringComparison.OrdinalIgnoreCase) ? commandLine[quotedExe.Length..] : SessionLaunchOptions.PostRebootArg;
        return rest.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    /// <summary>
    /// At <paramref name="user"/>'s sign-in, runs <paramref name="execute"/> <paramref name="arguments"/>. <paramref name="highest"/> only for the
    /// Agent's launcher (it starts the app un-elevated); the app itself only ever gets limited rights.
    /// </summary>
    public static string Register(string taskName, string execute, string arguments, string? workDir, string user, DateTimeOffset? endBoundary, bool highest) =>
        "$ErrorActionPreference='Stop';" +
        $"$a=New-ScheduledTaskAction -Execute '{Q(execute)}' -Argument '{Q(arguments)}'" + (string.IsNullOrEmpty(workDir) ? "" : $" -WorkingDirectory '{Q(workDir)}'") + ";" +
        $"$t=New-ScheduledTaskTrigger -AtLogOn -User '{Q(user)}';" +
        (endBoundary is { } end ? $"$t.EndBoundary='{end.LocalDateTime.ToString("s", CultureInfo.InvariantCulture)}';" : "") +
        $"$p=New-ScheduledTaskPrincipal -UserId '{Q(user)}' -LogonType Interactive -RunLevel {(highest ? "Highest" : "Limited")};" +
        "$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero);" +
        $"Register-ScheduledTask -TaskName '{Q(taskName)}' -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null";

    public static string Remove(string taskName) =>
        $"Unregister-ScheduledTask -TaskName '{Q(taskName)}' -Confirm:$false -ErrorAction SilentlyContinue; " +
        $"if (Get-ScheduledTask -TaskName '{Q(taskName)}' -ErrorAction SilentlyContinue) {{ exit 1 }}";
}
