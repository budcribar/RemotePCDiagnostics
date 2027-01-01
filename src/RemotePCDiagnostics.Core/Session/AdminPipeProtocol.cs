using System.Collections.Frozen;
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Core.Session;

/// <summary>
/// Bridges allowlisted system repair commands from an un-elevated <c>RemotePCDiagnostics.Host</c> process
/// to the connected <c>RemotePCDiagnostics.Agent</c> local gRPC server when Admin Repair Mode is enabled.
/// </summary>
public interface IElevatedCommandBridge
{
    bool IsConnected { get; }

    /// <summary><c>true</c> when this connection only allows read-only operations (standard user on the Agent service).</summary>
    bool Restricted => false;

    /// <summary><c>true</c> once a firmware/BIOS installation operation has been initiated on this connection.</summary>
    bool StartedBiosJob => false;

    /// <summary><c>false</c> while a call is running on this connection, so closing it would cut the call off.</summary>
    bool IsIdle => true;

    /// <summary>
    /// Asks the Agent whether it is still there, and updates <see cref="IsConnected"/> when it isn't. An answer that takes too long
    /// says nothing about the connection.
    /// </summary>
    Task<bool> CheckConnectionAsync(CancellationToken ct = default) => Task.FromResult(IsConnected);

    /// <summary>Raised when the underlying connection to the Agent drops.</summary>
    event Action? Disconnected { add { } remove { } }

    /// <summary>Last error detail reported by the Agent when a command returned null (e.g. disconnected, busy, or refused).</summary>
    string? LastCommandError => null;

    Task<ProcessResult?> RunElevatedAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        CancellationToken ct,
        Action<string>? outputLine = null);

    Task<SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default);
    Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default);
    /// <summary>
    /// Has the elevated helper install the latest RPCD silently. <paramref name="relaunchArguments"/> is the app's command
    /// line for Setup to start it with afterwards (<see cref="SessionLaunchOptions.RestartArguments"/>), or null for none.
    /// </summary>
    Task<AppUpdateResult?> SelfUpdateAsync(AppUpdateChannel channel, IReadOnlyList<string>? relaunchArguments = null, CancellationToken ct = default) =>
        Task.FromResult<AppUpdateResult?>(null);

    /// <summary>The machine id and shop group the Agent is enrolled with. Null when the agent is not connected or is too old to say.</summary>
    Task<AgentEnrollmentFacts?> ReadAgentEnrollmentAsync(CancellationToken ct = default) =>
        Task.FromResult<AgentEnrollmentFacts?>(null);

    /// <summary>
    /// Uploads a serialized benchmark payload through the Agent using its enrolled shop relay URL and API key.
    /// Returns null when the Agent is not connected, not enrolled, or predates this RPC.
    /// </summary>
    Task<ShopBenchmarkUploadResult?> UploadBenchmarkAsync(string payloadJson, CancellationToken ct = default) =>
        Task.FromResult<ShopBenchmarkUploadResult?>(null);

    /// <summary>
    /// Publishes a serialized report payload through the Agent using its enrolled shop relay URL and credential.
    /// Returns null when the Agent is not connected, not enrolled, or predates this RPC.
    /// </summary>
    Task<ShopReportPublishResult?> PublishReportAsync(string payloadJson, CancellationToken ct = default) =>
        Task.FromResult<ShopReportPublishResult?>(null);

    /// <summary>Why Windows won't turn on automatic Device encryption, read by the Agent. Null when it isn't connected or is too old.</summary>
    Task<Security.DeviceEncryptionSupport?> ReadDeviceEncryptionSupportAsync(CancellationToken ct = default) =>
        Task.FromResult<Security.DeviceEncryptionSupport?>(null);

    /// <summary>
    /// Asks the agent to install an official RPCD release. Null when the agent is not connected.
    /// The status is the first snapshot; poll <see cref="GetRpcdUpdateStatusAsync"/>.
    /// </summary>
    Task<RpcdUpdateStatus?> StartRpcdUpdateAsync(RpcdUpdateRequest request, IReadOnlyList<string>? relaunchArguments = null, CancellationToken ct = default) =>
        Task.FromResult<RpcdUpdateStatus?>(null);

    /// <summary>The latest update snapshot, or the one named by <paramref name="requestId"/>. Null when the agent is not connected.</summary>
    Task<RpcdUpdateStatus?> GetRpcdUpdateStatusAsync(string? requestId = null, CancellationToken ct = default) =>
        Task.FromResult<RpcdUpdateStatus?>(null);

    /// <summary>Acquires or refreshes a keep-awake lease on the Agent's <see cref="AwakeCoordinator"/>. Null when the Agent isn't connected or doesn't support it.</summary>
    Task<KeepAwakeSnapshot?> AcquireAwakeLeaseAsync(AwakeLeaseRequest request, CancellationToken ct = default) =>
        Task.FromResult<KeepAwakeSnapshot?>(null);

    /// <summary>Releases a keep-awake lease on the Agent's <see cref="AwakeCoordinator"/>.</summary>
    Task<KeepAwakeSnapshot?> ReleaseAwakeLeaseAsync(string workId, CancellationToken ct = default) =>
        Task.FromResult<KeepAwakeSnapshot?>(null);

    /// <summary>Reads the Agent's active keep-awake snapshot (including Agent-owned leases like RPCD updates).</summary>
    Task<KeepAwakeSnapshot?> GetAwakeStatusAsync(CancellationToken ct = default) =>
        Task.FromResult<KeepAwakeSnapshot?>(null);

    /// <summary>
    /// Has the elevated helper run the security audit with administrator rights, with the HardeningKitty installed next to it. Null when
    /// it can't (not connected, or a helper from before this existed); throws <see cref="OperationCanceledException"/> when cancelled.
    /// </summary>
    Task<SecurityAuditRun?> RunSecurityAuditAsync(TimeSpan timeout, CancellationToken ct = default) =>
        Task.FromResult<SecurityAuditRun?>(null);

    /// <summary>The security audit for only these finding IDs (a re-check of the ones that failed). Null when the Agent can't.</summary>
    Task<SecurityAuditRun?> RunSecurityAuditAsync(TimeSpan timeout, IReadOnlyList<string> onlyIds, CancellationToken ct = default) =>
        Task.FromResult<SecurityAuditRun?>(null);

    /// <summary>
    /// Has the Agent run RemotePCDiagnostics.ModuleHost with administrator rights for a module that ships with the app and needs them
    /// (<paramref name="module"/> is its DLL path, or "--shared"), and returns the app's end of it (<see cref="AgentModuleHost"/>). Throws
    /// <see cref="InvalidOperationException"/> with the Agent's reason when it can't, and <see cref="NotSupportedException"/> when the
    /// Agent is from before this existed.
    /// </summary>
    Task<IModuleHostConnection> StartModuleHostAsync(string module, CancellationToken ct = default) =>
        throw new NotSupportedException("The Agent can't run modules.");

    /// <summary>
    /// Has the Agent secure the admin-only state folder, register the app's Windows Event Log source and run the history updates.
    /// Null when the Agent isn't connected or is from before this existed.
    /// </summary>
    Task<MachineSetupResult?> PrepareMachineAsync(CancellationToken ct = default) => Task.FromResult<MachineSetupResult?>(null);

    /// <summary>
    /// A system setting the fixes and undo change with administrator rights (<see cref="IAdminSettingsBackend"/>), made by the Agent.
    /// Throws <see cref="InvalidOperationException"/> with the Agent's reason when it can't, and <see cref="AdminRequiredException"/> when the
    /// Agent isn't connected or is from before this existed.
    /// </summary>
    Task ChangeSystemSettingAsync(AdminPipeSetting setting, CancellationToken ct = default) =>
        throw new AdminRequiredException("The Agent isn't connected. " + ElevationService.AdminRepairHint);

    /// <summary>
    /// App removal, done by the Agent (<see cref="AppRemovalAgent"/>): Store packages for every account, an allowlisted program's
    /// uninstaller, and allowlisted scheduled tasks. Each throws <see cref="NotSupportedException"/> when the Agent is from before this
    /// existed, and otherwise returns the Agent's answer (<see cref="AppRemovalAgent.Result.Ok"/> false with its reason when it refused or failed).
    /// </summary>
    Task<AppRemovalAgent.Result> RemoveAppxPackagesAsync(IReadOnlyList<RemovableAppx> apps, CancellationToken ct = default) =>
        throw new NotSupportedException("The Agent can't remove apps.");
    /// <summary>After undo reinstalled them: <see cref="AppRemovalAgent.KeepReinstalled"/>.</summary>
    Task<AppRemovalAgent.Result> KeepReinstalledAppxAsync(IReadOnlyList<RemovableAppx> apps, CancellationToken ct = default) =>
        throw new NotSupportedException("The Agent can't keep reinstalled apps.");
    Task<AppRemovalAgent.Result> RunUninstallerAsync(UninstallCommand command, CancellationToken ct = default) =>
        throw new NotSupportedException("The Agent can't run uninstallers.");
    Task<AppRemovalAgent.Result> SetScheduledTaskEnabledAsync(string path, bool enabled, CancellationToken ct = default) =>
        throw new NotSupportedException("The Agent can't change scheduled tasks.");

    /// <summary>
    /// A machine-wide change (<see cref="IMachineTweaks"/>: HKLM policy values, extension blocklists, the page file, Defender exclusions),
    /// made by the Agent. The response's <see cref="AdminPipeResponse.StdOut"/> carries what the change reads back. Throws
    /// <see cref="AdminRequiredException"/> when the Agent isn't connected or is from before this existed.
    /// </summary>
    Task<AdminPipeResponse> MachineTweakAsync(AdminPipeTweak tweak, CancellationToken ct = default) =>
        throw new AdminRequiredException("The Agent isn't connected. " + ElevationService.AdminRepairHint);

    /// <summary>
    /// Fallback for allowlisted power setting writes (<c>PROCTHROTTLEMAX</c> AC only, 0..100) when un-elevated write returns access denied.
    /// </summary>
    Task<(bool Success, string Message)> SetPowerSettingAsync(string target, int value, bool activateIfActive, CancellationToken ct = default) =>
        Task.FromResult((false, "The Agent isn't connected. " + ElevationService.AdminRepairHint));

    /// <summary>
    /// Runs one of the Agent's own scripts (<see cref="AgentScripts"/>): the app sends the name and arguments, never PowerShell. A script
    /// the Agent refuses comes back with <see cref="SystemCommandRunner.AgentFailedExitCode"/> and the reason in StdErr. Throws
    /// <see cref="AdminRequiredException"/> when the Agent isn't connected or is from before this existed.
    /// </summary>
    Task<ProcessResult> RunAgentScriptAsync(AdminPipeScript script, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null) =>
        throw new AdminRequiredException("The Agent isn't connected. " + ElevationService.AdminRepairHint);

    /// <summary>
    /// The undo journal (%ProgramData%\RemotePCDiagnostics\state\changes.json, which only administrators can open), read by the
    /// Agent. Null when it can't (not connected, or an Agent from before this existed).
    /// </summary>
    Task<IReadOnlyList<ChangeRecord>?> ReadChangeJournalAsync(CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<ChangeRecord>?>(null);
    /// <summary>Has the Agent take one undone change off the journal. False when it couldn't.</summary>
    Task<bool> RemoveJournalChangeAsync(Guid id, CancellationToken ct = default) => Task.FromResult(false);
    /// <summary>
    /// Has the Agent record a change the app just made in the undo journal. False when it couldn't (not connected, or an Agent from
    /// before this existed); the app keeps the record and tries again when the Agent connects.
    /// </summary>
    Task<bool> AddJournalChangeAsync(ChangeRecord change, CancellationToken ct = default) => Task.FromResult(false);

    /// <summary>
    /// One of the state files the Agent keeps for the app (<see cref="ProtectedStateFiles.AgentManaged"/>) in the state folder only
    /// administrators can open. <see cref="AgentStateRead.Ok"/> is false when the Agent couldn't read it (not connected, or too old);
    /// a file that isn't there is Ok with no JSON.
    /// </summary>
    Task<AgentStateRead> ReadStateFileAsync(string name, CancellationToken ct = default) => Task.FromResult(AgentStateRead.Failed);
    /// <summary>Has the Agent save one of those files (null JSON deletes it). False when it couldn't.</summary>
    Task<bool> WriteStateFileAsync(string name, string? json, CancellationToken ct = default) => Task.FromResult(false);

    /// <summary>Runs one read-only WMI query in the Agent, with its rights. Fails (never throws) when the Agent isn't connected or is too old.</summary>
    Task<DataSources.WmiQueryResult> QueryWmiAsync(string wmiNamespace, string wql, CancellationToken ct = default) =>
        Task.FromResult(DataSources.WmiQueryResult.Failed(wmiNamespace, wql, DataSources.AgentWmiSource.NotConnected));
    /// <summary>Suspends BitLocker on <paramref name="systemDrive"/> for 1 reboot via the elevated Agent.</summary>
    Task<BiosAgentBitLockerResult> SuspendBitLockerAsync(string systemDrive, CancellationToken ct = default) =>
        throw new AdminRequiredException("The Agent isn't connected or does not support elevated BIOS BitLocker suspension. " + ElevationService.AdminRepairHint);

    /// <summary>Copies, verifies, and runs a typed allowlisted BIOS installer in the elevated Agent.</summary>
    Task<BiosAgentInstallResult> RunBiosInstallerAsync(BiosAgentInstallRequest request, CancellationToken ct = default) =>
        throw new AdminRequiredException("The Agent isn't connected or does not support elevated BIOS installation. " + ElevationService.AdminRepairHint);

    /// <summary>Installs a specific pending UEFI firmware update by GUID via Windows Update Agent COM in the elevated Agent.</summary>
    Task<BiosWuaInstallOutcome> InstallBiosWindowsUpdateAsync(Guid updateId, TimeSpan? timeout = null, CancellationToken ct = default) =>
        throw new AdminRequiredException("The Agent isn't connected or does not support elevated BIOS Windows Updates. " + ElevationService.AdminRepairHint);
}

/// <summary>A state file as the Agent read it: <paramref name="Ok"/> false when it couldn't; <paramref name="Json"/> null when there's no file.</summary>
public sealed record AgentStateRead(bool Ok, string? Json)
{
    public static readonly AgentStateRead Failed = new(false, null);
}

public static class AdminCommandAllowlist
{
    private static readonly FrozenDictionary<string, string> CanonicalRelativePaths =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["sfc.exe"] = "sfc.exe",
            ["dism.exe"] = "dism.exe",
            ["ipconfig.exe"] = "ipconfig.exe",
            ["netsh.exe"] = "netsh.exe",
            ["powercfg.exe"] = "powercfg.exe",
            ["wevtutil.exe"] = "wevtutil.exe",
            ["pnputil.exe"] = "pnputil.exe",
            ["shutdown.exe"] = "shutdown.exe",
            ["tpmtool.exe"] = "tpmtool.exe",
            ["dsregcmd.exe"] = "dsregcmd.exe",
            ["w32tm.exe"] = "w32tm.exe",
            ["cleanmgr.exe"] = "cleanmgr.exe",
            // Never powershell.exe or reg.exe: the Agent doesn't run scripts or registry edits the app wrote. Admin PowerShell is one of
            // the Agent's own scripts (AgentScripts, op agent_script); registry changes are typed ops (system_setting, machine_tweak).
        }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

    // What an elevated script from the app never needs: downloading, decoding or compiling code, running a string as code,
    // starting another shell, and adding accounts. Matched after PowerShellScreen.Normalize, so splitting a name with
    // quotes, '+' or backticks ('Inv'+'oke-Expression', I`EX) does not get it past this list.
    private static readonly string[] BlockedPowerShellNames =
    [
        // Downloads
        "invoke-webrequest", "invoke-restmethod", "net.webclient", "webclient", "downloadstring", "downloadfile", "downloaddata",
        "openread", "start-bitstransfer", "system.net.http", "net.sockets", "net.webrequest",
        // Code from strings, encodings and the runtime
        "invoke-expression", "frombase64string", "-encodedcommand", "add-type", "reflection.assembly", "[char]", "[scriptblock]",
        "scriptblock]::create", "executioncontext", "invokecommand", "invokescript", "invoke-command", "start-job", "&(", "&$",
        // Tools that download or run code for you (WindowsUpdate.ps1 needs Start-Process for UsoClient.exe, and PowerShell runs
        // any program by its path anyway, so starting programs as such is not screened)
        "new-service", "certutil", "mshta", "rundll32", "regsvr32", "bitsadmin",
        // Accounts
        "new-localuser", "add-localgroupmember",
    ];

    /// <summary>Aliases and program names that are blocked as whole words only, because they are short.</summary>
    private static readonly HashSet<string> BlockedPowerShellWords = new(StringComparer.Ordinal)
    {
        "iex", "iwr", "irm", "icm", "sajb", "curl", "wget", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "cmd", "cmd.exe",
        "wscript", "cscript", "-enc", "-ec",
    };

    /// <summary>Phrases with a space in them, matched with runs of whitespace collapsed to one space.</summary>
    private static readonly string[] BlockedPowerShellPhrases = ["net user", "net localgroup", "net1 user", "net1 localgroup"];

    /// <summary>
    /// The first blocked thing in <paramref name="script"/>, or null when there is none. This screens the scripts the elevated
    /// helper runs for the app; it is defence in depth on top of the helper checking that its caller is the app itself.
    /// </summary>
    public static string? FindBlockedPowerShell(string? script)
    {
        var (spaced, compact) = NormalizePowerShell(script ?? "");
        foreach (var name in BlockedPowerShellNames)
            if (compact.Contains(name, StringComparison.Ordinal)) return name;
        foreach (var phrase in BlockedPowerShellPhrases)
            if (spaced.Contains(phrase, StringComparison.Ordinal)) return phrase;
        foreach (var word in spaced.Split(PowerShellWordBreaks, StringSplitOptions.RemoveEmptyEntries))
        {
            if (BlockedPowerShellWords.Contains(word)) return word;
            // "C:\Windows\System32\cmd.exe" or "...\certutil.exe": the program name is the last path segment.
            var slash = word.LastIndexOfAny(['\\', '/']);
            if (slash >= 0 && BlockedPowerShellWords.Contains(word[(slash + 1)..])) return word[(slash + 1)..];
        }
        return null;
    }

    private static readonly char[] PowerShellWordBreaks = [' ', ';', '|', '(', ')', '{', '}', '[', ']', ',', '=', '&', '@', '$', '<', '>', '!'];

    /// <summary>
    /// Lowercase, without backticks, quotes or '+', so names split up as strings come back together. <c>spaced</c> keeps one
    /// space between words; <c>compact</c> has no whitespace at all.
    /// </summary>
    private static (string Spaced, string Compact) NormalizePowerShell(string script)
    {
        var spaced = new System.Text.StringBuilder(script.Length);
        var compact = new System.Text.StringBuilder(script.Length);
        var lastWasSpace = true;
        foreach (var raw in script)
        {
            if (raw is '`' or '\'' or '"' or '+' or '\u2018' or '\u2019' or '\u201C' or '\u201D')
                continue;
            if (char.IsWhiteSpace(raw))
            {
                if (!lastWasSpace) spaced.Append(' ');
                lastWasSpace = true;
                continue;
            }
            var c = char.ToLowerInvariant(raw);
            spaced.Append(c);
            compact.Append(c);
            lastWasSpace = false;
        }
        return (spaced.ToString(), compact.ToString());
    }

    public static IReadOnlyCollection<string> AllowedExecutableNames => CanonicalRelativePaths.Keys;

    /// <summary>
    /// Validates that <paramref name="requestedFileName"/> names an allowlisted Windows system repair tool and resolves its
    /// canonical path strictly under <see cref="Environment.SystemDirectory"/>. Rooted paths pointing outside the system directory
    /// are rejected so a caller can never execute an arbitrary binary with a spoofed leaf name.
    /// </summary>
    public static bool TryResolveSystemTool(string? requestedFileName, out string resolvedPath)
    {
        resolvedPath = "";
        if (string.IsNullOrWhiteSpace(requestedFileName))
            return false;
        // Linux's repair tools have no .exe, so they never collide with Windows' (which a simulated PC on Linux still sends).
        if (OperatingSystem.IsLinux() && TryResolveLinuxTool(requestedFileName.Trim(), out resolvedPath))
            return true;

        var trimmed = requestedFileName.Trim();
        var leaf = Path.GetFileName(trimmed);
        if (string.IsNullOrEmpty(leaf) || !CanonicalRelativePaths.TryGetValue(leaf, out var canonicalRel))
            return false;

        var systemDir = Environment.SystemDirectory;
        var canonicalFull = string.IsNullOrEmpty(systemDir)
            ? canonicalRel
            : Path.Combine(systemDir, canonicalRel);

        // If caller passed an explicit directory path, require it to match the canonical system path.
        var hasDirectory = trimmed.Contains(Path.DirectorySeparatorChar) || trimmed.Contains(Path.AltDirectorySeparatorChar);
        if (hasDirectory && !string.IsNullOrEmpty(systemDir))
        {
            try
            {
                var requestedFull = Path.GetFullPath(trimmed);
                var expectedFull = Path.GetFullPath(canonicalFull);
                if (!string.Equals(requestedFull, expectedFull, StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            catch
            {
                return false;
            }
        }

        resolvedPath = canonicalFull;
        return true;
    }

    /// <summary>
    /// Checks <paramref name="arguments"/> against the command lines the app actually sends each allowlisted tool, and refuses
    /// anything else. Every tool has its own rule: a fixed list of argument lists, or one of a few shapes with a value the rule parses
    /// (a GUID, a number, a device name, an image path). A tool without a rule is refused, so adding a tool to the allowlist also
    /// means saying which arguments it takes.
    /// </summary>
    public static bool TryValidateArguments(string? requestedFileName, IReadOnlyList<string>? arguments, out string? error)
    {
        var leaf = LeafName(requestedFileName).ToLowerInvariant();
        var args = arguments ?? [];
        var ok = OperatingSystem.IsLinux() && LinuxTools.ContainsKey(leaf) ? IsLinuxAdminCommand(leaf, args) : leaf switch
        {
            "sfc.exe" => IsOneOf(args, ["/verifyonly"], ["/scannow"]),
            "dism.exe" => IsDismCommand(args),
            "ipconfig.exe" => IsOneOf(args, ["/flushdns"], ["/renew"]),
            "netsh.exe" => IsOneOf(args, ["wlan", "show", "interfaces"]),
            "powercfg.exe" => IsPowerCfgCommand(args),
            "wevtutil.exe" => IsEventQuery(args),
            "pnputil.exe" => IsPnpUtilCommand(args),
            "shutdown.exe" => IsShutdownCommand(args),
            "tpmtool.exe" => IsOneOf(args, ["getdeviceinformation"]),
            "dsregcmd.exe" => IsOneOf(args, ["/status"]),
            "w32tm.exe" => IsOneOf(args, ["/query", "/status", "/verbose"], ["/resync", "/force"]),
            // Only this app's own Disk Cleanup set, which has just the Previous Installations handler ticked (Storage.PreviousWindowsCleanup).
            "cleanmgr.exe" => IsOneOf(args, Storage.PreviousWindowsCleanup.CleanmgrArgs),
            _ => false,
        };
        error = ok ? null : $"{(leaf.Length > 0 ? leaf : "This tool")} doesn't take these arguments from the app.";
        return ok;
    }

    /// <summary>
    /// Whether the app runs this command itself, without the Agent, because it needs no administrator rights. Only
    /// <c>powercfg /batteryreport</c>: it writes its report to a path the app picks, which the Agent never does for the app.
    /// </summary>
    public static bool RunsWithoutAdmin(string? fileName, IReadOnlyList<string>? arguments) =>
        (string.Equals(LeafName(fileName), "powercfg.exe", StringComparison.OrdinalIgnoreCase)
            && arguments is [var first, ..] && Is(first, "/batteryreport"))
        // Linux: the checks read with the same tools (systemctl list-units, ufw status); only the repairs go to the Agent.
        || (OperatingSystem.IsLinux() && LinuxTools.ContainsKey(LeafName(fileName)) && !IsLinuxAdminCommand(LeafName(fileName), arguments ?? []));

    /// <summary>
    /// Linux (docs/linux.md): the tools the root Agent runs for the app, each from its fixed place (never a path the app gives).
    /// Like Windows' list, every tool has a rule for its arguments (<see cref="IsLinuxAdminCommand"/>).
    /// </summary>
    private static readonly FrozenDictionary<string, string[]> LinuxTools = new Dictionary<string, string[]>(StringComparer.Ordinal)
    {
        ["systemctl"] = ["/usr/bin/systemctl", "/bin/systemctl"],
        ["ufw"] = ["/usr/sbin/ufw", "/sbin/ufw"],
        ["shutdown"] = ["/usr/sbin/shutdown", "/sbin/shutdown"],
        ["ubuntu-drivers"] = ["/usr/bin/ubuntu-drivers", "/bin/ubuntu-drivers"],
        ["apt-get"] = ["/usr/bin/apt-get", "/bin/apt-get"],
        ["env"] = ["/usr/bin/env", "/bin/env"],
        ["dnf"] = ["/usr/bin/dnf", "/bin/dnf"],
        ["pacman"] = ["/usr/bin/pacman", "/bin/pacman"],
        ["zypper"] = ["/usr/bin/zypper", "/bin/zypper"],
        ["smartctl"] = ["/usr/sbin/smartctl", "/sbin/smartctl", "/usr/bin/smartctl", "/bin/smartctl"],
        ["dd"] = ["/usr/bin/dd", "/bin/dd"],
        ["fwupdmgr"] = ["/usr/bin/fwupdmgr", "/bin/fwupdmgr"],
        ["timedatectl"] = ["/usr/bin/timedatectl", "/bin/timedatectl"],
    }.ToFrozenDictionary(StringComparer.Ordinal);

    private static readonly FrozenSet<string> AllowedLinuxToolPackages = new[]
    {
        "smartmontools",
        "ffmpeg",
    }.ToFrozenSet(StringComparer.Ordinal);

    public static bool IsAllowedLinuxToolPackage(string? package) =>
        !string.IsNullOrWhiteSpace(package) && AllowedLinuxToolPackages.Contains(package);

    /// <summary>How Linux names its disks: SATA/SAS/USB, NVMe, SD/eMMC, virtual, mapped and RAID ones, and a disk behind a controller (sg).</summary>
    private static readonly string[] DiskNamePrefixes = ["sd", "nvme", "mmcblk", "hd", "vd", "xvd", "dm-", "md", "sg"];

    /// <summary>A disk directly under /dev, by the name Linux gives it.</summary>
    public static bool IsSafeBlockDevicePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !path.StartsWith("/dev/", StringComparison.Ordinal)) return false;
        var name = path[5..];
        return DiskNamePrefixes.Any(prefix => name.StartsWith(prefix, StringComparison.Ordinal))
            && name.Length is >= 2 and <= 32 && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    }

    private static bool IsReadOnlySurfaceSampleDd(IReadOnlyList<string> args)
    {
        if (args is [var ifArg, "of=/dev/null", "bs=1048576", "count=1", var skipArg])
        {
            return ifArg.StartsWith("if=", StringComparison.Ordinal) && IsSafeBlockDevicePath(ifArg[3..])
                && skipArg.StartsWith("skip=", StringComparison.Ordinal)
                && long.TryParse(skipArg[5..], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var skip)
                && skip >= 0;
        }
        if (args is [var ifArg2, "of=/dev/null", var bsArg, "count=1", var skipArg2, "iflag=skip_bytes"])
        {
            return ifArg2.StartsWith("if=", StringComparison.Ordinal) && IsSafeBlockDevicePath(ifArg2[3..])
                && bsArg.StartsWith("bs=", StringComparison.Ordinal)
                && int.TryParse(bsArg[3..], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var bs)
                && bs is >= 512 and <= 4 * 1024 * 1024
                && skipArg2.StartsWith("skip=", StringComparison.Ordinal)
                && long.TryParse(skipArg2[5..], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var skip2)
                && skip2 >= 0;
        }
        return false;
    }

    private static bool TryResolveLinuxTool(string requested, out string resolvedPath)
    {
        resolvedPath = "";
        var leaf = LeafName(requested);
        if (!LinuxTools.TryGetValue(leaf, out var places))
            return false;
        var hasDirectory = requested.Contains('/');
        if (hasDirectory && !places.Contains(requested, StringComparer.Ordinal))
            return false;
        resolvedPath = places.FirstOrDefault(File.Exists) ?? places[0];
        return true;
    }

    /// <summary>
    /// The Linux repairs: <c>systemctl restart -- &lt;unit&gt;.service</c> (a failed service), <c>ufw --force enable</c> (the
    /// firewall), <c>shutdown -r/+N|-c</c> (service workflow restarts), <c>ubuntu-drivers install|autoinstall</c>,
    /// <c>apt-get</c>/<c>dnf</c>/<c>pacman</c>/<c>zypper</c> for <c>linux-firmware</c> or allowlisted diagnostic tools,
    /// <c>smartctl</c> health/self-test query, start, and abort on a block device, and read-only <c>dd</c> surface reads.
    /// Anything else from the app is refused.
    /// </summary>
    public static bool IsLinuxAdminCommand(string leaf, IReadOnlyList<string> args) => leaf switch
    {
        "env" => args.Count >= 3 && args[0] == "LC_ALL=C" && args[1] == "apt-get"
            && IsLinuxAdminCommand("apt-get", args.Skip(2).ToArray()),
        "systemctl" => (args is ["restart" or "reset-failed" or "reload-or-restart" or "is-active", "--", var unit] && IsServiceUnitName(unit))
            || args is ["reboot", "--firmware-setup"]
            || args is ["enable", "--now", "dnf-automatic.timer"],
        "ufw" => IsOneOf(args, ["--force", "enable"]),
        "shutdown" => args is ["-c"]
            || (args.Count is 2 or 3 && args[0] == "-r" && IsLinuxShutdownWhen(args[1]) && (args.Count == 2 || !args[2].StartsWith('-'))),
        "ubuntu-drivers" => args is ["install"] or ["autoinstall"],
        "apt-get" => args is ["update"]
            || args.SequenceEqual(AptUpgradeArgs)
            || args.SequenceEqual(AptUpgradeFixMissingArgs)
            || (args is ["install", "-y", var pkg] && (pkg is "linux-firmware" or "unattended-upgrades" || IsAllowedLinuxToolPackage(pkg))),
        "dnf" => args is ["-y", "upgrade"]
            || (args is ["install", "-y", var pkg] && (pkg == "dnf-automatic" || IsAllowedLinuxToolPackage(pkg))),
        "pacman" => args is ["-S", "--noconfirm", var pkg] && IsAllowedLinuxToolPackage(pkg),
        "zypper" => args is ["--non-interactive", "install", var pkg] && IsAllowedLinuxToolPackage(pkg),
        "smartctl" => (args is ["-i", "-H", "-l", "selftest", "-j", var d1] && IsSafeBlockDevicePath(d1))
            || (args is ["-i", "-H", "-c", "-l", "selftest", "-j", var d2] && IsSafeBlockDevicePath(d2))
            || (args is ["-t", "short" or "long", "-j", var d3] && IsSafeBlockDevicePath(d3))
            || (args is ["-X", "-j", var d4] && IsSafeBlockDevicePath(d4)),
        "dd" => IsReadOnlySurfaceSampleDd(args),
        "fwupdmgr" => args is ["refresh"] or ["update", "--assume-yes", "--no-reboot-check"],
        "timedatectl" => args is ["set-ntp", "true"],
        _ => false,
    };

    /// <summary>Non-interactive <c>apt-get upgrade</c> that keeps existing config files.</summary>
    public static readonly IReadOnlyList<string> AptUpgradeArgs =
        ["-y", "--with-new-pkgs", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "upgrade"];

    /// <summary>The same upgrade, skipping packages the mirror no longer serves (retry after a 404).</summary>
    public static readonly IReadOnlyList<string> AptUpgradeFixMissingArgs =
        ["-y", "--with-new-pkgs", "--fix-missing", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "upgrade"];

    private static bool IsLinuxShutdownWhen(string when) =>
        when == "now"
        || (when.Length is >= 2 and <= 3 && when[0] == '+' && int.TryParse(when[1..], out var mins) && mins is >= 1 and <= 15);

    /// <summary>A systemd service's name: letters, digits and <c>:-_.@\</c>, ending in .service, not starting with '-'.</summary>
    public static bool IsServiceUnitName(string? unit)
    {
        const string suffix = ".service";
        if (string.IsNullOrEmpty(unit) || unit.Length > 256 || unit[0] == '-' || unit.Length <= suffix.Length
            || !unit.EndsWith(suffix, StringComparison.Ordinal))
            return false;
        foreach (var c in unit)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is ':' or '-' or '_' or '.' or '@' or '\\'))
                return false;
        }
        return true;
    }

    /// <summary>The program's file name, after the last <c>\</c> or <c>/</c>.</summary>
    private static string LeafName(string? fileName)
    {
        var trimmed = fileName?.Trim() ?? "";
        return trimmed[(trimmed.LastIndexOfAny(['\\', '/']) + 1)..];
    }

    private static bool Is(string? arg, string expected) => string.Equals(arg, expected, StringComparison.OrdinalIgnoreCase);

    private static bool IsOneOf(IReadOnlyList<string> args, params string[][] allowed)
    {
        foreach (var candidate in allowed)
        {
            if (candidate.Length != args.Count) continue;
            var same = true;
            for (var i = 0; i < candidate.Length && same; i++) same = Is(args[i], candidate[i]);
            if (same) return true;
        }
        return false;
    }

    /// <summary>
    /// A value the app passes as one argument (a device name or instance id, an event channel): not empty, not an option, short,
    /// and without quotes or control characters.
    /// </summary>
    private static bool IsPlainValue(string? value, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > maxLength) return false;
        if (value[0] is '/' or '-' || value != value.Trim()) return false;
        foreach (var c in value)
            if (c == '"' || char.IsControl(c)) return false;
        return true;
    }

    /// <summary>The component store scans and repairs (WindowsRepair, DismScanHealthModule) and reading a repair image's editions.</summary>
    private static bool IsDismCommand(IReadOnlyList<string> args)
    {
        if (IsOneOf(args,
                ["/English", "/Online", "/Cleanup-Image", "/ScanHealth"],
                ["/English", "/Online", "/Cleanup-Image", "/RestoreHealth"],
                ["/English", "/Online", "/Cleanup-Image", "/AnalyzeComponentStore"],
                ["/English", "/Online", "/Cleanup-Image", "/StartComponentCleanup"],
                ["/English", "/Online", "/Get-CurrentEdition"]))
            return true;

        // /English /Online /Cleanup-Image /RestoreHealth /Source:WIM:<image>:<index> /LimitAccess
        if (args.Count == 6 && Is(args[0], "/English") && Is(args[1], "/Online") && Is(args[2], "/Cleanup-Image")
            && Is(args[3], "/RestoreHealth") && Is(args[5], "/LimitAccess"))
            return IsImageSource(args[4]);

        // /English /Get-WimInfo /WimFile:<image> [/Index:<n>]
        if (args.Count is 3 or 4 && Is(args[0], "/English") && Is(args[1], "/Get-WimInfo")
            && TryStripPrefix(args[2], "/WimFile:", out var wim) && Areas.WindowsRepair.IsImagePath(wim))
            return args.Count == 3 || TryStripPrefix(args[3], "/Index:", out var index) && IsSmallNumber(index, 1, 999);

        return false;
    }

    /// <summary><c>/Source:WIM:D:\sources\install.wim:3</c> or <c>/Source:ESD:â€¦:3</c>, as <see cref="Areas.WindowsRepair.ImageSourceArg"/> builds it.</summary>
    private static bool IsImageSource(string arg)
    {
        string rest;
        if (TryStripPrefix(arg, "/Source:WIM:", out var wim)) rest = wim;
        else if (TryStripPrefix(arg, "/Source:ESD:", out var esd)) rest = esd;
        else return false;
        var colon = rest.LastIndexOf(':');
        return colon > 0 && IsSmallNumber(rest[(colon + 1)..], 1, 999) && Areas.WindowsRepair.IsImagePath(rest[..colon]);
    }

    private static bool TryStripPrefix(string? arg, string prefix, out string rest)
    {
        rest = "";
        if (arg is null || !arg.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return false;
        rest = arg[prefix.Length..];
        return true;
    }

    private static bool IsSmallNumber(string? value, int min, int max)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 9) return false;
        foreach (var c in value)
            if (c is < '0' or > '9') return false;
        var n = int.Parse(value, System.Globalization.CultureInfo.InvariantCulture);
        return n >= min && n <= max;
    }

    /// <summary>
    /// The sleep and power reads (SleepWakeModule, BatteryPowerModule, DeviceWake), the power plan and device wake fixes and their
    /// undo, and the hibernation file type. Never <c>/batteryreport</c> or any other command that writes a file (<see cref="RunsWithoutAdmin"/>).
    /// </summary>
    private static bool IsPowerCfgCommand(IReadOnlyList<string> args)
    {
        if (IsOneOf(args,
                ["/getactivescheme"], ["/a"], ["/availablesleepstates"], ["/requests"], ["/waketimers"], ["/lastwake"],
                ["/devicequery", "wake_armed"],
                ["/h", "/type", "full"], ["/h", "/type", "reduced"]))
            return true;
        if (args.Count != 2) return false;
        // /setactive takes a plan GUID only, never an alias (scheme_min) or anything else.
        if (Is(args[0], "/setactive")) return Guid.TryParseExact(args[1], "D", out _);
        // A device by the name powercfg /devicequery gives it, e.g. "HID Keyboard Device (001)".
        if (Is(args[0], "/devicedisablewake") || Is(args[0], "/deviceenablewake")) return IsPlainValue(args[1], 256);
        return false;
    }

    /// <summary>
    /// Reading events, exactly as <see cref="Areas.WindowsEventLog.Arguments"/> builds it: <c>qe &lt;channel&gt;</c> with only the
    /// query, count, direction and format options, each at most once. Nothing that reads a log file (/lf), saves or reads a
    /// bookmark file (/sbm, /bm), or changes, clears or exports a log.
    /// </summary>
    private static bool IsEventQuery(IReadOnlyList<string> args)
    {
        if (args.Count < 2 || !Is(args[0], "qe") || !IsPlainValue(args[1], 256)) return false;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 2; i < args.Count; i++)
        {
            var arg = args[i];
            var colon = arg.IndexOf(':');
            if (colon < 0) return false;
            var name = arg[..colon].ToLowerInvariant();
            var value = arg[(colon + 1)..];
            if (!seen.Add(name)) return false;
            var valid = name switch
            {
                "/q" => value.Length is > 0 and <= 4096 && !value.Any(char.IsControl),
                "/c" => IsSmallNumber(value, 1, 100_000),
                "/rd" => Is(value, "true") || Is(value, "false"),
                "/f" => Is(value, "RenderedXml") || Is(value, "xml") || Is(value, "text"),
                _ => false,
            };
            if (!valid) return false;
        }
        return true;
    }

    /// <summary>Restarting or enabling one device by its instance id, scanning for hardware changes, and read-only driver store enumeration.</summary>
    private static bool IsPnpUtilCommand(IReadOnlyList<string> args)
    {
        if (IsOneOf(args, ["/scan-devices"], ["/enum-drivers"])) return true;
        return args.Count == 2 && (Is(args[0], "/restart-device") || Is(args[0], "/enable-device")) && IsPlainValue(args[1], 512);
    }

    /// <summary>
    /// Cancelling a restart (<c>/a</c>), or a restart of this PC (<c>/r</c>, or <c>/g</c> to sign back in) with a delay of at most
    /// ten minutes and an optional message. No other options: not /m (another PC), /s, /p, /f, /o or anything else.
    /// </summary>
    private static bool IsShutdownCommand(IReadOnlyList<string> args)
    {
        if (args.Count == 0) return false;
        var first = args[0].Trim();
        if (first is "/a" or "-a") return args.Count == 1;
        if (first is not ("/r" or "/g" or "-r" or "-g")) return false;
        var seenDelay = false;
        var seenMessage = false;
        for (var i = 1; i < args.Count; i += 2)
        {
            if (i + 1 >= args.Count) return false;
            var option = args[i].Trim();
            var value = args[i + 1];
            if (option is "/t" or "-t" && !seenDelay)
            {
                if (!IsSmallNumber(value, 0, 600)) return false;
                seenDelay = true;
            }
            else if (option is "/c" or "-c" && !seenMessage)
            {
                if (value.Length > 512 || value.Any(c => c == '"' || char.IsControl(c))) return false;
                seenMessage = true;
            }
            else return false;
        }
        return true;
    }
}

public sealed record AdminPipePowerSetting(
    [property: JsonPropertyName("target")] string Target,
    [property: JsonPropertyName("value")] int Value,
    [property: JsonPropertyName("activateIfActive")] bool ActivateIfActive = true);

/// <summary>
/// The app removal requests' arguments: packages by name and publisher id, one uninstall command, or one task path. The Agent checks
/// each against its own allowlists before doing anything.
/// </summary>
public sealed record AdminPipeAppRemoval(
    [property: JsonPropertyName("packages")] IReadOnlyList<AdminPipePackage>? Packages = null,
    [property: JsonPropertyName("msi")] bool Msi = false,
    [property: JsonPropertyName("path")] string? Path = null,
    [property: JsonPropertyName("arguments")] IReadOnlyList<string>? Arguments = null,
    [property: JsonPropertyName("taskPath")] string? TaskPath = null,
    [property: JsonPropertyName("enabled")] bool Enabled = false);

public sealed record AdminPipePackage(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("publisherId")] string PublisherId);

public sealed record AdminPipeResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("allowed")] bool Allowed = true,
    [property: JsonPropertyName("elevated")] bool Elevated = false,
    [property: JsonPropertyName("helperPid")] int HelperPid = 0,
    [property: JsonPropertyName("exitCode")] int ExitCode = -1,
    [property: JsonPropertyName("stdOut")] string StdOut = "",
    [property: JsonPropertyName("stdErr")] string StdErr = "",
    [property: JsonPropertyName("timedOut")] bool TimedOut = false,
    [property: JsonPropertyName("error")] string? Error = null,
    [property: JsonPropertyName("sensors")] SensorSnapshot? Sensors = null,
    [property: JsonPropertyName("drives")] IReadOnlyList<DriveHealth>? Drives = null,
    [property: JsonPropertyName("updateResult")] AppUpdateResult? UpdateResult = null,
    [property: JsonPropertyName("report")] string? Report = null,
    [property: JsonPropertyName("cancelled")] bool Cancelled = false,
    [property: JsonPropertyName("modulePipe")] string? ModulePipe = null,
    [property: JsonPropertyName("left")] IReadOnlyList<string>? Left = null,
    [property: JsonPropertyName("taskState")] string? TaskState = null,
    [property: JsonPropertyName("changes")] IReadOnlyList<ChangeRecord>? Changes = null,
    [property: JsonPropertyName("stateJson")] string? StateJson = null,
    [property: JsonPropertyName("setup")] MachineSetupResult? Setup = null,
    [property: JsonPropertyName("updateStatus")] RpcdUpdateStatus? UpdateStatus = null,
    [property: JsonPropertyName("enrollment")] AgentEnrollmentFacts? Enrollment = null,
    [property: JsonPropertyName("wmiRows")] IReadOnlyList<Dictionary<string, JsonElement>>? WmiRows = null,
    [property: JsonPropertyName("biosBitLocker")] BiosAgentBitLockerResult? BiosBitLocker = null,
    [property: JsonPropertyName("biosInstallResult")] BiosAgentInstallResult? BiosInstallResult = null,
    [property: JsonPropertyName("biosWuaOutcome")] BiosWuaInstallOutcome? BiosWuaOutcome = null,
    [property: JsonPropertyName("biosJobId")] string? BiosJobId = null,
    [property: JsonPropertyName("biosJobRunning")] bool BiosJobRunning = false,
    [property: JsonPropertyName("commandJobId")] string? CommandJobId = null,
    [property: JsonPropertyName("commandJobRunning")] bool CommandJobRunning = false,
    [property: JsonPropertyName("outputLines")] IReadOnlyList<string>? OutputLines = null,
    [property: JsonPropertyName("deviceEncryption")] Security.DeviceEncryptionSupport? DeviceEncryption = null,
    [property: JsonPropertyName("keepAwake")] KeepAwakeSnapshot? KeepAwake = null,
    /// <summary>On ping: this pipe only serves read-only ops to this client (a standard Windows user on the Agent service pipe).</summary>
    [property: JsonPropertyName("restricted")] bool Restricted = false);

/// <summary>
/// The public part of agent.json, which only administrators and SYSTEM can read: the machine id and the shop group.
/// The enrollment key and the server URL never leave the Agent.
/// </summary>
public sealed record AgentEnrollmentFacts(
    [property: JsonPropertyName("machineId")] string? MachineId,
    [property: JsonPropertyName("group")] string? Group);

/// <summary>
