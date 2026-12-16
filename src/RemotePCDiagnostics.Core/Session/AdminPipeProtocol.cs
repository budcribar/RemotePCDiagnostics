using System.Buffers.Binary;
using System.Collections.Frozen;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;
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
/// to the connected <c>RemotePCDiagnostics.Agent</c> Named-Pipe helper when Admin Repair Mode is enabled.
/// </summary>
public interface IElevatedCommandBridge
{
    bool IsConnected { get; }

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

    private static bool IsSafeBlockDevicePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !path.StartsWith("/dev/", StringComparison.Ordinal)) return false;
        var name = path[5..];
        return name.Length is >= 2 and <= 32 && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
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

    /// <summary><c>/Source:WIM:D:\sources\install.wim:3</c> or <c>/Source:ESD:…:3</c>, as <see cref="Areas.WindowsRepair.ImageSourceArg"/> builds it.</summary>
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
                ["/getactivescheme"], ["/a"], ["/requests"], ["/waketimers"], ["/lastwake"],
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

public sealed record AdminPipeRequest(
    [property: JsonPropertyName("op")] string Op,
    [property: JsonPropertyName("fileName")] string? FileName = null,
    [property: JsonPropertyName("arguments")] IReadOnlyList<string>? Arguments = null,
    [property: JsonPropertyName("timeoutMs")] int TimeoutMs = 60_000,
    [property: JsonPropertyName("channel")] string? Channel = null,
    [property: JsonPropertyName("module")] string? Module = null,
    [property: JsonPropertyName("setting")] AdminPipeSetting? Setting = null,
    [property: JsonPropertyName("appRemoval")] AdminPipeAppRemoval? AppRemoval = null,
    [property: JsonPropertyName("tweak")] AdminPipeTweak? Tweak = null,
    [property: JsonPropertyName("script")] AdminPipeScript? Script = null,
    [property: JsonPropertyName("changeId")] Guid? ChangeId = null,
    [property: JsonPropertyName("change")] ChangeRecord? Change = null,
    [property: JsonPropertyName("stateName")] string? StateName = null,
    [property: JsonPropertyName("stateJson")] string? StateJson = null,
    [property: JsonPropertyName("version")] string? Version = null,
    [property: JsonPropertyName("approved")] bool? Approved = null,
    [property: JsonPropertyName("approvedBy")] string? ApprovedBy = null,
    [property: JsonPropertyName("busyReason")] string? BusyReason = null,
    [property: JsonPropertyName("requestId")] string? RequestId = null,
    [property: JsonPropertyName("wmiNamespace")] string? WmiNamespace = null,
    [property: JsonPropertyName("wql")] string? Wql = null,
    [property: JsonPropertyName("biosSystemDrive")] string? BiosSystemDrive = null,
    [property: JsonPropertyName("biosInstall")] BiosAgentInstallRequest? BiosInstall = null,
    [property: JsonPropertyName("biosWuaUpdateId")] string? BiosWuaUpdateId = null,
    [property: JsonPropertyName("powerSetting")] AdminPipePowerSetting? PowerSetting = null,
    [property: JsonPropertyName("awakeLease")] AwakeLeaseRequest? AwakeLease = null,
    [property: JsonPropertyName("awakeWorkId")] string? AwakeWorkId = null);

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
/// Length-prefixed (4-byte little-endian int32 + UTF-8 JSON) framing over Named Pipes with zero third-party dependencies.
/// </summary>
public static class AdminPipeFraming
{
    public const int MaxFrameBytes = 16 * 1024 * 1024; // 16 MB cap against malformed/unbounded frames
    public const string OpPing = "ping";
    public const string OpRunCommand = "run_command";
    public const string OpReadSensors = "read_sensors";
    public const string OpReadDrives = "read_drives";
    public const string OpSelfUpdate = "self_update";
    /// <summary>Install an official GitHub release. <c>approved</c> must be true. The first snapshot comes back at once; poll <see cref="OpUpdateRpcdStatus"/>.</summary>
    public const string OpUpdateRpcd = "update_rpcd";
    /// <summary>The latest <c>update_rpcd</c> snapshot, or the one named by <c>requestId</c>.</summary>
    public const string OpUpdateRpcdStatus = "update_rpcd_status";
    /// <summary>The machine id and shop group from agent.json, which the un-elevated app cannot read itself.</summary>
    public const string OpAgentEnrollment = "agent_enrollment";
    /// <summary>Runs the security audit elevated; the response carries the report CSV. The only request the client can cancel.</summary>
    public const string OpSecurityAudit = "security_audit";
    /// <summary>Sent while a <see cref="OpSecurityAudit"/> request runs: stops it. It gets no response of its own.</summary>
    public const string OpCancel = "cancel";
    /// <summary>Starts a module host in the Agent for a module that needs administrator; the response names the pipe that carries its lines.</summary>
    public const string OpModuleHost = "module_host";
    /// <summary>Secures the state folder, registers the Event Log source and runs the history updates; the response carries what was done.</summary>
    public const string OpPrepareMachine = "prepare_machine";
    /// <summary>One <see cref="AdminPipeSetting"/> change (startup apps, services, hibernation, Fast Startup, DNS).</summary>
    public const string OpSystemSetting = "system_setting";
    /// <summary>Removes allowlisted Store packages for every account; the response lists the family names still installed.</summary>
    public const string OpRemoveAppx = "remove_appx";
    /// <summary>Runs an allowlisted program's own uninstaller (or msiexec /x for its product code).</summary>
    public const string OpRunUninstaller = "run_uninstaller";
    /// <summary>Turns an allowlisted scheduled task off or on; the response carries its state afterwards.</summary>
    public const string OpSetScheduledTask = "set_scheduled_task";
    /// <summary>The undo journal, which only administrators can open: read it, and take an undone change off it.</summary>
    public const string OpJournalList = "journal_list";
    public const string OpJournalRemove = "journal_remove";
    /// <summary>One <see cref="AdminPipeTweak"/> change (HKLM policy values, extension blocklists, page file, Defender exclusions).</summary>
    public const string OpMachineTweak = "machine_tweak";
    /// <summary>Fallback for allowlisted AC processor power setting writes (<c>PROCTHROTTLEMAX</c> only, 0..100).</summary>
    public const string OpPowerSetting = "power_setting";
    /// <summary>One <see cref="AdminPipeScript"/>: the Agent builds and runs that script (Security fixes, updates, clean-up, sign-in tasks).</summary>
    public const string OpAgentScript = "agent_script";
    /// <summary>Records a change the app just made in the undo journal.</summary>
    public const string OpJournalAdd = "journal_add";
    /// <summary>The workflow, benchmark and check-settings files in the state folder: read one, or save it (no JSON deletes it).</summary>
    public const string OpStateRead = "state_read";
    public const string OpStateWrite = "state_write";
    /// <summary>One read-only WMI query (<see cref="DataSources.WmiQueryPolicy"/>), answered with the Agent's rights; the response carries the rows.</summary>
    public const string OpWmiQuery = "wmi_query";
    /// <summary>Suspends BitLocker on the validated system drive for 1 reboot before flashing BIOS.</summary>
    public const string OpBiosSuspendBitLocker = "bios_suspend_bitlocker";
    /// <summary>Copies a BIOS package into an admin-owned staging directory, verifies integrity and signatures, and runs an allowlisted vendor install mode.</summary>
    public const string OpBiosRunInstaller = "bios_run_installer";
    /// <summary>Installs a specific pending UEFI firmware update by GUID via Windows Update Agent COM.</summary>
    public const string OpBiosInstallWua = "bios_install_wua";
    /// <summary>
    /// Polls a BIOS install or firmware update the Agent runs in the background (<c>requestId</c> = <c>biosJobId</c>). The answer is
    /// <c>biosJobRunning</c> while it runs, then the operation's own response once. Installs run as jobs so that one taking half an hour
    /// doesn't hold the pipe, which carries every other Agent request from the app.
    /// </summary>
    public const string OpBiosJobStatus = "bios_job_status";
    /// <summary>
    /// Polls a long-running elevated command (such as DISM or SFC) running in the background (<c>requestId</c> = <c>commandJobId</c>),
    /// draining any new stdout lines in <c>outputLines</c> while keeping the pipe free for state saves, sensors and other requests.
    /// </summary>
    public const string OpCommandJobStatus = "command_job_status";
    /// <summary>Cancels a running background command job (<c>requestId</c> = <c>commandJobId</c>).</summary>
    public const string OpCommandJobCancel = "command_job_cancel";
    /// <summary>Why Windows won't turn on automatic Device encryption (<see cref="Security.DeviceEncryptionSupport"/>), which needs administrator rights to read.</summary>
    public const string OpDeviceEncryptionSupport = "device_encryption_support";
    /// <summary>Acquires or refreshes a keep-awake lease in the Agent's <see cref="AwakeCoordinator"/>.</summary>
    public const string OpAwakeAcquire = "awake_acquire";
    /// <summary>Releases a keep-awake lease in the Agent's <see cref="AwakeCoordinator"/>.</summary>
    public const string OpAwakeRelease = "awake_release";
    /// <summary>Reads the Agent's active keep-awake status.</summary>
    public const string OpAwakeStatus = "awake_status";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public static async Task WriteFrameAsync<T>(Stream stream, T payload, CancellationToken ct)
    {
        var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions);
        if (jsonBytes.Length == 0 || jsonBytes.Length > MaxFrameBytes)
            throw new InvalidDataException($"Frame size {jsonBytes.Length} is out of bounds (1..{MaxFrameBytes}).");

        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, jsonBytes.Length);
        await stream.WriteAsync(header, ct).ConfigureAwait(false);
        await stream.WriteAsync(jsonBytes, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    public static async Task<T?> ReadFrameAsync<T>(Stream stream, CancellationToken ct)
    {
        var header = new byte[4];
        var readHeader = await ReadExactOrEofAsync(stream, header, ct).ConfigureAwait(false);
        if (readHeader == 0)
            return default; // Clean EOF

        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > MaxFrameBytes)
            throw new InvalidDataException($"Invalid pipe frame length: {length}.");

        var body = new byte[length];
        await ReadExactAsync(stream, body, ct).ConfigureAwait(false);
        return JsonSerializer.Deserialize<T>(body, JsonOptions);
    }

    private static async Task<int> ReadExactOrEofAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct).ConfigureAwait(false);
            if (n == 0)
            {
                if (offset == 0) return 0;
                throw new EndOfStreamException("Unexpected EOF while reading frame header.");
            }
            offset += n;
        }
        return offset;
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct).ConfigureAwait(false);
            if (n == 0)
                throw new EndOfStreamException("Unexpected EOF while reading frame body.");
            offset += n;
        }
    }
}

/// <summary>
/// Client end of the Named-Pipe elevated helper connection used by <see cref="ElevationService"/> and <see cref="SystemCommandRunner"/>.
/// </summary>
public sealed class AdminPipeClient : IElevatedCommandBridge, IAsyncDisposable, IDisposable
{
    private readonly NamedPipeClientStream _pipe;
    private readonly SemaphoreSlim _requestLock = new(1, 1);
    private readonly ILogger? _log;
    private int _disposed;

    public event Action? Disconnected;

    public string PipeName { get; }
    public int HelperPid { get; private set; }
    public bool HelperIsElevated { get; private set; }
    /// <summary>The Agent only serves read-only ops to this client (a standard Windows user on the Agent service pipe).</summary>
    public bool Restricted { get; private set; }

    public bool IsConnected => Volatile.Read(ref _disposed) == 0 && _pipe.IsConnected;

    private int _busy;
    private int _startedBiosJob;

    /// <summary>No request, command or BIOS wait is running on this client right now.</summary>
    public bool IsIdle => Volatile.Read(ref _busy) == 0;

    /// <summary>
    /// A BIOS install or firmware update was started through this client. The Agent keeps running it after the app stops waiting,
    /// so a helper that started one is never closed early: its job object would end the flash.
    /// </summary>
    public bool StartedBiosJob => Volatile.Read(ref _startedBiosJob) != 0;

    private AdminPipeClient(string pipeName, NamedPipeClientStream pipe, ILogger? log)
    {
        PipeName = pipeName;
        _pipe = pipe;
        _log = log;
    }

    public static async Task<AdminPipeClient> ConnectAsync(
        string pipeName,
        TimeSpan connectTimeout,
        CancellationToken ct,
        ILogger? log = null,
        bool requireSystemOwnedPipe = false,
        Func<NamedPipeClientStream, string?>? pipeServerVerifier = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        var pipe = new NamedPipeClientStream(
            serverName: ".",
            pipeName: pipeName,
            direction: PipeDirection.InOut,
            options: PipeOptions.Asynchronous);

        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(connectTimeout);
            await pipe.ConnectAsync(connectCts.Token).ConfigureAwait(false);
            var mustVerifySystemServer = requireSystemOwnedPipe
                || ElevationService.IsServicePipe(pipeName);
            if (mustVerifySystemServer)
            {
                var serverProblem = pipeServerVerifier is not null
                    ? pipeServerVerifier(pipe)
                    : OperatingSystem.IsWindows()
                        ? VerifySystemPipeServer(pipe, pipeName)
                        : OperatingSystem.IsLinux()
                            ? VerifyRootSocketServer(pipe)
                            : null;
                if (serverProblem is not null)
                    throw new IOException(serverProblem);
            }

            var client = new AdminPipeClient(pipeName, pipe, log);
            var ping = await client.PingAsync(connectCts.Token).ConfigureAwait(false);
            if (!ping.Ok)
            {
                await client.DisposeAsync().ConfigureAwait(false);
                throw new IOException(ping.Error ?? "Elevated helper rejected the connection.");
            }
            client.HelperPid = ping.HelperPid;
            client.HelperIsElevated = ping.Elevated;
            client.Restricted = ping.Restricted;
            return client;
        }
        catch
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Linux: the Agent service's socket must be served by root (anyone could bind a stale path in a writable folder).</summary>
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    internal static string? VerifyRootSocketServer(NamedPipeClientStream pipe) =>
        UnixPeer.Of(pipe.SafePipeHandle) is { Uid: 0 } ? null : "The Agent's socket is not served by root. Not connecting to it.";

    internal const string LocalSystemSidValue = "S-1-5-18";
    internal const string BuiltinAdministratorsSidValue = "S-1-5-32-544";

    /// <summary>
    /// A well-known pipe name can be created first by any user. Verify both that the pipe object is owned by
    /// SYSTEM or Administrators and that the server process hosting it (<c>GetNamedPipeServerProcessId</c>)
    /// is the running Agent Windows service or a <c>LocalSystem</c> process.
    /// </summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static string? VerifySystemPipeServer(NamedPipeClientStream pipe, string pipeName)
    {
        string? ownerSid;
        try
        {
            var owner = pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            ownerSid = owner?.Value;
        }
        catch (Exception ex)
        {
            return $"Could not check who owns the Agent pipe '{pipeName}': {ex.Message}";
        }

        uint? serverPid = null;
        string? pidError = null;
        if (GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid) && pid != 0)
            serverPid = pid;
        else
            pidError = $"Win32 error {Marshal.GetLastWin32Error()}";

        var agentServicePid = serverPid.HasValue ? TryQueryAgentServicePid() : null;
        var serverUserSid = serverPid.HasValue && agentServicePid != serverPid
            ? TryQueryProcessUserSid(serverPid.Value)
            : null;

        return VerifyPipeServerIdentity(pipeName, ownerSid, serverPid, agentServicePid, serverUserSid, pidError);
    }

    /// <summary>
    /// Pure verification logic for <see cref="VerifySystemPipeServer"/> so pipe-squatting checks are unit-testable on any OS.
    /// </summary>
    internal static string? VerifyPipeServerIdentity(
        string pipeName,
        string? pipeOwnerSid,
        uint? serverPid,
        uint? agentServicePid,
        string? serverProcessUserSid,
        string? pidLookupError = null)
    {
        var ownerTrusted = string.Equals(pipeOwnerSid, LocalSystemSidValue, StringComparison.OrdinalIgnoreCase)
            || string.Equals(pipeOwnerSid, BuiltinAdministratorsSidValue, StringComparison.OrdinalIgnoreCase);
        if (!ownerTrusted)
            return $"The pipe '{pipeName}' is owned by '{pipeOwnerSid ?? "nobody"}', not the Agent service.";

        if (serverPid is null or 0)
            return $"Could not identify the server process for pipe '{pipeName}'{(string.IsNullOrEmpty(pidLookupError) ? "." : $": {pidLookupError}.")}";

        if (agentServicePid is > 0 && agentServicePid == serverPid)
            return null;

        if (string.Equals(serverProcessUserSid, LocalSystemSidValue, StringComparison.OrdinalIgnoreCase))
            return null;

        if (!string.IsNullOrWhiteSpace(serverProcessUserSid))
            return $"The pipe '{pipeName}' server process (PID {serverPid}) is running as '{serverProcessUserSid}', not LocalSystem or the Agent service.";

        return $"The pipe '{pipeName}' server process (PID {serverPid}) could not be verified as LocalSystem or the Agent service{(agentServicePid is > 0 ? $" (Agent service PID is {agentServicePid})" : "")}.";
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static uint? TryQueryAgentServicePid()
    {
        var scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero) return null;
        try
        {
            var svc = OpenServiceW(scm, AgentLayout.ServiceName, SERVICE_QUERY_STATUS);
            if (svc == IntPtr.Zero) return null;
            try
            {
                var size = Marshal.SizeOf<SERVICE_STATUS_PROCESS>();
                var buf = Marshal.AllocHGlobal(size);
                try
                {
                    if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, buf, size, out _))
                        return null;
                    var status = Marshal.PtrToStructure<SERVICE_STATUS_PROCESS>(buf);
                    return status.dwCurrentState is SERVICE_RUNNING or SERVICE_START_PENDING && status.dwProcessId != 0
                        ? status.dwProcessId
                        : null;
                }
                finally
                {
                    Marshal.FreeHGlobal(buf);
                }
            }
            finally
            {
                CloseServiceHandle(svc);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static string? TryQueryProcessUserSid(uint processId)
    {
        var hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, processId);
        if (hProcess == IntPtr.Zero)
            return null;
        try
        {
            if (!OpenProcessToken(hProcess, TOKEN_QUERY, out var hToken) || hToken == IntPtr.Zero)
                return null;
            try
            {
                GetTokenInformation(hToken, TokenUserClass, IntPtr.Zero, 0, out var needed);
                if (needed <= 0)
                    return null;
                var buf = Marshal.AllocHGlobal(needed);
                try
                {
                    if (!GetTokenInformation(hToken, TokenUserClass, buf, needed, out _))
                        return null;
                    var sidPtr = Marshal.ReadIntPtr(buf);
                    return sidPtr == IntPtr.Zero ? null : new SecurityIdentifier(sidPtr).Value;
                }
                finally
                {
                    Marshal.FreeHGlobal(buf);
                }
            }
            finally
            {
                CloseHandle(hToken);
            }
        }
        catch
        {
            return null;
        }
        finally
        {
            CloseHandle(hProcess);
        }
    }

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint TOKEN_QUERY = 0x0008;
    private const int TokenUserClass = 1;
    private const uint SC_MANAGER_CONNECT = 0x0001;
    private const uint SERVICE_QUERY_STATUS = 0x0004;
    private const int SC_STATUS_PROCESS_INFO = 0;
    private const uint SERVICE_START_PENDING = 0x00000002;
    private const uint SERVICE_RUNNING = 0x00000004;

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle Pipe, out uint ServerProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, IntPtr TokenInformation, int TokenInformationLength, out int ReturnLength);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(IntPtr hService, int InfoLevel, IntPtr lpBuffer, int cbBufSize, out int pcbBytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    public async Task<AdminPipeResponse> PingAsync(CancellationToken ct = default) =>
        await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpPing), ct).ConfigureAwait(false);

    /// <summary>How often the app polls a background command job (DISM, SFC) for new stdout lines and completion.</summary>
    public static TimeSpan CommandJobPollInterval { get; set; } = TimeSpan.FromMilliseconds(500);

    public async Task<AdminPipeResponse> RunCommandAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        CancellationToken ct = default,
        Action<string>? outputLine = null)
    {
        Interlocked.Increment(ref _busy);
        try { return await RunCommandCoreAsync(fileName, arguments, timeout, ct, outputLine).ConfigureAwait(false); }
        finally { Interlocked.Decrement(ref _busy); }
    }

    private async Task<AdminPipeResponse> RunCommandCoreAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        CancellationToken ct,
        Action<string>? outputLine)
    {
        void EmitLines(IReadOnlyList<string>? lines)
        {
            if (outputLine is null || lines is null || lines.Count == 0) return;
            foreach (var line in lines)
            {
                try { outputLine(line); } catch { }
            }
        }

        var timeoutMs = (int)Math.Clamp(timeout.TotalMilliseconds, 1_000, 3_600_000);
        var response = await SendAsync(
            new AdminPipeRequest(AdminPipeFraming.OpRunCommand, fileName, arguments, timeoutMs),
            ct).ConfigureAwait(false);
        EmitLines(response.OutputLines);

        if (response.CommandJobId is { Length: > 0 } jobId)
        {
            var deadline = Environment.TickCount64 + timeoutMs + (long)TimeSpan.FromMinutes(2).TotalMilliseconds;
            while (response.CommandJobRunning)
            {
                if (Environment.TickCount64 > deadline)
                {
                    _log.Warn($"[admin-pipe] Command job '{Path.GetFileName(fileName)}' still running after {timeoutMs} ms; cancelling.");
                    await TryCancelCommandJobAsync(jobId).ConfigureAwait(false);
                    return response with { Ok = false, ExitCode = -1, TimedOut = true, Error = "Command timed out." };
                }
                try
                {
                    await Task.Delay(CommandJobPollInterval, ct).ConfigureAwait(false);
                    response = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpCommandJobStatus, RequestId: jobId), ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    await TryCancelCommandJobAsync(jobId).ConfigureAwait(false);
                    throw;
                }
                EmitLines(response.OutputLines);
            }
        }

        return response;
    }

    private string? _lastCommandError;
    public string? LastCommandError => Volatile.Read(ref _lastCommandError);

    public async Task<ProcessResult?> RunElevatedAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        CancellationToken ct,
        Action<string>? outputLine = null)
    {
        Volatile.Write(ref _lastCommandError, null);
        var response = await RunCommandAsync(fileName, arguments, timeout, ct, outputLine).ConfigureAwait(false);
        if (!response.Allowed)
        {
            var reason = string.IsNullOrWhiteSpace(response.Error)
                ? $"Command '{Path.GetFileName(fileName)}' was rejected by the Agent allowlist."
                : response.Error;
            Volatile.Write(ref _lastCommandError, reason);
            _log.Warn($"[admin-pipe] Rejected non-allowlisted command '{fileName}': {reason}");
            return null;
        }
        if (!response.Ok && response.Error is not null && response.ExitCode < 0 && !response.TimedOut)
        {
            Volatile.Write(ref _lastCommandError, response.Error);
            _log.Warn($"[admin-pipe] Command '{Path.GetFileName(fileName)}' failed in helper: {response.Error}");
            return null;
        }

        return new ProcessResult(response.ExitCode, response.StdOut, response.StdErr, response.TimedOut);
    }

    private async Task TryCancelCommandJobAsync(string jobId)
    {
        try
        {
            using var cancelCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpCommandJobCancel, RequestId: jobId), cancelCts.Token).ConfigureAwait(false);
        }
        catch { }
    }

    public async Task<SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default)
    {
        var response = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpReadSensors), ct).ConfigureAwait(false);
        if (!response.Ok || response.Sensors is null)
        {
            _log?.Warn($"[admin-pipe] ReadSensors failed: {response.Error ?? "no data"}");
            return null;
        }
        return response.Sensors;
    }

    public async Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default)
    {
        var response = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpReadDrives), ct).ConfigureAwait(false);
        if (!response.Ok || response.Drives is null)
        {
            _log?.Warn($"[admin-pipe] ReadDrives failed: {response.Error ?? "no data"}");
            return null;
        }
        return response.Drives;
    }

    public async Task<AppUpdateResult?> SelfUpdateAsync(AppUpdateChannel channel, IReadOnlyList<string>? relaunchArguments = null, CancellationToken ct = default)
    {
        var channelName = channel == AppUpdateChannel.Prerelease ? "prerelease" : "stable";
        var response = await SendAsync(
            new AdminPipeRequest(AdminPipeFraming.OpSelfUpdate, Arguments: relaunchArguments, Channel: channelName, TimeoutMs: 300_000),
            ct).ConfigureAwait(false);
        if (response.UpdateResult is not null)
            return response.UpdateResult;
        return new AppUpdateResult(response.Ok, Error: response.Error);
    }

    public async Task<AgentEnrollmentFacts?> ReadAgentEnrollmentAsync(CancellationToken ct = default)
    {
        var response = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpAgentEnrollment), ct).ConfigureAwait(false);
        return response.Ok ? response.Enrollment : null;
    }

    public async Task<Security.DeviceEncryptionSupport?> ReadDeviceEncryptionSupportAsync(CancellationToken ct = default)
    {
        var response = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpDeviceEncryptionSupport), ct).ConfigureAwait(false);
        return response.Ok ? response.DeviceEncryption : null;
    }

    public async Task<RpcdUpdateStatus?> StartRpcdUpdateAsync(RpcdUpdateRequest request, IReadOnlyList<string>? relaunchArguments = null, CancellationToken ct = default)
    {
        var response = await SendAsync(
            new AdminPipeRequest(
                AdminPipeFraming.OpUpdateRpcd,
                Arguments: relaunchArguments,
                Channel: request.Channel,
                Version: request.Version,
                Approved: request.Approved,
                ApprovedBy: request.ApprovedBy,
                BusyReason: request.BusyReason,
                TimeoutMs: 60_000),
            ct).ConfigureAwait(false);
        if (response.UpdateStatus is not null)
            return response.UpdateStatus;
        return new RpcdUpdateStatus
        {
            Stage = RpcdUpdateStages.Failed,
            Terminal = true,
            Channel = request.Channel,
            Error = response.Error ?? "The agent did not start an update.",
            Detail = response.Error ?? "The agent did not start an update.",
            UpdatedUtc = DateTimeOffset.UtcNow,
        };
    }

    public async Task<RpcdUpdateStatus?> GetRpcdUpdateStatusAsync(string? requestId = null, CancellationToken ct = default)
    {
        var response = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpUpdateRpcdStatus, RequestId: requestId), ct).ConfigureAwait(false);
        return response.UpdateStatus;
    }

    public async Task<KeepAwakeSnapshot?> AcquireAwakeLeaseAsync(AwakeLeaseRequest request, CancellationToken ct = default)
    {
        var withPid = request.OwnerPid is > 0 ? request : request with { OwnerPid = Environment.ProcessId };
        var response = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpAwakeAcquire, AwakeLease: withPid), ct).ConfigureAwait(false);
        return response.Ok ? response.KeepAwake : null;
    }

    public async Task<KeepAwakeSnapshot?> ReleaseAwakeLeaseAsync(string workId, CancellationToken ct = default)
    {
        var response = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpAwakeRelease, AwakeWorkId: workId), ct).ConfigureAwait(false);
        return response.Ok ? response.KeepAwake : null;
    }

    public async Task<KeepAwakeSnapshot?> GetAwakeStatusAsync(CancellationToken ct = default)
    {
        var response = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpAwakeStatus), ct).ConfigureAwait(false);
        return response.Ok ? response.KeepAwake : null;
    }

    /// <summary>How long the app waits to open the pipe of a module host the Agent started.</summary>
    public static TimeSpan ModulePipeConnectTimeout { get; set; } = TimeSpan.FromSeconds(10);

    public async Task<IModuleHostConnection> StartModuleHostAsync(string module, CancellationToken ct = default)
    {
        var r = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpModuleHost, Module: module), ct).ConfigureAwait(false);
        ThrowIfRefused(r);
        if (!r.Ok || string.IsNullOrEmpty(r.ModulePipe)) throw new InvalidOperationException(r.Error ?? "The Agent didn't start the module host.");
        var pipe = new NamedPipeClientStream(".", r.ModulePipe, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            using var connect = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connect.CancelAfter(ModulePipeConnectTimeout);
            await pipe.ConnectAsync(connect.Token).ConfigureAwait(false);
            return new PipeModuleHostConnection(pipe);
        }
        catch
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async Task<MachineSetupResult?> PrepareMachineAsync(CancellationToken ct = default)
    {
        var r = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpPrepareMachine), ct).ConfigureAwait(false);
        if (!r.Allowed || r.Setup is null)
        {
            _log?.Warn($"[admin-pipe] Machine setup not run by the Agent: {r.Error ?? "no result"}");
            return null;
        }
        return r.Setup;
    }

    public async Task<IReadOnlyList<ChangeRecord>?> ReadChangeJournalAsync(CancellationToken ct = default)
    {
        var r = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpJournalList), ct).ConfigureAwait(false);
        if (!r.Ok) _log.Warn($"[admin-pipe] Reading the undo journal failed: {r.Error}");
        return r.Ok ? r.Changes ?? [] : null;
    }

    public async Task<bool> RemoveJournalChangeAsync(Guid id, CancellationToken ct = default)
    {
        var r = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpJournalRemove, ChangeId: id), ct).ConfigureAwait(false);
        if (!r.Ok) _log.Warn($"[admin-pipe] Removing {id} from the undo journal failed: {r.Error}");
        return r.Ok;
    }

    public async Task<bool> AddJournalChangeAsync(ChangeRecord change, CancellationToken ct = default)
    {
        var r = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpJournalAdd, Change: change), ct).ConfigureAwait(false);
        if (!r.Ok) _log.Warn($"[admin-pipe] Recording {change.Kind} '{change.Target}' in the undo journal failed: {r.Error}");
        return r.Ok;
    }

    public async Task<AgentStateRead> ReadStateFileAsync(string name, CancellationToken ct = default)
    {
        var r = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpStateRead, StateName: name), ct).ConfigureAwait(false);
        if (!r.Ok) _log.Warn($"[admin-pipe] Reading {name} failed: {r.Error}");
        return r.Ok ? new AgentStateRead(true, r.StateJson) : AgentStateRead.Failed;
    }

    public async Task<bool> WriteStateFileAsync(string name, string? json, CancellationToken ct = default)
    {
        var r = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpStateWrite, StateName: name, StateJson: json), ct).ConfigureAwait(false);
        if (!r.Ok) _log.Warn($"[admin-pipe] Saving {name} failed: {r.Error}");
        return r.Ok;
    }

    public async Task<DataSources.WmiQueryResult> QueryWmiAsync(string wmiNamespace, string wql, CancellationToken ct = default)
    {
        AdminPipeResponse r;
        try { r = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpWmiQuery, WmiNamespace: wmiNamespace, Wql: wql), ct).ConfigureAwait(false); }
        catch (IOException ex) { return DataSources.WmiQueryResult.Failed(wmiNamespace, wql, ex.Message); }
        if (r.Ok) return new(wmiNamespace, wql, (r.WmiRows ?? []).Select(x => new DataSources.WmiRow(x)).ToList());
        // An Agent from before wmi_query answers "Unknown operation".
        return DataSources.WmiQueryResult.Failed(wmiNamespace, wql, r.Error ?? "The Agent couldn't run the WMI query.");
    }

    public async Task ChangeSystemSettingAsync(AdminPipeSetting setting, CancellationToken ct = default)
    {
        var r = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpSystemSetting, Setting: setting), ct).ConfigureAwait(false);
        // Not allowed = an Agent from before this existed ("Unknown operation"): it has to be updated before it can make these changes.
        // (A change the Agent refuses or that fails comes back allowed, with the reason.)
        if (!r.Allowed)
            throw new AdminRequiredException("The Agent on this PC can't change this setting yet. Update Remote PC Diagnostics, then try again.");
        if (!r.Ok) throw new InvalidOperationException(r.Error ?? "The Agent didn't make the change.");
    }

    public async Task<AppRemovalAgent.Result> RemoveAppxPackagesAsync(IReadOnlyList<RemovableAppx> apps, CancellationToken ct = default) =>
        AppRemovalResult(await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpRemoveAppx,
            AppRemoval: new(Packages: apps.Select(a => new AdminPipePackage(a.Name, a.PublisherId)).ToList())), ct).ConfigureAwait(false));

    public async Task<AppRemovalAgent.Result> RunUninstallerAsync(UninstallCommand command, CancellationToken ct = default) =>
        AppRemovalResult(await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpRunUninstaller,
            AppRemoval: new(Msi: command.Msi, Path: command.Path, Arguments: command.Arguments)), ct).ConfigureAwait(false));

    public async Task<AppRemovalAgent.Result> SetScheduledTaskEnabledAsync(string path, bool enabled, CancellationToken ct = default) =>
        AppRemovalResult(await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpSetScheduledTask,
            AppRemoval: new(TaskPath: path, Enabled: enabled)), ct).ConfigureAwait(false));

    private static AppRemovalAgent.Result AppRemovalResult(AdminPipeResponse r)
    {
        ThrowIfRefused(r);
        return new(r.Ok, r.Error, r.Left, r.ExitCode, r.TaskState);
    }

    public async Task<AdminPipeResponse> MachineTweakAsync(AdminPipeTweak tweak, CancellationToken ct = default)
    {
        var r = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpMachineTweak, Tweak: tweak, TimeoutMs: 180_000), ct).ConfigureAwait(false);
        // Not allowed = an Agent from before this existed ("Unknown operation"). A refused or failed change comes back allowed, with the reason.
        if (!r.Allowed)
            throw new AdminRequiredException("The Agent on this PC can't make this change yet. Update Remote PC Diagnostics, then try again.");
        return r;
    }

    public async Task<(bool Success, string Message)> SetPowerSettingAsync(string target, int value, bool activateIfActive, CancellationToken ct = default)
    {
        var r = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpPowerSetting,
            PowerSetting: new AdminPipePowerSetting(target, value, activateIfActive)), ct).ConfigureAwait(false);
        if (!r.Allowed)
            return (false, r.Error ?? "The Agent on this PC can't change this power setting yet. Update Remote PC Diagnostics, then try again.");
        return (r.Ok, r.Ok ? (string.IsNullOrWhiteSpace(r.StdOut) ? $"Maximum processor state on AC set to {value}%." : r.StdOut) : (r.Error ?? "Power setting update failed."));
    }

    public async Task<ProcessResult> RunAgentScriptAsync(AdminPipeScript script, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null)
    {
        var timeoutMs = (int)Math.Clamp(timeout.TotalMilliseconds, 1_000, 3_600_000);
        var r = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpAgentScript, TimeoutMs: timeoutMs, Script: script), ct).ConfigureAwait(false);
        // Not allowed = an Agent from before this existed ("Unknown operation"). A script it refuses comes back allowed, with the reason.
        if (!r.Allowed)
            throw new AdminRequiredException("The Agent on this PC can't make this change yet. Update Remote PC Diagnostics, then try again.");
        if (r.ExitCode < 0 && !r.TimedOut && r.Error is not null)
        {
            _log.Warn($"[admin-pipe] Agent script '{script.Name}' not run: {r.Error}");
            return new ProcessResult(SystemCommandRunner.AgentFailedExitCode, "", r.Error);
        }
        if (outputLine is not null && !string.IsNullOrEmpty(r.StdOut))
            foreach (var line in r.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                try { outputLine(line); } catch { }
        return new ProcessResult(r.ExitCode, r.StdOut, r.StdErr, r.TimedOut);
    }

    public async Task<BiosAgentBitLockerResult> SuspendBitLockerAsync(string systemDrive, CancellationToken ct = default)
    {
        var r = await SendAsync(
            new AdminPipeRequest(AdminPipeFraming.OpBiosSuspendBitLocker, TimeoutMs: 60_000, BiosSystemDrive: systemDrive),
            ct).ConfigureAwait(false);
        if (!r.Allowed && r.BiosBitLocker is null)
            throw new AdminRequiredException("The Agent on this PC does not support elevated BIOS operations yet. Update Remote PC Diagnostics, then try again.");
        return r.BiosBitLocker ?? new BiosAgentBitLockerResult(r.Ok, r.Allowed, r.ExitCode, r.Error);
    }

    public async Task<BiosAgentInstallResult> RunBiosInstallerAsync(BiosAgentInstallRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var timeoutMs = Math.Clamp(request.TimeoutMs <= 0 ? 600_000 : request.TimeoutMs, 1_000, 1_800_000);
        var normalized = request with { TimeoutMs = timeoutMs };
        var r = await RunBiosJobAsync(
            new AdminPipeRequest(AdminPipeFraming.OpBiosRunInstaller, TimeoutMs: timeoutMs, BiosInstall: normalized),
            timeoutMs, ct).ConfigureAwait(false);
        if (!r.Allowed && r.BiosInstallResult is null)
            throw new AdminRequiredException("The Agent on this PC does not support elevated BIOS operations yet. Update Remote PC Diagnostics, then try again.");
        return r.BiosInstallResult ?? new BiosAgentInstallResult(false, r.Allowed, r.ExitCode, r.TimedOut, null, r.Error);
    }

    public async Task<BiosWuaInstallOutcome> InstallBiosWindowsUpdateAsync(Guid updateId, TimeSpan? timeout = null, CancellationToken ct = default)
    {
        if (updateId == Guid.Empty)
            return new BiosWuaInstallOutcome(false, -1, false, "A valid non-empty Windows Update ID is required.");

        var timeoutMs = (int)Math.Clamp((timeout ?? TimeSpan.FromMinutes(10)).TotalMilliseconds, 1_000, 1_800_000);
        var r = await RunBiosJobAsync(
            new AdminPipeRequest(AdminPipeFraming.OpBiosInstallWua, TimeoutMs: timeoutMs, BiosWuaUpdateId: updateId.ToString("D")),
            timeoutMs, ct).ConfigureAwait(false);
        if (!r.Allowed && r.BiosWuaOutcome is null)
            throw new AdminRequiredException("The Agent on this PC does not support elevated BIOS operations yet. Update Remote PC Diagnostics, then try again.");
        return r.BiosWuaOutcome ?? new BiosWuaInstallOutcome(r.Ok, r.ExitCode, false, r.Error ?? "");
    }

    /// <summary>How often the app asks the Agent whether a BIOS job has finished.</summary>
    public static TimeSpan BiosJobPollInterval { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Starts a BIOS job in the Agent and polls it until it finishes. Each poll is a short request, so other Agent requests (sensors,
    /// state files, commands) keep flowing during a long install. Cancelling stops the waiting only: a started flash is never interrupted.
    /// </summary>
    private async Task<AdminPipeResponse> RunBiosJobAsync(AdminPipeRequest start, int timeoutMs, CancellationToken ct)
    {
        Interlocked.Exchange(ref _startedBiosJob, 1);
        Interlocked.Increment(ref _busy);
        try { return await RunBiosJobCoreAsync(start, timeoutMs, ct).ConfigureAwait(false); }
        finally { Interlocked.Decrement(ref _busy); }
    }

    private async Task<AdminPipeResponse> RunBiosJobCoreAsync(AdminPipeRequest start, int timeoutMs, CancellationToken ct)
    {
        var r = await SendAsync(start, ct).ConfigureAwait(false);
        if (r.BiosJobId is not { Length: > 0 } jobId)
            return r; // Refused or answered at once.

        var deadline = Environment.TickCount64 + timeoutMs + (long)TimeSpan.FromMinutes(2).TotalMilliseconds;
        while (r.BiosJobRunning)
        {
            if (Environment.TickCount64 > deadline)
            {
                _log?.Warn($"[admin-pipe] BIOS job '{start.Op}' still running in the Agent after {timeoutMs} ms; giving up waiting.");
                return new AdminPipeResponse(Ok: false, Allowed: true, ExitCode: -1, TimedOut: true,
                    Error: "The Agent is still running the BIOS update. Don't restart or power off the PC until it finishes.");
            }
            try
            {
                await Task.Delay(BiosJobPollInterval, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                _log?.Info($"[admin-pipe] Stopped waiting for BIOS job '{start.Op}'; the Agent keeps running it.");
                throw;
            }
            r = await SendAsync(new AdminPipeRequest(AdminPipeFraming.OpBiosJobStatus, RequestId: jobId), ct).ConfigureAwait(false);
        }
        return r;
    }

    /// <summary>An Agent from before a request existed answers "Unknown operation" (not allowed).</summary>
    private static void ThrowIfRefused(AdminPipeResponse r)
    {
        if (!r.Allowed) throw new NotSupportedException(r.Error ?? "The Agent doesn't support this request.");
    }

    /// <summary>How long after cancelling the client waits for the helper to answer the cancelled request before dropping the pipe.</summary>
    public static TimeSpan CancelGrace { get; set; } = TimeSpan.FromSeconds(20);

    public Task<SecurityAuditRun?> RunSecurityAuditAsync(TimeSpan timeout, CancellationToken ct = default) =>
        RunSecurityAuditAsync(timeout, [], ct);

    /// <param name="onlyIds">Finding IDs to re-check (sent as the request's arguments); empty audits everything.</param>
    public async Task<SecurityAuditRun?> RunSecurityAuditAsync(TimeSpan timeout, IReadOnlyList<string> onlyIds, CancellationToken ct = default)
    {
        var timeoutMs = (int)Math.Clamp(timeout.TotalMilliseconds, 1_000, 3_600_000);
        var response = await SendCancellableAsync(new AdminPipeRequest(AdminPipeFraming.OpSecurityAudit, TimeoutMs: timeoutMs,
                Arguments: onlyIds.Count > 0 ? onlyIds : null),
            TimeSpan.FromMilliseconds(timeoutMs) + TimeSpan.FromMinutes(1), ct).ConfigureAwait(false);
        if (response is null) return null;
        if (response.Cancelled) throw new OperationCanceledException(ct);
        if (!response.Allowed || (!response.Ok && !response.TimedOut))
        {
            _log?.Warn($"[admin-pipe] Security audit not run in helper: {response.Error ?? "no report"}");
            return null;
        }
        return new SecurityAuditRun(new ProcessResult(response.ExitCode, response.StdOut, response.StdErr, response.TimedOut), response.Report);
    }

    /// <summary>
    /// Sends a request the caller can cancel while it runs: on cancellation it sends <see cref="AdminPipeFraming.OpCancel"/> and waits
    /// (up to <see cref="CancelGrace"/>) for the request's own answer, so the next request doesn't read a stale one, then throws. Null when
    /// the helper doesn't answer within <paramref name="wait"/> (the pipe is dropped).
    /// </summary>
    private async Task<AdminPipeResponse?> SendCancellableAsync(AdminPipeRequest request, TimeSpan wait, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        await _requestLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_pipe.IsConnected)
                throw new IOException("Admin helper named pipe is disconnected.");
            await AdminPipeFraming.WriteFrameAsync(_pipe, request, ct).ConfigureAwait(false);
            // Read without the caller's token: cancelling a pipe read mid-frame would leave half a frame behind. Dispose ends it.
            var read = AdminPipeFraming.ReadFrameAsync<AdminPipeResponse>(_pipe, CancellationToken.None);
            try
            {
                return await read.WaitAsync(wait, ct).ConfigureAwait(false)
                    ?? throw new IOException("Admin helper closed the named pipe connection.");
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                try
                {
                    await AdminPipeFraming.WriteFrameAsync(_pipe, new AdminPipeRequest(AdminPipeFraming.OpCancel), CancellationToken.None).ConfigureAwait(false);
                    await read.WaitAsync(CancelGrace, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    _log?.Warn($"[admin-pipe] Helper didn't answer the cancelled '{request.Op}' in time; dropping the pipe.");
                    await DisposeAsync().ConfigureAwait(false);
                }
                throw;
            }
            catch (TimeoutException)
            {
                _log?.Warn($"[admin-pipe] Helper didn't answer '{request.Op}' within {wait}; dropping the pipe.");
                await DisposeAsync().ConfigureAwait(false);
                return null;
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            await DisposeAsync().ConfigureAwait(false);
            throw;
        }
        finally
        {
            _requestLock.Release();
        }
    }

    private async Task<AdminPipeResponse> SendAsync(AdminPipeRequest request, CancellationToken ct)
    {
        Interlocked.Increment(ref _busy);
        try { return await SendCoreAsync(request, ct).ConfigureAwait(false); }
        finally { Interlocked.Decrement(ref _busy); }
    }

    private async Task<AdminPipeResponse> SendCoreAsync(AdminPipeRequest request, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        await _requestLock.WaitAsync(ct).ConfigureAwait(false);
        var releaseLock = true;
        try
        {
            if (!_pipe.IsConnected)
                throw new IOException("Admin helper named pipe is disconnected.");

            // Neither the write nor the read takes the caller's token: stopping either mid-frame would leave the pipe out of step.
            await AdminPipeFraming.WriteFrameAsync(_pipe, request, CancellationToken.None).ConfigureAwait(false);
            var read = AdminPipeFraming.ReadFrameAsync<AdminPipeResponse>(_pipe, CancellationToken.None);
            try
            {
                return await read.WaitAsync(ct).ConfigureAwait(false)
                    ?? throw new IOException("Admin helper closed the named pipe connection.");
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                // The Agent still answers this request. Read that answer in the background (holding the lock, so the next request
                // reads its own answer) instead of dropping the pipe, which would end Admin Repair Mode in the UAC helper.
                releaseLock = false;
                _ = DrainCancelledAsync(read, request);
                throw;
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            await DisposeAsync().ConfigureAwait(false);
            throw;
        }
        finally
        {
            if (releaseLock)
                _requestLock.Release();
        }
    }

    private async Task DrainCancelledAsync(Task<AdminPipeResponse?> read, AdminPipeRequest request)
    {
        try
        {
            var wait = TimeSpan.FromMilliseconds(Math.Max(request.TimeoutMs, 0)) + TimeSpan.FromMinutes(1);
            if (await read.WaitAsync(wait).ConfigureAwait(false) is null)
                await DisposeAsync().ConfigureAwait(false);
        }
        catch
        {
            _log?.Warn($"[admin-pipe] No answer to the cancelled '{request.Op}'; dropping the pipe.");
            await DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            _requestLock.Release();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        try { _pipe.Dispose(); } catch { }
        try { Disconnected?.Invoke(); } catch { }
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }
}

public sealed record AdminPipeServerOptions
{
    public required string PipeName { get; set; }
    public int? ExpectedClientPid { get; set; }
    public string? ExpectedClientExePath { get; set; }
    public string? AllowedClientSid { get; set; }
    /// <summary>When true, grants ReadWrite pipe access to locally logged-in interactive users (still verified by <see cref="ExpectedClientExePath"/>).</summary>
    public bool AllowInteractiveUsers { get; set; }
    /// <summary>
    /// Windows: the package family of the Store edition of the app (<c>Name_PublisherId</c>), which may also connect, sandboxed or not.
    /// Its AppContainer gets ReadWrite on the pipe, and a client is let in only when its own package family is this one and its
    /// executable is the Host inside one of this family's folders under <see cref="StoreAppsRoot"/>.
    /// </summary>
    public string? StorePackageFamilyName { get; set; }
    /// <summary>Where installed packages live (<c>Program Files\WindowsApps</c>); used with <see cref="StorePackageFamilyName"/>.</summary>
    public string? StoreAppsRoot { get; set; }
    /// <summary>
    /// When true, only clients running in the active console session (<c>WTSGetActiveConsoleSessionId</c>) are accepted and served.
    /// Prevents disconnected or background interactive sessions from using the always-on Agent service pipe while keeping zero-UAC
    /// working across boot and user switches.
    /// </summary>
    public bool RequireActiveConsoleSession { get; set; }
    /// <summary>Tests only: returns the connected client's session ID and the active console session ID.</summary>
    public Func<NamedPipeServerStream, (uint? ClientSessionId, uint? ActiveConsoleSessionId)>? SessionIdProvider { get; set; }
    /// <summary>
    /// When true, a client whose Windows account isn't a local administrator only gets <see cref="AdminPipeServer.ReadOnlyOps"/>.
    /// Set on the always-on Agent service pipe: the client is a user-owned process, so it gets no more than its user could do.
    /// </summary>
    public bool RestrictStandardUsers { get; set; }
    /// <summary>Tests only: decides whether the connected client is a local administrator (default: the client's token).</summary>
    public Func<NamedPipeServerStream, bool>? ClientIsAdministrator { get; set; }
    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromSeconds(30);
    public Func<NamedPipeServerStream, (bool Allowed, string? Reason)>? CustomClientVerifier { get; set; }
    /// <summary>
    /// Linux and macOS: the socket file's mode once it is made (the Linux Agent service's socket is 0666, and each client is checked by
    /// <see cref="CustomClientVerifier"/>). A <see cref="PipeName"/> that is an absolute path is the socket's path; its folder is made 0755.
    /// </summary>
    public UnixFileMode? UnixSocketMode { get; set; }
    /// <summary>Folders vendor uninstallers may be run from (null = Program Files, see <see cref="AppRemoval.IsVendorUninstaller"/>). Tests only.</summary>
    public IReadOnlyList<string>? UninstallerRoots { get; set; }

    /// <summary>The machine's Uninstall entries for a product code (null = the registry). Tests only.</summary>
    public Func<string, IReadOnlyList<UninstallEntry>>? MachineUninstallEntries { get; set; }

    /// <summary>Starts <c>update_rpcd</c>. The app's request carries the live busy reason; the returned status is the first snapshot.</summary>
    public Func<RpcdUpdateRequest, IReadOnlyList<string>?, CancellationToken, Task<RpcdUpdateStatus>>? StartUpdate { get; set; }

    /// <summary>The latest update, or the one named by request id. Null when this agent has never run one.</summary>
    public Func<string?, RpcdUpdateStatus?>? ReadUpdate { get; set; }

    /// <summary>The agent.json that <c>agent_enrollment</c> reads. Null is the installed one. Tests only.</summary>
    public string? EnrollmentConfigPath { get; set; }

    /// <summary>Shared keep-awake coordinator owned by this Agent process.</summary>
    public AwakeCoordinator? AwakeCoordinator { get; set; }
}

/// <summary>
/// Server end of the Named-Pipe elevated helper. Enforces strict Windows PipeSecurity ACLs (Administrators, SYSTEM, and the
/// launching user SID; denies Network SID), verifies the connected client's PID and executable image path via Win32 APIs, and
/// executes only <see cref="AdminCommandAllowlist"/> system repair tools.
/// </summary>
public sealed class AdminPipeServer(
    AdminPipeServerOptions options,
    IProcessLauncher? launcher = null,
    Func<CancellationToken, Task<SensorSnapshot?>>? sensorReader = null,
    ILogger? log = null,
    Func<AppUpdateChannel, IReadOnlyList<string>?, CancellationToken, Task<AppUpdateResult>>? selfUpdater = null,
    Func<TimeSpan, IReadOnlyList<string>?, CancellationToken, Task<SecurityAuditRun>>? securityAuditor = null,
    AgentModuleHost? moduleHost = null,
    IAdminSettingsBackend? adminSettings = null,
    IMachineTweaks? machineTweaks = null,
    DefenderPaths? defenderPaths = null,
    string? appFolder = null,
    Func<IChangeJournal>? changeJournal = null,
    string? stateFolder = null,
    IMachineSetup? machineSetup = null,
    IAgentNativeOps? nativeOps = null,
    DataSources.IWmiSource? wmiSource = null,
    IAgentBiosOperations? biosOperations = null,
    Security.IDeviceEncryptionProbe? deviceEncryption = null) : IAsyncDisposable, IDisposable
{
    public AdminPipeServer(
        AdminPipeServerOptions options,
        IProcessLauncher? launcher,
        ILogger? log) : this(options, launcher, (Func<CancellationToken, Task<SensorSnapshot?>>?)null, log) { }

    public AdminPipeServer(
        AdminPipeServerOptions options,
        IProcessLauncher? launcher,
        Func<SensorSnapshot?>? syncSensorReader,
        ILogger? log = null) : this(options, launcher, syncSensorReader is null ? null : _ => Task.FromResult(syncSensorReader()), log) { }

    private readonly IProcessLauncher _launcher = launcher ?? new SystemProcessLauncher();
    private NamedPipeServerStream? _server;
    private int _disposed;
    /// <summary>Ends the module hosts this session started when the app's session ends.</summary>
    private readonly CancellationTokenSource _moduleHosts = new();

    public async Task RunSingleSessionAsync(CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        using var server = CreateSecuredServerStream(options);
        _server = server;

        using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            if (options.ConnectTimeout != Timeout.InfiniteTimeSpan && options.ConnectTimeout > TimeSpan.Zero)
                connectCts.CancelAfter(options.ConnectTimeout);
            await server.WaitForConnectionAsync(connectCts.Token).ConfigureAwait(false);
        }

        var (verified, reason) = VerifyConnectedClient(server, options);
        if (!verified)
        {
            log.Warn($"[admin-pipe-server] Rejected client connection on '{options.PipeName}': {reason}");
            try { server.Disconnect(); } catch { }
            return;
        }

        log.Info($"[admin-pipe-server] Verified client connected on '{options.PipeName}'.");

        try
        {
            await ServeAsync(server, ct).ConfigureAwait(false);
        }
        finally
        {
            // A dropped pipe is not the end of the app. Module hosts stay until this server is cancelled or disposed,
            // so a later listen on the same pipe can serve the same session.
            if (ct.IsCancellationRequested)
            {
                try { await _moduleHosts.CancelAsync().ConfigureAwait(false); } catch (ObjectDisposedException) { }
            }
        }
    }

    /// <summary>
    /// Accepts a client, serves it, and when that pipe drops listens again until <paramref name="ct"/> is cancelled.
    /// One session used to be the whole lifetime of the server: a dead pipe stayed dead until the agent process was restarted.
    /// </summary>
    public async Task RunUntilCancelledAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await RunSingleSessionAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                log.Warn($"[admin-pipe-server] Session on '{options.PipeName}' ended: {ex.Message}");
            }
            if (ct.IsCancellationRequested)
                break;
            log.Info($"[admin-pipe-server] Listening again on '{options.PipeName}'.");
            try { await Task.Delay(TimeSpan.FromSeconds(1), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }

    /// <summary>
    /// Ops a standard (non-administrator) user may use on a <see cref="AdminPipeServerOptions.RestrictStandardUsers"/> pipe: reads only.
    /// Everything that changes the machine needs an administrator account or a technician session.
    /// </summary>
    public static readonly FrozenSet<string> ReadOnlyOps = new[]
    {
        AdminPipeFraming.OpPing,
        AdminPipeFraming.OpCancel,
        AdminPipeFraming.OpReadSensors,
        AdminPipeFraming.OpReadDrives,
        AdminPipeFraming.OpWmiQuery,
        AdminPipeFraming.OpStateRead,
        AdminPipeFraming.OpJournalList,
        AdminPipeFraming.OpUpdateRpcdStatus,
        AdminPipeFraming.OpAgentEnrollment,
        AdminPipeFraming.OpDeviceEncryptionSupport,
        AdminPipeFraming.OpAwakeAcquire,
        AdminPipeFraming.OpAwakeRelease,
        AdminPipeFraming.OpAwakeStatus,
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    internal const string RestrictedOpMessage =
        "This needs a Windows administrator account. Sign in as an administrator, or ask the shop to start a session.";

    private async Task ServeAsync(NamedPipeServerStream server, CancellationToken ct)
    {
        // A request read while a cancellable one ran (the client sends only a cancel then, so this is rare).
        Task<AdminPipeRequest?>? pendingRead = null;
        // Decided on the first request: Windows only lets a server impersonate its client after reading from the pipe.
        bool? restricted = options.RestrictStandardUsers ? null : false;
        while (server.IsConnected && !ct.IsCancellationRequested)
        {
            AdminPipeRequest? request;
            try
            {
                request = await (pendingRead ?? AdminPipeFraming.ReadFrameAsync<AdminPipeRequest>(server, ct)).ConfigureAwait(false);
                pendingRead = null;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException)
            {
                log.Warn($"[admin-pipe-server] Pipe read ended: {ex.Message}");
                break;
            }

            if (request is null)
                break; // Client closed pipe cleanly

            if (options.RequireActiveConsoleSession)
            {
                var (sessionAllowed, sessionReason) = VerifyClientActiveConsoleSession(server, options);
                if (!sessionAllowed)
                {
                    log.Warn($"[admin-pipe-server] Closing session on '{options.PipeName}': {sessionReason}");
                    try { server.Disconnect(); } catch { }
                    break;
                }
            }

            if (string.Equals(request.Op, AdminPipeFraming.OpCancel, StringComparison.OrdinalIgnoreCase))
                continue; // Nothing is running to stop (the request finished first); a cancel gets no response.

            restricted ??= !IsClientAdministrator(server);

            AdminPipeResponse response;
            if (restricted == true && !ReadOnlyOps.Contains(request.Op ?? ""))
            {
                log.Info($"[admin-pipe-server] Refused '{request.Op}' on '{options.PipeName}': the client isn't a Windows administrator.");
                response = new AdminPipeResponse(
                    Ok: false,
                    Allowed: false,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: -1,
                    Error: RestrictedOpMessage,
                    Restricted: true);
            }
            else if (string.Equals(request.Op, AdminPipeFraming.OpSecurityAudit, StringComparison.OrdinalIgnoreCase))
                (response, pendingRead) = await HandleCancellableAsync(server, request, ct).ConfigureAwait(false);
            else
                response = await HandleRequestAsync(request, ct).ConfigureAwait(false);
            if (restricted == true && string.Equals(request.Op, AdminPipeFraming.OpPing, StringComparison.OrdinalIgnoreCase))
                response = response with { Restricted = true };
            try
            {
                await AdminPipeFraming.WriteFrameAsync(server, response, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
                log.Warn($"[admin-pipe-server] Pipe write ended: {ex.Message}");
                break;
            }
        }
    }

    /// <summary>
    /// Runs a request while reading the pipe for a <see cref="AdminPipeFraming.OpCancel"/>, which stops it. Returns its response and the
    /// read still open (or one that already brought the next request, or the client closing), for the loop to carry on with.
    /// </summary>
    private async Task<(AdminPipeResponse Response, Task<AdminPipeRequest?> Next)> HandleCancellableAsync(
        NamedPipeServerStream server, AdminPipeRequest request, CancellationToken ct)
    {
        using var runCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var work = HandleRequestAsync(request, runCts.Token);
        var next = AdminPipeFraming.ReadFrameAsync<AdminPipeRequest>(server, ct);
        while (true)
        {
            if (await Task.WhenAny(work, next).ConfigureAwait(false) == work)
                return (await work.ConfigureAwait(false), next);
            AdminPipeRequest? arrived;
            try { arrived = await next.ConfigureAwait(false); }
            catch
            {
                // The client went away (or the helper is stopping): stop the run, and let the loop see the failed read.
                await runCts.CancelAsync().ConfigureAwait(false);
                return (await work.ConfigureAwait(false), next);
            }
            if (arrived is null)
            {
                await runCts.CancelAsync().ConfigureAwait(false);
                return (await work.ConfigureAwait(false), next);
            }
            if (!string.Equals(arrived.Op, AdminPipeFraming.OpCancel, StringComparison.OrdinalIgnoreCase))
                return (await work.ConfigureAwait(false), next); // Handled after this one's response, in order.
            log.Info($"[admin-pipe-server] Cancelling '{request.Op}' at the client's request.");
            await runCts.CancelAsync().ConfigureAwait(false);
            next = AdminPipeFraming.ReadFrameAsync<AdminPipeRequest>(server, ct);
        }
    }

    private async Task<AdminPipeResponse> HandleRequestAsync(AdminPipeRequest request, CancellationToken ct)
    {
        if (string.Equals(request.Op, AdminPipeFraming.OpPing, StringComparison.OrdinalIgnoreCase))
        {
            return new AdminPipeResponse(
                Ok: true,
                Allowed: true,
                Elevated: Environment.IsPrivilegedProcess,
                HelperPid: Environment.ProcessId,
                ExitCode: 0);
        }

        if (string.Equals(request.Op, AdminPipeFraming.OpRunCommand, StringComparison.OrdinalIgnoreCase))
        {
            if (!AdminCommandAllowlist.TryResolveSystemTool(request.FileName, out var resolvedTool))
            {
                return new AdminPipeResponse(
                    Ok: false,
                    Allowed: false,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: -1,
                    Error: $"Executable '{request.FileName}' is not on the elevated repair allowlist.");
            }

            var args = request.Arguments ?? [];
            if (!AdminCommandAllowlist.TryValidateArguments(request.FileName, args, out var argError))
            {
                return new AdminPipeResponse(
                    Ok: false,
                    Allowed: false,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: -1,
                    Error: argError ?? "Command arguments are not permitted by the elevated repair allowlist.");
            }
            var timeout = TimeSpan.FromMilliseconds(Math.Clamp(request.TimeoutMs, 1_000, 3_600_000));
            return await StartCommandJobAsync(resolvedTool, args, timeout, ct).ConfigureAwait(false);
        }

        if (string.Equals(request.Op, AdminPipeFraming.OpCommandJobStatus, StringComparison.OrdinalIgnoreCase))
            return CommandJobStatus(request.RequestId);

        if (string.Equals(request.Op, AdminPipeFraming.OpCommandJobCancel, StringComparison.OrdinalIgnoreCase))
            return CancelCommandJob(request.RequestId);

        if (string.Equals(request.Op, AdminPipeFraming.OpReadSensors, StringComparison.OrdinalIgnoreCase))
        {
            if (sensorReader is null)
            {
                return new AdminPipeResponse(
                    Ok: false,
                    Allowed: true,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    Error: "Sensor provider is not configured in admin helper.");
            }

            try
            {
                var snapshot = await sensorReader(ct).ConfigureAwait(false);
                return new AdminPipeResponse(
                    Ok: snapshot is not null,
                    Allowed: true,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: 0,
                    Sensors: snapshot);
            }
            catch (Exception ex)
            {
                return new AdminPipeResponse(
                    Ok: false,
                    Allowed: true,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: -1,
                    Error: $"Failed to read sensors: {ex.Message}");
            }
        }

        if (string.Equals(request.Op, AdminPipeFraming.OpReadDrives, StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var drives = await Areas.DriveReader.ReadWmiAsync(_wmi ??= wmiSource ?? new DataSources.SystemWmiSource(log), ct).ConfigureAwait(false) ?? [];
                return new AdminPipeResponse(
                    Ok: true,
                    Allowed: true,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: 0,
                    Drives: drives);
            }
            catch (Exception ex)
            {
                return new AdminPipeResponse(
                    Ok: false,
                    Allowed: true,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: -1,
                    Error: $"Failed to read drives: {ex.Message}");
            }
        }

        if (string.Equals(request.Op, AdminPipeFraming.OpDeviceEncryptionSupport, StringComparison.OrdinalIgnoreCase))
        {
            var support = await Task.Run(() => (deviceEncryption ?? Security.WindowsDeviceEncryptionProbe.Instance).Read(), ct).ConfigureAwait(false);
            return new AdminPipeResponse(
                Ok: support is not null,
                Allowed: true,
                Elevated: Environment.IsPrivilegedProcess,
                HelperPid: Environment.ProcessId,
                ExitCode: support is null ? -1 : 0,
                Error: support is null ? "Windows didn't say whether this PC supports Device encryption." : null,
                DeviceEncryption: support);
        }

        if (string.Equals(request.Op, AdminPipeFraming.OpAgentEnrollment, StringComparison.OrdinalIgnoreCase))
        {
            return new AdminPipeResponse(
                Ok: true,
                Allowed: true,
                Elevated: Environment.IsPrivilegedProcess,
                HelperPid: Environment.ProcessId,
                ExitCode: 0,
                Enrollment: AboutMachineFacts.ReadEnrollmentFile(options.EnrollmentConfigPath ?? AgentLayout.ConfigPath()));
        }

        if (string.Equals(request.Op, AdminPipeFraming.OpUpdateRpcdStatus, StringComparison.OrdinalIgnoreCase))
        {
            var snapshot = options.ReadUpdate?.Invoke(request.RequestId);
            return new AdminPipeResponse(
                Ok: true,
                Allowed: true,
                Elevated: Environment.IsPrivilegedProcess,
                HelperPid: Environment.ProcessId,
                ExitCode: 0,
                UpdateStatus: snapshot);
        }

        if (string.Equals(request.Op, AdminPipeFraming.OpAwakeAcquire, StringComparison.OrdinalIgnoreCase))
        {
            if (options.AwakeCoordinator is null || request.AwakeLease is null)
                return new AdminPipeResponse(Ok: false, Allowed: true, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId, ExitCode: -1, Error: "Keep-awake coordinator is not available.");
            var lease = request.AwakeLease.OwnerPid is > 0 ? request.AwakeLease : request.AwakeLease with { OwnerPid = options.ExpectedClientPid };
            var snap = options.AwakeCoordinator.Acquire(lease);
            return new AdminPipeResponse(Ok: true, Allowed: true, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId, ExitCode: 0, KeepAwake: snap);
        }

        if (string.Equals(request.Op, AdminPipeFraming.OpAwakeRelease, StringComparison.OrdinalIgnoreCase))
        {
            if (options.AwakeCoordinator is null)
                return new AdminPipeResponse(Ok: false, Allowed: true, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId, ExitCode: -1, Error: "Keep-awake coordinator is not available.");
            var snap = string.IsNullOrWhiteSpace(request.AwakeWorkId)
                ? options.AwakeCoordinator.Snapshot()
                : options.AwakeCoordinator.Release(request.AwakeWorkId);
            return new AdminPipeResponse(Ok: true, Allowed: true, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId, ExitCode: 0, KeepAwake: snap);
        }

        if (string.Equals(request.Op, AdminPipeFraming.OpAwakeStatus, StringComparison.OrdinalIgnoreCase))
        {
            if (options.AwakeCoordinator is null)
                return new AdminPipeResponse(Ok: false, Allowed: true, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId, ExitCode: -1, Error: "Keep-awake coordinator is not available.");
            var snap = options.AwakeCoordinator.Evaluate();
            return new AdminPipeResponse(Ok: true, Allowed: true, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId, ExitCode: 0, KeepAwake: snap);
        }

        if (string.Equals(request.Op, AdminPipeFraming.OpUpdateRpcd, StringComparison.OrdinalIgnoreCase))
        {
            if (options.StartUpdate is null)
            {
                return new AdminPipeResponse(
                    Ok: false,
                    Allowed: false,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: -1,
                    Error: "This agent cannot install RPCD updates.");
            }

            var updateRequest = new RpcdUpdateRequest(
                request.Channel,
                request.Version,
                request.Approved == true,
                request.ApprovedBy,
                request.BusyReason);
            try
            {
                var snapshot = await options.StartUpdate(updateRequest, request.Arguments, ct).ConfigureAwait(false);
                var accepted = snapshot.Stage is RpcdUpdateStages.Checking or RpcdUpdateStages.Downloading
                    or RpcdUpdateStages.Verifying or RpcdUpdateStages.Installing or RpcdUpdateStages.Relaunching
                    or RpcdUpdateStages.Succeeded or RpcdUpdateStages.AlreadyUpToDate;
                return new AdminPipeResponse(
                    Ok: accepted,
                    Allowed: true,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: accepted ? 0 : 1,
                    Error: snapshot.Error,
                    UpdateStatus: snapshot);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                return new AdminPipeResponse(
                    Ok: false,
                    Allowed: true,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: -1,
                    Error: ex.Message);
            }
        }

        if (string.Equals(request.Op, AdminPipeFraming.OpSelfUpdate, StringComparison.OrdinalIgnoreCase))
        {
            if (selfUpdater is null)
            {
                return new AdminPipeResponse(
                    Ok: false,
                    Allowed: false,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: -1,
                    Error: "Self-update is not supported by this elevated helper.");
            }

            var channel = string.Equals(request.Channel, "prerelease", StringComparison.OrdinalIgnoreCase)
                ? AppUpdateChannel.Prerelease
                : AppUpdateChannel.Stable;
            try
            {
                var result = await selfUpdater(channel, request.Arguments, ct).ConfigureAwait(false);
                return new AdminPipeResponse(
                    Ok: result.Ok,
                    Allowed: true,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: result.Ok ? 0 : 1,
                    Error: result.Error,
                    UpdateResult: result);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                return new AdminPipeResponse(
                    Ok: false,
                    Allowed: true,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: -1,
                    Error: $"Self-update failed: {ex.Message}");
            }
        }

        if (string.Equals(request.Op, AdminPipeFraming.OpSecurityAudit, StringComparison.OrdinalIgnoreCase))
            return await RunSecurityAuditAsync(request, ct).ConfigureAwait(false);

        if (string.Equals(request.Op, AdminPipeFraming.OpModuleHost, StringComparison.OrdinalIgnoreCase))
            return await Task.Run(() => StartModuleHost(request), ct).ConfigureAwait(false);
        if (string.Equals(request.Op, AdminPipeFraming.OpSystemSetting, StringComparison.OrdinalIgnoreCase))
            return await Task.Run(() => HandleSystemSetting(request), ct).ConfigureAwait(false);
        if (request.Op is AdminPipeFraming.OpRemoveAppx or AdminPipeFraming.OpRunUninstaller or AdminPipeFraming.OpSetScheduledTask)
            return await HandleAppRemovalAsync(request, ct).ConfigureAwait(false);

        if (request.Op is AdminPipeFraming.OpJournalList or AdminPipeFraming.OpJournalRemove or AdminPipeFraming.OpJournalAdd)
            return await Task.Run(() => HandleJournal(request), ct).ConfigureAwait(false);

        if (string.Equals(request.Op, AdminPipeFraming.OpMachineTweak, StringComparison.OrdinalIgnoreCase))
            return await Task.Run(() => HandleMachineTweakAsync(request, ct), ct).ConfigureAwait(false);

        if (string.Equals(request.Op, AdminPipeFraming.OpPowerSetting, StringComparison.OrdinalIgnoreCase))
            return await Task.Run(() => HandlePowerSetting(request), ct).ConfigureAwait(false);

        if (string.Equals(request.Op, AdminPipeFraming.OpAgentScript, StringComparison.OrdinalIgnoreCase))
            return await HandleAgentScriptAsync(request, ct).ConfigureAwait(false);

        if (request.Op is AdminPipeFraming.OpStateRead or AdminPipeFraming.OpStateWrite)
            return await Task.Run(() => HandleStateFile(request), ct).ConfigureAwait(false);

        if (string.Equals(request.Op, AdminPipeFraming.OpWmiQuery, StringComparison.OrdinalIgnoreCase))
            return await HandleWmiQueryAsync(request, ct).ConfigureAwait(false);

        if (string.Equals(request.Op, AdminPipeFraming.OpPrepareMachine, StringComparison.OrdinalIgnoreCase))
            return await Task.Run(PrepareMachine, ct).ConfigureAwait(false);

        if (request.Op is AdminPipeFraming.OpBiosSuspendBitLocker)
            return await HandleBiosOperationAsync(request, ct).ConfigureAwait(false);

        if (request.Op is AdminPipeFraming.OpBiosRunInstaller or AdminPipeFraming.OpBiosInstallWua)
            return biosOperations is null
                ? await HandleBiosOperationAsync(request, ct).ConfigureAwait(false)
                : await StartBiosJobAsync(request, ct).ConfigureAwait(false);

        if (request.Op is AdminPipeFraming.OpBiosJobStatus)
            return BiosJobStatus(request.RequestId);

        return new AdminPipeResponse(
            Ok: false,
            Allowed: false,
            Elevated: Environment.IsPrivilegedProcess,
            HelperPid: Environment.ProcessId,
            ExitCode: -1,
            Error: $"Unknown operation '{request.Op}'.");
    }

    private sealed class CommandJob(string id, CancellationTokenSource cts)
    {
        private readonly Lock _linesLock = new();
        private List<string> _lines = [];
        public string Id { get; } = id;
        public CancellationTokenSource Cts { get; } = cts;
        public Task<AdminPipeResponse> Work { get; set; } = null!;

        public void AppendLine(string line)
        {
            lock (_linesLock) _lines.Add(line);
        }

        public IReadOnlyList<string>? DrainLines()
        {
            lock (_linesLock)
            {
                if (_lines.Count == 0) return null;
                var drained = _lines;
                _lines = [];
                return drained;
            }
        }
    }

    private readonly Dictionary<string, CommandJob> _commandJobs = new(StringComparer.Ordinal);
    private readonly Lock _commandJobsLock = new();

    /// <summary>A streaming command that finishes this quickly answers directly without polling.</summary>
    public static TimeSpan CommandJobDirectAnswer { get; set; } = TimeSpan.FromMilliseconds(200);

    private async Task<AdminPipeResponse> StartCommandJobAsync(
        string resolvedTool,
        IReadOnlyList<string> args,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var jobCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var job = new CommandJob(Guid.NewGuid().ToString("N"), jobCts);
        job.Work = Task.Run(() => RunCommandCoreAsync(resolvedTool, args, timeout, jobCts.Token, job.AppendLine), CancellationToken.None);
        lock (_commandJobsLock) _commandJobs[job.Id] = job;

        try { await job.Work.WaitAsync(CommandJobDirectAnswer, ct).ConfigureAwait(false); }
        catch (TimeoutException) { }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch { }

        var status = CommandJobStatus(job.Id);
        return status.CommandJobRunning ? status : status with { CommandJobId = null };
    }

    private AdminPipeResponse CommandJobStatus(string? jobId)
    {
        CommandJob? job;
        lock (_commandJobsLock)
            _commandJobs.TryGetValue(jobId ?? "", out job);
        if (job is null)
            return new AdminPipeResponse(false, false, Environment.IsPrivilegedProcess, Environment.ProcessId, -1,
                Error: "The Agent has no command job with that id (it may have restarted).");

        var lines = job.DrainLines();
        if (!job.Work.IsCompleted)
            return new AdminPipeResponse(true, true, Environment.IsPrivilegedProcess, Environment.ProcessId, 0,
                CommandJobId: job.Id, CommandJobRunning: true, OutputLines: lines);

        lock (_commandJobsLock) _commandJobs.Remove(job.Id);
        try { job.Cts.Dispose(); } catch { }
        if (!job.Work.IsCompletedSuccessfully)
            return new AdminPipeResponse(false, true, Environment.IsPrivilegedProcess, Environment.ProcessId, -1,
                Error: "The Agent stopped before the command finished.", CommandJobId: job.Id, OutputLines: lines);
        return job.Work.Result with { CommandJobId = job.Id, CommandJobRunning = false, OutputLines = lines };
    }

    private AdminPipeResponse CancelCommandJob(string? jobId)
    {
        CommandJob? job;
        lock (_commandJobsLock)
            _commandJobs.TryGetValue(jobId ?? "", out job);
        if (job is not null)
        {
            try { job.Cts.Cancel(); } catch { }
        }
        return new AdminPipeResponse(true, true, Environment.IsPrivilegedProcess, Environment.ProcessId, 0);
    }

    private async Task<AdminPipeResponse> RunCommandCoreAsync(
        string resolvedTool,
        IReadOnlyList<string> args,
        TimeSpan timeout,
        CancellationToken ct,
        Action<string>? outputLine)
    {
        try
        {
            var pr = outputLine is not null
                ? await _launcher.RunAsync(resolvedTool, args, timeout, ct, outputLine).ConfigureAwait(false)
                : await _launcher.RunAsync(resolvedTool, args, timeout, ct).ConfigureAwait(false);
            return new AdminPipeResponse(
                Ok: !pr.TimedOut,
                Allowed: true,
                Elevated: Environment.IsPrivilegedProcess,
                HelperPid: Environment.ProcessId,
                ExitCode: pr.ExitCode,
                StdOut: pr.StdOut,
                StdErr: pr.StdErr,
                TimedOut: pr.TimedOut,
                Error: pr.TimedOut ? "Command timed out." : null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return new AdminPipeResponse(
                Ok: false,
                Allowed: true,
                Elevated: Environment.IsPrivilegedProcess,
                HelperPid: Environment.ProcessId,
                ExitCode: -1,
                Cancelled: true,
                Error: "Command cancelled.");
        }
        catch (Exception ex)
        {
            return new AdminPipeResponse(
                Ok: false,
                Allowed: true,
                Elevated: Environment.IsPrivilegedProcess,
                HelperPid: Environment.ProcessId,
                ExitCode: -1,
                Error: LaunchError(resolvedTool, ex));
        }
    }

    /// <summary>
    /// The reason a command could not start, with the Windows error number: "The request is not supported" alone (VH1, Nov 28) did not
    /// say which call refused it.
    /// </summary>
    internal static string LaunchError(string tool, Exception ex) =>
        ex is System.ComponentModel.Win32Exception w
            ? $"{ex.Message} (Windows error {w.NativeErrorCode} starting {tool})"
            : ex.Message;

    private sealed record BiosJob(string Id, string Key, Task<AdminPipeResponse> Work);

    private readonly Dictionary<string, BiosJob> _biosJobs = new(StringComparer.Ordinal);
    private readonly Lock _biosJobsLock = new();

    /// <summary>
    /// Runs a BIOS install or firmware update in the background and answers at once with its job id. A request for the same package
    /// (or the same Windows Update) while one runs joins that job, so a retry never starts a second flash of the same firmware.
    /// </summary>
    /// <summary>A BIOS request that ends this quickly (a refusal, a bad path) is answered directly instead of as a job.</summary>
    public static TimeSpan BiosJobDirectAnswer { get; set; } = TimeSpan.FromSeconds(3);

    private async Task<AdminPipeResponse> StartBiosJobAsync(AdminPipeRequest request, CancellationToken ct)
    {
        var key = request.Op == AdminPipeFraming.OpBiosInstallWua
            ? "wua:" + (request.BiosWuaUpdateId ?? "").Trim().ToLowerInvariant()
            : $"install:{request.BiosInstall?.InstallMode}:{request.BiosInstall?.ExpectedSha256?.ToLowerInvariant()}:{request.BiosInstall?.PackagePath}";
        BiosJob job;
        lock (_biosJobsLock)
        {
            job = _biosJobs.Values.FirstOrDefault(j => j.Key == key && !j.Work.IsCompleted)!;
            if (job is null)
            {
                // The service's lifetime token, not the request's: a flash that has started must not be stopped by the app going away.
                job = new BiosJob(Guid.NewGuid().ToString("N"), key, Task.Run(() => HandleBiosOperationAsync(request, ct), CancellationToken.None));
                _biosJobs[job.Id] = job;
            }
            else
            {
                log.Info($"[admin-pipe-server] '{request.Op}' for the same firmware is already running; joining job {job.Id}.");
            }
        }
        try { await job.Work.WaitAsync(BiosJobDirectAnswer, ct).ConfigureAwait(false); }
        catch (TimeoutException) { }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch { } // A faulted job is answered by BiosJobStatus.
        var status = BiosJobStatus(job.Id);
        return status.BiosJobRunning ? status : status with { BiosJobId = null };
    }

    private AdminPipeResponse BiosJobStatus(string? jobId)
    {
        BiosJob? job;
        lock (_biosJobsLock)
            _biosJobs.TryGetValue(jobId ?? "", out job);
        if (job is null)
            return new AdminPipeResponse(false, false, Environment.IsPrivilegedProcess, Environment.ProcessId, -1,
                Error: "The Agent has no BIOS job with that id (it may have restarted).");
        if (!job.Work.IsCompleted)
            return new AdminPipeResponse(true, true, Environment.IsPrivilegedProcess, Environment.ProcessId, 0,
                BiosJobId: job.Id, BiosJobRunning: true);

        lock (_biosJobsLock)
            _biosJobs.Remove(job.Id);
        if (!job.Work.IsCompletedSuccessfully)
            return new AdminPipeResponse(false, true, Environment.IsPrivilegedProcess, Environment.ProcessId, -1,
                Error: "The Agent stopped before the BIOS job finished.", BiosJobId: job.Id);
        return job.Work.Result with { BiosJobId = job.Id, BiosJobRunning = false };
    }

    private async Task<AdminPipeResponse> HandleBiosOperationAsync(AdminPipeRequest request, CancellationToken ct)
    {
        if (biosOperations is null)
        {
            return new AdminPipeResponse(
                Ok: false,
                Allowed: false,
                Elevated: Environment.IsPrivilegedProcess,
                HelperPid: Environment.ProcessId,
                ExitCode: -1,
                Error: "BIOS operations are not supported by this elevated helper.");
        }

        try
        {
            switch (request.Op)
            {
                case AdminPipeFraming.OpBiosSuspendBitLocker:
                {
                    var res = await biosOperations.SuspendBitLockerAsync(request.BiosSystemDrive ?? "", ct).ConfigureAwait(false);
                    return new AdminPipeResponse(
                        Ok: res.Suspended,
                        Allowed: res.Allowed,
                        Elevated: Environment.IsPrivilegedProcess,
                        HelperPid: Environment.ProcessId,
                        ExitCode: res.ExitCode,
                        Error: res.Error,
                        BiosBitLocker: res);
                }

                case AdminPipeFraming.OpBiosRunInstaller:
                {
                    if (request.BiosInstall is null)
                    {
                        var missing = new BiosAgentInstallResult(false, false, -1, false, null, "No BIOS install request was provided.");
                        return new AdminPipeResponse(
                            Ok: false,
                            Allowed: false,
                            Elevated: Environment.IsPrivilegedProcess,
                            HelperPid: Environment.ProcessId,
                            ExitCode: -1,
                            Error: missing.Error,
                            BiosInstallResult: missing);
                    }

                    var res = await biosOperations.RunBiosInstallerAsync(request.BiosInstall, ct).ConfigureAwait(false);
                    return new AdminPipeResponse(
                        Ok: res.Executed && !res.TimedOut && res.ExitCode == 0,
                        Allowed: res.Allowed,
                        Elevated: Environment.IsPrivilegedProcess,
                        HelperPid: Environment.ProcessId,
                        ExitCode: res.ExitCode,
                        TimedOut: res.TimedOut,
                        Error: res.Error,
                        BiosInstallResult: res);
                }

                case AdminPipeFraming.OpBiosInstallWua:
                {
                    var rawId = request.BiosWuaUpdateId;
                    if (string.IsNullOrEmpty(rawId)
                        || rawId.Length != 36
                        || !Guid.TryParseExact(rawId, "D", out var updateId)
                        || updateId == Guid.Empty)
                    {
                        var invalid = new BiosWuaInstallOutcome(false, -1, false, "A valid non-empty Windows Update ID is required.");
                        return new AdminPipeResponse(
                            Ok: false,
                            Allowed: false,
                            Elevated: Environment.IsPrivilegedProcess,
                            HelperPid: Environment.ProcessId,
                            ExitCode: -1,
                            Error: invalid.Message,
                            BiosWuaOutcome: invalid);
                    }

                    var timeout = TimeSpan.FromMilliseconds(Math.Clamp(request.TimeoutMs <= 0 ? 600_000 : request.TimeoutMs, 1_000, 1_800_000));
                    var res = await biosOperations.InstallWindowsUpdateAsync(updateId, timeout, ct).ConfigureAwait(false);
                    return new AdminPipeResponse(
                        Ok: res.Succeeded,
                        Allowed: true,
                        Elevated: Environment.IsPrivilegedProcess,
                        HelperPid: Environment.ProcessId,
                        ExitCode: res.ResultCode,
                        Error: res.Succeeded ? null : res.Message,
                        BiosWuaOutcome: res);
                }

                default:
                    return new AdminPipeResponse(
                        Ok: false,
                        Allowed: false,
                        Elevated: Environment.IsPrivilegedProcess,
                        HelperPid: Environment.ProcessId,
                        ExitCode: -1,
                        Error: $"Unknown BIOS operation '{request.Op}'.");
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            log?.Warn($"[admin-pipe-server] BIOS operation '{request.Op}' failed: {ex.Message}");
            return request.Op switch
            {
                AdminPipeFraming.OpBiosSuspendBitLocker => new AdminPipeResponse(
                    Ok: false,
                    Allowed: true,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: -1,
                    Error: ex.Message,
                    BiosBitLocker: new BiosAgentBitLockerResult(false, true, -1, ex.Message)),
                AdminPipeFraming.OpBiosRunInstaller => new AdminPipeResponse(
                    Ok: false,
                    Allowed: true,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: -1,
                    Error: ex.Message,
                    BiosInstallResult: new BiosAgentInstallResult(false, true, -1, false, null, ex.Message)),
                AdminPipeFraming.OpBiosInstallWua => new AdminPipeResponse(
                    Ok: false,
                    Allowed: true,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: AgentWindowsUpdate.FailedCode,
                    Error: ex.Message,
                    BiosWuaOutcome: new BiosWuaInstallOutcome(false, AgentWindowsUpdate.FailedCode, false, ex.Message)),
                _ => new AdminPipeResponse(
                    Ok: false,
                    Allowed: true,
                    Elevated: Environment.IsPrivilegedProcess,
                    HelperPid: Environment.ProcessId,
                    ExitCode: -1,
                    Error: ex.Message),
            };
        }
    }

    private AdminPipeResponse PrepareMachine()
    {
        if (machineSetup is null)
            return new(Ok: false, Allowed: false, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId,
                Error: "Machine setup is not supported by this elevated helper.");
        var setup = machineSetup.Prepare();
        log.Info($"[admin-pipe-server] Machine setup: state folder secured={setup.StateFolderSecured}, event source={setup.EventSourceReady}.");
        return new(Ok: setup.Done, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId, ExitCode: setup.Done ? 0 : -1, Setup: setup);
    }

    /// <summary>
    /// Starts a module host for a module that ships with the app and needs administrator (<see cref="AgentModuleHost"/>), on a pipe of
    /// its own with the same protection as this one: only the verified app may open it, once. The response names the pipe; the relay runs
    /// until the app or the host ends it, or this session ends.
    /// </summary>
    private AdminPipeResponse StartModuleHost(AdminPipeRequest request)
    {
        AdminPipeResponse Answer(bool ok, string? error = null, bool allowed = true, string? pipe = null) => new(
            Ok: ok, Allowed: allowed, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId, ExitCode: ok ? 0 : -1,
            Error: error, ModulePipe: pipe);

        if (moduleHost is null) return Answer(false, "Running modules is not supported by this elevated helper.", allowed: false);
        var module = request.Module ?? "";
        var shared = module == AgentModuleHost.Shared;
        if (!shared && !moduleHost.IsAllowed(module)) return Answer(false, AgentModuleHost.NotAllowed);

        var pipeName = $"{options.PipeName}-module-{Guid.NewGuid():N}";
        NamedPipeServerStream stream;
        IModuleHostConnection host;
        try
        {
            stream = CreateSecuredServerStream(options with { PipeName = pipeName });
        }
        catch (Exception ex)
        {
            log.Warn($"[admin-pipe-server] Module pipe not created: {ex.Message}");
            return Answer(false, $"The Agent couldn't open a pipe for the module host: {ex.Message}");
        }
        try
        {
            host = moduleHost.Start(module);
        }
        catch (Exception ex)
        {
            stream.Dispose();
            log.Warn($"[admin-pipe-server] Module host not started for '{module}': {ex.Message}");
            return Answer(false, $"The Agent couldn't start the module host: {ex.Message}");
        }

        var lifetime = _moduleHosts.Token;
        _ = Task.Run(async () =>
        {
            try
            {
                using (var connect = CancellationTokenSource.CreateLinkedTokenSource(lifetime))
                {
                    connect.CancelAfter(options.ConnectTimeout);
                    await stream.WaitForConnectionAsync(connect.Token).ConfigureAwait(false);
                }
                var (verified, reason) = VerifyConnectedClient(stream, options);
                if (!verified)
                {
                    log.Warn($"[admin-pipe-server] Rejected module pipe client: {reason}");
                    return;
                }
                log.Info($"[admin-pipe-server] Module host started for '{(shared ? "shared" : Path.GetFileName(module))}'.");
                await moduleHost.RelayAsync(stream, host, shared, lifetime).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException)
            {
                log.Info($"[admin-pipe-server] Module host ended: {ex.Message}");
            }
            finally
            {
                try { host.Dispose(); } catch { }
                try { stream.Dispose(); } catch { }
            }
        }, lifetime);
        return Answer(true, pipe: pipeName);
    }

    /// <summary>
    /// The undo journal for an app that isn't elevated: it reads the records, adds the changes it makes and takes off the ones it
    /// undid. Only the verified app can connect, and an undo runs in the app, which reaches administrator rights only through this
    /// pipe's own checked requests (allowlisted commands and values), so a record adds nothing the app couldn't already ask for.
    /// </summary>
    private AdminPipeResponse HandleJournal(AdminPipeRequest request)
    {
        AdminPipeResponse Answer(bool ok, string? error = null, bool allowed = true, IReadOnlyList<ChangeRecord>? changes = null) => new(
            Ok: ok, Allowed: allowed, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId, ExitCode: ok ? 0 : -1,
            Error: error, Changes: changes);

        if (changeJournal is null) return Answer(false, "The undo journal is not supported by this elevated helper.", allowed: false);
        try
        {
            // Opened for each request: the app or another Agent may have changed the file since the last one.
            var journal = changeJournal();
            if (request.Op == AdminPipeFraming.OpJournalList) return Answer(true, changes: journal.All);
            if (request.Op == AdminPipeFraming.OpJournalAdd)
            {
                if (ProtectedStateFiles.InvalidChange(request.Change) is { } bad) return Answer(false, bad);
                journal.Add(request.Change!);
                log.Info($"[admin-pipe-server] Recorded {request.Change!.Kind} '{request.Change.Target}' in the undo journal.");
                return Answer(true);
            }
            if (request.ChangeId is not { } id || id == Guid.Empty) return Answer(false, "Which change to remove wasn't given.");
            if (journal.All.All(c => c.Id != id)) return Answer(true); // already gone
            journal.Remove(id);
            log.Info($"[admin-pipe-server] Undone change {id} taken off the undo journal.");
            return Answer(true);
        }
        catch (Exception ex)
        {
            log.Warn($"[admin-pipe-server] {request.Op} failed: {ex.Message}");
            return Answer(false, ex.Message);
        }
    }

    /// <summary>The installed app's folder (the Agent's own): where the sign-in tasks run the Agent launcher from.</summary>
    private string AppFolder => appFolder ?? AppContext.BaseDirectory;

    private async Task<AdminPipeResponse> HandleAgentScriptAsync(AdminPipeRequest request, CancellationToken ct)
    {
        AdminPipeResponse Refused(string error) => new(
            Ok: false, Allowed: true, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId, ExitCode: -1, Error: error);

        if (request.Script is not { Name.Length: > 0 } script) return Refused("No script was named.");
        var what = $"{script.Name} {string.Join(' ', script.Args ?? [])}";
        if (AgentScripts.Plan(script, AppFolder, out var refusal) is not { } plan)
        {
            log.Warn($"[admin-pipe-server] Agent script '{what}' refused: {refusal}");
            return Refused(refusal ?? "That change isn't allowed.");
        }
        // The script is this app's own code; the screen is a second check that nothing in it downloads or runs other code.
        if (plan.Script is { } screened && AdminCommandAllowlist.FindBlockedPowerShell(screened) is { } blocked)
        {
            log.Warn($"[admin-pipe-server] Agent script '{what}' blocked: contains '{blocked}'.");
            return Refused($"The script contains '{blocked}', which the Agent doesn't run.");
        }
        var timeout = TimeSpan.FromMilliseconds(Math.Clamp(request.TimeoutMs, 1_000, 3_600_000));
        try
        {
            var pr = plan.Native is { } native
                ? await AgentNativeRunner.RunAsync(nativeOps ?? _launcher as IAgentNativeOps ?? WindowsAgentNativeOps.Instance, native, timeout, ct).ConfigureAwait(false)
                : await _launcher.RunAsync(SystemCommandRunner.PowerShell, SystemCommandRunner.PowerShellArgs(plan.Script!), timeout, ct).ConfigureAwait(false);
            log.Info($"[admin-pipe-server] Agent script '{what}' exit={pr.ExitCode} timedOut={pr.TimedOut}.");
            return new AdminPipeResponse(
                Ok: !pr.TimedOut, Allowed: true, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId,
                ExitCode: pr.ExitCode, StdOut: pr.StdOut, StdErr: pr.StdErr, TimedOut: pr.TimedOut,
                Error: pr.TimedOut ? "The change timed out." : null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            log.Warn($"[admin-pipe-server] Agent script '{what}' failed to start: {ex.Message}");
            return Refused((plan.Native is null ? "PowerShell didn't start: " : "The change failed: ") + ex.Message);
        }
    }

    private async Task<AdminPipeResponse> HandleMachineTweakAsync(AdminPipeRequest request, CancellationToken ct)
    {
        AdminPipeResponse Answer(bool ok, string? text = null, string? error = null, bool allowed = true) => new(
            Ok: ok, Allowed: allowed, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId, ExitCode: ok ? 0 : -1,
            StdOut: text ?? "", Error: error);

        if (machineTweaks is null) return Answer(false, error: "Machine-wide changes are not supported by this elevated helper.", allowed: false);
        if (request.Tweak is not { } t) return Answer(false, error: "No change was sent.");
        var what = t.Target ?? t.Name ?? $"{t.Folders?.Count ?? 0} folder(s), {t.Processes?.Count ?? 0} program(s)";
        try
        {
            if (MachineTweakRules.Refusal(t, defenderPaths ?? DefenderPaths.Current(options.AllowedClientSid)) is { } refusal)
            {
                log.Warn($"[admin-pipe-server] {t.Action} '{what}' refused: {refusal}");
                return Answer(false, error: refusal);
            }
            var (ok, text) = await MachineTweakRules.ApplyAsync(machineTweaks, t, ct).ConfigureAwait(false);
            log.Info($"[admin-pipe-server] {t.Action} '{what}' {(ok ? "done" : "not done")}.");
            return ok ? Answer(true, text) : Answer(false, error: text ?? "Windows didn't allow the change.");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            log.Warn($"[admin-pipe-server] {t.Action} '{what}' failed: {ex.Message}");
            return Answer(false, error: ex.Message);
        }
    }

    /// <summary>The workflow and benchmark state for an app that isn't elevated, by fixed file name only, checked before it's saved.</summary>
    private async Task<AdminPipeResponse> HandleWmiQueryAsync(AdminPipeRequest request, CancellationToken ct)
    {
        AdminPipeResponse Answer(bool ok, string? error = null, bool allowed = true, IReadOnlyList<Dictionary<string, JsonElement>>? rows = null) => new(
            Ok: ok, Allowed: allowed, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId, ExitCode: ok ? 0 : -1,
            Error: error, WmiRows: rows);
        var (ns, wql) = (request.WmiNamespace ?? "", request.Wql ?? "");
        if (DataSources.WmiQueryPolicy.Problem(ns, wql) is { } problem) return Answer(false, problem, allowed: false);
        var r = await (_wmi ??= wmiSource ?? new DataSources.SystemWmiSource(log)).QueryAsync(ns, wql, ct).ConfigureAwait(false);
        return r.Success
            ? Answer(true, rows: r.Rows!.Select(x => new Dictionary<string, JsonElement>(x.Values, StringComparer.OrdinalIgnoreCase)).ToList())
            : Answer(false, r.Error);
    }

    private DataSources.IWmiSource? _wmi;

    private AdminPipeResponse HandleStateFile(AdminPipeRequest request)
    {
        AdminPipeResponse Answer(bool ok, string? error = null, bool allowed = true, string? json = null) => new(
            Ok: ok, Allowed: allowed, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId, ExitCode: ok ? 0 : -1,
            Error: error, StateJson: json);

        if (string.IsNullOrEmpty(stateFolder)) return Answer(false, "State files are not supported by this elevated helper.", allowed: false);
        if (!ProtectedStateFiles.IsAgentManaged(request.StateName)) return Answer(false, $"'{request.StateName}' isn't a state file the Agent keeps.", allowed: false);
        var path = Path.Combine(stateFolder, request.StateName!);
        try
        {
            if (request.Op == AdminPipeFraming.OpStateRead)
                return Answer(true, json: File.Exists(path) ? File.ReadAllText(path) : null);

            if (request.StateJson is null)
            {
                if (File.Exists(path)) File.Delete(path);
                return Answer(true);
            }
            if (ProtectedStateFiles.InvalidState(request.StateName!, request.StateJson) is { } bad) return Answer(false, bad);
            // Never creates the folder: it must already be the secured one (only administrators can open it).
            if (!Directory.Exists(stateFolder)) return Answer(false, "The state folder isn't set up yet.");
            var tmp = path + ".tmp";
            File.WriteAllText(tmp, request.StateJson);
            File.Move(tmp, path, overwrite: true);
            return Answer(true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            log.Warn($"[admin-pipe-server] {request.Op} {request.StateName} failed: {ex.Message}");
            return Answer(false, ex.Message);
        }
    }

    private AdminPipeResponse HandlePowerSetting(AdminPipeRequest request)
    {
        AdminPipeResponse Res(bool ok, bool allowed, string? stdout = null, string? error = null) =>
            new(ok, allowed, Environment.IsPrivilegedProcess, Environment.ProcessId, ok ? 0 : 1, stdout ?? "", "", false, error);

        if (request.PowerSetting is not { } ps)
            return Res(false, true, error: "Missing power setting payload.");
        if (!Areas.PowerSettingTarget.TryParse(ps.Target, out var target))
            return Res(false, true, error: "Power setting target is not on the allowlist.");
        if (ps.Value is < 0 or > 100)
            return Res(false, true, error: "Power setting value must be between 0 and 100.");
        if (Areas.WindowsPowerPolicyReader.IsAcMaxProcessorStateEditable(log) == false)
            return Res(false, true, error: "Maximum processor state is locked by Group Policy.");

        var oldVal = Areas.WindowsPowerPolicyReader.ReadAcMaxProcessorStatePercent(target.SchemeGuid, log);
        if (oldVal is null)
            return Res(false, true, error: "Maximum processor state is not present on the requested power scheme.");

        var writeErr = Areas.WindowsPowerPolicyReader.WriteAcMaxProcessorStatePercent(target.SchemeGuid, ps.Value, log);
        if (writeErr != 0)
            return Res(false, true, error: $"PowerWriteACValueIndex failed with error {writeErr}.");

        if (ps.ActivateIfActive && Areas.WindowsPowerPolicyReader.ReadActiveSchemeGuid(log) == target.SchemeGuid)
        {
            var actErr = Areas.WindowsPowerPolicyReader.SetActiveScheme(target.SchemeGuid, log);
            if (actErr != 0)
            {
                Areas.WindowsPowerPolicyReader.WriteAcMaxProcessorStatePercent(target.SchemeGuid, oldVal.Value, log);
                return Res(false, true, error: $"PowerSetActiveScheme failed with error {actErr}.");
            }
        }
        return Res(true, true, stdout: $"Configured maximum processor state on AC set to {ps.Value}%.");
    }

    private AdminPipeResponse HandleSystemSetting(AdminPipeRequest request)
    {
        AdminPipeResponse Answer(bool ok, string? error = null, bool allowed = true) => new(
            Ok: ok, Allowed: allowed, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId, ExitCode: ok ? 0 : -1, Error: error);

        if (adminSettings is null) return Answer(false, "System settings are not supported by this elevated helper.", allowed: false);
        if (request.Setting is not { } s) return Answer(false, "No setting was sent.");
        try
        {
            if (AdminSettingsRules.Refusal(s, adminSettings.IsDriver) is { } refusal)
            {
                log.Warn($"[admin-pipe-server] {s.Action} '{s.Target ?? s.Name}' refused: {refusal}");
                return Answer(false, refusal);
            }
            AdminSettingsRules.Apply(adminSettings, s);
            log.Info($"[admin-pipe-server] {s.Action} '{s.Target ?? s.Name}' done.");
            return Answer(true);
        }
        catch (Exception ex)
        {
            log.Warn($"[admin-pipe-server] {s.Action} '{s.Target ?? s.Name}' failed: {ex.Message}");
            return Answer(false, ex.Message);
        }
    }

    private async Task<AdminPipeResponse> HandleAppRemovalAsync(AdminPipeRequest request, CancellationToken ct)
    {
        var a = request.AppRemoval ?? new AdminPipeAppRemoval();
        AppRemovalAgent.Result r;
        try
        {
            r = request.Op switch
            {
                AdminPipeFraming.OpRemoveAppx => await AppRemovalAgent.RemoveAppxAsync(_launcher,
                    (a.Packages ?? []).Select(p => (p.Name, p.PublisherId)).ToList(), ct).ConfigureAwait(false),
                AdminPipeFraming.OpRunUninstaller => await AppRemovalAgent.RunUninstallerAsync(_launcher,
                    new UninstallCommand(a.Msi, a.Path ?? "", a.Arguments ?? []), ct, options.UninstallerRoots, options.MachineUninstallEntries).ConfigureAwait(false),
                _ => await AppRemovalAgent.SetScheduledTaskAsync(_launcher, a.TaskPath, a.Enabled, ct).ConfigureAwait(false),
            };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            r = new AppRemovalAgent.Result(false, ex.Message, ExitCode: -1);
        }
        log.Info($"[admin-pipe-server] {request.Op}: ok={r.Ok} exit={r.ExitCode}{(r.Left is null ? "" : $" left=[{string.Join(", ", r.Left)}]")}{(r.TaskState is null ? "" : " state=" + r.TaskState)}{(r.Error is null ? "" : " " + r.Error)}");
        return new AdminPipeResponse(
            Ok: r.Ok, Allowed: true, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId, ExitCode: r.ExitCode,
            Error: r.Error, Left: r.Left, TaskState: r.TaskState);
    }

    private async Task<AdminPipeResponse> RunSecurityAuditAsync(AdminPipeRequest request, CancellationToken ct)
    {
        AdminPipeResponse Fail(string error, bool allowed = true, bool cancelled = false) => new(
            Ok: false, Allowed: allowed, Elevated: Environment.IsPrivilegedProcess, HelperPid: Environment.ProcessId, ExitCode: -1,
            Error: error, Cancelled: cancelled);

        if (securityAuditor is null)
            return Fail("The security audit is not supported by this elevated helper.", allowed: false);
        try
        {
            // Finding IDs to re-check; the runner keeps only digit IDs (SecurityAuditModule.RecheckIds).
            var run = await securityAuditor(TimeSpan.FromMilliseconds(Math.Clamp(request.TimeoutMs, 1_000, 3_600_000)), request.Arguments, ct).ConfigureAwait(false);
            return new AdminPipeResponse(
                Ok: !run.Process.TimedOut && run.ReportCsv is not null,
                Allowed: true,
                Elevated: Environment.IsPrivilegedProcess,
                HelperPid: Environment.ProcessId,
                ExitCode: run.Process.ExitCode,
                StdOut: run.Process.StdOut,
                StdErr: run.Process.StdErr,
                TimedOut: run.Process.TimedOut,
                Error: run.Process.TimedOut ? "The audit timed out." : run.ReportCsv is null ? "The audit wrote no report." : null,
                Report: run.ReportCsv);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return Fail("The audit was cancelled.", cancelled: true);
        }
        catch (Exception ex)
        {
            log.Warn($"[admin-pipe-server] Security audit failed: {ex.Message}");
            return Fail($"Security audit failed: {ex.Message}");
        }
    }

    private static NamedPipeServerStream CreateSecuredServerStream(AdminPipeServerOptions options)
    {
        const PipeOptions pipeOpts = PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance;
        if (!OperatingSystem.IsWindows())
        {
            if (Path.IsPathRooted(options.PipeName) && options.UnixSocketMode is not null)
            {
                var folder = Path.GetDirectoryName(options.PipeName)!;
                Directory.CreateDirectory(folder);
                File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                    | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
                // A socket left by an Agent that was killed would make bind fail.
                File.Delete(options.PipeName);
            }
            var unixServer = new NamedPipeServerStream(
                options.PipeName,
                PipeDirection.InOut,
                maxNumberOfServerInstances: 1,
                PipeTransmissionMode.Byte,
                pipeOpts);
            // .NET binds in the constructor with the process umask (0755: no one else could connect).
            if (options.UnixSocketMode is { } mode && Path.IsPathRooted(options.PipeName))
                File.SetUnixFileMode(options.PipeName, mode);
            return unixServer;
        }

        var security = new PipeSecurity();
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var anonymousSid = new SecurityIdentifier(WellKnownSidType.AnonymousSid, null);

        security.AddAccessRule(new PipeAccessRule(adminsSid, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(systemSid, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(anonymousSid, PipeAccessRights.FullControl, AccessControlType.Deny));

        using (var currentIdentity = WindowsIdentity.GetCurrent())
        {
            if (currentIdentity.User is { } currentUserSid)
                security.AddAccessRule(new PipeAccessRule(currentUserSid, PipeAccessRights.FullControl, AccessControlType.Allow));
        }

        if (options.AllowInteractiveUsers)
        {
            var interactiveSid = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
            security.AddAccessRule(new PipeAccessRule(interactiveSid, PipeAccessRights.ReadWrite, AccessControlType.Allow));
        }

        if (!string.IsNullOrWhiteSpace(options.AllowedClientSid))
        {
            try
            {
                var clientSid = new SecurityIdentifier(options.AllowedClientSid);
                security.AddAccessRule(new PipeAccessRule(clientSid, PipeAccessRights.ReadWrite, AccessControlType.Allow));
            }
            catch
            {
                // Ignore malformed SID; client PID + path check still guards access.
            }
        }

        // The sandboxed Store app runs in an AppContainer: it needs its own package SID on the pipe, not just its user's.
        var storePackageSid = TryDerivePackageSid(options.StorePackageFamilyName);
        if (storePackageSid is not null)
            security.AddAccessRule(new PipeAccessRule(storePackageSid, PipeAccessRights.ReadWrite, AccessControlType.Allow));

        var server = NamedPipeServerStreamAcl.Create(
            options.PipeName,
            PipeDirection.InOut,
            maxNumberOfServerInstances: 1,
            PipeTransmissionMode.Byte,
            pipeOpts,
            inBufferSize: 65536,
            outBufferSize: 65536,
            security);

        // An AppContainer runs at low integrity, and an object with no label counts as medium, no write up. Label the pipe low
        // so the sandboxed app can write to it; the DACL above still decides who gets in.
        if (storePackageSid is not null)
            SetLowIntegrityLabel(server.SafePipeHandle);
        return server;
    }

    /// <summary>The AppContainer (package) SID of a package family, or null when there is none or it can't be derived.</summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static SecurityIdentifier? TryDerivePackageSid(string? packageFamilyName)
    {
        if (string.IsNullOrWhiteSpace(packageFamilyName))
            return null;
        IntPtr sid = IntPtr.Zero;
        try
        {
            if (DeriveAppContainerSidFromAppContainerName(packageFamilyName.Trim().ToLowerInvariant(), out sid) != 0 || sid == IntPtr.Zero)
                return null;
            return new SecurityIdentifier(sid);
        }
        catch
        {
            return null;
        }
        finally
        {
            if (sid != IntPtr.Zero)
                FreeSid(sid);
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void SetLowIntegrityLabel(SafePipeHandle handle)
    {
        // S:(ML;;NW;;;LW) = mandatory label: low integrity, no write up.
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW("S:(ML;;NW;;;LW)", 1, out var sd, IntPtr.Zero))
            throw new IOException($"Could not build the pipe's integrity label (Win32 error {Marshal.GetLastWin32Error()}).");
        try
        {
            if (!GetSecurityDescriptorSacl(sd, out _, out var sacl, out _))
                throw new IOException($"Could not read the pipe's integrity label (Win32 error {Marshal.GetLastWin32Error()}).");
            const int SE_KERNEL_OBJECT = 6;
            const uint LABEL_SECURITY_INFORMATION = 0x10;
            var rc = SetSecurityInfo(handle, SE_KERNEL_OBJECT, LABEL_SECURITY_INFORMATION, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, sacl);
            if (rc != 0)
                throw new IOException($"Could not label the pipe for the sandboxed app (Win32 error {rc}).");
        }
        finally
        {
            LocalFree(sd);
        }
    }

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int DeriveAppContainerSidFromAppContainerName(string pszAppContainerName, out IntPtr ppsidAppContainerSid);

    [DllImport("advapi32.dll")]
    private static extern IntPtr FreeSid(IntPtr pSid);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string stringSecurityDescriptor, uint stringSdRevision, out IntPtr securityDescriptor, IntPtr securityDescriptorSize);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetSecurityDescriptorSacl(IntPtr pSecurityDescriptor, out bool lpbSaclPresent, out IntPtr pSacl, out bool lpbSaclDefaulted);

    [DllImport("advapi32.dll")]
    private static extern uint SetSecurityInfo(SafePipeHandle handle, int objectType, uint securityInfo, IntPtr psidOwner, IntPtr psidGroup, IntPtr pDacl, IntPtr pSacl);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    /// <summary>
    /// Whether the connected client's Windows account is a local administrator: an un-elevated admin (UAC split token), an
    /// elevated one, or an admin with UAC off. Fails closed. Must run after a frame was read (impersonation needs that).
    /// </summary>
    private bool IsClientAdministrator(NamedPipeServerStream server)
    {
        if (options.ClientIsAdministrator is { } custom)
            return custom(server);
        if (!OperatingSystem.IsWindows())
            return false;
        try
        {
            return IsWindowsClientAdministrator(server);
        }
        catch (Exception ex)
        {
            log.Warn($"[admin-pipe-server] Could not read the client's account on '{options.PipeName}' ({ex.Message}); treating it as a standard user.");
            return false;
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static bool IsWindowsClientAdministrator(NamedPipeServerStream server)
    {
        var isAdmin = false;
        server.RunAsClient(() =>
        {
            using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
            isAdmin = TokenIsAdministrator(identity);
        });
        return isAdmin;
    }

    private const int TokenGroupsClass = 2;         // TOKEN_INFORMATION_CLASS.TokenGroups
    private const int TokenElevationTypeClass = 18; // TOKEN_INFORMATION_CLASS.TokenElevationType
    private const int TokenLinkedTokenClass = 19;   // TOKEN_INFORMATION_CLASS.TokenLinkedToken
    internal const int TokenElevationTypeDefault = 1;
    internal const int TokenElevationTypeFull = 2;
    internal const int TokenElevationTypeLimited = 3;
    private const uint SE_GROUP_ENABLED = 0x00000004;
    private const uint SE_GROUP_USE_FOR_DENY_ONLY = 0x00000010;

    /// <summary>
    /// Pure UAC split-token administrator evaluation:
    /// - If the current token already has an enabled <c>BUILTIN\Administrators</c> group, the user is an administrator.
    /// - If <paramref name="elevationType"/> is <see cref="TokenElevationTypeLimited"/> (filtered split token), ONLY trust it
    ///   when the linked elevated token (<c>TokenLinkedToken</c>) actually has an enabled <c>BUILTIN\Administrators</c> group.
    ///   Non-admin privileged groups (e.g. Backup Operators, Network Configuration Operators) also receive UAC split tokens!
    /// - Otherwise (including <see cref="TokenElevationTypeFull"/> without Administrators, or failed linked-token lookup), return false.
    /// </summary>
    internal static bool EvaluateTokenIsAdministrator(
        bool currentTokenHasEnabledAdmin,
        int? elevationType,
        bool? linkedTokenHasEnabledAdmin)
    {
        if (currentTokenHasEnabledAdmin)
            return true;
        if (elevationType == TokenElevationTypeLimited)
            return linkedTokenHasEnabledAdmin == true;
        return false;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static bool TokenIsAdministrator(WindowsIdentity identity)
    {
        var safeToken = identity.AccessToken;
        var currentHasAdmin = TokenHasEnabledAdministratorsGroup(safeToken);
        if (currentHasAdmin)
            return true;

        int? elevationType = GetTokenInformation(safeToken, TokenElevationTypeClass, out var elev, sizeof(int), out _)
            ? elev
            : null;

        bool? linkedHasAdmin = null;
        if (elevationType == TokenElevationTypeLimited)
            linkedHasAdmin = TryCheckLinkedTokenHasEnabledAdministratorsGroup(safeToken);

        return EvaluateTokenIsAdministrator(currentHasAdmin, elevationType, linkedHasAdmin);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static bool? TryCheckLinkedTokenHasEnabledAdministratorsGroup(SafeAccessTokenHandle tokenHandle)
    {
        var size = IntPtr.Size;
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetTokenInformationPtr(tokenHandle, TokenLinkedTokenClass, buf, size, out _))
                return null;
            var linkedToken = Marshal.ReadIntPtr(buf);
            if (linkedToken == IntPtr.Zero)
                return null;
            using var linkedSafe = new SafeAccessTokenHandle(linkedToken);
            return TokenHasEnabledAdministratorsGroup(linkedSafe);
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static bool TokenHasEnabledAdministratorsGroup(SafeAccessTokenHandle tokenHandle)
    {
        GetTokenInformationPtr(tokenHandle, TokenGroupsClass, IntPtr.Zero, 0, out var needed);
        if (needed <= 0)
            return false;

        var buf = Marshal.AllocHGlobal(needed);
        try
        {
            if (!GetTokenInformationPtr(tokenHandle, TokenGroupsClass, buf, needed, out _))
                return false;

            var groupCount = Marshal.ReadInt32(buf);
            if (groupCount <= 0)
                return false;

            // TOKEN_GROUPS: DWORD GroupCount; (aligned to IntPtr.Size before SID_AND_ATTRIBUTES[0].Sid)
            var entryOffset = IntPtr.Size;
            var entrySize = Marshal.SizeOf<SID_AND_ATTRIBUTES>();
            for (var i = 0; i < groupCount; i++)
            {
                var entryPtr = IntPtr.Add(buf, entryOffset + i * entrySize);
                var entry = Marshal.PtrToStructure<SID_AND_ATTRIBUTES>(entryPtr);
                if (entry.Sid == IntPtr.Zero)
                    continue;
                if ((entry.Attributes & SE_GROUP_ENABLED) == 0 || (entry.Attributes & SE_GROUP_USE_FOR_DENY_ONLY) != 0)
                    continue;
                if (new SecurityIdentifier(entry.Sid).IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
                    return true;
            }
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SID_AND_ATTRIBUTES
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle tokenHandle, int tokenInformationClass,
        out int tokenInformation, int tokenInformationLength, out int returnLength);

    [DllImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    private static extern bool GetTokenInformationPtr(SafeAccessTokenHandle tokenHandle, int tokenInformationClass,
        IntPtr tokenInformation, int tokenInformationLength, out int returnLength);

    internal const uint NoActiveConsoleSessionId = 0xFFFFFFFF;

    internal static (bool Allowed, string? Reason) VerifyActiveConsoleSession(uint? clientSessionId, uint? activeConsoleSessionId)
    {
        if (clientSessionId is null)
            return (false, "Could not determine the client's Windows session ID.");
        if (activeConsoleSessionId is null || activeConsoleSessionId == NoActiveConsoleSessionId)
            return (false, "No active console user session is currently logged on.");
        if (activeConsoleSessionId == 0)
            return (false, "Active console session is Session 0 (no interactive desktop user).");
        if (clientSessionId != activeConsoleSessionId)
            return (false, $"Client session {clientSessionId} is not the active console session ({activeConsoleSessionId}).");
        return (true, null);
    }

    private static (bool Allowed, string? Reason) VerifyClientActiveConsoleSession(
        NamedPipeServerStream server,
        AdminPipeServerOptions options)
    {
        if (options.SessionIdProvider is { } provider)
        {
            var (clientSessionId, activeConsoleSessionId) = provider(server);
            return VerifyActiveConsoleSession(clientSessionId, activeConsoleSessionId);
        }

        if (!OperatingSystem.IsWindows())
            return (true, null);

        uint? clientSid = GetNamedPipeClientSessionId(server.SafePipeHandle, out var cid) ? cid : null;
        uint? consoleSid = WTSGetActiveConsoleSessionId();
        return VerifyActiveConsoleSession(clientSid, consoleSid);
    }

    private static (bool Allowed, string? Reason) VerifyConnectedClient(
        NamedPipeServerStream server,
        AdminPipeServerOptions options)
    {
        if (options.CustomClientVerifier is { } custom)
            return custom(server);

        if (options.RequireActiveConsoleSession)
        {
            var (sessionAllowed, sessionReason) = VerifyClientActiveConsoleSession(server, options);
            if (!sessionAllowed)
                return (false, sessionReason);
        }

        if (!OperatingSystem.IsWindows())
            return (true, null);

        if (IsRemoteNamedPipeClient(server.SafePipeHandle))
            return (false, "Remote network named-pipe clients are prohibited.");

        var storeFamily = string.IsNullOrWhiteSpace(options.StorePackageFamilyName) ? null : options.StorePackageFamilyName.Trim();
        if (options.ExpectedClientPid is null && string.IsNullOrWhiteSpace(options.ExpectedClientExePath) && storeFamily is null)
            return (true, null);

        if (!GetNamedPipeClientProcessId(server.SafePipeHandle, out var clientPidU32) || clientPidU32 == 0)
            return (false, $"GetNamedPipeClientProcessId failed (Win32 error {Marshal.GetLastWin32Error()}).");

        var clientPid = (int)clientPidU32;
        if (options.ExpectedClientPid is { } expectedPid && clientPid != expectedPid)
            return (false, $"Client PID {clientPid} did not match expected parent PID {expectedPid}.");

        if (!string.IsNullOrWhiteSpace(options.ExpectedClientExePath) || storeFamily is not null)
        {
            var actualExe = TryQueryProcessImagePath(clientPidU32);
            if (string.IsNullOrWhiteSpace(actualExe))
                return (false, $"Could not query executable path for client PID {clientPid}.");

            var actualFull = Path.GetFullPath(actualExe);
            var expectedFull = string.IsNullOrWhiteSpace(options.ExpectedClientExePath) ? null : Path.GetFullPath(options.ExpectedClientExePath);
            var isInstalledHost = expectedFull is not null && string.Equals(actualFull, expectedFull, StringComparison.OrdinalIgnoreCase);
            if (!isInstalledHost)
            {
                if (storeFamily is null)
                    return (false, $"Client executable '{actualFull}' did not match expected '{expectedFull}'.");
                var clientFamily = TryQueryProcessPackageFamilyName(clientPidU32);
                if (!string.Equals(clientFamily, storeFamily, StringComparison.OrdinalIgnoreCase))
                    return (false, $"Client '{actualFull}' (package '{clientFamily ?? "<none>"}') is neither the installed app nor the Store app '{storeFamily}'.");
                if (!StorePackageIdentity.IsStoreHostPath(actualFull, options.StoreAppsRoot, storeFamily))
                    return (false, $"Client '{actualFull}' has the Store app's package identity but isn't its installed Host.");
                // The Store app: its package identity and install folder both check out. Skip the same-package rule below,
                // which is for a packaged helper serving its own package.
                return (true, null);
            }
        }

        var helperPfn = TryQueryProcessPackageFamilyName((uint)Environment.ProcessId);
        if (!string.IsNullOrWhiteSpace(helperPfn))
        {
            var clientPfn = TryQueryProcessPackageFamilyName(clientPidU32);
            if (!string.Equals(helperPfn, clientPfn, StringComparison.OrdinalIgnoreCase))
                return (false, $"Client MSIX package identity '{clientPfn ?? "<none>"}' did not match '{helperPfn}'.");
        }

        return (true, null);
    }

    private static bool IsRemoteNamedPipeClient(SafePipeHandle pipeHandle)
    {
        var sb = new StringBuilder(256);
        return GetNamedPipeClientComputerNameW(pipeHandle, sb, (uint)sb.Capacity);
    }

    private static string? TryQueryProcessPackageFamilyName(uint processId)
    {
        if (!OperatingSystem.IsWindows())
            return null;

        var hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, processId);
        if (hProcess == IntPtr.Zero)
            return null;
        try
        {
            var length = 130u;
            var sb = new StringBuilder((int)length);
            var rc = GetPackageFamilyName(hProcess, ref length, sb);
            return rc == 0 && length > 0 ? sb.ToString() : null;
        }
        catch
        {
            return null;
        }
        finally
        {
            CloseHandle(hProcess);
        }
    }

    public static string? TryQueryProcessImagePath(uint processId)
    {
        if (!OperatingSystem.IsWindows())
            return null;

        var hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, processId);
        if (hProcess == IntPtr.Zero)
            return null;
        try
        {
            var capacity = 1024;
            var sb = new StringBuilder(capacity);
            var size = (uint)capacity;
            if (!QueryFullProcessImageNameW(hProcess, 0, sb, ref size))
                return null;
            return sb.ToString(0, (int)size);
        }
        finally
        {
            CloseHandle(hProcess);
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        try { _server?.Dispose(); } catch { }
        try { _moduleHosts.Cancel(); } catch { }
        try { _moduleHosts.Dispose(); } catch { }
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle Pipe, out uint ClientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientSessionId(SafePipeHandle Pipe, out uint ClientSessionId);

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool GetNamedPipeClientComputerNameW(SafePipeHandle Pipe, StringBuilder ClientComputerName, uint ClientComputerNameLength);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetPackageFamilyName(IntPtr hProcess, ref uint packageFamilyNameLength, StringBuilder packageFamilyName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
