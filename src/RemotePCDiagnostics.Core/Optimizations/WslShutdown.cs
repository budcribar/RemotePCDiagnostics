namespace RemotePCDiagnostics.Core.Optimizations;

/// <summary>
/// #14: "wsl --shutdown" on the live memory page only (never in the unattended workflow: the workflow restarts the PC anyway).
/// Offered when WSL 2's virtual machine (<c>vmmemWSL</c>) holds at least <see cref="MinVmBytes"/> and nothing on the Windows side looks
/// like it's using Linux. Conservative: any WSL console or interop host, distro launcher, Docker / Podman / Rancher Desktop process
/// blocks it (VS Code's WSL connection and Windows Terminal Linux tabs run wsl.exe, so they block it too).
/// Plain <c>vmmem</c> is not WSL on current Windows (it's Claude Desktop's VM, Hyper-V or Windows Sandbox), and wsl --shutdown
/// wouldn't free it, so it's never a reason to offer this. Nothing to undo: Linux starts again the next time it's used.
/// </summary>
public static class WslShutdown
{
    public const long MinVmBytes = 256L << 20;
    public const string VmProcess = "vmmemWSL";

    /// <summary>Exact process names (without .exe) that mean Linux is in use.</summary>
    public static readonly IReadOnlySet<string> BusyProcesses = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "wsl", "wslhost", "bash", "Docker Desktop", "dockerd", "docker", "docker-compose", "podman", "gvproxy", "win-sshproxy",
        "Rancher Desktop", "rdctl", "debian", "kali", "Arch", "fedoraremix", "alpine", "pengwin",
    };

    /// <summary>Process-name prefixes that mean Linux is in use: Docker's helpers and distro launchers (ubuntu2204, openSUSE-Tumbleweed, …).</summary>
    public static readonly IReadOnlyList<string> BusyPrefixes = ["com.docker.", "ubuntu", "openSUSE", "SLES-", "OracleLinux", "AlmaLinux"];

    public static bool IsBusyName(string processName) =>
        BusyProcesses.Contains(processName) || BusyPrefixes.Any(p => processName.StartsWith(p, StringComparison.OrdinalIgnoreCase));

    /// <summary>The Windows-side processes that show Linux is in use (empty = looks idle).</summary>
    public static IReadOnlyList<AppUsage> Busy(MemorySnapshot s) => s.Apps.Where(a => IsBusyName(a.Name)).ToList();

    public static AppUsage? IdleVm(MemorySnapshot s) =>
        s.App(VmProcess) is { MemoryBytes: >= MinVmBytes } vm && Busy(s).Count == 0 ? vm : null;

    public static string Confirm => Localization.CoreText.L("Wsl.ShutdownConfirm");

    public static MemorySuggestion? Suggest(MemorySnapshot s)
    {
        if (IdleVm(s) is not { } vm) return null;
        return new("wsl-shutdown", Localization.CoreText.L("Opt.Wsl.Title"),
            Localization.CoreText.L("Opt.Wsl.Why", MemoryText.Size(vm.MemoryBytes)),
            vm.MemoryBytes, SuggestionRisk.Medium, SuggestionKind.Automated,
            ["Runs \"wsl --shutdown\": closes every running Linux distribution and anything still running inside them (background jobs, servers, Docker containers).",
             Localization.CoreText.L("Opt.Wsl.StepClaude"),
             Localization.CoreText.L("Opt.Wsl.StepUndo")],
            [new(MemoryActionType.ShutdownWsl, "wsl", "Shut down WSL", Confirm)],
            "Developer tools", Localization.CoreText.L("Opt.Wsl.Note"));
    }
}
