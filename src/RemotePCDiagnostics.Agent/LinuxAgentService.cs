using System.Diagnostics;
using System.Runtime.Versioning;
using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// <c>install</c>, <c>uninstall</c> and <c>status</c> of the real Linux Agent (docs/linux.md): a root systemd service
/// (<see cref="LinuxDesktop.ServiceName"/>) running this Agent from the package's folder, with agent.json in /var/lib/remotepcdiagnostics.
/// </summary>
[SupportedOSPlatform("linux")]
internal static class LinuxAgentService
{
    private const int ExitOk = Program.ExitOk, ExitError = Program.ExitError;

    public static int Install(AgentArgs args)
    {
        if (!Environment.IsPrivilegedProcess)
        {
            Console.Error.WriteLine("Run it as root: sudo " + AgentExe() + " install --server=<relay> --key=<shop key>");
            return ExitError;
        }
        try
        {
            var existing = AgentPaths.TryLoadTrustedConfig(out _, out var untrusted);
            if (untrusted is not null) Console.WriteLine(untrusted);
            var merged = AgentConfig.ForInstall(existing, args);
            if (AgentCredential.Restore(merged, AgentPaths.TryLoadTrustedCredential()))
                Console.WriteLine("Kept this computer's agent token from the earlier install.");
            if (string.IsNullOrWhiteSpace(merged.Key))
            {
                Console.Error.WriteLine("No enrollment key. Use the Linux enroll download from your Remote PC Diagnostics portal, or pass --key=<shop key>.");
                return ExitError;
            }
            AgentPaths.WriteSecuredConfig(merged);

            var agentExe = AgentExe();
            WriteUnit(agentExe);
            Systemctl("daemon-reload");
            Systemctl("enable", LinuxDesktop.ServiceName);
            // restart, not start: a reinstall with a new key must pick it up.
            var (code, output) = Systemctl("restart", LinuxDesktop.ServiceName);
            if (code != 0) throw new InvalidOperationException($"systemctl restart {LinuxDesktop.ServiceName} failed ({code}): {output}");

            Console.WriteLine($"Installed and started '{LinuxDesktop.ServiceName}'.");
            Console.WriteLine($"  Executable: {agentExe}");
            Console.WriteLine($"  Config:     {AgentPaths.ConfigPath()}");
            Console.WriteLine($"  Server:     {merged.Server}");
            Console.WriteLine($"  Machine ID: {merged.MachineId}");
            Console.WriteLine($"  Consent:    {merged.Consent}");
            return ExitOk;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Agent install failed: {ex.Message}");
            return ExitError;
        }
    }

    /// <summary>The app package's name (installer/linux/build-app-deb.sh): the app and this Agent are one package.</summary>
    public const string PackageName = "remotepcdiagnostics";
    internal const string RemoveUnitName = "remotepcdiagnostics-remove";

    /// <summary>
    /// <c>uninstall_rpcd</c> on a Linux PC. The app and the Agent are one package, so removing either removes both: apt removes the package in a
    /// unit of its own (its prerm stops and deletes this service, so this Agent disconnects), or purges it when saved state goes too.
    /// Removing only the app, or only saved state, is refused: nothing can be removed while the other part stays.
    /// </summary>
    internal static RpcdRemoteUninstaller.UninstallExecutionResult RemoteUninstall(RpcdRemoteUninstaller.UninstallTargets targets, Func<string, IReadOnlyList<string>, (int ExitCode, string Output)>? run = null)
    {
        if (RefuseOnLinux(targets) is { } refused)
            return refused;
        run ??= Run;
        var (code, output) = run("systemd-run", RemoveArguments(targets.RemoveSavedState));
        if (code != 0)
            return new RpcdRemoteUninstaller.UninstallExecutionResult(false, Error: $"Couldn't start apt to remove {PackageName} (systemd-run {code}): {output.Trim()}");
        return new RpcdRemoteUninstaller.UninstallExecutionResult(true,
            Detail: targets.RemoveSavedState
                ? RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Uninstall.LinuxPurging")
                : RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Uninstall.LinuxRemoving"),
            AgentWillDisconnect: true);
    }

    /// <summary>Why a target set can't be done on Linux, or null when it can (the Agent goes, with or without the app).</summary>
    internal static RpcdRemoteUninstaller.UninstallExecutionResult? RefuseOnLinux(RpcdRemoteUninstaller.UninstallTargets targets) =>
        targets.RemoveAgent
            ? null
            : new RpcdRemoteUninstaller.UninstallExecutionResult(false, Error:
                RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Uninstall.LinuxOnePackage"));

    internal static IReadOnlyList<string> RemoveArguments(bool purge) =>
    [
        "--unit=" + RemoveUnitName, "--collect", "--quiet", "--setenv=DEBIAN_FRONTEND=noninteractive",
        "apt-get", purge ? "purge" : "remove", "-y", "-o", "DPkg::Lock::Timeout=300", PackageName,
    ];

    private static (int ExitCode, string Output) Run(string file, IReadOnlyList<string> arguments)
    {
        try
        {
            var psi = new ProcessStartInfo(file) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var a in arguments) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEndAsync();
            p.WaitForExit();
            return (p.ExitCode, stdout.Result + stderr.Result);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return (-1, ex.Message);
        }
    }

    public static int Uninstall()
    {
        if (!Environment.IsPrivilegedProcess)
        {
            Console.Error.WriteLine("Run it as root: sudo " + AgentExe() + " uninstall");
            return ExitError;
        }
        try
        {
            foreach (var line in Remove(stopService: true)) Console.WriteLine(line);
            return ExitOk;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Agent uninstall failed: {ex.Message}");
            return ExitError;
        }
    }

    /// <summary>
    /// Stops and removes the service and the enrollment (agent.json, status). The token copy stays, as on Windows, so a reinstall is the same
    /// computer to Admin. <paramref name="stopService"/> is false when this process is the service.
    /// </summary>
    internal static List<string> Remove(bool stopService)
    {
        var lines = new List<string>();
        if (File.Exists(LinuxDesktop.UnitPath))
        {
            Systemctl("disable", LinuxDesktop.ServiceName);
            if (stopService) Systemctl("stop", LinuxDesktop.ServiceName);
            File.Delete(LinuxDesktop.UnitPath);
            Systemctl("daemon-reload");
            lines.Add($"Stopped and removed the service '{LinuxDesktop.ServiceName}'.");
        }
        else lines.Add($"The service '{LinuxDesktop.ServiceName}' is not installed.");
        foreach (var path in new[] { AgentPaths.ConfigPath(), AgentLayout.LastUpdatePath(), AgentPaths.StatusPath(), AgentPaths.HostWatchPath(), AgentPaths.ReadyNoticePath() })
        {
            try
            {
                if (!File.Exists(path)) continue;
                File.Delete(path);
                lines.Add($"Removed '{path}'.");
            }
            catch (Exception ex) { lines.Add($"Couldn't remove '{path}': {ex.Message}"); }
        }
        return lines;
    }

    public static int Status()
    {
        var (_, active) = Systemctl("is-active", LinuxDesktop.ServiceName);
        var config = AgentPaths.TryLoadConfig(out var configError);
        Console.WriteLine($"Service:     {LinuxDesktop.ServiceName} ({(string.IsNullOrWhiteSpace(active) ? "unknown" : active.Trim())})");
        if (config is not null)
        {
            Console.WriteLine($"Config:      {AgentPaths.ConfigPath()}");
            Console.WriteLine($"Server:      {config.Server}");
            Console.WriteLine($"Machine ID:  {config.MachineId}");
            Console.WriteLine($"Consent:     {config.Consent}");
            Console.WriteLine($"Key:         {(string.IsNullOrEmpty(config.Key) ? "(none)" : "configured")}");
        }
        else Console.WriteLine($"Config:      {configError ?? AgentPaths.ConfigPath() + " (not installed)"}");
        return ExitOk;
    }

    private static string AgentExe() => Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, AgentLayout.AgentFileName);

    private static void WriteUnit(string agentExe)
    {
        var temp = LinuxDesktop.UnitPath + ".tmp";
        File.WriteAllText(temp, LinuxDesktop.SystemdUnit(agentExe));
        File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        File.Move(temp, LinuxDesktop.UnitPath, overwrite: true);
    }

    internal static (int Code, string Output) Systemctl(params string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo("systemctl") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(30_000);
            return (p.HasExited ? p.ExitCode : -1, output);
        }
        catch (Exception ex) { return (-1, ex.Message); }
    }
}
