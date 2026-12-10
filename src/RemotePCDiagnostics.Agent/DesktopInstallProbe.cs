using System.Diagnostics;
using Microsoft.Win32;
using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// Detects a user-facing Remote PC Diagnostics install: the Setup exe, the Inno uninstall key, or the Store package.
/// The agent's own download cache under ProgramData is not an install. A probe that throws is a failure, not "gone".
/// </summary>
internal static class DesktopInstallProbe
{
    /// <summary>HKLM key with one subkey per installed package full name; each has a <c>PackageRootFolder</c> value.</summary>
    internal const string RepositoryPackagesKey = @"SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";

    private static readonly string[] PackageKeys =
    [
        RepositoryPackagesKey,
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications",
    ];

    public static DesktopInstallObservation Observe()
    {
        if (!OperatingSystem.IsWindows())
            return new DesktopInstallObservation(false, false, false, SetupCheckFailed: true, MsixCheckFailed: true, DesktopProcessRunning: true);

        var setupFailed = false;
        var exe = false;
        try
        {
            var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            foreach (var candidate in AgentRemoval.SetupHostExeCandidates(programFiles, programFilesX86))
            {
                if (File.Exists(candidate))
                {
                    exe = true;
                    break;
                }
            }
        }
        catch
        {
            setupFailed = true;
        }

        var uninstall = false;
        try
        {
            uninstall = UninstallKeyPresent();
        }
        catch
        {
            setupFailed = true;
        }

        var package = false;
        var packageFailed = false;
        try
        {
            package = PackagePresent(out packageFailed);
        }
        catch
        {
            packageFailed = true;
        }

        return new DesktopInstallObservation(
            exe,
            uninstall,
            package,
            setupFailed && !exe && !uninstall,
            packageFailed && !package,
            HostProcessRunning());
    }

    internal static bool HostProcessRunning() => HostProcessRunning(expectedExePath: null);

    internal static bool HostProcessRunning(string? expectedExePath)
    {
        try
        {
            if (OperatingSystem.IsLinux())
                return FindLinuxHostPids(expectedExePath).Count > 0;
            // Not by window: this runs in a service, which cannot see windows on the person's desktop.
            return Process.GetProcessesByName("RemotePCDiagnostics.Host").Length > 0;
        }
        catch
        {
            // If we cannot tell, assume the app is open so we do not remove the agent underneath it.
            return true;
        }
    }

    /// <summary>
    /// True when <paramref name="proc"/> is a Remote PC Diagnostics Host process. On Linux, <see cref="Process.ProcessName"/>
    /// is read from <c>/proc/&lt;pid&gt;/comm</c> and truncated to 15 chars ("RemotePCDiagnos"), so we inspect <c>/proc/&lt;pid&gt;/exe</c>
    /// and <c>/proc/&lt;pid&gt;/cmdline</c> instead.
    /// </summary>
    internal static bool IsHostProcess(Process proc, string? expectedExePath = null)
    {
        if (!OperatingSystem.IsLinux())
            return proc.ProcessName.Contains("RemotePCDiagnostics.Host", StringComparison.OrdinalIgnoreCase);
        return MatchesLinuxHostProc(proc.Id, expectedExePath);
    }

    /// <summary>PIDs of running Linux Host processes. When <paramref name="expectedExePath"/> is set, only processes running that exact path match (never the Simulator).</summary>
    internal static IReadOnlyList<int> FindLinuxHostPids(string? expectedExePath = null, string procRoot = "/proc")
    {
        var pids = new List<int>();
        if (!Directory.Exists(procRoot)) return pids;
        var self = Environment.ProcessId;
        foreach (var dir in Directory.EnumerateDirectories(procRoot))
        {
            if (!int.TryParse(Path.GetFileName(dir), out var pid) || pid == self) continue;
            if (MatchesLinuxHostProc(pid, expectedExePath, procRoot))
                pids.Add(pid);
        }
        return pids;
    }

    internal static bool MatchesLinuxHostProc(int pid, string? expectedExePath = null, string procRoot = "/proc")
    {
        var dir = Path.Combine(procRoot, pid.ToString(System.Globalization.CultureInfo.InvariantCulture));
        string? exe = null;
        try
        {
            var link = File.ResolveLinkTarget(Path.Combine(dir, "exe"), returnFinalTarget: false)?.FullName;
            if (!string.IsNullOrEmpty(link))
                exe = StripDeletedSuffix(link);
        }
        catch { }

        if (exe is not null && MatchesHostPath(exe, expectedExePath))
            return true;

        try
        {
            var raw = File.ReadAllBytes(Path.Combine(dir, "cmdline"));
            var nul = Array.IndexOf(raw, (byte)0);
            var argv0 = System.Text.Encoding.UTF8.GetString(raw, 0, nul >= 0 ? nul : raw.Length).Trim();
            if (argv0.Length > 0 && MatchesHostPath(argv0, expectedExePath))
                return true;
        }
        catch { }

        return false;
    }

    internal static bool MatchesHostPath(string candidatePath, string? expectedExePath)
    {
        var clean = StripDeletedSuffix(candidatePath);
        if (!string.IsNullOrWhiteSpace(expectedExePath))
            return string.Equals(clean, expectedExePath, StringComparison.Ordinal);
        return string.Equals(Path.GetFileName(clean), "RemotePCDiagnostics.Host", StringComparison.Ordinal);
    }

    private static string StripDeletedSuffix(string path) =>
        path.EndsWith(" (deleted)", StringComparison.Ordinal) ? path[..^" (deleted)".Length] : path;

    private static bool UninstallKeyPresent()
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var uninstall = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
            if (uninstall is null) continue;
            foreach (var name in uninstall.GetSubKeyNames())
            {
                if (AgentRemoval.IsDesktopUninstallRegistryKey(name))
                    return true;
            }
        }
        return false;
    }

    private static bool PackagePresent(out bool failed)
    {
        failed = false;
        var found = false;
        var opened = false;
        foreach (var subkey in PackageKeys)
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
                using var key = baseKey.OpenSubKey(subkey);
                // A missing key is not the same as "no packages". Only an opened key can prove the Store app is gone.
                if (key is null) continue;
                opened = true;
                foreach (var name in key.GetSubKeyNames())
                {
                    if (!AgentRemoval.IsDesktopMsixPackage(name)) continue;
                    found = true;
                    break;
                }
            }
            catch
            {
                failed = true;
            }
            if (found) break;
        }
        if (!opened)
            failed = true;
        return found;
    }
}
