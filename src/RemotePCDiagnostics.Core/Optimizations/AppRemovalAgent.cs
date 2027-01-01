using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Core.Optimizations;

/// <summary>
/// The part of app removal that needs administrator rights, run by the Agent (the elevated helper or the agent service) when the app
/// asks over the admin pipe: removing Store packages for every account and their provisioned copies, running an allowlisted
/// program's own uninstaller, and turning allowlisted scheduled tasks off or on. The app never runs as administrator. Every request is
/// checked again here against <see cref="AppRemoval"/> and <see cref="ScheduledTaskAllowlist"/>, and the scripts are built here, so
/// the app only ever names what to remove, never how.
/// </summary>
public static class AppRemovalAgent
{
    public static readonly TimeSpan RemoveTimeout = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan UninstallTimeout = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan TaskTimeout = TimeSpan.FromMinutes(1);
    /// <summary>How long to wait for an Inno Setup uninstaller's file to go after it hands over to its temporary copy.</summary>
    public static TimeSpan UninstallerGoneWait { get; set; } = TimeSpan.FromMinutes(3);

    public sealed record Result(bool Ok, string? Error = null, IReadOnlyList<string>? Left = null, int ExitCode = 0, string? TaskState = null);

    /// <summary>
    /// Removes allowlisted packages for all users (<see cref="AppRemoval.RemoveScript"/>). <see cref="Result.Left"/> is the family names
    /// still installed, or null when the script didn't finish.
    /// </summary>
    public static async Task<Result> RemoveAppxAsync(IProcessLauncher launcher, IReadOnlyList<(string Name, string PublisherId)> requested, CancellationToken ct)
    {
        var apps = new List<RemovableAppx>();
        foreach (var (name, publisher) in requested)
        {
            if (AppRemoval.FindPackage(name, publisher) is not { } app) return new(false, $"{name}_{publisher} isn't a package this app may remove.");
            apps.Add(app);
        }
        if (apps.Count == 0) return new(false, "No packages were named.");
        var r = await launcher.RunAsync(SystemCommandRunner.PowerShell, SystemCommandRunner.PowerShellArgs(AppRemoval.RemoveScript(apps)), RemoveTimeout, ct).ConfigureAwait(false);
        var left = r.TimedOut ? null : AppRemoval.ParseLeft(r.StdOut);
        return new(left is not null, left is null ? (r.TimedOut ? "Removing the packages timed out." : "The removal didn't finish. " + r.StdErr.Trim()) : null, left, r.ExitCode);
    }

    /// <summary>
    /// Takes reinstalled allowlisted packages off Windows' list of removed ones. Removing an app for every account puts it there, installing
    /// it from the Store doesn't take it off, and at the first sign-in after a Windows update Windows removes everything on that list again.
    /// </summary>
    /// <param name="deleteMark">Deletes a package family's key under the list (tests); null uses the registry.</param>
    public static Result KeepReinstalled(IReadOnlyList<(string Name, string PublisherId)> requested, Action<string>? deleteMark = null)
    {
        var apps = new List<RemovableAppx>();
        foreach (var (name, publisher) in requested)
        {
            if (AppRemoval.FindPackage(name, publisher) is not { } app) return new(false, $"{name}_{publisher} isn't a package this app reinstalls.");
            apps.Add(app);
        }
        if (apps.Count == 0) return new(false, "No packages were named.");
        try
        {
            foreach (var app in apps) (deleteMark ?? WindowsRemovedApps.Forget)(app.FamilyName);
            return new(true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or PlatformNotSupportedException)
        {
            return new(false, ex.Message, ExitCode: -1);
        }
    }

    /// <summary>Windows' list of Store apps removed for every account.</summary>
    [Simulation.HardwareAccess]
    private static class WindowsRemovedApps
    {
        private const string DeprovisionedKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Deprovisioned";

        public static void Forget(string familyName)
        {
            if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Only Windows keeps a list of removed Store apps.");
            using var root = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64);
            using var list = root.OpenSubKey(DeprovisionedKey, writable: true);
            list?.DeleteSubKey(familyName, throwOnMissingSubKey: false);
        }
    }

    /// <summary>Runs an uninstaller <see cref="AppRemoval.IsAllowedCommand"/> accepts, and waits for it to finish.</summary>
    /// <param name="machineEntries">The machine's Uninstall entries named by a product code (tests); null reads the registry.</param>
    public static async Task<Result> RunUninstallerAsync(IProcessLauncher launcher, UninstallCommand command, CancellationToken ct, IReadOnlyList<string>? roots = null,
        Func<string, IReadOnlyList<UninstallEntry>>? machineEntries = null)
    {
        if (!AppRemoval.IsAllowedCommand(command, roots)) return new(false, "That uninstaller isn't one this app may run.");
        // A product code alone says nothing about what it removes: it must be an installed program on the removal list.
        if (command.Msi && !IsInstalledRemovableProduct(command.Path, (machineEntries ?? ReadMachineEntries)(command.Path), roots))
            return new(false, "That uninstaller isn't one this app may run.");
        var file = command.Msi ? Path.Combine(Environment.SystemDirectory, "msiexec.exe") : command.Path;
        if (!File.Exists(file)) return new(false, "The uninstaller wasn't found.");
        var r = await launcher.RunAsync(file, command.Arguments, UninstallTimeout, ct).ConfigureAwait(false);
        if (r.TimedOut) return new(false, Localization.CoreText.L("Opt.AppAgent.UninstallerTimedOut"), ExitCode: -1);
        // msiexec: 0 = done, 3010 = done, restart needed, 1605 = not installed any more.
        var ok = r.ExitCode is 0 or 3010 or 1605;
        // Inno Setup uninstallers (unins000.exe) hand over to a temporary copy and exit at once: wait for the uninstaller file to go.
        if (!command.Msi && ok)
        {
            var until = DateTime.UtcNow + UninstallerGoneWait;
            while (File.Exists(file) && DateTime.UtcNow < until) await Task.Delay(1000, ct).ConfigureAwait(false);
        }
        return ok ? new(true, ExitCode: r.ExitCode) : new(false, Localization.CoreText.L("Opt.AppAgent.UninstallerExitCode", r.ExitCode), ExitCode: r.ExitCode);
    }

    /// <summary>
    /// Whether <paramref name="productCode"/> is a Windows Installer program installed for the machine that matches a program on the
    /// removal list, with <see cref="AppRemoval.CommandFor"/> building exactly that msiexec command for it.
    /// </summary>
    internal static bool IsInstalledRemovableProduct(string productCode, IReadOnlyList<UninstallEntry> entries, IReadOnlyList<string>? roots = null) =>
        entries.Any(e => string.Equals(e.KeyName, productCode, StringComparison.OrdinalIgnoreCase)
            && AppRemoval.Programs.Any(app => AppRemoval.CommandFor(app, e, roots) is { Msi: true } c
                && string.Equals(c.Path, productCode, StringComparison.OrdinalIgnoreCase)));

    private const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    /// <summary>The 64-bit and 32-bit machine Uninstall entries for <paramref name="productCode"/> (per-user entries are not the Agent's to remove).</summary>
    private static IReadOnlyList<UninstallEntry> ReadMachineEntries(string productCode)
    {
        var list = new List<UninstallEntry>();
        if (!OperatingSystem.IsWindows() || !AppRemoval.IsProductCode(productCode)) return list;
        foreach (var (label, view) in new[] { ("HKLM64", Microsoft.Win32.RegistryView.Registry64), ("HKLM32", Microsoft.Win32.RegistryView.Registry32) })
        {
            try
            {
                using var root = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, view);
                using var k = root.OpenSubKey(UninstallKey + "\\" + productCode);
                if (k?.GetValue("DisplayName") is not string display) continue;
                list.Add(new UninstallEntry(label, productCode, display, k.GetValue("Publisher") as string, k.GetValue("QuietUninstallString") as string,
                    k.GetValue("UninstallString") as string, k.GetValue("WindowsInstaller") is int wi && wi == 1));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                // Unreadable: treated as not installed, so nothing is removed.
            }
        }
        return list;
    }

    /// <summary>Turns an allowlisted scheduled task off or on; <see cref="Result.TaskState"/> is its state afterwards.</summary>
    public static async Task<Result> SetScheduledTaskAsync(IProcessLauncher launcher, string? path, bool enabled, CancellationToken ct)
    {
        if (!ScheduledTaskAllowlist.IsAllowed(path)) return new(false, $"{path} isn't a scheduled task this app may change.");
        if (OperatingSystem.IsWindows() && launcher is SystemProcessLauncher)
        {
            var (folder, name) = ScheduledTaskAllowlist.Split(path!);
            if (folder is null) return new(false, $"{path} isn't a scheduled task this app may change.");
            try
            {
                var nativeState = await Task.Run(() => OperatingSystem.IsWindows() ? Platform.WindowsTaskScheduler.SetTaskEnabled(folder, name, enabled) : null, CancellationToken.None)
                    .WaitAsync(TaskTimeout, ct).ConfigureAwait(false);
                return new(true, ExitCode: 0, TaskState: nativeState);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (TimeoutException) { return new(false, Localization.CoreText.L("Opt.AppAgent.TaskSchedulerTimedOut"), ExitCode: -1); }
            catch (Exception ex) { return new(false, ex.Message, ExitCode: 1); }
        }
        var r = await launcher.RunAsync(SystemCommandRunner.PowerShell, SystemCommandRunner.PowerShellArgs(ScheduledTaskAllowlist.SetScript(path!, enabled)), TaskTimeout, ct).ConfigureAwait(false);
        var state = r.ExitCode == 0 && !r.TimedOut
            ? r.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).LastOrDefault()
            : null;
        return string.IsNullOrEmpty(state) ? new(false, r.TimedOut ? Localization.CoreText.L("Opt.AppAgent.TaskSchedulerTimedOut") : r.StdErr.Trim(), ExitCode: r.ExitCode)
            : new(true, ExitCode: r.ExitCode, TaskState: state);
    }
}
