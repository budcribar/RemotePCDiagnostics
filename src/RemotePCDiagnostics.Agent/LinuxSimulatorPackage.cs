using System.Diagnostics;
using System.Runtime.Versioning;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// <c>update_rpcd</c> on a Linux Simulator (docs/linux.md). The package is root's (/opt) and every simulated PC's Agent runs as an ordinary
/// user, so the package installs one sudo rule (/etc/sudoers.d/rpcd-simulator): the group <c>rpcd-simulator</c> may run this Agent as root
/// with <see cref="Command"/>, and nothing else.
/// <para>
/// Root trusts nothing the user hands it but the official release. The package must be named like the release's Simulator package, its
/// URL must be the official GitHub release, and its <c>.sha256</c> is fetched again here; the user's file is copied (never followed as a
/// link) into root's own folder before it is checked, and an older version than the installed one is refused. apt then runs in a unit of
/// its own (<c>systemd-run</c>), because the package's postinst restarts every simulated PC's Agent, the one that asked included.
/// apt's exit code is left in <see cref="UpdateFolder"/> for the Agent that asked, or its successor.
/// </para>
/// <para>
/// Several simulated PCs on one computer can be updated at once (update_rpcd by tags fans out to all of them). The step holds
/// <see cref="LockFileName"/> while it works and runs apt in one fixed unit (<see cref="UnitName"/>), so a second request never deletes the
/// first one's package or races it for the dpkg lock: while that unit runs, a request for the same package joins it (every simulated PC
/// shares /opt, so one install updates them all) and reads the same exit code; a request for another package is told to try again.
/// </para>
/// </summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("installs the Simulator's own Linux package from the official release (root's update step)")]
internal static class LinuxSimulatorPackage
{
    public const string Command = "simulator-package-update";
    public const string AppFolder = "/opt/remotepcdiagnostics-simulator";
    public const string UpdateFolder = "/var/lib/remotepcdiagnostics-simulator/update";
    public const string ExitCodeFileName = "exit-code";
    public const string HostAssemblyName = "RemotePCDiagnostics.Host.dll";
    /// <summary>The one transient unit apt runs in: systemd refuses a second one with this name while it runs.</summary>
    public const string UnitName = "rpcd-simulator-update";
    /// <summary>Held (FileShare.None, an flock on Linux) for the whole step, in <see cref="UpdateFolder"/>'s parent so cleaning the folder keeps it.</summary>
    public const string LockFileName = "update.lock";

    public const int ExitOk = 0;
    public const int ExitNotRoot = 10;
    public const int ExitBadRequest = 11;
    public const int ExitNotOfficial = 12;
    public const int ExitOlder = 13;
    public const int ExitNotStarted = 14;
    public const int ExitBusy = 15;

    /// <summary>How long a request waits for another simulated PC's step to let go of the lock (that step fetches a .sha256: up to 2 minutes).</summary>
    internal static readonly TimeSpan LockWait = TimeSpan.FromMinutes(3);

    private const string FileArg = "--file=", InstallerUrlArg = "--installer-url=", Sha256UrlArg = "--sha256-url=";

    /// <summary>What the Agent runs: <c>sudo -n &lt;agent&gt; simulator-package-update --file=… --installer-url=… --sha256-url=…</c>.</summary>
    public static IReadOnlyList<string> RootArguments(string agentPath, string file, string installerUrl, string sha256Url) =>
        ["-n", agentPath, Command, FileArg + file, InstallerUrlArg + installerUrl, Sha256UrlArg + sha256Url];

    internal sealed record Request(string File, string InstallerUrl, string Sha256Url, string PackageName, string Version);

    /// <summary>The request, or why it is refused. Exactly the three switches, each once; the URLs must be the release's own.</summary>
    internal static (Request? Request, int Exit, string? Error) Parse(IReadOnlyList<string> args)
    {
        string? file = null, installerUrl = null, sha256Url = null;
        foreach (var arg in args)
        {
            if (Take(arg, FileArg, ref file) || Take(arg, InstallerUrlArg, ref installerUrl) || Take(arg, Sha256UrlArg, ref sha256Url))
                continue;
            return (null, ExitBadRequest, $"Unknown or repeated switch: {arg}");
        }
        if (string.IsNullOrEmpty(file) || string.IsNullOrEmpty(installerUrl) || string.IsNullOrEmpty(sha256Url))
            return (null, ExitBadRequest, $"Usage: {Command} {FileArg}<package> {InstallerUrlArg}<release url> {Sha256UrlArg}<release url>.sha256");
        if (!Path.IsPathRooted(file))
            return (null, ExitBadRequest, "The package path must be absolute.");
        if (!AppVersionComparer.IsTrustedDownloadUrl(installerUrl) || sha256Url != installerUrl + ".sha256")
            return (null, ExitNotOfficial, "The package doesn't come from the official GitHub release.");
        var name = installerUrl[(installerUrl.LastIndexOf('/') + 1)..];
        if (RpcdGitHubRelease.SimulatorDebVersion(name) is not { } version || Path.GetFileName(file) != name)
            return (null, ExitNotOfficial, $"{name} isn't the release's Simulator package.");
        return (new Request(file, installerUrl, sha256Url, name, version), ExitOk, null);

        static bool Take(string arg, string prefix, ref string? value)
        {
            if (!arg.StartsWith(prefix, StringComparison.Ordinal) || value is not null)
                return false;
            value = arg[prefix.Length..];
            return true;
        }
    }

    /// <summary>False when the package is older than the Simulator installed now (1.3.0 over 1.4.0-ci.2433.1); the same version may reinstall.</summary>
    internal static bool NotOlder(string packageVersion, string? installedVersion)
    {
        var installed = AppVersionComparer.Normalize(installedVersion);
        if (installed is null)
            return true;
        var dash = installed.IndexOf('-');
        var installedCore = dash > 0 ? installed[..dash] : installed;
        return AppVersionComparer.IsNewer(packageVersion, installedCore) != false
            || string.Equals(AppVersionComparer.Normalize(packageVersion), installedCore, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The transient unit's command: apt installs the package, then its exit code goes where every Agent can read it.</summary>
    /// apt waits up to 5 minutes for the dpkg lock (unattended-upgrades, someone's apt) instead of failing at once.
    internal static IReadOnlyList<string> SystemdRunArguments(string package, string exitPath, string unit) =>
    [
        "--unit=" + unit, "--collect", "--quiet", "--setenv=DEBIAN_FRONTEND=noninteractive",
        "/bin/sh", "-c", "apt-get install -y --reinstall -o DPkg::Lock::Timeout=300 \"$1\"; echo $? > \"$2.tmp\" && mv -f \"$2.tmp\" \"$2\"", "sh", package, exitPath,
    ];

    /// <summary>What a request does when it finds the update unit already running.</summary>
    internal enum RunningInstall { None, Join, Busy }

    /// <summary>
    /// None when no install is running; Join when the running one installs the same package (this request just waits for its exit code);
    /// Busy when it installs another package.
    /// </summary>
    internal static RunningInstall Running(bool unitActive, string requestedPackage, IEnumerable<string> packagesInFolder)
    {
        if (!unitActive)
            return RunningInstall.None;
        return packagesInFolder.Any(p => string.Equals(Path.GetFileName(p), requestedPackage, StringComparison.Ordinal))
            ? RunningInstall.Join
            : RunningInstall.Busy;
    }

    /// <summary>Root's step (see the class). Returns once apt has been started in its own unit.</summary>
    [SupportedOSPlatform("linux")]
    public static async Task<int> RunAsRootAsync(IReadOnlyList<string> args, TextWriter error)
    {
        if (!Environment.IsPrivilegedProcess)
        {
            await error.WriteLineAsync($"{Command} runs as root on Linux (sudo).").ConfigureAwait(false);
            return ExitNotRoot;
        }
        var (request, exit, problem) = Parse(args);
        if (request is null)
        {
            await error.WriteLineAsync(problem).ConfigureAwait(false);
            return exit;
        }
        var installed = RpcdProductVersion.ReadFile(Path.Combine(AppFolder, HostAssemblyName));
        if (!NotOlder(request.Version, installed))
        {
            await error.WriteLineAsync($"{request.PackageName} is older than the installed Simulator ({installed}).").ConfigureAwait(false);
            return ExitOlder;
        }

        Directory.CreateDirectory(UpdateFolder);
        File.SetUnixFileMode(UpdateFolder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
            | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        using var held = await LockAsync(Path.Combine(Path.GetDirectoryName(UpdateFolder)!, LockFileName), LockWait).ConfigureAwait(false);
        if (held is null)
        {
            await error.WriteLineAsync("Another simulated PC's update is still being checked. Try again in a few minutes.").ConfigureAwait(false);
            return ExitBusy;
        }
        switch (Running(await UnitActiveAsync(UnitName).ConfigureAwait(false), request.PackageName, Directory.EnumerateFiles(UpdateFolder)))
        {
            case RunningInstall.Join:
                Console.WriteLine($"{request.PackageName} is already installing for another simulated PC; waiting for it.");
                return ExitOk;
            case RunningInstall.Busy:
                await error.WriteLineAsync("Another simulated PC is installing a different Simulator package. Try again in a few minutes.").ConfigureAwait(false);
                return ExitBusy;
        }

        foreach (var old in Directory.EnumerateFiles(UpdateFolder))
            File.Delete(old);

        var package = Path.Combine(UpdateFolder, request.PackageName);
        if (!CopyPrivately(request.File, package, out var copyError))
        {
            await error.WriteLineAsync(copyError).ConfigureAwait(false);
            return ExitBadRequest;
        }
        string? mismatch;
        try
        {
            using var http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromMinutes(2) };
            mismatch = await AppUpdateInstaller.MatchesPublishedSha256Async(http, package, request.Sha256Url, CancellationToken.None).ConfigureAwait(false)
                ? null
                : $"{request.PackageName} doesn't match the release's SHA-256. Nothing was installed.";
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException)
        {
            mismatch = $"Couldn't read the release's SHA-256 for {request.PackageName} ({ex.Message}). Nothing was installed.";
        }
        if (mismatch is not null)
        {
            File.Delete(package);
            await error.WriteLineAsync(mismatch).ConfigureAwait(false);
            return ExitNotOfficial;
        }

        const string unit = UnitName;
        var start = new ProcessStartInfo("systemd-run") { UseShellExecute = false, RedirectStandardError = true };
        foreach (var arg in SystemdRunArguments(package, Path.Combine(UpdateFolder, ExitCodeFileName), unit))
            start.ArgumentList.Add(arg);
        using var run = Process.Start(start);
        if (run is null)
            return ExitNotStarted;
        var runError = await run.StandardError.ReadToEndAsync().ConfigureAwait(false);
        await run.WaitForExitAsync().ConfigureAwait(false);
        if (run.ExitCode != 0)
        {
            await error.WriteLineAsync($"systemd-run failed ({run.ExitCode}): {runError.Trim()}").ConfigureAwait(false);
            return ExitNotStarted;
        }
        Console.WriteLine($"Installing {request.PackageName} in {unit}.");
        return ExitOk;
    }

    /// <summary>The lock file opened with no sharing, retried until <paramref name="wait"/> passes; null if another step still holds it.</summary>
    [SupportedOSPlatform("linux")]
    internal static async Task<FileStream?> LockAsync(string path, TimeSpan wait)
    {
        var deadline = DateTimeOffset.UtcNow + wait;
        while (true)
        {
            try
            {
                return new FileStream(path, new FileStreamOptions
                {
                    Mode = FileMode.OpenOrCreate,
                    Access = FileAccess.ReadWrite,
                    Share = FileShare.None,
                    UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
                });
            }
            catch (IOException) when (DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(500)).ConfigureAwait(false);
            }
            catch (IOException)
            {
                return null;
            }
        }
    }

    /// <summary>True while the transient unit runs (<c>systemctl is-active</c> exits 0 only while it is active).</summary>
    [SupportedOSPlatform("linux")]
    private static async Task<bool> UnitActiveAsync(string unit)
    {
        var start = new ProcessStartInfo("systemctl") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in new[] { "is-active", "--quiet", unit })
            start.ArgumentList.Add(arg);
        using var run = Process.Start(start);
        if (run is null)
            return false;
        await run.WaitForExitAsync().ConfigureAwait(false);
        return run.ExitCode == 0;
    }

    /// <summary>Copies a regular file (not a link) into root's folder, readable only by root until it is checked.</summary>
    [SupportedOSPlatform("linux")]
    internal static bool CopyPrivately(string source, string destination, out string? error)
    {
        error = null;
        var info = new FileInfo(source);
        if (!info.Exists || info.LinkTarget is not null)
        {
            error = $"{source} isn't a regular file.";
            return false;
        }
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
        };
        using (var input = new FileStream(source, new FileStreamOptions { Mode = FileMode.Open, Access = FileAccess.Read, Options = FileOptions.SequentialScan }))
        using (var output = new FileStream(destination, options))
            input.CopyTo(output);
        return true;
    }
}
