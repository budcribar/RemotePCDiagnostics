using RemotePCDiagnostics.Agent;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent.Core.Tests;

/// <summary>Root's step of a Linux Simulator update (docs/linux.md): it installs only the official release's Simulator package.</summary>
public class LinuxSimulatorPackageTests
{
    private const string Url = "https://github.com/budcribar/RemotePCDiagnostics/releases/download/prerelease/RemotePCDiagnostics-Simulator-1.4.0-linux-x64.deb";
    private const string File = "/home/rpcdsim1/.local/share/RemotePCDiagnostics/Simulated/LAB-1/updates/abc/RemotePCDiagnostics-Simulator-1.4.0-linux-x64.deb";

    [Fact]
    public void The_agent_asks_sudo_for_exactly_the_allowed_command()
    {
        var args = LinuxSimulatorPackage.RootArguments("/opt/remotepcdiagnostics-simulator/RemotePCDiagnostics.Agent", File, Url, Url + ".sha256");
        Assert.Equal(["-n", "/opt/remotepcdiagnostics-simulator/RemotePCDiagnostics.Agent", "simulator-package-update",
            "--file=" + File, "--installer-url=" + Url, "--sha256-url=" + Url + ".sha256"], args);

        var (request, exit, error) = LinuxSimulatorPackage.Parse(args.Skip(3).ToList());
        Assert.Null(error);
        Assert.Equal(LinuxSimulatorPackage.ExitOk, exit);
        Assert.Equal("1.4.0", request!.Version);
        Assert.Equal("RemotePCDiagnostics-Simulator-1.4.0-linux-x64.deb", request.PackageName);
    }

    [Theory]
    [InlineData("https://example.com/RemotePCDiagnostics-Simulator-1.4.0-linux-x64.deb")]                                        // not GitHub
    [InlineData("https://github.com/someone/else/releases/download/v1/RemotePCDiagnostics-Simulator-1.4.0-linux-x64.deb")]      // not the release
    [InlineData("https://github.com/budcribar/RemotePCDiagnostics/releases/download/prerelease/RemotePCDiagnostics-Setup-1.4.0-win-x64.exe")]
    [InlineData("https://github.com/budcribar/RemotePCDiagnostics/releases/download/prerelease/evil.deb")]
    public void Anything_but_the_release_package_is_refused(string url)
    {
        var name = url[(url.LastIndexOf('/') + 1)..];
        var (request, exit, _) = LinuxSimulatorPackage.Parse(["--file=/tmp/" + name, "--installer-url=" + url, "--sha256-url=" + url + ".sha256"]);
        Assert.Null(request);
        Assert.Equal(LinuxSimulatorPackage.ExitNotOfficial, exit);
    }

    [Fact]
    public void Odd_requests_are_refused()
    {
        Assert.Equal(LinuxSimulatorPackage.ExitNotOfficial, LinuxSimulatorPackage.Parse(["--file=" + File, "--installer-url=" + Url, "--sha256-url=" + Url + ".other"]).Exit);
        Assert.Equal(LinuxSimulatorPackage.ExitNotOfficial, LinuxSimulatorPackage.Parse(["--file=/tmp/other.deb", "--installer-url=" + Url, "--sha256-url=" + Url + ".sha256"]).Exit);
        Assert.Equal(LinuxSimulatorPackage.ExitBadRequest, LinuxSimulatorPackage.Parse(["--file=relative.deb", "--installer-url=" + Url, "--sha256-url=" + Url + ".sha256"]).Exit);
        Assert.Equal(LinuxSimulatorPackage.ExitBadRequest, LinuxSimulatorPackage.Parse(["--file=" + File, "--file=" + File, "--installer-url=" + Url, "--sha256-url=" + Url + ".sha256"]).Exit);
        Assert.Equal(LinuxSimulatorPackage.ExitBadRequest, LinuxSimulatorPackage.Parse(["--file=" + File, "--installer-url=" + Url]).Exit);
        Assert.Equal(LinuxSimulatorPackage.ExitBadRequest, LinuxSimulatorPackage.Parse(["--file=" + File, "--installer-url=" + Url, "--sha256-url=" + Url + ".sha256", "--extra"]).Exit);
    }

    [Theory]
    [InlineData("1.4.0", "1.4.0-ci.2433.1", true)]   // same release, any build: may reinstall
    [InlineData("1.5.0", "1.4.0-ci.2433.1", true)]
    [InlineData("1.3.0", "1.4.0-ci.2433.1", false)]  // never back to an older release
    [InlineData("1.4.0", null, true)]
    public void Older_packages_are_refused(string package, string? installed, bool allowed) =>
        Assert.Equal(allowed, LinuxSimulatorPackage.NotOlder(package, installed));

    [Fact]
    public void Apt_runs_in_its_own_unit_and_leaves_its_exit_code()
    {
        var args = LinuxSimulatorPackage.SystemdRunArguments("/var/lib/x/p.deb", "/var/lib/x/exit-code", LinuxSimulatorPackage.UnitName);
        Assert.Contains("--unit=rpcd-simulator-update", args);
        Assert.Contains("--collect", args);
        Assert.Equal(["sh", "/var/lib/x/p.deb", "/var/lib/x/exit-code"], args.TakeLast(3));
        Assert.Contains("apt-get install -y --reinstall -o DPkg::Lock::Timeout=300", args.Single(a => a.Contains("apt-get")));
    }

    [Fact]
    public void A_second_simulated_pc_joins_the_running_install_of_the_same_package()
    {
        const string name = "RemotePCDiagnostics-Simulator-1.4.0-linux-x64.deb";
        var folder = new[] { "/var/lib/remotepcdiagnostics-simulator/update/" + name };

        Assert.Equal(LinuxSimulatorPackage.RunningInstall.None, LinuxSimulatorPackage.Running(unitActive: false, name, folder));
        Assert.Equal(LinuxSimulatorPackage.RunningInstall.Join, LinuxSimulatorPackage.Running(unitActive: true, name, folder));
        Assert.Equal(LinuxSimulatorPackage.RunningInstall.Busy,
            LinuxSimulatorPackage.Running(unitActive: true, "RemotePCDiagnostics-Simulator-1.5.0-linux-x64.deb", folder));
        Assert.Equal(LinuxSimulatorPackage.RunningInstall.Busy, LinuxSimulatorPackage.Running(unitActive: true, name, []));
    }

    [Fact]
    public async Task Only_one_root_step_holds_the_update_lock_at_a_time()
    {
        if (!OperatingSystem.IsLinux()) return;
        var dir = Directory.CreateTempSubdirectory("rpd-lock-").FullName;
        try
        {
            var path = Path.Combine(dir, LinuxSimulatorPackage.LockFileName);
            using (var first = await LinuxSimulatorPackage.LockAsync(path, TimeSpan.Zero))
            {
                Assert.NotNull(first);
                Assert.Null(await LinuxSimulatorPackage.LockAsync(path, TimeSpan.FromMilliseconds(600)));

                var waiting = LinuxSimulatorPackage.LockAsync(path, TimeSpan.FromSeconds(10));
                await Task.Delay(300);
                Assert.False(waiting.IsCompleted);
                first!.Dispose();
                using var second = await waiting;
                Assert.NotNull(second);
            }
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void A_link_is_never_copied()
    {
        if (!OperatingSystem.IsLinux()) return;
        var dir = Directory.CreateTempSubdirectory("rpd-pkg-").FullName;
        try
        {
            var real = Path.Combine(dir, "real.deb");
            System.IO.File.WriteAllText(real, "x");
            var link = Path.Combine(dir, "link.deb");
            System.IO.File.CreateSymbolicLink(link, real);
            Assert.False(LinuxSimulatorPackage.CopyPrivately(link, Path.Combine(dir, "copy1.deb"), out _));
            Assert.True(LinuxSimulatorPackage.CopyPrivately(real, Path.Combine(dir, "copy2.deb"), out _));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, System.IO.File.GetUnixFileMode(Path.Combine(dir, "copy2.deb")));
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void Release_parsing_picks_the_linux_package_and_never_the_windows_simulator_setup()
    {
        const string root = "https://github.com/budcribar/RemotePCDiagnostics/releases/download/prerelease/";
        string Asset(string name) => "{\"name\":\"" + name + "\",\"browser_download_url\":\"" + root + name + "\"}";
        var names = new[] { "RemotePCDiagnostics-Simulator-Setup-1.4.0-win-x64.exe", "RemotePCDiagnostics-Simulator-Setup-1.4.0-win-x64.exe.sha256",
            "RemotePCDiagnostics-Simulator-1.4.0-linux-x64.deb", "RemotePCDiagnostics-Simulator-1.4.0-linux-x64.deb.sha256",
            "RemotePCDiagnostics-Simulator-1.4.0-linux-arm64.deb", "RemotePCDiagnostics-Simulator-1.4.0-linux-arm64.deb.sha256" };
        var json = "{\"tag_name\":\"prerelease\",\"body\":\"Build version: `1.4.0-ci.200.1`\",\"assets\":[" + string.Join(",", names.Select(Asset)) + "]}";

        var x64 = RpcdGitHubRelease.Parse(json, null, System.Runtime.InteropServices.Architecture.X64, RpcdGitHubRelease.SimulatorDebPrefix);
        Assert.Equal(root + "RemotePCDiagnostics-Simulator-1.4.0-linux-x64.deb", x64.Choice!.InstallerUrl);
        Assert.Equal("1.4.0", x64.Choice.FilenameVersion);
        var arm = RpcdGitHubRelease.Parse(json, null, System.Runtime.InteropServices.Architecture.Arm64, RpcdGitHubRelease.SimulatorDebPrefix);
        Assert.EndsWith("-linux-arm64.deb", arm.Choice!.InstallerUrl);
        var windows = RpcdGitHubRelease.Parse(json, null, System.Runtime.InteropServices.Architecture.X64, RpcdGitHubRelease.SimulatorSetupPrefix);
        Assert.EndsWith("-win-x64.exe", windows.Choice!.InstallerUrl);
    }
}
