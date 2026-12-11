using System.Net;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using RemotePCDiagnostics.Agent;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent.Core.Tests;

/// <summary>
/// <c>update_rpcd</c> and <c>uninstall_rpcd</c> on a real Linux PC (docs/linux.md): the root Agent installs the release's app package
/// (RemotePCDiagnostics-&lt;version&gt;-linux-&lt;arch&gt;.deb), never the Simulator's, and removes it with apt.
/// </summary>
[SupportedOSPlatform("linux")]
public sealed class LinuxRpcdUpdaterTests : IDisposable
{
    private const string Root = "https://github.com/budcribar/RemotePCDiagnostics/releases/download/prerelease/";
    private const string AppDeb = "RemotePCDiagnostics-1.4.0-linux-x64.deb";
    private const string AppDebArm = "RemotePCDiagnostics-1.4.0-linux-arm64.deb";
    private const string SimDeb = "RemotePCDiagnostics-Simulator-1.4.0-linux-x64.deb";
    private const string RealSetup = "RemotePCDiagnostics-Setup-1.4.0-win-x64.exe";
    private readonly string _staging = Path.Combine(Path.GetTempPath(), "rpcd-linux-update-" + Guid.NewGuid().ToString("N"));

    [Theory]
    [InlineData(AppDeb, "1.4.0")]
    [InlineData("RemotePCDiagnostics-1.4.0-ci.2550.1-linux-arm64.deb", "1.4.0-ci.2550.1")]
    [InlineData(SimDeb, null)]
    [InlineData(RealSetup, null)]
    [InlineData("RemotePCDiagnostics-Simulator-Setup-1.4.0-win-x64.exe", null)]
    [InlineData("RemotePCDiagnostics-1.4.0-win-x64.exe", null)]
    public void Only_the_app_package_name_is_the_Linux_app(string name, string? version) =>
        Assert.Equal(version, RpcdGitHubRelease.AppDebVersion(name));

    [Fact]
    public async Task Update_installs_the_app_package_not_the_simulator()
    {
        if (!OperatingSystem.IsLinux()) return;
        var installed = "1.4.0-ci.100.1";
        RpcdPreparedInstall? ran = null;
        using var updater = new LinuxRpcdUpdater(null, stagingDirectory: _staging, http: new HttpClient(Release()),
            installedVersion: () => installed,
            runInstaller: (install, _) =>
            {
                ran = install;
                installed = "1.4.0-ci.200.1";
                return Task.FromResult(0);
            });

        var status = updater.Start(new RpcdUpdateRequest("prerelease", null, Approved: true, "bud"));
        var final = await WaitTerminal(updater, status.RequestId);

        Assert.True(final.Stage == RpcdUpdateStages.Succeeded, final.ToJson());
        var expected = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture == System.Runtime.InteropServices.Architecture.Arm64 ? AppDebArm : AppDeb;
        Assert.Equal(expected, Path.GetFileName(ran!.InstallerPath));
        Assert.Equal(Root + expected + ".sha256", ran.Sha256Url);
    }

    [Fact]
    public async Task SelfUpdate_downloads_verifies_saves_relaunch_and_queues_systemd_run()
    {
        if (!OperatingSystem.IsLinux()) return;
        string? startedDeb = null;
        var stateDir = Path.Combine(_staging, "state");
        using var updater = new LinuxRpcdUpdater(null, stagingDirectory: _staging, http: new HttpClient(Release()),
            installedVersion: () => "1.4.0-ci.100.1",
            startSelfUpdate: (debPath, _) =>
            {
                startedDeb = debPath;
                return Task.FromResult<string?>(null);
            });

        var result = await updater.SelfUpdateAsync(
            AppUpdateChannel.Prerelease,
            ["-u=https://relay.example.com", "-i=11111111-1111-1111-1111-111111111111"],
            stateDir,
            CancellationToken.None);

        Assert.True(result.Ok, result.Error);
        Assert.True(result.Restarting);
        var expected = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture == System.Runtime.InteropServices.Architecture.Arm64 ? AppDebArm : AppDeb;
        Assert.Equal(expected, Path.GetFileName(startedDeb));
        Assert.True(File.Exists(PendingAppRelaunch.FilePath(stateDir)));

        var delayed = LinuxRpcdUpdater.SystemdRunArguments(startedDeb!, Path.Combine(_staging, "exit"), delaySeconds: 1);
        Assert.StartsWith("sleep 1; apt-get install", delayed[6]);
    }

    [Fact]
    public void An_update_the_package_restart_interrupted_finishes_from_apts_exit_code()
    {
        if (!OperatingSystem.IsLinux()) return;
        Directory.CreateDirectory(_staging);
        var installing = new RpcdUpdateStatus
        {
            RequestId = "req-1",
            Stage = RpcdUpdateStages.Installing,
            NewVersion = "1.4.0-ci.200.1",
            StartedUtc = DateTimeOffset.UtcNow,
            OldVersion = "1.4.0-ci.100.1",
            UpdatedUtc = DateTimeOffset.UtcNow,
        };
        File.WriteAllText(Path.Combine(_staging, LinuxRpcdUpdater.StatusFileName), installing.ToJson());
        File.WriteAllText(Path.Combine(_staging, LinuxRpcdUpdater.ExitCodeFileName), "100\n");

        using var updater = new LinuxRpcdUpdater(null, stagingDirectory: _staging, http: new HttpClient(Release()), installedVersion: () => "1.4.0-ci.100.1");

        var progress = updater.ToProgress("req-1");
        Assert.Equal(RpcdUpdateStages.Failed, progress.Stage);
        Assert.False(File.Exists(Path.Combine(_staging, LinuxRpcdUpdater.ExitCodeFileName)));
    }

    [Fact]
    public void Apt_runs_in_its_own_unit_and_leaves_its_exit_code()
    {
        var args = LinuxRpcdUpdater.SystemdRunArguments("/var/lib/remotepcdiagnostics/updates/" + AppDeb, "/var/lib/remotepcdiagnostics/updates/apt-exit-code");
        Assert.Equal("--unit=" + LinuxRpcdUpdater.UnitName, args[0]);
        Assert.Contains("apt-get install -y --reinstall --allow-downgrades", args[6]);
        Assert.Equal("/var/lib/remotepcdiagnostics/updates/" + AppDeb, args[8]);
        Assert.Equal("/var/lib/remotepcdiagnostics/updates/apt-exit-code", args[9]);
    }

    [Theory]
    [InlineData(true, false, false, "remove")]
    [InlineData(true, true, false, "remove")]
    [InlineData(true, true, true, "purge")]
    public void Uninstall_removes_the_one_package(bool agent, bool app, bool state, string verb)
    {
        IReadOnlyList<string>? ran = null;
        var result = LinuxAgentService.RemoteUninstall(new RpcdRemoteUninstaller.UninstallTargets(app, agent, state), (file, a) =>
        {
            Assert.Equal("systemd-run", file);
            ran = a;
            return (0, "");
        });
        Assert.True(result.Succeeded, result.Error);
        Assert.True(result.AgentWillDisconnect);
        Assert.Contains(verb, ran!);
        Assert.Equal(LinuxAgentService.PackageName, ran![^1]);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public void Keeping_the_Agent_is_refused_because_it_is_the_same_package(bool app, bool state)
    {
        var result = LinuxAgentService.RemoteUninstall(new RpcdRemoteUninstaller.UninstallTargets(app, false, state), (_, _) => throw new InvalidOperationException("must not run"));
        Assert.False(result.Succeeded);
        Assert.Contains("one package", result.Error);
    }

    [Fact]
    public void FindLinuxHostPids_MatchesRealAppPath_NotSimulatorOrAgent()
    {
        var procRoot = Path.Combine(_staging, "proc");
        Directory.CreateDirectory(Path.Combine(procRoot, "101"));
        Directory.CreateDirectory(Path.Combine(procRoot, "102"));
        Directory.CreateDirectory(Path.Combine(procRoot, "103"));
        File.WriteAllBytes(Path.Combine(procRoot, "101", "cmdline"),
            Encoding.UTF8.GetBytes("/opt/remotepcdiagnostics/RemotePCDiagnostics.Host\0--remote\0"));
        File.WriteAllBytes(Path.Combine(procRoot, "102", "cmdline"),
            Encoding.UTF8.GetBytes("/opt/remotepcdiagnostics-simulator/RemotePCDiagnostics.Host\0--simulate\0"));
        File.WriteAllBytes(Path.Combine(procRoot, "103", "cmdline"),
            Encoding.UTF8.GetBytes("/opt/remotepcdiagnostics/RemotePCDiagnostics.Agent\0run\0"));

        var matched = DesktopInstallProbe.FindLinuxHostPids("/opt/remotepcdiagnostics/RemotePCDiagnostics.Host", procRoot);
        Assert.Equal([101], matched);
        Assert.True(DesktopInstallProbe.MatchesHostPath("/opt/remotepcdiagnostics/RemotePCDiagnostics.Host (deleted)", "/opt/remotepcdiagnostics/RemotePCDiagnostics.Host"));
        Assert.False(DesktopInstallProbe.MatchesHostPath("/opt/remotepcdiagnostics-simulator/RemotePCDiagnostics.Host", "/opt/remotepcdiagnostics/RemotePCDiagnostics.Host"));
    }

    private static async Task<RpcdUpdateStatus> WaitTerminal(LinuxRpcdUpdater updater, string requestId)
    {
        for (var i = 0; i < 200; i++)
        {
            if (updater.Current(requestId) is { Terminal: true } done)
                return done;
            await Task.Delay(25);
        }
        throw new TimeoutException("The update never finished: " + updater.Current(requestId)?.ToJson());
    }

    /// <summary>A release with the Windows Setup, the Simulator package and the app packages: only the app's may be downloaded.</summary>
    private static Stub Release()
    {
        var payload = Encoding.UTF8.GetBytes("app-deb");
        var hash = Convert.ToHexStringLower(SHA256.HashData(payload));
        string Asset(string name) => "{\"name\":\"" + name + "\",\"browser_download_url\":\"" + Root + name + "\"}";
        var json = "{\"tag_name\":\"prerelease\",\"prerelease\":true,\"body\":\"Build version: `1.4.0-ci.200.1`\\n\",\"assets\":["
            + string.Join(",", Asset(SimDeb), Asset(SimDeb + ".sha256"), Asset(RealSetup), Asset(RealSetup + ".sha256"),
                Asset(AppDeb), Asset(AppDeb + ".sha256"), Asset(AppDebArm), Asset(AppDebArm + ".sha256")) + "]}";
        return new Stub(req =>
        {
            var url = req.RequestUri!.AbsoluteUri;
            if (url.EndsWith("/releases/tags/prerelease", StringComparison.Ordinal))
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
            foreach (var deb in new[] { AppDeb, AppDebArm })
            {
                if (url == Root + deb)
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(payload) };
                if (url == Root + deb + ".sha256")
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(hash + "  " + deb + "\n") };
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });
    }

    private sealed class Stub(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }

    public void Dispose()
    {
        try { Directory.Delete(_staging, recursive: true); } catch { }
    }
}
