using System.Diagnostics;
using System.Runtime.Versioning;
using PeakSWC.RemoteWebView.Agent;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// <c>update_rpcd</c> on a real Linux PC (docs/linux.md). The Agent is root's systemd service, so it installs the release's app package
/// (<see cref="RpcdGitHubRelease.AppDebPrefix"/>: RemotePCDiagnostics-&lt;version&gt;-linux-&lt;arch&gt;.deb) itself. The same
/// <see cref="RpcdUpdateSession"/> as Windows checks the release, approval, versions and SHA-256; the package is downloaded into root's own
/// folder (<see cref="StagingDirectory"/>, mode 0700).
/// <para>
/// apt runs in a unit of its own (<c>systemd-run</c>), because the package's postinst restarts this Agent. Its exit code is left in the
/// staging folder, and whichever Agent reads the status next (this one, or the one the package started) finishes the update from it.
/// The copy of the app open in the person's desktop keeps running the old version until it is next started.
/// </para>
/// </summary>
[SupportedOSPlatform("linux")]
internal sealed class LinuxRpcdUpdater : IRpcdHubUpdater, IDisposable
{
    internal const string UnitName = "remotepcdiagnostics-update";
    internal const string ExitCodeFileName = "apt-exit-code";
    internal const string StatusFileName = "rpcd-update-status.json";
    internal const string HostAssemblyName = "RemotePCDiagnostics.Host.dll";

    internal static string StagingDirectory => Path.Combine(AgentLayout.LinuxDataDirectory, "updates");

    private readonly string _appFolder;
    private readonly string _stagingDirectory;
    private readonly string _statusPath;
    private readonly string _exitPath;
    private readonly Action<string>? _log;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly Func<string?> _installedVersion;
    private readonly Func<RpcdPreparedInstall, CancellationToken, Task<int>> _runInstaller;
    private readonly Func<string, CancellationToken, Task<string?>> _startSelfUpdate;
    private readonly RpcdUpdateSession _session;

    public LinuxRpcdUpdater(
        Action<string>? log,
        string? appFolder = null,
        string? stagingDirectory = null,
        HttpClient? http = null,
        Func<string?>? installedVersion = null,
        Func<RpcdPreparedInstall, CancellationToken, Task<int>>? runInstaller = null,
        Func<string, CancellationToken, Task<string?>>? startSelfUpdate = null)
    {
        _log = log;
        _stagingDirectory = stagingDirectory ?? StagingDirectory;
        _statusPath = Path.Combine(_stagingDirectory, StatusFileName);
        _exitPath = Path.Combine(_stagingDirectory, ExitCodeFileName);
        _ownsHttp = http is null;
        _http = http ?? new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromMinutes(10) };
        var folder = appFolder ?? AppContext.BaseDirectory;
        _appFolder = folder;
        // The apphost carries no version; the managed assembly does.
        _installedVersion = installedVersion ?? (() => RpcdProductVersion.ReadFile(Path.Combine(folder, HostAssemblyName)));
        _runInstaller = runInstaller ?? RunAptAsync;
        _startSelfUpdate = startSelfUpdate ?? StartSelfUpdateUnitAsync;
        _session = new RpcdUpdateSession(Persist);
        _session.Restore(FinishFromAptExit(Load()));
    }

    public RpcdUpdateStatus Start(RpcdUpdateRequest request)
    {
        var now = DateTimeOffset.UtcNow;
        if (!_session.TryBegin(request, now, out var status))
            return status;
        PrepareStaging();
        var run = new RpcdUpdateRun
        {
            Http = _http,
            InstalledVersion = _installedVersion() ?? "",
            ReadInstalledVersion = _installedVersion,
            StagingDirectory = _stagingDirectory,
            UtcNow = now,
            // The app and the Agent are one package on Linux: there is no separate Agent installer.
            IsPersistentAgentInstalled = () => false,
            SetupPrefix = RpcdGitHubRelease.AppDebPrefix,
            SetupArguments = _ => "",
            RunInstaller = _runInstaller,
        };
        _ = Task.Run(() => _session.ExecuteAsync(request, run, CancellationToken.None));
        return status;
    }

    /// <summary>
    /// Handles an in-app self-update requested over <see cref="LinuxServiceSocket"/>. Downloads and SHA-256 verifies
    /// the Linux .deb package, saves the app's relaunch arguments so the restarted Agent reopens the session, and queues
    /// <c>apt-get install</c> via <c>systemd-run</c> with a 1-second delay so the response reaches the Host before exit.
    /// </summary>
    public async Task<AppUpdateResult> SelfUpdateAsync(
        AppUpdateChannel channel,
        IReadOnlyList<string>? relaunchArguments,
        string stateFolder,
        CancellationToken ct)
    {
        var channelName = channel == AppUpdateChannel.Prerelease ? "prerelease" : "stable";
        var installed = _installedVersion();
        _log?.Invoke($"[rpcd-update] In-app self-update requested (channel={channelName}, installed={installed ?? "unknown"}).");

        var release = await RpcdGitHubRelease.FetchAsync(_http, channelName, null, ct, RpcdGitHubRelease.AppDebPrefix).ConfigureAwait(false);
        if (release.Error is not null || release.Choice is null)
            return new AppUpdateResult(false, Error: release.Error ?? RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Update.NoLinuxPackage"));

        var target = release.Choice.Version;
        if (!string.IsNullOrWhiteSpace(installed) && AppVersionComparer.IsNewer(target, installed) == false)
            return new AppUpdateResult(false, Error: RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Update.AlreadyUpToDate", installed));

        try { PrepareStaging(); }
        catch (Exception ex)
        {
            _log?.Invoke($"[rpcd-update] Could not prepare staging directory: {ex.Message}");
            return new AppUpdateResult(false, Error: "Could not prepare a secure update staging directory.");
        }

        var packageDir = Path.Combine(_stagingDirectory, Guid.NewGuid().ToString("N"));
        string debPath;
        try
        {
            debPath = await AppUpdateInstaller.DownloadAndVerifyAsync(
                _http,
                release.Choice.InstallerUrl,
                release.Choice.Sha256Url,
                packageDir,
                progress: null,
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _log?.Invoke($"[rpcd-update] Self-update download/verification failed: {ex.Message}");
            return new AppUpdateResult(false, Error: ex.Message);
        }

        if (RpcdGitHubRelease.AppDebVersion(Path.GetFileName(debPath)) is null)
            return new AppUpdateResult(false, Error: RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Update.NotOfficialLinuxPackage"));

        var savedRelaunch = false;
        if (relaunchArguments is { Count: > 0 })
        {
            try
            {
                Directory.CreateDirectory(stateFolder);
                PendingAppRelaunch.Save(stateFolder, relaunchArguments);
                savedRelaunch = true;
            }
            catch (Exception ex)
            {
                _log?.Invoke($"[rpcd-update] Could not save pending relaunch: {ex.Message}");
            }
        }

        var startError = await _startSelfUpdate(debPath, ct).ConfigureAwait(false);
        if (startError is not null)
        {
            if (savedRelaunch)
                TryDelete(PendingAppRelaunch.FilePath(stateFolder));
            return new AppUpdateResult(false, Error: startError);
        }

        return new AppUpdateResult(true, Restarting: true);
    }

    public async Task HandleHubAsync(UpdateRpcdCommand command, Func<UpdateRpcdProgress, CancellationToken, Task> report, CancellationToken reportCt)
    {
        var status = Start(new RpcdUpdateRequest(
            command.Channel,
            string.IsNullOrWhiteSpace(command.Version) ? null : command.Version,
            command.Approved,
            string.IsNullOrWhiteSpace(command.ApprovedBy) ? null : command.ApprovedBy));
        await report(RpcdRemoteUpdater.ToProto(status), reportCt).ConfigureAwait(false);
        while (!status.Terminal && !reportCt.IsCancellationRequested)
        {
            try { await Task.Delay(TimeSpan.FromSeconds(1), reportCt).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            var next = Current(status.RequestId) ?? status;
            if (next.Stage != status.Stage || next.Percent != status.Percent || next.Detail != status.Detail || next.Terminal)
            {
                status = next;
                await report(RpcdRemoteUpdater.ToProto(status), reportCt).ConfigureAwait(false);
            }
        }
    }

    public RpcdUpdateStatus? Current(string? requestId)
    {
        var restored = FinishFromAptExit(_session.Current(string.IsNullOrWhiteSpace(requestId) ? null : requestId, _installedVersion(), DateTimeOffset.UtcNow));
        return restored;
    }

    public RpcdUpdateStatus? Running() =>
        Load() is { Terminal: false } && Current(null) is { Terminal: false } status ? status : null;

    public UpdateRpcdProgress ToProgress(string? requestId) =>
        Current(requestId) is { } status
            ? RpcdRemoteUpdater.ToProto(status)
            : new UpdateRpcdProgress { RequestId = requestId ?? "", Stage = RpcdUpdateStages.Idle, Detail = RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Update.NoneRequested"), Terminal = false };

    public UpdateRpcdProgress? Cancel(string? requestId) =>
        _session.CancelWaiting(string.IsNullOrWhiteSpace(requestId) ? null : requestId, DateTimeOffset.UtcNow) is { } status
            ? RpcdRemoteUpdater.ToProto(status)
            : null;

    /// <summary>
    /// systemd-run's arguments: apt installs the package (waiting up to 5 minutes for the dpkg lock), then its exit code goes to
    /// <paramref name="exitPath"/> through a temp file, so a reader never sees half of it.
    /// </summary>
    internal static IReadOnlyList<string> SystemdRunArguments(string package, string exitPath, int delaySeconds = 0) =>
    [
        "--unit=" + UnitName, "--collect", "--quiet", "--setenv=DEBIAN_FRONTEND=noninteractive",
        "/bin/sh", "-c",
        (delaySeconds > 0 ? $"sleep {delaySeconds}; " : "")
            + "apt-get install -y --reinstall --allow-downgrades -o DPkg::Lock::Timeout=300 \"$1\"; echo $? > \"$2.tmp\" && mv -f \"$2.tmp\" \"$2\"",
        "sh", package, exitPath,
    ];

    private async Task<string?> StartSelfUpdateUnitAsync(string debPath, CancellationToken ct)
    {
        if (!Environment.IsPrivilegedProcess)
            return RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Update.LinuxRequiresRoot");
        TryDelete(_exitPath);
        var start = new ProcessStartInfo("systemd-run") { UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = true };
        foreach (var arg in SystemdRunArguments(debPath, _exitPath, delaySeconds: 1))
            start.ArgumentList.Add(arg);
        _log?.Invoke($"[rpcd-update] Queuing self-update install of {debPath} with apt in {UnitName}.");
        using var run = Process.Start(start);
        if (run is null)
            return RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Update.LinuxSystemdRunFailed");
        var output = await run.StandardError.ReadToEndAsync(ct).ConfigureAwait(false);
        await run.WaitForExitAsync(ct).ConfigureAwait(false);
        if (run.ExitCode != 0)
        {
            var reason = output.Trim();
            _log?.Invoke($"[rpcd-update] systemd-run failed ({run.ExitCode}): {reason}");
            return string.IsNullOrWhiteSpace(reason) ? $"systemd-run exited with code {run.ExitCode}." : reason;
        }
        return null;
    }

    /// <summary>Starts apt in its own unit and waits for its exit code. On success the package restarts this Agent before it gets one.</summary>
    private async Task<int> RunAptAsync(RpcdPreparedInstall install, CancellationToken ct)
    {
        if (!Environment.IsPrivilegedProcess)
            return LinuxSimulatorPackage.ExitNotRoot;
        if (RpcdGitHubRelease.AppDebVersion(Path.GetFileName(install.InstallerPath)) is null)
            return LinuxSimulatorPackage.ExitNotOfficial;
        StopRunningHost();
        TryDelete(_exitPath);
        var start = new ProcessStartInfo("systemd-run") { UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = true };
        foreach (var arg in SystemdRunArguments(install.InstallerPath, _exitPath))
            start.ArgumentList.Add(arg);
        _log?.Invoke($"[rpcd-update] Installing {install.InstallerPath} with apt in {UnitName}.");
        using (var run = Process.Start(start) ?? throw new InvalidOperationException("systemd-run didn't start."))
        {
            var output = await run.StandardError.ReadToEndAsync(ct).ConfigureAwait(false);
            await run.WaitForExitAsync(ct).ConfigureAwait(false);
            if (run.ExitCode != 0)
            {
                _log?.Invoke($"[rpcd-update] systemd-run failed ({run.ExitCode}): {output.Trim()}");
                return LinuxSimulatorPackage.ExitNotStarted;
            }
        }
        var deadline = DateTimeOffset.UtcNow + RpcdUpdateSession.InstallGiveUp;
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (AgentSelfUpdater.ReadSetupExit(_exitPath) is { } exit)
            {
                _log?.Invoke($"[rpcd-update] apt exited with code {exit}.");
                TryDelete(_exitPath);
                return exit;
            }
            await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
        }
        return -1;
    }

    /// <summary>An update an earlier Agent started (apt restarted it): finish it from apt's exit code once there is one.</summary>
    private RpcdUpdateStatus? FinishFromAptExit(RpcdUpdateStatus? status)
    {
        if (status is null || status.Terminal || status.Stage is not RpcdUpdateStages.Installing)
            return status;
        var exit = AgentSelfUpdater.ReadSetupExit(_exitPath);
        if (exit is null)
            return status;
        var finished = RpcdUpdateSeal.ApplySetupExit(status, exit, _installedVersion(), null, DateTimeOffset.UtcNow);
        if (finished.Terminal)
        {
            _log?.Invoke($"[rpcd-update] apt exited with code {exit} after the Agent that started it had stopped.");
            Persist(finished);
            _session.Restore(finished);
            TryDelete(_exitPath);
        }
        return finished;
    }

    private void PrepareStaging()
    {
        Directory.CreateDirectory(_stagingDirectory);
        if (Environment.IsPrivilegedProcess)
            File.SetUnixFileMode(_stagingDirectory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    private RpcdUpdateStatus? Load()
    {
        try { return File.Exists(_statusPath) ? RpcdUpdateStatus.Parse(File.ReadAllText(_statusPath)) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private void Persist(RpcdUpdateStatus status)
    {
        try
        {
            PrepareStaging();
            var temp = _statusPath + ".tmp";
            File.WriteAllText(temp, status.ToJson());
            File.Move(temp, _statusPath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _log?.Invoke($"[rpcd-update] Couldn't save the update status: {ex.Message}");
        }
    }

    private void StopRunningHost()
    {
        var hostExe = Path.Combine(_appFolder, AgentLayout.HostFileName);
        var pids = DesktopInstallProbe.FindLinuxHostPids(hostExe);
        if (pids.Count > 0)
        {
            _log?.Invoke($"[rpcd-update] Closing running host process(es) before upgrade: {string.Join(", ", pids)}.");
            foreach (var pid in pids)
                SendSigTerm(pid);

            var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(3);
            while (DateTimeOffset.UtcNow < deadline && DesktopInstallProbe.FindLinuxHostPids(hostExe).Count > 0)
                Thread.Sleep(150);

            foreach (var pid in DesktopInstallProbe.FindLinuxHostPids(hostExe))
            {
                try
                {
                    using var proc = Process.GetProcessById(pid);
                    proc.Kill(entireProcessTree: true);
                }
                catch { }
            }
        }
        TryDelete(AgentLayout.ActiveSessionPath());
    }

    private static void SendSigTerm(int pid)
    {
        try
        {
            var psi = new ProcessStartInfo("kill") { UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = true };
            psi.ArgumentList.Add("-TERM");
            psi.ArgumentList.Add(pid.ToString(System.Globalization.CultureInfo.InvariantCulture));
            using var p = Process.Start(psi);
            p?.WaitForExit(2000);
        }
        catch { }
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
    }
}
