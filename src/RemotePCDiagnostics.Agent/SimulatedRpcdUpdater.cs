using System.Diagnostics;
using PeakSWC.RemoteWebView.Agent;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// <c>update_rpcd</c> on a simulated PC (docs/simulation.md): a real update, from the same GitHub release as a real PC, but of the
/// Simulator's per-user Setup (<see cref="RpcdGitHubRelease.SimulatorSetupPrefix"/>) into the Simulator's folder. The same
/// <see cref="RpcdUpdateSession"/> checks the release, approval, versions and SHA-256 as on a real PC.
/// <para>
/// Setup stops this Agent before it copies files and its <c>simulate-install</c> starts the new one, so the outcome is read back
/// from the status file: the new Agent sees the Simulator's app on the target version (success), or the exit code Setup's wrapper
/// script left (failure; Setup then starts the old Agent again). Nothing here needs administrator rights or touches the real Agent.
/// </para>
/// </summary>
/// <summary>Which Simulator install a simulated PC updates: the per-user Windows Setup, or the Linux package (docs/linux.md).</summary>
internal enum SimulatorPackage { WindowsSetup, LinuxDeb }

[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("updates the Simulator's own per-user install from the official release")]
internal sealed class SimulatedRpcdUpdater : IRpcdHubUpdater, IDisposable
{
    internal const string StagingFolderName = "updates";
    internal const string StatusFileName = "rpcd-update-status.json";

    private readonly AgentSimulationSettings _simulation;
    private readonly string _server;
    private readonly string _appFolder;
    private readonly string _stagingDirectory;
    private readonly string _statusPath;
    private readonly Action<string>? _log;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly Func<string?> _installedVersion;
    private readonly Func<RpcdPreparedInstall, CancellationToken, Task<int>> _runInstaller;
    private readonly RpcdUpdateSession _session;
    private readonly SimulatorPackage _package;
    /// <summary>Where the installer's exit code is left: the staging folder (Windows Setup's script) or the Linux package's update folder.</summary>
    private readonly string _exitPath;

    public SimulatedRpcdUpdater(
        AgentSimulationSettings simulation,
        string server,
        Action<string>? log,
        string? appFolder = null,
        HttpClient? http = null,
        Func<string?>? installedVersion = null,
        Func<RpcdPreparedInstall, CancellationToken, Task<int>>? runInstaller = null,
        SimulatorPackage package = SimulatorPackage.WindowsSetup)
    {
        _package = package;
        _simulation = simulation;
        _server = server;
        _log = log;
        _appFolder = appFolder ?? AppContext.BaseDirectory;
        _stagingDirectory = Path.Combine(simulation.State, StagingFolderName);
        _statusPath = Path.Combine(_stagingDirectory, StatusFileName);
        _ownsHttp = http is null;
        _http = http ?? new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromMinutes(10) };
        _exitPath = package == SimulatorPackage.LinuxDeb
            ? Path.Combine(LinuxSimulatorPackage.UpdateFolder, LinuxSimulatorPackage.ExitCodeFileName)
            : Path.Combine(_stagingDirectory, ScheduledSetup.ExitCodeFileName);
        // Host.Unix's apphost carries no version; its managed assembly does.
        _installedVersion = installedVersion ?? (() => RpcdProductVersion.ReadFile(Path.Combine(_appFolder,
            package == SimulatorPackage.LinuxDeb ? LinuxSimulatorPackage.HostAssemblyName : AgentLayout.HostExeName)));
        _runInstaller = runInstaller ?? (package == SimulatorPackage.LinuxDeb ? RunDebInstallAsync : RunInstallerAsync);
        _session = new RpcdUpdateSession(Persist);
        _session.Restore(FinishFromSetupExit(Load()));
    }

    /// <summary>
    /// The Simulator Setup's command line for this simulated PC: same folder, name, profile and relay, so <c>simulate-install</c>
    /// keeps its machine id, changes and History. Null (with the reason) when Setup could not put it back in the same place.
    /// </summary>
    internal static (string? Arguments, string? Error) SetupArguments(AgentSimulationSettings simulation, string server, string appFolder, string logPath)
    {
        if (simulation.Name.Contains('"'))
            return (null, "This simulated PC's name has a quotation mark in it, so the Simulator Setup can't be given it. Reinstall the Simulator instead.");
        // Setup always puts the simulated PC's folder at the default place for its name.
        if (!SamePath(simulation.State, AgentSimulation.DefaultState(simulation.Name)))
            return (null, $"This simulated PC keeps its folder at {simulation.State}, not where the Simulator Setup puts it. Reinstall the Simulator instead.");
        var arguments = new List<string>
        {
            // /UPDATE: keep the simulated PC's consent, key and shop (agent.json) instead of the ones this Setup was built with.
            "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/CURRENTUSER", "/UPDATE",
            Quote("/DIR=" + Path.TrimEndingDirectorySeparator(appFolder)),
            Quote("/NAME=" + simulation.Name),
            Quote("/AGENTSERVER=" + server),
            Quote("/LOG=" + logPath),
        };
        // A recording the Simulator ships (profiles\<name>) stays the same; any other one Setup can't name, so it is refused.
        var profiles = Path.Combine(appFolder, "profiles");
        var recordingParent = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(simulation.Recording));
        if (recordingParent is null || !SamePath(recordingParent, profiles))
            return (null, $"This simulated PC plays {simulation.Recording}, which isn't one of the Simulator's profiles. Reinstall the Simulator instead.");
        arguments.Add(Quote("/PROFILE=" + Path.GetFileName(Path.TrimEndingDirectorySeparator(simulation.Recording))));
        return (string.Join(' ', arguments), null);

        static string Quote(string value) => value.Contains(' ') ? "\"" + value + "\"" : value;
    }

    private static bool SamePath(string a, string b) =>
        string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(a)), Path.TrimEndingDirectorySeparator(Path.GetFullPath(b)), StringComparison.OrdinalIgnoreCase);

    public RpcdUpdateStatus Start(RpcdUpdateRequest request)
    {
        var now = DateTimeOffset.UtcNow;
        var logPath = Path.Combine(_stagingDirectory, RpcdSetupLog.FileName);
        // The Linux package installs once for every simulated PC on the computer and keeps their settings: it takes no switches.
        var (arguments, error) = _package == SimulatorPackage.LinuxDeb ? ("", null) : SetupArguments(_simulation, _server, _appFolder, logPath);
        if (arguments is null)
        {
            return new RpcdUpdateStatus
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Stage = RpcdUpdateStages.Refused,
                Channel = RpcdGitHubRelease.NormalizeChannel(request.Channel),
                Terminal = true,
                Error = error,
                Detail = error,
                UpdatedUtc = now,
            };
        }
        if (!_session.TryBegin(request, now, out var status))
            return status;

        var run = new RpcdUpdateRun
        {
            Http = _http,
            InstalledVersion = _installedVersion() ?? "",
            ReadInstalledVersion = _installedVersion,
            StagingDirectory = _stagingDirectory,
            UtcNow = now,
            // The Simulator's app and Agent are one install: there is no separate Agent MSI to update.
            IsPersistentAgentInstalled = () => false,
            SetupPrefix = _package == SimulatorPackage.LinuxDeb ? RpcdGitHubRelease.SimulatorDebPrefix : RpcdGitHubRelease.SimulatorSetupPrefix,
            SetupArguments = _ => arguments,
            RunInstaller = _runInstaller,
        };
        _ = Task.Run(() => _session.ExecuteAsync(request, run, CancellationToken.None));
        return status;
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

    public RpcdUpdateStatus? Current(string? requestId) =>
        _session.Current(string.IsNullOrWhiteSpace(requestId) ? null : requestId, _installedVersion(), DateTimeOffset.UtcNow);

    public RpcdUpdateStatus? Running() =>
        Load() is { Terminal: false } && Current(null) is { Terminal: false } status ? status : null;

    public UpdateRpcdProgress ToProgress(string? requestId) =>
        Current(requestId) is { } status
            ? RpcdRemoteUpdater.ToProto(status)
            : new UpdateRpcdProgress { RequestId = requestId ?? "", Stage = RpcdUpdateStages.Idle, Detail = "No RPCD update has been requested.", Terminal = false };

    /// <summary>A simulated PC's update never waits for the PC to be free, so there is nothing to cancel once it has started.</summary>
    public UpdateRpcdProgress? Cancel(string? requestId) =>
        _session.CancelWaiting(string.IsNullOrWhiteSpace(requestId) ? null : requestId, DateTimeOffset.UtcNow) is { } status
            ? RpcdRemoteUpdater.ToProto(status)
            : null;

    /// <summary>
    /// Starts the Simulator Setup through a script that leaves its exit code in the staging folder, outside any job, and waits.
    /// Setup usually stops this Agent first; then the next Agent reads the exit code (<see cref="FinishFromSetupExit"/>).
    /// </summary>
    private async Task<int> RunInstallerAsync(RpcdPreparedInstall install, CancellationToken ct)
    {
        await UpdatePublisher.VerifyAsync(install.InstallerPath, ct).ConfigureAwait(false);
        var exitPath = Path.Combine(_stagingDirectory, ScheduledSetup.ExitCodeFileName);
        var batchPath = Path.Combine(_stagingDirectory, ScheduledSetup.BatchFileName);
        var batch = ScheduledSetup.BatchScript(install.InstallerPath, install.Arguments, exitPath);
        if (!ScheduledSetup.IsAscii(batch))
            throw new InvalidOperationException("The Simulator Setup's path or this simulated PC's name has characters its start-up script can't carry. Nothing was installed.");
        TryDelete(exitPath);
        await File.WriteAllTextAsync(batchPath, batch, System.Text.Encoding.ASCII, ct).ConfigureAwait(false);

        var cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        var cmdArgs = "/d /c " + WindowsCommandLine.Quote(batchPath);
        _log?.Invoke($"[rpcd-update] Simulated PC: starting the Simulator Setup {install.InstallerPath} {install.Arguments}");
        if (!JobBreakawayProcess.TryStart(cmd, cmdArgs, _stagingDirectory, out var process))
            process = Process.Start(new ProcessStartInfo(cmd, cmdArgs) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = _stagingDirectory });
        using (process)
        {
            if (process is not null)
                await process.WaitForExitAsync(ct).ConfigureAwait(false);
        }
        var exit = AgentSelfUpdater.ReadSetupExit(exitPath) ?? -1;
        TryDelete(exitPath);
        TryDelete(batchPath);
        _log?.Invoke($"[rpcd-update] Simulated PC: the Simulator Setup exited with code {exit} ({InnoSetupExitCodes.Describe(exit)}).");
        return exit;
    }

    /// <summary>An update this Agent's predecessor started and Setup ended with a failure: record it now, from the wrapper's exit code.</summary>
    private RpcdUpdateStatus? FinishFromSetupExit(RpcdUpdateStatus? status)
    {
        if (status is null)
            return null;
        // On Linux all simulated PCs share one /opt package: if another simulator finished installing the target version
        // (and restarted this Agent while it was downloading or after a transient download error), this PC is now updated.
        if (_package == SimulatorPackage.LinuxDeb
            && status.Stage is not (RpcdUpdateStages.Succeeded or RpcdUpdateStages.AlreadyUpToDate or RpcdUpdateStages.Refused or RpcdUpdateStages.Idle)
            && !string.IsNullOrWhiteSpace(status.NewVersion)
            && RpcdGitHubRelease.InstalledMatches(_installedVersion(), status.NewVersion, status.OldVersion))
        {
            var current = AppVersionComparer.Normalize(_installedVersion()) ?? status.NewVersion;
            var succeeded = status with
            {
                Stage = RpcdUpdateStages.Succeeded,
                Percent = 100,
                Terminal = true,
                NewVersion = current,
                Error = null,
                Detail = $"Updated Remote PC Diagnostics to {current}.",
                UpdatedUtc = DateTimeOffset.UtcNow,
            };
            _log?.Invoke($"[rpcd-update] Simulated PC: shared Linux Simulator package is now on {current}; marking update succeeded.");
            Persist(succeeded);
            return succeeded;
        }
        if (status.Terminal || status.Stage is not RpcdUpdateStages.Installing)
            return status;
        var exitPath = _exitPath;
        var exit = AgentSelfUpdater.ReadSetupExit(exitPath);
        if (exit is null)
            return status;
        var finished = RpcdUpdateSeal.ApplySetupExit(status, exit, _installedVersion(),
            RpcdSetupLog.ReadTail(Path.Combine(_stagingDirectory, RpcdSetupLog.FileName)), DateTimeOffset.UtcNow);
        if (finished.Terminal)
        {
            _log?.Invoke($"[rpcd-update] Simulated PC: the Simulator Setup exited with code {exit} after the Agent that started it had stopped.");
            Persist(finished);
            TryDelete(exitPath);
        }
        return finished;
    }

    /// <summary>
    /// Linux: the package is root's, so the Agent asks root's one allowed step (<see cref="LinuxSimulatorPackage"/>, through the sudo rule the
    /// package installs) to check the downloaded package against the official release again and install it outside this Agent's unit. The
    /// package then restarts every simulated PC's Agent (this one too); a failed install leaves this Agent running, and it reads apt's exit code.
    /// </summary>
    private async Task<int> RunDebInstallAsync(RpcdPreparedInstall install, CancellationToken ct)
    {
        if (install.InstallerUrl is null || install.Sha256Url is null)
            return LinuxSimulatorPackage.ExitBadRequest;
        var agent = Path.Combine(_appFolder, AgentLayout.AgentFileName);
        _log?.Invoke($"[rpcd-update] Simulated PC: asking root to install {install.InstallerPath}");
        var start = new ProcessStartInfo("sudo") { UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = true };
        foreach (var arg in LinuxSimulatorPackage.RootArguments(agent, install.InstallerPath, install.InstallerUrl, install.Sha256Url))
            start.ArgumentList.Add(arg);
        using (var sudo = Process.Start(start) ?? throw new InvalidOperationException("sudo didn't start."))
        {
            var output = await sudo.StandardError.ReadToEndAsync(ct).ConfigureAwait(false) + await sudo.StandardOutput.ReadToEndAsync(ct).ConfigureAwait(false);
            await sudo.WaitForExitAsync(ct).ConfigureAwait(false);
            if (sudo.ExitCode != 0)
            {
                _log?.Invoke($"[rpcd-update] Simulated PC: root's install step refused ({sudo.ExitCode}): {output.Trim()}");
                return sudo.ExitCode;
            }
        }
        // apt runs in its own unit; on success the package restarts this Agent before it gets here.
        var deadline = DateTimeOffset.UtcNow + RpcdUpdateSession.InstallGiveUp;
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (AgentSelfUpdater.ReadSetupExit(_exitPath) is { } exit)
            {
                _log?.Invoke($"[rpcd-update] Simulated PC: apt exited with code {exit}.");
                return exit;
            }
            await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
        }
        return -1;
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
            Directory.CreateDirectory(_stagingDirectory);
            var temp = _statusPath + ".tmp";
            File.WriteAllText(temp, status.ToJson());
            File.Move(temp, _statusPath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _log?.Invoke($"[rpcd-update] Simulated PC: couldn't save the update status: {ex.Message}");
        }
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
