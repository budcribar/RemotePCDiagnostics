using System.Diagnostics;
using PeakSWC.RemoteWebView.Agent;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// Fleet-agent side of <c>update_rpcd</c>. Downloads the official GitHub installer, requires a matching SHA-256,
/// installs silently without replacing enrollment, consent, or lifetime, then relaunches RPCD so the session reconnects.
/// Status is written where a later process can read it: Setup stops this service. Agent.exe install, which Setup
/// runs outside this process, and the new service both seal that file so the relay's next read is terminal.
/// </summary>
internal sealed class RpcdRemoteUpdater : IRpcdHubUpdater, IDisposable
{
    private readonly RpcdUpdateSession _session;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly Func<string?> _installedVersion;
    private readonly Func<IDisposable?> _holdUpdateLock;
    private readonly Func<IReadOnlyList<string>?> _relaunchArguments;
    private readonly Func<string?> _configuredServer;
    private readonly string _stagingDirectory;
    private readonly string _statusPath;
    private readonly string _lockPath;
    private readonly Action<string>? _log;
    private readonly bool _secureStaging;
    private readonly object _stagingGate = new();
    private string? _stagingError;
    private bool _restored;
    private readonly TimeSpan _waitLimit;
    private readonly TimeSpan _waitHeartbeat;
    private readonly TimeSpan _installTimeout;
    private readonly AwakeCoordinator? _awake;
    private string? _heldAwakeWorkId;

    /// <summary>
    /// The service and elevated helper share the update status and a lock file in the admin-only staging folder.
    /// </summary>
    public RpcdRemoteUpdater(
        Func<string?> installedVersion,
        Func<IReadOnlyList<string>?> relaunchArguments,
        Action<string>? log,
        HttpClient? http = null,
        string? stagingDirectory = null,
        Func<string?>? configuredServer = null,
        Func<IDisposable?>? holdUpdateLock = null,
        TimeSpan? waitLimit = null,
        TimeSpan? waitHeartbeat = null,
        TimeSpan? installTimeout = null,
        AwakeCoordinator? awake = null)
    {
        _waitLimit = waitLimit ?? RpcdUpdateSession.WaitLimit;
        _waitHeartbeat = waitHeartbeat ?? RpcdUpdateSession.WaitHeartbeat;
        _installTimeout = installTimeout ?? RpcdUpdateSession.InstallGiveUp;
        _awake = awake;
        if (_awake is not null)
            _awake.ResumedFromSleep += OnResumeFromSleep;
        _installedVersion = installedVersion;
        _holdUpdateLock = holdUpdateLock ?? (() => UpdateBusyLock.TryHold(TimeSpan.FromSeconds(2)));
        _relaunchArguments = relaunchArguments;
        _configuredServer = configuredServer ?? (() => null);
        _log = log;
        _ownsHttp = http is null;
        _http = http ?? new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromMinutes(10),
        };
        _stagingDirectory = stagingDirectory ?? AgentSelfUpdater.StagingDirectory();
        _statusPath = Path.Combine(_stagingDirectory, "rpcd-update-status.json");
        _lockPath = Path.Combine(_stagingDirectory, "rpcd-update.lock");
        _session = new RpcdUpdateSession(Persist);
        _secureStaging = stagingDirectory is null;
        _ = TryPrepareStaging();
    }

    /// <summary>
    /// Secures the staging folder (and loads the saved status the first time it works). Run again on every start and, after a
    /// failure, on every read, so one failure at service start does not turn updates off until the service restarts.
    /// </summary>
    private bool TryPrepareStaging()
    {
        lock (_stagingGate)
        {
            try
            {
                if (_secureStaging)
                    AgentSelfUpdater.PrepareStaging(_stagingDirectory, _log);
                if (!_restored)
                {
                    Restore();
                    _restored = true;
                }
                if (_stagingError is not null)
                    _log?.Invoke("[rpcd-update] Update staging is secured again.");
                _stagingError = null;
                return true;
            }
            catch (Exception ex)
            {
                if (_stagingError != ex.Message)
                    _log?.Invoke($"[rpcd-update] Could not secure update staging: {ex.Message}");
                _stagingError = ex.Message;
                return false;
            }
        }
    }

    private RpcdUpdateStatus StagingRefusal(string? requestId) => new()
    {
        RequestId = string.IsNullOrWhiteSpace(requestId) ? Guid.NewGuid().ToString("N") : requestId,
        Stage = RpcdUpdateStages.Refused,
        Terminal = true,
        Error = _stagingError,
        Detail = _stagingError,
        UpdatedUtc = DateTimeOffset.UtcNow,
    };

    public RpcdUpdateStatus? Current(string? requestId)
    {
        if (_stagingError is not null && !TryPrepareStaging())
            return StagingRefusal(requestId);
        LoadShared();
        var before = ReadSavedStatus();
        var current = _session.Current(
            requestId,
            InstalledHostVersion(),
            DateTimeOffset.UtcNow,
            ReadInstalledAgentProductVersion(),
            ReadInstallDiagnostics,
            _installTimeout);
        if (current is { Terminal: true }
            && before is { Terminal: false }
            && string.Equals(before.RequestId, current.RequestId, StringComparison.Ordinal))
        {
            _log?.Invoke($"[rpcd-update] Finalizing timed-out or completed update {current.RequestId} as {current.Stage}.");
            Persist(current);
        }
        return current;
    }

    public RpcdUpdateStatus? Running() =>
        ReadSavedStatus() is { Terminal: false } && Current(null) is { Terminal: false } status ? status : null;

    /// <summary>
    /// Starts an update unless something is running. The app's pipe request carries its own busy reason. For every request the
    /// agent also takes <see cref="UpdateBusyLock"/> and keeps it until Setup returns, so a hub command (whose busy reason is
    /// empty) cannot run while the app holds it.
    /// </summary>
    /// <param name="waitIfBusy">
    /// When the app holds the lock, accept the update as <see cref="RpcdUpdateStages.Waiting"/> and start it once the lock is free
    /// (within <see cref="RpcdUpdateSession.WaitLimit"/>) instead of refusing. Hub commands wait; the app's own Update button refuses.
    /// </param>
    public RpcdUpdateStatus Start(RpcdUpdateRequest request, IReadOnlyList<string>? relaunch, bool waitIfBusy = false)
    {
        if (!TryPrepareStaging())
            return StagingRefusal(null);

        var busyLock = _holdUpdateLock();
        var waitForLock = false;
        if (busyLock is null && string.IsNullOrWhiteSpace(request.BusyReason))
        {
            request = request with { BusyReason = RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Busy") };
            waitForLock = waitIfBusy;
        }

        bool started;
        RpcdUpdateStatus status;
        var now = DateTimeOffset.UtcNow;
        using (var crossProcess = AcquireLock())
        {
            if (crossProcess is null)
            {
                busyLock?.Dispose();
                var checking = RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Update.AnotherRequestChecking");
                return new RpcdUpdateStatus
                {
                    RequestId = Guid.NewGuid().ToString("N"),
                    Stage = RpcdUpdateStages.Refused,
                    Channel = RpcdGitHubRelease.NormalizeChannel(request.Channel),
                    Terminal = true,
                    Error = checking,
                    Detail = checking,
                    UpdatedUtc = now,
                };
            }
            LoadShared();
            now = DateTimeOffset.UtcNow;
            started = _session.TryBegin(request, now, out status, waitForLock);
        }
        if (!started)
        {
            busyLock?.Dispose();
            return status;
        }
        if (waitForLock)
            request = request with { BusyReason = null };

        var relaunchArgs = relaunch is { Count: > 0 } ? relaunch : _relaunchArguments();
        if (relaunchArgs is not null && !SessionLaunchOptions.IsRestartCommandLine(relaunchArgs))
        {
            _log?.Invoke("[rpcd-update] Ignoring a relaunch command line that is not a session restart.");
            relaunchArgs = null;
        }

        // Setup never starts the app. Its runasoriginaluser start would inherit an elevated helper's token, and in the service it
        // would land on Session 0. The agent starts the app un-elevated in the user's session instead (PendingAppRelaunch):
        // the new agent service does it when Setup restarts it, or this process does when Setup returns.
        RpcdUpdateRun NewRun(DateTimeOffset at) => new()
        {
            Http = _http,
            InstalledVersion = _installedVersion() ?? "",
            ReadInstalledVersion = _installedVersion,
            StagingDirectory = _stagingDirectory,
            RelaunchArguments = null,
            UtcNow = at,
            IsPersistentAgentInstalled = PersistentAgentInstalled,
            ReadInstalledAgentVersion = ReadInstalledAgentProductVersion,
            InstallTimeout = _installTimeout,
            IsSetupProcessRunning = IsSetupProcessRunning,
            ReadSetupExitCode = () => AgentSelfUpdater.ReadSetupExit(Path.Combine(_stagingDirectory, ScheduledSetup.ExitCodeFileName)),
            RunInstaller = (install, ct) => RunInstallerAsync(install, relaunchArgs, ct),
        };
        var run = NewRun(now);
        var requestId = status.RequestId;
        _ = Task.Run(async () =>
        {
            try
            {
                if (busyLock is null && waitForLock)
                {
                    _log?.Invoke($"[rpcd-update] Remote PC Diagnostics is busy. Update {requestId} waits for it to finish.");
                    busyLock = await WaitForLockAsync(requestId).ConfigureAwait(false);
                    if (busyLock is null)
                        return;
                    _log?.Invoke($"[rpcd-update] Remote PC Diagnostics is free. Update {requestId} starts.");
                    run = NewRun(DateTimeOffset.UtcNow);
                }
                await _session.ExecuteAsync(request, run, CancellationToken.None).ConfigureAwait(false);
            }
            finally
            {
                busyLock?.Dispose();
            }
        });
        return status;
    }

    /// <summary>
    /// Holds a waiting update until <see cref="UpdateBusyLock"/> is free, it is cancelled, or the wait limit passes. Returns the held
    /// lock with the update moved on to checking, or null when it must not install (cancelled, gave up, or replaced).
    /// </summary>
    private async Task<IDisposable?> WaitForLockAsync(string requestId)
    {
        var started = DateTimeOffset.UtcNow;
        var lastTouch = started;
        while (true)
        {
            // The lock attempt itself blocks for a moment (two seconds for the real lock), so this loop never spins.
            var held = _holdUpdateLock();
            var now = DateTimeOffset.UtcNow;
            if (held is not null)
            {
                if (_session.TryLeaveWaiting(requestId, now))
                    return held;
                held.Dispose();
                return null;
            }
            if (now - started >= _waitLimit)
            {
                if (_session.GiveUpWaiting(requestId, now))
                    _log?.Invoke($"[rpcd-update] Update {requestId} gave up: still busy after {_waitLimit.TotalMinutes:0} minutes.");
                return null;
            }
            if (now - lastTouch >= _waitHeartbeat)
            {
                lastTouch = now;
                if (!_session.TouchWaiting(requestId, now, now - started))
                    return null;
            }
            else if (_session.Current(requestId, null, now) is not { Stage: RpcdUpdateStages.Waiting })
            {
                return null; // cancelled
            }
            await Task.Delay(TimeSpan.FromMilliseconds(250)).ConfigureAwait(false);
        }
    }

    /// <summary>Cancels an update that is still waiting. Returns its progress after the call, or null when there is no such update.</summary>
    public UpdateRpcdProgress? Cancel(string? requestId)
    {
        if (!TryPrepareStaging())
            return null;
        RpcdUpdateStatus? status;
        using (AcquireLock())
        {
            LoadShared();
            status = _session.CancelWaiting(string.IsNullOrWhiteSpace(requestId) ? null : requestId, DateTimeOffset.UtcNow);
        }
        if (status is { Stage: RpcdUpdateStages.Cancelled })
            _log?.Invoke($"[rpcd-update] Update {status.RequestId} was cancelled while waiting.");
        return status is null ? null : ToProto(status);
    }

    public async Task HandleHubAsync(
        UpdateRpcdCommand command,
        Func<UpdateRpcdProgress, CancellationToken, Task> report,
        CancellationToken reportCt)
    {
        var request = new RpcdUpdateRequest(
            command.Channel,
            string.IsNullOrWhiteSpace(command.Version) ? null : command.Version,
            command.Approved,
            string.IsNullOrWhiteSpace(command.ApprovedBy) ? null : command.ApprovedBy,
            BusyReason: null);
        var status = Start(request, relaunch: null, waitIfBusy: true);
        await ReportAsync(report, status, reportCt).ConfigureAwait(false);
        while (!status.Terminal && !reportCt.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(1), reportCt).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            var next = Current(status.RequestId) ?? status;
            if (next.Stage != status.Stage || next.Percent != status.Percent || next.Detail != status.Detail || next.Terminal)
            {
                status = next;
                await ReportAsync(report, status, reportCt).ConfigureAwait(false);
            }
        }
    }

    public UpdateRpcdProgress ToProgress(string? requestId)
    {
        var status = Current(string.IsNullOrWhiteSpace(requestId) ? null : requestId);
        if (status is null)
        {
            return new UpdateRpcdProgress
            {
                RequestId = requestId ?? "",
                Stage = RpcdUpdateStages.Idle,
                Detail = "No RPCD update has been requested.",
                Terminal = false,
            };
        }
        return ToProto(status);
    }

    public void Dispose()
    {
        if (_awake is not null)
            _awake.ResumedFromSleep -= OnResumeFromSleep;
        ReleaseAwakeLease();
        if (_ownsHttp)
            _http.Dispose();
    }

    private void SyncAwakeLease(RpcdUpdateStatus? status)
    {
        if (_awake is null || status is null)
            return;
        var workId = $"rpcd-update:{status.RequestId}";
        if (status.Terminal || status.Stage is RpcdUpdateStages.Idle or RpcdUpdateStages.Waiting)
        {
            ReleaseAwakeLease(workId);
            return;
        }
        var target = string.IsNullOrWhiteSpace(status.NewVersion) ? "update" : status.NewVersion.Trim();
        _heldAwakeWorkId = workId;
        _awake.Acquire(new AwakeLeaseRequest(
            WorkId: workId,
            Kind: AwakeWorkKinds.RpcdUpdate,
            Reason: $"installing RPCD update {target}",
            NeedsDisplay: false,
            ExpectedMaxSeconds: (int)AwakePolicy.UpdateAndDriverCap.TotalSeconds));
    }

    private void ReleaseAwakeLease(string? workId = null)
    {
        if (_awake is null) return;
        var id = workId ?? _heldAwakeWorkId;
        if (!string.IsNullOrWhiteSpace(id))
            _awake.Release(id);
        if (workId is null || string.Equals(workId, _heldAwakeWorkId, StringComparison.OrdinalIgnoreCase))
            _heldAwakeWorkId = null;
    }

    /// <summary>
    /// Called when Windows wakes from sleep/hibernation: records the slept minutes onto any active update so the
    /// awake-time timeout does not falsely fail while asleep, then immediately checks Setup exit / installed version.
    /// </summary>
    internal void OnResumeFromSleep(TimeSpan slept)
    {
        try
        {
            if (_stagingError is not null && !TryPrepareStaging())
                return;
            var saved = ReadSavedStatus();
            if (saved is { Terminal: false, Stage: RpcdUpdateStages.Installing or RpcdUpdateStages.Relaunching })
            {
                var addMins = slept >= TimeSpan.FromSeconds(30) ? Math.Max(1, (int)Math.Round(slept.TotalMinutes)) : 0;
                if (addMins > 0)
                {
                    var updated = saved with { SleptMinutes = (saved.SleptMinutes ?? 0) + addMins };
                    _session.Restore(updated);
                    WriteAtomically(_statusPath, updated.ToJson(), "update status");
                    _log?.Invoke($"[rpcd-update] PC slept {addMins} min during {saved.Stage} (total slept {updated.SleptMinutes} min); re-checking completion.");
                }
                RefreshCompletion();
            }
        }
        catch (Exception ex)
        {
            _log?.Invoke($"[rpcd-update] Post-resume check failed: {ex.Message}");
        }
    }

    private async Task<int> RunInstallerAsync(RpcdPreparedInstall install, IReadOnlyList<string>? relaunch, CancellationToken ct)
    {
        // Checked again right before Setup starts: the files sat in the staging folder since the download.
        await UpdatePublisher.VerifyAsync(install.InstallerPath, ct).ConfigureAwait(false);
        if (install.AgentMsiPath is { } agentMsiPath)
            await UpdatePublisher.VerifyAsync(agentMsiPath, ct).ConfigureAwait(false);
        // Save only when Setup is about to start so a refused update does not restart the app.
        if (relaunch is not null)
            PendingAppRelaunch.Save(_stagingDirectory, relaunch);

        // Session 0 (the agent service) can end the Host and still wait for Setup. The elevated helper is in the
        // Host's kill-on-close job, so it must not: Setup's script closes the Host after Setup has left that job.
        // Either way the Host has to be gone before Setup initializes. /SUPPRESSMSGBOXES answers the AppMutex
        // prompt with Cancel, and that Abort is exit code 1, before CloseApplications runs.
        if (RpcdSetupLog.CanCloseHostBeforeSetup(OperatingSystem.IsWindows() ? Process.GetCurrentProcess().SessionId : -1))
            RpcdHostShutdown.CloseRunningHost(_log);
        else
            _log?.Invoke("[rpcd-update] Leaving Remote PC Diagnostics running until Setup has started. Setup closes it.");

        // Cleared before Setup stops this service, so a crash during the hand-off does not start a second copy
        // that exits 0 and stays stopped. StartAndWait puts the actions back when Setup returns. Setup also puts
        // them back and starts the service, including when this process has already been stopped.
        AgentServiceRecovery.ClearFailureRestart(_log);
        var exit = await AgentSelfUpdater.StartAndWaitAsync(install.InstallerPath, install.Arguments, _stagingDirectory, _log, ct)
            .ConfigureAwait(false);
        var meaning = InnoSetupExitCodes.Describe(exit);
        _log?.Invoke($"[rpcd-update] Installer exited with code {exit} ({meaning}).");
        var tail = RpcdSetupLog.ReadTail(Path.Combine(_stagingDirectory, RpcdSetupLog.FileName));
        if (!string.IsNullOrWhiteSpace(tail))
            _log?.Invoke("[rpcd-update] Installer log (tail):" + Environment.NewLine + tail);
        // Setup closed the app. After a good install the restarted agent service usually starts it first; after a failed one the
        // previous build is still there. Either way the request is claimed once, so the app is started once and the file is gone.
        if (relaunch is not null)
            await ResumeRelaunchAsync().ConfigureAwait(false);
        return exit;
    }

    private async Task ResumeRelaunchAsync()
    {
        Process? started = null;
        string? startError = null;
        Func<string, string, string?> startHost = (hostExe, commandLine) =>
        {
            try
            {
                if (!OperatingSystem.IsWindows())
                    return "The app can only be started on Windows.";
                var workDir = Path.GetDirectoryName(hostExe) ?? AppContext.BaseDirectory;
                if (Process.GetCurrentProcess().SessionId == 0)
                {
                    var (proc, error) = Win32Session.StartInActiveUserSession(hostExe, commandLine, workDir, preferElevatedToken: false, createNoWindow: false);
                    proc?.Dispose();
                    return proc is null ? error ?? RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.FailedToStart") : null;
                }
                // The elevated helper: start the app with the signed-in user's shell token, never this process's elevated one.
                var args = SplitRestartCommandLine(commandLine, hostExe);
                if (args is null)
                    return "The relaunch command line could not be read.";
                started = UnelevatedProcess.StartAsync(hostExe, args, workDir, log: null).GetAwaiter().GetResult();
                return null;
            }
            catch (Exception ex)
            {
                startError = ex.Message;
                return ex.Message;
            }
        };
        await Task.Run(() => PendingAppRelaunch.TryResume(_stagingDirectory, _configuredServer(), startHost, _log)).ConfigureAwait(false);
        started?.Dispose();
        if (startError is not null)
            _log?.Invoke($"[rpcd-update] Could not start Remote PC Diagnostics again: {startError}");
    }

    /// <summary>
    /// The arguments after the exe in a command line <see cref="WindowsCommandLine.Join"/> built from a restart command line.
    /// Restart arguments never hold spaces or quotes (<see cref="SessionLaunchOptions.IsRestartCommandLine"/>), so splitting on spaces is exact.
    /// </summary>
    internal static IReadOnlyList<string>? SplitRestartCommandLine(string commandLine, string hostExe)
    {
        var quoted = WindowsCommandLine.Join([hostExe]);
        if (!commandLine.StartsWith(quoted, StringComparison.OrdinalIgnoreCase))
            return null;
        var args = commandLine[quoted.Length..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return SessionLaunchOptions.IsRestartCommandLine(args) ? args : null;
    }

    /// <summary>Reads the update status shared with the other agent process, attaching Setup/MSI exit codes written after service restart.</summary>
    private void LoadShared()
    {
        try
        {
            if (ReadFileTextWithRetry(_statusPath) is { } json && RpcdUpdateStatus.Parse(json) is { } parsed)
                _session.Adopt(FinishFromSetupExit(AttachExitCodes(parsed)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _log?.Invoke($"[rpcd-update] Could not read the saved update status: {ex.Message}");
        }
    }

    /// <summary>An exclusive handle on the lock file while one process decides whether to start, or null after a few seconds of waiting.</summary>
    private FileStream? AcquireLock()
    {
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (true)
        {
            try
            {
                Directory.CreateDirectory(_stagingDirectory);
                return new FileStream(_lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException) when (DateTime.UtcNow < deadline)
            {
                Thread.Sleep(100);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _log?.Invoke($"[rpcd-update] Could not take the update lock: {ex.Message}");
                return null;
            }
        }
    }

    private void Restore()
    {
        try
        {
            if (!File.Exists(_statusPath))
                return;
            var original = RpcdUpdateStatus.Parse(File.ReadAllText(_statusPath));
            if (original is null)
                return;
            // This process is the service, so a version that now matches was installed and the service is up.
            var withExits = AttachExitCodes(original);
            var status = RpcdUpdateSeal.Seal(
                FinishFromSetupExit(withExits) ?? withExits,
                InstalledHostVersion(),
                serviceRunning: true,
                DateTimeOffset.UtcNow,
                ReadInstalledAgentProductVersion(),
                ReadInstallDiagnostics());
            if (status is { Terminal: false }
                && status.Stage is not (RpcdUpdateStages.Installing or RpcdUpdateStages.Relaunching)
                && !IsOtherProcessAlive(status.OwnerPid))
            {
                var error = RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Update.StoppedBeforeInstaller");
                status = status with
                {
                    Stage = RpcdUpdateStages.Failed,
                    Terminal = true,
                    Error = error,
                    Detail = error,
                    UpdatedUtc = DateTimeOffset.UtcNow,
                };
            }
            _session.Restore(status);
            var reconciled = _session.Current(null, InstalledHostVersion(), DateTimeOffset.UtcNow, ReadInstalledAgentProductVersion(), ReadInstallDiagnostics, _installTimeout);
            if (reconciled is not null && (reconciled.Stage != original.Stage || reconciled.Terminal != original.Terminal))
                Persist(reconciled);
            // If Setup restarted this Agent service while the update is still non-terminal, re-acquire the keep-awake lease.
            SyncAwakeLease(reconciled ?? status);
        }
        catch (Exception ex)
        {
            _log?.Invoke($"[rpcd-update] Could not read the saved update status: {ex.Message}");
        }
    }

    /// <summary>
    /// An <c>installing</c> status whose Setup already wrote a failed exit code, made final and saved. This is how a hub update
    /// from the elevated helper ends: Setup closes the app, which ends the helper before Setup returns.
    /// </summary>
    private RpcdUpdateStatus? FinishFromSetupExit(RpcdUpdateStatus? status)
    {
        if (status is null || status.Terminal || status.Stage is not (RpcdUpdateStages.Installing or RpcdUpdateStages.Relaunching))
            return status;
        var exit = AgentSelfUpdater.ReadSetupExit(Path.Combine(_stagingDirectory, ScheduledSetup.ExitCodeFileName));
        if (exit is null)
            return status;
        if (exit == 0)
        {
            var agentChecked = RpcdUpdateSeal.ApplyZeroExitAgentCheck(status, exit, InstalledHostVersion(), ReadInstalledAgentProductVersion(), DateTimeOffset.UtcNow);
            if (agentChecked.Terminal)
            {
                _log?.Invoke("[rpcd-update] Setup exited 0 but the agent service is not the target build.");
                Persist(agentChecked);
            }
            return agentChecked;
        }
        var finished = RpcdUpdateSeal.ApplySetupExit(
            status,
            exit,
            InstalledHostVersion(),
            RpcdSetupLog.ReadTail(Path.Combine(_stagingDirectory, RpcdSetupLog.FileName)),
            DateTimeOffset.UtcNow);
        if (finished.Terminal)
        {
            _log?.Invoke($"[rpcd-update] Setup exited with code {exit} after the agent that started it had stopped. Recording the failure.");
            Persist(finished);
        }
        return finished;
    }

    private void Persist(RpcdUpdateStatus status)
    {
        try
        {
            if (File.Exists(_statusPath)
                && RpcdUpdateStatus.Parse(File.ReadAllText(_statusPath)) is { } onDisk
                && RpcdUpdateSeal.KeepSealedSuccess(onDisk, status))
            {
                _log?.Invoke("[rpcd-update] The installed update was already recorded as succeeded. Leaving that status in place.");
                return;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The write below is this process's copy.
        }
        WriteAtomically(_statusPath, status.ToJson(), "update status");
        SyncAwakeLease(status);
        if (status.Terminal)
            TryWriteLastUpdate(status);
    }

    /// <summary>
    /// Reads Setup's exit file and the Agent MSI exit file onto an <c>installing</c> snapshot, then seals it.
    /// Called on each relay connect: the service that Setup restarted comes up before those files exist.
    /// </summary>
    internal void RefreshCompletion()
    {
        try
        {
            if (_stagingError is not null && !TryPrepareStaging())
                return;
            if (!File.Exists(_statusPath))
                return;
            var parsed = RpcdUpdateStatus.Parse(File.ReadAllText(_statusPath));
            if (parsed is null)
                return;
            var withExits = AttachExitCodes(parsed);
            var done = RpcdUpdateSeal.Seal(withExits, InstalledHostVersion(), serviceRunning: true, DateTimeOffset.UtcNow, ReadInstalledAgentProductVersion(), ReadInstallDiagnostics());
            var changed = done.Stage != parsed.Stage || done.Terminal != parsed.Terminal
                || done.InstallerExitCode != parsed.InstallerExitCode || done.AgentMsiExitCode != parsed.AgentMsiExitCode;
            if (changed)
            {
                _session.Adopt(done);
                Persist(done);
            }
            else if (done.Terminal)
            {
                TryWriteLastUpdate(done);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _log?.Invoke($"[rpcd-update] Could not record the last update: {ex.Message}");
        }
    }

    internal RpcdUpdateStatus AttachExitCodes(RpcdUpdateStatus status)
    {
        if (status.InstallerExitCode is null)
        {
            // The agent that started Setup deletes the exit file once it has read it, and can be stopped before it saves the result.
            var setup = AgentSelfUpdater.ReadSetupExit(Path.Combine(_stagingDirectory, ScheduledSetup.ExitCodeFileName))
                ?? RpcdSetupLog.ReadSetupSuccess(RpcdSetupLog.ReadTail(Path.Combine(_stagingDirectory, RpcdSetupLog.FileName)));
            if (setup is not null)
                status = status with { InstallerExitCode = setup };
        }
        if (status.UpdateAgent && status.AgentMsiExitCode is null)
        {
            var msi = RpcdUpdateSeal.ReadExitCodeFile(Path.Combine(_stagingDirectory, RpcdUpdateSeal.AgentMsiExitFileName));
            if (msi is null)
            {
                var log = RpcdSetupLog.ReadTail(Path.Combine(_stagingDirectory, RpcdSetupLog.FileName));
                msi = RpcdSetupLog.ReadAgentMsiExit(log);
            }
            if (msi is not null)
                status = status with { AgentMsiExitCode = msi };
        }
        return status;
    }

    private void TryWriteLastUpdate(RpcdUpdateStatus status)
    {
        var record = AgentLastUpdateRecord.FromStatus(status, InstalledHostVersion(), ReadInstalledAgentProductVersion(), DateTimeOffset.UtcNow);
        if (record is null)
            return;
        try
        {
            var path = _secureStaging
                ? AgentLayout.LastUpdatePath()
                : Path.Combine(_stagingDirectory, AgentLayout.LastUpdateFileName);
            if (AgentLastUpdateRecord.Parse(File.Exists(path) ? File.ReadAllText(path) : null) is { } existing
                && existing.RequestId == record.RequestId
                && existing.Outcome == record.Outcome)
                return;
            if (_secureStaging)
                AgentPaths.WriteLastUpdate(record);
            else
                WriteAtomically(path, record.ToJson(), "last update");
        }
        catch (Exception ex)
        {
            _log?.Invoke($"[rpcd-update] Could not save the last update: {ex.Message}");
        }
    }

    /// <summary>
    /// Called from <c>Agent.exe install</c> after Setup has copied the new files. This process is not the agent
    /// that launched Setup, so the result is recorded even when that agent has already been stopped.
    /// </summary>
    internal static void SealStatusFile(string? installedVersion, bool serviceRunning, Action<string>? log)
    {
        try
        {
            var path = Path.Combine(AgentSelfUpdater.StagingDirectory(), RpcdUpdateSeal.FileName);
            if (!File.Exists(path))
                return;
            var parsed = RpcdUpdateStatus.Parse(File.ReadAllText(path));
            if (parsed is null)
                return;
            var done = RpcdUpdateSeal.Seal(parsed, installedVersion, serviceRunning, DateTimeOffset.UtcNow, ReadInstalledAgentProductVersion());
            if (RpcdUpdateSeal.KeepSealedSuccess(parsed, done))
                return;
            if (done.Stage == parsed.Stage && done.Terminal == parsed.Terminal)
                return;
            RemotePCDiagnostics.Core.AtomicFile.WriteAllText(path, done.ToJson(), createDirectory: true);
            log?.Invoke($"[rpcd-update] Recorded {done.Stage} after install.");
            if (done.Terminal)
            {
                var record = AgentLastUpdateRecord.FromStatus(done, installedVersion, ReadInstalledAgentProductVersion(), DateTimeOffset.UtcNow);
                if (record is not null)
                    AgentPaths.WriteLastUpdate(record);
            }
        }
        catch (Exception ex)
        {
            log?.Invoke($"[rpcd-update] Could not record the update result after install: {ex.Message}");
        }
    }

    private RpcdUpdateStatus? ReadSavedStatus()
    {
        try
        {
            var json = ReadFileTextWithRetry(_statusPath);
            return json is null ? null : RpcdUpdateStatus.Parse(json);
        }
        catch { return null; }
    }

    private static string? ReadFileTextWithRetry(string path)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                if (!File.Exists(path)) return null;
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream);
                return reader.ReadToEnd();
            }
            catch (Exception ex) when (attempt < 5 && ex is IOException)
            {
                Thread.Sleep(5);
            }
        }
    }

    private RpcdInstallDiagnostics ReadInstallDiagnostics() => new(
        SetupProcessRunning: IsSetupProcessRunning(),
        SetupExitCode: AgentSelfUpdater.ReadSetupExit(Path.Combine(_stagingDirectory, ScheduledSetup.ExitCodeFileName)),
        InstallerLogTail: RpcdSetupLog.ReadTail(Path.Combine(_stagingDirectory, RpcdSetupLog.FileName)));

    private static bool IsSetupProcessRunning()
    {
        try
        {
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    if (p.ProcessName.StartsWith("RemotePCDiagnostics-Setup", StringComparison.OrdinalIgnoreCase))
                        return true;
                }
                catch { }
                finally { p.Dispose(); }
            }
        }
        catch { }
        return false;
    }

    private string? InstalledHostVersion()
    {
        if (!_secureStaging)
            return _installedVersion();
        var host = AgentPaths.GetInstalledHostProductVersion();
        return string.IsNullOrWhiteSpace(host) ? _installedVersion() : host;
    }

    private void WriteAtomically(string path, string json, string what)
    {
        var temp = $"{path}.{Environment.ProcessId}.{Guid.NewGuid():N}.tmp";
        try
        {
            Directory.CreateDirectory(_stagingDirectory);
            File.WriteAllText(temp, json);
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    File.Move(temp, path, overwrite: true);
                    return;
                }
                catch (IOException) when (attempt < 5)
                {
                    Thread.Sleep(5);
                }
            }
        }
        catch (Exception ex)
        {
            try { if (File.Exists(temp)) File.Delete(temp); } catch { }
            _log?.Invoke($"[rpcd-update] Could not save the {what}: {ex.Message}");
        }
    }

    /// <summary>True when the update's owner is another agent process that is still running, so its download is not dead.</summary>
    private static bool IsOtherProcessAlive(int? pid)
    {
        if (pid is not > 0 || pid == Environment.ProcessId)
            return false;
        try
        {
            using var process = Process.GetProcessById(pid.Value);
            return !process.HasExited && string.Equals(process.ProcessName, Process.GetCurrentProcess().ProcessName, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static async Task ReportAsync(Func<UpdateRpcdProgress, CancellationToken, Task> report, RpcdUpdateStatus status, CancellationToken ct)
    {
        try
        {
            await report(ToProto(status), ct).ConfigureAwait(false);
        }
        catch
        {
            // The relay stream can drop while Setup is still running. The status file remains.
        }
    }

    internal static UpdateRpcdProgress ToProto(RpcdUpdateStatus status)
    {
        var progress = new UpdateRpcdProgress
        {
            RequestId = status.RequestId ?? "",
            Stage = status.Stage ?? "",
            Detail = status.Detail ?? "",
            Percent = status.Percent ?? 0,
            OldVersion = status.OldVersion ?? "",
            NewVersion = status.NewVersion ?? "",
            Terminal = status.Terminal,
            Error = status.Error ?? "",
            Channel = status.Channel ?? "",
            InstallerLog = status.InstallerLog ?? "",
            OldAgentVersion = status.OldAgentVersion ?? "",
            AgentVersion = status.AgentVersion ?? "",
        };
        if (status.InstallerExitCode is int exitCode)
            progress.InstallerExitCode = exitCode;
        return progress;
    }

    /// <summary>The persistent service executable, not the copy of Agent.exe that ships inside the desktop app.</summary>
    internal static bool PersistentAgentInstalled()
    {
        try { return File.Exists(AgentLayout.DefaultAgentExe()); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    internal static string? ReadInstalledAgentProductVersion() =>
        RpcdProductVersion.ReadFile(AgentLayout.DefaultAgentExe());

    /// <summary>The restart command line for the session the app published, so Setup brings that same session back.</summary>
    public static IReadOnlyList<string>? RelaunchForActiveSession(string? configuredServer) =>
        RelaunchForActiveSession(configuredServer, AgentLayout.ActiveSessionPath(), IsHostProcessAlive, DateTimeOffset.UtcNow, RecordWrittenByHost);

    /// <summary>
    /// The restart command line from the session file at <paramref name="path"/>, only while the Host that wrote it still runs.
    /// A file left behind by a Host that crashed would otherwise reopen the app into a session that is gone.
    /// </summary>
    /// The remote user who had control when the update started gets it back when the relaunched app's page rejoins.
    /// <param name="writtenByHost">Whether the file at the path belongs to the account the Host process runs as. The sessions folder lets
    /// every user add files, so a record another account planted (naming someone else's Host) is ignored.</param>
    internal static IReadOnlyList<string>? RelaunchForActiveSession(string? configuredServer, string path, Func<int, bool> hostAlive, DateTimeOffset nowUtc,
        Func<string, int, bool>? writtenByHost = null)
    {
        if (!Uri.TryCreate(configuredServer, UriKind.Absolute, out var server))
            return null;
        if (!File.Exists(path))
            return null;
        ActiveSessionInfo? info;
        try
        {
            info = ActiveSessionInfo.Parse(File.ReadAllText(path));
        }
        catch
        {
            return null;
        }
        if (info is null || !string.Equals(info.Mode, "Remote", StringComparison.OrdinalIgnoreCase))
            return null;
        if (!info.Running || info.ProcessId <= 0 || !hostAlive(info.ProcessId))
            return null;
        if (writtenByHost is not null && !writtenByHost(path, info.ProcessId))
            return null;
        if (!Guid.TryParse(info.SessionId, out var sessionId) || sessionId == Guid.Empty)
            return null;
        var giveControl = SessionAudit.HadControl(info.RemoteControl, info.RemoteLeftInControlUtc, nowUtc);
        var args = SessionLaunchOptions.RestartArguments(server, sessionId, info.Unattended, info.Voice, info.Group, info.Admin, giveControl, info.Requester);
        return SessionLaunchOptions.IsRestartCommandLine(args) ? args : null;
    }

    /// <summary>
    /// The record is a plain file (not a link) owned by the user the Host process runs as. Only that user, Administrators and SYSTEM
    /// may change a file in the sessions folder (CREATOR OWNER), so this ties the record to that Host.
    /// </summary>
    private static bool RecordWrittenByHost(string path, int processId)
    {
        if (!OperatingSystem.IsWindows())
            return false;
        try
        {
            var file = new FileInfo(path);
            if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
                return false;
            var owner = file.GetAccessControl(System.Security.AccessControl.AccessControlSections.Owner)
                .GetOwner(typeof(System.Security.Principal.SecurityIdentifier)) as System.Security.Principal.SecurityIdentifier;
            var user = ProcessUser(processId);
            return owner is not null && user is not null && owner.Equals(user);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.Security.SecurityException)
        {
            return false;
        }
    }

    private static System.Security.Principal.SecurityIdentifier? ProcessUser(int processId)
    {
        const uint ProcessQueryLimitedInformation = 0x1000;
        const uint TokenQuery = 0x0008;
        var process = OpenProcess(ProcessQueryLimitedInformation, false, (uint)processId);
        if (process == IntPtr.Zero)
            return null;
        try
        {
            if (!OpenProcessToken(process, TokenQuery, out var token) || token == IntPtr.Zero)
                return null;
            try
            {
                using var identity = new System.Security.Principal.WindowsIdentity(token);
                return identity.User;
            }
            finally
            {
                CloseHandle(token);
            }
        }
        finally
        {
            CloseHandle(process);
        }
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint processId);

    [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    private static bool IsHostProcessAlive(int processId)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            return !process.HasExited &&
                string.Equals(process.ProcessName, RpcdHostShutdown.HostProcessName, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }
}
