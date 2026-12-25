using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent;

/// <summary>The service and <c>run</c> share one loop: the relay stream, the badge file, and the desktop-install watch.</summary>
internal static class AgentRunLoop
{
    /// <summary>The installed app's folder (osquery is in it), or null when the app isn't installed.</summary>
    private static string? AppFolder()
    {
        try { return Path.GetDirectoryName(AgentPaths.TryFindLocalInstalledHostExe() ?? AgentPaths.TryFindStoreHostExe()); }
        catch { return null; }
    }

    /// <summary>"Microsoft Windows 10.0.26100" from the simulated PC's recording, or null when it can't be read.</summary>
    internal static string? RecordedOperatingSystem(AgentSimulationSettings simulation, Action<string>? log)
    {
        try
        {
            return RemotePCDiagnostics.Core.Simulation.SimulatedMachineEnvironment.OperatingSystemOf(
                RemotePCDiagnostics.Core.Recording.MachineRecording.Load(simulation.Recording).Machine);
        }
        catch (Exception ex)
        {
            log?.Invoke($"Couldn't read the Windows version from the recording: {ex.Message}");
            return null;
        }
    }

    /// <summary>
    /// The loop. A simulated PC's Agent (<see cref="AgentConfig.Simulation"/>) skips everything that would read or put back the real PC:
    /// recovery of tests interrupted on the real PC, scheduled metrics, alerts, and the watch that removes the Agent when the real
    /// app is uninstalled. (Its files are in the simulated PC's folder, so the protected state folder is skipped as for any custom config.)
    /// </summary>
    /// <returns>True when a simulated PC loaded another recording and the caller should start the loop again on the saved agent.json.</returns>
    public static async Task<bool> RunAsync(
        AgentConfig config,
        Action<string>? log,
        CancellationToken ct,
        Action<Action<bool>?>? registerPowerHandler = null)
    {
        var simulation = config.Simulation;
        // Created before anything else, so the service sets the update lock's permissions before an app can make it.
        using var updateLock = AgentUpdateLock.Create(log);
        using var awake = simulation is null && OperatingSystem.IsWindows()
            ? new RemotePCDiagnostics.Core.Session.AwakeCoordinator(log: log)
            : null;
        // Alerts are made further down; a resume also starts their look at that sleep's battery drain.
        AgentAlerts? alerts = null;
        using var powerEvents = awake is not null
            ? new AgentPowerEvents(slept => { awake.NotifyPowerResume(slept); alerts?.NotifyResume(); }, log, onSuspend: () => alerts?.NotifySleep())
            : null;
        registerPowerHandler?.Invoke(powerEvents is null ? null : isResume =>
        {
            if (isResume) powerEvents.HandleResume();
            else powerEvents.HandleSuspend();
        });
        using var updater = new RpcdRemoteUpdater(
            installedVersion: AgentPaths.GetUpdateInstalledVersion,
            relaunchArguments: () => RpcdRemoteUpdater.RelaunchForActiveSession(config.Server),
            log: log,
            configuredServer: () => config.Server,
            awake: awake);
        using var windows = OperatingSystem.IsWindows() ? new WindowsAgentPlatform(config.Server, log, updater, awake) : null;
        using var unix = windows is null ? new UnixAgentPlatform() : null;
        // The real Linux Agent (root service): the person's desktop through logind; a simulated PC's Agent keeps the plain Unix platform.
        var linux = OperatingSystem.IsLinux() && simulation is null ? new LinuxAgentPlatform(unix!, log) : null;
        IAgentPlatform real = (IAgentPlatform?)windows ?? (IAgentPlatform?)linux ?? unix!;
        // A simulated PC's Agent gets its own platform: the simulated PC's name and Windows version, the Simulator's app, no admin pipe.
        var simulated = simulation is null ? null
            : new SimulatedAgentPlatform(real, simulation, recordedOs: RecordedOperatingSystem(simulation, log), configuredServer: config.Server, log: log);
        IAgentPlatform platform = (IAgentPlatform?)simulated ?? real;
        // Takes %ProgramData%\RemotePCDiagnostics back and clears links or files someone else put in it, before anything is written there.
        if (OperatingSystem.IsWindows() && string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(AgentLayout.ConfigPathEnvVar)))
            try { ProtectedStateFolder.Ensure(null); } catch { }
        try { AgentPaths.EnsureSessionsDirectory(); } catch { }
        // Installs from before agent-credential.json have the token only in agent.json: copy it, so a later reinstall keeps it.
        AgentPaths.SaveCredentialBestEffort(config);
        if (simulation is null) RecoverInterruptedTests(log);
        if (simulation is null) try { windows?.ResumePendingRelaunch(); } catch { }
        // After a real restart of the simulated PC: the app's session comes back (docs/linux.md).
        try { simulated?.ResumeAfterRestart(); } catch (Exception ex) { log?.Invoke($"[restart-resume] {ex.Message}"); }
        var publisher = new AgentStatusPublisher();
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var removing = 0;
        var restartForRecording = 0;
        var recordingLoader = simulated is null ? null : new SimulatedRecordingLoader(log: log);
        // Scheduled metrics (persistent agents only): the fleet admin's schedule, a capped outbox in the protected state folder.
        AgentMetrics? metrics = null;
        // The $9 plan's Agent has no shop to send metrics or alerts to.
        var home = config.IsHomePlan && simulation is null;
        if (config.AgentLifetime != AgentLifetime.Session && (OperatingSystem.IsWindows() || linux is not null) && simulation is null && !home)
        {
            try
            {
                var metricsLog = RemotePCDiagnostics.Core.Logging.AppLoggerFactory.From(log).CreateLogger("AgentMetrics");
                if (OperatingSystem.IsWindows())
                {
                    // The sensor driver is opened for the one reading and closed again, not held for the life of the service.
                    async Task<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?> ReadSensorsAsync(CancellationToken token)
                    {
                        using var provider = AgentAdminHost.CreateWindowsSensorProvider(metricsLog, out var reader);
                        return reader is null ? null : await reader(token).ConfigureAwait(false);
                    }
                    var stateFolder = RemotePCDiagnostics.Core.ProtectedState.Folder();
                    var peakTracker = new RemotePCDiagnostics.Core.Metrics.SensorPeakTracker(
                        Path.Combine(stateFolder, "metrics-temp-peaks.json"), metricsLog);
                    metrics = new AgentMetrics(config.MachineId, stateFolder,
                        () => new RemotePCDiagnostics.Core.Metrics.CoreMetricsProbes(AppFolder(), ReadSensorsAsync, metricsLog, peakTracker: peakTracker),
                        AgentMetrics.EventLogHistory(log), AgentPaths.GetInstalledOrCachedAppVersion, log: log,
                        peakTracker: peakTracker, sampleSensors: ReadSensorsAsync,
                        historyStore: AgentMetrics.CreateEventLogHistoryStore(metricsLog));
                }
                else if (linux is not null)
                {
                    var stateFolder = Path.Combine(AgentLayout.LinuxDataDirectory, "state");
                    Directory.CreateDirectory(stateFolder);
                    var linuxHistory = new RemotePCDiagnostics.Core.History.FileHistoryStore(stateFolder);
                    var peakTracker = new RemotePCDiagnostics.Core.Metrics.SensorPeakTracker(
                        Path.Combine(stateFolder, "metrics-temp-peaks.json"), metricsLog);
                    var linuxProbes = new LinuxMetricsProbes(peakTracker: peakTracker, log: metricsLog);
                    metrics = new AgentMetrics(config.MachineId, stateFolder,
                        () => linuxProbes,
                        history: r => linuxHistory.Write(new RemotePCDiagnostics.Core.Logging.LogEntry(
                            RemotePCDiagnostics.Core.Logging.LogEventIds.TestResult,
                            RemotePCDiagnostics.Core.Logging.ResultEventLogger.LevelFor(r),
                            AgentMetrics.HistoryText(r))),
                        appVersion: () => AgentAlerts.AppVersionOrAgent(AgentPaths.GetInstalledOrCachedAppVersion(), RemotePCDiagnostics.Core.AppBuildInfo.Version),
                        power: LinuxMetricsProbes.ReadPower,
                        log: log,
                        peakTracker: peakTracker,
                        sampleSensors: _ => Task.FromResult<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?>(linuxProbes.ReadSensorsSnapshot()),
                        historyStore: linuxHistory);
                }
            }
            catch (Exception ex) { log?.Invoke($"Scheduled metrics unavailable: {ex.Message}"); }
        }
        // Alerts (persistent agents): Windows watches its event logs and reads levels; the real Linux Agent reads the levels (disks, memory,
        // power) and /var/run/reboot-required (LinuxAlertReadings). An outbox in the protected state folder.
        if (config.AgentLifetime != AgentLifetime.Session && (OperatingSystem.IsWindows() || linux is not null) && simulation is null && !home)
        {
            try
            {
                // Linux keeps the Agent's state with its agent.json (/var/lib/remotepcdiagnostics), not under /usr/share.
                var alertState = linux is not null ? Path.Combine(AgentLayout.LinuxDataDirectory, "state") : RemotePCDiagnostics.Core.ProtectedState.Folder();
                Directory.CreateDirectory(alertState);
                alerts = new AgentAlerts(alertState,
                    () => AgentAlerts.AppVersionOrAgent(AgentPaths.GetInstalledOrCachedAppVersion(), RemotePCDiagnostics.Core.AppBuildInfo.Version), log: log);
            }
            catch (Exception ex) { log?.Invoke($"Alerts unavailable: {ex.Message}"); }
        }
        // A simulated PC is uninstalled with the Simulator's own uninstaller and updated with the Simulator's own Setup.
        using var simulatedUpdater = simulation is null ? null : new SimulatedRpcdUpdater(simulation, config.Server, log,
            package: OperatingSystem.IsLinux() ? SimulatorPackage.LinuxDeb : SimulatorPackage.WindowsSetup);
        // The real Linux Agent installs and removes the app package with apt (the app and the Agent are one package).
        using var linuxUpdater = linux is not null && OperatingSystem.IsLinux() ? new LinuxRpcdUpdater(log) : null;
        IRpcdHubUpdater hubUpdater = (IRpcdHubUpdater?)simulatedUpdater ?? (IRpcdHubUpdater?)linuxUpdater ?? updater;
        using var uninstaller = simulation is not null
            ? new RpcdRemoteUninstaller(log: log, executeUninstall: (targets, token) => AgentSimulatedHost.RemoteUninstallAsync(targets, log, token))
            : linux is not null && OperatingSystem.IsLinux()
                ? new RpcdRemoteUninstaller(log: log, executeUninstall: (targets, _) => Task.FromResult(LinuxAgentService.RemoteUninstall(targets)))
                : new RpcdRemoteUninstaller(log: log);
        using var trayLauncher = new AgentTrayLauncher(log);
        var worker = new AgentHubWorker(config, platform, new AgentSessionOptions
        {
            Metrics = metrics,
            Alerts = alerts,
            Log = log,
            LinkChanged = (connected, group) =>
            {
                publisher.Publish(connected, group);
                trayLauncher.OnLinkChanged(connected);
            },
            ReleaseAnnounced = (stable, prerelease) => publisher.PublishRelease(stable, prerelease),
            UpdateRpcd = hubUpdater.HandleHubAsync,
            ReadUpdateRpcd = requestId => hubUpdater.ToProgress(requestId),
            CancelUpdateRpcd = requestId => hubUpdater.Cancel(requestId),
            RunningUpdate = hubUpdater.Running,
            UninstallRpcd = uninstaller.HandleHubAsync,
            ReadUninstallRpcd = requestId => uninstaller.ToProgress(requestId),
            CancelUninstallRpcd = requestId => uninstaller.Cancel(requestId),
            BeforeConnect = simulatedUpdater is null && linuxUpdater is null ? updater.RefreshCompletion : null,
            UseRecording = recordingLoader is null ? null : async (command, token) =>
            {
                // One at a time: a second command while one loads is dropped (Admin sees the recording in the next hello).
                if (Interlocked.CompareExchange(ref restartForRecording, 2, 0) != 0) return;
                try
                {
                    await recordingLoader.LoadAsync(command, config, token).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    log?.Invoke($"Use recording {command.Name}: {ex.Message}");
                    Interlocked.Exchange(ref restartForRecording, 0);
                    return;
                }
                // The app plays the recording it started with: stop it, then start this Agent again so the hello and the next app use the new one.
                try { simulated!.StopApp(); } catch (Exception ex) { log?.Invoke($"Use recording: couldn't stop the app: {ex.Message}"); }
                Interlocked.Exchange(ref restartForRecording, 1);
                try { await linked.CancelAsync().ConfigureAwait(false); } catch { }
            },
            SaveAgentToken = assigned =>
            {
                config.AgentToken = assigned;
                AgentPaths.WriteSecuredConfig(config);
            },
        });
        // The always-on admin pipe for the installed app; a simulated PC's app has a simulated Agent bridge and never opens it.
        var localPipe = simulation is null && windows is not null
                ? home ? RunHomePipeAsync(windows, config, log, linked.Token) : windows.RunLocalHostPipeAsync(linked.Token)
            : linux is not null && OperatingSystem.IsLinux() ? LinuxServiceSocket.RunAsync(linux, linuxUpdater, log, linked.Token)
            : Task.CompletedTask;
        var linuxResume = linux is not null && OperatingSystem.IsLinux()
            ? linux.WatchPendingRelaunchAsync(Path.Combine(AgentLayout.LinuxDataDirectory, "state"), config.Server, linked.Token)
            : Task.CompletedTask;
        // Puts back a sign-in notice taken off for a restart. Only the installed service takes one off: a one-session
        // Agent, or one run in a console, may be gone after the restart.
        var signInNotice = OperatingSystem.IsWindows() && !Environment.UserInteractive && simulation is null && config.AgentLifetime != AgentLifetime.Session
            ? RemotePCDiagnostics.Core.Session.AgentSignInNotice.WatchAsync(() => Win32Session.TryGetActiveUserSessionId(out _),
                RemotePCDiagnostics.Core.Logging.AppLoggerFactory.From(log).CreateLogger("SignInNotice"), linked.Token)
            : Task.CompletedTask;
        var trayMonitor = trayLauncher.RunMonitorAsync(linked.Token);
        // Linux: removing the package removes the Agent (prerm), so there is nothing to watch.
        var watch = simulation is not null || !OperatingSystem.IsWindows() ? Task.CompletedTask : DesktopInstallWatch.RunAsync(linked.Token, log, () =>
        {
            Interlocked.Exchange(ref removing, 1);
            try { linked.Cancel(); } catch { }
        });
        try
        {
            if (home)
            {
                // No relay: the $9 plan's Agent only serves this PC's app, over the local pipe.
                log?.Invoke("[plan] One-PC plan Agent: no shop and no relay; serving this PC's app only.");
                try { await Task.Delay(Timeout.Infinite, linked.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { }
            }
            else
                await worker.RunLoopAsync(linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (Volatile.Read(ref restartForRecording) == 1 && !ct.IsCancellationRequested) { }
        finally
        {
            // Self-removal starts uninstall in another process, which deletes the status file. Do not recreate it.
            if (Volatile.Read(ref removing) == 0)
                publisher.Publish(false, null);
            trayLauncher.OnLinkChanged(false);
            try { await linked.CancelAsync().ConfigureAwait(false); } catch { }
            try { await localPipe.ConfigureAwait(false); }
            catch (OperationCanceledException) { }
            try { await linuxResume.ConfigureAwait(false); }
            catch (OperationCanceledException) { }
            try { await signInNotice.ConfigureAwait(false); }
            catch (OperationCanceledException) { }
            try { await trayMonitor.ConfigureAwait(false); }
            catch (OperationCanceledException) { }
            try { await watch.ConfigureAwait(false); }
            catch (OperationCanceledException) { }
        }
        return Volatile.Read(ref restartForRecording) == 1 && !ct.IsCancellationRequested;
    }

    /// <summary>
    /// The $9 plan's Agent opens the app's pipe only once it holds a valid license for this PC (saved, or fetched from its Portal), so a
    /// copy installed without buying the plan does nothing.
    /// </summary>
    private static async Task RunHomePipeAsync(WindowsAgentPlatform windows, AgentConfig config, Action<string>? log, CancellationToken ct)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        var license = new RemotePCDiagnostics.Core.Plans.HomeAgentLicense(
            RemotePCDiagnostics.Core.Plans.HomeAgentLicense.DefaultPath(),
            config.Portal ?? AgentCommandLine.DefaultPortal,
            // The PC's own MachineGuid, which the license names; not agent.json's id, which an older install may have chosen.
            () => AgentConfig.ResolveDefaultMachineId().ToString("D"),
            http);
        if (!await license.WaitAsync(log, ct).ConfigureAwait(false)) return;
        await windows.RunLocalHostPipeAsync(ct).ConfigureAwait(false);
    }

    /// <summary>Puts back what tests changed on the real PC when it restarted or the Agent stopped mid-test.</summary>
    private static void RecoverInterruptedTests(Action<string>? log)
    {
        // A drive self-test that was running when the PC restarted or the Agent stopped: put its power settings back.
        if (OperatingSystem.IsWindows()) RemotePCDiagnostics.Core.Storage.AgentDriveSelfTestHost.RecoverAtStart(RemotePCDiagnostics.Core.Logging.AppLoggerFactory.From(log).CreateLogger("DriveSelfTest"));
        // The Windows boot memory test ran at this boot (or was dropped): put back the test mix it was scheduled with.
        if (OperatingSystem.IsWindows()) RemotePCDiagnostics.Core.Stress.AgentMemoryDiagnosticHost.RecoverAtStart(RemotePCDiagnostics.Core.Logging.AppLoggerFactory.From(log).CreateLogger("MemoryDiagnostic"));
        // A battery drain test whose app went away (or whose PC restarted) left the power plan changed: put it back.
        RemotePCDiagnostics.Core.Battery.AgentBatteryDrainPower.RecoverAtStart(RemotePCDiagnostics.Core.Logging.AppLoggerFactory.From(log).CreateLogger("BatteryDrain"));
        // An in-app update may have replaced this service mid-way (Setup's Agent MSI step): bring the session's app back.
        // A cooling test that was switching thermal modes when the PC restarted or the Agent stopped: put the modes back.
        if (OperatingSystem.IsWindows()) RemotePCDiagnostics.Core.Cooling.AgentCoolingModesHost.RecoverAtStart(RemotePCDiagnostics.Core.Logging.AppLoggerFactory.From(log).CreateLogger("Cooling"));
    }
}
