using System.Diagnostics;
using Grpc.Core;
using Grpc.Net.Client;
using PeakSWC.RemoteWebView.Agent;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent;

public interface IAgentLaunchedProcess : IDisposable
{
    bool HasExited { get; }
    uint ExitCode { get; }
    Task WaitForExitAsync(CancellationToken ct);
    void Kill();
}

public interface IAgentPlatform
{
    string MachineName { get; }
    string GetOsVersion();
    string GetActiveSignedInUser();
    string GetAgentVersion();
    string GetCachedOrInstalledAppVersion();
    /// <summary>When Windows last started, so Admin can drop the hardware inventory it kept from before. Null when unknown.</summary>
    DateTimeOffset? GetBootTime() => null;
    /// <summary>On AC or on battery now (a PC with no battery is on AC).</summary>
    PowerReading GetPowerSource() => PowerReading.Unknown;
    /// <summary>The PC's local time now.</summary>
    DateTimeOffset GetLocalNow() => DateTimeOffset.Now;
    /// <summary>True when the signed-in user's session is locked.</summary>
    bool IsSessionLocked() => false;
    /// <summary>Seconds since the signed-in user last used the keyboard or mouse, or null when it can't be read.</summary>
    Task<int?> GetUserIdleSecondsAsync(CancellationToken ct) => Task.FromResult<int?>(null);
    Task<ConsentOutcome> RequestConsentAsync(string requester, int timeoutSeconds, CancellationToken ct);
    Task<(string? ExePath, string? Error)> ResolveHostExecutableAsync(
        Func<LaunchStage, string, int, Task> reportStageAsync,
        CancellationToken ct);
    (IAgentLaunchedProcess? Process, string? Error) StartHostProcess(string hostExePath, string fullCommandLine);
    Task<bool?> CheckRelaySessionConnectedAsync(string statusUrl, CancellationToken ct);
    Task RemoveSelfAfterSessionAsync();
    /// <summary>Added to the app's command line: a simulated PC's Agent passes the app's --simulate switches (<see cref="AgentSimulation.HostArguments"/>).</summary>
    IReadOnlyList<string> ExtraHostArguments => [];
    /// <summary>True for a simulated PC's Agent (<see cref="SimulatedAgentPlatform"/>): Admin marks the computer Simulated.</summary>
    bool Simulated => false;
    /// <summary>Where the app leaves the state files this agent reads, such as activity.json (what the app is doing, for the heartbeat).</summary>
    string StateFolder => RemotePCDiagnostics.Core.ProtectedState.Folder();
    /// <summary>The last remote update stored beside <c>agent.json</c>. Null when this PC has none.</summary>
    AgentLastUpdateRecord? GetLastUpdate() => null;
    /// <summary>
    /// True when a copy of the app is open on the PC that this agent didn't start or no longer follows, such as the copy started
    /// again after an update. A new copy would only exit at once ("already open"), so a launch is refused instead.
    /// </summary>
    bool IsAppRunning() => false;
    /// <summary>
    /// The app the agent started again after an update (see <see cref="PendingAppRelaunch"/>), handed over once so the worker can
    /// follow it as a session: it reports it ready, closes it on an end request, and reports it ended. Null when there is none.
    /// </summary>
    (IAgentLaunchedProcess Process, string SessionId)? TakeRelaunchedApp() => null;
    /// <summary>
    /// The copy of the app that Task Scheduler started at sign-in to go on with a session after a PC restart, so the worker can follow
    /// it as a session. Each copy is handed over once. Asked every few seconds: cheap while there is no new app process.
    /// </summary>
    (IAgentLaunchedProcess Process, string SessionId)? TakeResumedApp() => null;
    /// <summary>
    /// Closes the copy of the app that went on with a session after a PC restart: Task Scheduler started it, so this agent doesn't
    /// follow it. Returns that session's id, or null when there is no such copy. A copy that a person opened is left alone.
    /// </summary>
    string? EndResumedApp() => null;
}

/// <summary>Works out when Windows started from the current time and the milliseconds since boot.</summary>
public static class BootTime
{
    /// <summary>Rounded to the second, so the value is the same on every reconnect within one boot. Null for a nonsensical tick count.</summary>
    public static DateTimeOffset? From(DateTimeOffset utcNow, long millisecondsSinceBoot)
    {
        if (millisecondsSinceBoot < 0)
            return null;
        var booted = utcNow.ToUniversalTime() - TimeSpan.FromMilliseconds(millisecondsSinceBoot);
        return new DateTimeOffset(booted.UtcTicks - booted.UtcTicks % TimeSpan.TicksPerSecond, TimeSpan.Zero);
    }
}

public sealed class AgentSessionOptions
{
    public TimeSpan HeartbeatInterval { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>How often the shop's test list is fetched while connected.</summary>
    public TimeSpan TestPlanSyncInterval { get; init; } = RemotePCDiagnostics.Core.Checks.ShopTestPlanSync.Interval;

    /// <summary>Where the PC's test settings live (tests use a memory store). Default: the protected state file.</summary>
    public RemotePCDiagnostics.Core.Checks.ITestSettingsStore? TestSettingsStore { get; init; }
    /// <summary>Maximum time to wait for a single gRPC stream write before treating the connection as stalled and reconnecting.</summary>
    public TimeSpan WriteTimeout { get; init; } = TimeSpan.FromSeconds(15);
    /// <summary>A fixed time between status polls (tests). Unset: <see cref="LaunchRules.PollInterval"/>, often at first and then less so.</summary>
    public TimeSpan? StatusPollInterval { get; init; }
    public int ConsentTimeoutSeconds { get; init; } = AgentCommandLine.DefaultConsentTimeoutSeconds;
    public Action<string>? Log { get; init; }
    /// <summary>
    /// Relay link opened, refreshed, or dropped. <c>group</c> is the shop slug when one is known.
    /// Called from the connection tasks; must not throw (exceptions are ignored).
    /// </summary>
    public Action<bool, string?>? LinkChanged { get; init; }
    /// <summary>
    /// Relay pushed a new RPCD release version hint (stable, prerelease). Must not throw.
    /// </summary>
    public Action<string?, string?>? ReleaseAnnounced { get; init; }

    /// <summary>
    /// Install an official RPCD release. The callback reports progress, including the terminal snapshot.
    /// Null when this process has no updater: the hub answers with a failed progress and installs nothing.
    /// </summary>
    public Func<UpdateRpcdCommand, Func<UpdateRpcdProgress, CancellationToken, Task>, CancellationToken, Task>? UpdateRpcd { get; init; }

    /// <summary>The latest update progress, or the one named by request id. Null when this process has no updater.</summary>
    public Func<string, UpdateRpcdProgress?>? ReadUpdateRpcd { get; init; }
    /// <summary>Cancels an update that is still waiting for the PC to be free (empty id = the latest) and returns its status after.</summary>
    public Func<string, UpdateRpcdProgress?>? CancelUpdateRpcd { get; init; }

    /// <summary>The RPCD update in progress, for the heartbeat's activity. Null when this process has no updater.</summary>
    public Func<RemotePCDiagnostics.Core.Session.RpcdUpdateStatus?>? RunningUpdate { get; init; }

    /// <summary>Uninstall selected RPCD components. Null when this process has no uninstaller.</summary>
    public Func<UninstallRpcdCommand, Func<UninstallRpcdProgress, CancellationToken, Task>, CancellationToken, Task>? UninstallRpcd { get; init; }
    /// <summary>The latest uninstall progress, or the one named by request id. Null when this process has no uninstaller.</summary>
    public Func<string, UninstallRpcdProgress?>? ReadUninstallRpcd { get; init; }
    /// <summary>Cancels an uninstall that is still waiting for the PC to be free (empty id = the latest) and returns its status after.</summary>
    public Func<string, UninstallRpcdProgress?>? CancelUninstallRpcd { get; init; }

    /// <summary>Persists a per-agent token assigned by the relay on first enrollment (writes secured agent.json).</summary>
    public Action<string>? SaveAgentToken { get; init; }

    /// <summary>Called before each relay connect so a restarted service can finish an update whose exit codes landed after it started.</summary>
    public Action? BeforeConnect { get; init; }

    /// <summary>A simulated PC's Agent loads another recording (relay use_recording), then starts again on it. Null: ignored (real PCs).</summary>
    public Func<UseRecordingCommand, CancellationToken, Task>? UseRecording { get; init; }
    /// <summary>The scheduled metrics pass and its outbox (null: this agent runs none, as in tests and session-lifetime agents).</summary>
    public AgentMetrics? Metrics { get; init; }

    /// <summary>The event watchers, level readings and alert outbox (null: this agent raises none, as in tests and session-lifetime agents).</summary>
    public AgentAlerts? Alerts { get; init; }
}

/// <summary>
/// Production Windows implementation of <see cref="IAgentPlatform"/> backed by <see cref="Win32Session"/> and <see cref="AgentPaths"/>.
/// </summary>
internal sealed class WindowsAgentPlatform(
    string? configuredServer = null,
    Action<string>? log = null,
    RpcdRemoteUpdater? updater = null,
    AwakeCoordinator? awake = null) : IAgentPlatform, IDisposable
{
    /// <summary>The agent log line format (<c>RemotePCDiagnostics.Agent.log</c>), so the session pipe's lines land next to the agent's.</summary>
    private void Log(string message) => log?.Invoke($"{DateTimeOffset.Now:O} [agent] {message}");

    private readonly HttpClient _http = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
    })
    {
        Timeout = TimeSpan.FromMinutes(10),
    };

    private readonly HttpClient _statusHttp = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
    })
    {
        Timeout = TimeSpan.FromSeconds(5),
    };

    public string MachineName => Environment.MachineName;

    public string GetOsVersion() => Win32Session.GetOsVersionText();
    public string GetActiveSignedInUser() => Win32Session.GetActiveSignedInUser();
    public string GetAgentVersion() => AgentPaths.GetAgentVersion();
    public string GetCachedOrInstalledAppVersion() => AgentPaths.GetInstalledOrCachedAppVersion();
    public AgentLastUpdateRecord? GetLastUpdate()
    {
        try { updater?.RefreshCompletion(); }
        catch { /* a stuck status file must not stop the relay connection */ }
        return AgentPaths.TryLoadLastUpdate();
    }

    /// <summary>
    /// Now minus the tick count (GetTickCount64, which counts sleep and hibernation too). A Restart resets it; a shutdown with
    /// Fast Startup on resumes the same kernel session and keeps it.
    /// </summary>
    public DateTimeOffset? GetBootTime() => BootTime.From(DateTimeOffset.UtcNow, Environment.TickCount64);

    public PowerReading GetPowerSource() => AgentPower.Read();

    public bool IsSessionLocked()
    {
        try { return Win32Session.IsActiveSessionLocked(); }
        catch { return false; }
    }

    /// <summary>GetLastInputInfo only sees its own session, so the agent starts itself there as "idle" and reads the exit code.</summary>
    public async Task<int?> GetUserIdleSecondsAsync(CancellationToken ct)
    {
        var agentExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(agentExe) || !File.Exists(agentExe))
            return null;
        var (proc, error) = Win32Session.StartInActiveUserSession(agentExe, LaunchRules.IdleProbeCommandLine(agentExe),
            Path.GetDirectoryName(agentExe) ?? AppContext.BaseDirectory, preferElevatedToken: false, createNoWindow: true);
        if (proc is null || error is not null)
        {
            Log("idle check: " + (error ?? "could not start"));
            return null;
        }
        using (proc)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            try
            {
                await proc.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
                return proc.ExitCode >= 0 ? proc.ExitCode : null;
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                if (ct.IsCancellationRequested)
                    throw;
                return null;
            }
        }
    }

    public async Task<ConsentOutcome> RequestConsentAsync(string requester, int timeoutSeconds, CancellationToken ct)
    {
        var agentExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(agentExe) || !File.Exists(agentExe))
            return ConsentOutcome.Failed;

        var cmdLine = LaunchRules.ConsentCommandLine(agentExe, requester, timeoutSeconds);
        var workDir = Path.GetDirectoryName(agentExe) ?? AppContext.BaseDirectory;
        var (proc, error) = Win32Session.StartInActiveUserSession(
            agentExe,
            cmdLine,
            workDir,
            preferElevatedToken: false,
            createNoWindow: true);

        if (proc is null || error is not null)
            return ConsentOutcome.Failed;

        using (proc)
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds + 15));
            try
            {
                await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
                return ConsentPolicy.FromExitCode(proc.ExitCode);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return ConsentOutcome.TimedOut;
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                throw;
            }
        }
    }

    public Task<(string? ExePath, string? Error)> ResolveHostExecutableAsync(
        Func<LaunchStage, string, int, Task> reportStageAsync,
        CancellationToken ct) =>
        AgentPaths.ResolveOrDownloadHostAsync(_http, reportStageAsync, ct);

    public (IAgentLaunchedProcess? Process, string? Error) StartHostProcess(string hostExePath, string fullCommandLine)
    {
        var workDir = Path.GetDirectoryName(hostExePath) ?? AppContext.BaseDirectory;
        var pipeName = $"rpd-admin-{Guid.NewGuid():N}";
        var cmdWithPipe = $"{fullCommandLine} {RemotePCDiagnostics.Core.Session.ElevationService.AdminPipeArgPrefix}{pipeName}";

        // F7: Launch WPF + WebView2 Host un-elevated (asInvoker) and bridge allowlisted elevated repairs/updates over AgentControlGrpcRunner.
        var (proc, err) = Win32Session.StartInActiveUserSession(
            hostExePath,
            cmdWithPipe,
            workDir,
            preferElevatedToken: false,
            createNoWindow: false);

        if (proc is null)
            return (null, err ?? "Failed to start Remote PC Diagnostics.");

        var pipeCts = new CancellationTokenSource();
        // Elevated repairs and updates asked for by an unattended session's app go to the agent log, like the rest of the agent.
        var pipeLog = RemotePCDiagnostics.Core.Logging.AppLoggerFactory.From(Log).CreateLogger("AgentSessionPipe");
        var handlers = CreateGrpcHandlers(workDir, pipeLog, out var sensorProvider);

        var launched = new SystemLaunchedProcess(proc, pipeCts, hostExePath,
            RestartedCopy.SessionIdFrom(fullCommandLine), Log);

        var activeUserSid = Win32Session.GetActiveUserSid();
        _ = Task.Run(async () =>
        {
            try
            {
                var sessionInterceptor = RemotePCDiagnostics.Agent.Grpc.AgentControlGrpcRunner.CreateWindowsPolicyInterceptor(
                    new RemotePCDiagnostics.Agent.Grpc.Security.WindowsPipeCallerPolicyOptions
                    {
                        // The app restarts itself to reconnect, and that copy keeps this pipe: accept the current copy, and only it.
                        ExpectedClientPidProvider = () => launched.CurrentPid,
                        ExpectedClientExePath = hostExePath,
                        RestrictStandardUsers = false,
                    });
                await RemotePCDiagnostics.Agent.Grpc.AgentControlGrpcRunner.RunUntilCancelledAsync(
                    pipeName,
                    handlers,
                    pipeCts.Token,
                    interceptor: sessionInterceptor,
                    pipeSecurityFactory: OperatingSystem.IsWindows()
                        ? () => RemotePCDiagnostics.Agent.Grpc.Security.WindowsPipeSecurity.CreatePipeSecurity(allowedClientSid: activeUserSid)
                        : null,
                    log: Log).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (pipeCts.IsCancellationRequested) { }
            catch (Exception ex)
            {
                Log($"[rpcd-update] gRPC session server ended ({ex.Message}).");
            }
            finally
            {
                sensorProvider?.Dispose();
            }
        });

        return (launched, null);
    }

    /// <summary>
    /// Listens on the well-known local service pipe so a user-mode Host launched from the Desktop/Start Menu connects
    /// to the persistent Agent service with zero UAC prompt. Only the installed Host executable is allowed to connect.
    /// </summary>
    public async Task RunLocalHostPipeAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            return;

        var pipeLog = RemotePCDiagnostics.Core.Logging.AppLoggerFactory.From(Log).CreateLogger("AgentLocalPipe");
        while (!ct.IsCancellationRequested)
        {
            var hostExe = AgentPaths.TryFindLocalInstalledHostExe();
            // The Store edition (sandboxed or not) may use this pipe too: only RPCD's own package, checked by package identity.
            var storeApp = AgentPaths.TryFindStoreAppPackage();
            if (string.IsNullOrWhiteSpace(hostExe) && storeApp is null)
            {
                try { await Task.Delay(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
                continue;
            }
            if (storeApp is not null)
                Log($"[local-pipe] Also serving the Store app {storeApp.FamilyName}{(AgentPaths.StorePublisherId is null ? " (publisher not pinned in this build)" : "")}.");

            var workDir = Path.GetDirectoryName(hostExe ?? storeApp!.HostExe) ?? AppContext.BaseDirectory;
            var handlers = CreateGrpcHandlers(workDir, pipeLog, out var sensorProvider);
            var localPipeInterceptor = RemotePCDiagnostics.Agent.Grpc.AgentControlGrpcRunner.CreateWindowsPolicyInterceptor(
                new RemotePCDiagnostics.Agent.Grpc.Security.WindowsPipeCallerPolicyOptions
                {
                    ExpectedClientExePath = hostExe,
                    StorePackageFamilyName = storeApp?.FamilyName,
                    StoreAppsRoot = storeApp?.AppsRoot,
                    RequireActiveConsoleSession = true,
                    RestrictStandardUsers = true,
                });
            using (sensorProvider)
            {
                try
                {
                    await RemotePCDiagnostics.Agent.Grpc.AgentControlGrpcRunner.RunUntilCancelledAsync(
                        RemotePCDiagnostics.Core.Session.ElevationService.ServiceAdminPipeName,
                        handlers,
                        ct,
                        interceptor: localPipeInterceptor,
                        pipeSecurityFactory: () => RemotePCDiagnostics.Agent.Grpc.Security.WindowsPipeSecurity.CreatePipeSecurity(
                            allowInteractiveUsers: true,
                            storePackageFamilyName: storeApp?.FamilyName),
                        lowIntegrityLabel: storeApp is not null,
                        log: Log).ConfigureAwait(false);
                    return;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception ex)
                {
                    Log($"[local-pipe] Service gRPC pipe stopped ({ex.Message}); retrying in 5 s.");
                }
            }

            try { await Task.Delay(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
        }
    }

    private RemotePCDiagnostics.Agent.Grpc.Server.AgentControlHandlers CreateGrpcHandlers(
        string workDir,
        Microsoft.Extensions.Logging.ILogger pipeLog,
        out IDisposable? sensorProvider)
    {
        // The app reads temperatures and fans through this IPC server, as it does through the elevated helper.
        sensorProvider = null;
        Func<CancellationToken, Task<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?>>? sensorReader = null;
        if (OperatingSystem.IsWindows())
            sensorProvider = AgentAdminHost.CreateWindowsSensorProvider(pipeLog, out sensorReader);
        var launcher = new RemotePCDiagnostics.Core.Osquery.SystemProcessLauncher();
        return RemotePCDiagnostics.Agent.Grpc.AgentControlHandlerFactory.Create(
            new RemotePCDiagnostics.Agent.Grpc.AgentControlHandlerDependencies
            {
                StateFolder = RemotePCDiagnostics.Core.ProtectedState.Folder(),
                AppFolder = workDir,
                ChangeJournalFactory = () => new RemotePCDiagnostics.Core.Changes.FileChangeJournal(RemotePCDiagnostics.Core.Changes.FileChangeJournal.DefaultPath(), pipeLog),
                EnrollmentReader = RemotePCDiagnostics.Agent.Grpc.AgentControlGrpcRunner.TryReadEnrollment,
                UpdateStatusReader = updater is null ? null : (requestId, _) => Task.FromResult(updater.Current(requestId)),
                RpcdUpdater = updater is null ? null : RemotePCDiagnostics.Agent.Grpc.AgentControlGrpcRunner.CreateRpcdUpdater(updater),
                ModuleHostStarter = RemotePCDiagnostics.Agent.Grpc.AgentControlGrpcRunner.CreateModuleHostStarter(
                    RemotePCDiagnostics.Core.Session.ElevationService.ServiceAdminPipeName,
                    new RemotePCDiagnostics.Core.Plugins.AgentModuleHost(workDir, pipeLog)),
                SensorReader = sensorReader,
                AwakeCoordinator = awake,
                MachineSetup = new AgentMachineSetup(pipeLog),
                ProcessLauncher = launcher,
                AdminSettings = OperatingSystem.IsWindows() ? new RemotePCDiagnostics.Core.Session.WindowsAdminSettings(pipeLog) : null,
                MachineTweaks = OperatingSystem.IsWindows() ? new RemotePCDiagnostics.Core.Session.WindowsMachineTweaks(pipeLog) : null,
                BiosOperations = new RemotePCDiagnostics.Core.Session.AgentBiosOperations(launcher, log: pipeLog, gate: RemotePCDiagnostics.Core.Session.BiosInstallGate.Shared),
                SecurityAuditorWithTimeout = async (onlyIds, timeout, report, token) =>
                {
                    var runner = RemotePCDiagnostics.Core.Security.SecurityAuditModule.ElevatedRunner(workDir, pipeLog);
                    var run = await runner(timeout ?? TimeSpan.FromMinutes(30), onlyIds, token).ConfigureAwait(false);
                    if (!string.IsNullOrWhiteSpace(run.Process.StdOut))
                        report(100, run.Process.StdOut);
                    var ok = !run.Process.TimedOut && run.Process.ExitCode == 0;
                    return (ok, run.ReportCsv ?? string.Empty, ok ? null : (run.Process.StdErr ?? $"Exited with code {run.Process.ExitCode}."));
                },
                SelfUpdater = async (channel, relaunchArgs, token) =>
                {
                    var r = await AgentUpdateActivity.TrackSelfUpdateAsync(() =>
                        AgentSelfUpdater.RunAsync(channel, relaunchArgs?.ToArray(), pipeLog, token, RelaunchAfterSetup)).ConfigureAwait(false);
                    return (r.Ok, r.Restarting, r.Error);
                },
                Log = pipeLog,
            });
    }

    /// <summary>
    /// After an update this service ran for an unattended session: once Setup exits, start the app again in the user's session.
    /// If Setup's Agent MSI step stops this service first, the new service does it when it starts (<see cref="ResumePendingRelaunch"/>).
    /// </summary>
    private void RelaunchAfterSetup(Process setup, string stagingDir)
    {
        _ = Task.Run(async () =>
        {
            try
            {
                using (setup)
                    await setup.WaitForExitAsync().ConfigureAwait(false);
                ResumePendingRelaunch(stagingDir);
            }
            catch (Exception ex)
            {
                Log($"[update-relaunch] Waiting for Setup failed: {ex.Message}");
            }
        });
    }

    /// <summary>Starts the app for a pending post-update relaunch request, if there is one (see <see cref="PendingAppRelaunch"/>).</summary>
    public void ResumePendingRelaunch(string? stagingDir = null) =>
        PendingAppRelaunch.TryResume(
            stagingDir ?? AgentSelfUpdater.StagingDirectory(),
            configuredServer,
            (hostExe, cmdLine) =>
            {
                var (proc, error) = StartHostProcess(hostExe, cmdLine);
                if (proc is null)
                    return error ?? "Failed to start Remote PC Diagnostics.";
                // The worker takes it from here and follows it as a session (TakeRelaunchedApp).
                var session = RestartedCopy.SessionIdFrom(cmdLine);
                lock (_relaunchGate)
                {
                    if (_relaunched is null && !string.IsNullOrEmpty(session))
                        _relaunched = (proc, session);
                }
                return null;
            },
            Log);

    private readonly object _relaunchGate = new();
    private (IAgentLaunchedProcess Process, string SessionId)? _relaunched;

    public (IAgentLaunchedProcess Process, string SessionId)? TakeRelaunchedApp()
    {
        lock (_relaunchGate)
        {
            var taken = _relaunched;
            _relaunched = null;
            return taken;
        }
    }

    // App processes already looked at by TakeResumedApp, so their command lines are read once.
    private HashSet<int> _seenAppPids = [];

    public (IAgentLaunchedProcess Process, string SessionId)? TakeResumedApp()
    {
        if (!OperatingSystem.IsWindows()) return null;
        var apps = Process.GetProcessesByName("RemotePCDiagnostics.Host");
        var pids = apps.Select(p => p.Id).ToHashSet();
        foreach (var p in apps) p.Dispose();
        var fresh = pids.Any(pid => !_seenAppPids.Contains(pid));
        var seen = _seenAppPids;
        _seenAppPids = pids;
        if (!fresh) return null;

        using var searcher = new System.Management.ManagementObjectSearcher(
            "SELECT ProcessId, ExecutablePath, CommandLine FROM Win32_Process WHERE Name = 'RemotePCDiagnostics.Host.exe'");
        foreach (var o in searcher.Get())
        {
            using (o)
            {
                if (o["ProcessId"] is not uint pid || seen.Contains((int)pid)) continue;
                if (RestartedCopy.PostRebootSessionId(o["CommandLine"] as string) is not { } sessionId) continue;
                try
                {
                    var app = Process.GetProcessById((int)pid);
                    Win32Session.HoldHandle(app);
                    if (!app.HasExited && DesktopInstallProbe.IsHostProcess(app))
                        return (new SystemLaunchedProcess(app, hostExePath: o["ExecutablePath"] as string, sessionId: sessionId, log: Log), sessionId);
                    app.Dispose();
                }
                catch (ArgumentException) { } // it has already gone
            }
        }
        return null;
    }

    public async Task<bool?> CheckRelaySessionConnectedAsync(string statusUrl, CancellationToken ct)
    {
        try
        {
            using var resp = await _statusHttp.GetAsync(statusUrl, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
                return null;
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            return LaunchRules.ParseStatus(body);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    public Task RemoveSelfAfterSessionAsync()
    {
        AgentServiceInstaller.CleanupPerSessionAgentBestEffort();
        return Task.CompletedTask;
    }

    public bool IsAppRunning() => DesktopInstallProbe.HostProcessRunning();

    public string? EndResumedApp()
    {
        if (!OperatingSystem.IsWindows()) return null;
        string? ended = null;
        using var searcher = new System.Management.ManagementObjectSearcher(
            "SELECT ProcessId, CommandLine FROM Win32_Process WHERE Name = 'RemotePCDiagnostics.Host.exe'");
        foreach (var o in searcher.Get())
        {
            using (o)
            {
                if (RestartedCopy.ResumedSessionId(o["CommandLine"] as string) is not { } sessionId || o["ProcessId"] is not uint pid) continue;
                try
                {
                    using var app = Process.GetProcessById((int)pid);
                    if (!DesktopInstallProbe.IsHostProcess(app)) continue;
                    app.Kill(entireProcessTree: true);
                    ended = sessionId;
                }
                catch (ArgumentException) { } // it has already gone
            }
        }
        return ended;
    }

    public void Dispose()
    {
        _http.Dispose();
        _statusHttp.Dispose();
    }

    /// <summary>
    /// The app the Agent started, followed across the copies it starts of itself. The app reconnects to the relay (and restarts
    /// when a browser asks) by starting a new copy under the same session id with --restarted and then closing; that copy is the
    /// same session. When the current copy exits, a child of it running the same exe with that session id and --restarted
    /// becomes the current one: the admin pipe accepts it, Kill closes it, and the session only ends when the last copy exits.
    /// </summary>
    private sealed class SystemLaunchedProcess(
        Process process,
        CancellationTokenSource? pipeCts = null,
        string? hostExePath = null,
        string? sessionId = null,
        Action<string>? log = null) : IAgentLaunchedProcess
    {
        private readonly object _gate = new();
        private Process _current = process;
        private readonly List<Process> _previous = [];

        public bool HasExited
        {
            get
            {
                lock (_gate)
                {
                    if (!Exited(_current)) return false;
                    // Checked without waiting: the pipe loop and the launch loop look often.
                    return !TryFollowSuccessorNoLock();
                }
            }
        }

        /// <summary>The PID of the copy that is running now, following a restart first. Null once the app has ended.</summary>
        public int? CurrentPid
        {
            get
            {
                lock (_gate)
                {
                    if (HasExited) return null;
                    try { return _current.Id; }
                    catch { return null; }
                }
            }
        }

        public uint ExitCode
        {
            get
            {
                lock (_gate)
                {
                    try { return unchecked((uint)_current.ExitCode); }
                    catch { return 1; }
                }
            }
        }

        public async Task WaitForExitAsync(CancellationToken ct)
        {
            while (true)
            {
                Process current;
                lock (_gate) current = _current;
                await current.WaitForExitAsync(ct).ConfigureAwait(false);

                // The new copy is started before the old one closes, so it is normally there at once; allow a moment.
                var deadline = DateTime.UtcNow + RestartedCopy.SuccessorWait;
                var followed = false;
                while (true)
                {
                    lock (_gate)
                    {
                        if (!ReferenceEquals(_current, current) || TryFollowSuccessorNoLock())
                        {
                            followed = true;
                            break;
                        }
                    }
                    if (DateTime.UtcNow >= deadline) break;
                    await Task.Delay(TimeSpan.FromMilliseconds(250), ct).ConfigureAwait(false);
                }
                if (!followed) return;
            }
        }

        public void Kill()
        {
            lock (_gate)
            {
                try { _current.Kill(entireProcessTree: true); } catch { }
            }
        }

        public void Dispose()
        {
            try { pipeCts?.Cancel(); } catch { }
            pipeCts?.Dispose();
            lock (_gate)
            {
                _current.Dispose();
                foreach (var p in _previous) p.Dispose();
                _previous.Clear();
            }
        }

        private static bool Exited(Process p)
        {
            try { return p.HasExited; }
            catch { return true; }
        }

        /// <summary>Moves to the exited copy's restarted child, if there is one. Caller holds <see cref="_gate"/>.</summary>
        private bool TryFollowSuccessorNoLock()
        {
            if (!OperatingSystem.IsWindows() || string.IsNullOrEmpty(hostExePath) || string.IsNullOrEmpty(sessionId))
                return false;
            int parentId;
            try { parentId = _current.Id; }
            catch { return false; }

            var next = FindRestartedChild(parentId, hostExePath, sessionId);
            if (next is null) return false;

            _previous.Add(_current);
            _current = next;
            log?.Invoke($"The app restarted itself for session {sessionId} (pid {parentId} -> {next.Id}); following the new copy.");
            return true;
        }

        [System.Runtime.Versioning.SupportedOSPlatform("windows")]
        private static Process? FindRestartedChild(int parentId, string hostExePath, string sessionId)
        {
            try
            {
                var expected = Path.GetFullPath(hostExePath);
                using var searcher = new System.Management.ManagementObjectSearcher(
                    $"SELECT ProcessId, ExecutablePath, CommandLine FROM Win32_Process WHERE ParentProcessId = {parentId}");
                foreach (var o in searcher.Get())
                {
                    using (o)
                    {
                        var path = o["ExecutablePath"] as string;
                        if (string.IsNullOrEmpty(path) ||
                            !string.Equals(Path.GetFullPath(path), expected, StringComparison.OrdinalIgnoreCase))
                            continue;
                        if (!RestartedCopy.IsRestartOf(o["CommandLine"] as string, sessionId))
                            continue;
                        if (o["ProcessId"] is not uint pid) continue;
                        try
                        {
                            var child = Process.GetProcessById((int)pid);
                            Win32Session.HoldHandle(child);
                            if (!child.HasExited) return child;
                            child.Dispose();
                        }
                        catch (ArgumentException) { } // it has already gone
                    }
                }
            }
            catch (Exception) { }
            return null;
        }
    }
}

/// <summary>
/// Manages the outbound <c>AgentHub.Connect</c> bidirectional stream, exponential <see cref="Backoff"/> reconnection loop,
/// 30-second heartbeats, consent enforcement, and <c>LaunchCommand</c> / <c>CancelCommand</c> execution.
/// </summary>
public sealed class AgentHubWorker(
    AgentConfig config,
    IAgentPlatform platform,
    AgentSessionOptions? options = null)
{
    private readonly AgentSessionOptions _options = options ?? new AgentSessionOptions();
    private readonly object _stateGate = new();
    private string? _activeRequestId;
    private CancellationTokenSource? _activeLaunchCts;
    private bool _sessionRunning;
    private string _runningSessionId = "";
    private string? _shopGroup = AgentLayout.NormalizeShopGroup(config.Group);
    private readonly SemaphoreSlim _testPlanSyncSignal = new(0, 1);
    private bool _linkAnnounced;
    private volatile bool _stopAfterSingleSession;

    // A session that reached READY outlives the Connect stream that launched it: the relay keeps a READY launch through a
    // disconnect, so after a reconnect an end request (CancelCommand) for it must still close the app, and its "ended" stage
    // must still reach the relay. These point at whichever stream is current.
    private Func<AgentMessage, CancellationToken, Task>? _currentWrite;
    private CancellationTokenSource? _currentStreamCts;
    private LaunchProgress? _undeliveredEnd;

    /// <summary>Slower retry interval when the relay rejects enrollment/auth (e.g. expired MSP or credential reset needed).</summary>
    internal static readonly TimeSpan PermissionDeniedRetryDelay = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Runs the persistent reconnection loop against <see cref="AgentConfig.Server"/> until <paramref name="stoppingToken"/> is cancelled
    /// (or until a <see cref="AgentLifetime.Session"/> agent finishes one session).
    /// </summary>
    public async Task RunLoopAsync(CancellationToken stoppingToken)
    {
        var backoff = new Backoff();
        // Passes run on their schedule whether or not the relay is reachable; their runs wait in the outbox.
        using var metricsCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var metricsLoop = _options.Metrics?.RunAsync(IsBusyForMetrics, metricsCts.Token) ?? Task.CompletedTask;
        // Alerts are watched whether or not the relay is reachable; they wait in the outbox.
        var alertsLoop = _options.Alerts?.RunAsync(metricsCts.Token) ?? Task.CompletedTask;

        while (!stoppingToken.IsCancellationRequested && !_stopAfterSingleSession)
        {
            var startedAt = Stopwatch.GetTimestamp();
            var permissionDenied = false;
            try
            {
                using var channel = GrpcChannel.ForAddress(config.Server, new GrpcChannelOptions
                {
                    HttpHandler = new SocketsHttpHandler
                    {
                        ConnectTimeout = TimeSpan.FromSeconds(20),
                        KeepAlivePingPolicy = HttpKeepAlivePingPolicy.Always,
                        KeepAlivePingDelay = TimeSpan.FromSeconds(30),
                        KeepAlivePingTimeout = TimeSpan.FromSeconds(15),
                        EnableMultipleHttp2Connections = true,
                    },
                });

                var client = new AgentHub.AgentHubClient(channel);
                Log($"Connecting to AgentHub at {config.Server} (machine={config.MachineId}, consent={config.Consent}, lifetime={config.Lifetime})...");
                try { _options.BeforeConnect?.Invoke(); }
                catch { /* finishing a saved update must not stop the reconnect */ }
                await RunSingleConnectionAsync(client, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested || _stopAfterSingleSession)
            {
                break;
            }
            catch (RpcException rpcEx)
            {
                permissionDenied = rpcEx.StatusCode == StatusCode.PermissionDenied;
                Log($"AgentHub stream ended ({rpcEx.StatusCode}: {rpcEx.Status.Detail}).");
            }
            catch (Exception ex)
            {
                Log($"AgentHub connection error: {ex.Message}");
            }

            if (stoppingToken.IsCancellationRequested || _stopAfterSingleSession)
                break;

            var lasted = Stopwatch.GetElapsedTime(startedAt);
            backoff.ConnectionEnded(lasted);
            var delay = permissionDenied ? PermissionDeniedRetryDelay : backoff.Next();
            Log(permissionDenied
                ? $"Permission denied by relay; retrying in {delay.TotalMinutes:0} min..."
                : $"Reconnecting in {delay.TotalSeconds:0} s...");
            try
            {
                await Task.Delay(delay, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
        await metricsCts.CancelAsync().ConfigureAwait(false);
        try { await metricsLoop.ConfigureAwait(false); } catch { }
        try { await alertsLoop.ConfigureAwait(false); } catch { }
    }

    /// <summary>The app (or a session) is running: a scheduled pass waits, so it never competes with a technician's checks.</summary>
    private bool IsBusyForMetrics()
    {
        bool running; string id;
        lock (_stateGate) { running = _sessionRunning; id = _runningSessionId; }
        try { return ResolveSessionStatus(running, id).Running; }
        catch { return running; }
    }

    /// <summary>
    /// Executes a single <c>AgentHub.Connect</c> bidirectional gRPC session (used directly in unit tests and by <see cref="RunLoopAsync"/>).
    /// </summary>
    public async Task RunSingleConnectionAsync(AgentHub.AgentHubClient client, CancellationToken ct)
    {
        using var streamCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var token = streamCts.Token;
        // Not disposed on method exit: SemaphoreSlim without AvailableWaitHandle holds no unmanaged handle, and
        // keeping it alive prevents ObjectDisposedException if a detached callback races with disconnect.
        var writeGate = new SemaphoreSlim(1, 1);
        var streamCompleted = 0;

        using var call = client.Connect(cancellationToken: token);

        async Task WriteMessageAsync(AgentMessage msg, CancellationToken writeCt)
        {
            if (Volatile.Read(ref streamCompleted) != 0)
                throw new OperationCanceledException(writeCt);

            using var writeTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(writeCt);
            if (_options.WriteTimeout > TimeSpan.Zero && _options.WriteTimeout != Timeout.InfiniteTimeSpan)
                writeTimeoutCts.CancelAfter(_options.WriteTimeout);
            var boundedCt = writeTimeoutCts.Token;

            await writeGate.WaitAsync(boundedCt).ConfigureAwait(false);
            try
            {
                boundedCt.ThrowIfCancellationRequested();
                if (Volatile.Read(ref streamCompleted) != 0)
                    throw new OperationCanceledException(writeCt);
                await call.RequestStream.WriteAsync(msg, boundedCt).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!writeCt.IsCancellationRequested && writeTimeoutCts.IsCancellationRequested)
            {
                throw new TimeoutException($"AgentHub stream write timed out after {_options.WriteTimeout.TotalSeconds:0.#} s.");
            }
            finally
            {
                writeGate.Release();
            }
        }

        var hello = new AgentHello
        {
            MachineId = config.MachineId,
            EnrollmentKey = config.Key ?? "",
            AgentToken = config.AgentToken ?? "",
            MachineName = platform.MachineName,
            OsVersion = platform.GetOsVersion(),
            SignedInUser = platform.GetActiveSignedInUser(),
            AgentVersion = platform.GetAgentVersion(),
            CachedAppVersion = platform.GetCachedOrInstalledAppVersion(),
            ConsentCeiling = config.ConsentCeiling == ConsentCeiling.Unattended
                ? ConsentMode.ConsentUnattendedAllowed
                : ConsentMode.ConsentAlwaysAsk,
            Lifetime = config.AgentLifetime == AgentLifetime.Session
                ? Lifetime.RemoveAfterSession
                : Lifetime.Persistent,
            MetricsScheduleRevision = _options.Metrics?.ScheduleRevision ?? 0,
            AlertSettingsRevision = _options.Alerts?.SettingsRevision ?? 0,
            TestPlanRevision = CurrentTestPlanRevision(),
            UtcOffsetMinutes = UtcOffsetMinutes(platform.GetLocalNow()),
            PowerSource = ToProto(platform.GetPowerSource()),
            OsArchitecture = OsArchitectureText(System.Runtime.InteropServices.RuntimeInformation.OSArchitecture),
            Simulated = platform.Simulated,
            SimulatedRecording = SimulatedRecordingLoader.RecordingName(config.Simulation?.Recording),
        };
        if (ToLastUpdate(platform.GetLastUpdate()) is { } lastUpdate)
            hello.LastUpdate = lastUpdate;
        if (platform.GetBootTime() is { } booted)
            hello.BootTime = Google.Protobuf.WellKnownTypes.Timestamp.FromDateTimeOffset(booted);

        await WriteMessageAsync(new AgentMessage { Hello = hello }, token).ConfigureAwait(false);
        Log($"Sent AgentHello (machine={hello.MachineName}, user='{hello.SignedInUser}', version={hello.AgentVersion}).");
        AnnounceLink(true);
        TriggerHardwareSyncOnConnect(hello.MachineName, token);
        StartTestPlanSync(token);

        LaunchProgress? undelivered;
        lock (_stateGate)
        {
            _currentWrite = WriteMessageAsync;
            _currentStreamCts = streamCts;
            undelivered = _undeliveredEnd;
            _undeliveredEnd = null;
        }
        if (undelivered is not null)
        {
            // The app of a READY session closed while no stream was up: tell the relay now, so it stops holding the launch.
            try { await WriteMessageAsync(new AgentMessage { Progress = undelivered }, token).ConfigureAwait(false); }
            catch { lock (_stateGate) _undeliveredEnd ??= undelivered; }
        }

        // A READY session is still running on this new stream: say so again. A relay that restarted (a redeploy) has forgotten
        // the launch, and without it an end request finds nothing to close ("not started through the agent"). A relay that
        // kept it just stores the same stage again.
        AdoptRelaunchedApp(ct);
        LaunchProgress? stillRunning = null;
        lock (_stateGate)
        {
            if (_sessionRunning && !string.IsNullOrEmpty(_activeRequestId) && !string.IsNullOrEmpty(_runningSessionId))
            {
                stillRunning = new LaunchProgress
                {
                    RequestId = _activeRequestId,
                    SessionId = _runningSessionId,
                    Stage = LaunchStage.StageReady,
                    Detail = "Remote PC Diagnostics is still running",
                    Percent = 100,
                };
            }
        }
        if (stillRunning is not null)
        {
            try { await WriteMessageAsync(new AgentMessage { Progress = stillRunning }, token).ConfigureAwait(false); }
            catch { /* the next connection says it again */ }
        }

        var heartbeatTask = PumpHeartbeatsAsync(WriteMessageAsync, ct, streamCts);
        _options.Metrics?.Attach(WriteMessageAsync);
        _options.Alerts?.Attach(WriteMessageAsync);
        Task? activeLaunchTask = null;
        var commandTasks = new List<Task>();
        void TrackCommand(Task task)
        {
            commandTasks.RemoveAll(static t => t.IsCompleted);
            commandTasks.Add(task);
        }

        try
        {
            while (await call.ResponseStream.MoveNext(token).ConfigureAwait(false))
            {
                var command = call.ResponseStream.Current;
                switch (command.BodyCase)
                {
                    case HubCommand.BodyOneofCase.Launch:
                        activeLaunchTask = HandleLaunchCommand(command.Launch, WriteMessageAsync, streamCts, ct);
                        break;

                    case HubCommand.BodyOneofCase.Cancel:
                        HandleCancelCommand(command.Cancel, ct);
                        break;

                    case HubCommand.BodyOneofCase.ReleaseAvailable:
                        try
                        {
                            _options.ReleaseAnnounced?.Invoke(
                                command.ReleaseAvailable.StableVersion,
                                command.ReleaseAvailable.PrereleaseVersion);
                        }
                        catch { }
                        break;

                    case HubCommand.BodyOneofCase.UpdateRpcd:
                        TrackCommand(HandleUpdateRpcdAsync(command.UpdateRpcd, WriteMessageAsync, token));
                        break;

                    case HubCommand.BodyOneofCase.UpdateRpcdStatus:
                        TrackCommand(HandleUpdateRpcdStatusAsync(command.UpdateRpcdStatus, WriteMessageAsync, token));
                        break;

                    case HubCommand.BodyOneofCase.CancelUpdateRpcd:
                        TrackCommand(HandleCancelUpdateRpcdAsync(command.CancelUpdateRpcd, WriteMessageAsync, token));
                        break;

                    case HubCommand.BodyOneofCase.UninstallRpcd:
                        TrackCommand(HandleUninstallRpcdAsync(command.UninstallRpcd, WriteMessageAsync, token));
                        break;

                    case HubCommand.BodyOneofCase.UninstallRpcdStatus:
                        TrackCommand(HandleUninstallRpcdStatusAsync(command.UninstallRpcdStatus, WriteMessageAsync, token));
                        break;

                    case HubCommand.BodyOneofCase.CancelUninstallRpcd:
                        TrackCommand(HandleCancelUninstallRpcdAsync(command.CancelUninstallRpcd, WriteMessageAsync, token));
                        break;

                    case HubCommand.BodyOneofCase.MetricsSchedule:
                        _options.Metrics?.ApplySchedule(command.MetricsSchedule);
                        break;

                    case HubCommand.BodyOneofCase.MetricsAck:
                        _options.Metrics?.Acknowledge(command.MetricsAck.ThroughSeq);
                        break;

                    case HubCommand.BodyOneofCase.CollectMetrics:
                        if (_options.Metrics?.CollectNow() == false)
                            Log("Collect metrics: a pass was asked for a moment ago; ignored.");
                        break;

                    case HubCommand.BodyOneofCase.UseRecording:
                        if (_options.UseRecording is { } useRecording)
                            TrackCommand(useRecording(command.UseRecording, token));
                        else
                            Log("Use recording: this isn't a simulated PC; ignored.");
                        break;

                    case HubCommand.BodyOneofCase.SyncShopConfig:
                        Log($"Shop config sync requested by relay (test plan v{command.SyncShopConfig.TestPlanRevision}).");
                        if (_testPlanSyncSignal.CurrentCount == 0)
                        {
                            try { _testPlanSyncSignal.Release(); } catch (SemaphoreFullException) { }
                        }
                        break;

                    case HubCommand.BodyOneofCase.AlertsAck:
                        _options.Alerts?.Acknowledge(command.AlertsAck.ThroughSeq);
                        break;

                    case HubCommand.BodyOneofCase.AlertSettings:
                        _options.Alerts?.ApplySettings(command.AlertSettings);
                        break;

                    case HubCommand.BodyOneofCase.AlertState:
                        _options.Alerts?.ApplyState(command.AlertState);
                        break;

                    case HubCommand.BodyOneofCase.AssignAgentToken:
                        var assigned = command.AssignAgentToken?.AgentToken?.Trim();
                        if (!string.IsNullOrEmpty(assigned))
                        {
                            config.AgentToken = assigned;
                            try
                            {
                                _options.SaveAgentToken?.Invoke(assigned);
                                Log("Saved per-agent credential for this computer.");
                            }
                            catch (Exception ex)
                            {
                                Log($"Failed to persist per-agent credential: {ex.Message}");
                            }
                            // A PC enrolled by invite had nothing to upload its hardware with when it connected.
                            TriggerHardwareSyncOnConnect(Environment.MachineName, token);
                        }
                        break;
                }
            }
        }
        finally
        {
            bool wasCurrent;
            lock (_stateGate)
            {
                wasCurrent = ReferenceEquals(_currentStreamCts, streamCts);
                if (wasCurrent)
                {
                    _currentWrite = null;
                    _currentStreamCts = null;
                }
            }
            if (wasCurrent)
            {
                _options.Metrics?.Attach(null);
                _options.Alerts?.Attach(null);
            }
            await streamCts.CancelAsync().ConfigureAwait(false);
            try { await heartbeatTask.ConfigureAwait(false); } catch { }
            // Completes when the launch ends, or once it reached READY and no longer depends on this stream.
            if (activeLaunchTask is not null)
            {
                try { await activeLaunchTask.ConfigureAwait(false); } catch { }
            }
            if (commandTasks.Count > 0)
            {
                try { await Task.WhenAny(Task.WhenAll(commandTasks), Task.Delay(TimeSpan.FromSeconds(5))).ConfigureAwait(false); } catch { }
            }
            // After the launch task, so a late "connected" from a launch that already started cannot stick.
            AnnounceLink(false);
            var acquiredGate = false;
            try
            {
                acquiredGate = await writeGate.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
                Volatile.Write(ref streamCompleted, 1);
                if (acquiredGate)
                    await call.RequestStream.CompleteAsync().ConfigureAwait(false);
            }
            catch { }
            finally
            {
                if (acquiredGate) writeGate.Release();
            }
        }
    }

    private async Task PumpHeartbeatsAsync(
        Func<AgentMessage, CancellationToken, Task> writeAsync,
        CancellationToken stoppingToken,
        CancellationTokenSource streamCts)
    {
        var ct = streamCts.Token;
        var pollInterval = _options.HeartbeatInterval < TimeSpan.FromSeconds(3)
            ? _options.HeartbeatInterval
            : TimeSpan.FromSeconds(3);
        var lastSentUtc = DateTimeOffset.UtcNow;
        var lastActivityKind = "";
        var lastActivitySummary = "";
        using var timer = new PeriodicTimer(pollInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                // An update that didn't replace this service starts the app again while the stream is up.
                if (AdoptRelaunchedApp(stoppingToken) is { } ready)
                    await writeAsync(new AgentMessage { Progress = ready }, ct).ConfigureAwait(false);

                var nowUtc = DateTimeOffset.UtcNow;
                var (activityKind, activitySummary) = AgentUpdateActivity.Combine(
                    RemotePCDiagnostics.Core.Session.AgentActivityReport.ReadCurrent(platform.StateFolder, nowUtc),
                    RunningUpdate(), AgentUpdateActivity.SelfUpdating(nowUtc), nowUtc);
                var activityChanged = !string.Equals(activityKind, lastActivityKind, StringComparison.Ordinal)
                    || !string.Equals(activitySummary, lastActivitySummary, StringComparison.Ordinal);

                if (!activityChanged && nowUtc - lastSentUtc < _options.HeartbeatInterval)
                    continue;

                bool internalRunning;
                string internalSessionId;
                lock (_stateGate)
                {
                    internalRunning = _sessionRunning;
                    internalSessionId = _runningSessionId;
                }

                // A simulated PC (or real Linux Agent alongside a Simulator install) asks its own platform so it only counts its own Host.
                var (running, sessionId) = ResolveSessionStatus(internalRunning, internalSessionId,
                    hostProcessRunningChecker: platform.Simulated || OperatingSystem.IsLinux() ? AppAlreadyOpen : null);

                var hb = new Heartbeat
                {
                    SignedInUser = platform.GetActiveSignedInUser(),
                    SessionRunning = running,
                    SessionId = sessionId,
                    CachedAppVersion = platform.GetCachedOrInstalledAppVersion(),
                    MetricsScheduleRevision = _options.Metrics?.ScheduleRevision ?? 0,
                    AlertSettingsRevision = _options.Alerts?.SettingsRevision ?? 0,
                    TestPlanRevision = CurrentTestPlanRevision(),
                    UtcOffsetMinutes = UtcOffsetMinutes(platform.GetLocalNow()),
                    PowerSource = ToProto(platform.GetPowerSource()),
                    ActivityKind = activityKind,
                    ActivitySummary = activitySummary,
                    AgentVersion = platform.GetAgentVersion(),
                };
                if (ToLastUpdate(platform.GetLastUpdate()) is { } lastUpdate)
                    hb.LastUpdate = lastUpdate;
                await writeAsync(new AgentMessage { Heartbeat = hb }, ct).ConfigureAwait(false);
                lastSentUtc = nowUtc;
                lastActivityKind = activityKind;
                lastActivitySummary = activitySummary;
                AnnounceLink(true);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Normal stream shutdown.
        }
        catch (Exception ex)
        {
            Log($"AgentHub heartbeat failed; recycling connection: {ex.Message}");
            try { await streamCts.CancelAsync().ConfigureAwait(false); } catch { }
        }
    }

    /// <summary>Never throws: not knowing about an update must not end the connection.</summary>
    private RemotePCDiagnostics.Core.Session.RpcdUpdateStatus? RunningUpdate()
    {
        try { return _options.RunningUpdate?.Invoke(); }
        catch (Exception) { return null; }
    }

    internal static AgentLastUpdate? ToLastUpdate(AgentLastUpdateRecord? record)
    {
        if (record is null || string.IsNullOrWhiteSpace(record.RequestId))
            return null;
        var message = new AgentLastUpdate
        {
            RequestId = record.RequestId,
            Channel = record.Channel ?? "",
            FromVersion = record.FromVersion ?? "",
            ToVersion = record.ToVersion ?? "",
            Outcome = record.Outcome ?? "",
            AppVersion = record.AppVersion ?? "",
            AgentVersion = record.AgentVersion ?? "",
        };
        if (record.SetupExitCode is int setup)
            message.SetupExitCode = setup;
        if (record.AgentMsiExitCode is int msi)
            message.AgentMsiExitCode = msi;
        if (record.StartedAt != default)
            message.StartedAt = Google.Protobuf.WellKnownTypes.Timestamp.FromDateTimeOffset(record.StartedAt.ToUniversalTime());
        if (record.FinishedAt != default)
            message.FinishedAt = Google.Protobuf.WellKnownTypes.Timestamp.FromDateTimeOffset(record.FinishedAt.ToUniversalTime());
        return message;
    }

    /// <summary>The PC's local time minus UTC, in whole minutes.</summary>
    internal static int UtcOffsetMinutes(DateTimeOffset localNow) => (int)Math.Round(localNow.Offset.TotalMinutes);

    /// <summary>Windows' own architecture as the relay and Admin expect it: "x64", "arm64" or "x86" (empty for anything else), so Admin can offer the matching installer.</summary>
    internal static string OsArchitectureText(System.Runtime.InteropServices.Architecture architecture) => architecture switch
    {
        System.Runtime.InteropServices.Architecture.X64 => "x64",
        System.Runtime.InteropServices.Architecture.Arm64 => "arm64",
        System.Runtime.InteropServices.Architecture.X86 => "x86",
        _ => "",
    };

    internal static PowerSource ToProto(PowerReading power) => power switch
    {
        PowerReading.Ac => PowerSource.PowerAc,
        PowerReading.Battery => PowerSource.PowerBattery,
        _ => PowerSource.PowerUnknown,
    };

    internal static (bool Running, string SessionId) ResolveSessionStatus(
        bool internalRunning,
        string internalSessionId,
        string? activeSessionPath = null,
        Func<int, (bool Alive, string Name)>? processChecker = null,
        Func<bool>? hostProcessRunningChecker = null,
        Action<string>? fileDeleter = null)
    {
        var running = internalRunning;
        var sessionId = internalSessionId ?? "";
        var sessionPath = activeSessionPath ?? AgentLayout.ActiveSessionPath();

        if (File.Exists(sessionPath))
        {
            ActiveSessionInfo? info = null;
            try
            {
                var json = File.ReadAllText(sessionPath);
                info = ActiveSessionInfo.Parse(json);
            }
            catch { }

            var processAlive = false;
            if (info is not null && info.ProcessId > 0)
            {
                if (processChecker is not null)
                {
                    try
                    {
                        var (alive, name) = processChecker(info.ProcessId);
                        processAlive = alive && name.Contains("RemotePCDiagnostics.Host", StringComparison.OrdinalIgnoreCase);
                    }
                    catch
                    {
                        processAlive = false;
                    }
                }
                else
                {
                    try
                    {
                        using var proc = Process.GetProcessById(info.ProcessId);
                        if (!proc.HasExited && DesktopInstallProbe.IsHostProcess(proc))
                        {
                            // The process existing is the test. This service runs in session 0 and cannot see windows on the
                            // person's desktop (MainWindowHandle is always zero from here), so "no window" says nothing.
                            // A closed app ends itself: the Host exits after a bounded cleanup.
                            processAlive = true;
                        }
                    }
                    catch
                    {
                        processAlive = false;
                    }
                }
            }

            if (processAlive)
            {
                running = true;
                if (!string.IsNullOrEmpty(info!.SessionId))
                {
                    sessionId = info.SessionId;
                }
                else if (string.IsNullOrEmpty(sessionId))
                {
                    sessionId = "";
                }
            }
            else
            {
                try
                {
                    if (fileDeleter is not null)
                    {
                        fileDeleter(sessionPath);
                    }
                    else if (File.Exists(sessionPath))
                    {
                        File.Delete(sessionPath);
                    }
                }
                catch { }
            }
        }

        var isHostRunning = hostProcessRunningChecker is not null
            ? hostProcessRunningChecker()
            : DesktopInstallProbe.HostProcessRunning();

        if (isHostRunning)
        {
            running = true;
        }

        return (running, sessionId);
    }

    private bool AppAlreadyOpen()
    {
        try { return platform.IsAppRunning(); }
        catch { return false; } // can't tell: start it; the app itself exits "already open" if it is
    }

    /// <summary>
    /// Follows the app started again after an update or a PC restart as a session of its own (a new request id: the relay has already seen the
    /// old request end when Setup closed the app). Returns its READY stage, which the caller sends; on connect the "still
    /// running" READY covers it. Null when there is nothing to adopt.
    /// </summary>
    private LaunchProgress? AdoptRelaunchedApp(CancellationToken stoppingToken)
    {
        (IAgentLaunchedProcess Process, string SessionId)? taken;
        try
        {
            taken = platform.TakeRelaunchedApp();
            if (taken is null)
            {
                bool following;
                lock (_stateGate) following = _sessionRunning || _activeRequestId is not null;
                // The app closes before it restarts the PC, so the relay has seen the old request end: without a new one
                // an end request finds nothing to close.
                if (!following) taken = platform.TakeResumedApp();
            }
        }
        catch { return null; }
        if (taken is not { } relaunched)
            return null;
        var (proc, sessionId) = relaunched;

        var requestId = "relaunch-" + Guid.NewGuid().ToString("N");
        var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        lock (_stateGate)
        {
            if (_sessionRunning || _activeRequestId is not null)
            {
                // Something else is already followed; leave this copy as it was before (it ends itself).
                sessionCts.Dispose();
                return null;
            }
            _activeRequestId = requestId;
            _activeLaunchCts = sessionCts;
            _sessionRunning = true;
            _runningSessionId = sessionId;
        }
        Log($"Following the app started again (after an update or a restart): session {sessionId}, request {requestId}.");

        _ = Task.Run(async () =>
        {
            try
            {
                await proc.WaitForExitAsync(sessionCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
            {
                proc.Kill(); // an end request
            }
            catch { }
            finally
            {
                lock (_stateGate)
                {
                    _sessionRunning = false;
                    _runningSessionId = "";
                    if (string.Equals(_activeRequestId, requestId, StringComparison.Ordinal))
                    {
                        _activeRequestId = null;
                        _activeLaunchCts = null;
                    }
                }
                sessionCts.Dispose();
                proc.Dispose();
            }
            await ReportEndedAsync(requestId, sessionId, stoppingToken).ConfigureAwait(false);
        }, CancellationToken.None);

        return new LaunchProgress
        {
            RequestId = requestId,
            SessionId = sessionId,
            Stage = LaunchStage.StageReady,
            Detail = RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.RunningAgain"),
            Percent = 100,
        };
    }

    private Task HandleLaunchCommand(
        LaunchCommand launch,
        Func<AgentMessage, CancellationToken, Task> writeAsync,
        CancellationTokenSource streamCts,
        CancellationToken stoppingToken)
    {
        CancellationTokenSource launchCts;
        bool tracking;
        lock (_stateGate) tracking = _sessionRunning || _activeRequestId is not null;
        // Looked up outside the lock (it lists processes), and only when no session of ours explains a running app.
        var appOpen = !tracking && AppAlreadyOpen();
        lock (_stateGate)
        {
            if (_sessionRunning || _activeRequestId is not null)
            {
                return ReportProgressSafeAsync(
                    writeAsync,
                    launch.RequestId,
                    launch.SessionId,
                    LaunchStage.StageFailed,
                    RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.SessionAlreadyRunning"),
                    0,
                    streamCts.Token);
            }

            if (appOpen)
            {
                return ReportProgressSafeAsync(
                    writeAsync,
                    launch.RequestId,
                    launch.SessionId,
                    LaunchStage.StageFailed,
                    RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.AlreadyOpen"),
                    0,
                    streamCts.Token);
            }

            _activeRequestId = launch.RequestId;
            launchCts = CancellationTokenSource.CreateLinkedTokenSource(streamCts.Token);
            _activeLaunchCts = launchCts;
        }

        var detached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var run = Task.Run(async () =>
        {
            try
            {
                await ExecuteLaunchCoreAsync(launch, writeAsync, launchCts, streamCts, stoppingToken, detached).ConfigureAwait(false);
            }
            finally
            {
                lock (_stateGate)
                {
                    if (string.Equals(_activeRequestId, launch.RequestId, StringComparison.OrdinalIgnoreCase))
                    {
                        _activeRequestId = null;
                        _activeLaunchCts = null;
                    }
                }
                launchCts.Dispose();
                detached.TrySetResult();
            }
        }, CancellationToken.None);
        return Task.WhenAny(run, detached.Task);
    }

    private void HandleCancelCommand(CancelCommand cancel, CancellationToken stoppingToken)
    {
        if (string.IsNullOrWhiteSpace(cancel.RequestId))
            return;

        if (ActiveCts(cancel.RequestId) is not { } toCancel)
        {
            // The relay still knows the session from before the PC restarted, under a request this agent no longer has.
            bool following;
            lock (_stateGate) following = _sessionRunning || _activeRequestId is not null;
            if (!following)
                _ = Task.Run(() => EndResumedAppAsync(cancel.RequestId, stoppingToken), CancellationToken.None);
            return;
        }
        Log($"Cancelling launch request {cancel.RequestId}.");
        try { toCancel.Cancel(); } catch { }
        // The launch may have become a running session (with its own token) between looking the token up and cancelling it, and have
        // seen no end request yet: cancel the session's too, or the app would stay open.
        if (ActiveCts(cancel.RequestId) is { } now && !ReferenceEquals(now, toCancel))
            try { now.Cancel(); } catch { }
    }

    private async Task EndResumedAppAsync(string requestId, CancellationToken stoppingToken)
    {
        try
        {
            if (platform.EndResumedApp() is not { } sessionId)
            {
                // Nothing of ours is left to close: the relay can stop holding that launch.
                if (!platform.IsAppRunning())
                    await ReportEndedAsync(requestId, "", stoppingToken).ConfigureAwait(false);
                return;
            }
            Log($"Closed the app that went on with session {sessionId} after a restart (request {requestId}).");
            await ReportEndedAsync(requestId, sessionId, stoppingToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Log($"Couldn't close the app that went on after a restart: {ex.Message}");
        }
    }

    private CancellationTokenSource? ActiveCts(string requestId)
    {
        lock (_stateGate)
            return string.Equals(_activeRequestId, requestId, StringComparison.OrdinalIgnoreCase) ? _activeLaunchCts : null;
    }

    private async Task ExecuteLaunchCoreAsync(
        LaunchCommand launch,
        Func<AgentMessage, CancellationToken, Task> writeAsync,
        CancellationTokenSource launchCts,
        CancellationTokenSource streamCts,
        CancellationToken stoppingToken,
        TaskCompletionSource detached)
    {
        var launchCt = launchCts.Token;
        RememberGroup(launch.Group);
        AnnounceLink(true);

        await ReportProgressSafeAsync(
            writeAsync,
            launch.RequestId,
            launch.SessionId,
            LaunchStage.StageQueued,
            "Preparing Remote PC Diagnostics...",
            0,
            streamCts.Token).ConfigureAwait(false);

        var validationError = LaunchRules.Validate(launch.SessionId, launch.ServerUrl, out var sessionGuid, out var serverUrl, config.Server);
        if (validationError is not null)
        {
            await ReportProgressSafeAsync(writeAsync, launch.RequestId, launch.SessionId, LaunchStage.StageFailed, validationError, 0, streamCts.Token).ConfigureAwait(false);
            return;
        }

        var sessionIdStr = sessionGuid.ToString("D");

        var signedInUser = platform.GetActiveSignedInUser();
        if (string.IsNullOrWhiteSpace(signedInUser))
        {
            await ReportProgressSafeAsync(writeAsync, launch.RequestId, sessionIdStr, LaunchStage.StageFailed, RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.NobodySignedIn"), 0, streamCts.Token).ConfigureAwait(false);
            return;
        }

        try
        {
            // A hidden launch for scheduled checks starts only when the PC is free: in the allowed hours, plugged in, nobody using it.
            if (launch.Hidden && launch.Conditions is { } conditions)
            {
                var locked = platform.IsSessionLocked();
                var idle = LaunchConditionRules.NeedsIdle(conditions.MinIdleMinutes, locked)
                    ? await platform.GetUserIdleSecondsAsync(launchCt).ConfigureAwait(false)
                    : null;
                var failure = LaunchConditionRules.Evaluate(conditions.RequireAcPower, conditions.MinIdleMinutes, conditions.WindowStartMinute,
                    conditions.WindowEndMinute, platform.GetLocalNow(), platform.GetPowerSource(), locked, idle);
                if (failure is not null)
                {
                    var notMet = FormatLaunchConditionFailure(failure);
                    Log($"Launch {launch.RequestId} not started: {notMet}");
                    await ReportProgressSafeAsync(writeAsync, launch.RequestId, sessionIdStr, LaunchStage.StageConditionsNotMet, notMet, 0, streamCts.Token).ConfigureAwait(false);
                    return;
                }
            }

            if (ConsentPolicy.MustAsk(config.ConsentCeiling, launch.RequireConsent))
            {
                await ReportProgressSafeAsync(
                    writeAsync,
                    launch.RequestId,
                    sessionIdStr,
                    LaunchStage.StageWaitingForConsent,
                    RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.WaitingForConsent", signedInUser),
                    0,
                    launchCt).ConfigureAwait(false);

                var outcome = await platform.RequestConsentAsync(launch.Requester, _options.ConsentTimeoutSeconds, launchCt).ConfigureAwait(false);
                switch (outcome)
                {
                    case ConsentOutcome.Allowed:
                        break;
                    case ConsentOutcome.Declined:
                        await ReportProgressSafeAsync(writeAsync, launch.RequestId, sessionIdStr, LaunchStage.StageDeclined, RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.ConsentDeclined"), 0, streamCts.Token).ConfigureAwait(false);
                        return;
                    case ConsentOutcome.TimedOut:
                        await ReportProgressSafeAsync(writeAsync, launch.RequestId, sessionIdStr, LaunchStage.StageConsentTimedOut, RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.ConsentTimedOut"), 0, streamCts.Token).ConfigureAwait(false);
                        return;
                    default:
                        await ReportProgressSafeAsync(writeAsync, launch.RequestId, sessionIdStr, LaunchStage.StageFailed, RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.ConsentPromptFailed"), 0, streamCts.Token).ConfigureAwait(false);
                        return;
                }
            }

            var (hostExePath, resolveError) = await platform.ResolveHostExecutableAsync(
                (stage, detail, pct) => ReportProgressSafeAsync(writeAsync, launch.RequestId, sessionIdStr, stage, detail, pct, launchCt),
                launchCt).ConfigureAwait(false);

            if (string.IsNullOrWhiteSpace(hostExePath) || resolveError is not null)
            {
                await ReportProgressSafeAsync(
                    writeAsync,
                    launch.RequestId,
                    sessionIdStr,
                    LaunchStage.StageFailed,
                    resolveError ?? "Could not find RemotePCDiagnostics.Host.exe.",
                    0,
                    streamCts.Token).ConfigureAwait(false);
                return;
            }

            var appCmdLine = LaunchRules.AppCommandLine(hostExePath, serverUrl, sessionGuid, launch.Group, launch.Hidden, launch.Requester, platform.ExtraHostArguments);
            await ReportProgressSafeAsync(writeAsync, launch.RequestId, sessionIdStr, LaunchStage.StageStarting, launch.Hidden ? RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.StartingNoWindow") : "Starting Remote PC Diagnostics...", 0, launchCt).ConfigureAwait(false);

            var (proc, startError) = platform.StartHostProcess(hostExePath, appCmdLine);
            if (proc is null || startError is not null)
            {
                await ReportProgressSafeAsync(
                    writeAsync,
                    launch.RequestId,
                    sessionIdStr,
                    LaunchStage.StageFailed,
                    startError ?? RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.FailedToStart"),
                    0,
                    streamCts.Token).ConfigureAwait(false);
                return;
            }

            using (proc)
            {
                var statusUrl = LaunchRules.StatusUrl(serverUrl, sessionGuid);
                var sw = Stopwatch.StartNew();
                var relayEverAnswered = false;
                var reachedReady = false;

                try
                {
                    while (!reachedReady)
                    {
                        launchCt.ThrowIfCancellationRequested();

                        bool? relayConnected = null;
                        if (!proc.HasExited)
                        {
                            relayConnected = await platform.CheckRelaySessionConnectedAsync(statusUrl, launchCt).ConfigureAwait(false);
                            if (relayConnected.HasValue)
                                relayEverAnswered = true;
                        }

                        var decision = LaunchRules.Decide(sw.Elapsed, proc.HasExited, relayConnected, relayEverAnswered);
                        switch (decision)
                        {
                            case Readiness.Exited:
                                await ReportProgressSafeAsync(
                                    writeAsync,
                                    launch.RequestId,
                                    sessionIdStr,
                                    LaunchStage.StageFailed,
                                    LocalizedEarlyExitText(proc.ExitCode),
                                    0,
                                    streamCts.Token).ConfigureAwait(false);
                                return;

                            case Readiness.Ready:
                            case Readiness.ReadyUnconfirmed:
                                lock (_stateGate)
                                {
                                    _sessionRunning = true;
                                    _runningSessionId = sessionIdStr;
                                }
                                var readyDetail = decision == Readiness.Ready
                                    ? "Remote PC Diagnostics is ready"
                                    : RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.StartedUnconfirmed");
                                await ReportProgressSafeAsync(
                                    writeAsync,
                                    launch.RequestId,
                                    sessionIdStr,
                                    LaunchStage.StageReady,
                                    readyDetail,
                                    100,
                                    streamCts.Token).ConfigureAwait(false);
                                reachedReady = true;
                                break;

                            case Readiness.Wait:
                                await Task.Delay(_options.StatusPollInterval ?? LaunchRules.PollInterval(sw.Elapsed), launchCt).ConfigureAwait(false);
                                break;
                        }
                    }
                }
                catch when (!reachedReady)
                {
                    if (!proc.HasExited)
                        try { proc.Kill(); } catch { }
                    throw;
                }

                // From READY on, the session no longer depends on the stream that launched it: a dropped stream must not
                // forget the running app (the relay keeps a READY launch and later sends the end request on a new stream).
                // Only an end request for this launch or the agent stopping ends the wait.
                using var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                lock (_stateGate)
                {
                    if (string.Equals(_activeRequestId, launch.RequestId, StringComparison.OrdinalIgnoreCase))
                        _activeLaunchCts = sessionCts;
                }
                // An end request that arrived while switching over cancelled the launch token instead.
                if (launchCt.IsCancellationRequested && !streamCts.IsCancellationRequested)
                    await sessionCts.CancelAsync().ConfigureAwait(false);
                detached.TrySetResult();

                try
                {
                    await proc.WaitForExitAsync(sessionCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
                {
                    proc.Kill();
                }
                finally
                {
                    lock (_stateGate)
                    {
                        _sessionRunning = false;
                        _runningSessionId = "";
                    }
                }

                await ReportEndedAsync(launch.RequestId, sessionIdStr, stoppingToken).ConfigureAwait(false);

                if (config.AgentLifetime == AgentLifetime.Session)
                {
                    _stopAfterSingleSession = true;
                    await platform.RemoveSelfAfterSessionAsync().ConfigureAwait(false);
                    CancellationTokenSource? current;
                    lock (_stateGate) current = _currentStreamCts;
                    if (current is not null)
                    {
                        try { await current.CancelAsync().ConfigureAwait(false); } catch (ObjectDisposedException) { }
                    }
                }
            }
        }
        catch (OperationCanceledException) when (!streamCts.IsCancellationRequested)
        {
            await ReportProgressSafeAsync(
                writeAsync,
                launch.RequestId,
                sessionIdStr,
                LaunchStage.StageFailed,
                "Launch cancelled",
                0,
                streamCts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (!streamCts.IsCancellationRequested)
        {
            await ReportProgressSafeAsync(
                writeAsync,
                launch.RequestId,
                sessionIdStr,
                LaunchStage.StageFailed,
                $"Launch failed: {ex.Message}",
                0,
                streamCts.Token).ConfigureAwait(false);
        }
    }

    private async Task HandleUpdateRpcdAsync(
        UpdateRpcdCommand command,
        Func<AgentMessage, CancellationToken, Task> writeAsync,
        CancellationToken ct)
    {
        try
        {
            if (_options.UpdateRpcd is null)
            {
                const string notSupported = "This agent cannot install RPCD updates."; // The portal recognizes this text, so it stays English.
                await writeAsync(new AgentMessage
                {
                    UpdateRpcd = new UpdateRpcdProgress
                    {
                        RequestId = command.RequestId ?? "",
                        Stage = "failed",
                        Terminal = true,
                        Error = notSupported,
                        Detail = notSupported,
                        Channel = command.Channel ?? "",
                    },
                }, ct).ConfigureAwait(false);
                return;
            }

            await _options.UpdateRpcd(
                command,
                (progress, reportCt) => writeAsync(new AgentMessage { UpdateRpcd = progress }, reportCt),
                ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            Log($"[rpcd-update] {ex.Message}");
        }
    }

    private async Task HandleUpdateRpcdStatusAsync(
        UpdateRpcdStatusCommand command,
        Func<AgentMessage, CancellationToken, Task> writeAsync,
        CancellationToken ct)
    {
        try
        {
            var progress = _options.ReadUpdateRpcd?.Invoke(command.RequestId ?? "")
                ?? new UpdateRpcdProgress
                {
                    RequestId = command.RequestId ?? "",
                    Stage = "idle",
                    Detail = RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Update.NoneRequested"),
                };
            await writeAsync(new AgentMessage { UpdateRpcd = progress }, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            Log($"[rpcd-update] {ex.Message}");
        }
    }

    private async Task HandleCancelUpdateRpcdAsync(
        CancelUpdateRpcdCommand command,
        Func<AgentMessage, CancellationToken, Task> writeAsync,
        CancellationToken ct)
    {
        try
        {
            var progress = _options.CancelUpdateRpcd?.Invoke(command.RequestId ?? "");
            if (progress is null)
                return;
            Log($"[rpcd-update] Cancel asked for update {progress.RequestId}: stage {progress.Stage}.");
            await writeAsync(new AgentMessage { UpdateRpcd = progress }, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            Log($"[rpcd-update] {ex.Message}");
        }
    }

    private async Task HandleUninstallRpcdAsync(
        UninstallRpcdCommand command,
        Func<AgentMessage, CancellationToken, Task> writeAsync,
        CancellationToken ct)
    {
        try
        {
            if (_options.UninstallRpcd is null)
            {
                const string notSupported = "This agent cannot uninstall RPCD remotely."; // The portal recognizes this text, so it stays English.
                await writeAsync(new AgentMessage
                {
                    UninstallRpcd = new UninstallRpcdProgress
                    {
                        RequestId = command.RequestId ?? "",
                        Stage = "failed",
                        Terminal = true,
                        Error = notSupported,
                        Detail = notSupported,
                        RemoveApp = command.RemoveApp,
                        RemoveAgent = command.RemoveAgent,
                        RemoveSavedState = command.RemoveSavedState,
                    },
                }, ct).ConfigureAwait(false);
                return;
            }

            await _options.UninstallRpcd(
                command,
                (progress, reportCt) => writeAsync(new AgentMessage { UninstallRpcd = progress }, reportCt),
                ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            Log($"[rpcd-uninstall] {ex.Message}");
        }
    }

    private async Task HandleUninstallRpcdStatusAsync(
        UninstallRpcdStatusCommand command,
        Func<AgentMessage, CancellationToken, Task> writeAsync,
        CancellationToken ct)
    {
        try
        {
            var progress = _options.ReadUninstallRpcd?.Invoke(command.RequestId ?? "")
                ?? new UninstallRpcdProgress
                {
                    RequestId = command.RequestId ?? "",
                    Stage = "idle",
                    Detail = RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Uninstall.NoneRequested"),
                };
            await writeAsync(new AgentMessage { UninstallRpcd = progress }, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            Log($"[rpcd-uninstall] {ex.Message}");
        }
    }

    private async Task HandleCancelUninstallRpcdAsync(
        CancelUninstallRpcdCommand command,
        Func<AgentMessage, CancellationToken, Task> writeAsync,
        CancellationToken ct)
    {
        try
        {
            var progress = _options.CancelUninstallRpcd?.Invoke(command.RequestId ?? "");
            if (progress is null)
                return;
            Log($"[rpcd-uninstall] Cancel asked for uninstall {progress.RequestId}: stage {progress.Stage}.");
            await writeAsync(new AgentMessage { UninstallRpcd = progress }, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            Log($"[rpcd-uninstall] {ex.Message}");
        }
    }

    private static async Task ReportProgressSafeAsync(
        Func<AgentMessage, CancellationToken, Task> writeAsync,
        string requestId,
        string sessionId,
        LaunchStage stage,
        string detail,
        int percent,
        CancellationToken ct)
    {
        if (string.IsNullOrEmpty(requestId) || ct.IsCancellationRequested)
            return;

        try
        {
            await writeAsync(
                new AgentMessage
                {
                    Progress = new LaunchProgress
                    {
                        RequestId = requestId,
                        SessionId = sessionId ?? "",
                        Stage = stage,
                        Detail = detail ?? "",
                        Percent = percent,
                    },
                },
                ct).ConfigureAwait(false);
        }
        catch
        {
            // Stream closed while sending progress.
        }
    }

    /// <summary>
    /// Reports a READY session's "ended" stage on whichever stream is up now; with none up, the next connection sends it.
    /// </summary>
    private async Task ReportEndedAsync(string requestId, string sessionId, CancellationToken stoppingToken)
    {
        var progress = new LaunchProgress
        {
            RequestId = requestId,
            SessionId = sessionId ?? "",
            Stage = LaunchStage.StageEnded,
            Detail = "Session ended",
            Percent = 0,
        };
        Func<AgentMessage, CancellationToken, Task>? write;
        CancellationToken streamToken;
        lock (_stateGate)
        {
            write = _currentWrite;
            streamToken = _currentStreamCts?.Token ?? CancellationToken.None;
            if (write is null)
            {
                _undeliveredEnd = progress;
                return;
            }
        }
        if (stoppingToken.IsCancellationRequested)
            return;
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, streamToken);
            await write(new AgentMessage { Progress = progress }, linked.Token).ConfigureAwait(false);
        }
        catch
        {
            lock (_stateGate) _undeliveredEnd ??= progress;
        }
    }

    private void RememberGroup(string? group)
    {
        var normalized = AgentLayout.NormalizeShopGroup(group);
        if (normalized is null) return;
        bool changed;
        lock (_stateGate)
        {
            changed = !string.Equals(_shopGroup, normalized, StringComparison.OrdinalIgnoreCase);
            _shopGroup = normalized;
        }
        if (changed && _testPlanSyncSignal.CurrentCount == 0)
        {
            try { _testPlanSyncSignal.Release(); } catch (SemaphoreFullException) { }
        }
    }

    private void AnnounceLink(bool connected)
    {
        string? group;
        lock (_stateGate)
        {
            if (connected) _linkAnnounced = true;
            else if (!_linkAnnounced) return;
            if (!connected) _linkAnnounced = false;
            group = _shopGroup;
        }
        try { _options.LinkChanged?.Invoke(connected, group); }
        catch { /* The badge file must not take down the stream. */ }
    }

    private RemotePCDiagnostics.Core.Checks.ITestSettingsStore TestSettingsStore =>
        _options.TestSettingsStore ?? new RemotePCDiagnostics.Core.Checks.FileTestSettingsStore(
            RemotePCDiagnostics.Core.Checks.FileTestSettingsStore.DefaultPath());

    /// <summary>The shop test list version saved on this PC, reported in the hello and every heartbeat so the portal can count rollout.</summary>
    /// <remarks>Read from the file each time: the app also saves the shop's list (through this Agent) when it fetches branding.</remarks>
    private long CurrentTestPlanRevision()
    {
        try { return RemotePCDiagnostics.Core.Checks.ShopTestPlanSync.SavedRevision(TestSettingsStore); }
        catch { return 0; }
    }

    /// <summary>
    /// Downloads the shop's test list now and every 15 minutes while this stream is up, so every PC gets the shop's presets without
    /// the app being open. The next heartbeat carries the saved version.
    /// </summary>
    private void StartTestPlanSync(CancellationToken ct)
    {
        if (!RemotePCDiagnostics.Core.Workflow.ShopRelayClient.TryParseRelayUri(config.Server, out var relayUri) || relayUri is null)
            return;

        _ = Task.Run(async () =>
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            var client = new RemotePCDiagnostics.Core.Workflow.ShopRelayClient(http);
            while (!ct.IsCancellationRequested)
            {
                string? group;
                lock (_stateGate) group = _shopGroup;
                if (group is not null)
                {
                    try
                    {
                        var before = CurrentTestPlanRevision();
                        var saved = await RemotePCDiagnostics.Core.Checks.ShopTestPlanSync.SyncAsync(
                            client, relayUri, group, TestSettingsStore, ct: ct).ConfigureAwait(false);
                        if (saved is { } revision && revision != before)
                            Log($"Shop test list version {revision} saved (was {before}).");
                    }
                    catch (OperationCanceledException) { return; }
                    catch (Exception ex) { Log($"Shop test list sync skipped: {ex.Message}"); }
                }
                try { await _testPlanSyncSignal.WaitAsync(_options.TestPlanSyncInterval, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
            }
        }, CancellationToken.None);
    }

    private void TriggerHardwareSyncOnConnect(string machineName, CancellationToken ct)
    {
        if (RemotePCDiagnostics.Core.Workflow.ShopRelayClient.UploadCredential(config.Key, config.AgentToken) is not { } credential
            || !RemotePCDiagnostics.Core.Workflow.ShopRelayClient.TryParseRelayUri(config.Server, out var relayUri)
            || relayUri is null)
            return;

        _ = Task.Run(async () =>
        {
            try
            {
                await RemotePCDiagnostics.Core.Benchmarks.HardwareSyncService.SyncIfChangedAsync(
                    relayUri,
                    credential,
                    config.MachineId,
                    machineName,
                    AgentPaths.ProgramDataDir(),
                    log: Log,
                    ct: ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { }
            catch (Exception ex) { Log($"Hardware sync skipped: {ex.Message}"); }
        }, CancellationToken.None);
    }

    private static string FormatLaunchConditionFailure(LaunchConditionFailure failure) => failure.Kind switch
    {
        LaunchConditionFailureKind.OutsideHours => RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Schedule.OutsideHours", failure.Window ?? ""),
        LaunchConditionFailureKind.OnBattery => RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Schedule.OnBattery"),
        LaunchConditionFailureKind.PowerUnknown => RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Schedule.PowerUnknown"),
        LaunchConditionFailureKind.IdleUnknown => RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Schedule.IdleUnknown"),
        LaunchConditionFailureKind.RecentlyUsed => RemotePCDiagnostics.Core.Localization.CoreText.L(
            "Agent.Schedule.RecentlyUsed",
            failure.IdleSeconds is < 90
                ? RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Schedule.JustNow")
                : RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Schedule.MinutesAgo", (failure.IdleSeconds ?? 0) / 60),
            failure.MinIdleMinutes ?? 0),
        _ => "",
    };

    private static string LocalizedEarlyExitText(uint exitCode) => exitCode switch
    {
        2 => RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.AlreadyOpen"),
        5 => RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.NeedsAdmin"),
        _ => RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.ClosedAfterStarting", exitCode),
    };

    private void Log(string message) =>
        _options.Log?.Invoke($"{DateTimeOffset.Now:O} [agent] {message}");
}
