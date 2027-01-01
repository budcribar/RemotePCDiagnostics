using System.Diagnostics;
using System.Runtime.Versioning;
using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// The real Agent on a Linux PC (docs/linux.md, "The Agent on a real Linux PC"): a root systemd service, like the Windows service. It finds the
/// person's desktop through systemd-logind, asks them with a desktop prompt, and starts the app as them in that desktop (runuser), so the app
/// never runs as root. The app is the one installed with this Agent (/opt/remotepcdiagnostics), never a download.
/// </summary>
[SupportedOSPlatform("linux")]
internal sealed class LinuxAgentPlatform(UnixAgentPlatform unix, Action<string>? log = null) : IAgentPlatform
{
    /// <summary>How long one loginctl, runuser or zenity call may take before it is given up (not the consent prompt itself).</summary>
    private static readonly TimeSpan CommandTimeout = TimeSpan.FromSeconds(10);

    private readonly Func<IReadOnlyList<string>, string?> _loginctl = args => Run("loginctl", args);

    public string MachineName => unix.MachineName;
    public string GetOsVersion() => unix.GetOsVersion();
    public string GetAgentVersion() => unix.GetAgentVersion();
    public string GetCachedOrInstalledAppVersion() => unix.GetCachedOrInstalledAppVersion();
    public DateTimeOffset? GetBootTime() => unix.GetBootTime();
    public Task<bool?> CheckRelaySessionConnectedAsync(string statusUrl, CancellationToken ct) => unix.CheckRelaySessionConnectedAsync(statusUrl, ct);

    /// <summary>The person signed in to the desktop in front of the screen, or "" when nobody is (the launch then says so).</summary>
    public string GetActiveSignedInUser() => Desktop()?.User ?? "";

    public bool IsSessionLocked() => Desktop()?.Locked ?? false;

    public Task<int?> GetUserIdleSecondsAsync(CancellationToken ct) =>
        Task.FromResult(Desktop() is { } s ? LinuxDesktop.IdleSeconds(s, DateTimeOffset.UtcNow) : null);

    public PowerReading GetPowerSource()
    {
        const string root = "/sys/class/power_supply";
        try
        {
            if (!Directory.Exists(root)) return PowerReading.Unknown;
            var supplies = Directory.EnumerateDirectories(root).Select(d => (Read(Path.Combine(d, "type")), Read(Path.Combine(d, "online"))));
            return LinuxDesktop.PowerSource(supplies);
        }
        catch { return PowerReading.Unknown; }

        static string Read(string path) { try { return File.Exists(path) ? File.ReadAllText(path).Trim() : ""; } catch { return ""; } }
    }

    /// <summary>The desktop session in front of the screen, read fresh each time (people sign in, out and switch).</summary>
    internal LinuxLoginSession? Desktop()
    {
        if (_loginctl(LinuxDesktop.ListSessionsArguments) is not { } list) return null;
        var sessions = new List<LinuxLoginSession>();
        foreach (var id in LinuxDesktop.SessionIds(list))
            if (_loginctl(LinuxDesktop.ShowSessionArguments(id)) is { } shown && LinuxDesktop.ParseSession(shown) is { } session)
                sessions.Add(session);
        return LinuxDesktop.PickDesktop(sessions);
    }

    /// <summary>
    /// What a program needs to open a window in <paramref name="session"/>: copied from a running program of that person that has a display
    /// (their shell or any app), else the standard places under systemd.
    /// </summary>
    internal static IReadOnlyDictionary<string, string> DesktopEnvironmentOf(LinuxLoginSession session)
    {
        try
        {
            // The session's own processes first (their leader and its children), then any process of that person.
            foreach (var pid in CandidateProcesses(session))
            {
                byte[] environ;
                try { environ = File.ReadAllBytes($"/proc/{pid}/environ"); }
                catch { continue; }
                var env = LinuxDesktop.DesktopEnvironment(environ);
                if (env.Count > 0) return env;
            }
        }
        catch { }
        return LinuxDesktop.FallbackEnvironment(session);
    }

    private static IEnumerable<int> CandidateProcesses(LinuxLoginSession session)
    {
        foreach (var dir in Directory.EnumerateDirectories("/proc"))
        {
            if (!int.TryParse(Path.GetFileName(dir), out var pid)) continue;
            uint uid;
            try
            {
                // /proc/<pid>/status: "Uid:\t<real>\t<effective>\t..."
                var line = File.ReadLines(Path.Combine(dir, "status")).FirstOrDefault(l => l.StartsWith("Uid:", StringComparison.Ordinal));
                if (line is null) continue;
                var fields = line[4..].Split(['\t', ' '], StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length == 0 || !uint.TryParse(fields[0], out uid)) continue;
            }
            catch { continue; }
            if (uid == session.Uid) yield return pid;
        }
    }

    /// <summary>
    /// Asks the person at the desktop with zenity (GNOME, most desktops) or kdialog (KDE). Failed when neither is installed or nobody is at a
    /// desktop: Admin then says the prompt couldn't be shown, as on Windows.
    /// </summary>
    public async Task<ConsentOutcome> RequestConsentAsync(string requester, int timeoutSeconds, CancellationToken ct)
    {
        if (Desktop() is not { } session) return ConsentOutcome.Failed;
        var env = DesktopEnvironmentOf(session);
        var zenity = FindTool("zenity");
        var kdialog = zenity is null ? FindTool("kdialog") : null;
        if (zenity is null && kdialog is null)
        {
            log?.Invoke("Consent: neither zenity nor kdialog is installed, so the person can't be asked.");
            return ConsentOutcome.Failed;
        }
        var args = zenity is not null
            ? LinuxDesktop.RunAsUserArguments(session.User, env, zenity, LinuxDesktop.ZenityConsentArguments(requester, timeoutSeconds))
            : LinuxDesktop.RunAsUserArguments(session.User, env, kdialog!, LinuxDesktop.KDialogConsentArguments(requester));
        Process? process;
        try { process = Process.Start(StartInfo("runuser", args)); }
        catch (Exception ex) { log?.Invoke($"Consent prompt didn't start: {ex.Message}"); return ConsentOutcome.Failed; }
        if (process is null) return ConsentOutcome.Failed;
        using (process)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds + 15));
            try
            {
                await process.WaitForExitAsync(limit.Token).ConfigureAwait(false);
                var outcome = LinuxDesktop.ZenityOutcome(process.ExitCode); // kdialog: 0 yes, 1 no, the same
                if (outcome == ConsentOutcome.Failed) log?.Invoke($"Consent prompt exited with {process.ExitCode}: {process.StandardError.ReadToEnd().Trim()}");
                return outcome;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                return ConsentOutcome.TimedOut;
            }
            catch (OperationCanceledException)
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                throw;
            }
        }
    }

    /// <summary>The app installed next to this Agent (one package holds both).</summary>
    public Task<(string? ExePath, string? Error)> ResolveHostExecutableAsync(Func<PeakSWC.RemoteWebView.Agent.LaunchStage, string, int, Task> reportStageAsync, CancellationToken ct)
    {
        var host = HostPath();
        return Task.FromResult<(string?, string?)>(File.Exists(host) ? (host, null) : (null, RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.LinuxNotInstalled", host)));
    }

    internal static string HostPath() => Path.Combine(AppContext.BaseDirectory, AgentLayout.HostFileName);

    /// <summary>Starts the app as the person at the desktop, in their desktop. Root never runs it.</summary>
    public (IAgentLaunchedProcess? Process, string? Error) StartHostProcess(string hostExePath, string fullCommandLine)
    {
        if (Desktop() is not { } session) return (null, RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.LinuxNobodySignedIn"));
        var env = DesktopEnvironmentOf(session);
        var arguments = CommandLineSplit(SimulatedAgentPlatform.CommandLineArguments(hostExePath, fullCommandLine));
        var args = LinuxDesktop.RunAsUserArguments(session.User, env, hostExePath, arguments);
        try
        {
            var psi = StartInfo("runuser", args, redirect: false);
            psi.WorkingDirectory = Path.GetDirectoryName(hostExePath) ?? "/";
            var process = Process.Start(psi);
            if (process is null) return (null, "The app didn't start.");
            log?.Invoke($"Started the app as {session.User} in session {session.Id} ({session.Type}).");
            return (new LaunchedProcess(process, hostExePath), null);
        }
        catch (Exception ex) { return (null, $"The app didn't start: {ex.Message}"); }
    }

    /// <summary>The words of a command line built by <see cref="WindowsCommandLine.Join"/> (the Agent builds every launch line that way).</summary>
    internal static IReadOnlyList<string> CommandLineSplit(string line)
    {
        var args = new List<string>();
        var current = new System.Text.StringBuilder();
        var inQuotes = false;
        var any = false;
        var i = 0;
        while (i < line.Length)
        {
            var ch = line[i];
            if (ch == '\\')
            {
                var start = i;
                while (i < line.Length && line[i] == '\\') i++;
                var count = i - start;
                if (i < line.Length && line[i] == '"')
                {
                    // 2n backslashes + quote: n backslashes, then the quote opens or closes; 2n+1: n backslashes and a literal quote.
                    current.Append('\\', count / 2);
                    any = true;
                    if (count % 2 == 1) { current.Append('"'); i++; }
                    continue;
                }
                current.Append('\\', count);
                any = true;
                continue;
            }
            if (ch == '"') { inQuotes = !inQuotes; any = true; i++; continue; }
            if (!inQuotes && ch is ' ' or '\t')
            {
                if (any) { args.Add(current.ToString()); current.Clear(); any = false; }
                i++;
                continue;
            }
            current.Append(ch);
            any = true;
            i++;
        }
        if (any) args.Add(current.ToString());
        return args;
    }

    /// <summary>A real PC's Agent stays installed after a session; the package removes it.</summary>
    public Task RemoveSelfAfterSessionAsync() => Task.CompletedTask;

    /// <summary>True when this package's real app (/opt/remotepcdiagnostics/RemotePCDiagnostics.Host) is running (never counts the Simulator).</summary>
    public bool IsAppRunning() => DesktopInstallProbe.HostProcessRunning(HostPath());

    /// <summary>
    /// After a workflow restart on a real Linux PC, waits for a desktop session to appear (up to 30 min — matching the
    /// relaunch request's max age) and then resumes <see cref="AppRelaunchFile"/> saved in the Agent's root-owned state folder.
    /// </summary>
    internal async Task WatchPendingRelaunchAsync(string stateFolder, string? configuredServer, CancellationToken ct)
    {
        var maxAge = TimeSpan.FromMinutes(30);
        var path = AppRelaunchFile.PathIn(stateFolder);
        if (!File.Exists(path)) return;

        var deadline = DateTimeOffset.UtcNow + maxAge;
        while (!ct.IsCancellationRequested && DateTimeOffset.UtcNow < deadline)
        {
            if (!File.Exists(path)) return;
            if (Desktop() is not null)
            {
                PendingAppRelaunch.TryResume(
                    stateFolder,
                    configuredServer,
                    () => File.Exists(HostPath()) ? HostPath() : null,
                    trusted: _ => true, // root-owned /var/lib/remotepcdiagnostics/state
                    maxAge,
                    (hostExe, cmdLine) =>
                    {
                        var (proc, err) = StartHostProcess(hostExe, cmdLine);
                        proc?.Dispose();
                        return err;
                    },
                    log,
                    tag: "linux-restart-resume",
                    alsoAllowed: [RemotePCDiagnostics.Core.Session.SessionLaunchOptions.WorkflowArg]);
                return;
            }
            try { await Task.Delay(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
        }
    }

    private static string? FindTool(string name)
    {
        foreach (var dir in new[] { "/usr/bin", "/bin", "/usr/local/bin" })
        {
            var path = Path.Combine(dir, name);
            if (File.Exists(path)) return path;
        }
        return null;
    }

    private static ProcessStartInfo StartInfo(string file, IEnumerable<string> args, bool redirect = true)
    {
        var psi = new ProcessStartInfo(file) { UseShellExecute = false, RedirectStandardError = redirect, RedirectStandardOutput = redirect };
        foreach (var a in args) psi.ArgumentList.Add(a);
        return psi;
    }

    /// <summary>A tool's standard output, or null when it failed or took too long.</summary>
    private static string? Run(string file, IReadOnlyList<string> args)
    {
        try
        {
            using var process = Process.Start(StartInfo(file, args));
            if (process is null) return null;
            var output = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(CommandTimeout))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                return null;
            }
            _ = stderr.ContinueWith(static _ => { }, TaskScheduler.Default);
            return process.ExitCode == 0 ? output.GetAwaiter().GetResult() : null;
        }
        catch { return null; }
    }

    private sealed class LaunchedProcess(Process process, string hostExe) : IAgentLaunchedProcess
    {
        private readonly object _gate = new();
        private Process _current = process;

        public bool HasExited
        {
            get
            {
                lock (_gate)
                {
                    try { return _current.HasExited; }
                    catch { return true; }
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
                    catch { return 0; }
                }
            }
        }

        public async Task WaitForExitAsync(CancellationToken ct)
        {
            while (true)
            {
                Process current;
                int exitedPid;
                lock (_gate)
                {
                    current = _current;
                    exitedPid = current.Id;
                }
                await current.WaitForExitAsync(ct).ConfigureAwait(false);

                // If the Host restarted itself (browser Restart button), follow the new Host process so the session stays active.
                var deadline = DateTime.UtcNow + RestartedCopy.SuccessorWait;
                Process? successor = null;
                while (DateTime.UtcNow < deadline && !ct.IsCancellationRequested)
                {
                    foreach (var pid in DesktopInstallProbe.FindLinuxHostPids(hostExe))
                    {
                        if (pid == exitedPid) continue;
                        try
                        {
                            var candidate = Process.GetProcessById(pid);
                            if (!candidate.HasExited)
                            {
                                successor = candidate;
                                break;
                            }
                            candidate.Dispose();
                        }
                        catch { }
                    }
                    if (successor is not null) break;
                    await Task.Delay(TimeSpan.FromMilliseconds(250), ct).ConfigureAwait(false);
                }
                if (successor is null) return;
                lock (_gate)
                {
                    _current.Dispose();
                    _current = successor;
                }
            }
        }

        public void Kill()
        {
            lock (_gate)
            {
                try { _current.Kill(entireProcessTree: true); }
                catch { }
            }
        }

        public void Dispose()
        {
            lock (_gate) _current.Dispose();
        }
    }
}
