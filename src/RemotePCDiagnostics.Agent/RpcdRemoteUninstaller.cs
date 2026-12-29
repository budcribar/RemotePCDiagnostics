using System.Diagnostics;
using Microsoft.Win32;
using PeakSWC.RemoteWebView.Agent;
using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// Fleet-agent side of <c>uninstall_rpcd</c>. Requires <c>approved == true</c> and at least one target checkbox
/// (<c>remove_app</c>, <c>remove_agent</c>, <c>remove_saved_state</c>). Waits until RPCD is idle (cancelable while waiting),
/// then either performs the removal in-process (when keeping the agent) or launches a detached breakaway copy of
/// <c>RemotePCDiagnostics.Agent.exe remote-uninstall ...</c> so it can stop and delete the agent service cleanly.
/// </summary>
internal sealed class RpcdRemoteUninstaller : IDisposable
{
    public sealed record UninstallTargets(bool RemoveApp, bool RemoveAgent, bool RemoveSavedState);

    public sealed record UninstallExecutionResult(bool Succeeded, string? Detail = null, string? Error = null, bool AgentWillDisconnect = false);

    public static readonly TimeSpan DefaultWaitLimit = TimeSpan.FromHours(24);
    public static readonly TimeSpan DefaultWaitPollInterval = TimeSpan.FromSeconds(5);

    private readonly Func<IDisposable?> _holdUpdateLock;
    private readonly Func<bool> _isSessionRunning;
    private readonly Func<UninstallTargets, CancellationToken, Task<UninstallExecutionResult>> _executeUninstall;
    private readonly Action<string>? _log;
    private readonly TimeSpan _waitLimit;
    private readonly TimeSpan _waitPollInterval;
    private readonly object _gate = new();

    private UninstallRpcdProgress? _latest;
    private CancellationTokenSource? _waitCts;
    /// <summary>The request <see cref="_latest"/> belongs to: only that request may move it on.</summary>
    private object? _latestOwner;
    private bool _disposed;

    public RpcdRemoteUninstaller(
        Action<string>? log,
        Func<IDisposable?>? holdUpdateLock = null,
        Func<bool>? isSessionRunning = null,
        Func<UninstallTargets, CancellationToken, Task<UninstallExecutionResult>>? executeUninstall = null,
        TimeSpan? waitLimit = null,
        TimeSpan? waitPollInterval = null)
    {
        _log = log;
        _holdUpdateLock = holdUpdateLock ?? (() => UpdateBusyLock.TryHold(TimeSpan.FromSeconds(2)));
        _isSessionRunning = isSessionRunning ?? DesktopInstallProbe.HostProcessRunning;
        _executeUninstall = executeUninstall ?? ExecuteDefaultAsync;
        _waitLimit = waitLimit ?? DefaultWaitLimit;
        _waitPollInterval = waitPollInterval ?? DefaultWaitPollInterval;
    }

    public UninstallRpcdProgress ToProgress(string? requestId)
    {
        lock (_gate)
        {
            if (_latest is not null
                && (string.IsNullOrWhiteSpace(requestId)
                    || string.Equals(_latest.RequestId, requestId, StringComparison.OrdinalIgnoreCase)))
            {
                return _latest.Clone();
            }
        }

        return new UninstallRpcdProgress
        {
            RequestId = requestId ?? "",
            Stage = "idle",
            Detail = "No RPCD uninstall has been requested.",
        };
    }

    public UninstallRpcdProgress? Cancel(string? requestId)
    {
        CancellationTokenSource? toCancel = null;
        UninstallRpcdProgress? snapshot = null;
        lock (_gate)
        {
            if (_latest is null)
                return null;
            if (!string.IsNullOrWhiteSpace(requestId)
                && !string.Equals(_latest.RequestId, requestId, StringComparison.OrdinalIgnoreCase))
                return _latest.Clone();
            if (_latest.Terminal || !string.Equals(_latest.Stage, "waiting", StringComparison.OrdinalIgnoreCase))
                return _latest.Clone();

            _latest.Stage = "cancelled";
            _latest.Terminal = true;
            _latest.Detail = "Uninstall cancelled while waiting for the PC to become idle.";
            _latest.Error = "";
            snapshot = _latest.Clone();
            toCancel = _waitCts;
            _waitCts = null;
        }

        try { toCancel?.Cancel(); } catch (ObjectDisposedException) { } catch { }
        return snapshot;
    }

    public async Task HandleHubAsync(
        UninstallRpcdCommand command,
        Func<UninstallRpcdProgress, CancellationToken, Task> reportAsync,
        CancellationToken ct)
    {
        var requestId = string.IsNullOrWhiteSpace(command.RequestId) ? Guid.NewGuid().ToString("N") : command.RequestId.Trim();
        var targets = new UninstallTargets(command.RemoveApp, command.RemoveAgent, command.RemoveSavedState);

        if (!command.Approved)
        {
            await reportAsync(MakeProgress(requestId, "refused", "Uninstall requires explicit approval.", terminal: true, error: "Uninstall requires explicit approval.", targets), ct).ConfigureAwait(false);
            return;
        }

        if (!targets.RemoveApp && !targets.RemoveAgent && !targets.RemoveSavedState)
        {
            await reportAsync(MakeProgress(requestId, "refused", "Select at least one component to uninstall.", terminal: true, error: "Select at least one component to uninstall.", targets), ct).ConfigureAwait(false);
            return;
        }

        CancellationTokenSource waitCts;
        lock (_gate)
        {
            if (_disposed)
                return;
            if (_latest is not null && !_latest.Terminal)
            {
                // Already waiting or uninstalling; return current snapshot.
                var existing = _latest.Clone();
                _ = reportAsync(existing, ct);
                return;
            }
            _waitCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            waitCts = _waitCts;
            _latestOwner = waitCts;
            _latest = MakeProgress(requestId, "waiting", "Checking whether RPCD is idle.", terminal: false, error: "", targets);
        }

        var deadline = DateTimeOffset.UtcNow + _waitLimit;
        IDisposable? busyLock = null;
        var reportedWaiting = false;
        var executed = false;

        try
        {
            while (true)
            {
                if (waitCts.IsCancellationRequested)
                {
                    if (!ct.IsCancellationRequested)
                        await reportAsync(ToProgress(requestId), ct).ConfigureAwait(false);
                    return;
                }

                var sessionRunning = false;
                try { sessionRunning = _isSessionRunning(); } catch { sessionRunning = true; }

                if (!sessionRunning)
                    busyLock = _holdUpdateLock();

                if (busyLock is not null)
                    break;

                if (DateTimeOffset.UtcNow >= deadline)
                {
                    if (TryAdvance(waitCts, MakeProgress(requestId, "failed", "Timed out waiting for RPCD to become idle.", terminal: true, error: "Timed out waiting for RPCD to become idle.", targets)) is not { } timedOut)
                        continue; // Cancelled meanwhile: the top of the loop reports it.
                    await reportAsync(timedOut, ct).ConfigureAwait(false);
                    return;
                }

                if (!reportedWaiting)
                {
                    reportedWaiting = true;
                    var waitingDetail = sessionRunning
                        ? "Remote PC Diagnostics is currently open on this PC. Uninstall will run automatically once it closes."
                        : "A diagnostic check, repair, or update is running on this PC. Uninstall will run automatically once it finishes.";
                    if (TryAdvance(waitCts, MakeProgress(requestId, "waiting", waitingDetail, terminal: false, error: "", targets)) is not { } waiting)
                        continue; // Cancelled meanwhile: the top of the loop reports it.
                    _log?.Invoke($"[rpcd-uninstall] {requestId}: PC is busy ({(sessionRunning ? "app open" : "update lock held")}); waiting until idle.");
                    await reportAsync(waiting, ct).ConfigureAwait(false);
                }

                try
                {
                    await Task.Delay(_waitPollInterval, waitCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    if (!ct.IsCancellationRequested)
                        await reportAsync(ToProgress(requestId), ct).ConfigureAwait(false);
                    return;
                }
            }

            // Transition out of waiting: cancel is no longer allowed once uninstall starts.
            var detail = DescribeTargets(targets);
            if (TryAdvance(waitCts, MakeProgress(requestId, "uninstalling", detail, terminal: false, error: "", targets)) is not { } starting)
                return;
            _log?.Invoke($"[rpcd-uninstall] {requestId}: {detail}");
            await reportAsync(starting, ct).ConfigureAwait(false);

            UninstallExecutionResult result;
            try
            {
                result = await _executeUninstall(targets, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                result = new UninstallExecutionResult(false, Error: ex.Message);
            }
            executed = true;

            if (!result.Succeeded)
            {
                var err = string.IsNullOrWhiteSpace(result.Error) ? "Uninstall failed." : result.Error;
                var failed = SetLatest(MakeProgress(requestId, "failed", err, terminal: true, error: err, targets));
                _log?.Invoke($"[rpcd-uninstall] {requestId}: failed ({err})");
                await reportAsync(failed, ct).ConfigureAwait(false);
                return;
            }

            if (!result.AgentWillDisconnect)
            {
                var doneDetail = string.IsNullOrWhiteSpace(result.Detail) ? "Uninstall completed." : result.Detail;
                var succeeded = SetLatest(MakeProgress(requestId, "succeeded", doneDetail, terminal: true, error: "", targets));
                _log?.Invoke($"[rpcd-uninstall] {requestId}: {doneDetail}");
                await reportAsync(succeeded, ct).ConfigureAwait(false);
            }
        }
        finally
        {
            lock (_gate)
            {
                if (ReferenceEquals(_waitCts, waitCts))
                    _waitCts = null;
                // The relay link dropped (or a report failed) before the uninstall was done. End this request, or every later one
                // would be answered with it and never run. A finished uninstall that removes the Agent stays "uninstalling".
                if (!executed && ReferenceEquals(_latestOwner, waitCts) && _latest is { Terminal: false } unfinished)
                {
                    var why = unfinished.Stage == "waiting"
                        ? "The connection was lost before the uninstall started, so nothing was removed. Request it again."
                        : "The connection was lost while the uninstall was starting. Check this PC, then request it again if needed.";
                    _latest = MakeProgress(requestId, "failed", why, terminal: true, error: why, targets);
                }
            }
            try { waitCts.Dispose(); } catch { }
            try { busyLock?.Dispose(); } catch { }
        }
    }

    /// <summary>
    /// Moves a waiting request on, in one step with the check that it is still waiting. Null when it was cancelled (or this was disposed)
    /// in the meantime, so a cancel is never overwritten. Leaving "waiting" also ends the time it can be cancelled.
    /// </summary>
    private UninstallRpcdProgress? TryAdvance(CancellationTokenSource waitCts, UninstallRpcdProgress progress)
    {
        lock (_gate)
        {
            // Cancel and Dispose take _waitCts away under this lock.
            if (!ReferenceEquals(_waitCts, waitCts)) return null;
            if (progress.Stage != "waiting") _waitCts = null;
            _latest = progress.Clone();
            return _latest.Clone();
        }
    }

    private UninstallRpcdProgress SetLatest(UninstallRpcdProgress progress)
    {
        lock (_gate)
        {
            _latest = progress.Clone();
            return _latest.Clone();
        }
    }

    private static UninstallRpcdProgress MakeProgress(
        string requestId,
        string stage,
        string detail,
        bool terminal,
        string error,
        UninstallTargets targets) => new()
        {
            RequestId = requestId,
            Stage = stage,
            Detail = detail,
            Terminal = terminal,
            Error = error,
            RemoveApp = targets.RemoveApp,
            RemoveAgent = targets.RemoveAgent,
            RemoveSavedState = targets.RemoveSavedState,
        };

    internal static string DescribeTargets(UninstallTargets targets)
    {
        var parts = new List<string>(3);
        if (targets.RemoveApp) parts.Add("app");
        if (targets.RemoveAgent) parts.Add("agent");
        if (targets.RemoveSavedState) parts.Add("saved state");
        return $"Uninstalling {string.Join(", ", parts)}...";
    }

    private Task<UninstallExecutionResult> ExecuteDefaultAsync(UninstallTargets targets, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            return Task.FromResult(new UninstallExecutionResult(false, Error: "Remote uninstall is only supported on Windows."));

        if (targets.RemoveAgent)
        {
            LaunchDetachedRemoteUninstall(targets, _log);
            return Task.FromResult(new UninstallExecutionResult(true, Detail: "Started detached uninstall.", AgentWillDisconnect: true));
        }

        // Keeping the agent running: perform app and/or saved state removal in-process.
        var warnings = ExecuteInProcessRemoval(targets, _log);
        var detail = warnings.Count == 0
            ? "Uninstall completed."
            : "Uninstall completed with notes: " + string.Join("; ", warnings);
        return Task.FromResult(new UninstallExecutionResult(true, Detail: detail, AgentWillDisconnect: false));
    }

    /// <summary>
    /// Entry point for the detached <c>RemotePCDiagnostics.Agent.exe remote-uninstall</c> helper process.
    /// Runs outside the service job so it can stop and delete the agent service and clean up its own temp folder.
    /// </summary>
    public static int RunRemoteUninstall(AgentArgs args)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("Remote uninstall is only supported on Windows.");
            return AgentServiceInstaller.ExitError;
        }

        if (!args.RemoveApp && !args.RemoveAgent && !args.RemoveSavedState)
        {
            Console.Error.WriteLine("At least one of --remove-app, --remove-agent, or --remove-saved-state is required.");
            return AgentServiceInstaller.ExitError;
        }

        // Give the agent service a moment to flush the "uninstalling" progress message over gRPC before stopping it.
        if (args.RemoveAgent)
            Thread.Sleep(TimeSpan.FromSeconds(1));

        var targets = new UninstallTargets(args.RemoveApp, args.RemoveAgent, args.RemoveSavedState);
        var notes = ExecuteInProcessRemoval(targets, Console.WriteLine);
        foreach (var note in notes)
            Console.WriteLine(note);

        ScheduleTempHelperCleanupIfApplicable();
        return AgentServiceInstaller.ExitOk;
    }

    private static List<string> ExecuteInProcessRemoval(UninstallTargets targets, Action<string>? log)
    {
        var notes = new List<string>();

        if (targets.RemoveApp)
        {
            // When keeping the agent, clear HostEverSeen so DesktopInstallWatch does not self-remove the agent.
            if (!targets.RemoveAgent)
            {
                try { AgentPaths.WriteHostWatch(new AgentHostWatchState { HostEverSeen = false }); }
                catch { }
            }

            StopHostProcesses(log);
            UninstallInnoDesktopApp(keepAgent: !targets.RemoveAgent, cleanState: targets.RemoveSavedState, log, notes);
            UninstallMsixDesktopApp(log, notes);
        }

        if (targets.RemoveAgent)
        {
            UninstallAgentMsi(log, notes);
            try
            {
                foreach (var line in AgentServiceInstaller.RemoveInstalledAgent(stopService: true))
                    log?.Invoke("[rpcd-uninstall] " + line);
            }
            catch (Exception ex)
            {
                notes.Add($"Agent removal warning: {ex.Message}");
                log?.Invoke($"[rpcd-uninstall] Agent removal warning: {ex.Message}");
            }
        }

        if (targets.RemoveSavedState)
        {
            var localAppDirs = DiscoverUserLocalAppDataDirs();
            var cleanup = AgentRemoval.DeleteSavedState(
                AgentPaths.ProgramDataDir(),
                localAppDirs,
                removeProgramDataRoot: targets.RemoveAgent);
            foreach (var r in cleanup.Removed)
                log?.Invoke($"[rpcd-uninstall] Removed saved state '{r}'.");
        }

        return notes;
    }

    private static void LaunchDetachedRemoteUninstall(UninstallTargets targets, Action<string>? log)
    {
        var sourceExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(sourceExe) || !File.Exists(sourceExe))
            sourceExe = AgentPaths.DefaultInstalledAgentExe();
        if (string.IsNullOrWhiteSpace(sourceExe) || !File.Exists(sourceExe))
            throw new InvalidOperationException("Cannot locate RemotePCDiagnostics.Agent.exe to start remote uninstall.");

        var tempDir = Path.Combine(Path.GetTempPath(), "rpcd-remote-uninstall-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        var tempExe = Path.Combine(tempDir, Path.GetFileName(sourceExe));
        CopyDeploymentForHelper(sourceExe, tempDir, tempExe);

        var argList = new List<string> { "remote-uninstall" };
        if (targets.RemoveApp) argList.Add("--remove-app");
        if (targets.RemoveAgent) argList.Add("--remove-agent");
        if (targets.RemoveSavedState) argList.Add("--remove-saved-state");
        var arguments = string.Join(' ', argList);

        if (JobBreakawayProcess.TryStart(tempExe, arguments, tempDir, out var process))
        {
            process?.Dispose();
            log?.Invoke($"[rpcd-uninstall] Started detached helper '{tempExe} {arguments}' (breakaway).");
            return;
        }

        var fallback = Process.Start(new ProcessStartInfo
        {
            FileName = tempExe,
            Arguments = arguments,
            WorkingDirectory = tempDir,
            UseShellExecute = false,
            CreateNoWindow = true,
        }) ?? throw new InvalidOperationException("Failed to start detached remote uninstall helper.");
        fallback.Dispose();
        log?.Invoke($"[rpcd-uninstall] Started detached helper '{tempExe} {arguments}'.");
    }

    private static void CopyDeploymentForHelper(string sourceExe, string targetDir, string targetExe)
    {
        var sourceDir = Path.GetDirectoryName(sourceExe) ?? AppContext.BaseDirectory;
        var runtimeConfig = Path.Combine(sourceDir, "RemotePCDiagnostics.Agent.runtimeconfig.json");
        if (File.Exists(runtimeConfig))
        {
            foreach (var file in Directory.GetFiles(sourceDir))
                File.Copy(file, Path.Combine(targetDir, Path.GetFileName(file)), overwrite: true);
        }
        else
        {
            File.Copy(sourceExe, targetExe, overwrite: true);
        }
    }

    private static void StopHostProcesses(Action<string>? log)
    {
        try
        {
            foreach (var proc in Process.GetProcessesByName("RemotePCDiagnostics.Host"))
            {
                try
                {
                    if (!proc.HasExited)
                    {
                        proc.Kill(entireProcessTree: true);
                        proc.WaitForExit(5000);
                    }
                }
                catch { }
                finally { proc.Dispose(); }
            }
        }
        catch (Exception ex)
        {
            log?.Invoke($"[rpcd-uninstall] Could not stop Host processes: {ex.Message}");
        }
    }

    private static void UninstallInnoDesktopApp(bool keepAgent, bool cleanState, Action<string>? log, List<string> notes)
    {
        var uninstallerExe = FindInnoUninstallerExe();
        if (string.IsNullOrWhiteSpace(uninstallerExe) || !File.Exists(uninstallerExe))
            return;

        var args = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART";
        if (keepAgent) args += " /KEEPAGENT";
        if (cleanState) args += " /CLEANSTATE";

        log?.Invoke($"[rpcd-uninstall] Running Inno Setup uninstaller: \"{uninstallerExe}\" {args}");
        var (code, output) = RunHiddenProcess(uninstallerExe, args, TimeSpan.FromMinutes(3));
        if (code != 0)
            notes.Add($"Desktop uninstaller exited {code}" + (string.IsNullOrWhiteSpace(output) ? "" : $": {output}"));
    }

    private static string? FindInnoUninstallerExe()
    {
        if (!OperatingSystem.IsWindows()) return null;
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
                using var uninstall = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
                if (uninstall is null) continue;
                foreach (var name in uninstall.GetSubKeyNames())
                {
                    if (!AgentRemoval.IsDesktopUninstallRegistryKey(name)) continue;
                    using var sub = uninstall.OpenSubKey(name);
                    var raw = sub?.GetValue("UninstallString") as string;
                    var exe = ExtractExecutablePath(raw);
                    if (!string.IsNullOrWhiteSpace(exe) && File.Exists(exe))
                        return exe;
                }
            }
            catch { }
        }
        return null;
    }

    internal static string? ExtractExecutablePath(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return null;
        var trimmed = commandLine.Trim();
        if (trimmed.StartsWith('"'))
        {
            var end = trimmed.IndexOf('"', 1);
            return end > 1 ? trimmed[1..end] : null;
        }
        var space = trimmed.IndexOf(' ');
        return space > 0 ? trimmed[..space] : trimmed;
    }

    private static void UninstallMsixDesktopApp(Action<string>? log, List<string> notes)
    {
        if (!OperatingSystem.IsWindows()) return;
        var observation = DesktopInstallProbe.Observe();
        if (!observation.MsixPackagePresent) return;

        var ps = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        if (!File.Exists(ps)) ps = "powershell.exe";

        const string script =
            "$ErrorActionPreference='SilentlyContinue'; " +
            "Get-AppxPackage -AllUsers | Where-Object { $_.Name -like '*RemotePCDiagnostics*' -and $_.Name -notlike '*Agent*' } | Remove-AppxPackage -AllUsers; " +
            "Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -like '*RemotePCDiagnostics*' -and $_.DisplayName -notlike '*Agent*' } | Remove-AppxProvisionedPackage -Online | Out-Null";
        var args = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{script}\"";
        log?.Invoke("[rpcd-uninstall] Removing Store/MSIX desktop package for all users.");
        var (code, output) = RunHiddenProcess(ps, args, TimeSpan.FromMinutes(2));
        if (code != 0)
            notes.Add($"Store package removal exited {code}" + (string.IsNullOrWhiteSpace(output) ? "" : $": {output}"));
    }

    private static void UninstallAgentMsi(Action<string>? log, List<string> notes)
    {
        if (!OperatingSystem.IsWindows()) return;
        var productCodes = FindAgentMsiProductCodes();
        if (productCodes.Count == 0) return;

        var msiexec = Path.Combine(Environment.SystemDirectory, "msiexec.exe");
        if (!File.Exists(msiexec)) msiexec = "msiexec.exe";

        foreach (var code in productCodes)
        {
            var args = $"/x {code} /qn /norestart";
            log?.Invoke($"[rpcd-uninstall] Running Agent MSI uninstall: msiexec.exe {args}");
            var (exit, output) = RunHiddenProcess(msiexec, args, TimeSpan.FromMinutes(2));
            // 0 = success, 1605 = already uninstalled, 3010 = success (reboot requested)
            if (exit is not (0 or 1605 or 3010))
                notes.Add($"Agent MSI uninstall ({code}) exited {exit}" + (string.IsNullOrWhiteSpace(output) ? "" : $": {output}"));
        }
    }

    private static List<string> FindAgentMsiProductCodes()
    {
        var codes = new List<string>();
        if (!OperatingSystem.IsWindows()) return codes;

        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
                using var uninstall = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
                if (uninstall is null) continue;
                foreach (var name in uninstall.GetSubKeyNames())
                {
                    if (!name.StartsWith('{') || !name.EndsWith('}')) continue;
                    using var sub = uninstall.OpenSubKey(name);
                    var displayName = sub?.GetValue("DisplayName") as string;
                    if (string.Equals(displayName, "Remote PC Diagnostics Agent", StringComparison.OrdinalIgnoreCase)
                        && !codes.Contains(name, StringComparer.OrdinalIgnoreCase))
                    {
                        codes.Add(name);
                    }
                }
            }
            catch { }
        }
        return codes;
    }

    private static IReadOnlyList<string> DiscoverUserLocalAppDataDirs()
    {
        var dirs = new List<string>();
        try
        {
            var systemDrive = Path.GetPathRoot(Environment.SystemDirectory);
            if (!string.IsNullOrWhiteSpace(systemDrive))
            {
                var usersRoot = Path.Combine(systemDrive, "Users");
                if (Directory.Exists(usersRoot))
                {
                    foreach (var profile in Directory.GetDirectories(usersRoot))
                    {
                        var candidate = Path.Combine(profile, "AppData", "Local", "RemotePCDiagnostics");
                        if (Directory.Exists(candidate))
                            dirs.Add(candidate);
                    }
                }
            }
        }
        catch { }
        return dirs;
    }

    private static void ScheduleTempHelperCleanupIfApplicable()
    {
        try
        {
            var exe = Environment.ProcessPath;
            var dir = string.IsNullOrWhiteSpace(exe) ? null : Path.GetDirectoryName(exe);
            var folderName = string.IsNullOrWhiteSpace(dir) ? null : Path.GetFileName(dir);
            if (string.IsNullOrWhiteSpace(dir)
                || string.IsNullOrWhiteSpace(folderName)
                || !folderName.StartsWith("rpcd-remote-uninstall-", StringComparison.OrdinalIgnoreCase))
                return;

            var cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");
            if (!File.Exists(cmd)) cmd = "cmd.exe";
            Process.Start(new ProcessStartInfo
            {
                FileName = cmd,
                Arguments = AgentRemoval.DelayedDirectoryDeleteArguments(dir),
                UseShellExecute = false,
                CreateNoWindow = true,
            })?.Dispose();
        }
        catch { }
    }

    private static (int ExitCode, string Output) RunHiddenProcess(string fileName, string arguments, TimeSpan timeout)
    {
        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            });
            if (proc is null) return (-1, "Failed to start process.");
            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit((int)timeout.TotalMilliseconds))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return (-2, "Timed out.");
            }
            var combined = (stdoutTask.GetAwaiter().GetResult() + "\n" + stderrTask.GetAwaiter().GetResult()).Trim();
            return (proc.ExitCode, combined);
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
    }

    public void Dispose()
    {
        CancellationTokenSource? toCancel;
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            toCancel = _waitCts;
            _waitCts = null;
        }
        try { toCancel?.Cancel(); } catch (ObjectDisposedException) { } catch { }
    }
}
