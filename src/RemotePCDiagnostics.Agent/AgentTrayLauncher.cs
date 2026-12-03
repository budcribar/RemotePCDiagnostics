using System.Diagnostics;
using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// Launches and supervises the user-session <c>RemotePCDiagnostics.Agent.exe tray</c> helper from the Session 0
/// agent service whenever the relay link is connected and a user is signed in.
/// </summary>
internal sealed class AgentTrayLauncher : IDisposable
{
    private readonly Action<string>? _log;
    private readonly object _gate = new();
    private bool _connected;
    private uint? _launchedSessionId;
    private Process? _trayProcess;
    private bool _disposed;

    public AgentTrayLauncher(Action<string>? log)
    {
        _log = log;
    }

    public void OnLinkChanged(bool connected)
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            _connected = connected;
        }

        if (connected)
            EnsureTrayRunning();
    }

    public async Task RunMonitorAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            return;

        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(AgentTrayPolicy.ServiceEnsureInterval, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            bool connected;
            lock (_gate) connected = _connected && !_disposed;
            if (connected)
                EnsureTrayRunning();
        }
    }

    private void EnsureTrayRunning()
    {
        if (!OperatingSystem.IsWindows())
            return;

        if (!Win32Session.TryGetActiveUserSessionId(out var sessionId))
            return;

        var agentExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(agentExe) || !File.Exists(agentExe))
            return;

        lock (_gate)
        {
            if (_disposed || !_connected)
                return;

            var alive = false;
            if (_trayProcess is not null)
            {
                try { alive = !_trayProcess.HasExited; }
                catch { alive = false; }
                if (!alive)
                {
                    try { _trayProcess.Dispose(); } catch { }
                    _trayProcess = null;
                    _launchedSessionId = null;
                }
            }

            var pendingNotice = File.Exists(AgentPaths.ReadyNoticePath());
            if (alive && _launchedSessionId == sessionId && !pendingNotice)
                return;

            var notifyReady = pendingNotice && AgentPaths.TryConsumeReadyNoticePending();
            var cmd = AgentTrayPolicy.TrayCommandLine(agentExe, notifyReady);
            var workingDir = Path.GetDirectoryName(agentExe) ?? "";
            var (proc, error) = Win32Session.StartInActiveUserSession(
                agentExe,
                cmd,
                workingDir,
                preferElevatedToken: false,
                createNoWindow: true);

            if (proc is null)
            {
                if (notifyReady)
                    AgentPaths.WriteReadyNoticePending();
                if (!string.IsNullOrWhiteSpace(error))
                    _log?.Invoke($"[tray] Could not start tray helper in session {sessionId}: {error}");
                return;
            }

            if (!alive || _launchedSessionId != sessionId)
            {
                try { _trayProcess?.Dispose(); } catch { }
                _trayProcess = proc;
                _launchedSessionId = sessionId;
            }
            else
            {
                // This was a short-lived --notify-ready signal to the already-running tray helper.
                try { proc.Dispose(); } catch { }
            }
        }
    }

    public void Dispose()
    {
        Process? proc;
        lock (_gate)
        {
            if (_disposed)
                return;
            _disposed = true;
            _connected = false;
            proc = _trayProcess;
            _trayProcess = null;
            _launchedSessionId = null;
        }

        if (proc is not null)
        {
            try
            {
                if (!proc.HasExited)
                    proc.Kill(entireProcessTree: false);
            }
            catch { }
            finally
            {
                try { proc.Dispose(); } catch { }
            }
        }
    }
}
