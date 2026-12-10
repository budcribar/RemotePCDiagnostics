using System.Diagnostics;
using System.Text.Json;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Composition.Unix;

/// <summary>
/// The service workflow's restarts on Linux and macOS (docs/linux.md). Restarting is real, also on a simulated PC (docs/simulation.md):
/// <c>shutdown -r</c> (through the root Agent on a real Linux PC, or directly via the Simulator's polkit rule). Coming back: before the
/// restart the app saves its session's restart command line (<see cref="AppRelaunchFile"/>) either in its simulated Agent folder or through
/// the root Agent's protected state folder (<see cref="ProtectedState.PendingRelaunchFile"/>), and the Agent starts the app again in the
/// same session after reboot. For local (non-remote) Linux desktop sessions, an XDG autostart entry resumes the app when the user signs in.
/// </summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("restarting the computer stays real on a simulated PC; the resume request is the app's own file")]
public sealed class UnixWorkflowSystem(UnixFolders folders, SessionContext session, Action<string>? log = null,
    Func<string, IReadOnlyList<string>, CancellationToken, Task<int>>? run = null, Func<string, string?>? env = null,
    IElevatedCommandBridge? bridge = null) : IWorkflowSystem
{
    private readonly Func<string, IReadOnlyList<string>, CancellationToken, Task<int>> _run = run ?? RunAsync;
    private readonly Func<string, string?> _env = env ?? Environment.GetEnvironmentVariable;
    private readonly bool _hasCustomEnv = env is not null;
    private readonly IElevatedCommandBridge? _bridge = bridge;

    /// <summary>The Agent's folder (where its agent.json is), or null when no Agent started this app.</summary>
    public string? AgentFolder() => UnixAppRestart.AgentFolder(_env);

    /// <summary>The command line the Agent starts the app with after the restart: this session, plus continue the workflow.</summary>
    public IReadOnlyList<string>? ResumeArguments() =>
        session.Mode == SessionMode.Remote && session.ServerUri is { } server && session.SessionId != Guid.Empty
            ? [.. SessionLaunchOptions.RestartArguments(server, session.SessionId, session.Unattended, session.Voice, session.Group, session.Admin,
                session.RemoteUserHadControl, session.RemoteUserName), SessionLaunchOptions.WorkflowArg]
            : null;

    private string? LocalAutostartFile()
    {
        var configHome = _env("XDG_CONFIG_HOME");
        if (string.IsNullOrWhiteSpace(configHome))
        {
            var home = _env("HOME");
            if (string.IsNullOrWhiteSpace(home) && !_hasCustomEnv)
                home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (string.IsNullOrWhiteSpace(home))
                return null;
            configHome = Path.Combine(home, ".config");
        }
        return Path.Combine(configHome, "autostart", "remotepcdiagnostics-workflow.desktop");
    }

    public async Task<bool> RegisterResumeAsync(CancellationToken ct)
    {
        var folder = AgentFolder();
        var arguments = ResumeArguments();

        // 1. Simulated PC: the Agent's folder is writable by the same user.
        if (folder is not null && arguments is not null)
        {
            try
            {
                AppRelaunchFile.Save(folder, arguments);
                log?.Invoke($"[workflow] resume after restart saved for the Agent: {string.Join(' ', arguments)}");
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                log?.Invoke($"[workflow] resume after restart (direct folder): {ex.Message}");
            }
        }

        // 2. Real Linux PC: save pending-app-relaunch.json through the root Agent service socket.
        if (arguments is not null && _bridge is { IsConnected: true })
        {
            var json = JsonSerializer.Serialize(new AppRelaunchFile.Request(DateTimeOffset.UtcNow, arguments), AgentJsonContext.Default.Request);
            if (await _bridge.WriteStateFileAsync(ProtectedState.PendingRelaunchFile, json, ct).ConfigureAwait(false))
            {
                log?.Invoke($"[workflow] resume after restart saved via root Agent: {string.Join(' ', arguments)}");
                return true;
            }
            log?.Invoke("[workflow] root Agent declined saving pending-app-relaunch.json");
        }

        // 3. Local Linux desktop session (not launched from a relay): XDG autostart desktop entry.
        if (session.Mode == SessionMode.Local && OperatingSystem.IsLinux() && LocalAutostartFile() is { } desktopPath)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(desktopPath)!);
                var exe = Environment.ProcessPath is { Length: > 0 } p ? p : "/opt/remotepcdiagnostics/RemotePCDiagnostics.Host";
                var entry = $"[Desktop Entry]\nType=Application\nName=Remote PC Diagnostics (Resume Workflow)\nExec=\"{exe}\" {SessionLaunchOptions.WorkflowArg}\nX-GNOME-Autostart-enabled=true\n";
                File.WriteAllText(desktopPath, entry);
                log?.Invoke($"[workflow] local resume autostart entry written: {desktopPath}");
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                log?.Invoke($"[workflow] local autostart entry failed: {ex.Message}");
            }
        }

        log?.Invoke($"[workflow] resume after restart: {(arguments is null ? "not a remote session" : "Agent not connected")}");
        return false;
    }

    public async Task<bool> RemoveResumeAsync(CancellationToken ct)
    {
        var ok = true;
        if (AgentFolder() is { } folder)
        {
            var path = AppRelaunchFile.PathIn(folder);
            try { File.Delete(path); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            if (File.Exists(path)) ok = false;
        }
        if (_bridge is { IsConnected: true })
        {
            try { _ = await _bridge.WriteStateFileAsync(ProtectedState.PendingRelaunchFile, null, ct).ConfigureAwait(false); }
            catch { }
        }
        if (OperatingSystem.IsLinux() && LocalAutostartFile() is { } desktop)
        {
            try
            {
                if (File.Exists(desktop)) File.Delete(desktop);
            }
            catch { }
        }
        return ok;
    }

    /// <summary><c>shutdown -r</c> takes whole minutes: now for under half a minute, else rounded up.</summary>
    public static string When(TimeSpan delay) =>
        delay < TimeSpan.FromSeconds(30) ? "now" : "+" + (int)Math.Ceiling(delay.TotalMinutes);

    public async Task<bool> RestartAsync(TimeSpan delay, string message, CancellationToken ct)
    {
        var when = When(delay);
        string[] args = string.IsNullOrWhiteSpace(message) ? ["-r", when] : ["-r", when, message];
        if (_bridge is { IsConnected: true })
        {
            var elevated = await _bridge.RunElevatedAsync("shutdown", args, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
            if (elevated is { ExitCode: 0 })
            {
                log?.Invoke($"[workflow] elevated shutdown -r {when}: exit 0");
                return true;
            }
            log?.Invoke($"[workflow] elevated shutdown -r {when}: {(elevated is null ? "not run" : $"exit {elevated.ExitCode}: {elevated.StdErr.Trim()}")}");
        }
        var exit = await _run("shutdown", args, ct).ConfigureAwait(false);
        log?.Invoke($"[workflow] shutdown -r {when}: exit {exit}");
        return exit == 0;
    }

    public async Task AbortRestartAsync(CancellationToken ct)
    {
        if (_bridge is { IsConnected: true })
        {
            var elevated = await _bridge.RunElevatedAsync("shutdown", ["-c"], TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
            if (elevated is { ExitCode: 0 }) return;
        }
        await _run("shutdown", ["-c"], ct).ConfigureAwait(false);
    }

    public TimeSpan Uptime => TimeSpan.FromMilliseconds(Environment.TickCount64);

    /// <summary>On a simulated PC, the Agent's systemd user unit starts at boot (lingering). On a real Linux PC, the user signs into the desktop.</summary>
    public RestartSignInStatus GetRestartSignIn() => new(AgentFolder() is not null, null);

    public string ReportFile(DateTimeOffset when) => Path.Combine(folders.Reports, $"Service report {when.ToLocalTime():yyyy-MM-dd HHmmss}.html");

    public void SaveReport(string path, string html)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, html);
    }

    private static async Task<int> RunAsync(string file, IReadOnlyList<string> arguments, CancellationToken ct)
    {
        try
        {
            var psi = new ProcessStartInfo(file) { UseShellExecute = false };
            foreach (var a in arguments) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            await p.WaitForExitAsync(ct).ConfigureAwait(false);
            return p.ExitCode;
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return -1; }
    }
}
