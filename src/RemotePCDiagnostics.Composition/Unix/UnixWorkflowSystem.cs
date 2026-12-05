using System.Diagnostics;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Composition.Unix;

/// <summary>
/// The service workflow's restarts on Linux and macOS (docs/linux.md). Restarting is real, also on a simulated PC (docs/simulation.md):
/// <c>shutdown -r</c>, which the Simulator package lets its user run (a polkit rule). Coming back: before the restart the app saves its
/// session's restart command line in its Agent's folder (<see cref="AppRelaunchFile"/>, next to the Agent's agent.json), and the Agent,
/// which systemd starts at boot, starts the app again in the same session. Reports are saved in the data folder.
/// </summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("restarting the computer stays real on a simulated PC; the resume request is the app's own file")]
public sealed class UnixWorkflowSystem(UnixFolders folders, SessionContext session, Action<string>? log = null,
    Func<string, IReadOnlyList<string>, CancellationToken, Task<int>>? run = null, Func<string, string?>? env = null) : IWorkflowSystem
{
    private readonly Func<string, IReadOnlyList<string>, CancellationToken, Task<int>> _run = run ?? RunAsync;
    private readonly Func<string, string?> _env = env ?? Environment.GetEnvironmentVariable;

    /// <summary>The Agent's folder (where its agent.json is), or null when no Agent started this app.</summary>
    public string? AgentFolder() =>
        _env(AgentLayout.ConfigPathEnvVar) is { Length: > 0 } config && Path.IsPathRooted(config) ? Path.GetDirectoryName(config) : null;

    /// <summary>The command line the Agent starts the app with after the restart: this session, plus continue the workflow.</summary>
    public IReadOnlyList<string>? ResumeArguments() =>
        session.Mode == SessionMode.Remote && session.ServerUri is { } server && session.SessionId != Guid.Empty
            ? [.. SessionLaunchOptions.RestartArguments(server, session.SessionId, session.Unattended, session.Voice, session.Group, session.Admin,
                session.RemoteUserHadControl, session.RemoteUserName), SessionLaunchOptions.WorkflowArg]
            : null;

    public Task<bool> RegisterResumeAsync(CancellationToken ct)
    {
        var folder = AgentFolder();
        var arguments = ResumeArguments();
        if (folder is null || arguments is null)
        {
            log?.Invoke($"[workflow] resume after restart: {(folder is null ? "no Agent started this app" : "not a remote session")}");
            return Task.FromResult(false);
        }
        try
        {
            AppRelaunchFile.Save(folder, arguments);
            log?.Invoke($"[workflow] resume after restart saved for the Agent: {string.Join(' ', arguments)}");
            return Task.FromResult(true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            log?.Invoke($"[workflow] resume after restart: {ex.Message}");
            return Task.FromResult(false);
        }
    }

    public Task<bool> RemoveResumeAsync(CancellationToken ct)
    {
        if (AgentFolder() is not { } folder) return Task.FromResult(true);
        var path = AppRelaunchFile.PathIn(folder);
        try { File.Delete(path); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return Task.FromResult(!File.Exists(path));
    }

    /// <summary><c>shutdown -r</c> takes whole minutes: now for under half a minute, else rounded up.</summary>
    public static string When(TimeSpan delay) =>
        delay < TimeSpan.FromSeconds(30) ? "now" : "+" + (int)Math.Ceiling(delay.TotalMinutes);

    public async Task<bool> RestartAsync(TimeSpan delay, string message, CancellationToken ct)
    {
        var exit = await _run("shutdown", ["-r", When(delay), message], ct).ConfigureAwait(false);
        log?.Invoke($"[workflow] shutdown -r {When(delay)}: exit {exit}");
        return exit == 0;
    }

    public async Task AbortRestartAsync(CancellationToken ct) => await _run("shutdown", ["-c"], ct).ConfigureAwait(false);

    public TimeSpan Uptime => TimeSpan.FromMilliseconds(Environment.TickCount64);

    /// <summary>Nobody signs in after a restart: the Agent's systemd unit starts at boot (lingering), and the Agent starts the app.</summary>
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
