using System.IO;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Host;

/// <summary>
/// Windows side of the service workflow: a "continue after sign-in" task, restarts that sign back in (shutdown /g), and the saved report.
/// What needs administrator rights is done by the Agent (<paramref name="bridge"/>): the app never runs as administrator.
/// </summary>
public sealed class WindowsWorkflowSystem(SystemCommandRunner commands, ISessionContext session, ILogger? log = null, IElevatedCommandBridge? bridge = null) : IWorkflowSystem
{
    public const string TaskName = WorkflowService.ResumeTaskName;
    private void Log(string m) => log.Info("[workflow] " + m);
    private void LogWarn(string m) => log.Warn("[workflow] " + m);

    private async Task<bool> AgentScriptAsync(AdminPipeScript script, CancellationToken ct)
    {
        var r = await commands.RunAgentScriptAsync(script, null, ct).ConfigureAwait(false);
        Log($"{script.Name} exit={r?.ExitCode} err={r?.StdErr.Trim()}");
        return r is { ExitCode: 0 };
    }


    // ---- continue after sign-in ----
    // Task Scheduler starts the Agent's launcher with highest privileges (no UAC prompt, unlike RunOnce); the launcher starts the app
    // un-elevated in the user's session with its admin pipe, so the rest of the workflow has the Agent from the start.
    // A task with highest privileges can only be registered with administrator rights: the Agent registers it, from its own folder and
    // a script it builds itself (AgentScripts.ResumeTaskRegister); the app sends only the user and its launch arguments.
    public string? RegisterResumeError { get; private set; }

    public async Task<bool> RegisterResumeAsync(CancellationToken ct)
    {
        RegisterResumeError = null;
        var exe = Environment.ProcessPath ?? throw new InvalidOperationException("No process path");
        if (bridge is not { IsConnected: true }) { LogWarn("register resume task: the Agent isn't connected"); return false; }
        var full = SessionLaunchOptions.BuildResumeCommandLine(exe, session.Mode, session.ServerUri, session.SessionId, session.Unattended, session.Voice, session.Group, requester: session.RemoteUserName);
        var launch = ResumeTaskScript.LaunchArguments(exe, full).Append(SessionLaunchOptions.WorkflowArg);
        var user = $"{Environment.UserDomainName}\\{Environment.UserName}";
        var script = AgentScripts.Of(AgentScripts.ResumeTaskRegister, [AgentScripts.WorkflowTask, user, .. launch]);
        Log($"register resume task (Agent): {string.Join(' ', script.Args ?? [])}");
        var r = await commands.RunAgentScriptAsync(script, null, ct).ConfigureAwait(false);
        Log($"{script.Name} exit={r?.ExitCode} err={r?.StdErr.Trim()}");
        if (r is { ExitCode: 0 }) return true;
        RegisterResumeError = r is null ? null : r.StdErr.Trim() is { Length: > 0 } err ? err : $"exit code {r.ExitCode}";
        return false;
    }

    /// <summary>Removes the task (a missing task is fine) and fails only when it's still registered afterwards.</summary>
    public Task<bool> RemoveResumeAsync(CancellationToken ct) =>
        AgentScriptAsync(AgentScripts.Of(AgentScripts.ResumeTaskRemove, AgentScripts.WorkflowTask), ct);

    // ---- restart ----
    public string? RestartSignInNote { get; private set; }
    public bool? RestartSignsBackIn { get; private set; }

    public async Task<bool> RestartAsync(TimeSpan delay, string message, CancellationToken ct)
    {
        var restart = await WindowsRestart.RequestAsync(commands, (int)delay.TotalSeconds, message, ct).ConfigureAwait(false);
        var signIn = GetRestartSignIn();
        RestartSignsBackIn = restart.Accepted ? signIn.AlreadyAutomatic || (restart.AsksToSignBackIn && signIn.RestartSignOn == true) : null;
        RestartSignInNote = restart.Accepted ? WindowsRestart.SignInNote(restart, signIn) : null;
        return restart.Accepted;
    }

    public async Task AbortRestartAsync(CancellationToken ct) =>
        await commands.RunAsync(SystemCommandRunner.SystemTool("shutdown.exe"), ["/a"], ct).ConfigureAwait(false);

    public TimeSpan Uptime => TimeSpan.FromMilliseconds(Environment.TickCount64);

    // ---- signing back in after a restart ----
    public RestartSignInStatus GetRestartSignIn() => WindowsRestart.ReadSignIn(Log);

    // ---- report ----
    public string ReportFile(DateTimeOffset when) =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments), "Remote PC Diagnostics", $"Service report {when.LocalDateTime:yyyy-MM-dd HHmm}.html");

    public string CertificateFile(DateTimeOffset when, string certificateId) =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments), "Remote PC Diagnostics", $"Hardware QA Certificate {certificateId}.html");

    public void SaveReport(string path, string html)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, html);
    }
}
