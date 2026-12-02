using PeakSWC.RemoteWebView.Agent;
using RemotePCDiagnostics.Agent;
using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent.Core.Tests;

public class RpcdRemoteUninstallerTests
{
    private sealed class DummyLease : IDisposable
    {
        public void Dispose() { }
    }

    [Fact]
    public void Remote_uninstall_cli_flags_parse_cleanly()
    {
        var all = AgentCommandLine.Parse(["remote-uninstall", "--remove-app", "--remove-agent", "--remove-saved-state"]);
        Assert.Null(all.Error);
        Assert.Equal(AgentCommand.RemoteUninstall, all.Command);
        Assert.True(all.RemoveApp);
        Assert.True(all.RemoveAgent);
        Assert.True(all.RemoveSavedState);

        var appOnly = AgentCommandLine.Parse(["remote-uninstall", "--remove-app"]);
        Assert.Null(appOnly.Error);
        Assert.True(appOnly.RemoveApp);
        Assert.False(appOnly.RemoveAgent);
        Assert.False(appOnly.RemoveSavedState);

        Assert.NotNull(AgentCommandLine.Parse(["remote-uninstall", "--remove-app=true"]).Error);
        Assert.NotNull(AgentCommandLine.Parse(["remote-uninstall", "--server=https://example.com"]).Error);
    }

    [Fact]
    public void DeleteSavedState_removes_state_logs_and_sessions_while_keeping_agent_config_when_agent_stays()
    {
        var root = Path.Combine(Path.GetTempPath(), "rpcd-savedstate-" + Guid.NewGuid().ToString("N"));
        var data = Path.Combine(root, "RemotePCDiagnostics");
        var userLocal = Path.Combine(root, "Users", "Alice", "AppData", "Local", "RemotePCDiagnostics");
        Directory.CreateDirectory(Path.Combine(data, "state"));
        Directory.CreateDirectory(Path.Combine(data, "logs"));
        Directory.CreateDirectory(Path.Combine(data, "sessions"));
        Directory.CreateDirectory(userLocal);
        File.WriteAllText(Path.Combine(data, "agent.json"), "{\"key\":\"keep\"}");
        File.WriteAllText(Path.Combine(data, "state", "changes.json"), "{}");
        File.WriteAllText(Path.Combine(data, "logs", "app.log"), "log");
        File.WriteAllText(Path.Combine(userLocal, "prefs.json"), "{}");

        try
        {
            var res = AgentRemoval.DeleteSavedState(data, [userLocal], removeProgramDataRoot: false);
            Assert.False(Directory.Exists(Path.Combine(data, "state")));
            Assert.False(Directory.Exists(Path.Combine(data, "logs")));
            Assert.False(Directory.Exists(Path.Combine(data, "sessions")));
            Assert.False(Directory.Exists(userLocal));
            Assert.True(File.Exists(Path.Combine(data, "agent.json")));
            Assert.NotEmpty(res.Removed);

            // When removeProgramDataRoot is true (full uninstall including agent), the entire ProgramData folder is removed.
            AgentRemoval.DeleteSavedState(data, null, removeProgramDataRoot: true);
            Assert.False(Directory.Exists(data));
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task Refuses_when_unapproved_or_no_targets_selected()
    {
        var executed = false;
        using var uninstaller = new RpcdRemoteUninstaller(
            log: null,
            holdUpdateLock: () => new DummyLease(),
            isSessionRunning: () => false,
            executeUninstall: (_, _) =>
            {
                executed = true;
                return Task.FromResult(new RpcdRemoteUninstaller.UninstallExecutionResult(true));
            });

        var reports = new List<UninstallRpcdProgress>();
        await uninstaller.HandleHubAsync(
            new UninstallRpcdCommand { RequestId = "r-1", RemoveApp = true, RemoveAgent = true, RemoveSavedState = true, Approved = false },
            (p, _) => { reports.Add(p); return Task.CompletedTask; },
            CancellationToken.None);

        Assert.False(executed);
        Assert.Single(reports);
        Assert.Equal("refused", reports[0].Stage);
        Assert.True(reports[0].Terminal);

        reports.Clear();
        await uninstaller.HandleHubAsync(
            new UninstallRpcdCommand { RequestId = "r-2", RemoveApp = false, RemoveAgent = false, RemoveSavedState = false, Approved = true },
            (p, _) => { reports.Add(p); return Task.CompletedTask; },
            CancellationToken.None);

        Assert.False(executed);
        Assert.Single(reports);
        Assert.Equal("refused", reports[0].Stage);
        Assert.True(reports[0].Terminal);
    }

    [Fact]
    public async Task Waits_until_idle_then_executes_and_reports_succeeded()
    {
        var busy = true;
        RpcdRemoteUninstaller.UninstallTargets? seenTargets = null;
        using var uninstaller = new RpcdRemoteUninstaller(
            log: null,
            holdUpdateLock: () => busy ? null : new DummyLease(),
            isSessionRunning: () => false,
            executeUninstall: (t, _) =>
            {
                seenTargets = t;
                return Task.FromResult(new RpcdRemoteUninstaller.UninstallExecutionResult(true, Detail: "Done.", AgentWillDisconnect: false));
            },
            waitPollInterval: TimeSpan.FromMilliseconds(20));

        var reports = new List<UninstallRpcdProgress>();
        var waitingSeen = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var run = uninstaller.HandleHubAsync(
            new UninstallRpcdCommand { RequestId = "r-wait", RemoveApp = true, RemoveAgent = false, RemoveSavedState = true, Approved = true },
            (p, _) =>
            {
                reports.Add(p);
                if (p.Stage == "waiting") waitingSeen.TrySetResult();
                return Task.CompletedTask;
            },
            CancellationToken.None);

        await waitingSeen.Task.WaitAsync(TimeSpan.FromSeconds(3));
        busy = false;
        await run.WaitAsync(TimeSpan.FromSeconds(3));

        Assert.Equal(new RpcdRemoteUninstaller.UninstallTargets(true, false, true), seenTargets);
        Assert.Equal(["waiting", "uninstalling", "succeeded"], reports.Select(r => r.Stage).ToArray());
        Assert.True(reports.Last().Terminal);
    }

    [Fact]
    public async Task Cancel_stops_an_uninstall_that_is_waiting_for_idle()
    {
        var executed = false;
        using var uninstaller = new RpcdRemoteUninstaller(
            log: null,
            holdUpdateLock: () => null,
            isSessionRunning: () => true,
            executeUninstall: (_, _) =>
            {
                executed = true;
                return Task.FromResult(new RpcdRemoteUninstaller.UninstallExecutionResult(true));
            },
            waitPollInterval: TimeSpan.FromMilliseconds(20));

        var reports = new List<UninstallRpcdProgress>();
        var waitingSeen = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var run = uninstaller.HandleHubAsync(
            new UninstallRpcdCommand { RequestId = "r-cancel", RemoveApp = true, RemoveAgent = true, RemoveSavedState = true, Approved = true },
            (p, _) =>
            {
                reports.Add(p);
                if (p.Stage == "waiting") waitingSeen.TrySetResult();
                return Task.CompletedTask;
            },
            CancellationToken.None);

        await waitingSeen.Task.WaitAsync(TimeSpan.FromSeconds(3));
        var cancelled = uninstaller.Cancel("r-cancel");
        await run.WaitAsync(TimeSpan.FromSeconds(3));

        Assert.False(executed);
        Assert.NotNull(cancelled);
        Assert.Equal("cancelled", cancelled!.Stage);
        Assert.True(cancelled.Terminal);
        Assert.Contains(reports, r => r.Stage == "cancelled" && r.Terminal);
    }

    [Fact]
    public void ExtractExecutablePath_handles_quoted_and_unquoted_uninstall_strings()
    {
        Assert.Equal(@"C:\Program Files\RemotePCDiagnostics\unins000.exe",
            RpcdRemoteUninstaller.ExtractExecutablePath("\"C:\\Program Files\\RemotePCDiagnostics\\unins000.exe\" /SILENT"));
        Assert.Equal(@"C:\RPCD\unins000.exe",
            RpcdRemoteUninstaller.ExtractExecutablePath(@"C:\RPCD\unins000.exe /SILENT"));
        Assert.Null(RpcdRemoteUninstaller.ExtractExecutablePath(""));
    }
}
