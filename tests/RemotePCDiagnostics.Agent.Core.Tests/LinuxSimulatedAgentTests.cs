using RemotePCDiagnostics.Agent;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent.Core.Tests;

/// <summary>The simulated PC's Agent on Linux (docs/linux.md): file names, its systemd user unit, one copy per PC, resume after a restart.</summary>
public class LinuxSimulatedAgentTests
{
    [Fact]
    public void The_app_and_agent_files_have_no_exe_off_windows()
    {
        Assert.Equal("RemotePCDiagnostics.Host.exe", AgentLayout.FileNameOnThisOs(AgentLayout.HostExeName, windows: true));
        Assert.Equal("RemotePCDiagnostics.Host", AgentLayout.FileNameOnThisOs(AgentLayout.HostExeName, windows: false));
        Assert.Equal("RemotePCDiagnostics.Agent", AgentLayout.FileNameOnThisOs(AgentLayout.AgentExeName, windows: false));
    }

    [Theory]
    [InlineData("LAB-3 (simulated)", "rpcd-simulated-LAB-3__simulated.service")]
    [InlineData("Démo/PC", "rpcd-simulated-D_mo_PC.service")]
    [InlineData("((()))", "rpcd-simulated-pc.service")]
    public void Each_simulated_pc_has_its_own_unit(string name, string unit) => Assert.Equal(unit, SystemdUserAutostart.UnitName(name));

    [Fact]
    public void The_unit_runs_the_agent_names_xvfb_run_for_the_app_and_restarts_it()
    {
        var unit = SystemdUserAutostart.UnitFile("LAB 100% (simulated)", "/opt/rpcd/RemotePCDiagnostics.Agent", "/home/ann/x y/agent.json", "/usr/bin/xvfb-run");
        // The Agent itself needs no display: only the app gets one, while a session is open.
        Assert.Contains("ExecStart=\"/opt/rpcd/RemotePCDiagnostics.Agent\" \"simulate\" \"--config=/home/ann/x y/agent.json\"", unit);
        Assert.Contains("Environment=\"RPD_XVFB_RUN=/usr/bin/xvfb-run\"", unit);
        Assert.Contains("Description=Remote PC Diagnostics simulated PC LAB 100%% (simulated)", unit); // systemd specifiers escaped
        Assert.Contains("Environment=WEBKIT_DISABLE_COMPOSITING_MODE=1", unit);
        Assert.Contains("Restart=on-failure", unit);
        Assert.Contains("WantedBy=default.target", unit);

        var withDisplay = SystemdUserAutostart.UnitFile("LAB", "/a", "/c", xvfbRun: null);
        Assert.Contains("ExecStart=\"/a\" \"simulate\" \"--config=/c\"", withDisplay);
        Assert.DoesNotContain("RPD_XVFB_RUN", withDisplay);
        Assert.Equal("\"a\\\"b$$c%%d\\\\e\"", SystemdUserAutostart.Quote("a\"b$c%d\\e"));
    }

    [Fact]
    public void The_app_gets_a_virtual_display_only_when_there_is_none_and_the_unit_named_xvfb_run()
    {
        Func<string, string?> Env(params (string Key, string Value)[] vars) => k => vars.FirstOrDefault(v => v.Key == k).Value;

        var headless = SimulatedAgentPlatform.HostStart("/opt/rpcd/RemotePCDiagnostics.Host", "-u=https://relay -i=abc", Env(("RPD_XVFB_RUN", "/usr/bin/xvfb-run")));
        Assert.Equal("/usr/bin/xvfb-run", headless.File);
        Assert.Equal("-a -s \"-screen 0 1600x1000x24 -nolisten tcp\" /opt/rpcd/RemotePCDiagnostics.Host -u=https://relay -i=abc", headless.Arguments);

        Assert.Equal(("/h", "-x"), SimulatedAgentPlatform.HostStart("/h", "-x", Env(("RPD_XVFB_RUN", "/usr/bin/xvfb-run"), ("DISPLAY", ":0"))));
        Assert.Equal(("/h", "-x"), SimulatedAgentPlatform.HostStart("/h", "-x", Env(("RPD_XVFB_RUN", "/usr/bin/xvfb-run"), ("WAYLAND_DISPLAY", "wayland-0"))));
        Assert.Equal(("/h", "-x"), SimulatedAgentPlatform.HostStart("/h", "-x", Env())); // Windows, or a unit from before
    }

    private sealed class FakeSystem
    {
        public List<string> Calls { get; } = [];
        public Func<string, (int, string)> Answer { get; set; } = _ => (0, "");
        public (int, string) Run(string file, IReadOnlyList<string> args)
        {
            var line = file + " " + string.Join(' ', args);
            Calls.Add(line);
            return Answer(line);
        }
    }

    private static (SystemdUserAutostart Autostart, FakeSystem System, string Config) Make(string? display = null)
    {
        var config = Directory.CreateTempSubdirectory("rpcd-xdg-").FullName;
        var system = new FakeSystem();
        var env = new Dictionary<string, string?> { ["XDG_CONFIG_HOME"] = config, ["USER"] = "ann", ["DISPLAY"] = display };
        return (new SystemdUserAutostart(system.Run, k => env.GetValueOrDefault(k), _ => "/usr/bin/xvfb-run"), system, config);
    }

    private static readonly AgentSimulationSettings Lab = new() { Name = "LAB-3 (simulated)", Recording = "/r", State = "/s" };

    [Fact]
    public void Register_writes_the_unit_and_starts_it_with_systemd()
    {
        var (autostart, system, config) = Make();
        system.Answer = line => line.StartsWith("loginctl", StringComparison.Ordinal) ? (0, "yes\n") : (0, "");
        var result = autostart.Register(Lab, "/opt/a/RemotePCDiagnostics.Agent", "/s/agent/agent.json");
        Assert.True(result.StartedNow);
        Assert.Null(result.Note); // lingering is on: it starts at boot
        var unitFile = Path.Combine(config, "systemd", "user", "rpcd-simulated-LAB-3__simulated.service");
        Assert.Contains("xvfb-run", File.ReadAllText(unitFile)); // no display here
        Assert.Equal(["systemctl --user daemon-reload", "systemctl --user enable --now rpcd-simulated-LAB-3__simulated.service",
            "loginctl show-user ann --property=Linger --value"], system.Calls);

        autostart.Unregister(Lab);
        Assert.False(File.Exists(unitFile));
        Assert.Contains("systemctl --user disable --now rpcd-simulated-LAB-3__simulated.service", system.Calls);
    }

    [Fact]
    public void Without_lingering_it_says_how_to_start_at_boot_and_without_systemd_the_caller_starts_it()
    {
        var (autostart, system, _) = Make(display: ":0");
        system.Answer = line => line.StartsWith("loginctl", StringComparison.Ordinal) ? (0, "no") : (0, "");
        var noLinger = autostart.Register(Lab, "/a", "/c");
        Assert.True(noLinger.StartedNow);
        Assert.Contains("sudo loginctl enable-linger ann", noLinger.Note);

        var (noSystemd, system2, config) = Make(display: ":0");
        system2.Answer = _ => (1, "Failed to connect to bus: No medium found");
        var result = noSystemd.Register(Lab, "/a", "/c");
        Assert.False(result.StartedNow); // simulate-install starts the Agent itself
        Assert.Contains("No medium found", result.Note);
        Assert.DoesNotContain("xvfb-run", File.ReadAllText(Path.Combine(config, "systemd", "user", "rpcd-simulated-LAB-3__simulated.service"))); // a real display
    }

    [Fact]
    public async Task Admins_uninstall_runs_outside_the_agents_own_unit()
    {
        var (autostart, system, _) = Make();
        var stateOnly = await autostart.RemoteUninstallAsync(new(false, false, true), "/a", "/c", null, default);
        Assert.False(stateOnly.Succeeded);
        Assert.StartsWith("Not simulated", stateOnly.Error);

        var result = await autostart.RemoteUninstallAsync(new(true, true, true), "/opt/a/RemotePCDiagnostics.Agent", "/s/agent/agent.json", null, default);
        Assert.True(result.Succeeded);
        Assert.True(result.AgentWillDisconnect);
        Assert.Equal("systemd-run --user --collect --quiet /opt/a/RemotePCDiagnostics.Agent simulate-uninstall --config=/s/agent/agent.json --remove-saved-state",
            Assert.Single(system.Calls));
    }

    [Fact]
    public void Only_one_agent_runs_per_simulated_pc_off_windows()
    {
        var state = Directory.CreateTempSubdirectory("rpcd-sim-lock-").FullName;
        try
        {
            using (var first = SimulatedAgentInstance.TryClaim(state, windows: false))
            {
                Assert.NotNull(first);
                Assert.Null(SimulatedAgentInstance.TryClaim(state, windows: false));
            }
            using var again = SimulatedAgentInstance.TryClaim(state, windows: false);
            Assert.NotNull(again);
        }
        finally { Directory.Delete(state, recursive: true); }
    }

    [Fact]
    public void Off_windows_the_started_agent_lets_go_of_simulate_installs_output()
    {
        var unix = AgentSimulatedHost.DetachedStart("/opt/a/RemotePCDiagnostics.Agent", "/s/agent.json", windows: false);
        Assert.Equal("sh", unix.FileName);
        Assert.Equal(["-c", "exec \"$0\" \"$@\" </dev/null >/dev/null 2>&1", "/opt/a/RemotePCDiagnostics.Agent", "simulate", "--config=/s/agent.json"], unix.ArgumentList);
        var windows = AgentSimulatedHost.DetachedStart(@"C:\a\Agent.exe", @"C:\s\agent.json", windows: true);
        Assert.Equal(@"C:\a\Agent.exe", windows.FileName);
        Assert.Equal(["simulate", @"--config=C:\s\agent.json"], windows.ArgumentList);
    }

    [Fact]
    public void A_relaunch_request_round_trips_and_goes_stale()
    {
        var folder = Directory.CreateTempSubdirectory("rpcd-relaunch-").FullName;
        try
        {
            var now = DateTimeOffset.UtcNow;
            AppRelaunchFile.Save(folder, ["-u=https://relay.example", "--restarted"], now);
            var request = AppRelaunchFile.Read(AppRelaunchFile.PathIn(folder))!;
            Assert.Equal(["-u=https://relay.example", "--restarted"], request.Arguments);
            Assert.True(AppRelaunchFile.IsFresh(request, now.AddMinutes(29), TimeSpan.FromMinutes(30)));
            Assert.False(AppRelaunchFile.IsFresh(request, now.AddMinutes(31), TimeSpan.FromMinutes(30)));
            Assert.False(AppRelaunchFile.IsFresh(request, now.AddMinutes(-2), TimeSpan.FromMinutes(30))); // saved "in the future"
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    private static List<string> Resume(string folder, IReadOnlyList<string> arguments, IReadOnlyCollection<string>? alsoAllowed, string? configuredServer = "https://relay.example")
    {
        AppRelaunchFile.Save(folder, arguments);
        var started = new List<string>();
        var log = new List<string>();
        PendingAppRelaunch.TryResume(folder, configuredServer, () => "/opt/a/RemotePCDiagnostics.Host", _ => true, TimeSpan.FromMinutes(30),
            (exe, line) => { started.Add(line); return null; }, log.Add, "restart-resume", alsoAllowed);
        Assert.False(File.Exists(AppRelaunchFile.PathIn(folder))); // claimed and removed either way
        return started;
    }

    [Fact]
    public void After_a_restart_the_session_comes_back_with_the_workflow_switch_only_when_allowed()
    {
        var folder = Directory.CreateTempSubdirectory("rpcd-resume-").FullName;
        try
        {
            var session = "-i=5e55e55e-1111-4222-8333-944444444444";
            string[] line = ["-u=https://relay.example", session, "--unattended", "--restarted", SessionLaunchOptions.WorkflowArg];

            var resumed = Assert.Single(Resume(folder, line, [SessionLaunchOptions.WorkflowArg]));
            Assert.Contains(session, resumed);
            Assert.EndsWith(SessionLaunchOptions.WorkflowArg, resumed);

            Assert.Empty(Resume(folder, line, alsoAllowed: null)); // an update's relaunch never takes extra switches
            Assert.Empty(Resume(folder, [.. line[..^1], "--evil"], [SessionLaunchOptions.WorkflowArg]));
            Assert.Empty(Resume(folder, line, [SessionLaunchOptions.WorkflowArg], configuredServer: "https://other.example")); // only the Agent's own relay
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    [Fact]
    public async Task The_agent_reads_the_activity_the_simulated_app_saves()
    {
        var state = Directory.CreateTempSubdirectory("rpcd-sim-activity-").FullName;
        try
        {
            var settings = new AgentSimulationSettings { Name = "LAB (simulated)", Recording = "/r", State = state };
            using var real = new UnixAgentPlatform();
            IAgentPlatform platform = new SimulatedAgentPlatform(real, settings);
            Assert.Equal(RemotePCDiagnostics.Core.ProtectedState.Folder(), ((IAgentPlatform)real).StateFolder);

            // What AppActivityData writes in a simulated app: through the simulated Agent bridge, into the copy's own folder.
            var bridge = new RemotePCDiagnostics.Core.Simulation.SimulatedAgentBridge(null!, null!, state);
            var now = DateTimeOffset.UtcNow;
            Assert.True(await bridge.WriteStateFileAsync(RemotePCDiagnostics.Core.ProtectedState.ActivityFile,
                new AgentActivityReport(Environment.ProcessId, now, "sequence", "Running checks 9/21 · Sensors").ToJson()));

            Assert.Equal(("sequence", "Running checks 9/21 · Sensors"), AgentActivityReport.ReadCurrent(platform.StateFolder, now));
        }
        finally { Directory.Delete(state, recursive: true); }
    }

    [Fact]
    public void The_simulated_pc_reports_the_recordings_windows_version()
    {
        var settings = new AgentSimulationSettings { Name = "LAB (simulated)", Recording = "/r", State = "/s" };
        var real = new UnixAgentPlatform();
        Assert.Equal("Microsoft Windows 10.0.26100", new SimulatedAgentPlatform(real, settings, recordedOs: "Microsoft Windows 10.0.26100").GetOsVersion());
        Assert.Equal(real.GetOsVersion(), new SimulatedAgentPlatform(real, settings).GetOsVersion()); // no recording to read: the system's own
        real.Dispose();
    }

    [Fact]
    public void App_of_another_simulated_PC_on_the_same_server_is_not_this_PCs_app()
    {
        // Every simulated PC on a Linux server runs the same /opt app; only the state folder tells them apart.
        string[] lab1 = ["-u=https://relay", "--simulate", "--simulate-name", "LAB-1", "--simulate-state", "/home/rpcdsim1/.local/share/RemotePCDiagnostics/Simulated/LAB-1"];
        Assert.True(SimulatedAgentPlatform.RunsState(lab1, "/home/rpcdsim1/.local/share/RemotePCDiagnostics/Simulated/LAB-1/"));
        Assert.False(SimulatedAgentPlatform.RunsState(lab1, "/home/rpcdsim2/.local/share/RemotePCDiagnostics/Simulated/LAB-2"));
        Assert.False(SimulatedAgentPlatform.RunsState(["--simulate-state"], "/x")); // switch with no folder
    }

    [Fact]
    public void Reads_a_linux_process_arguments_from_proc()
    {
        if (!OperatingSystem.IsLinux()) return;
        Assert.NotEmpty(SimulatedAgentPlatform.ReadLinuxArguments(Environment.ProcessId));
        Assert.Empty(SimulatedAgentPlatform.ReadLinuxArguments(int.MaxValue)); // no such process
    }
}
