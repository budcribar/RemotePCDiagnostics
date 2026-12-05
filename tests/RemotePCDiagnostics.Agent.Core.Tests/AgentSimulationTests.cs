namespace RemotePCDiagnostics.Agent.Core.Tests;

/// <summary>The simulated PC's Agent (docs/simulation.md): its command line, its own agent.json, machine id, mutex and app arguments.</summary>
public class AgentSimulationTests
{
    private static readonly string Root = Path.Combine(Path.GetTempPath(), "rpcd-sim-agent");
    private static readonly string Recording = Path.Combine(Root, "recording");
    private static readonly string State = Path.Combine(Root, "Demo laptop (simulated)");

    [Fact]
    public void Simulate_install_reads_its_options_and_needs_a_recording()
    {
        var args = AgentCommandLine.Parse(["simulate-install", "--recording=" + Recording, "--name=Demo laptop (simulated)", "--state=" + State,
            "--group=demo-shop", "--key=rpd_live_abc"]);
        Assert.Null(args.Error);
        Assert.Equal(AgentCommand.SimulateInstall, args.Command);
        Assert.Equal("Demo laptop (simulated)", args.SimulationName);
        Assert.Equal(Recording, args.SimulationRecording);
        Assert.Equal(State, args.SimulationState);
        Assert.Equal("demo-shop", args.Group);

        Assert.NotNull(AgentCommandLine.Parse(["simulate-install", "--name=x"]).Error);
        Assert.NotNull(AgentCommandLine.Parse(["simulate-install", "--recording=relative\\folder"]).Error);
        Assert.NotNull(AgentCommandLine.Parse(["simulate-install", "--recording=" + Recording, "--lifetime=session"]).Error);
    }

    [Fact]
    public void Simulate_and_simulate_uninstall_need_the_simulated_pcs_agent_json()
    {
        var config = AgentSimulation.ConfigPath(State);
        Assert.Equal(AgentCommand.Simulate, AgentCommandLine.Parse(["simulate", "--config=" + config]).Command);
        var uninstall = AgentCommandLine.Parse(["simulate-uninstall", "--config=" + config, "--remove-saved-state"]);
        Assert.Equal(AgentCommand.SimulateUninstall, uninstall.Command);
        Assert.True(uninstall.RemoveSavedState);
        Assert.NotNull(AgentCommandLine.Parse(["simulate"]).Error);
        Assert.NotNull(AgentCommandLine.Parse(["simulate-uninstall"]).Error);
    }

    [Fact]
    public void The_simulated_agent_is_its_own_computer_and_keeps_its_id_on_reinstall()
    {
        var args = AgentCommandLine.Parse(["simulate-install", "--recording=" + Recording, "--state=" + State]);
        var settings = AgentSimulation.SettingsFrom(args);
        Assert.Equal($"{Environment.MachineName} (simulated)", settings.Name);

        var id = Guid.NewGuid();
        var first = AgentSimulation.ForInstall(null, args, settings, id);
        Assert.Equal(id.ToString("D"), first.MachineId); // a new id, never the PC's own MachineGuid
        Assert.Equal(ConsentCeiling.Unattended, first.ConsentCeiling);
        Assert.Equal(AgentLifetime.Persistent, first.AgentLifetime);

        var parsed = AgentConfig.Parse(first.ToJson())!;
        Assert.Equal(settings.State, parsed.Simulation!.State);
        Assert.Equal(settings.Recording, parsed.Simulation.Recording);

        var again = AgentSimulation.ForInstall(parsed, args, settings, Guid.NewGuid());
        Assert.Equal(first.MachineId, again.MachineId);

        Assert.DoesNotContain("simulation", new AgentConfig { MachineId = "m" }.ToJson()); // a real Agent's file is unchanged
    }

    [Fact]
    public void The_app_is_started_simulating_the_same_pc()
    {
        var settings = new AgentSimulationSettings { Name = "Demo laptop (simulated)", Recording = Recording, State = State };
        var line = LaunchRules.AppCommandLine(@"C:\Sim\RemotePCDiagnostics.Host.exe", "https://relay.example", Guid.Empty, extra: AgentSimulation.HostArguments(settings));
        Assert.Contains("--simulate --simulate-recording", line);
        Assert.Contains("--simulate-name \"Demo laptop (simulated)\"", line);
        Assert.EndsWith(WindowsCommandLine.Join(["--simulate-state", State]), line);
    }

    [Fact]
    public void Each_simulated_pc_has_its_own_mutex_run_value_and_files()
    {
        var other = Path.Combine(Root, "Other");
        Assert.StartsWith(@"Local\", AgentSimulation.MutexName(State));
        Assert.NotEqual(AgentSimulation.MutexName(State), AgentSimulation.MutexName(other));
        Assert.NotEqual(AgentInstancePolicy.MutexName, AgentSimulation.MutexName(State));
        Assert.Equal(Path.Combine(State, "agent", "agent.json"), AgentSimulation.ConfigPath(State));
        Assert.Equal("Remote PC Diagnostics simulated PC - Demo_laptop (simulated)", AgentSimulation.RunValueName("Demo/laptop (simulated)"));
        Assert.Equal("\"C:\\Programs\\RPCD Simulator\\RemotePCDiagnostics.Agent.exe\" simulate \"--config=C:\\Sim State\\agent\\agent.json\"",
            AgentSimulation.RunCommand(@"C:\Programs\RPCD Simulator\RemotePCDiagnostics.Agent.exe", @"C:\Sim State\agent\agent.json"));
    }

    [Fact]
    public async Task Remote_uninstall_of_a_simulated_pc_needs_the_app_or_agent_and_the_simulators_uninstaller()
    {
        var stateOnly = await AgentSimulatedHost.RemoteUninstallAsync(new(RemoveApp: false, RemoveAgent: false, RemoveSavedState: true), null, default);
        Assert.False(stateOnly.Succeeded);
        Assert.StartsWith("Not simulated", stateOnly.Error);

        // The test folder has no unins000.exe: nothing is started.
        var noUninstaller = await AgentSimulatedHost.RemoteUninstallAsync(new(RemoveApp: true, RemoveAgent: true, RemoveSavedState: false), null, default);
        Assert.False(noUninstaller.Succeeded);
        Assert.Contains("unins000.exe", noUninstaller.Error);
    }

    [Fact]
    public async Task Remote_update_of_a_simulated_pc_says_not_simulated()
    {
        PeakSWC.RemoteWebView.Agent.UpdateRpcdProgress? reported = null;
        await AgentSimulatedHost.RefuseUpdateAsync(new PeakSWC.RemoteWebView.Agent.UpdateRpcdCommand { RequestId = "r1", Channel = "stable" },
            (p, _) => { reported = p; return Task.CompletedTask; }, default);
        Assert.NotNull(reported);
        Assert.Equal("r1", reported!.RequestId);
        Assert.Equal("failed", reported.Stage);
        Assert.True(reported.Terminal);
        Assert.StartsWith("Not simulated", reported.Error);
    }
}
