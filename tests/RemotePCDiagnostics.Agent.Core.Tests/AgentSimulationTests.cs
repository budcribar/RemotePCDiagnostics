using RemotePCDiagnostics.Agent;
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

        // Windows: the test folder has no unins000.exe, so nothing is started.
        var noUninstaller = await AgentSimulatedHost.RemoteUninstallAsync(new(RemoveApp: true, RemoveAgent: true, RemoveSavedState: false), null, default,
            new WindowsRunValueAutostart());
        Assert.False(noUninstaller.Succeeded);
        Assert.Contains("unins000.exe", noUninstaller.Error);
    }

    private sealed class RealPlatformStub : IAgentPlatform
    {
        public string MachineName => "REAL-PC";
        public string GetOsVersion() => "Windows 11";
        public string GetActiveSignedInUser() => "bud";
        public string GetAgentVersion() => "1.4.0";
        public string GetCachedOrInstalledAppVersion() => "1.3.0";
        public Task<ConsentOutcome> RequestConsentAsync(string requester, int timeoutSeconds, CancellationToken ct) => Task.FromResult(ConsentOutcome.Allowed);
        public Task<(string? ExePath, string? Error)> ResolveHostExecutableAsync(Func<PeakSWC.RemoteWebView.Agent.LaunchStage, string, int, Task> report, CancellationToken ct) =>
            Task.FromResult<(string?, string?)>((@"C:\Program Files\RemotePCDiagnostics\RemotePCDiagnostics.Host.exe", null));
        public (IAgentLaunchedProcess? Process, string? Error) StartHostProcess(string hostExePath, string fullCommandLine) => throw new InvalidOperationException("the real app must not start");
        public Task<bool?> CheckRelaySessionConnectedAsync(string statusUrl, CancellationToken ct) => Task.FromResult<bool?>(true);
        public Task RemoveSelfAfterSessionAsync() => throw new InvalidOperationException("a simulated PC stays installed");
    }

    [Fact]
    public async Task The_simulated_platform_is_the_simulated_pc_and_starts_the_simulators_own_app()
    {
        var appFolder = Directory.CreateTempSubdirectory("rpcd-sim-app-").FullName;
        try
        {
            var settings = new AgentSimulationSettings { Name = "Demo laptop (simulated)", Recording = Recording, State = State };
            var platform = new SimulatedAgentPlatform(new RealPlatformStub(), settings, appFolder);

            Assert.Equal("Demo laptop (simulated)", platform.MachineName);
            Assert.True(platform.Simulated); // AgentHello.simulated: Admin marks it
            Assert.False(((IAgentPlatform)new RealPlatformStub()).Simulated);
            Assert.Equal(AgentSimulation.HostArguments(settings), platform.ExtraHostArguments);
            Assert.Equal("Windows 11", platform.GetOsVersion());
            Assert.Equal("1.4.0", platform.GetCachedOrInstalledAppVersion());
            await platform.RemoveSelfAfterSessionAsync(); // stays installed

            var (missing, why) = await platform.ResolveHostExecutableAsync((_, _, _) => Task.CompletedTask, default);
            Assert.Null(missing);
            Assert.Contains(appFolder, why);
            var host = Path.Combine(appFolder, AgentLayout.HostFileName);
            File.WriteAllText(host, "");
            var (found, error) = await platform.ResolveHostExecutableAsync((_, _, _) => Task.CompletedTask, default);
            Assert.Equal(host, found); // never the real install
            Assert.Null(error);
            Assert.False(platform.IsAppRunning());
        }
        finally { Directory.Delete(appFolder, recursive: true); }
    }

    [Fact]
    public void The_simulated_platform_passes_the_apps_arguments_without_its_path()
    {
        const string exe = @"C:\Users\bud\AppData\Local\Programs\Remote PC Diagnostics Simulator\RemotePCDiagnostics.Host.exe";
        Assert.Equal("--session=1 --simulate", SimulatedAgentPlatform.CommandLineArguments(exe, $"\"{exe}\" --session=1 --simulate"));
        Assert.Equal("--x", SimulatedAgentPlatform.CommandLineArguments(@"C:\a.exe", @"C:\a.exe --x"));
    }

    [Theory]
    [InlineData("LAB-1 (simulated)", true)]
    [InlineData("Pétur's PC (simulated)", true)]
    [InlineData("Demo_laptop.2", true)]
    [InlineData("\u0939\u093f\u0902\u0926\u0940 PC", true)]
    [InlineData(" LAB-1", false)]
    [InlineData("LAB  1", false)]
    [InlineData("Front desk <Ana>", false)]
    [InlineData("quote\"name", false)]
    [InlineData("a/b", false)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    public void Simulated_pc_names_follow_admins_computer_name_rule(string name, bool allowed) =>
        Assert.Equal(allowed, AgentSimulation.NameProblem(name) is null);

    [Fact]
    public void Simulated_pc_names_are_at_most_64_characters()
    {
        Assert.Null(AgentSimulation.NameProblem(new string('A', AgentSimulation.MaxNameLength)));
        Assert.NotNull(AgentSimulation.NameProblem(new string('A', AgentSimulation.MaxNameLength + 1)));
    }
}
