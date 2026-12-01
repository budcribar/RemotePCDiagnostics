using RemotePCDiagnostics.Agent;

namespace RemotePCDiagnostics.Agent.Core.Tests;

/// <summary>The agent token copy that survives uninstall, so a reinstall is not locked out by Admin's token binding.</summary>
[Collection("AgentConfigPathEnv")]
public sealed class AgentCredentialTests : IDisposable
{
    private const string Relay = "https://relay.example:34544";
    private static readonly string Machine = Guid.Parse("7e57c0de-0000-4000-8000-0000000000c1").ToString("D");
    private readonly string _root = Path.Combine(Path.GetTempPath(), "rpcd-credential-" + Guid.NewGuid().ToString("N"));

    public AgentCredentialTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static AgentConfig Fresh(string server = Relay, string machine = "", string key = "rpd_inv_installer") => new()
    {
        MachineId = machine.Length == 0 ? Machine : machine,
        Server = server,
        Key = key,
    };

    private static AgentCredential Saved(string token = "rpd_agt_kept") =>
        AgentCredential.From(new AgentConfig { MachineId = Machine, Server = Relay, AgentToken = token })!;

    [Fact]
    public void A_reinstall_of_the_same_computer_gets_its_token_back()
    {
        var config = Fresh();
        Assert.True(AgentCredential.Restore(config, Saved()));
        Assert.Equal("rpd_agt_kept", config.AgentToken);
    }

    [Fact]
    public void A_new_installer_key_from_the_same_relay_keeps_the_token()
    {
        // Admin checks the shop itself; a token presented to another shop is refused there.
        var config = Fresh(key: "rpd_inv_newer_download");
        Assert.True(AgentCredential.Restore(config, Saved()));
        Assert.Equal("rpd_agt_kept", config.AgentToken);
    }

    [Fact]
    public void Another_computer_or_relay_never_gets_the_token()
    {
        var otherMachine = Fresh(machine: Guid.NewGuid().ToString("D"));
        Assert.False(AgentCredential.Restore(otherMachine, Saved()));
        Assert.Equal("", otherMachine.AgentToken);

        var otherRelay = Fresh(server: "https://other-relay.example:34544");
        Assert.False(AgentCredential.Restore(otherRelay, Saved()));
        Assert.Equal("", otherRelay.AgentToken);
    }

    [Fact]
    public void A_token_the_install_already_has_is_not_replaced()
    {
        var config = Fresh();
        config.AgentToken = "rpd_agt_current";
        Assert.False(AgentCredential.Restore(config, Saved()));
        Assert.Equal("rpd_agt_current", config.AgentToken);
        Assert.False(AgentCredential.Restore(Fresh(), null));
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("{\"machineId\":\"not-a-guid\",\"server\":\"x\",\"agentToken\":\"rpd_agt_1\"}")]
    [InlineData("{\"machineId\":\"7e57c0de-0000-4000-8000-0000000000c1\",\"server\":\"x\",\"agentToken\":\" \"}")]
    public void A_damaged_file_is_ignored(string json) => Assert.Null(AgentCredential.Parse(json));

    [Fact]
    public void No_token_means_nothing_to_keep() =>
        Assert.Null(AgentCredential.From(new AgentConfig { MachineId = Machine, Server = Relay }));

    [Fact]
    public void Writing_agent_json_with_a_token_keeps_a_copy_that_uninstall_leaves_and_install_restores()
    {
        var configPath = Path.Combine(_root, "agent.json");
        var old = Environment.GetEnvironmentVariable(AgentLayout.ConfigPathEnvVar);
        Environment.SetEnvironmentVariable(AgentLayout.ConfigPathEnvVar, configPath);
        try
        {
            var config = Fresh();
            config.AgentToken = "rpd_agt_assigned";
            AgentPaths.WriteSecuredConfig(config);
            var credentialPath = Path.Combine(_root, AgentLayout.CredentialFileName);
            Assert.True(File.Exists(credentialPath));
            Assert.DoesNotContain("rpd_inv_installer", File.ReadAllText(credentialPath)); // the enrollment key stays in agent.json only

            // Uninstall removes agent.json and the other owned files, not the token copy.
            AgentRemoval.DeleteOwnedFiles(_root, installDir: null, deleteInstallDirectory: false, extraFiles: [configPath]);
            Assert.False(File.Exists(configPath));
            Assert.True(File.Exists(credentialPath));

            // Reinstall: agent.json is written from scratch and gets the token back.
            var reinstalled = AgentConfig.ForInstall(null, new AgentArgs(AgentCommand.Install, Server: Relay, Key: "rpd_inv_installer"), Guid.Parse(Machine));
            Assert.Equal("", reinstalled.AgentToken);
            Assert.True(AgentCredential.Restore(reinstalled, AgentPaths.TryLoadTrustedCredential()));
            Assert.Equal("rpd_agt_assigned", reinstalled.AgentToken);
        }
        finally
        {
            Environment.SetEnvironmentVariable(AgentLayout.ConfigPathEnvVar, old);
        }
    }

    [Fact]
    public void The_hello_reports_windows_architecture_in_the_relays_words()
    {
        Assert.Equal("arm64", AgentHubWorker.OsArchitectureText(System.Runtime.InteropServices.Architecture.Arm64));
        Assert.Equal("x64", AgentHubWorker.OsArchitectureText(System.Runtime.InteropServices.Architecture.X64));
        Assert.Equal("", AgentHubWorker.OsArchitectureText(System.Runtime.InteropServices.Architecture.Wasm));
    }
}
