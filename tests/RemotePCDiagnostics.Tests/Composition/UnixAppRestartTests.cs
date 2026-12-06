using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Composition.Unix;

namespace RemotePCDiagnostics.Tests.Composition;

public class UnixAppRestartTests
{
    [Fact]
    public void Restart_is_handed_to_the_Agent_that_started_the_app()
    {
        var folder = Directory.CreateTempSubdirectory("rpd-restart-").FullName;
        try
        {
            var config = Path.Combine(folder, "agent.json");
            var log = new List<string>();
            Assert.True(UnixAppRestart.HandOver(["-u=https://relay", "-i=abc", "--restarted"], log.Add, name => name == AgentLayout.ConfigPathEnvVar ? config : null));

            var saved = AppRelaunchFile.Read(AppRelaunchFile.PathIn(folder));
            Assert.NotNull(saved);
            Assert.Equal(["-u=https://relay", "-i=abc", "--restarted"], saved!.Arguments);
            Assert.Single(log);
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    [Fact]
    public void Without_an_Agent_nothing_is_saved_and_the_app_keeps_running()
    {
        var log = new List<string>();
        Assert.False(UnixAppRestart.HandOver(["-i=abc"], log.Add, _ => null));
        Assert.False(UnixAppRestart.HandOver(["-i=abc"], log.Add, _ => "relative/agent.json"));
        Assert.Equal(2, log.Count);
    }
}
