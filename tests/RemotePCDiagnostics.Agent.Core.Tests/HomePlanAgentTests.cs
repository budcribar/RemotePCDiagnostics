namespace RemotePCDiagnostics.Agent.Core.Tests;

/// <summary>The $9 one-PC plan's Agent: installed from the Portal's download with no key, no shop and no relay.</summary>
public class HomePlanAgentTests
{
    [Theory]
    [InlineData("RemotePCDiagnostics-Agent.home.pkg.msi")]
    [InlineData("RemotePCDiagnostics-Agent.home.pkg-x64.msi")]
    [InlineData("RemotePCDiagnostics-Agent.home.pkg-arm64 (2).msi")]
    public void Home_msi_installs_the_one_pc_plan_agent_from_the_default_portal(string fileName)
    {
        var parsed = AgentCommandLine.Parse([
            "install",
            $"--from-msi=C:\\Users\\me\\Downloads\\{fileName}",
            "--server=",
            "--key=",
            "--consent=ask",
            "--lifetime=persistent",
        ]);

        Assert.Null(parsed.Error);
        Assert.True(parsed.FromMsi);
        Assert.Equal("home", parsed.Plan);
        Assert.Equal(AgentCommandLine.DefaultPortal, parsed.Portal);
        Assert.True(string.IsNullOrEmpty(parsed.Key));

        var config = AgentConfig.ForInstall(null, parsed, Guid.Parse("11111111-2222-3333-4444-555555555555"));
        Assert.True(config.IsHomePlan);
        Assert.Equal("", config.Key);
        Assert.Equal(AgentCommandLine.DefaultPortal, config.Portal);

        var roundTrip = AgentConfig.Parse(config.ToJson());
        Assert.NotNull(roundTrip);
        Assert.True(roundTrip!.IsHomePlan);
        Assert.Equal(AgentCommandLine.DefaultPortal, roundTrip.Portal);
    }

    [Fact]
    public void Another_portal_round_trips_through_the_home_msi_file_name()
    {
        var fileName = AgentMsiParameters.FormatHomeFileName("https://portal.example.com/");
        Assert.StartsWith("RemotePCDiagnostics-Agent.home.h.", fileName);
        Assert.Equal("RemotePCDiagnostics-Agent.home.pkg.msi", AgentMsiParameters.FormatHomeFileName(AgentCommandLine.DefaultPortal));

        Assert.True(AgentMsiParameters.TryParseFileName(fileName, out var meta, out var error), error);
        Assert.Equal("home", meta!.Plan);
        Assert.Equal("https://portal.example.com", meta.Portal);
        Assert.Equal("", meta.Key);
    }

    [Theory]
    [InlineData("RemotePCDiagnostics-Agent.home.x.pkg.msi")]
    [InlineData("RemotePCDiagnostics-Agent.home.h.!!!.pkg.msi")]
    [InlineData("RemotePCDiagnostics-Agent.home.h.aHR0cDovL2V2aWwuZXhhbXBsZQ.pkg.msi")] // http://evil.example: not https
    public void Malformed_home_msi_names_are_refused(string fileName)
    {
        Assert.False(AgentMsiParameters.TryParseFileName(fileName, out _, out var error));
        Assert.NotNull(error);
    }

    [Fact]
    public void A_key_or_shop_with_the_home_plan_is_refused()
    {
        Assert.NotNull(AgentCommandLine.Parse(["install", "--plan=home", "--key=rpd_live_x"]).Error);
        Assert.NotNull(AgentCommandLine.Parse(["install", "--plan=home", "--group=acme"]).Error);
        Assert.NotNull(AgentCommandLine.Parse(["install", "--portal=https://portal.example.com"]).Error);
        Assert.NotNull(AgentCommandLine.Parse(["install", "--plan=pro"]).Error);
        var ok = AgentCommandLine.Parse(["install", "--plan=home", "--portal=https://portal.example.com"]);
        Assert.Null(ok.Error);
        Assert.Equal("https://portal.example.com", ok.Portal);
    }

    [Fact]
    public void Home_over_a_shop_agent_drops_the_shop_and_a_shop_msi_over_home_drops_the_plan()
    {
        var machine = Guid.Parse("11111111-2222-3333-4444-555555555555");
        var shop = AgentConfig.ForInstall(null,
            new AgentArgs(AgentCommand.Install, Key: "rpd_live_shop", Group: "acme"), machine);
        shop.AgentToken = "token";

        var home = AgentConfig.ForInstall(shop, new AgentArgs(AgentCommand.Install, Plan: "home", Portal: AgentCommandLine.DefaultPortal));
        Assert.True(home.IsHomePlan);
        Assert.Equal("", home.Key);
        Assert.Equal("", home.Group);
        Assert.Equal("", home.AgentToken);
        Assert.Equal(machine.ToString("D"), home.MachineId);

        // An upgrade of the home Agent (no key, no plan given) stays home.
        var upgraded = AgentConfig.ForInstall(home, new AgentArgs(AgentCommand.Install));
        Assert.True(upgraded.IsHomePlan);

        var backToShop = AgentConfig.ForInstall(home, new AgentArgs(AgentCommand.Install, Key: "rpd_live_shop2"));
        Assert.False(backToShop.IsHomePlan);
        Assert.Null(backToShop.Plan);
        Assert.Equal("rpd_live_shop2", backToShop.Key);
    }

    [Fact]
    public void A_shop_agent_json_is_never_read_as_home()
    {
        var json = """{"machineId":"11111111-2222-3333-4444-555555555555","server":"https://relay.remotepcdiagnostics.com:34544","key":"rpd_live_x","plan":"home"}""";
        var config = AgentConfig.Parse(json)!;
        Assert.False(config.IsHomePlan);
        var bogus = AgentConfig.Parse("""{"machineId":"11111111-2222-3333-4444-555555555555","plan":"msp"}""")!;
        Assert.Null(bogus.Plan);
        Assert.Null(bogus.Portal);
        Assert.DoesNotContain("plan", AgentConfig.ForInstall(null, new AgentArgs(AgentCommand.Install, Key: "k")).ToJson());
    }
}
