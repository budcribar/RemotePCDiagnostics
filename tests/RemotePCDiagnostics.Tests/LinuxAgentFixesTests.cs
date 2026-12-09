using RemotePCDiagnostics.Composition.Linux.Checks;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

/// <summary>The first Linux repairs through the root Agent (docs/linux.md): restart a failed service, turn on ufw. Nothing else is allowed.</summary>
public class LinuxAgentFixesTests
{
    [Theory]
    [InlineData("cups.service", true)]
    [InlineData("getty@tty1.service", true)]
    [InlineData("systemd-fsck@dev-disk-by\\x2duuid-1234.service", true)]
    [InlineData("-cups.service", false)]
    [InlineData("cups.socket", false)]
    [InlineData("cups.service; rm -rf /", false)]
    [InlineData("../cups.service", false)]
    [InlineData(".service", false)]
    [InlineData("", false)]
    public void Only_service_names_can_be_restarted(string unit, bool ok) =>
        Assert.Equal(ok, AdminCommandAllowlist.IsServiceUnitName(unit));

    [Fact]
    public void The_Agent_runs_only_the_two_repairs_and_the_checks_reads_stay_in_the_app()
    {
        if (!OperatingSystem.IsLinux()) return;
        Assert.True(AdminCommandAllowlist.TryResolveSystemTool("systemctl", out var systemctl));
        Assert.EndsWith("/systemctl", systemctl);
        Assert.False(AdminCommandAllowlist.TryResolveSystemTool("/tmp/systemctl", out _));
        Assert.False(AdminCommandAllowlist.TryResolveSystemTool("bash", out _));

        Assert.True(AdminCommandAllowlist.TryValidateArguments("systemctl", ["restart", "--", "cups.service"], out _));
        Assert.True(AdminCommandAllowlist.TryValidateArguments("ufw", ["--force", "enable"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments("systemctl", ["restart", "cups.service"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments("systemctl", ["stop", "--", "cups.service"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments("ufw", ["disable"], out _));

        // The Services and Security checks read with the same tools; those runs never go to the Agent.
        Assert.True(AdminCommandAllowlist.RunsWithoutAdmin("systemctl", ["list-units", "--state=failed", "--all", "--no-legend", "--plain", "--no-pager"]));
        Assert.False(AdminCommandAllowlist.RunsWithoutAdmin("systemctl", ["restart", "--", "cups.service"]));
        // Windows tools (a simulated PC on Linux still sends them) keep their own rules.
        Assert.True(AdminCommandAllowlist.TryValidateArguments("sfc.exe", ["/scannow"], out _));
    }

    [Fact]
    public void A_failed_system_service_offers_Restart_and_the_users_own_does_not()
    {
        var unit = new LinuxServicesCheck.Unit("cups.service", "loaded", "failed", "failed", "CUPS Scheduler");
        var report = LinuxServicesCheck.Build([unit], [unit with { Name = "pipewire.service" }], 30);
        var rows = report.Cards[0].Rows;
        var restart = Assert.Single(rows[0].Actions!);
        Assert.Equal(RemediationKind.RestartLinuxService, restart.Kind);
        Assert.Equal("cups.service", restart.Target);
        Assert.Null(rows[1].Actions);
    }

    [Fact]
    public void An_off_firewall_offers_Turn_on_only_when_ufw_is_installed()
    {
        static AreaRow Firewall(bool ufw) => LinuxSecurityCheck.Build(new LinuxSecurityCheck.Facts(LinuxSecurityCheck.Firewall.Off, true, true, true, null, false, ufw))
            .Cards.SelectMany(c => c.Rows).First(r => r.Values[0] == "Firewall");
        Assert.Equal(RemediationKind.EnableLinuxFirewall, Assert.Single(Firewall(true).Actions!).Kind);
        Assert.Null(Firewall(false).Actions);
    }
}
