using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent.Core.Tests;

public class AgentTrayPolicyTests
{
    [Fact]
    public void Parse_accepts_tray_with_and_without_notify_ready()
    {
        var plain = AgentCommandLine.Parse(["tray"]);
        Assert.Null(plain.Error);
        Assert.Equal(AgentCommand.Tray, plain.Command);
        Assert.False(plain.NotifyReady);

        var notify = AgentCommandLine.Parse(["tray", "--notify-ready"]);
        Assert.Null(notify.Error);
        Assert.Equal(AgentCommand.Tray, notify.Command);
        Assert.True(notify.NotifyReady);

        var withValue = AgentCommandLine.Parse(["tray", "--notify-ready=true"]);
        Assert.NotNull(withValue.Error);

        var badOption = AgentCommandLine.Parse(["tray", "--server=https://relay.example"]);
        Assert.NotNull(badOption.Error);
    }

    [Fact]
    public void ShouldShowIcon_tracks_connected_state()
    {
        Assert.False(AgentTrayPolicy.ShouldShowIcon(null));
        Assert.False(AgentTrayPolicy.ShouldShowIcon(new AgentLinkStatus { Connected = false }));
        Assert.True(AgentTrayPolicy.ShouldShowIcon(new AgentLinkStatus { Connected = true, Group = "acme-shop" }));
    }

    [Fact]
    public void Tooltip_and_ready_notification_format_with_and_without_group()
    {
        Assert.Equal("Remote PC Diagnostics — Connected", AgentTrayPolicy.Tooltip(null));
        Assert.Equal("Remote PC Diagnostics — Connected", AgentTrayPolicy.Tooltip("  "));
        Assert.Equal("Remote PC Diagnostics — Connected (acme-shop)", AgentTrayPolicy.Tooltip("Acme-Shop"));

        Assert.Equal("Remote support is ready.", AgentTrayPolicy.ReadyNotificationText(null));
        Assert.Equal("Remote support is ready (acme-shop).", AgentTrayPolicy.ReadyNotificationText("Acme-Shop"));

        Assert.True(AgentTrayPolicy.Tooltip(new string('a', 200)).Length <= AgentTrayPolicy.MaxTooltipLength);
    }

    [Fact]
    public void TrayCommandLine_quotes_path_and_includes_notify_flag_when_requested()
    {
        const string exe = @"C:\Program Files\RemotePCDiagnosticsAgent\RemotePCDiagnostics.Agent.exe";
        Assert.Equal($"\"{exe}\" tray", AgentTrayPolicy.TrayCommandLine(exe, notifyReady: false));
        Assert.Equal($"\"{exe}\" tray --notify-ready", AgentTrayPolicy.TrayCommandLine(exe, notifyReady: true));
    }
}
