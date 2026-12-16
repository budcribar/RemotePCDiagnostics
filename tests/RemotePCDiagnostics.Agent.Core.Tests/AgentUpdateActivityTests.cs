using RemotePCDiagnostics.Agent;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent.Core.Tests;

public class AgentUpdateActivityTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;
    private static readonly (string Kind, string Summary) Idle = ("", "");
    private static readonly (string Kind, string Summary) Checking = ("check", "Running Drive Health");

    private static RpcdUpdateStatus At(string stage, string? version = "2.1.0", double minutesAgo = 0, bool terminal = false) =>
        new() { RequestId = "r", Stage = stage, NewVersion = version, Terminal = terminal, UpdatedUtc = Now.AddMinutes(-minutesAgo) };

    [Fact]
    public void A_running_update_is_what_the_PC_reports()
    {
        Assert.Equal(("update", "Updating RPCD to 2.1.0"), AgentUpdateActivity.Combine(Checking, At(RpcdUpdateStages.Downloading), false, Now));
        Assert.Equal(("update", "Updating RPCD"), AgentUpdateActivity.Combine(Idle, At(RpcdUpdateStages.Checking, version: null), false, Now));
        Assert.Equal(("update", "Updating RPCD"), AgentUpdateActivity.Combine(Idle, null, selfUpdating: true, Now));
        Assert.Equal(Checking, AgentUpdateActivity.Combine(Checking, null, false, Now));
        Assert.Equal(Idle, AgentUpdateActivity.Combine(Idle, At(RpcdUpdateStages.Succeeded, terminal: true), false, Now));
    }

    [Fact]
    public void A_waiting_update_shows_only_when_the_app_reports_nothing()
    {
        Assert.Equal(Checking, AgentUpdateActivity.Combine(Checking, At(RpcdUpdateStages.Waiting), false, Now));
        Assert.Equal(("update", "RPCD update waiting to start"), AgentUpdateActivity.Combine(Idle, At(RpcdUpdateStages.Waiting), false, Now));
    }

    [Fact]
    public void A_download_whose_process_went_away_stops_showing_but_a_long_install_does_not()
    {
        Assert.Equal(Idle, AgentUpdateActivity.Combine(Idle, At(RpcdUpdateStages.Downloading, minutesAgo: 11), false, Now));
        Assert.Equal("update", AgentUpdateActivity.Combine(Idle, At(RpcdUpdateStages.Installing, minutesAgo: 11), false, Now).Kind);
    }

    [Fact]
    public async Task The_apps_own_update_counts_while_it_runs_and_until_Setup_has_taken_over()
    {
        var done = new TaskCompletionSource<AppUpdateResult>();
        var run = AgentUpdateActivity.TrackSelfUpdateAsync(() => done.Task);
        Assert.True(AgentUpdateActivity.SelfUpdating(DateTimeOffset.UtcNow));
        done.SetResult(new AppUpdateResult(false, Error: "no"));
        await run;
        Assert.False(AgentUpdateActivity.SelfUpdating(DateTimeOffset.UtcNow));

        await AgentUpdateActivity.TrackSelfUpdateAsync(() => Task.FromResult(new AppUpdateResult(true, Restarting: true)));
        Assert.True(AgentUpdateActivity.SelfUpdating(DateTimeOffset.UtcNow));
        Assert.False(AgentUpdateActivity.SelfUpdating(DateTimeOffset.UtcNow.AddMinutes(3)));
    }
}
