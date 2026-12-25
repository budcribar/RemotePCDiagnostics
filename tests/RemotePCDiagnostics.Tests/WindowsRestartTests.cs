using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Tests;

/// <summary>A restart asks Windows, as the signed-in user, to sign back in; a plain restart is the last resort and is never silent.</summary>
public sealed class WindowsRestartTests
{
    private const int UsersLoggedOn = 1191;

    private sealed class AgentBridge(Func<IReadOnlyList<string>, ProcessResult> answer, List<string> order) : IElevatedCommandBridge
    {
        public bool IsConnected => true;
        public Task<Core.Sensors.SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) => Task.FromResult<Core.Sensors.SensorSnapshot?>(null);
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DriveHealth>?>(null);

        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct,
            Action<string>? outputLine = null)
        {
            order.Add("agent " + arguments[0]);
            return Task.FromResult<ProcessResult?>(answer(arguments));
        }

        public Task<ProcessResult> RunAgentScriptAsync(AdminPipeScript script, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null)
        {
            order.Add("agent " + script.Args![0]);
            return Task.FromResult(answer(script.Args));
        }
    }

    private static async Task<(WindowsRestartResult Result, List<string> Order)> Request(int userExit, int agentGExit, bool agent = true, int plainExit = 0,
        RestartSignInStatus? signIn = null, int noticeExit = 0)
    {
        var order = new List<string>();
        var launcher = new ScriptedLauncher((_, args) =>
        {
            order.Add("user " + args[0]);
            return new(args[0] == "/g" ? userExit : plainExit, "", "");
        });
        var bridge = new AgentBridge(args => new(args[0] switch { "/g" => agentGExit, "/r" => plainExit, _ => noticeExit }, "", ""), order);
        var runner = new SystemCommandRunner(launcher, elevatedBridge: agent ? bridge : null, isProcessElevated: () => false);
        var result = await WindowsRestart.RequestAsync(runner, 60, "Restarting", TestContext.Current.CancellationToken, () => signIn ?? new(false, true));
        return (result, order);
    }

    [Fact]
    public async Task The_signed_in_user_asks_first_even_with_the_agent_connected()
    {
        var (result, order) = await Request(userExit: 0, agentGExit: UsersLoggedOn);

        Assert.True(result.Accepted);
        Assert.True(result.AsksToSignBackIn);
        Assert.Equal(["user /g"], order);
    }

    [Fact]
    public async Task The_agent_asks_when_the_user_may_not_restart_the_pc()
    {
        var (result, order) = await Request(userExit: 5, agentGExit: 0);

        Assert.True(result.AsksToSignBackIn);
        Assert.Equal(["user /g", "agent /g"], order);
    }

    [Fact]
    public async Task A_plain_restart_is_the_last_resort_and_keeps_the_refusal()
    {
        var (result, order) = await Request(userExit: UsersLoggedOn, agentGExit: UsersLoggedOn);

        Assert.True(result.Accepted);
        Assert.False(result.AsksToSignBackIn);
        Assert.Equal(["user /g", "agent /g", "agent /r"], order);
        var note = WindowsRestart.SignInNote(result, new(false, true));
        Assert.StartsWith("Someone must sign in", note);
        Assert.Contains("1191", note);
    }

    [Fact]
    public async Task Without_the_agent_the_user_asks_for_the_plain_restart_too()
    {
        var (result, order) = await Request(userExit: UsersLoggedOn, agentGExit: 0, agent: false, plainExit: 5);

        Assert.False(result.Accepted);
        Assert.Equal(["user /g", "user /r"], order);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)] // even the PC's own automatic sign-in waits for OK
    public void A_sign_in_notice_needs_someone_to_press_OK(bool alreadyAutomatic)
    {
        var signIn = new RestartSignInStatus(alreadyAutomatic, true, SignInNotice: true);

        Assert.False(signIn.SignsInBySelf);
        Assert.StartsWith("Someone must press OK", WindowsRestart.SignInNote(new(new(0, "", ""), true), signIn));
    }

    private static readonly RestartSignInStatus Notice = new(false, true, SignInNotice: true);

    [Fact]
    public async Task The_agent_takes_a_sign_in_notice_off_before_the_restart()
    {
        var (result, order) = await Request(userExit: 0, agentGExit: 0, signIn: Notice);

        Assert.True(result.NoticeSetAside);
        Assert.Equal(["agent set_aside", "user /g"], order);
        var note = WindowsRestart.SignInNote(result, new(false, true));
        Assert.StartsWith("Windows' sign-in notice is off for this restart", note);
        Assert.Contains("Windows was asked to sign the same user back in", note);
    }

    [Theory]
    [InlineData(0)] // a plain restart leaves the PC at the sign-in screen, where the notice belongs
    [InlineData(5)] // no restart at all
    public async Task The_notice_goes_back_when_windows_will_not_sign_back_in(int plainExit)
    {
        var (result, order) = await Request(userExit: UsersLoggedOn, agentGExit: UsersLoggedOn, plainExit: plainExit, signIn: Notice);

        Assert.False(result.NoticeSetAside);
        Assert.Equal(["agent set_aside", "user /g", "agent /g", "agent /r", "agent restore"], order);
    }

    [Fact]
    public async Task The_restart_goes_ahead_when_the_agent_cannot_take_the_notice_off()
    {
        var (result, order) = await Request(userExit: 0, agentGExit: 0, signIn: Notice, noticeExit: 1);

        Assert.True(result.Accepted);
        Assert.False(result.NoticeSetAside);
        Assert.Equal(["agent set_aside", "user /g"], order);
        Assert.StartsWith("Someone must press OK", WindowsRestart.SignInNote(result, Notice));
    }

    [Fact]
    public async Task The_notice_stays_when_someone_has_to_sign_in_anyway()
    {
        var (_, order) = await Request(userExit: 0, agentGExit: 0, signIn: Notice with { RestartSignOn = false });

        Assert.Equal(["user /g"], order);
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(1116, false)] // nothing was counting down
    public async Task Cancelling_the_restart_puts_the_notice_back(int abortExit, bool putBack)
    {
        var order = new List<string>();
        var bridge = new AgentBridge(args => new(args[0] == "/a" ? abortExit : 0, "", ""), order);
        var runner = new SystemCommandRunner(new ScriptedLauncher((_, _) => new(0, "", "")), elevatedBridge: bridge, isProcessElevated: () => false);

        await WindowsRestart.CancelAsync(runner, TestContext.Current.CancellationToken);

        Assert.Equal(putBack ? ["agent /a", "agent restore"] : ["agent /a"], order);
    }

    [Fact]
    public void Only_a_filled_in_value_is_a_sign_in_notice()
    {
        Assert.True(WindowsRestart.IsNotice("Authorized use only"));
        Assert.True(WindowsRestart.IsNotice(new[] { "", "Authorized use only" }));
        Assert.False(WindowsRestart.IsNotice(null));
        Assert.False(WindowsRestart.IsNotice(""));
        Assert.False(WindowsRestart.IsNotice(new[] { "" }));
        Assert.False(WindowsRestart.IsNotice("\0"));
        Assert.False(WindowsRestart.IsNotice(new[] { "\0" }));
        Assert.True(WindowsRestart.IsNotice("Authorized use only\0"));
    }

    [Theory]
    [InlineData(true, false, true, "Windows was asked to sign")] // asked, not promised
    [InlineData(true, false, false, "Someone must sign in")]
    [InlineData(true, false, null, "Windows was asked to sign")]
    [InlineData(false, false, true, "Someone must sign in")]
    [InlineData(false, true, null, "Windows is set to sign")] // the PC's own automatic sign-in works after any restart
    public void The_note_says_who_signs_in(bool signsBackIn, bool alreadyAutomatic, bool? restartSignOn, string start) =>
        Assert.StartsWith(start, WindowsRestart.SignInNote(new(new(0, "", ""), signsBackIn), new RestartSignInStatus(alreadyAutomatic, restartSignOn)));
}
