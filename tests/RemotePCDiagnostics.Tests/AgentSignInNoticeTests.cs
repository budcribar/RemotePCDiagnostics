using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

/// <summary>The Agent takes Windows' sign-in notice off for one restart and never loses it.</summary>
public sealed class AgentSignInNoticeTests : IDisposable
{
    private const string Caption = "LegalNoticeCaption", Text = "LegalNoticeText";
    private readonly string _dir = Directory.CreateTempSubdirectory("rpcd-notice-").FullName;
    private readonly FakeStore _store = new();
    private TimeSpan _uptime = TimeSpan.FromHours(5);
    private DateTimeOffset _now = new(2026, 12, 24, 16, 0, 0, TimeSpan.Zero);

    private string JournalPath => Path.Combine(_dir, "state", AgentSignInNotice.JournalFile);
    /// <summary>A new one each time, as after an Agent or PC restart: only the saved file carries over.</summary>
    private AgentSignInNotice Agent() => new(_store, JournalPath, () => _uptime, () => _now);
    private int SetAside() => Agent().Run(new(SignInNoticeAction.SetAside)).ExitCode;
    private int Restore() => Agent().Run(new(SignInNoticeAction.Restore)).ExitCode;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private sealed class FakeStore : ISignInNoticeStore
    {
        public Dictionary<string, SignInNoticeValue> Values { get; } = new()
        {
            [Caption] = new("For authorized use only"),
            [Text] = new("Line one\nLine two", MultiLine: true),
        };
        public bool Policy { get; set; }
        public string? RefuseWriting { get; set; }
        public Action? BeforeWrite { get; set; }
        public bool HasPolicyNotice() => Policy;
        public SignInNoticeValue? Read(string name) => Values.GetValueOrDefault(name);
        public void Write(string name, SignInNoticeValue value)
        {
            BeforeWrite?.Invoke();
            if (name == RefuseWriting) throw new UnauthorizedAccessException("no");
            Values[name] = value;
        }
    }

    private void AssertOff() => Assert.All(_store.Values.Values, v => Assert.Equal("", v.Text));

    private void AssertBack()
    {
        Assert.Equal(new("For authorized use only"), _store.Values[Caption]);
        Assert.Equal(new("Line one\nLine two", MultiLine: true), _store.Values[Text]);
        Assert.False(File.Exists(JournalPath));
    }

    private void Wait(TimeSpan time) { _uptime += time; _now += time; }
    private void RestartPc() { _now += TimeSpan.FromMinutes(1); _uptime = TimeSpan.FromSeconds(20); }

    [Fact]
    public void It_comes_back_once_someone_signed_in_after_the_restart()
    {
        Assert.Equal(0, SetAside());
        AssertOff();

        Agent().RestoreIfDue(() => true); // still counting down to the restart, with the user signed in
        AssertOff();

        RestartPc();
        Agent().RestoreIfDue(() => false); // Windows is still at the point where it would show the notice
        AssertOff();

        Agent().RestoreIfDue(() => true);
        AssertBack();
    }

    [Fact]
    public void It_comes_back_when_nobody_signs_in()
    {
        SetAside();
        RestartPc();
        Wait(AgentSignInNotice.MaxAside);
        Agent().RestoreIfDue(() => false);
        AssertBack();
    }

    [Fact]
    public void It_comes_back_when_the_pc_does_not_restart()
    {
        SetAside();
        Wait(AgentSignInNotice.MaxAside + TimeSpan.FromSeconds(1));
        Agent().RestoreIfDue(() => true);
        AssertBack();
    }

    [Fact]
    public void A_restart_is_noticed_when_the_pc_clock_went_back()
    {
        SetAside();
        _now -= TimeSpan.FromDays(900);
        _uptime = TimeSpan.FromSeconds(20);
        Agent().RestoreIfDue(() => true);
        AssertBack();
    }

    [Fact]
    public void A_cancelled_restart_puts_it_back_at_once()
    {
        SetAside();
        Assert.Equal(0, Restore());
        AssertBack();
        Assert.Equal(0, Restore()); // nothing left to put back
    }

    [Fact]
    public void Asking_twice_keeps_the_real_text()
    {
        SetAside();
        Assert.Equal(0, SetAside());
        AssertOff();
        Restore();
        AssertBack();
    }

    [Fact]
    public void It_is_saved_before_it_is_blanked()
    {
        var saved = true;
        _store.BeforeWrite = () => saved &= File.Exists(JournalPath);
        SetAside();
        Assert.True(saved);
    }

    [Fact]
    public void A_notice_that_cannot_be_saved_stays_on()
    {
        File.WriteAllText(Path.Combine(_dir, "state"), "a file where the folder should be");
        Assert.NotEqual(0, SetAside());
        Assert.Equal("For authorized use only", _store.Values[Caption].Text);
    }

    [Fact]
    public void A_half_done_change_is_undone()
    {
        _store.RefuseWriting = Text;
        Assert.NotEqual(0, SetAside());
        _store.RefuseWriting = null;
        Restore();
        AssertBack();
    }

    [Fact]
    public void A_failed_restore_is_tried_again()
    {
        SetAside();
        RestartPc();
        _store.RefuseWriting = Text;
        Agent().RestoreIfDue(() => true);
        Assert.True(File.Exists(JournalPath));

        _store.RefuseWriting = null;
        Agent().RestoreIfDue(() => true);
        AssertBack();
    }

    [Fact]
    public void A_security_policy_notice_is_left_alone()
    {
        _store.Policy = true;
        Assert.NotEqual(0, SetAside());
        Assert.Equal("For authorized use only", _store.Values[Caption].Text);
        Assert.False(File.Exists(JournalPath));
    }

    [Fact]
    public void A_notice_set_meanwhile_is_kept()
    {
        SetAside();
        _store.Values[Caption] = new("New notice");
        Restore();
        Assert.Equal("New notice", _store.Values[Caption].Text);
        Assert.Equal("", _store.Values[Text].Text);
        Assert.False(File.Exists(JournalPath));
    }

    [Theory]
    [InlineData("set_aside", true)]
    [InlineData("restore", true)]
    [InlineData("delete", false)]
    public void The_agent_takes_only_the_two_requests(string verb, bool allowed) =>
        Assert.Equal(allowed, AgentScripts.Plan(AgentScripts.Of(AgentScripts.SignInNotice, verb), null, out _)?.Native is SignInNoticeAction);
}
