using System.Text.Json;
using RemotePCDiagnostics.Commands;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Drivers;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Platform;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

public sealed class RpcdLogReaderTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"rpcd-log-reader-{Guid.NewGuid():N}");

    public RpcdLogReaderTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private RpcdLogPaths WriteLogs(string? app = null, string? agent = null, string? admin = null)
    {
        var appPath = Path.Combine(_dir, "RemotePCDiagnostics.log");
        var agentPath = Path.Combine(_dir, "RemotePCDiagnostics.Agent.log");
        var adminPath = Path.Combine(_dir, "RemotePCDiagnostics.Agent.Admin.log");
        if (app is not null) File.WriteAllText(appPath, app);
        if (agent is not null) File.WriteAllText(agentPath, agent);
        if (admin is not null) File.WriteAllText(adminPath, admin);
        return new RpcdLogPaths(appPath, agentPath, adminPath);
    }

    [Fact]
    public void Reads_app_and_agent_logs_merges_chronologically_and_filters()
    {
        var now = new DateTimeOffset(2027, 1, 2, 16, 0, 0, TimeSpan.Zero);
        var paths = WriteLogs(
            app: """
                 2027-01-02T15:00:00Z [RemotePCDiagnostics 1.5.1] [MainWindow] Old info line
                 2027-01-02T15:50:00Z [RemotePCDiagnostics 1.5.1] [WindowsScreenControl] Display test: turning off
                 2027-01-02T15:55:00Z [RemotePCDiagnostics 1.5.1] WARNING [BlazorWebViewBase] Received shutdown
                 2027-01-02T15:58:00Z [RemotePCDiagnostics 1.5.1] ERROR [Audio] Failed to open endpoint
                 """,
            agent: """
                   2027-01-02T15:56:00Z [Agent] WARNING [Update] Retry download
                   """);

        var reply = RpcdLogReader.Read(new RpcdLogsRequest(Log: "both", Level: "warning", SinceMinutes: 20, Tail: 50), paths, now);
        Assert.Equal(DiagnosticsQueryOutcomes.Ok, reply.Outcome);
        using var doc = JsonDocument.Parse(reply.Json!);
        var root = doc.RootElement;
        Assert.Equal(3, root.GetProperty("returned").GetInt32());
        Assert.Equal(2, root.GetProperty("warningCount").GetInt32());
        Assert.Equal(1, root.GetProperty("errorCount").GetInt32());
        var lines = root.GetProperty("lines").EnumerateArray().ToList();
        Assert.Equal("app", lines[0].GetProperty("source").GetString());
        Assert.Equal("agent", lines[1].GetProperty("source").GetString());
        Assert.Equal("app", lines[2].GetProperty("source").GetString());
        Assert.Equal("error", lines[2].GetProperty("level").GetString());

        var containsReply = RpcdLogReader.Read(new RpcdLogsRequest(Log: "app", Contains: "WindowsScreenControl"), paths, now);
        using var cDoc = JsonDocument.Parse(containsReply.Json!);
        Assert.Equal(1, cDoc.RootElement.GetProperty("returned").GetInt32());
    }

    [Fact]
    public void Scrubs_user_paths_audit_names_requesters_and_secrets()
    {
        var paths = WriteLogs(app: """
            2027-01-02T15:55:00Z [audit 2001] Remote user joined. | Name: Pat Jones
            2027-01-02T15:55:01Z [audit 2001] Remote user joined. | Name: (not signed in)
            2027-01-02T15:55:02Z Startup args=--requester=Pat%20Jones --token=supersecret123 path=C:\Users\patjo\AppData\Local\x.log
            2027-01-02T15:55:03Z Auth header Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig
            """);

        var reply = RpcdLogReader.Read(new RpcdLogsRequest(Log: "app"), paths);
        Assert.Equal(DiagnosticsQueryOutcomes.Ok, reply.Outcome);
        using var doc = JsonDocument.Parse(reply.Json!);
        var combined = string.Join('\n', doc.RootElement.GetProperty("lines").EnumerateArray().Select(l => l.GetProperty("text").GetString()));
        Assert.DoesNotContain("Pat Jones", combined);
        Assert.DoesNotContain("Pat%20Jones", combined);
        Assert.DoesNotContain("supersecret123", combined);
        Assert.DoesNotContain("patjo", combined);
        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiJ9", combined);
        Assert.Contains("(not signed in)", combined);
        Assert.Contains("<redacted>", combined);
        Assert.Contains("<user:", combined);
    }

    [Fact]
    public void Rejects_invalid_log_or_level_and_handles_missing_files()
    {
        var paths = WriteLogs();
        Assert.Equal(DiagnosticsQueryOutcomes.InvalidArgument, RpcdLogReader.Read(new RpcdLogsRequest(Log: "../secret"), paths).Outcome);
        Assert.Equal(DiagnosticsQueryOutcomes.InvalidArgument, RpcdLogReader.Read(new RpcdLogsRequest(Level: "debug"), paths).Outcome);
        Assert.Equal(DiagnosticsQueryOutcomes.InvalidArgument, RpcdLogReader.Read(new RpcdLogsRequest(SinceMinutes: 0), paths).Outcome);

        var empty = RpcdLogReader.Read(new RpcdLogsRequest(Log: "app"), paths);
        Assert.Equal(DiagnosticsQueryOutcomes.Ok, empty.Outcome);
        using var doc = JsonDocument.Parse(empty.Json!);
        Assert.Equal(0, doc.RootElement.GetProperty("returned").GetInt32());
        Assert.False(doc.RootElement.GetProperty("files")[0].GetProperty("exists").GetBoolean());
    }

    private const string App = "[RemotePCDiagnostics 1.5.1-ci.3220.1+abc]";

    private static List<(string Level, string Text)> Lines(DiagnosticsQueryReply reply)
    {
        using var doc = JsonDocument.Parse(reply.Json!);
        return doc.RootElement.GetProperty("lines").EnumerateArray()
            .Select(l => (l.GetProperty("level").GetString()!, l.GetProperty("text").GetString()!)).ToList();
    }

    private string Scrubbed(string line) => Assert.Single(Lines(RpcdLogReader.Read(new RpcdLogsRequest(), WriteLogs(app: line)))).Text;

    [Fact]
    public void Error_filter_finds_crashes_with_their_stack_and_unmarked_failures()
    {
        var paths = WriteLogs(app: $"""
            2027-01-02T08:00:00.0000000-07:00 {App} Startup build=1.5.1 pid=10 elevated=False args=
            2027-01-02T08:00:01.0000000-07:00 {App} Unhandled: System.InvalidOperationException: boom
               at RemotePCDiagnostics.Host.MainWindow.Load()
            2027-01-02T08:00:02.0000000-07:00 {App} [MainWindow] Window shown
            2027-01-02T08:00:03.0000000-07:00 {App} Fatal: System.Exception: gone
            2027-01-02T08:00:04.0000000-07:00 {App} WARNING [Audio] Volume of 'Speakers' not read
            2027-01-02T08:00:05.0000000-07:00 {App} Printer test timed out
            """);

        var errors = Lines(RpcdLogReader.Read(new RpcdLogsRequest(Level: "error"), paths));
        Assert.Equal(3, errors.Count);
        Assert.Contains("boom", errors[0].Text);
        Assert.StartsWith("at RemotePCDiagnostics", errors[1].Text);
        Assert.Contains("gone", errors[2].Text);

        var warnings = Lines(RpcdLogReader.Read(new RpcdLogsRequest(Level: "warning"), paths));
        Assert.Equal(["error", "error", "error", "warning", "warning"], warnings.Select(l => l.Level));
    }

    [Fact]
    public void Agent_lines_have_no_level_so_it_is_read_from_the_wording()
    {
        var paths = WriteLogs(agent: """
            2027-01-02T08:00:00.0000000-07:00 [agent] [Kestrel] Unexpected exception in TimingPipeFlusher.FlushAsync. (IOException: Pipe is broken.)
            Alerts: Admin saved 1 alert change(s); 0 waiting.
            2027-01-02T08:00:01.0000000-07:00 [agent] AgentHub stream ended (Unavailable: Error reading next message.).
            2027-01-02T08:00:02.0000000-07:00 [agent] AgentHub stream ended (Cancelled: Call canceled by the client.).
            """);

        var all = Lines(RpcdLogReader.Read(new RpcdLogsRequest(Log: "agent"), paths));
        Assert.Equal(["error", "info", "warning", "info"], all.Select(l => l.Level));
    }

    [Theory]
    [InlineData("Auth header Authorization: Bearer abc", "abc")]
    [InlineData("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz")]
    [InlineData("""{"token":"s3cret value","a":1}""", "s3cret")]
    [InlineData("""{\"enrollmentKey\": \"s3cret\"}""", "s3cret")]
    [InlineData("GET https://x/y?access_token=s3cret&z=1", "s3cret")]
    [InlineData("GET https://x/y?sv=1&sig=s3cret", "s3cret")]
    [InlineData("run tool --password s3cret", "s3cret")]
    [InlineData("got eyJhbGciOi.eyJzdWIi.c2ln back", "eyJzdWIi")]
    [InlineData("Started copy: x.exe --voice --requester=Pat Jones -g=shop", "Jones")]
    [InlineData("[agent] Sent AgentHello (machine=PC1, user='PC1\\patjo', version=1.5.1).", "patjo")]
    public void Secrets_and_names_never_leave_the_computer(string message, string hidden)
    {
        var text = Scrubbed($"2027-01-02T08:00:00.0000000-07:00 {message}");
        Assert.DoesNotContain(hidden, text);
        Assert.Contains("<redacted>", text);
    }

    [Fact]
    public void Account_names_after_this_computers_name_are_removed()
    {
        var text = Scrubbed($@"2027-01-02T08:00:00.0000000-07:00 Resume task for {Environment.MachineName}\patjo registered, share \\{Environment.MachineName}\docs");
        Assert.DoesNotContain("patjo", text);
        Assert.Contains("registered", text);
        Assert.EndsWith(@"\docs", text);
    }

    [Theory]
    [InlineData("[RemediationService] [remediation] Pat Jones requested UnmuteAudioEndpoint target='x'", "requested UnmuteAudioEndpoint target='x'")]
    [InlineData("[RemediationService] [remediation] AUDIT when=1 actor='Pat O'Brien (AI connector)' kind=Unmute", "<redacted> (AI connector)' kind=Unmute")]
    [InlineData("[MemorySuggestionService] [memory] Pat Jones clicked SetServiceManual 'x'", "<redacted> clicked SetServiceManual 'x'")]
    [InlineData("[event 1300] Undo one change | Actor: Pat Jones |   OK: Sound", "Actor: <redacted> |   OK: Sound")]
    [InlineData("[event 1100] Test result | Actor=Pat Jones (AI connector)", "Actor=<redacted> (AI connector)")]
    [InlineData("[event 1300] Undo one change | Actor: Remote user | OK", "Actor: Remote user | OK")]
    public void The_person_behind_a_fix_is_removed_but_not_how_it_was_started(string message, string ending)
    {
        var text = Scrubbed($"2027-01-02T08:00:00.0000000-07:00 {App} {message}");
        Assert.EndsWith(ending, text);
        Assert.DoesNotContain("Jones", text);
        Assert.DoesNotContain("Brien", text);
    }

    [Fact]
    public void A_full_name_from_the_session_audit_is_removed_everywhere()
    {
        var paths = WriteLogs(app: $"""
            2027-01-02T08:00:00.0000000-07:00 {App} [audit 2001] Remote user joined. | Name: Pat Jones
            2027-01-02T08:00:01.0000000-07:00 {App} [Reports] Saved for pat jones
            """);
        Assert.EndsWith("Saved for <redacted>", Lines(RpcdLogReader.Read(new RpcdLogsRequest(), paths))[1].Text);
    }

    [Theory]
    [InlineData("relay token expired, retrying")]
    [InlineData("The cancellation token was cancelled before the call")]
    [InlineData("Authorization failed for relay")]
    [InlineData("bearer token missing")]
    [InlineData("AI benchmark tokens=123 per second")]
    [InlineData("Friendly Name: Intel Wi-Fi 7")]
    [InlineData("TPM Manufacturer Full Name: Microsoft")]
    public void Ordinary_text_is_left_alone(string message) =>
        Assert.EndsWith(message, Scrubbed($"2027-01-02T08:00:00.0000000-07:00 {App} {message}"));

    [Fact]
    public void Contains_cannot_confirm_a_hidden_value()
    {
        var paths = WriteLogs(app: $"2027-01-02T08:00:00.0000000-07:00 {App} args=--token=supersecret123 --no-window");
        Assert.Empty(Lines(RpcdLogReader.Read(new RpcdLogsRequest(Contains: "token=supers"), paths)));
        Assert.Single(Lines(RpcdLogReader.Read(new RpcdLogsRequest(Contains: "no-window"), paths)));
    }

    [Fact]
    public void Lines_from_rolled_over_files_come_first_and_old_files_are_skipped()
    {
        var paths = WriteLogs(app: $"2027-01-02T08:00:00.0000000-07:00 {App} newest\n");
        var older = Path.Combine(_dir, "RemotePCDiagnostics.1.log");
        var oldest = Path.Combine(_dir, "RemotePCDiagnostics.2.log");
        File.WriteAllText(older, $"2027-01-02T07:59:00.0000000-07:00 {App} older\n");
        File.WriteAllText(oldest, $"2026-12-01T08:00:00.0000000-07:00 {App} oldest\n");
        var now = new DateTimeOffset(2027, 1, 2, 15, 1, 0, TimeSpan.Zero);
        File.SetLastWriteTimeUtc(older, now.UtcDateTime.AddMinutes(-2));
        File.SetLastWriteTimeUtc(oldest, now.UtcDateTime.AddDays(-30));

        Assert.Equal(["oldest", "older", "newest"],
            Lines(RpcdLogReader.Read(new RpcdLogsRequest(), paths, now)).Select(l => l.Text.Split(' ')[^1]));

        var recent = RpcdLogReader.Read(new RpcdLogsRequest(SinceMinutes: 10), paths, now);
        Assert.Equal(["older", "newest"], Lines(recent).Select(l => l.Text.Split(' ')[^1]));
        using var doc = JsonDocument.Parse(recent.Json!);
        Assert.Equal(1, doc.RootElement.GetProperty("files")[0].GetProperty("olderFilesRead").GetInt32());

        File.Delete(paths.AppLog); // between rolling over and the next line there is no current file
        Assert.Equal(2, Lines(RpcdLogReader.Read(new RpcdLogsRequest(), paths, now)).Count);
    }

    [Fact]
    public void Linux_app_times_and_levels_are_read()
    {
        var now = DateTimeOffset.Now;
        string At(int minutesAgo) => now.LocalDateTime.AddMinutes(-minutesAgo).ToString("yyyy-MM-dd HH:mm:ss.fff", System.Globalization.CultureInfo.InvariantCulture);
        var paths = WriteLogs(app: $"{At(60)} Unhandled: System.Exception: old\n{At(3)} [Error] event 1000: disk\n{At(2)} [Warning] Workflow resume: x\n{At(1)} Remote session ready\n");

        Assert.Equal(["error", "warning", "info"], Lines(RpcdLogReader.Read(new RpcdLogsRequest(SinceMinutes: 10), paths, now)).Select(l => l.Level));
        Assert.Equal(2, Lines(RpcdLogReader.Read(new RpcdLogsRequest(Level: "error"), paths, now)).Count);
    }

    [Fact]
    public void Default_paths_are_where_the_app_and_agent_write()
    {
        var paths = RpcdLogPaths.Default();
        Assert.Equal(RemotePCDiagnostics.Agent.Core.AgentLayout.AgentLogPath(), paths.AgentLog);
        Assert.Equal(OperatingSystem.IsWindows()
            ? RemotePCDiagnostics.Core.Logging.RollingFileLog.DefaultPath()
            : RemotePCDiagnostics.Composition.Unix.UnixFolders.Current().LogFile, paths.AppLog);
    }

    [Fact]
    public async Task Linux_agent_lines_come_from_the_journal_when_there_is_no_log_file()
    {
        if (File.Exists(RpcdLogPaths.Default().AgentLog)) return;
        IReadOnlyList<string>? used = null;
        var launcher = new ScriptedLauncher((_, args) =>
        {
            used = args;
            return new ProcessResult(0, "2027-01-02T08:00:01.0000000-07:00 [agent] AgentHub stream ended (Unavailable: Error reading next message.).\n", "");
        });
        var commands = new LinuxDiagnosticsQueryCommands(new SystemCommandRunner(launcher, scripted: true));

        var line = Assert.Single(Lines(await commands.RpcdLogsAsync(new RpcdLogsRequest(Log: "agent", Level: "warning"), TestContext.Current.CancellationToken)));
        Assert.Equal("warning", line.Level);
        Assert.Contains("remotepcdiagnostics-agent", used!);
    }
}
