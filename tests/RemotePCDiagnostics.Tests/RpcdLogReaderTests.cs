using System.Text.Json;
using RemotePCDiagnostics.Commands;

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
            2027-01-02T15:55:00Z [audit 2001] Remote user joined. | Name: Bud Cribar
            2027-01-02T15:55:01Z [audit 2001] Remote user joined. | Name: (not signed in)
            2027-01-02T15:55:02Z Startup args=--requester=Bud%20Cribar --token=supersecret123 path=C:\Users\budcr\AppData\Local\x.log
            2027-01-02T15:55:03Z Auth header Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig
            """);

        var reply = RpcdLogReader.Read(new RpcdLogsRequest(Log: "app"), paths);
        Assert.Equal(DiagnosticsQueryOutcomes.Ok, reply.Outcome);
        using var doc = JsonDocument.Parse(reply.Json!);
        var combined = string.Join('\n', doc.RootElement.GetProperty("lines").EnumerateArray().Select(l => l.GetProperty("text").GetString()));
        Assert.DoesNotContain("Bud Cribar", combined);
        Assert.DoesNotContain("Bud%20Cribar", combined);
        Assert.DoesNotContain("supersecret123", combined);
        Assert.DoesNotContain("budcr", combined);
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
}
