using System.Text.Json;
using RemotePCDiagnostics.Commands;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Optimizations;

namespace RemotePCDiagnostics.Tests;

public class AuditCommandsTests
{
    private sealed class FakeJournal : IChangeJournal
    {
        public List<ChangeRecord> Records { get; } = [];
        public IReadOnlyList<ChangeRecord> All => Records.ToList();
        public event Action? Changed;
        public void Add(ChangeRecord record) { Records.Add(record); Changed?.Invoke(); }
        public void Remove(Guid id) { Records.RemoveAll(r => r.Id == id); Changed?.Invoke(); }
        public void RemoveLatest(ChangeKind kind, string target) =>
            Records.RemoveAll(r => r.Kind == kind && string.Equals(r.Target, target, StringComparison.OrdinalIgnoreCase));
    }

    private sealed class FakeUserEnvStore : IUserEnvironmentStore
    {
        public Dictionary<string, string?> Values { get; } = new(StringComparer.OrdinalIgnoreCase);
        public string? Read(string name) => Values.TryGetValue(name, out var v) ? v : null;
        public void Write(string name, string value) => Values[name] = value;
        public void Delete(string name) => Values.Remove(name);
        public void EnsureDirectory(string path) { }
    }

    private static (AuditCommands Commands, FakeJournal Journal, FakeUserEnvStore Env) Create()
    {
        var journal = new FakeJournal();
        var env = new FakeUserEnvStore();
        var store = new ResultStore();
        var commands = new AuditCommands(new DiagnosticsService(store, []), store, journal, new UndoService(journal, new SystemCommandRunner(), userEnv: env));
        return (commands, journal, env);
    }

    private static async Task<JsonElement> StateAfterAsync(AuditCommands commands, int seq)
    {
        for (var i = 0; i < 200; i++)
        {
            var state = JsonDocument.Parse((await commands.ChangesAsync(new ChangesStateRequest(), CancellationToken.None)).Json).RootElement;
            if (state.GetProperty("resultSeq").GetInt32() >= seq && !state.GetProperty("busy").GetBoolean())
                return state;
            await Task.Delay(10);
        }
        throw new TimeoutException("The undo never finished.");
    }

    [Fact]
    public async Task Changes_undo_one_runs_in_the_background_and_changes_state_shows_its_result()
    {
        var (commands, journal, env) = Create();
        env.Values["NUGET_PACKAGES"] = @"D:\packages\nuget";
        var change = ChangeRecord.New(ChangeKind.UserEnvironmentVariable, "NUGET_PACKAGES", null, "Moved NuGet cache to D:\\", "tech");
        journal.Add(change);

        var before = JsonDocument.Parse((await commands.ChangesAsync(new ChangesStateRequest(), CancellationToken.None)).Json).RootElement;
        var started = await commands.UndoAsync(new ChangesUndoRequest(change.Id.ToString().ToUpperInvariant()), CancellationToken.None);
        var after = await StateAfterAsync(commands, 1);

        Assert.Equal(1, before.GetProperty("pending").GetArrayLength());
        Assert.Equal(AuditOutcomes.UndoStarted, started.Outcome);
        Assert.Equal(0, after.GetProperty("pending").GetArrayLength());
        Assert.Equal("one", after.GetProperty("lastResult").GetProperty("kind").GetString());
        Assert.Null(env.Read("NUGET_PACKAGES"));
    }

    [Fact]
    public async Task Changes_undo_refuses_bad_arguments_unknown_ids_and_an_empty_list()
    {
        var (commands, _, _) = Create();

        var neither = await commands.UndoAsync(new ChangesUndoRequest(), CancellationToken.None);
        var both = await commands.UndoAsync(new ChangesUndoRequest(Guid.NewGuid().ToString(), All: true), CancellationToken.None);
        var unknown = await commands.UndoAsync(new ChangesUndoRequest(Guid.NewGuid().ToString()), CancellationToken.None);
        var empty = await commands.UndoAsync(new ChangesUndoRequest(All: true), CancellationToken.None);

        Assert.Equal(AuditOutcomes.InvalidArgument, neither.Outcome);
        Assert.Equal(AuditOutcomes.InvalidArgument, both.Outcome);
        Assert.Equal(AuditOutcomes.NotFound, unknown.Outcome);
        Assert.Equal(AuditOutcomes.NothingToUndo, empty.Outcome);
    }

    [Fact]
    public async Task Changes_undo_all_undoes_every_pending_change()
    {
        var (commands, journal, env) = Create();
        env.Values["NUGET_PACKAGES"] = @"D:\packages\nuget";
        env.Values["npm_config_cache"] = @"D:\packages\npm";
        journal.Add(ChangeRecord.New(ChangeKind.UserEnvironmentVariable, "NUGET_PACKAGES", null, "Moved NuGet cache", "tech"));
        journal.Add(ChangeRecord.New(ChangeKind.UserEnvironmentVariable, "npm_config_cache", @"C:\old\npm", "Moved npm cache", "tech"));

        var started = await commands.UndoAsync(new ChangesUndoRequest(All: true), CancellationToken.None);
        var after = await StateAfterAsync(commands, 1);

        Assert.Equal(AuditOutcomes.UndoStarted, started.Outcome);
        Assert.Equal("all", after.GetProperty("lastResult").GetProperty("kind").GetString());
        Assert.True(2 == after.GetProperty("lastResult").GetProperty("succeeded").GetInt32(), after.GetRawText());
        Assert.Equal(@"C:\old\npm", env.Read("npm_config_cache"));
    }

    [Fact]
    public async Task Without_a_security_audit_module_the_audit_is_unavailable()
    {
        var (commands, _, _) = Create();

        var state = await commands.StateAsync(new AuditStateRequest(), CancellationToken.None);
        var run = await commands.RunAsync(new AuditRunRequest(), CancellationToken.None);
        var stop = await commands.StopAsync(new AuditStopRequest(), CancellationToken.None);

        Assert.False(state.Running);
        Assert.Null(state.Json);
        Assert.Equal(AuditOutcomes.Unavailable, run.Outcome);
        Assert.Equal(AuditOutcomes.Unavailable, stop.Outcome);
    }
}
