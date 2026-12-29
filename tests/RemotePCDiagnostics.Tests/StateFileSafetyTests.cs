using RemotePCDiagnostics.Agent.Grpc;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Alerts;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Metrics;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;
using Xunit;

namespace RemotePCDiagnostics.Tests;

/// <summary>Saved records survive a damaged file, a file another program has locked, and two requests at once.</summary>
public sealed class StateFileSafetyTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("rpd-state-safety-").FullName;
    private string Journal => Path.Combine(_dir, "changes.json");

    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private static ChangeRecord Change(int i) => ChangeRecord.New(ChangeKind.ServiceStartType, "svc" + i, "Automatic", "Service " + i, "test");
    private static FileStream Lock(string path) => new(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

    [Fact]
    public void A_damaged_journal_is_kept_beside_the_new_one()
    {
        for (var i = 0; i < 5; i++) new FileChangeJournal(Journal).Add(Change(i));
        var text = File.ReadAllText(Journal);
        var half = text[..(text.Length / 2)];
        File.WriteAllText(Journal, half);

        var added = Change(9);
        var journal = new FileChangeJournal(Journal);
        journal.Add(added);

        Assert.Null(journal.Problem);
        Assert.Equal([added], new FileChangeJournal(Journal).All);
        Assert.Equal(half, File.ReadAllText(Journal + ".bad"));
    }

    [Fact]
    public void A_locked_journal_is_never_saved_over()
    {
        for (var i = 0; i < 5; i++) new FileChangeJournal(Journal).Add(Change(i));

        FileChangeJournal journal;
        using (Lock(Journal)) journal = new FileChangeJournal(Journal);
        journal.Add(Change(9)); // the lock is gone again: a save would now succeed and drop the five

        Assert.NotNull(journal.Problem);
        Assert.Equal(5, new FileChangeJournal(Journal).All.Count);
        Assert.False(File.Exists(Journal + ".bad"));
    }

    [Fact]
    public async Task The_agent_keeps_every_change_sent_at_the_same_moment()
    {
        var ct = TestContext.Current.CancellationToken;
        var (server, task, client) = await StartAsync(ct);
        using (server)
        {
            using (client)
            {
                var changes = Enumerable.Range(0, 40).Select(Change).ToList();
                var sent = await Task.WhenAll(changes.Select(c => Task.Run(() => client.AddJournalChangeAsync(c, ct), ct)));
                Assert.All(sent, Assert.True);
                Assert.Equal(40, new FileChangeJournal(Journal).All.Count);

                Assert.All(await Task.WhenAll(changes.Take(20).Select(c => Task.Run(() => client.RemoveJournalChangeAsync(c.Id, ct), ct))), Assert.True);
                Assert.Equal(20, (await client.ReadChangeJournalAsync(ct))!.Count);
            }
            await task;
        }
    }

    [Fact]
    public async Task The_agent_tells_the_app_when_the_journal_could_not_be_read()
    {
        var ct = TestContext.Current.CancellationToken;
        new FileChangeJournal(Journal).Add(Change(1));
        var (server, task, client) = await StartAsync(ct);
        using (server)
        {
            using (client)
            {
                using (Lock(Journal))
                {
                    Assert.False(await client.AddJournalChangeAsync(Change(2), ct)); // the app keeps it and sends it again
                    Assert.Null(await client.ReadChangeJournalAsync(ct));            // not "no changes"
                }
                Assert.True(await client.AddJournalChangeAsync(Change(2), ct));
                Assert.Equal(2, new FileChangeJournal(Journal).All.Count);
            }
            await task;
        }
    }

    [Fact]
    public void The_apps_own_damaged_journal_is_set_aside_and_saving_goes_on()
    {
        File.WriteAllText(Journal, "[{");
        var added = Change(1);
        using (var journal = new AgentChangeJournal(new NoAgent(), userFallbackPath: Journal))
        {
            Assert.True(journal.IsLoaded);
            journal.Add(added);
            Assert.Equal(0, journal.UnsentCount);
        }
        Assert.Equal([added], new FileChangeJournal(Journal).All);
        Assert.Equal("[{", File.ReadAllText(Journal + ".bad"));
    }

    [Fact]
    public void A_locked_outbox_and_alert_file_are_left_for_the_next_start()
    {
        var outboxPath = Path.Combine(_dir, "outbox.json");
        var alertsPath = Path.Combine(_dir, "alerts.json");
        static void AddRun(MetricsOutbox box) => box.Add("DriveHealth", null, null, DateTimeOffset.UtcNow, "passed", "ok", [], "1.0");
        var signal = new AlertSignal(AlertKinds.AppCrash, AlertLevel.Warning, "a.exe", "a.exe", "a.exe crashed", []);
        AddRun(new MetricsOutbox(outboxPath));
        new AgentAlertBook(alertsPath).Raise(signal, AlertSettings.Default);

        MetricsOutbox outbox; AgentAlertBook alerts;
        using (Lock(outboxPath)) outbox = new MetricsOutbox(outboxPath);
        using (Lock(alertsPath)) alerts = new AgentAlertBook(alertsPath);
        AddRun(outbox);
        AddRun(outbox);
        alerts.Raise(signal with { InstanceId = "b.exe" }, AlertSettings.Default);

        Assert.Equal(1, new MetricsOutbox(outboxPath).Count);
        Assert.Equal("a.exe", Assert.Single(new AgentAlertBook(alertsPath).Alerts).InstanceId);
        Assert.False(File.Exists(outboxPath + ".bad") || File.Exists(alertsPath + ".bad"));
    }

    [Fact]
    public void Drive_history_keeps_a_damaged_file_and_never_replaces_a_locked_one()
    {
        var path = Path.Combine(_dir, "drives.json");
        var drive = new DriveHealth("SSD", "SN123", "SSD", "NVMe", "Healthy", "OK", 500_000_000_000, 35, 10, ReadErrors: 0, WriteErrors: 0, PowerOnHours: 1000);
        var now = DateTimeOffset.UtcNow;
        new DriveHealthHistoryStore(path).Record([drive], now.AddDays(-2));

        var store = new DriveHealthHistoryStore(path);
        using (Lock(path)) store.Record([drive], now.AddDays(-1));
        store.Record([drive], now); // readable again: this one is added to the saved reading
        Assert.Equal(2, new DriveHealthHistoryStore(path).GetHistory(drive.RawId).Count);

        File.WriteAllText(path, "{ not json");
        new DriveHealthHistoryStore(path).Record([drive], now);
        Assert.Equal("{ not json", File.ReadAllText(path + ".bad"));
        Assert.Single(new DriveHealthHistoryStore(path).GetHistory(drive.RawId));
    }

    [Fact]
    public void Reading_waits_for_a_short_lock_and_tells_missing_from_unreadable()
    {
        var path = Path.Combine(_dir, "state.json");
        Assert.Null(AtomicFile.ReadAllTextOrNull(path));
        Assert.Null(AtomicFile.ReadAllTextOrNull(Path.Combine(_dir, "missing", "state.json")));

        var reads = 0;
        Assert.Equal("ok", AtomicFile.ReadAllTextOrNull(path, _ => ++reads < 3 ? throw new IOException("in use") : "ok"));
        Assert.Throws<IOException>(() => AtomicFile.ReadAllTextOrNull(path, _ => throw new IOException("in use")));
    }

    [Fact]
    public void A_file_that_must_stay_whole_is_not_written_in_place()
    {
        var path = Path.Combine(_dir, "Local State");
        File.WriteAllText(path, "old");
        Assert.Throws<IOException>(() => AtomicFile.WriteAllText(path, "new", moveFile: (_, _) => throw new IOException("in use"), directWrite: false));
        Assert.Equal("old", File.ReadAllText(path));
        Assert.Empty(Directory.GetFiles(_dir, "*.tmp"));
    }

    [Fact]
    public async Task Cancelling_during_the_in_place_write_does_not_leave_half_a_file()
    {
        var path = Path.Combine(_dir, "state.json");
        var text = new string('x', 200_000);
        using var cts = new CancellationTokenSource();
        await AtomicFile.WriteAllTextAsync(path, text, cts.Token, moveFile: (_, _) => throw new IOException("in use"), onDirectWrite: _ => cts.Cancel());
        Assert.Equal(text, File.ReadAllText(path));
    }

    private Task<(IDisposable, Task, GrpcElevatedCommandBridge)> StartAsync(CancellationToken ct) =>
        GrpcTestHarness.StartLegacyTupleAsync(new AgentControlHandlerDependencies
        {
            ProcessLauncher = new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("")),
            ChangeJournalFactory = () => new FileChangeJournal(Journal),
        }, ct);

    private sealed class NoAgent : IElevatedCommandBridge
    {
        public bool IsConnected => false;
        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null) =>
            throw new NotSupportedException();
        public Task<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) =>
            Task.FromResult<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?>(null);
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DriveHealth>?>(null);
    }
}
