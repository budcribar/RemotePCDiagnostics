using System.Text.Json;
using RemotePCDiagnostics.Commands;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.History;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Stress;
using RemotePCDiagnostics.Core.VideoPlayback;
using RemotePCDiagnostics.UI;

namespace RemotePCDiagnostics.Tests;

public class PcInfoCommandsTests
{
    private sealed class History(bool available) : IHistoryStore
    {
        public TimeSpan? AskedWithin;
        public HistoryReadResult Read(TimeSpan? within) { AskedWithin = within; return new HistoryReadResult([], available); }
    }

    private sealed class MemorySource : IMemoryDiagnosticSource
    {
        public MemoryDiagnosticReply Status { get; set; } = new(new MemoryDiagnosticAnswer { BitLockerOn = false, RecoveryPassword = false, FastStartup = false }, null);
        public List<string> Calls { get; } = [];

        public Task<MemoryDiagnosticReply> RunAsync(IReadOnlyList<string> args, CancellationToken ct)
        {
            Calls.Add(string.Join(' ', args));
            if (args[0] == "schedule")
                Status = new(Status.Answer! with { Scheduled = true, RequestedAtUtc = DateTimeOffset.UtcNow, Mix = AgentMemoryDiagnostic.ParseMix(args[1]) }, null);
            if (args[0] == "cancel")
                Status = new(Status.Answer! with { Scheduled = false, RequestedAtUtc = null, Mix = null }, null);
            return Task.FromResult(Status);
        }
    }

    private static PcInfoCommands Create(IEnumerable<IDiagnosticModule> modules, IHistoryStore? history = null)
    {
        var store = new ResultStore();
        return new PcInfoCommands(new DiagnosticsService(store, modules), history ?? new History(true), new AppServices(), new SessionContext(SessionMode.Local));
    }

    private static JsonElement Parse(string? json) => JsonDocument.Parse(json!).RootElement;

    [Fact]
    public async Task History_read_builds_the_pages_copy_for_the_range_and_refuses_an_unknown_one()
    {
        var history = new History(true);
        var commands = Create([], history);

        var read = await commands.HistoryAsync(new HistoryReadRequest("last7days", "DriveHealth", "Failed"), CancellationToken.None);
        var bad = await commands.HistoryAsync(new HistoryReadRequest("yesterday"), CancellationToken.None);

        Assert.Equal(PcInfoOutcomes.Ok, read.Outcome);
        var copy = Parse(read.Json);
        Assert.Equal("Last7Days", copy.GetProperty("range").GetString());
        Assert.Equal("DriveHealth", copy.GetProperty("testFilter").GetString());
        Assert.Equal("Failed", copy.GetProperty("outcomeFilter").GetString());
        Assert.True(copy.GetProperty("available").GetBoolean());
        Assert.Equal(TimeSpan.FromDays(7), history.AskedWithin);
        Assert.Equal(PcInfoOutcomes.InvalidArgument, bad.Outcome);
    }

    [Fact]
    public async Task The_boot_memory_test_is_scheduled_for_the_next_restart_and_cancelled_again()
    {
        var source = new MemorySource();
        var commands = new SystemCommandRunner(new ScriptedLauncher((file, _) => file == "wevtutil.exe" ? ScriptedLauncher.Ok("") : ScriptedLauncher.Fail()));
        var offline = new OfflineMemoryDiagnostic(source, new WindowsEventLog(commands));
        var module = new MemoryTestModule(new FakeMemoryInfo(16 * MemorySizing.GB), new FakeHelperLauncher(),
            new SequenceSensorProvider(_ => throw new PlatformNotSupportedException(), available: false), new FakeMdsched(), offline: offline);
        var info = Create([module]);

        var state = await info.MemoryStateAsync(new MemoryStateRequest(Refresh: true), CancellationToken.None);
        var bad = await info.MemoryScheduleAsync(new MemoryScheduleRequest("long", "next"), CancellationToken.None);
        var scheduled = await info.MemoryScheduleAsync(new MemoryScheduleRequest("extended", "next"), CancellationToken.None);
        var again = await info.MemoryScheduleAsync(new MemoryScheduleRequest("standard", "next"), CancellationToken.None);
        var cancelled = await info.MemoryCancelAsync(new MemoryCancelRequest(), CancellationToken.None);
        var nothing = await info.MemoryCancelAsync(new MemoryCancelRequest(), CancellationToken.None);

        Assert.Equal(PcInfoOutcomes.Ok, state.Outcome);
        Assert.True(Parse(state.Json).GetProperty("canSchedule").GetBoolean());
        Assert.Equal(PcInfoOutcomes.InvalidArgument, bad.Outcome);
        Assert.Equal(PcInfoOutcomes.Scheduled, scheduled.Outcome);
        Assert.Equal("scheduled", Parse(scheduled.Json).GetProperty("phase").GetString());
        Assert.Contains(source.Calls, c => c.StartsWith("schedule", StringComparison.Ordinal));
        Assert.Equal(PcInfoOutcomes.Busy, again.Outcome);
        Assert.Equal(PcInfoOutcomes.Cancelled, cancelled.Outcome);
        Assert.Equal(PcInfoOutcomes.NotScheduled, nothing.Outcome);
    }

    [Fact]
    public async Task Video_set_changes_the_choices_and_refuses_values_the_page_does_not_offer()
    {
        var video = new VideoPlaybackModule(new VideoPlaybackTests.SimulatedVideo(_ => default!, VideoPlaybackTests.TestClip));
        var info = Create([video]);

        var set = await info.VideoSetAsync(new VideoSetRequest("stress", 6, 2), CancellationToken.None);
        var tooMany = await info.VideoSetAsync(new VideoSetRequest(Streams: 17), CancellationToken.None);
        var badMinutes = await info.VideoSetAsync(new VideoSetRequest(Minutes: 3), CancellationToken.None);
        var apps = await info.VideoSetAsync(new VideoSetRequest("media_apps"), CancellationToken.None);

        Assert.Equal(PcInfoOutcomes.Set, set.Outcome);
        Assert.Equal((6, 2.0), (Parse(set.Json).GetProperty("streams").GetInt32(), Parse(set.Json).GetProperty("minutes").GetDouble()));
        Assert.Equal(PcInfoOutcomes.InvalidArgument, tooMany.Outcome);
        Assert.Equal(PcInfoOutcomes.InvalidArgument, badMinutes.Outcome);
        Assert.Equal("media-apps", Parse(apps.Json).GetProperty("mode").GetString());
        Assert.Equal(6, video.Streams);
    }

    [Fact]
    public async Task Without_the_modules_memory_and_video_are_unavailable_and_about_still_answers()
    {
        var info = Create([]);

        var memory = await info.MemoryStateAsync(new MemoryStateRequest(), CancellationToken.None);
        var video = await info.VideoStateAsync(new VideoStateRequest(), CancellationToken.None);
        var about = await info.AboutAsync(new AboutInfoRequest(), CancellationToken.None);

        Assert.Equal(PcInfoOutcomes.Unavailable, memory.Outcome);
        Assert.Equal(PcInfoOutcomes.Unavailable, video.Outcome);
        Assert.Equal(1, Parse(about.Json).GetProperty("schema").GetInt32());
    }
}
