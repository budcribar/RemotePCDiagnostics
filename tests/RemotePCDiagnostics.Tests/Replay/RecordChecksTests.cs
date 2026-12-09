using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Recording;

namespace RemotePCDiagnostics.Tests.Replay;

/// <summary>"Record the checks": the runtime recorder, answers tagged with the check that asked, and the recording uploaded with the results.</summary>
public sealed class RecordChecksTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "rpcd-record-checks-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (DirectoryNotFoundException) { }
    }

    private static WmiRow Row(string name, string value) => new(new Dictionary<string, JsonElement> { [name] = JsonSerializer.SerializeToElement(value) });

    /// <summary>A PC whose every answer is different from the last (a counter), like a reading that changes with the hardware's state.</summary>
    private sealed class ChangingPc : IWmiSource
    {
        private int _n;
        public Task<WmiQueryResult> QueryAsync(string ns, string wql, CancellationToken ct = default) =>
            Task.FromResult(new WmiQueryResult(ns, wql, [Row("Value", Interlocked.Increment(ref _n).ToString())]));
    }

    private const string Q1 = "SELECT Value FROM Reading_One";
    private const string Q2 = "SELECT Value FROM Reading_Two";

    private static async Task<string> Read(IWmiSource wmi, string q) => (await wmi.QueryAsync(@"root\cimv2", q)).Rows![0].Str("Value");

    /// <summary>
    /// Two checks that ask the same questions. Live, Alpha waits between its two Q1 reads until Beta has read Q1, so their answers interleave;
    /// replayed, nothing waits, so the order of asking differs from the recording's.
    /// </summary>
    private static (FakeModule Alpha, FakeModule Beta) Checks(IWmiSource wmi, bool interleave)
    {
        var alphaFirstRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var betaRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!interleave)
        {
            alphaFirstRead.SetResult();
            betaRead.SetResult();
        }
        var alpha = new FakeModule("Alpha", async ct =>
        {
            var a = await Read(wmi, Q1);
            alphaFirstRead.TrySetResult();
            await betaRead.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
            var b = await Read(wmi, Q1);
            var c = await Read(wmi, Q2);
            return new DiagnosticResult("Alpha", DiagnosticStatus.Ok, $"{a} {b} {c}", DateTimeOffset.Now);
        });
        var beta = new FakeModule("Beta", async ct =>
        {
            await alphaFirstRead.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
            var a = await Read(wmi, Q1);
            betaRead.TrySetResult();
            var b = await Read(wmi, Q2);
            return new DiagnosticResult("Beta", DiagnosticStatus.Warning, $"{a} {b}", DateTimeOffset.Now);
        });
        return (alpha, beta);
    }

    private sealed class Upload(Func<int, HttpResponseMessage> answer) : HttpMessageHandler
    {
        public int Calls;
        public byte[]? Zip;
        public string? Name;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var n = Interlocked.Increment(ref Calls);
            Zip = await request.Content!.ReadAsByteArrayAsync(ct);
            Name = request.Headers.TryGetValues("X-Recording-Name", out var v) ? v.Single() : null;
            Assert.Equal("application/zip", request.Content.Headers.ContentType?.MediaType);
            return answer(n);
        }
    }

    private static HttpResponseMessage Ok(string id) =>
        new(HttpStatusCode.OK) { Content = new StringContent($$"""{"recordingId":"{{id}}"}""", Encoding.UTF8, "application/json") };

    private (RecordChecksRun Run, ChecksRecording Recording, ResultStore Store) Live(Upload upload, bool interleave = true)
    {
        var recorder = new CallRecorder(enabled: false);
        var recording = new ChecksRecording(recorder, "1.0.0");
        var wmi = new RecordingWmiSource(new ChangingPc(), recorder);
        var (alpha, beta) = Checks(wmi, interleave);
        var store = new ResultStore();
        var screen = new ChecksScreenState(new DiagnosticsService(store, [alpha, beta]), store);
        var run = new RecordChecksRun(recording, screen, store, () => new HttpClient(upload), Path.Combine(_root, "temp"), (_, _) => Task.CompletedTask);
        return (run, recording, store);
    }

    private string Unzip(byte[] zip)
    {
        var folder = Path.Combine(_root, "uploaded");
        using var archive = new ZipArchive(new MemoryStream(zip));
        archive.ExtractToDirectory(folder);
        return folder;
    }

    [Fact]
    public async Task Run_all_replayed_from_the_uploaded_recording_shows_what_the_live_run_showed()
    {
        var upload = new Upload(_ => Ok("rec-1"));
        var (run, recording, store) = Live(upload);
        Assert.True(run.TryStart("https://admin.example/recordings/upload/one-time", out var task), run.Message);
        await task;
        Assert.Equal(RecordChecksState.Uploaded, run.State);
        Assert.Equal("rec-1", run.RecordingId);
        Assert.Equal(1, run.Seq);
        Assert.False(recording.IsRecording);
        Assert.Empty(recording.Calls.Snapshot());
        Assert.False(Directory.Exists(Path.Combine(_root, "temp")) && Directory.EnumerateFileSystemEntries(Path.Combine(_root, "temp")).Any());

        var folder = Unzip(upload.Zip!);
        Assert.Equal(["Alpha", "Beta"], RecordedResults.Checks(folder));
        Assert.True(File.Exists(Path.Combine(folder, RecordingFolder.ScrubReportFile)));
        var saved = MachineRecording.Load(folder);
        Assert.All(saved.Calls, c => Assert.Contains(c.Check, new[] { "Alpha", "Beta" }));
        // Live, the answers interleaved: Alpha's second Q1 came after Beta's.
        var alphaLive = store.Get("Alpha").Message.Split(' ').Select(int.Parse).ToArray();
        Assert.True(alphaLive[1] > alphaLive[0] + 1, store.Get("Alpha").Message);

        // Replayed: nothing waits, so the checks ask in another order, yet each gets the answers it got live.
        var replay = new RecordingReplay(saved);
        var (alpha, beta) = Checks(replay.Wmi, interleave: false);
        var replayStore = new ResultStore();
        await new ChecksScreenState(new DiagnosticsService(replayStore, [alpha, beta]), replayStore).RunAllChecksAsync();
        Assert.Empty(replay.ChecksNewerThanRecording);
        foreach (var check in RecordedResults.Checks(folder))
            Assert.Equal(RecordedResults.Load(folder, check), RecordedResults.AsSaved(replayStore.Get(check)));
    }

    [Fact]
    public async Task A_failed_upload_is_retried_and_a_refused_link_is_not()
    {
        var flaky = new Upload(n => n < 3 ? new HttpResponseMessage(HttpStatusCode.BadGateway) : Ok("rec-2"));
        var (run, _, _) = Live(flaky, interleave: false);
        Assert.True(run.TryStart("https://admin.example/u/1", out var task));
        await task;
        Assert.Equal(RecordChecksState.Uploaded, run.State);
        Assert.Equal(3, flaky.Calls);

        var refused = new Upload(_ => new HttpResponseMessage(HttpStatusCode.Gone));
        var (run2, recording2, _) = Live(refused, interleave: false);
        Assert.True(run2.TryStart("https://admin.example/u/2", out var task2));
        await task2;
        Assert.Equal(RecordChecksState.Failed, run2.State);
        Assert.Equal(1, refused.Calls);
        Assert.False(recording2.IsRecording);

        var down = new Upload(_ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        var (run3, _, _) = Live(down, interleave: false);
        Assert.True(run3.TryStart("https://admin.example/u/3", out var task3));
        await task3;
        Assert.Equal(RecordChecksState.Failed, run3.State);
        Assert.Equal(1 + RecordChecksRun.RetryDelays.Count, down.Calls);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not a link")]
    [InlineData("http://admin.example/u/1")]
    [InlineData("https://user:secret@admin.example/u/1")]
    [InlineData("file:///c:/temp/x")]
    public void Only_an_https_link_is_taken(string? link)
    {
        var upload = new Upload(_ => Ok("x"));
        var (run, recording, _) = Live(upload);
        Assert.False(run.TryStart(link, out _));
        Assert.Equal(RecordChecksState.Failed, run.State);
        Assert.False(recording.IsRecording);
        Assert.Equal(0, upload.Calls);
    }

    [Fact]
    public void Loopback_http_is_taken_for_tests()
    {
        Assert.True(RecordChecksRun.IsUploadLink("http://127.0.0.1:5000/u/1"));
        Assert.True(RecordChecksRun.IsUploadLink("https://admin.example/u/1"));
    }

    [Fact]
    public void Nothing_is_recorded_where_the_app_has_no_recorder()
    {
        var store = new ResultStore();
        var run = new RecordChecksRun(null, new ChecksScreenState(new DiagnosticsService(store, []), store), store);
        Assert.NotNull(run.CannotStart());
        Assert.False(run.TryStart("https://admin.example/u/1", out _));
    }

    [Fact]
    public async Task Answers_are_tagged_with_the_check_that_asked_and_kept_only_while_on()
    {
        var recorder = new CallRecorder(enabled: false);
        var wmi = new RecordingWmiSource(new ChangingPc(), recorder);
        await Read(wmi, Q1);
        Assert.Empty(recorder.Snapshot());
        recorder.Enabled = true;
        using (RecordedCheck.Begin("Alpha"))
        {
            await Read(wmi, Q1);
            using (RecordedCheck.Begin("Inner")) await Read(wmi, Q2);
            await Read(wmi, Q2);
        }
        await Read(wmi, Q1);
        Assert.Equal(["Alpha", "Inner", "Alpha", null], recorder.Snapshot().Select(c => c.Check));
        Assert.Null(RecordedCheck.Current);
    }

    [Fact]
    public async Task Replay_gives_each_check_its_own_answers_in_order_then_the_last_again()
    {
        RecordedCall Call(string? check, string value) =>
            RecordedCall.FromWmi(new WmiQueryResult(@"root\cimv2", Q1, [Row("Value", value)])) with { Check = check };
        var replay = new RecordingReplay([Call("Alpha", "1"), Call("Beta", "2"), Call("Alpha", "3"), Call(null, "4")]);
        using (RecordedCheck.Begin("Beta")) Assert.Equal("2", await Read(replay.Wmi, Q1));
        using (RecordedCheck.Begin("Alpha"))
        {
            Assert.Equal("1", await Read(replay.Wmi, Q1));
            Assert.Equal("3", await Read(replay.Wmi, Q1));
            Assert.Equal("3", await Read(replay.Wmi, Q1));
        }
        using (RecordedCheck.Begin("Beta")) Assert.Equal("2", await Read(replay.Wmi, Q1));
        // A check the recording didn't tag (an older recording, or outside a check) gets the answers in recorded order.
        using (RecordedCheck.Begin("Gamma")) Assert.Equal("1", await Read(replay.Wmi, Q1));
        Assert.Equal("2", await Read(replay.Wmi, Q1));
        Assert.Empty(replay.ChecksNewerThanRecording); // Gamma wasn't recorded at all: nothing to say about it
        // Beta now asks something it didn't ask when recorded: it changed since, so the PC should be recorded again.
        using (RecordedCheck.Begin("Beta")) await replay.Wmi.QueryAsync(@"root\cimv2", Q2);
        Assert.Equal(["Beta"], replay.ChecksNewerThanRecording);
    }

    [Fact]
    public void A_result_gets_the_answers_placeholders_and_keeps_its_own_fields()
    {
        var scrubber = new RecordingScrubber("DESKTOP-ABC", ["alice"]);
        var answer = scrubber.Scrub(new RecordedCall
        {
            Kind = RecordedCall.WmiKind, Namespace = @"root\cimv2", Query = "SELECT SerialNumber FROM Win32_BIOS",
            Rows = [new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase) { ["SerialNumber"] = JsonSerializer.SerializeToElement("8CG4211MWC") }],
        });
        var serial = answer.Rows![0]["SerialNumber"].GetString()!;
        Assert.StartsWith("<serial:", serial);

        var result = scrubber.Result("""{"report":{"cards":[{"id":"running","hardwareSerial":"8CG4211MWC","rows":[["Serial","Serial 8CG4211MWC (BIOS)"]],"meta":"DESKTOP-ABC"}]}}""");
        Assert.DoesNotContain("8CG4211MWC", result);
        var card = System.Text.Json.Nodes.JsonNode.Parse(result)!["report"]!["cards"]![0]!;
        Assert.Equal(serial, (string?)card["hardwareSerial"]);
        Assert.Equal($"Serial {serial} (BIOS)", (string?)card["rows"]![0]![1]);
        Assert.Equal("running", (string?)card["id"]); // a card's id is not a disk's UniqueId
        Assert.DoesNotContain("DESKTOP-ABC", result);
        Assert.Equal(result, new RecordingScrubber("OTHER-PC", ["bob"]).Result(result));
    }

    [Fact]
    public async Task An_admin_tool_the_Agent_runs_is_recorded_and_replays()
    {
        var calls = new CallRecorder();
        var bridge = new AgentBridge();
        var runner = new Core.Areas.SystemCommandRunner(new RecordingProcessLauncher(new NoLauncher(), calls), elevatedBridge: bridge, isProcessElevated: () => false,
            scripted: false);
        var live = await runner.RunAsync(Core.Areas.DeviceWake.PowerCfg, ["/requests"], CancellationToken.None);
        Assert.Equal("from the agent", live!.StdOut);
        var recorded = Assert.Single(calls.Snapshot());
        Assert.Equal(RecordedCall.ProcessKind, recorded.Kind);

        // Replay has no Agent: the same question is answered from the recording.
        var replay = new RecordingReplay(calls.Snapshot());
        var again = await new Core.Areas.SystemCommandRunner(replay.Launcher, isProcessElevated: () => false).RunAsync(Core.Areas.DeviceWake.PowerCfg, ["/requests"], CancellationToken.None);
        Assert.Equal("from the agent", again!.StdOut);
    }

    private sealed class NoLauncher : Core.Osquery.IProcessLauncher
    {
        public Task<Core.Osquery.ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("An admin tool must go to the Agent.");
    }

    private sealed class AgentBridge : Core.Session.IElevatedCommandBridge
    {
        public bool IsConnected => true;
        public Task<Core.Osquery.ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null) =>
            Task.FromResult<Core.Osquery.ProcessResult?>(new Core.Osquery.ProcessResult(0, "from the agent", ""));
        public Task<Core.Sensors.SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) => Task.FromResult<Core.Sensors.SensorSnapshot?>(null);
        public Task<IReadOnlyList<Core.Areas.DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Core.Areas.DriveHealth>?>(null);
    }

    [Fact]
    public void A_hardware_address_in_text_gets_the_same_placeholder_as_the_field()
    {
        var scrubber = new RecordingScrubber("DESKTOP-ABC", ["alice"]);
        var wmi = scrubber.Scrub(new RecordedCall
        {
            Kind = RecordedCall.WmiKind, Namespace = @"root\cimv2", Query = "SELECT MACAddress FROM Win32_NetworkAdapter",
            Rows = [new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase) { ["MACAddress"] = JsonSerializer.SerializeToElement("58:CD:C9:7F:9B:13") }],
        });
        var netsh = scrubber.Text("    Physical address       : 58:cd:c9:7f:9b:13\n    BSSID                  : 00:00:00:00:00:00\n    Interface 2001:db8:0:1:2:3:4:5");
        Assert.DoesNotContain("58:cd:c9", netsh);
        Assert.Contains(wmi.Rows![0]["MACAddress"].GetString()!, netsh);
        Assert.Contains("00:00:00:00:00:00", netsh); // a blank address names no one
        Assert.Contains("2001:db8:0:1:2:3:4:5", netsh); // not a MAC
    }

    [Fact]
    public async Task The_battery_report_file_is_recorded_under_its_fixed_name()
    {
        var calls = new CallRecorder();
        var runner = new Core.Areas.SystemCommandRunner(new RecordingProcessLauncher(new BatteryReportWriter(), calls), isProcessElevated: () => false, scripted: false);
        var xml = await new Core.Areas.PowerCfgBatteryReport(runner).ReadXmlAsync(CancellationToken.None);
        Assert.Equal("<BatteryReport/>", xml);
        Assert.Contains(calls.Snapshot(), c => c.Kind == RecordedCall.FileKind && c.File == Core.Areas.PowerCfgBatteryReport.RecordingName && c.StdOut == xml);
    }

    /// <summary>Writes the report where powercfg's /output argument says, as powercfg does.</summary>
    private sealed class BatteryReportWriter : Core.Osquery.IProcessLauncher
    {
        public async Task<Core.Osquery.ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken)
        {
            var output = arguments[arguments.ToList().IndexOf("/output") + 1];
            await File.WriteAllTextAsync(output, "<BatteryReport/>", cancellationToken);
            return new Core.Osquery.ProcessResult(0, "", "");
        }
    }

    [Fact]
    public void Scrubbing_again_keeps_placeholders()
    {
        var scrubber = new RecordingScrubber("DESKTOP-ABC", ["alice"]);
        var once = scrubber.Document("""{"path":"C:\\Users\\alice\\x","pc":"DESKTOP-ABC"}""");
        Assert.DoesNotContain("alice", once);
        Assert.DoesNotContain("DESKTOP-ABC", once);
        Assert.Equal(once, new RecordingScrubber("OTHER-PC", ["bob"]).Document(once));
    }
}
