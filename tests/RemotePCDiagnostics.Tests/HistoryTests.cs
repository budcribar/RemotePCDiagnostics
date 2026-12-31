using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.History;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Logging;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

public sealed class HistoryTests
{
    [Fact]
    public void Expansion_LegacyGenericFieldsAreHidden_AndDetailsAreNotRepeated()
    {
        var entry = E(DateTimeOffset.UtcNow, m: [("Cards", "3 item(s)"), ("Summary", "summary"), ("Status", "Ok"), ("Latency", "26 ms")])
            with { Details = ["Cards: 3 item(s)", "Summary: summary", "Status: Ok", "Latency: 26 ms", "Useful extra detail"] };
        Assert.Equal("Latency", Assert.Single(HistoryPresentation.Measurements(entry)).Name);
        Assert.Equal("Useful extra detail", Assert.Single(HistoryPresentation.Details(entry)));
        var old = entry with { Measurements = entry.Measurements.Take(3).ToList(), Details = entry.Details!.Take(3).ToList() };
        Assert.Empty(HistoryPresentation.Measurements(old));
        Assert.Empty(HistoryPresentation.Details(old));
    }

    [Fact]
    public void AreaResult_RoundTripsCardObservations_WithoutGenericCountsOrDuplicateDetails()
    {
        var payload = new AreaReport([new AreaCard("dns", "DNS lookup", AreaLevel.Ok, "26 ms", "Current: 39 ms", [], [])], "Network healthy", DiagnosticStatus.Ok);
        var result = new DiagnosticResult("Network", DiagnosticStatus.Ok, payload.Summary, DateTimeOffset.UtcNow, payload);
        var entry = HistoryEventParser.Parse(ResultEventLogger.Format(result, null), DateTimeOffset.UtcNow)!;
        var measurement = Assert.Single(HistoryPresentation.Measurements(entry));
        Assert.Equal("DNS lookup", measurement.Name);
        Assert.Contains("26 ms", measurement.Value);
        Assert.Contains("Current: 39 ms", measurement.Value);
        Assert.Empty(HistoryPresentation.Details(entry));
    }

    private static HistoryEntry E(DateTimeOffset t, string module = "CpuStress", string outcome = "OK", double? dur = 60, (string, string)[]? m = null) =>
        new(t, module, module + " test", outcome, "summary", dur, null, (m ?? []).Select(x => new HistoryMeasurement(x.Item1, x.Item2)).ToList(), "PC1", "1.0");

    [Fact]
    public async Task An_undo_is_listed_in_history_but_not_counted_as_a_fix()
    {
        var journal = new Core.Changes.MemoryChangeJournal();
        journal.Add(Core.Changes.ChangeRecord.New(Core.Changes.ChangeKind.NotUndoable, "KB1", null, "Installed KB1", "tech"));
        journal.Add(Core.Changes.ChangeRecord.New(Core.Changes.ChangeKind.TempFiles, "temp", null, "Deleted temp files", "tech"));
        var kept = Core.Changes.ChangeRecord.New(Core.Changes.ChangeKind.Transparency, "", "1", "Transparency off", "tech");
        journal.Add(kept);
        var events = new List<string>();
        var undo = new Core.Changes.UndoService(journal, new SystemCommandRunner(new NoLauncher()), events: (_, t) => events.Add(t));
        await undo.UndoChangeAsync(kept.Id, "Remote user", TestContext.Current.CancellationToken); // no memory system here: it fails and stays
        await undo.UndoAllAsync("Remote user", TestContext.Current.CancellationToken);

        var at = DateTimeOffset.UtcNow;
        var entries = events.Select(t => HistoryEventParser.Parse(t, at)!).ToList();
        Assert.Equal(2, entries.Count);
        Assert.All(entries, e => Assert.True(HistorySummary.IsFixEntry(e)));
        Assert.Equal("Transparency off — Not available.", entries[0].Summary);
        Assert.Empty(entries[0].Details!);
        Assert.Equal(3, entries[1].Details!.Count);
        Assert.Contains(entries[1].Details!, d => d.StartsWith("LEFT AS IS: Installed KB1", StringComparison.Ordinal));

        var good = HistoryEventParser.Parse("Undo selected changes (2)\r\nActor: Kim\r\nResult: 2 of 2 changes undone.\r\n  OK: Fast Startup off — Fast Startup is on again.\r\n  OK: Widgets off — Back.", at)!;
        var impact = HistorySummary.Build([.. entries, good]);
        Assert.Equal((0, 0, 0), (impact.TotalFixesCount, impact.SuccessfulFixesCount, impact.TotalRunsCount));
        Assert.Equal(3, impact.Fixes.Count);
        var listed = impact.Fixes.Single(f => f.Actor == "Kim");
        Assert.Equal((true, true, false, "2 of 2 changes undone."), (listed.Success, listed.Undo, listed.Skipped, listed.Summary));
        var day = Assert.Single(HistorySummary.GroupFixesByDay(impact.Fixes, at.ToLocalTime()));
        Assert.Equal((0, 0, 2), (day.FixCount, day.AppliedCount, day.FailedCount));
        Assert.Empty(HistorySummary.MatchUndoableChanges([listed with { Summary = kept.Label }], [kept]));

        using var doc = System.Text.Json.JsonDocument.Parse(AgentExports.History([], [listed], "All", true));
        var fix = doc.RootElement.GetProperty("fixes")[0];
        Assert.True(fix.GetProperty("undo").GetBoolean());
        Assert.Equal(2, fix.GetProperty("details").GetArrayLength());
        Assert.False(fix.TryGetProperty("skipped", out _));
    }

    private sealed class NoLauncher : Core.Osquery.IProcessLauncher
    {
        public Task<Core.Osquery.ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("nothing should run");
    }

    [Fact]
    public void Every_store_reads_undos()
    {
        Assert.Contains("EventID=1600", EventLogHistoryStore.BuildXPath(null));
        var dir = Path.Combine(Path.GetTempPath(), "rpd-hist-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var store = new FileHistoryStore(dir);
            store.Write(new LogEntry(LogEventIds.Undo, LogLevel.Information, "Undo one change\r\nActor: Kim\r\n  OK: Widgets off — Back."));
            Assert.Equal("Widgets off — Back.", Assert.Single(store.Read(null).Entries).Summary);
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void A_skipped_restore_point_is_neither_applied_nor_failed()
    {
        var rec = new RemediationRecord(DateTime.Now, "Local user", RemediationKind.CreateRestorePoint, "C", true, "Windows skipped creating a new restore point.", Skipped: true);
        var entry = HistoryEventParser.Parse(HistorySummary.FormatRemediationEvent(rec, "PC", "1.0"), DateTimeOffset.Now)!;
        Assert.Equal("Skipped", entry.Outcome);
        var impact = HistorySummary.Build([entry]);
        var fix = Assert.Single(impact.Fixes);
        Assert.Equal((false, true), (fix.Success, fix.Skipped));
        Assert.Equal((0, 0), (impact.TotalFixesCount, impact.SuccessfulFixesCount));
        var day = Assert.Single(HistorySummary.GroupFixesByDay(impact.Fixes, DateTimeOffset.Now));
        Assert.Equal((0, 0), (day.AppliedCount, day.FailedCount));
    }

    [Fact]
    public void A_benchmark_pass_keeps_its_numbers()
    {
        BenchmarkRun Run(BenchmarkPhase phase, double score) => new(phase, DateTimeOffset.UtcNow, new BenchmarkConditions(false, 55, "Balanced"),
            [new(BenchmarkKind.Speedometer, [score]), new(BenchmarkKind.DiskLatency, [0.2, 0.3, 0.4]), new(BenchmarkKind.BootTime, [], Note: "no boot recorded"),
             new(BenchmarkKind.CpuSingle, [50], Unreliable: true)]);
        var (before, after) = (Run(BenchmarkPhase.Before, 10), Run(BenchmarkPhase.After, 14));
        var result = new DiagnosticResult("Benchmark", DiagnosticStatus.Ok, "done", DateTimeOffset.UtcNow, new BenchmarkDiagnosticResults(before, after, after));
        var entry = HistoryEventParser.Parse(ResultEventLogger.Format(result, null, null, new ResultEventContext(_ => "Benchmark", () => "PC", "1.0")), DateTimeOffset.UtcNow)!;
        Assert.Equal(["Speedometer", "DiskLatency", "CpuSingle"], entry.Measurements.Select(m => m.Name));
        Assert.Equal(Benchmarks.Info(BenchmarkKind.DiskLatency).Show(0.3), entry.Measurement("DiskLatency"));
        Assert.EndsWith("(unreliable)", entry.Measurement("CpuSingle"));
        Assert.Contains("Pass: After", entry.Details!);
        Assert.Equal(3, HistoryPresentation.Measurements(entry).Count);
    }

    private const string OldFormat = "Test result: CpuStress\r\nOutcome: OK\r\nSummary: Passed: no errors\r\nDuration: 61.2 s\r\nStress suite: short run\r\nFinished: 2026-10-30T08:10:00.0000000-06:00\r\nDetails:\r\n  Outcome: Passed\r\n  Ran: 60.0 s\r\n  MaxCpuTemperatureC: 81.5\r\n  SensorsAvailable: yes\r\n  Headline: Passed with flying colours";

    [Fact]
    public void Parser_CurrentFormat_RoundTripsFromWriter()
    {
        var r = new DiagnosticResult("CpuStress", DiagnosticStatus.Ok, "Passed", new DateTimeOffset(2026, 10, 30, 8, 0, 0, TimeSpan.FromHours(-6)),
            new { Outcome = RemotePCDiagnostics.Core.Stress.CpuStressOutcome.Passed, MaxCpuTemperatureC = 81.5, Note = "C:\\x" });
        var msg = ResultEventLogger.Format(r, TimeSpan.FromSeconds(60), "extended run", new ResultEventContext(_ => "CPU stress test", () => "PC1 (LENOVO 82R4)", "1.2.3"));
        Assert.Contains("Format: 3", msg);
        Assert.Contains($"Module id: {ModuleIds.CpuStress}", msg);
        var e = HistoryEventParser.Parse(msg, DateTimeOffset.Now)!;
        Assert.Equal("CpuStress", e.Module);
        Assert.Equal(ModuleIds.CpuStress, e.ModuleId);
        Assert.Equal(3, e.Format);
        Assert.Equal("CPU stress test", e.Test);
        Assert.Equal("OK", e.Outcome);
        Assert.Equal("Passed", e.Summary);
        Assert.Equal(60, e.DurationSeconds);
        Assert.Equal("extended run", e.Suite);
        Assert.Equal("PC1 (LENOVO 82R4)", e.Machine);
        Assert.Equal("1.2.3", e.AppVersion);
        Assert.Equal(r.Timestamp.UtcDateTime, e.TimeUtc.UtcDateTime);
        Assert.Equal("82", e.Measurement("MaxCpuTemperatureC")); // written rounded to the whole degree
        Assert.Null(e.Measurement("Note"));
    }

    [Fact]
    public void Parser_OlderFormats_AreNotRead()
    {
        Assert.Null(HistoryEventParser.Parse(OldFormat, DateTimeOffset.Now));
        Assert.Null(HistoryEventParser.Parse("Test result: DiskSpeed\nOutcome: OK\nFormat: 2", DateTimeOffset.Now));
        Assert.Null(HistoryEventParser.Parse("Test result: DiskSpeed\nOutcome: OK\nFormat: 3", DateTimeOffset.Now)); // no Module id
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("garbage")]
    [InlineData("Outcome: OK\nSummary: no module line")]
    [InlineData("Test result: X\nSummary: no outcome")]
    public void Parser_SkipsUnparseable(string? msg) => Assert.Null(HistoryEventParser.Parse(msg, DateTimeOffset.Now));

    [Fact]
    public void Parser_BadFinished_FallsBackToEventTime()
    {
        var t = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var e = HistoryEventParser.Parse($"Test result: X\nModule id: {ModuleIds.CpuStress}\nOutcome: Warning\nFinished: not a date\nDuration: ?? s\nFormat: 3", t)!;
        Assert.Equal(t, e.TimeUtc);
        Assert.Null(e.DurationSeconds);
    }

    [Fact]
    public void XPath_FiltersProviderIdAndRange()
    {
        Assert.Equal("*[System[Provider[@Name='RemotePCDiagnostics'] and (EventID=1100 or EventID=1400 or EventID=1600)]]", EventLogHistoryStore.BuildXPath(null));
        Assert.Equal("*[System[Provider[@Name='RemotePCDiagnostics'] and (EventID=1100 or EventID=1400 or EventID=1600) and TimeCreated[timediff(@SystemTime) <= 86400000]]]", EventLogHistoryStore.BuildXPath(TimeSpan.FromHours(24)));
        var memEvt = HistoryEventParser.Parse("Memory suggestion applied\r\nActor: Remote user\r\nSuggestion: close-chrome\r\nAction: CloseApp\r\nTarget: chrome\r\nFreed memory bytes: 671088640\r\nResult: Success\r\nMessage: Done: Closed Chrome. Freed about 640 MB. Available RAM 4.0 → 4.6 GB.", DateTimeOffset.UtcNow)!;
        Assert.Equal(HistorySummary.MemoryFixModuleId, memEvt.Module);
        Assert.Equal("OK", memEvt.Outcome);
        Assert.Equal((640L * 1024 * 1024).ToString(), memEvt.Measurement("FreedMemoryBytes"));
        Assert.Equal("Remote user", memEvt.Measurement("Actor"));
        // The amount comes from its own line, never from the message text (events logged before that line existed have none).
        var oldEvt = HistoryEventParser.Parse("Memory suggestion applied\r\nAction: CloseApp\r\nResult: Success\r\nMessage: Done: Closed Chrome. Freed about 640 MB.", DateTimeOffset.UtcNow)!;
        Assert.Null(oldEvt.Measurement("FreedMemoryBytes"));
    }

    [Fact]
    public void Store_ParsesNewestFirst_SkipsCorrupt_PassesQuery()
    {
        string? xp = null; int max = 0;
        var logs = new List<string>();
        var store = new EventLogHistoryStore((x, m) => { xp = x; max = m; return [new(DateTimeOffset.Now.AddHours(-2), OldFormat), new(DateTimeOffset.Now, "junk"),
            new(DateTimeOffset.Now, $"Test result: DiskSpeed\nModule id: {ModuleIds.DiskSpeed}\nOutcome: Critical\nFinished: 2026-10-30T15:00:00Z\nFormat: 3"),
            new(DateTimeOffset.Now.AddHours(-1), $"Test result: CpuStress\nModule id: {ModuleIds.CpuStress}\nOutcome: OK\nFinished: 2026-10-30T14:00:00Z\nFormat: 3"),
            new(DateTimeOffset.Now, "Test result: DiskSpeed\nOutcome: OK\nFormat: 2")]; }, new LineLogger(logs.Add));
        var r = store.Read(TimeSpan.FromDays(7));
        Assert.True(r.Available);
        Assert.Equal(new[] { "DiskSpeed", "CpuStress" }, r.Entries.Select(e => e.Module));
        Assert.Contains("timediff", xp);
        Assert.Equal(EventLogHistoryStore.MaxEvents, max);
        Assert.Contains(logs, l => l.Contains("skipped 3")); // junk, OldFormat and the format 2 event
    }

    [Fact]
    public void Store_ReaderThrows_IsUnavailable_NotAnError()
    {
        var logs = new List<string>();
        var r = new EventLogHistoryStore((_, _) => throw new UnauthorizedAccessException("denied"), new LineLogger(logs.Add)).Read(null);
        Assert.False(r.Available);
        Assert.Empty(r.Entries);
        Assert.Contains("denied", r.Problem);
        Assert.Contains(logs, l => l.Contains("read failed"));
        Assert.False(new NullHistoryStore().Read(null).Available);
    }

    [Fact]
    public void Store_ReaderThrowsMidway_KeepsWhatWasRead()
    {
        static IEnumerable<RawHistoryEvent> Src() { yield return new(DateTimeOffset.Now, $"Test result: CpuStress\nModule id: {ModuleIds.CpuStress}\nOutcome: OK\nFormat: 3"); throw new InvalidOperationException("log cleared"); }
        var r = new EventLogHistoryStore((_, _) => Src()).Read(null);
        Assert.Single(r.Entries);
        Assert.True(r.Available);
    }

    [Fact]
    public void Filter_ByTestOutcomeAndRange()
    {
        var now = DateTimeOffset.UtcNow;
        var list = new[] { E(now.AddHours(-1)), E(now.AddDays(-3), "DiskSpeed", "Critical"), E(now.AddDays(-20), outcome: "Warning"), E(now.AddDays(-60)) };
        Assert.Single(HistoryQuery.Filter(list, null, null, HistoryRange.Last24Hours, now));
        Assert.Equal(2, HistoryQuery.Filter(list, null, null, HistoryRange.Last7Days, now).Count());
        Assert.Equal(3, HistoryQuery.Filter(list, null, null, HistoryRange.Last30Days, now).Count());
        Assert.Equal(4, HistoryQuery.Filter(list, "", "", HistoryRange.All, now).Count());
        Assert.Equal(3, HistoryQuery.Filter(list, "cpustress", null, HistoryRange.All, now).Count());
        Assert.Single(HistoryQuery.Filter(list, null, "Critical", HistoryRange.All, now));
    }

    [Fact]
    public void Sort_DefaultNewestFirst_AndColumns()
    {
        var now = DateTimeOffset.UtcNow;
        var a = E(now.AddHours(-2), "B", "OK", 10); var b = E(now.AddHours(-1), "A", "Critical", null); var c = E(now, "C", "Warning", 5);
        var list = new[] { a, b, c };
        Assert.Equal(new[] { c, b, a }, HistoryQuery.Sort(list, HistoryQuery.DefaultSort.Col, HistoryQuery.DefaultSort.Desc));
        Assert.Equal(new[] { b, a, c }, HistoryQuery.Sort(list, HistoryColumn.Test, false));
        Assert.Equal(new[] { b, c, a }, HistoryQuery.Sort(list, HistoryColumn.Result, false));
        Assert.Equal(new[] { c, a, b }, HistoryQuery.Sort(list, HistoryColumn.Duration, false)); // missing duration last
        Assert.Equal((HistoryColumn.Test, false), HistoryQuery.Toggle(HistoryQuery.DefaultSort, HistoryColumn.Test));
        Assert.Equal((HistoryColumn.Time, false), HistoryQuery.Toggle(HistoryQuery.DefaultSort, HistoryColumn.Time));
    }

    [Fact]
    public void Trend_UsesKeyMeasurement_OldestFirst()
    {
        var now = DateTimeOffset.UtcNow;
        var list = new[] { E(now, m: [("MaxCpuTemperatureC", "80")]), E(now.AddHours(-1), m: [("MaxCpuTemperatureC", "75.5")]), E(now.AddHours(-2)), E(now, "Osquery") };
        var t = HistoryQuery.Trend(list, "CpuStress");
        Assert.Equal(new[] { 75.5, 80 }, t.Select(p => p.Value));
        Assert.Empty(HistoryQuery.Trend(list, "Osquery"));
    }

    [Fact]
    public void Csv_QuotesFields()
    {
        var csv = HistoryQuery.ToCsv([E(DateTimeOffset.UtcNow) with { Summary = "a, \"b\"" }]);
        Assert.Contains("\"a, \"\"b\"\"\"", csv);
    }

    private sealed class NamedModule(string name, string display) : IDiagnosticModule
    {
        public string Name => name;
        public Guid Id => TestIds.For(name);
        public string DisplayName => display;
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) => Task.FromResult(ModuleAvailability.Available);
        public Task<DiagnosticResult> RefreshAsync(IProgress<string>? p, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private static readonly IDiagnosticModule[] Mods = [new NamedModule("DriveHealth", "Drive health"), new NamedModule("EventLog", "Windows error log")];

    [Fact]
    public void Names_MapOldModuleIdsToDisplayName_FallbackToId()
    {
        Assert.Equal("Drive health", HistoryNames.DisplayName("DriveHealth", Mods));
        Assert.Equal("Drive health", HistoryNames.DisplayName("drivehealth", Mods));
        Assert.Equal("Mystery", HistoryNames.DisplayName("Mystery", Mods));
        var now = DateTimeOffset.UtcNow;
        var old = HistoryEventParser.Parse(F("drivehealth", "OK"), now)!;
        var fresh = HistoryEventParser.Parse(F("DriveHealth", "OK", "Drive health"), now)!;
        var unknown = HistoryEventParser.Parse(F("Gone", "OK"), now)!;
        var n = HistoryNames.Normalize([old, fresh, unknown], Mods);
        Assert.Equal(new[] { "Drive health", "Drive health", "Gone" }, n.Select(e => e.Test));
    }

    [Fact]
    public void Names_FilterOptions_OnePerModule_IncludesUnknown_AndFilterMatchesOldAndNew()
    {
        var now = DateTimeOffset.UtcNow;
        var entries = HistoryNames.Normalize([
            HistoryEventParser.Parse(F("drivehealth", "OK"), now)!,
            HistoryEventParser.Parse(F("DriveHealth", "OK", "Drive health"), now)!,
            HistoryEventParser.Parse(F("EventLog", "Warning"), now)!,
            HistoryEventParser.Parse(F("Legacy", "OK"), now)!], Mods);
        var opts = HistoryNames.FilterOptions(entries, Mods);
        Assert.Equal(new[] { ("DriveHealth", "Drive health"), ("Legacy", "Legacy"), ("EventLog", "Windows error log") }, opts);
        Assert.Equal(2, HistoryQuery.Filter(entries, "DriveHealth", null, HistoryRange.All, now).Count());
    }

    [Fact]
    public void Parser_KeepsDetailLines_Capped()
    {
        var msg = F("X", "OK") + "\nDetails:\n" + string.Concat(Enumerable.Range(0, 60).Select(i => $"  Line {i}: value {i}\n"));
        var e = HistoryEventParser.Parse(msg, DateTimeOffset.Now)!;
        Assert.Equal(HistoryEventParser.MaxDetailLines, e.Details!.Count);
        Assert.Equal("Line 0: value 0", e.Details[0]);
    }

    /// <summary>A format 3 result for <paramref name="slug"/>.</summary>
    private static string F(string slug, string outcome, string? test = null) =>
        $"Test result: {slug}\nModule id: {TestIds.For(slug)}\n" + (test is null ? "" : $"Test: {test}\n") + $"Outcome: {outcome}\nFormat: 3";

    private sealed class StubServiceBackend : IServiceControlBackend
    {
        public ServiceState State = ServiceState.Running;
        public ServiceState GetState(string n) => State;
        public bool IsDriver(string n) => false;
        public IReadOnlyList<DependentService> GetRunningDependents(string n) => [];
        public void Start(string n) => State = ServiceState.Running;
        public void Stop(string n) => State = ServiceState.Stopped;
        public Task<bool> WaitForStateAsync(string n, ServiceState t, TimeSpan to, CancellationToken ct) => Task.FromResult(true);
    }

    [Theory]
    [InlineData("PhoneSvc", 2)]
    [InlineData("WSL", 30)]
    [InlineData("SysMain", 60)]
    [InlineData("Lenovo", 120)]
    public async Task Summary_DeduplicatesServiceStop_TriggeredFromMemoryOptimization(string service, double stopDurationSeconds)
    {
        var svcActions = new ServiceActionService(new StubServiceBackend(), new SessionContext(SessionMode.Local));
        var info = new ServiceInfo(service, service, "RUNNING", "AUTO_START", "LocalSystem", "");
        await svcActions.ExecuteAsync(info, ServiceAction.Stop);

        // Both event streams stamp completion, so even a long service stop is within the dedup window.
        var now = DateTimeOffset.UtcNow;
        var persistedSvc = new HistoryEntry(now, HistorySummary.ServiceFixModuleId, "Service (Stop)", "OK",
            service + " stopped", stopDurationSeconds, null, [new("Action", "Stop"), new("Actor", "Local user"), new("Service", service)], "PC1", "1.0");
        var persistedMem = new HistoryEntry(now.AddSeconds(2), HistorySummary.MemoryFixModuleId, "Memory optimization", "OK",
            $"Done: {service} stopped until the next restart. No measurable change. Available RAM 4.0 → 4.0 GB (used 75% → 75%).",
            null, null, [new("Actor", "Local user"), new("Kind", "StopService"), new("Target", service)], "PC1", "1.0");

        var summary = HistorySummary.Build([persistedSvc, persistedMem], services: svcActions, now: now);
        Assert.Single(summary.Fixes);
        Assert.Equal(1, summary.TotalFixesCount);
        Assert.Equal(1, summary.SuccessfulFixesCount);
        Assert.Equal(1, summary.MemoryFixesCount);
        Assert.Equal(0, summary.ServicesAdjustedCount);
        Assert.StartsWith($"Done: {service} stopped until the next restart.", summary.Fixes[0].Summary);
    }

    [Fact]
    public async Task Summary_DeduplicatesAcrossMinuteBoundary_AndPreservesDistinctRunsInSameMinute()
    {
        var backend = new StubServiceBackend();
        var svcActions = new ServiceActionService(backend, new SessionContext(SessionMode.Local));
        var info = new ServiceInfo("Spooler", "Print Spooler", "RUNNING", "AUTO_START", "LocalSystem", "");
        await svcActions.ExecuteAsync(info, ServiceAction.Stop);

        var liveUtc = new DateTimeOffset(svcActions.Recent[0].When).ToUniversalTime();
        var crossMinuteUtc = liveUtc.Second >= 30
            ? liveUtc.AddSeconds(60 - liveUtc.Second)
            : liveUtc.AddSeconds(-(liveUtc.Second + 1));
        Assert.NotEqual(liveUtc.UtcDateTime.Minute, crossMinuteUtc.UtcDateTime.Minute);

        var persistedCrossMinute = new HistoryEntry(crossMinuteUtc, HistorySummary.ServiceFixModuleId, "Service (Stop)", "OK",
            "Print Spooler stopped", 1.0, null, [new("Action", "Stop"), new("Actor", "Local user"), new("Service", "Spooler")], "PC1", "1.0");
        var deduped = HistorySummary.Build([persistedCrossMinute], services: svcActions, range: HistoryRange.All);
        Assert.Single(deduped.Fixes);
        Assert.Equal(1, deduped.TotalFixesCount);
        Assert.Equal(1, deduped.ServicesAdjustedCount);

        // A second distinct stop in the same minute must not be dropped when neither (or only the first) is persisted.
        backend.State = ServiceState.Running;
        await svcActions.ExecuteAsync(info, ServiceAction.Stop);
        Assert.Equal(2, svcActions.Recent.Count);

        var bothLive = HistorySummary.Build([], services: svcActions, range: HistoryRange.All);
        Assert.Equal(2, bothLive.Fixes.Count);
        Assert.Equal(2, bothLive.ServicesAdjustedCount);

        var onePersistedOneLive = HistorySummary.Build([persistedCrossMinute], services: svcActions, range: HistoryRange.All);
        Assert.Equal(2, onePersistedOneLive.Fixes.Count);
        Assert.Equal(2, onePersistedOneLive.ServicesAdjustedCount);
    }

    [Fact]
    public void Trend_And_TrendKey_MatchModuleCaseInsensitively()
    {
        var now = DateTimeOffset.UtcNow;
        var list = new[]
        {
            E(now.AddHours(-1), "cpustress", m: [("MaxCpuTemperatureC", "72.5")]),
            E(now, "CPUSTRESS", m: [("MaxCpuTemperatureC", "79")]),
        };
        Assert.NotNull(HistoryQuery.TrendKey("cpustress"));
        Assert.NotNull(HistoryQuery.TrendKey("gpustress"));
        Assert.Null(HistoryQuery.TrendKey(ModuleSlugs.MemoryTest));
        Assert.Null(HistoryQuery.TrendKey(ModuleSlugs.DiskSpeed));
        Assert.Null(HistoryQuery.TrendKey(ModuleSlugs.NetworkTest));
        Assert.Equal(new[] { 72.5, 79.0 }, HistoryQuery.Trend(list, "cpustress").Select(p => p.Value));
        Assert.Equal(new[] { 72.5, 79.0 }, HistoryQuery.Trend(list, "CpuStress").Select(p => p.Value));
    }

    [Fact]
    public void MatchUndoableChanges_PairsReversibleChangesAndSkipsPermanentOrFailed()
    {
        var t = new DateTimeOffset(2026, 11, 24, 18, 0, 0, TimeSpan.Zero);
        var fastStartupFix = new FixHistoryItem(t.AddSeconds(2), "Fast Startup", "Remote user", true, "Done: Fast Startup turned off.", null);
        var failedProxyFix = new FixHistoryItem(t.AddSeconds(3), "System proxy", "Remote user", false, "System proxy turned off", null);
        var tempCleanFix = new FixHistoryItem(t.AddSeconds(4), "Disk cleanup", "Remote user", true, "Temporary files cleaned (12 MB)", "+12 MB disk");
        var unrelatedFix = new FixHistoryItem(t.AddSeconds(5), "Device reset", "Remote user", true, "Restarted Unknown USB Device", null);
        var dnsFix = new FixHistoryItem(t.AddSeconds(6), "DNS", "Remote user", true, "Public DNS set on Wi-Fi", null);

        var fastStartupChange = new Core.Changes.ChangeRecord(Guid.NewGuid(), t, Core.Changes.ChangeKind.FastStartup, "", "1", "Fast Startup turned off", "Remote user", NeedsRestart: true);
        var proxyChange = new Core.Changes.ChangeRecord(Guid.NewGuid(), t.AddSeconds(3), Core.Changes.ChangeKind.SystemProxy, "", "1", "System proxy turned off", "Remote user");
        var tempChange = new Core.Changes.ChangeRecord(Guid.NewGuid(), t.AddSeconds(4), Core.Changes.ChangeKind.TempFiles, "abc", "5:12582912", "Temporary files cleaned (12 MB)", "Remote user");
        var dnsChange = new Core.Changes.ChangeRecord(Guid.NewGuid(), t.AddSeconds(5), Core.Changes.ChangeKind.AdapterDns, "Wi-Fi", "", "Public DNS set on Wi-Fi", "Remote user");

        var matched = HistorySummary.MatchUndoableChanges(
            [fastStartupFix, failedProxyFix, tempCleanFix, unrelatedFix, dnsFix],
            [fastStartupChange, proxyChange, tempChange, dnsChange]);

        Assert.Equal(2, matched.Count);
        Assert.Equal(fastStartupChange.Id, matched[fastStartupFix].Id);
        Assert.Equal(dnsChange.Id, matched[dnsFix].Id);
        Assert.False(matched.ContainsKey(failedProxyFix));
        Assert.False(matched.ContainsKey(tempCleanFix));
        Assert.False(matched.ContainsKey(unrelatedFix));
    }

    [Fact]
    public void FileHistoryStore_PersistsResultsFixesAndMergesAgentStateFolder()
    {
        var root = Directory.CreateTempSubdirectory("rpcd-file-history-").FullName;
        try
        {
            var userState = Path.Combine(root, "user-state");
            var agentState = Path.Combine(root, "agent-state");
            var missingState = Path.Combine(root, "missing-state");
            var clock = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);

            // Empty folder is still Available=true (so Linux History shows "No results yet", not "Windows Event Log isn't available").
            var store = new FileHistoryStore(userState, [agentState, missingState], () => clock);
            var empty = store.Read(null);
            Assert.True(empty.Available);
            Assert.Empty(empty.Entries);

            // Write a diagnostic test result via ResultEventLogger and a remediation fix event.
            var results = new ResultStore();
            var ctx = new ResultEventContext(n => n, () => "linux-laptop", "1.4.0", TestIds.For);
            _ = new ResultEventLogger(results, store, context: ctx);
            results.Set(new DiagnosticResult("DriveHealth", DiagnosticStatus.Ok, "All drives healthy", clock));

            clock = clock.AddHours(1);
            var fixRec = new RemediationRecord(clock.UtcDateTime, "Remote user", RemediationKind.CleanTempFiles, "temp", true, "Cleaned 42 MB", FreedDiskBytes: 42_000_000, RemovedFiles: 12);
            store.Write(new LogEntry(LogEventIds.TestResult, LogLevel.Information, HistorySummary.FormatRemediationEvent(fixRec, "linux-laptop", "1.4.0")));

            // Write an older scheduled metrics run into the Agent's state folder.
            var agentClock = clock.AddDays(-3);
            var agentStore = new FileHistoryStore(agentState, now: () => agentClock);
            agentStore.Write(new LogEntry(LogEventIds.TestResult, LogLevel.Information, F("CpuStress", "OK", "CPU stress")));

            // Simulate app restart with a fresh FileHistoryStore instance reading both folders.
            var reloaded = new FileHistoryStore(userState, [agentState, missingState], () => clock);
            var all = reloaded.Read(null);
            Assert.True(all.Available);
            Assert.Equal(3, all.Entries.Count);
            // Newest first: remediation fix -> DriveHealth -> Agent CpuStress.
            Assert.True(HistorySummary.IsFixEntry(all.Entries[0]));
            Assert.Equal("DriveHealth", all.Entries[1].Module);
            Assert.Equal("CpuStress", all.Entries[2].Module);

            // Time-range filtering excludes the 3-day-old Agent entry when within=24h.
            var lastDay = reloaded.Read(TimeSpan.FromHours(24));
            Assert.True(lastDay.Available);
            Assert.Equal(2, lastDay.Entries.Count);
            Assert.DoesNotContain(lastDay.Entries, e => e.Module == "CpuStress");
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    [Fact]
    public void CollapseSecurityAuditRechecks_MergesBurstIntoLatest_AndKeepsSeparateRuns()
    {
        var t0 = new DateTimeOffset(2026, 12, 10, 16, 9, 0, TimeSpan.Zero);
        var entries = new[]
        {
            // Newest-first burst of 4 runs from applying 3 fixes in the same minute.
            E(t0.AddSeconds(45), ModuleSlugs.SecurityAudit, "Critical", 0) with
            {
                Summary = "1 high-risk · 1 failed, 1 warning, 18 passed",
                Measurements = [new("Failed", "1"), new("Warnings", "1"), new("Passed", "18"), new("NotChecked", "0")],
                Details = ["Failed=1 Warnings=1 Passed=18 NotChecked=0", "Failed: LNX-1004 System disk encryption (LUKS)", "Warning: LNX-1005 UEFI Secure Boot"],
            },
            E(t0.AddSeconds(30), ModuleSlugs.SecurityAudit, "Critical", 0) with { Summary = "1 high-risk · 1 failed, 2 warnings, 17 passed" },
            E(t0.AddSeconds(15), ModuleSlugs.SecurityAudit, "Critical", 0) with { Summary = "1 high-risk · 2 failed, 2 warnings, 16 passed" },
            E(t0, ModuleSlugs.SecurityAudit, "Critical", 0) with { Summary = "2 high-risk · 5 failed, 2 warnings, 13 passed" },
            // Non-audit entry is untouched.
            E(t0.AddMinutes(-2), ModuleSlugs.DriveHealth, "OK", 1),
            // An earlier audit run >10 min ago stays separate.
            E(t0.AddMinutes(-30), ModuleSlugs.SecurityAudit, "Critical", 0) with { Summary = "2 high-risk · 5 failed, 2 warnings, 13 passed" },
        };

        var collapsed = HistoryQuery.CollapseSecurityAuditRechecks(entries);
        Assert.Equal(3, collapsed.Count);
        Assert.Equal(ModuleSlugs.SecurityAudit, collapsed[0].Module);
        Assert.Equal("1 high-risk · 1 failed, 1 warning, 18 passed", collapsed[0].Summary);
        Assert.Equal(ModuleSlugs.DriveHealth, collapsed[1].Module);
        Assert.Equal(ModuleSlugs.SecurityAudit, collapsed[2].Module);

        // Details hide the repeated Failed=1 Warnings=1 ... line and keep the initial-audit note + failed items.
        var details = HistoryPresentation.Details(collapsed[0]);
        Assert.DoesNotContain(details, d => d.StartsWith("Failed=1 "));
        Assert.Contains(details, d => d.Contains("Initial audit") && d.Contains("5 failed") && d.Contains("re-checked 3 times"));
        Assert.Contains("Failed: LNX-1004 System disk encryption (LUKS)", details);
        Assert.Contains("Warning: LNX-1005 UEFI Secure Boot", details);

        // Inline preview names the failed and warning items without internal IDs.
        Assert.Equal("Failed: System disk encryption (LUKS) · Warning: UEFI Secure Boot", HistoryPresentation.FailedPreview(collapsed[0]));
    }

    [Fact]
    public void FriendlyKind_AndPersistedRemediation_LabelLinuxAndSecurityFixesClearly()
    {
        Assert.Equal("Security setting", HistorySummary.FriendlyKind(RemediationKind.ApplyLinuxSysctl));
        Assert.Equal("Security setting", HistorySummary.FriendlyKind(RemediationKind.ApplySecuritySetting));
        Assert.Equal("Firewall", HistorySummary.FriendlyKind(RemediationKind.EnableLinuxFirewall));
        Assert.Equal("Driver updates", HistorySummary.FriendlyKind(RemediationKind.InstallLinuxDrivers));

        var now = DateTimeOffset.UtcNow;
        var legacyEntry = new HistoryEntry(now, HistorySummary.RemediationModuleId, "Automated fix", "OK",
            "Turned on the firewall.", null, null,
            [new("Kind", nameof(RemediationKind.EnableLinuxFirewall)), new("Actor", "Bud Cribar")], "PC1", "1.4.0");
        var summary = HistorySummary.Build([legacyEntry], now: now);
        Assert.Equal("Firewall", Assert.Single(summary.Fixes).Category);
    }
}
