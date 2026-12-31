using RemotePCDiagnostics.Commands;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Legacy;
using RemotePCDiagnostics.UI;
using Xunit;

namespace RemotePCDiagnostics.Tests;

/// <summary>Readings from real passes that couldn't be right, and the test list chosen for one pass.</summary>
[Collection("CpuScore")]
public class BenchmarkUnreliableResultTests
{
    private static BenchmarkMeasurement M(BenchmarkKind kind, params double[] samples) => new(kind, samples);

    private static BenchmarkRun Run(BenchmarkPhase phase, params BenchmarkMeasurement[] measurements) =>
        new(phase, DateTimeOffset.UtcNow, new(false, 45, "Balanced"), measurements);

    [Theory]
    [InlineData(146.7, 15145, 16, true)]  // a Ryzen 7 5700U that scored 2,130 an hour earlier
    [InlineData(42, 1501, 12, true)]      // a Core i5-1245U that scored 1,417 ten minutes earlier
    [InlineData(2130, 15310, 16, false)]
    [InlineData(1417, 5311, 12, false)]
    public void One_core_score_is_checked_against_all_cores(double single, double multi, int processors, bool implausible) =>
        Assert.Equal(implausible, BenchmarkRunner.IsSingleCoreImplausible(single, multi, processors));

    [Fact]
    public void Processor_test_really_does_its_arithmetic()
    {
        // Each step waits for the one before it and takes at least 6 clock cycles, so even a 7 GHz core stays below 600 points.
        // An optimized build that drops the arithmetic scores well over 1,000 on ordinary processors.
        Assert.InRange(BenchmarkRunner.CpuScore(1, TimeSpan.FromMilliseconds(300)), 0.01, 600);
    }

    [Fact]
    public void Upload_marks_which_processor_test_was_used()
    {
        var run = Run(BenchmarkPhase.Before, M(BenchmarkKind.CpuSingle, 154) with { TestVersion = BenchmarkRunner.CpuTestVersion }, M(BenchmarkKind.DiskLatency, .1));
        Assert.Equal([$"test-v{BenchmarkRunner.CpuTestVersion}", null], BenchmarkUpload.Build(run, "id", "pc", new())!.Results.Select(r => r.Comparable));
    }

    [Fact]
    public void Impossible_processor_reading_is_not_called_slower()
    {
        var cmp = BenchmarkComparison.Build(
            Run(BenchmarkPhase.Before, M(BenchmarkKind.CpuSingle, 2130, 2131, 2140), M(BenchmarkKind.DiskLatency, .105, .106, .107), M(BenchmarkKind.ProgramStart, 220, 221, 222), M(BenchmarkKind.BootTime, 60, 60, 60)),
            Run(BenchmarkPhase.After, M(BenchmarkKind.CpuSingle, 130, 146, 170), M(BenchmarkKind.DiskLatency, .105, .106, .107), M(BenchmarkKind.ProgramStart, 220, 221, 222), M(BenchmarkKind.BootTime, 60, 60, 60)));
        Assert.Equal(BenchmarkVerdict.NotMeasured, cmp.Deltas.Single(d => d.Info.Kind == BenchmarkKind.CpuSingle).Verdict);
        Assert.Equal(0, cmp.OverallPercent!.Value, 3); // 1 of 6.5 weight: the rest still gives an overall number
        Assert.Contains(cmp.Warnings, w => w.Contains(Benchmarks.Info(BenchmarkKind.CpuSingle).Title));
    }

    [Fact]
    public void Real_big_change_counts_when_the_power_settings_changed()
    {
        var before = Run(BenchmarkPhase.Before, M(BenchmarkKind.CpuSingle, 400, 401, 402)) with { Conditions = new(false, 45, "Balanced", AcMaxProcessorStatePercent: 20) };
        var after = Run(BenchmarkPhase.After, M(BenchmarkKind.CpuSingle, 2000, 2001, 2002)) with { Conditions = new(false, 45, "Balanced", AcMaxProcessorStatePercent: 100) };
        Assert.Equal(BenchmarkVerdict.Better, BenchmarkComparison.Build(before, after).Deltas.Single().Verdict);
    }

    [Fact]
    public void No_overall_number_when_too_much_of_it_is_unreliable()
    {
        var cmp = BenchmarkComparison.Build(
            Run(BenchmarkPhase.Before, M(BenchmarkKind.CpuMulti, 7000, 7026, 7100), M(BenchmarkKind.ProgramStart, 448, 449, 450)),
            Run(BenchmarkPhase.After, M(BenchmarkKind.CpuMulti, 3000, 5311, 6800), M(BenchmarkKind.ProgramStart, 684, 685, 686)));
        Assert.Null(cmp.OverallPercent);
        Assert.True(cmp.OverallUnreliable);
        Assert.NotEqual(BenchmarkComparison.TextFor(null), cmp.OverallText);
        Assert.Equal(BenchmarkVerdict.Worse, cmp.Deltas.Single(d => d.Info.Kind == BenchmarkKind.ProgramStart).Verdict);
    }

    /// <summary>Two after passes ten minutes apart on one untouched PC both said "about 19% slower", from different tests.</summary>
    [Theory]
    [InlineData(669, 15.0, 1417, 5311, .71, .164, .68, 8.11)]
    [InlineData(669, 18.8, 42, 1501, 1.9, .107, .1, 14.9)]
    public void Untouched_PC_is_not_called_slower(double program, double idle, double single, double multi, double multiSpread, double disk, double diskSpread, double speedometer)
    {
        static BenchmarkMeasurement Spread(BenchmarkKind kind, double median, double spread) => M(kind, median * (1 - Math.Min(spread, .5)), median, median * (1 + spread - Math.Min(spread, .5)));
        var cmp = BenchmarkComparison.Build(
            Run(BenchmarkPhase.Before, M(BenchmarkKind.ProgramStart, 448), M(BenchmarkKind.IdleCpu, 10.4), M(BenchmarkKind.Paging, 1), M(BenchmarkKind.MemoryUsedMb, 9289), M(BenchmarkKind.CpuSingle, 1519), M(BenchmarkKind.CpuMulti, 7026),
                M(BenchmarkKind.DiskLatency, .101), M(BenchmarkKind.DnsLookup, 20), M(BenchmarkKind.Speedometer, 15.09), M(BenchmarkKind.DeveloperCSharp, 8.6)),
            Run(BenchmarkPhase.After, M(BenchmarkKind.ProgramStart, program), M(BenchmarkKind.IdleCpu, idle), M(BenchmarkKind.Paging, 1), M(BenchmarkKind.MemoryUsedMb, 9542), M(BenchmarkKind.CpuSingle, single), Spread(BenchmarkKind.CpuMulti, multi, multiSpread),
                Spread(BenchmarkKind.DiskLatency, disk, diskSpread), M(BenchmarkKind.DnsLookup, 20), M(BenchmarkKind.Speedometer, speedometer), M(BenchmarkKind.DeveloperCSharp, 9.1)));
        Assert.True(cmp.OverallUnreliable);
        Assert.Null(cmp.OverallPercent);
    }

    [Fact]
    public void Baseline_from_before_the_test_changed_is_not_compared()
    {
        var cmp = BenchmarkComparison.Build(Run(BenchmarkPhase.Before, M(BenchmarkKind.CpuSingle, 1500)),
            Run(BenchmarkPhase.After, M(BenchmarkKind.CpuSingle, 2000) with { TestVersion = BenchmarkRunner.CpuTestVersion }));
        Assert.Equal(BenchmarkVerdict.NotMeasured, cmp.Deltas.Single().Verdict);
        Assert.False(cmp.OverallUnreliable);
    }

    [Fact]
    public void Unreliable_reading_is_not_uploaded()
    {
        var run = Run(BenchmarkPhase.After, M(BenchmarkKind.CpuSingle, 146) with { Unreliable = true }, M(BenchmarkKind.DiskLatency, .1));
        Assert.Equal(["DiskLatency"], BenchmarkUpload.Build(run, "id", "pc", new())!.Results.Select(r => r.Kind));
    }

    [Fact]
    public async Task Tests_chosen_for_one_pass_do_not_replace_the_saved_list()
    {
        var store = new Store();
        var bench = new BenchmarkService(new BenchmarkRunner(new Probes(), resolve: (_, _) => Task.CompletedTask), store);
        IReadOnlyList<BenchmarkKind> saved = [BenchmarkKind.DiskLatency, BenchmarkKind.DnsLookup];
        bench.UpdateSettings(new BenchmarkSettings { Runs = 1, DiskRun = TimeSpan.Zero, Enabled = saved });
        var commands = new BenchmarkCommands(bench);

        Assert.Equal(BenchmarkOutcomes.TestsSet, (await commands.ActAsync(new("set_tests", Enabled: ["DnsLookup"]), CancellationToken.None)).Outcome);
        Assert.Equal([BenchmarkKind.DnsLookup], bench.Settings.Enabled);
        // It survives an app restart between choosing the tests and the pass (restart first).
        Assert.Equal([BenchmarkKind.DnsLookup], new BenchmarkService(new BenchmarkRunner(new Probes()), store).Settings.Enabled);

        var run = await bench.RunAsync(BenchmarkPhase.Before, TestContext.Current.CancellationToken);
        Assert.Equal([BenchmarkKind.DnsLookup], run!.Measurements.Select(m => m.Kind));
        Assert.Equal(saved, bench.Settings.Enabled);
        Assert.Null(store.Load()!.RestoreEnabled);

        // A pass that is refused puts the list back too; the person's own change on the page stays.
        bench.Clear();
        await commands.ActAsync(new("set_tests", Enabled: ["DnsLookup"]), CancellationToken.None);
        Assert.Equal(BenchmarkOutcomes.Blocked, (await commands.ActAsync(new("run", "after"), CancellationToken.None)).Outcome);
        Assert.Equal(saved, bench.Settings.Enabled);
        await commands.ActAsync(new("set_tests", Enabled: ["DnsLookup"]), CancellationToken.None);
        bench.UpdateSettings(s => s with { Enabled = [BenchmarkKind.DiskLatency] });
        await bench.RunAsync(BenchmarkPhase.Before, TestContext.Current.CancellationToken);
        Assert.Equal([BenchmarkKind.DiskLatency], bench.Settings.Enabled);
    }

    [Fact]
    public async Task Test_list_is_known_without_opening_the_benchmark_page()
    {
        var bench = new BenchmarkService(new BenchmarkRunner(new Probes()), new Store());
        var state = await new BenchmarkCommands(bench).StateAsync(new(), CancellationToken.None);
        Assert.Contains("\"id\":\"AiGpuTokens\",\"available\":true", state.Json);
    }

    [Fact]
    public async Task Upload_falls_back_to_the_signed_in_browser_when_the_agent_has_no_shop_key()
    {
        var store = new Store();
        store.Save(new(new BenchmarkSettings(), Run(BenchmarkPhase.Before, M(BenchmarkKind.CpuSingle, 1500))));
        var bench = new BenchmarkService(new BenchmarkRunner(new Probes()), store);
        var uploader = new BenchmarkUploader(bench, new AppServices(), new SessionContext(SessionMode.Local), new NotEnrolledBridge());
        var js = new CountingJs();
        await uploader.UploadFromPageAsync(js);
        Assert.Equal(["rpdSession.uploadBenchmark"], js.Calls);

        await uploader.UploadAsync();
        Assert.True(uploader.NotEnrolled);
        Assert.DoesNotContain("not_enrolled", uploader.Message);
        var reply = await new BenchmarkCommands(bench, uploader).ActAsync(new("upload"), CancellationToken.None);
        Assert.Equal(BenchmarkOutcomes.UploadNotSetUp, reply.Outcome);
    }

    private sealed class CountingJs : Microsoft.JSInterop.IJSRuntime
    {
        public List<string> Calls { get; } = [];
        public ValueTask<T> InvokeAsync<T>(string identifier, object?[]? args) { Calls.Add(identifier); return ValueTask.FromException<T>(new InvalidOperationException("no browser")); }
        public ValueTask<T> InvokeAsync<T>(string identifier, CancellationToken ct, object?[]? args) => InvokeAsync<T>(identifier, args);
    }

    private sealed class NotEnrolledBridge : IElevatedCommandBridge
    {
        public bool IsConnected => true;
        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null) => Task.FromResult<ProcessResult?>(null);
        public Task<Core.Sensors.SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) => Task.FromResult<Core.Sensors.SensorSnapshot?>(null);
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DriveHealth>?>(null);
        public Task<Core.Workflow.ShopBenchmarkUploadResult?> UploadBenchmarkAsync(string payloadJson, CancellationToken ct = default) => Task.FromResult<Core.Workflow.ShopBenchmarkUploadResult?>(null);
    }

    private sealed class Store : IBenchmarkStore
    {
        private string? _json;
        public BenchmarkState? Load() => BenchmarkState.FromJson(_json);
        public void Save(BenchmarkState state) => _json = state.ToJson();
    }

    private sealed class Probes : IBenchmarkProbes
    {
        public BenchmarkConditions ReadConditions() => new(false, 45);
        public Task<IdleSample?> SampleIdleAsync(TimeSpan duration, CancellationToken ct) => Task.FromResult<IdleSample?>(new(5, 10));
        public Task<double?> StartProgramAsync(BuiltInProgram program, CancellationToken ct) => Task.FromResult<double?>(100);
        public Task<double?> DiskRandomReadIopsAsync(TimeSpan duration, CancellationToken ct) => Task.FromResult<double?>(5000);
        public Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<WinEvent>>([]);
        public Task<IReadOnlyList<AiAcceleratorKind>> DetectAiAcceleratorsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<AiAcceleratorKind>>([AiAcceleratorKind.Gpu]);
    }
}
