using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Tests;

/// <summary>A GPU that computes the reference kernel on the CPU, with scripted faults. CI has no GPU.</summary>
internal sealed class FakeGpuDevice(GpuAdapterInfo? adapter = null, int threads = 1024) : IGpuComputeDevice
{
    public GpuAdapterInfo Adapter { get; } = adapter ?? new GpuAdapterInfo("AMD Radeon(TM) Graphics", GpuAdapterKind.Hardware, 512L << 20, 0x1002);
    public int ThreadCount => threads;
    public TimeSpan Took { get; set; } = TimeSpan.FromMilliseconds(150);
    public int? CorruptAtBatch, LoseAtBatch, ThrowAtBatch;
    public int Batches; public bool Disposed; public readonly List<uint> Iterations = [];
    /// <summary>GPU load readings in order (null: the PC has no counter).</summary>
    public Queue<double?>? Loads;
    public bool LoadDisposed;

    public GpuBatchResult RunBatch(uint seed, uint iterations)
    {
        Batches++; Iterations.Add(iterations);
        if (Batches == LoseAtBatch) throw new GpuDeviceLostException("device removed 0x887A0006");
        if (Batches == ThrowAtBatch) throw new InvalidOperationException("boom");
        var o = new uint[threads];
        for (uint i = 0; i < threads; i++) o[i] = GpuStressKernel.Reference(seed, i, iterations);
        if (Batches >= CorruptAtBatch) for (int i = 0; i < threads; i += 7) o[i] ^= 0x10;
        return new GpuBatchResult(o, Took);
    }

    public IGpuLoadSampler? StartLoadSampler() => Loads is null ? null : new LoadSampler(this);

    public void Dispose() => Disposed = true;

    private sealed class LoadSampler(FakeGpuDevice d) : IGpuLoadSampler
    {
        public double? Sample() => d.Loads!.Count > 0 ? d.Loads.Dequeue() : 99;
        public void Dispose() => d.LoadDisposed = true;
    }
}

/// <summary>Two hardware GPUs (and WARP, which is never listed) that open by id.</summary>
internal sealed class TwoGpuFactory : IGpuDeviceFactory
{
    public static readonly GpuAdapterInfo Igpu = new("Intel Iris Xe", GpuAdapterKind.Hardware, 128L << 20, 0x8086, GpuAdapterInfo.PciId(0x8086, 0x9A49, 0x12345678, 1));
    public static readonly GpuAdapterInfo Dgpu = new("NVIDIA RTX 3050", GpuAdapterKind.Hardware, 4L << 30, 0x10DE, GpuAdapterInfo.PciId(0x10DE, 0x25A2, 0x87654321, 0xA1));
    public readonly List<string?> Opened = [];
    public GpuOpenResult Open() { Opened.Add(null); return GpuOpenResult.Ok(new FakeGpuDevice(Igpu)); }
    public IReadOnlyList<GpuAdapterInfo> ListAdapters() => [Igpu, Dgpu];
    public GpuOpenResult Open(string adapterId)
    {
        Opened.Add(adapterId);
        return adapterId == Igpu.Id ? GpuOpenResult.Ok(new FakeGpuDevice(Igpu)) : adapterId == Dgpu.Id ? GpuOpenResult.Ok(new FakeGpuDevice(Dgpu))
            : new GpuOpenResult(GpuOpenStatus.NoGpu);
    }
}

internal sealed class FakeGpuFactory(GpuOpenResult result) : IGpuDeviceFactory
{
    public int Opens;
    public GpuOpenResult Open() { Opens++; return result; }
    public static FakeGpuFactory With(FakeGpuDevice d) => new(GpuOpenResult.Ok(d));
}

public class GpuStressTests
{
    private static GpuStressOptions Opts(int minutes = 1) => new() { Duration = TimeSpan.FromMinutes(minutes), Gap = TimeSpan.FromSeconds(1), MaxIterations = 1024, SensorInterval = TimeSpan.Zero };
    private static GpuStressTest Make(IGpuDeviceFactory f, ISensorProvider? s = null) => new(f, s ?? SequenceSensorProvider.Unavail(), new FakeStressClock());

    private static SensorSnapshot GpuSnap(double? gpuTemp, double cpuTemp = 60, double? gpuFan = null) => new(
    [
        new("AMD Ryzen 7 5700U", HardwareKind.Cpu, "Core (Tctl/Tdie)", SensorKind.Temperature, cpuTemp, cpuTemp, cpuTemp, "°C"),
        new("AMD Radeon(TM) Graphics", HardwareKind.Gpu, "GPU Hot Spot", SensorKind.Temperature, gpuTemp, gpuTemp, gpuTemp, "°C"),
        new("AMD Radeon(TM) Graphics", HardwareKind.Gpu, "GPU Fan", SensorKind.Fan, gpuFan, gpuFan, gpuFan, "RPM"),
    ], IsElevated: true);

    [Fact]
    public void Kernel_ReferenceIsDeterministicAndSeedSensitive()
    {
        Assert.Equal(GpuStressKernel.Reference(7, 3, 100), GpuStressKernel.Reference(7, 3, 100));
        Assert.NotEqual(GpuStressKernel.Reference(7, 3, 100), GpuStressKernel.Reference(8, 3, 100));
        Assert.NotEqual(GpuStressKernel.Reference(7, 3, 100), GpuStressKernel.Reference(7, 4, 100));
        Assert.NotEqual(GpuStressKernel.Reference(7, 3, 100), GpuStressKernel.Reference(7, 3, 101));
        Assert.Contains("[numthreads(256, 1, 1)]", GpuStressKernel.Hlsl);
        Assert.Equal(256, GpuStressKernel.GroupSize);
    }

    [Fact]
    public async Task HealthyGpu_Passes_WithLiveProgress()
    {
        var dev = new FakeGpuDevice();
        var progress = new List<GpuStressProgress>();
        var opts = Opts();
        var r = await Make(FakeGpuFactory.With(dev)).RunAsync(opts, new SyncProgress<GpuStressProgress>(progress.Add));
        Assert.Equal(GpuStressOutcome.Passed, r.Outcome);
        Assert.StartsWith("Passed: ", r.Headline);
        Assert.Equal(0, r.Mismatches);
        Assert.True(r.Batches >= 50);
        Assert.Equal(r.Batches * opts.ChecksPerBatch, r.ValuesChecked);
        Assert.Equal("AMD Radeon(TM) Graphics", r.AdapterName);
        Assert.NotEmpty(progress);
        Assert.True(progress[^1].Fraction > 0.9);
        Assert.True(dev.Disposed);
        Assert.Equal(DiagnosticStatus.Ok, GpuStressModule.ToStatus(r.Outcome));
    }

    [Fact]
    public async Task WrongAnswers_AreGpuErrors()
    {
        var dev = new FakeGpuDevice { CorruptAtBatch = 3 };
        var r = await Make(FakeGpuFactory.With(dev)).RunAsync(Opts());
        Assert.Equal(GpuStressOutcome.ErrorsFound, r.Outcome);
        Assert.True(r.Mismatches > 0);
        Assert.Equal(DiagnosticStatus.Error, GpuStressModule.ToStatus(r.Outcome));
        Assert.DoesNotContain("0x", r.Explanation);
    }

    [Fact]
    public async Task DeviceLost_IsDriverReset_WithPlainMessage()
    {
        var dev = new FakeGpuDevice { LoseAtBatch = 4 };
        var logs = new List<string>();
        var r = await new GpuStressTest(FakeGpuFactory.With(dev), SequenceSensorProvider.Unavail(), new FakeStressClock(), new LineLogger(logs.Add)).RunAsync(Opts());
        Assert.Equal(GpuStressOutcome.DriverReset, r.Outcome);
        Assert.Equal("Graphics driver stopped responding", r.Headline);
        Assert.DoesNotContain("0x", r.Explanation);
        Assert.Contains(logs, l => l.Contains("0x887A0006"));
        Assert.True(dev.Disposed);
        Assert.Equal(DiagnosticStatus.Error, GpuStressModule.ToStatus(r.Outcome));
    }

    [Fact]
    public async Task UnexpectedError_IsFailed()
    {
        var r = await Make(FakeGpuFactory.With(new FakeGpuDevice { ThrowAtBatch = 2 })).RunAsync(Opts());
        Assert.Equal(GpuStressOutcome.Failed, r.Outcome);
        Assert.DoesNotContain("boom", r.Explanation);
    }

    [Theory]
    [InlineData(GpuOpenStatus.NoGpu, GpuStressOutcome.NoGpu)]
    [InlineData(GpuOpenStatus.SoftwareOnly, GpuStressOutcome.SoftwareOnly)]
    [InlineData(GpuOpenStatus.Failed, GpuStressOutcome.Failed)]
    public async Task NoUsableGpu_IsNeverAPass(GpuOpenStatus status, GpuStressOutcome expected)
    {
        var r = await Make(new FakeGpuFactory(new GpuOpenResult(status, Detail: "E_FAIL"))).RunAsync(Opts());
        Assert.Equal(expected, r.Outcome);
        Assert.Equal(0, r.Batches);
        Assert.NotEqual(DiagnosticStatus.Ok, GpuStressModule.ToStatus(r.Outcome));
        Assert.DoesNotContain("E_FAIL", r.Explanation);
    }

    [Fact]
    public async Task FactoryThrows_IsFailed()
    {
        var r = await Make(new ThrowingFactory()).RunAsync(Opts());
        Assert.Equal(GpuStressOutcome.Failed, r.Outcome);
    }

    private sealed class ThrowingFactory : IGpuDeviceFactory { public GpuOpenResult Open() => throw new DllNotFoundException("d3d11.dll"); }

    [Theory]
    [InlineData(GpuAdapterKind.Software, 0x1002u)]
    [InlineData(GpuAdapterKind.Hardware, GpuAdapterInfo.MicrosoftVendorId)]
    public async Task WarpDevice_IsRefused_NeverPasses(GpuAdapterKind kind, uint vendor)
    {
        var dev = new FakeGpuDevice(new GpuAdapterInfo("Microsoft Basic Render Driver", kind, 0, vendor));
        var r = await Make(FakeGpuFactory.With(dev)).RunAsync(Opts());
        Assert.Equal(GpuStressOutcome.SoftwareOnly, r.Outcome);
        Assert.Equal(0, dev.Batches);
        Assert.Equal(DiagnosticStatus.Warning, GpuStressModule.ToStatus(r.Outcome));
        Assert.Contains("basic display driver", r.Explanation);
    }

    [Fact]
    public async Task CriticalTemperature_Aborts()
    {
        var sensors = new SequenceSensorProvider(n => GpuSnap(n >= 5 ? 110 : 70));
        var r = await Make(FakeGpuFactory.With(new FakeGpuDevice()), sensors).RunAsync(Opts());
        Assert.Equal(GpuStressOutcome.Overheated, r.Outcome);
        Assert.Equal("Stopped: PC got too hot", r.Headline);
        Assert.InRange(r.Batches, 3, 5);
    }

    [Fact]
    public async Task CriticalCpuTemperature_AlsoAborts()
    {
        var sensors = new SequenceSensorProvider(n => GpuSnap(null, cpuTemp: n >= 3 ? 110 : 60));
        var r = await Make(FakeGpuFactory.With(new FakeGpuDevice()), sensors).RunAsync(Opts());
        Assert.Equal(GpuStressOutcome.Overheated, r.Outcome);
    }

    [Fact]
    public async Task MissingOrZeroGpuTemp_IsNoData_AndGpuFanPreferred()
    {
        var progress = new List<GpuStressProgress>();
        var sensors = new SequenceSensorProvider(n => GpuSnap(n % 2 == 0 ? 0 : null, gpuFan: 1800));
        var r = await Make(FakeGpuFactory.With(new FakeGpuDevice()), sensors).RunAsync(Opts(), new SyncProgress<GpuStressProgress>(progress.Add));
        Assert.Equal(GpuStressOutcome.Passed, r.Outcome);
        Assert.Null(r.MaxGpuTemperatureC);
        Assert.Equal(60, r.MaxCpuTemperatureC);
        Assert.All(progress, p => Assert.Null(p.GpuTemperatureC));
        Assert.All(progress, p => Assert.Equal(60, p.CpuTemperatureC));
        Assert.All(progress, p => Assert.Equal(1800, p.FanRpm));
        Assert.All(progress, p => Assert.True(p.SensorsAvailable));
    }

    [Fact]
    public async Task GpuTemp_IsReported()
    {
        var r = await Make(FakeGpuFactory.With(new FakeGpuDevice()), new SequenceSensorProvider(n => GpuSnap(60 + n % 10))).RunAsync(Opts());
        Assert.Equal(GpuStressOutcome.Passed, r.Outcome);
        Assert.Equal(69, r.MaxGpuTemperatureC);
        Assert.Equal(60, r.MaxCpuTemperatureC);
    }

    [Fact]
    public async Task StopToken_Stops()
    {
        using var cts = new CancellationTokenSource();
        int n = 0;
        var r = await Make(FakeGpuFactory.With(new FakeGpuDevice())).RunAsync(Opts(10), new SyncProgress<GpuStressProgress>(_ => { if (++n == 3) cts.Cancel(); }), cts.Token);
        Assert.Equal(GpuStressOutcome.StoppedByUser, r.Outcome);
        Assert.Equal("Stopped by you", r.Headline);
        Assert.InRange(r.Batches, 3, 4);
    }

    [Fact]
    public void NextIterations_StaysFarBelowTdr()
    {
        var o = new GpuStressOptions();
        Assert.Equal(128u, GpuStressTest.NextIterations(64, TimeSpan.FromMilliseconds(10), o));    // fast: at most double
        Assert.Equal(64u, GpuStressTest.NextIterations(64, o.TargetDispatch, o));                                           // on target: keep
        Assert.Equal(48u, GpuStressTest.NextIterations(64, TimeSpan.FromMilliseconds(o.TargetDispatch.TotalMilliseconds * 4 / 3), o)); // a bit slow: scale down
        Assert.Equal(32u, GpuStressTest.NextIterations(64, TimeSpan.FromMilliseconds(1500), o));   // slow: halve now
        Assert.Equal(1u, GpuStressTest.NextIterations(1, TimeSpan.FromSeconds(1), o));
        Assert.Equal(o.MaxIterations, GpuStressTest.NextIterations(o.MaxIterations, TimeSpan.FromMilliseconds(1), o));
        Assert.True(o.TargetDispatch < TimeSpan.FromSeconds(2) / 4);
    }

    [Fact]
    public async Task AdaptiveDispatch_GrowsOnFastGpu_ShrinksOnSlowGpu()
    {
        var fast = new FakeGpuDevice(threads: 256) { Took = TimeSpan.FromMilliseconds(20) };
        await Make(FakeGpuFactory.With(fast)).RunAsync(Opts() with { Duration = TimeSpan.FromSeconds(6), MaxIterations = 1024 });
        Assert.Equal([64u, 128u, 256u, 512u, 1024u, 1024u], fast.Iterations);
        var slow = new FakeGpuDevice(threads: 256) { Took = TimeSpan.FromMilliseconds(900) };
        await Make(FakeGpuFactory.With(slow)).RunAsync(Opts() with { Duration = TimeSpan.FromSeconds(4) });
        Assert.Equal([64u, 32u, 16u, 8u], slow.Iterations);
    }

    [Fact]
    public void Verify_RotatesThroughBuffer_AndFlagsShortReadback()
    {
        var o = new uint[64];
        for (uint i = 0; i < 64; i++) o[i] = GpuStressKernel.Reference(1, i, 10);
        int off = 0;
        Assert.Equal((16, 0), GpuStressTest.Verify(o, 1, 10, 64, 16, ref off));
        Assert.Equal(1, off);
        o[1] ^= 1;
        Assert.Equal((16, 1), GpuStressTest.Verify(o, 1, 10, 64, 16, ref off));
        Assert.Equal(0, GpuStressTest.Verify(new uint[10], 1, 10, 64, 16, ref off).Checked);
        Assert.True(GpuStressTest.Verify(new uint[10], 1, 10, 64, 16, ref off).Mismatches > 0);
    }

    [Fact]
    public async Task Module_IsExcludedFromRunAll_AndNeverStartsByItself()
    {
        var store = new ResultStore();
        var f = FakeGpuFactory.With(new FakeGpuDevice());
        var gpu = new GpuStressModule(f, SequenceSensorProvider.Unavail(), clockFactory: () => new FakeStressClock()) { Options = Opts() };
        var svc = new DiagnosticsService(store, [gpu, new FakeModule("Other", _ => Task.FromResult(FakeModule.Ok("Other")))]);
        var results = await svc.RunAllAsync();
        Assert.Single(results);
        Assert.Equal(DiagnosticStatus.NotRun, store.Get(GpuStressModule.ModuleName).Status);
        Assert.False(gpu.IncludeInRunAll);
        Assert.Equal(0, f.Opens);
    }

    [Fact]
    public async Task Module_StopButton_StopsRun()
    {
        var store = new ResultStore();
        var gpu = new GpuStressModule(FakeGpuFactory.With(new FakeGpuDevice()), SequenceSensorProvider.Unavail(), clockFactory: () => new FakeStressClock())
            { Options = Opts(), Duration = TimeSpan.FromMinutes(10) };
        gpu.ProgressChanged += (_, p) => { if (p.Elapsed >= TimeSpan.FromSeconds(5)) gpu.Stop(); };
        var r = await new DiagnosticsService(store, [gpu]).RunAsync(GpuStressModule.ModuleName);
        Assert.Equal(DiagnosticStatus.Warning, r.Status);
        Assert.Equal("Stopped by you", store.Get(GpuStressModule.ModuleName).Message);
        Assert.IsType<GpuStressReport>(r.Report()); // per-GPU run: the combined report
        Assert.NotNull(gpu.LastProgress);
    }

    [Fact]
    public void Messages_AreEndUserFriendly()
    {
        foreach (var o in Enum.GetValues<GpuStressOutcome>())
        {
            var r = new GpuStressReport(o, TimeSpan.Zero, null, 0, 0, 0, null, null);
            foreach (var text in new[] { r.Headline, r.Explanation })
            {
                Assert.False(string.IsNullOrWhiteSpace(text));
                foreach (var bad in new[] { "0x", "HRESULT", "WARP", "D3D", "DXGI", "TDR", "exit code", "\\", "Exception" }) Assert.DoesNotContain(bad, text);
            }
        }
    }

    [Fact]
    public async Task Each_hardware_gpu_is_stressed_on_its_own()
    {
        var f = new TwoGpuFactory();
        var store = new ResultStore();
        var gpu = new GpuStressModule(f, SequenceSensorProvider.Unavail(), clockFactory: () => new FakeStressClock()) { Options = Opts() };
        var svc = new DiagnosticsService(store, [gpu]);
        await svc.RedetectAsync();
        Assert.Equal(["Intel Iris Xe", "NVIDIA RTX 3050"], svc.InstancesOf(gpu).Select(i => i.Label));

        var r = await svc.RunAsync(GpuStressModule.ModuleName);
        Assert.Equal([TwoGpuFactory.Igpu.Id, TwoGpuFactory.Dgpu.Id], f.Opened);
        Assert.Equal(2, store.InstancesOf(GpuStressModule.ModuleName).Count);
        Assert.Equal(DiagnosticStatus.Ok, r.Status);
        Assert.IsType<GpuStressReport>(r.Report());
    }

    [Fact]
    public async Task Without_an_adapter_list_the_test_runs_once_on_the_first_gpu()
    {
        var f = FakeGpuFactory.With(new FakeGpuDevice());
        var gpu = new GpuStressModule(f, SequenceSensorProvider.Unavail(), clockFactory: () => new FakeStressClock()) { Options = Opts() };
        var detection = await gpu.DetectAsync();
        Assert.Equal(GpuStressModule.FirstGpuKey, Assert.Single(detection.Instances).Key);
        var r = await new DiagnosticsService(new ResultStore(), [gpu]).RunAsync(GpuStressModule.ModuleName);
        Assert.Equal(1, f.Opens);
        Assert.Equal(DiagnosticStatus.Ok, r.Status);
    }

    [Fact]
    public async Task Gpu_load_is_reported_and_drawn_as_the_charts_load_line()
    {
        var dev = new FakeGpuDevice { Loads = new([12, 97.5, 100]) };
        var gpu = new GpuStressModule(FakeGpuFactory.With(dev), SequenceSensorProvider.Unavail(), clockFactory: () => new FakeStressClock()) { Options = Opts() };
        var progress = new List<GpuStressProgress>();
        gpu.ProgressChanged += (_, p) => progress.Add(p);
        var r = await new DiagnosticsService(new ResultStore(), [gpu]).RunAsync(GpuStressModule.ModuleName);

        Assert.Equal(DiagnosticStatus.Ok, r.Status);
        Assert.Equal([12, 97.5, 100], progress.Select(p => p.GpuLoadPercent).OfType<double>().Distinct().Take(3));
        var series = Assert.IsType<GpuStressReport>(r.Report()).ThermalSeries;
        Assert.NotNull(series);
        Assert.Equal("GPU load %", series.UtilizationLabel);
        Assert.Contains(series.Samples ?? throw new InvalidOperationException("Thermal samples were not produced."), s => s.UtilizationPercent == 97.5);
        Assert.True(dev.LoadDisposed);
    }

    [Fact]
    public async Task Without_a_load_counter_the_test_still_passes_with_no_load_line()
    {
        var dev = new FakeGpuDevice();
        var progress = new List<GpuStressProgress>();
        var r = await Make(FakeGpuFactory.With(dev)).RunAsync(Opts(), new SyncProgress<GpuStressProgress>(progress.Add));
        Assert.Equal(GpuStressOutcome.Passed, r.Outcome);
        Assert.All(progress, p => Assert.Null(p.GpuLoadPercent));
    }

    [Fact]
    public void Gpu_load_is_the_busiest_engine_of_this_adapter_like_task_manager()
    {
        const string me = "luid_0x00000000_0x0000D1B5";
        var counters = new (string, double)[]
        {
            ($"pid_100_{me}_phys_0_eng_0_engtype_3D", 30),
            ($"pid_200_{me}_phys_0_eng_0_engtype_3D", 25),       // same engine, other process: adds up to 55
            ($"pid_100_{me}_phys_0_eng_3_engtype_Compute", 81),  // the busiest engine
            ($"pid_100_{me}_phys_0_eng_5_engtype_Copy", 4),
            ("pid_100_luid_0x00000000_0x0000AAAA_phys_0_eng_0_engtype_3D", 100), // another GPU
            ($"pid_300_{me}_phys_0_eng_3_engtype_Compute", double.NaN),
        };
        Assert.Equal(81, GpuUtilization.Busiest(counters, me));
        Assert.Equal(100, GpuUtilization.Busiest(counters, null));
        Assert.Null(GpuUtilization.Busiest(counters, "luid_0x00000000_0x0000BBBB"));
        Assert.Equal(100, GpuUtilization.Busiest([($"pid_1_{me}_phys_0_eng_0_engtype_3D", 70), ($"pid_2_{me}_phys_0_eng_0_engtype_3D", 60)], me));
        Assert.Equal($"{me}_phys_0_eng_3", GpuUtilization.EngineOf($"pid_100_{me}_phys_0_eng_3_engtype_Compute"));
        Assert.Null(GpuUtilization.EngineOf("_Total"));
        Assert.Equal("luid_0xFFFFFFFF_0x0000D1B5", GpuUtilization.LuidToken(0xD1B5, -1));
    }

    [Fact]
    public void Simulated_gpu_reports_a_busy_gpu()
    {
        using var d = new RemotePCDiagnostics.Core.Simulation.SimulatedGpuDeviceFactory(TimeSpan.Zero).Open().Device!;
        using var load = d.StartLoadSampler();
        Assert.InRange(load!.Sample()!.Value, 90, 100);
    }

    [Fact]
    public void Identical_cards_get_numbered_ids()
    {
        var a = new GpuAdapterInfo("RTX", GpuAdapterKind.Hardware);
        var ids = GpuAdapterInfo.WithIds([(a, "PCI\\X"), (a, "PCI\\X"), (a, "PCI\\Y")]).Select(x => x.Id);
        Assert.Equal(["PCI\\X", "PCI\\X#2", "PCI\\Y"], ids);
    }
}
