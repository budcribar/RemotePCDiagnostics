using RemotePCDiagnostics.Core.Cooling;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Core.Simulation;

/// <summary>
/// The CPU stress kernel on a simulated PC: the right answer for each seed (worked out once, then remembered), handed back after a pause
/// instead of being computed, so a stress test runs its full time with the CPU idle. On a cloud VM that is real money saved.
/// </summary>
public sealed class SimulatedCpuWorkload(TimeSpan? pause = null) : ICpuWorkload
{
    private readonly TimeSpan _pause = pause ?? TimeSpan.FromMilliseconds(250);
    private readonly Dictionary<(ulong, int), ulong> _answers = [];

    public ulong Compute(ulong seed, int iterations)
    {
        ulong answer;
        lock (_answers)
        {
            if (!_answers.TryGetValue((seed, iterations), out answer))
                _answers[(seed, iterations)] = answer = DeterministicCpuWorkload.Instance.Compute(seed, Math.Min(iterations, 1));
        }
        if (_pause > TimeSpan.Zero) Thread.Sleep(_pause);
        return answer;
    }
}

/// <summary>The graphics stress test's device on a simulated PC: a tiny dispatch (64 values) after a pause, so no GPU or CPU time is used.</summary>
public sealed class SimulatedGpuDeviceFactory(TimeSpan? pause = null) : IGpuDeviceFactory
{
    public static readonly GpuAdapterInfo Adapter = new("Simulated graphics", GpuAdapterKind.Hardware, 4L << 30, 0x10DE, "SIMULATED\\GPU");

    public GpuOpenResult Open() => GpuOpenResult.Ok(new Device(pause ?? TimeSpan.FromMilliseconds(250)));

    public IReadOnlyList<GpuAdapterInfo> ListAdapters() => [Adapter];

    public GpuOpenResult Open(string adapterId) => Open();

    private sealed class Device(TimeSpan pause) : IGpuComputeDevice
    {
        public GpuAdapterInfo Adapter => SimulatedGpuDeviceFactory.Adapter;
        public int ThreadCount => 64;

        public GpuBatchResult RunBatch(uint seed, uint iterations)
        {
            if (pause > TimeSpan.Zero) Thread.Sleep(pause);
            var output = new uint[ThreadCount];
            for (uint i = 0; i < output.Length; i++) output[i] = GpuStressKernel.Reference(seed, i, iterations);
            return new GpuBatchResult(output, pause);
        }

        /// <summary>A busy-looking GPU (96 to 99 %), so the chart's load line shows on a simulated PC.</summary>
        public IGpuLoadSampler? StartLoadSampler() => new Load();

        public void Dispose() { }
    }

    private sealed class Load : IGpuLoadSampler
    {
        private int _n;
        public double? Sample() => 96 + _n++ % 4;
        public void Dispose() { }
    }
}

/// <summary>The cooling test's full CPU load on a simulated PC: nothing runs; the readings come from the recording.</summary>
public sealed class SimulatedCoolingLoad : ICoolingLoad
{
    public IAsyncDisposable Start() => new Nothing();

    private sealed class Nothing : IAsyncDisposable
    {
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
