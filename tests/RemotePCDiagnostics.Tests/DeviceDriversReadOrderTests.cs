using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Tests;

public sealed class DeviceDriversReadOrderTests
{
    /// <summary>Drivers that are read only once the test says so.</summary>
    private sealed class HeldDrivers : IDeviceDriverSource
    {
        public TaskCompletionSource Asked { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource<IReadOnlyList<DriverEntry>?> Answer { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task<IReadOnlyList<ProblemDevice>?> ReadProblemDevicesAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<ProblemDevice>?>([]);
        public Task<IReadOnlyList<DriverEntry>?> ReadDriversAsync(CancellationToken ct) { Asked.TrySetResult(); return Answer.Task; }
    }

    [Fact]
    public async Task WindowsUpdateIsAskedOnlyOnceTheDriversAreRead()
    {
        var drivers = new HeldDrivers();
        var updateReads = 0;
        var module = new DeviceDriversModule(drivers, driverUpdates: _ =>
        {
            updateReads++;
            return Task.FromResult<PendingUpdateList?>(new([], RebootRequired: false, CheckedOnline: true));
        });

        var run = module.RefreshAsync(null, TestContext.Current.CancellationToken);
        await drivers.Asked.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.Equal(0, updateReads);

        drivers.Answer.SetResult([new("Audio", "MEDIA", "Realtek", "1.0", null, true)]);
        var result = await run;
        Assert.Equal(1, updateReads);
        Assert.Contains("1 driver", result.Message);
    }
}
