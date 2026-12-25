using RemotePCDiagnostics.Agent.Grpc;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

/// <summary>A PC that needs longer than the usual 30 seconds to list its drivers still gets its list.</summary>
public sealed class SlowDriverListTests
{
    private const string DriversSql = "SELECT DeviceName FROM Win32_PnPSignedDriver";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Time that only passes when the test says so, timers included.</summary>
    private sealed class Clock : TimeProvider
    {
        private readonly List<Timer> _timers = [];
        private TimeSpan _now;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _now.Ticks + 1;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new Timer(() => callback(state), _now + dueTime);
            _timers.Add(timer);
            return timer;
        }

        public void Advance(TimeSpan by)
        {
            _now += by;
            foreach (var timer in _timers.Where(t => t.Due <= _now).ToList())
            {
                _timers.Remove(timer);
                timer.Fire();
            }
        }

        private sealed class Timer(Action fire, TimeSpan due) : ITimer
        {
            private bool _disposed;
            public TimeSpan Due => due;
            public void Fire() { if (!_disposed) fire(); }
            public bool Change(TimeSpan dueTime, TimeSpan period) => true;
            public void Dispose() => _disposed = true;
            public ValueTask DisposeAsync() { Dispose(); return ValueTask.CompletedTask; }
        }
    }

    private sealed class SlowReads(TaskCompletionSource answer) : IAgentDomainReadSource
    {
        private readonly ChangingDriverReads _reads = new();

        public async Task<DomainReadSnapshot<DeviceDriversData>> ReadDeviceDriversAsync(CancellationToken ct = default)
        {
            await answer.Task.WaitAsync(ct);
            return await _reads.ReadDeviceDriversAsync(ct);
        }

        public Task<DomainReadSnapshot<HardwareInventoryData>> ReadHardwareInventoryAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<DomainReadSnapshot<ResourceUsageData>> ReadResourceUsageAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<DomainReadSnapshot<NetworkAdaptersData>> ReadNetworkAdaptersAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<DomainReadSnapshot<CrashInfoData>> ReadCrashInfoAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<DomainReadSnapshot<BatteryInfoData>> ReadBatteryInfoAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<DomainReadSnapshot<SecurityPostureData>> ReadSecurityPostureAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<DomainReadSnapshot<BiosSettingsData>> ReadBiosSettingsAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<DomainReadSnapshot<RestorePointsData>> ListRestorePointsAsync(CancellationToken ct = default) => throw new NotSupportedException();
    }

    [Fact]
    public async Task The_app_waits_as_long_as_the_Agent_may_take()
    {
        var clock = new Clock();
        var answer = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var read = new DomainSnapshotWmiAdapter(new SlowReads(answer), clock: clock).QueryAsync(@"root\cimv2", DriversSql, Ct);

        clock.Advance(SystemWmiSource.DriverListTimeout);
        answer.SetResult();

        Assert.Equal("Audio", Assert.Single((await read).Rows!).Str("DeviceName"));
    }

    [Fact]
    public async Task The_app_stops_waiting_for_an_Agent_that_never_answers()
    {
        var clock = new Clock();
        var read = new DomainSnapshotWmiAdapter(new SlowReads(new TaskCompletionSource()), clock: clock).QueryAsync(@"root\cimv2", DriversSql, Ct);

        clock.Advance(SystemWmiSource.DriverListTimeout + TimeSpan.FromMinutes(1));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => read);
    }

    private sealed class Answers(Func<string, WmiQueryResult> answer) : IWmiSource
    {
        public Task<WmiQueryResult> QueryAsync(string wmiNamespace, string wql, CancellationToken ct = default) => Task.FromResult(answer(wql));
    }

    [Fact]
    public async Task Only_the_driver_list_is_read_with_the_longer_limit()
    {
        var longer = new List<string>();
        var usual = new Answers(wql => wql.Contains("Win32_PnPSignedDriver", StringComparison.Ordinal)
            ? WmiQueryResult.Failed("", wql, "The query timed out after 30s.")
            : new("", wql, []));
        var patient = new Answers(wql =>
        {
            longer.Add(wql);
            return new("", wql, [WmiRow.From([new("DeviceName", "Audio"), new("IsSigned", true)])]);
        });

        var snapshot = await new WindowsSnapshotReader(usual, driverList: patient).ReadDeviceDriversAsync(Ct);

        Assert.Empty(snapshot.Problems);
        Assert.Equal("Audio", Assert.Single(snapshot.SignedDrivers).DeviceName);
        Assert.Contains("Win32_PnPSignedDriver", Assert.Single(longer));
    }
}
