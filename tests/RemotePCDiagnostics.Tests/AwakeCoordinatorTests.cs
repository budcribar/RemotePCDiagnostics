using System.Text.Json;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Tests;

public sealed class AwakeCoordinatorTests
{
    private sealed class FakePowerRequest : IWindowsPowerRequest
    {
        public bool SystemHeld { get; private set; }
        public bool DisplayHeld { get; private set; }
        public string? CurrentReason { get; private set; }
        public bool Disposed { get; private set; }
        public List<(bool Sys, bool Disp, string? Reason)> History { get; } = [];

        public bool Update(bool systemRequired, bool displayRequired, string? reason)
        {
            SystemHeld = systemRequired;
            DisplayHeld = displayRequired;
            CurrentReason = systemRequired || displayRequired ? reason : null;
            History.Add((SystemHeld, DisplayHeld, CurrentReason));
            return true;
        }

        public void Dispose()
        {
            Disposed = true;
            Update(false, false, null);
        }
    }

    private sealed class FakeClock(DateTimeOffset wall, TimeSpan awake) : IAwakeClock
    {
        public DateTimeOffset UtcNow { get; set; } = wall;
        public TimeSpan AwakeUptime { get; set; } = awake;

        public void AdvanceAwake(TimeSpan delta)
        {
            UtcNow += delta;
            AwakeUptime += delta;
        }

        public void SimulateSleep(TimeSpan slept)
        {
            // During sleep, wall clock advances while unbiased interrupt time (AwakeUptime) freezes.
            UtcNow += slept;
        }
    }

    [Fact]
    public void RefCountedLeases_HoldSystemAndDisplaySeparately_AndReleaseWhenLastEnds()
    {
        var req = new FakePowerRequest();
        var clock = new FakeClock(new DateTimeOffset(2026, 12, 9, 21, 0, 0, TimeSpan.Zero), TimeSpan.FromMinutes(10));
        using var coord = new AwakeCoordinator(req, () => new PowerSupplyStatus(OnAc: true, BatteryLifePercent: 100), clock, _ => true, startBackgroundTimer: false);

        var s1 = coord.Acquire(new("stress-1", AwakeWorkKinds.Stress, "running stress tests (10 min)", NeedsDisplay: false, ExpectedMaxSeconds: 900));
        Assert.True(s1.Held);
        Assert.False(s1.Display);
        Assert.True(req.SystemHeld);
        Assert.False(req.DisplayHeld);
        Assert.Equal("Remote PC Diagnostics: running stress tests (10 min)", req.CurrentReason);

        // Adding a benchmark enables DISPLAY alongside SYSTEM.
        var s2 = coord.Acquire(new("bench-1", AwakeWorkKinds.Benchmark, "running performance benchmark", NeedsDisplay: true, ExpectedMaxSeconds: 3600));
        Assert.True(s2.Held);
        Assert.True(s2.Display);
        Assert.True(req.SystemHeld);
        Assert.True(req.DisplayHeld);
        Assert.Contains("running stress tests (10 min)", req.CurrentReason);
        Assert.Contains("running performance benchmark", req.CurrentReason);

        // Releasing benchmark drops DISPLAY while keeping SYSTEM for stress.
        var s3 = coord.Release("bench-1");
        Assert.True(s3.Held);
        Assert.False(s3.Display);
        Assert.True(req.SystemHeld);
        Assert.False(req.DisplayHeld);
        Assert.Equal("Remote PC Diagnostics: running stress tests (10 min)", req.CurrentReason);

        // Releasing last lease clears SYSTEM completely.
        var s4 = coord.Release("stress-1");
        Assert.False(s4.Held);
        Assert.False(s4.Display);
        Assert.False(req.SystemHeld);
        Assert.False(req.DisplayHeld);
        Assert.Null(req.CurrentReason);
    }

    [Fact]
    public void BatteryBelow15Percent_DeniesAcquireAndReleasesExistingLease_While16PercentAndAcHold()
    {
        var req = new FakePowerRequest();
        var clock = new FakeClock(new DateTimeOffset(2026, 12, 9, 21, 0, 0, TimeSpan.Zero), TimeSpan.FromMinutes(10));
        var power = new PowerSupplyStatus(OnAc: false, BatteryLifePercent: 16);
        var logs = new List<string>();
        using var coord = new AwakeCoordinator(req, () => power, clock, _ => true, logs.Add, startBackgroundTimer: false);

        // At 16% on battery: held.
        var held16 = coord.Acquire(new("drv-1", AwakeWorkKinds.DriverInstall, "installing HP driver updates", NeedsDisplay: false, ExpectedMaxSeconds: 1800));
        Assert.True(held16.Held);
        Assert.True(req.SystemHeld);

        // Drops to 14% on battery: existing lease is released and logged.
        power = new PowerSupplyStatus(OnAc: false, BatteryLifePercent: 14);
        var released = coord.Evaluate();
        Assert.False(released.Held);
        Assert.False(req.SystemHeld);
        Assert.Equal("low battery (14%)", released.ReleasedBecause);
        Assert.Contains(logs, l => l.Contains("not keeping PC awake: battery 14%"));

        // New acquire at 12% on battery is denied.
        power = new PowerSupplyStatus(OnAc: false, BatteryLifePercent: 12);
        var denied = coord.Acquire(new("drv-2", AwakeWorkKinds.DriverInstall, "installing HP driver updates", NeedsDisplay: false, ExpectedMaxSeconds: 1800));
        Assert.False(denied.Held);
        Assert.Equal("low battery (12%)", denied.ReleasedBecause);

        // Plugged into AC even at 12%: held.
        power = new PowerSupplyStatus(OnAc: true, BatteryLifePercent: 12);
        var acHeld = coord.Acquire(new("drv-2", AwakeWorkKinds.DriverInstall, "installing HP driver updates", NeedsDisplay: false, ExpectedMaxSeconds: 1800));
        Assert.True(acHeld.Held);
        Assert.True(req.SystemHeld);
        Assert.Null(acHeld.ReleasedBecause);
    }

    [Fact]
    public void SafetyCap_MeasuredInAwakeTime_SurvivesSleepThenReleasesWhenAwakeBudgetExpires()
    {
        var req = new FakePowerRequest();
        var clock = new FakeClock(new DateTimeOffset(2026, 12, 9, 21, 0, 0, TimeSpan.Zero), TimeSpan.FromMinutes(10));
        var logs = new List<string>();
        using var coord = new AwakeCoordinator(req, () => new PowerSupplyStatus(true, 100), clock, _ => true, logs.Add, startBackgroundTimer: false);

        coord.Acquire(new("upd-1", AwakeWorkKinds.RpcdUpdate, "installing RPCD update 1.4.0-ci.2656.1", NeedsDisplay: false, ExpectedMaxSeconds: 30 * 60));
        Assert.True(req.SystemHeld);

        // Sleep for 60 minutes (wall clock jumps 60m, awake time advances 0m): lease is NOT capped yet!
        clock.SimulateSleep(TimeSpan.FromMinutes(60));
        var afterSleep = coord.Evaluate();
        Assert.True(afterSleep.Held);
        Assert.True(req.SystemHeld);

        // Advance 29 minutes awake: still held.
        clock.AdvanceAwake(TimeSpan.FromMinutes(29));
        Assert.True(coord.Evaluate().Held);

        // Advance 2 more minutes awake (31m awake >= 30m cap): safety cap releases lease and logs it.
        clock.AdvanceAwake(TimeSpan.FromMinutes(2));
        var capped = coord.Evaluate();
        Assert.False(capped.Held);
        Assert.False(req.SystemHeld);
        Assert.Contains("safety cap", capped.ReleasedBecause);
        Assert.Contains(logs, l => l.Contains("safety cap"));
    }

    [Fact]
    public void DeadOwnerProcess_DropsOnlyThatProcessLeases_KeepingAgentOwnedLeases()
    {
        var req = new FakePowerRequest();
        var clock = new FakeClock(new DateTimeOffset(2026, 12, 9, 21, 0, 0, TimeSpan.Zero), TimeSpan.FromMinutes(10));
        var alivePids = new HashSet<int> { 1234 };
        using var coord = new AwakeCoordinator(req, () => new PowerSupplyStatus(true, 100), clock, alivePids.Contains, startBackgroundTimer: false);

        coord.Acquire(new("app:check:DeviceDrivers", AwakeWorkKinds.Check, "running DeviceDrivers check", NeedsDisplay: false, ExpectedMaxSeconds: 3600, OwnerPid: 1234));
        coord.Acquire(new("rpcd-update:abc", AwakeWorkKinds.RpcdUpdate, "installing RPCD update 1.4.0-ci.2656.1", NeedsDisplay: false, ExpectedMaxSeconds: 1800, OwnerPid: null));

        // Host process 1234 exits (e.g. Setup closed the app): its lease drops, Agent's update lease stays!
        alivePids.Remove(1234);
        var snap = coord.Evaluate();
        Assert.True(snap.Held);
        Assert.Equal(["installing RPCD update 1.4.0-ci.2656.1"], snap.Reasons);
        Assert.Equal("Remote PC Diagnostics: installing RPCD update 1.4.0-ci.2656.1", req.CurrentReason);
    }

    [Fact]
    public void ActivityPolicy_ExcludesSleepBatteryDrainMemoryTestAndRestarts_AndSetsDisplayForBenchmarksAndDisplayChecks()
    {
        var excludedSnap = new AgentExports.ActivitySnapshot(
            RunningChecks:
            [
                new("SleepWake", "Sleep & Wake", null, null),
                new("BatteryDrain", "Battery drain", null, null),
                new("MemoryTest", "Memory test", null, null),
                new("DeviceDrivers", "Device drivers", null, null, BackgroundAutoRun: true),
            ],
            Fix: new FixRun(new AreaAction(RemediationKind.ScheduleCleanRestart, "Restart in 60s"), "Schedule clean restart", "DeviceDrivers", DateTimeOffset.UtcNow));

        Assert.Empty(AppKeepAwakeService.BuildActivityLeases(excludedSnap));

        var activeSnap = new AgentExports.ActivitySnapshot(
            RunningChecks: [new("DisplayOutputCheck", "Display output", null, null)],
            BenchmarkRunning: BenchmarkPhase.Before,
            Fix: new FixRun(new AreaAction(RemediationKind.InstallAllVendorDrivers, "Install all from HP"), "Install all from HP", "DeviceDrivers", DateTimeOffset.UtcNow));

        var leases = AppKeepAwakeService.BuildActivityLeases(activeSnap);
        Assert.True(leases["app:check:DisplayOutputCheck"].NeedsDisplay);
        Assert.True(leases["app:benchmark"].NeedsDisplay);
        Assert.False(leases["app:fix:InstallAllVendorDrivers"].NeedsDisplay);
        Assert.Equal(AwakeWorkKinds.DriverInstall, leases["app:fix:InstallAllVendorDrivers"].Kind);
        Assert.Equal((int)AwakePolicy.UpdateAndDriverCap.TotalSeconds, leases["app:fix:InstallAllVendorDrivers"].ExpectedMaxSeconds);
    }

    [Fact]
    public void AgentExports_Activity_SerializesKeepAwakeSection()
    {
        var since = new DateTimeOffset(2026, 12, 9, 21, 0, 0, TimeSpan.Zero);
        var capAt = since.AddMinutes(30);
        var snap = new AgentExports.ActivitySnapshot(
            RunningChecks: [],
            KeepAwake: new KeepAwakeSnapshot(true, false, ["installing RPCD update 1.4.0-ci.2656.1"], since, capAt, null));

        var json = AgentExports.Activity(snap);
        using var doc = JsonDocument.Parse(json);
        var ka = doc.RootElement.GetProperty("keepAwake");
        Assert.True(ka.GetProperty("held").GetBoolean());
        Assert.False(ka.GetProperty("display").GetBoolean());
        Assert.Equal("installing RPCD update 1.4.0-ci.2656.1", Assert.Single(ka.GetProperty("reasons").EnumerateArray()).GetString());
        Assert.Equal(since.ToString("O"), ka.GetProperty("since").GetString());
        Assert.Equal(capAt.ToString("O"), ka.GetProperty("capAt").GetString());
    }

    [Fact]
    public async Task AdminPipe_RoundTripsAwakeAcquireStatusAndRelease()
    {
        var ct = TestContext.Current.CancellationToken;
        var req = new FakePowerRequest();
        var clock = new FakeClock(new DateTimeOffset(2026, 12, 9, 21, 0, 0, TimeSpan.Zero), TimeSpan.FromMinutes(10));
        using var coord = new AwakeCoordinator(req, () => new PowerSupplyStatus(true, 100), clock, _ => true, startBackgroundTimer: false);

        var pipeName = $"rpd-awake-test-{Guid.NewGuid():N}";
        var options = new AdminPipeServerOptions
        {
            PipeName = pipeName,
            ExpectedClientPid = Environment.ProcessId,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            AwakeCoordinator = coord,
        };
        using var server = new AdminPipeServer(options);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serverTask = server.RunSingleSessionAsync(cts.Token);

        await using var client = await AdminPipeClient.ConnectAsync(pipeName, TimeSpan.FromSeconds(5), ct);

        var acquired = await client.AcquireAwakeLeaseAsync(new AwakeLeaseRequest("app:bench", AwakeWorkKinds.Benchmark, "running performance benchmark", true, 3600), ct);
        Assert.NotNull(acquired);
        Assert.True(acquired!.Held);
        Assert.True(acquired.Display);
        Assert.True(req.SystemHeld);
        Assert.True(req.DisplayHeld);

        var status = await client.GetAwakeStatusAsync(ct);
        Assert.NotNull(status);
        Assert.True(status!.Held);
        Assert.Contains("running performance benchmark", status.Reasons);

        var released = await client.ReleaseAwakeLeaseAsync("app:bench", ct);
        Assert.NotNull(released);
        Assert.False(released!.Held);
        Assert.False(req.SystemHeld);
        Assert.False(req.DisplayHeld);

        await cts.CancelAsync();
        try { await serverTask; } catch (OperationCanceledException) { }
    }
}
