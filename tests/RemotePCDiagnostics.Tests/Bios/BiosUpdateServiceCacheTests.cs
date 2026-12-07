using RemotePCDiagnostics.Core.Bios;

namespace RemotePCDiagnostics.Tests.Bios;

public class BiosUpdateServiceCacheTests
{
    private sealed class MutableClock(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
    }

    private sealed class MutableProbe(BiosSystemIdentity identity) : IBiosSystemProbe
    {
        public BiosSystemIdentity Current { get; set; } = identity;
        public int ProbeCalls { get; private set; }

        public Task<BiosSystemIdentity> ProbeAsync(CancellationToken ct = default)
        {
            ProbeCalls++;
            return Task.FromResult(Current);
        }
    }

    private sealed class StaticSafetyProbe : IBiosInstallSafetyProbe
    {
        public Task<BiosSafetySnapshot> ProbeAsync(CancellationToken ct = default) =>
            Task.FromResult(new BiosSafetySnapshot(
                OnAcPower: true,
                HasBattery: true,
                BatteryPercent: 100,
                BitLockerActive: false,
                BitLockerSuspended: false,
                HasElevation: true,
                PendingReboot: false));
    }

    private sealed class CountingProvider(string vendorId = "lenovo") : IBiosUpdateProvider
    {
        public string VendorId { get; } = vendorId;
        public string DisplayName => "Counting Vendor";
        public int Priority => 100;
        public BiosProviderCapabilities Capabilities { get; } = new(CanCheckLatest: true, CanInstall: true);
        public int LatestCalls;
        public Func<BiosSystemIdentity, BiosCurrentInfo, CancellationToken, Task<BiosLatestInfo>> OnGetLatest { get; set; } =
            (_, cur, _) => Task.FromResult(new BiosLatestInfo(BiosCheckStatus.UpToDate, "lenovo", cur.Version, Message: "BIOS is up to date."));

        public bool CanHandle(BiosSystemIdentity system) => true;

        public Task<BiosCurrentInfo> GetCurrentVersionAsync(BiosSystemIdentity system, CancellationToken ct = default) =>
            Task.FromResult(system.CurrentBios with { ProviderId = VendorId });

        public Task<BiosLatestInfo> GetLatestVersionAsync(BiosSystemIdentity system, BiosCurrentInfo current, CancellationToken ct = default)
        {
            Interlocked.Increment(ref LatestCalls);
            return OnGetLatest(system, current, ct);
        }

        public Task<BiosInstallResult> InstallAsync(BiosInstallRequest request, IProgress<BiosInstallProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(BiosInstallResult.StagedForReboot(request.Current.Version, request.Target.LatestVersion, message: "Staged"));
    }

    private static BiosSystemIdentity System(string version = "N3AET80W", string os = "Windows 11 Pro 24H2") =>
        new("LENOVO", "21CB000AUS", "LENOVO_MT_21CB", "LENOVO", "21CB", "SDK0T76461", "SN123", os, "X64",
            new BiosCurrentInfo("LENOVO", version, FirmwareMode: BiosFirmwareMode.Uefi, ProviderId: "lenovo"));

    [Fact]
    public async Task Repeat_check_with_same_identity_hits_12h_cache_without_re_querying_provider()
    {
        var clock = new MutableClock(new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero));
        var probe = new MutableProbe(System());
        var provider = new CountingProvider();
        var service = new BiosUpdateService(probe, new StaticSafetyProbe(), [provider], timeProvider: clock);

        var first = await service.CheckForUpdateAsync();
        clock.Advance(TimeSpan.FromHours(11));
        var second = await service.CheckForUpdateAsync();

        Assert.Equal(1, provider.LatestCalls);
        Assert.Equal(2, probe.ProbeCalls);
        Assert.Equal(first.Latest.Status, second.Latest.Status);
        Assert.Equal(first.Latest.LatestVersion, second.Latest.LatestVersion);

        clock.Advance(TimeSpan.FromHours(2));
        await service.CheckForUpdateAsync();
        Assert.Equal(2, provider.LatestCalls);
    }

    [Fact]
    public async Task New_bios_version_misses_cache()
    {
        var clock = new MutableClock(new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero));
        var probe = new MutableProbe(System("N3AET80W"));
        var provider = new CountingProvider();
        var service = new BiosUpdateService(probe, new StaticSafetyProbe(), [provider], timeProvider: clock);

        await service.CheckForUpdateAsync();
        probe.Current = System("N3AET81W");
        await service.CheckForUpdateAsync();

        Assert.Equal(2, provider.LatestCalls);
    }

    [Fact]
    public async Task Transient_failure_expires_after_one_minute()
    {
        var clock = new MutableClock(new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero));
        var probe = new MutableProbe(System());
        var provider = new CountingProvider
        {
            OnGetLatest = (_, _, _) => Task.FromResult(BiosLatestInfo.Offline("lenovo", "Catalog unreachable.")),
        };
        var service = new BiosUpdateService(probe, new StaticSafetyProbe(), [provider], timeProvider: clock);

        var r1 = await service.CheckForUpdateAsync();
        Assert.Equal(BiosCheckStatus.Offline, r1.Latest.Status);
        clock.Advance(TimeSpan.FromSeconds(30));
        await service.CheckForUpdateAsync();
        Assert.Equal(1, provider.LatestCalls);

        clock.Advance(TimeSpan.FromSeconds(35));
        provider.OnGetLatest = (_, cur, _) => Task.FromResult(new BiosLatestInfo(BiosCheckStatus.UpToDate, "lenovo", cur.Version, Message: "Up to date."));
        var r3 = await service.CheckForUpdateAsync();
        Assert.Equal(2, provider.LatestCalls);
        Assert.Equal(BiosCheckStatus.UpToDate, r3.Latest.Status);
    }

    [Fact]
    public async Task ForceRefresh_and_install_bypass_or_invalidate_cache()
    {
        var clock = new MutableClock(new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero));
        var probe = new MutableProbe(System("N3AET80W"));
        var provider = new CountingProvider
        {
            OnGetLatest = (_, _, _) => Task.FromResult(new BiosLatestInfo(BiosCheckStatus.UpdateAvailable, "lenovo", "N3AET82W", Message: "Update available")),
        };
        var service = new BiosUpdateService(probe, new StaticSafetyProbe(), [provider], timeProvider: clock);

        var cached = await service.CheckForUpdateAsync();
        Assert.Equal(1, provider.LatestCalls);

        var forced = await service.CheckForUpdateAsync(forceRefresh: true);
        Assert.Equal(2, provider.LatestCalls);
        Assert.Equal("N3AET82W", forced.Latest.LatestVersion);

        var install = await service.InstallUpdateAsync(new BiosInstallRequest(
            cached.System, cached.Current, cached.Latest, Approved: true, ApprovedBy: "tech", AllowReboot: false, SuspendBitLocker: false));
        Assert.True(install.Succeeded);

        // Post-install check must miss the invalidated cache.
        await service.CheckForUpdateAsync();
        Assert.Equal(3, provider.LatestCalls);
    }

    [Fact]
    public async Task Concurrent_checks_for_same_identity_coalesce_into_one_provider_lookup()
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var probe = new MutableProbe(System());
        var provider = new CountingProvider
        {
            OnGetLatest = async (_, cur, ct) =>
            {
                entered.TrySetResult();
                await gate.Task.WaitAsync(ct);
                return new BiosLatestInfo(BiosCheckStatus.UpToDate, "lenovo", cur.Version, Message: "Up to date");
            },
        };
        var service = new BiosUpdateService(probe, new StaticSafetyProbe(), [provider]);

        var t1 = service.CheckForUpdateAsync();
        await entered.Task;
        var t2 = service.CheckForUpdateAsync();
        gate.SetResult();

        var results = await Task.WhenAll(t1, t2);
        Assert.Equal(1, provider.LatestCalls);
        Assert.All(results, r => Assert.Equal(BiosCheckStatus.UpToDate, r.Latest.Status));
    }
}
