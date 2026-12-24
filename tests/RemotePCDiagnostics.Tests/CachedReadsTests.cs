using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Drivers;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

/// <summary>An Agent whose driver list the test changes. Only the driver snapshot answers.</summary>
internal sealed class ChangingDriverReads : IAgentDomainReadSource
{
    public string Version { get; set; } = "1.0.0.0";
    public string? Problem { get; set; }
    public int Reads { get; private set; }

    public Task<DomainReadSnapshot<DeviceDriversData>> ReadDeviceDriversAsync(CancellationToken ct = default)
    {
        Reads++;
        return Task.FromResult(new DomainReadSnapshot<DeviceDriversData>(Problem is null,
            new DeviceDriversData([], [new DeviceDriverFact("Audio", "PCI\\VEN_1&DEV_1", "MEDIA", "Realtek", "Realtek", Version, "2026", true, "OK", 0, [])], [], []),
            Problem is null ? [] : [new DomainReadProblem("problem_devices", Problem)]));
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

/// <summary>What the app keeps for reuse, and when it lets go of it.</summary>
public sealed class CachedReadsTests
{
    private sealed class Clock : TimeProvider
    {
        private long _ticks = 1;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _ticks;
        public void Advance(double seconds) => _ticks += TimeSpan.FromSeconds(seconds).Ticks;
    }

    private const string DriversSql = "SELECT DriverVersion FROM Win32_PnPSignedDriver";

    private static async Task<string?> VersionAsync(IWmiSource wmi) =>
        (await wmi.QueryAsync(@"root\cimv2", DriversSql, TestContext.Current.CancellationToken)).Rows![0].Str("DriverVersion");

    [Fact]
    public async Task The_apps_wmi_source_passes_Invalidate_on_to_the_snapshots()
    {
        var reads = new ChangingDriverReads();
        IWmiSource wmi = new NotingWmiSource(new DomainSnapshotWmiAdapter(reads, clock: new Clock()));
        Assert.Equal("1.0.0.0", await VersionAsync(wmi));
        reads.Version = "2.0.0.0";
        Assert.Equal("1.0.0.0", await VersionAsync(wmi)); // reused
        wmi.Invalidate();
        Assert.Equal("2.0.0.0", await VersionAsync(wmi));
    }

    [Theory]
    [InlineData(null, 3, 1)] // a clean read is reused
    [InlineData(null, 21, 2)]
    [InlineData("The query timed out after 30s.", 1, 1)] // still one check's questions
    [InlineData("The query timed out after 30s.", 3, 2)] // may work now
    [InlineData("InvalidClass (0x80041010)", 3, 1)] // this PC doesn't have it: asking again changes nothing
    public async Task A_read_with_a_failed_field_is_only_kept_briefly(string? problem, double secondsLater, int reads)
    {
        var clock = new Clock();
        var source = new ChangingDriverReads { Problem = problem };
        var wmi = new DomainSnapshotWmiAdapter(source, clock: clock);
        await VersionAsync(wmi);
        clock.Advance(secondsLater);
        await VersionAsync(wmi);
        Assert.Equal(reads, source.Reads);
    }

    [Fact]
    public async Task A_catalog_caller_that_cancels_leaves_the_others_their_answer_and_the_cache_its_value()
    {
        var ct = TestContext.Current.CancellationToken;
        var cache = new VendorDriverCatalogCache();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = 0;
        async Task<string?> Fetch(CancellationToken t) { calls++; await release.Task.WaitAsync(t); return "catalog"; }

        using var first = new CancellationTokenSource();
        var one = cache.GetOrFetchAsync("k", Fetch, ct: first.Token);
        var two = cache.GetOrFetchAsync("k", Fetch, ct: ct);
        first.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => one);
        release.SetResult();
        Assert.Equal("catalog", await two);
        Assert.Equal("catalog", await cache.GetOrFetchAsync("k", Fetch, ct: ct));
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task A_failed_catalog_fetch_reaches_every_caller_and_the_next_one_tries_again()
    {
        var ct = TestContext.Current.CancellationToken;
        var cache = new VendorDriverCatalogCache();
        await Assert.ThrowsAsync<HttpRequestException>(() => cache.GetOrFetchAsync<string>("k", _ => throw new HttpRequestException("down"), ct: ct));
        Assert.Equal("up", await cache.GetOrFetchAsync<string>("k", _ => Task.FromResult<string?>("up"), ct: ct));
    }

    [Fact]
    public async Task A_catalog_read_from_disk_expires_when_the_file_does()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = Directory.CreateTempSubdirectory("rpcd-catalog-age-");
        try
        {
            var clock = new ManualClock(DateTimeOffset.UtcNow);
            var fetched = 0;
            Task<string?> Fetch(CancellationToken _) => Task.FromResult<string?>($"v{++fetched}");
            Task<string?> Read(VendorDriverCatalogCache c) => c.GetOrFetchAsync("k", Fetch, s => s, s => s, ct: ct);

            Assert.Equal("v1", await Read(new VendorDriverCatalogCache(dir.FullName, clock: clock)));
            clock.Advance(TimeSpan.FromHours(11));
            var later = new VendorDriverCatalogCache(dir.FullName, clock: clock);
            Assert.Equal("v1", await Read(later));
            clock.Advance(TimeSpan.FromHours(2)); // 13 hours old in all
            Assert.Equal("v2", await Read(later));
        }
        finally { dir.Delete(recursive: true); }
    }

    [Fact]
    public void The_card_says_Windows_Update_is_still_searching_instead_of_unavailable()
    {
        const string note = "Windows Update is still searching. Run this check again in a minute to see what it found.";
        foreach (var drivers in new[] { true, false })
        {
            var alone = PendingUpdates.Card(null, drivers, searching: true);
            Assert.Equal("Windows Update is still searching", alone.Headline);
            Assert.Equal(note, alone.EmptyText);
            Assert.Equal("Not available", PendingUpdates.Card(null, drivers).Headline);
        }
        var withMaker = PendingUpdates.Card(null, drivers: true, new VendorDriverScan("HP", [], Compared: 3), searching: true);
        Assert.Equal("Windows Update is still searching", withMaker.Headline);
        Assert.Equal("Windows Update is still searching", withMaker.Meta);
        Assert.StartsWith(note, withMaker.Note);
        Assert.DoesNotContain("couldn't be asked", withMaker.Note);
    }

    [Theory]
    [InlineData(0, "just now")]
    [InlineData(1, "1 minute ago")]
    [InlineData(14, "14 minutes ago")]
    public void The_driver_card_says_how_old_the_online_answer_is(int minutes, string ago)
    {
        var list = new PendingUpdateList([], RebootRequired: false, CheckedOnline: true, CheckedAt: DateTimeOffset.UtcNow - TimeSpan.FromMinutes(minutes) - TimeSpan.FromSeconds(5));
        var card = PendingUpdates.Card(list, drivers: true);
        Assert.Equal($"Checked online with Windows Update {ago}", card.Meta);
        Assert.Equal($"Windows Update was checked online {ago}.", card.Note);
        Assert.Contains($"checked online {ago}.", PendingUpdates.Card(list, drivers: true, new VendorDriverScan("HP", [], Compared: 3)).Note);
    }
}
