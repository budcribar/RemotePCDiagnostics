using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Drivers;
using RemotePCDiagnostics.Core.Metrics;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Tests;

/// <summary>The scheduled pass's driver check: which PCs have newer drivers, for the portal's Needs attention list.</summary>
public sealed class DriverUpdatesProbeTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("driver-updates-").FullName;
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private static PendingUpdate Windows(string title, bool driver = true) => new(title, title, "", driver, "Drivers", 0, false, false, "", "");
    private static PendingUpdateList Offers(params PendingUpdate[] updates) => new(updates, RebootRequired: false, CheckedOnline: true);
    private static VendorDriverUpdate Maker(string title, string version, string package = "sp1", bool? present = true) =>
        new(title, "Driver", "1.0", version, null, "https://example.test/a.exe", PackageId: package, HardwarePresent: present);

    private static async Task<DiagnosticResult> Measure(PendingUpdateList? windows, VendorDriverScan? maker, VendorDriverInstallLog? installs = null) =>
        Assert.Single(await new DriverUpdatesProbe(_ => Task.FromResult(windows), _ => Task.FromResult(maker), installs).MeasureAsync(Ct));

    private static double? Count(DiagnosticResult r) =>
        (r.Payload as IKeyMetrics)?.KeyMetrics?.SingleOrDefault(m => m.Id == DriverUpdatesProbe.MetricId)?.Value;

    [Fact]
    public async Task CountsAndNamesWhatWindowsUpdateAndTheMakerOffer()
    {
        var r = await Measure(Offers(Windows("Brother Extension 2.2"), Windows("A cumulative update", driver: false)),
            new("HP", [Maker("HP Audio", "6.1"), Maker("Not in this PC", "9", "sp2", present: false)], 5));

        Assert.Equal(ModuleSlugs.DeviceDrivers, r.ModuleName);
        Assert.Equal(DiagnosticStatus.Ok, r.Status);
        Assert.Equal(2, Count(r));
        Assert.Equal("2 driver updates: Brother Extension 2.2, HP Audio 6.1", r.Message);
    }

    [Fact]
    public async Task NoneIsReportedOnlyWhenEveryoneAnswered()
    {
        var none = await Measure(Offers(), new("HP", [], 5));
        Assert.Equal(0, Count(none));
        Assert.Equal("No driver updates waiting", none.Message);
        Assert.Equal(0, Count(await Measure(Offers(), null))); // no catalog for this maker

        var noWindows = await Measure(null, new("HP", [], 5));
        Assert.Null(Count(noWindows));
        Assert.Contains("Windows Update couldn't be asked", noWindows.Message);
        var noMaker = await Measure(Offers(), VendorDriverScan.Failed("HP", "Couldn't reach HP's driver catalog."));
        Assert.Null(Count(noMaker));
        Assert.Contains("HP couldn't be asked", noMaker.Message);

        // Updates that were found still count when the other side didn't answer.
        var found = await Measure(Offers(Windows("Intel System 3.1")), VendorDriverScan.Failed("HP", "offline"));
        Assert.Equal(1, Count(found));
        Assert.Equal("1 driver update: Intel System 3.1 (HP couldn't be asked)", found.Message);
    }

    [Fact]
    public async Task ASourceThatThrowsIsUnknown_NotNone()
    {
        var probe = new DriverUpdatesProbe(_ => throw new InvalidOperationException("no COM"), _ => Task.FromResult<VendorDriverScan?>(null));
        var r = Assert.Single(await probe.MeasureAsync(Ct));
        Assert.Null(Count(r));
    }

    [Fact]
    public async Task APackageTheAgentTriedWithoutEffectIsNotReportedAgain()
    {
        var path = Path.Combine(_dir, AgentVendorInstalls.FileName);
        const string answer = """{"vendor":"HP","packageId":"sp1","exitCode":0,"rebootRequired":false,"method":"vendorInstaller","outcome":"already_current","outcomeReason":"same version"}""";
        AgentVendorInstalls.Remember(new ProcessResult(0, answer, ""), "ab", path);

        var scan = new VendorDriverScan("HP", [Maker("HP Audio", "6.1", "sp1"), Maker("HP Dock", "2.0", "sp2")], 5);
        var r = await Measure(Offers(), scan, AgentVendorInstalls.Load(path: path));
        Assert.Equal(1, Count(r));
        Assert.Equal("1 driver update: HP Dock 2.0", r.Message);
    }

    [Fact]
    public void ALongListIsCutAtAWholeName()
    {
        var names = Enumerable.Range(1, 40).Select(i => $"Some Vendor Driver Number {i}").ToList();
        var text = DriverUpdatesProbe.Summary(names.Count, names, []);
        Assert.InRange(text.Length, 200, 300);
        Assert.StartsWith("40 driver updates: Some Vendor Driver Number 1, ", text);
        Assert.EndsWith(" more", text);
    }

    [Fact]
    public async Task ThePassMeasuresDriversOnlyWhenAdminPickedThem()
    {
        Assert.DoesNotContain(ModuleSlugs.DeviceDrivers, MetricsSchedule.Default.Checks);
        Assert.DoesNotContain(ModuleSlugs.DeviceDrivers, MetricsSchedule.From(1, true, 1440, []).Checks);
        var picked = MetricsSchedule.From(2, true, 1440, [ModuleSlugs.DeviceDrivers]);
        Assert.Equal([ModuleSlugs.DeviceDrivers], picked.Checks);

        var outbox = new MetricsOutbox(null);
        var probes = new CoreMetricsProbes(null, null, driverUpdates: new(_ => Task.FromResult<PendingUpdateList?>(Offers(Windows("Intel System 3.1"))), _ => Task.FromResult<VendorDriverScan?>(null)));
        Assert.Equal(1, await new ScheduledMetricsPass(probes, outbox, null, "1.0").RunAsync(picked, Ct));
        var run = Assert.Single(outbox.NextBatch());
        Assert.Equal("1 driver update: Intel System 3.1", run.Summary);
        Assert.Equal((DriverUpdatesProbe.MetricId, 1d), (run.Metrics.Single().Id, run.Metrics.Single().Value));
    }
}
