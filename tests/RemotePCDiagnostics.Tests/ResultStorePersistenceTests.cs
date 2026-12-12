using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Security;
using Xunit;

namespace RemotePCDiagnostics.Tests;

public sealed class ResultStorePersistenceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "rpcd-results-" + Guid.NewGuid().ToString("N"));
    private string FilePath => Path.Combine(_dir, "last-results.json");

    public void Dispose()
    {
        try { if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true); } catch { }
    }

    [Fact]
    public void Persists_and_restores_area_and_security_audit_results_across_restarts()
    {
        var now = DateTimeOffset.UtcNow;
        var runId = Guid.NewGuid();
        var store1 = new ResultStore();
        new ResultStorePersistence(FilePath).Attach(store1);

        var areaReport = new AreaReport(
            [new AreaCard("c1", "Test card", AreaLevel.Warning, "1 warning", "meta", ["Col"], [new AreaRow(AreaLevel.Warning, ["Val"])])],
            "1 warning found",
            DiagnosticStatus.Warning);
        store1.Set(new DiagnosticResult<AreaReport>(ModuleSlugs.Services, DiagnosticStatus.Warning, "1 warning found", now, areaReport) { RunId = runId });

        var auditReport = new SecurityAuditReport(
            [new AuditFinding("1620", "Device Guard", "HVCI", "Medium", "Not available", "2", AuditOutcome.Failed, false)],
            null);
        store1.Set(new DiagnosticResult<SecurityAuditReport>(ModuleSlugs.SecurityAudit, DiagnosticStatus.Error, "1 failed", now, auditReport));

        // Transient states must not overwrite persisted finished results or be saved.
        store1.Set(new DiagnosticResult(ModuleSlugs.Network, DiagnosticStatus.Running, "Running…", now));

        // Simulate restart: brand-new ResultStore loads from disk.
        var store2 = new ResultStore();
        var restored = new ResultStorePersistence(FilePath).Attach(store2);

        Assert.Equal(2, restored);
        var svc = store2.Get(ModuleSlugs.Services);
        Assert.Equal(DiagnosticStatus.Warning, svc.Status);
        Assert.Equal(runId, svc.RunId);
        var svcArea = Assert.IsType<AreaReport>(svc.Payload);
        Assert.Equal("1 warning found", svcArea.Summary);
        Assert.Single(svcArea.Cards);

        var audit = store2.Get(ModuleSlugs.SecurityAudit);
        Assert.Equal(DiagnosticStatus.Error, audit.Status);
        var auditPayload = Assert.IsType<SecurityAuditReport>(audit.Payload);
        Assert.Single(auditPayload.Findings);

        Assert.Equal(DiagnosticStatus.NotRun, store2.Get(ModuleSlugs.Network).Status);
    }

    [Fact]
    public void Skips_expired_entries_on_load()
    {
        var old = DateTimeOffset.UtcNow - TimeSpan.FromDays(10);
        var store1 = new ResultStore();
        var p1 = new ResultStorePersistence(FilePath, maxAge: TimeSpan.FromDays(30));
        p1.Attach(store1);
        store1.Set(new DiagnosticResult<AreaReport>(ModuleSlugs.Crashes, DiagnosticStatus.Ok, "No crashes", old,
            new AreaReport([], "No crashes", DiagnosticStatus.Ok)));

        var store2 = new ResultStore();
        var restored = new ResultStorePersistence(FilePath, maxAge: TimeSpan.FromDays(7)).LoadInto(store2);

        Assert.Equal(0, restored);
        Assert.Equal(DiagnosticStatus.NotRun, store2.Get(ModuleSlugs.Crashes).Status);
    }

    [Fact]
    public void Corrupt_file_does_not_crash_startup()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(FilePath, "{ not valid json");

        var store = new ResultStore();
        var restored = new ResultStorePersistence(FilePath).Attach(store);

        Assert.Equal(0, restored);
    }

    [Fact]
    public void Persists_and_restores_stress_thermal_series_across_restarts()
    {
        var now = DateTimeOffset.UtcNow;
        var store1 = new ResultStore();
        new ResultStorePersistence(FilePath).Attach(store1);

        var cpuSeries = new RemotePCDiagnostics.Core.Stress.StressThermalSeries(
            "CPU °C", 100, "Tj max (100 °C)", null, 60,
            [new(0, 48, null, 1800), new(60, 81, null, 3700)]);
        var cpuReport = new RemotePCDiagnostics.Core.Stress.CpuStressReport(
            RemotePCDiagnostics.Core.Stress.CpuStressOutcome.Passed, TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(60), 8, 90_000, 0, 81, 2000, 1980, true)
        {
            ThermalSeries = cpuSeries,
        };
        store1.Set(new DiagnosticResult<RemotePCDiagnostics.Core.Stress.CpuStressReport>(
            ModuleSlugs.CpuStress, DiagnosticStatus.Ok, "Healthy", now, cpuReport));

        var store2 = new ResultStore();
        var restored = new ResultStorePersistence(FilePath).Attach(store2);

        Assert.Equal(1, restored);
        var cpuRestored = store2.Get(ModuleSlugs.CpuStress);
        Assert.Equal(DiagnosticStatus.Ok, cpuRestored.Status);
        var thermalRep = Assert.IsAssignableFrom<RemotePCDiagnostics.Core.Stress.IThermalSeriesReport>(cpuRestored.Report());
        Assert.NotNull(thermalRep.ThermalSeries);
        Assert.Equal(2, thermalRep.ThermalSeries!.Samples!.Count);
        Assert.Equal(81, thermalRep.ThermalSeries.Samples[^1].PrimaryTempC);
    }
}
