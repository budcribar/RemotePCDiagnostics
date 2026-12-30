using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Tests;

public sealed class BenchmarkFixesTests
{
    private static BenchmarkRun Run(BenchmarkConditions conditions, params BenchmarkKind[] kinds) =>
        new(BenchmarkPhase.Before, DateTimeOffset.UtcNow, conditions, kinds.Select(k => new BenchmarkMeasurement(k, [10])).ToList());

    private static readonly BenchmarkConditions Healthy = new(false, 50, "Balanced", AcMaxProcessorStatePercent: 100);

    private static IReadOnlyList<WorkflowFix> Fixes(DiagnosticResult found) => FixCatalog.Build([found], []);

    private static BenchmarkDns Dns(double now, double cloudflare, string servers = "192.168.1.1") => new("Wi-Fi", servers,
        new(new("Router", servers, now, 12, 12), new("Cloudflare", "1.1.1.1", cloudflare, 12, 12), new("Google", "8.8.8.8", null, 0, 12)));

    [Fact]
    public void A_healthy_PC_gets_none() =>
        Assert.Empty(Fixes(BenchmarkFixes.Find(Run(Healthy, Enum.GetValues<BenchmarkKind>()), new(HasDevEnvironment: true), Dns(10, 9.5))));

    [Fact]
    public void Processor_fixes_need_a_processor_test_and_the_problem()
    {
        var slowed = new BenchmarkConditions(false, 50, "Power saver", AcMaxProcessorStatePercent: 80);
        Assert.Equal([RemediationKind.ResetMaxProcessorState, RemediationKind.SetBalancedPowerPlan],
            Fixes(BenchmarkFixes.Find(Run(slowed, BenchmarkKind.CpuMulti), new())).Select(f => f.Remediation!.Kind));
        Assert.Empty(Fixes(BenchmarkFixes.Find(Run(slowed, BenchmarkKind.DiskLatency), new())));
    }

    [Fact]
    public void Public_DNS_is_offered_when_lookups_were_measured_and_it_is_faster_here()
    {
        var measured = Run(Healthy, BenchmarkKind.DnsLookup);
        var fix = Assert.Single(Fixes(BenchmarkFixes.Find(measured, new(), Dns(40, 10))));
        Assert.Equal((RemediationKind.SetPublicDns, "Wi-Fi"), (fix.Remediation!.Kind, fix.Remediation.Target));
        Assert.Empty(Fixes(BenchmarkFixes.Find(measured, new(), Dns(40, 10, "1.1.1.1"))));
        Assert.Empty(Fixes(BenchmarkFixes.Find(measured, new())));
        Assert.Empty(Fixes(BenchmarkFixes.Find(Run(Healthy, BenchmarkKind.CpuSingle), new(), Dns(40, 10))));
    }

    [Fact]
    public void Dev_Drive_is_offered_unticked_after_a_build_test_where_the_PC_can_have_one()
    {
        var cache = new PackageCacheInfo(DevDrivePackageCaches.WritableSpecs.First(s => s.PureCache), @"C:\Users\dev\.nuget\packages", false, false, 1024);
        var none = new BenchmarkImprovementContext(HasDevEnvironment: true, PackageCaches: [cache]);
        var built = Run(Healthy, BenchmarkKind.DeveloperCSharp);
        var fix = Assert.Single(Fixes(BenchmarkFixes.Find(built, none, canCreateDevDrive: true))); // the caches can only move once it is there
        Assert.Equal((RemediationKind.CreatePersistentDevDrive, false, true), (fix.Remediation!.Kind, fix.DefaultOn, fix.NeedsAdmin));
        Assert.Empty(Fixes(BenchmarkFixes.Find(built, none)));
        Assert.Empty(Fixes(BenchmarkFixes.Find(Run(Healthy, BenchmarkKind.CpuSingle), none, canCreateDevDrive: true)));

        var move = Assert.Single(Fixes(BenchmarkFixes.Find(built, none with { ExistingDevDriveRoot = "D:\\" }, canCreateDevDrive: true)));
        Assert.Equal(RemediationKind.MovePackageCacheToDevDrive, move.Remediation!.Kind);
        Assert.Empty(Fixes(BenchmarkFixes.Find(built, none with { ExistingDevDriveRoot = "D:\\", PackageCaches = [cache with { OnDevDrive = true }] })));
    }
}
