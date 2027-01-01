using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Core.Benchmarks;

/// <summary>The DNS servers this PC uses, timed against the public ones, and the adapter they are set on.</summary>
public sealed record BenchmarkDns(string Adapter, string? Servers, DnsComparison Comparison);

/// <summary>
/// The fixes a service offers because of what its benchmark measured: only for a test that ran, and only when this PC has the problem.
/// They are written like a check's report, so <see cref="FixCatalog"/> lists each fix once, whether a check or the benchmark found it.
/// The Benchmark page's own list (<see cref="BenchmarkImprovements"/>) is for trying one change at a time.
/// </summary>
public static class BenchmarkFixes
{
    private static readonly BenchmarkKind[] ProcessorKinds =
        [BenchmarkKind.CpuSingle, BenchmarkKind.CpuMulti, BenchmarkKind.ProgramStart, BenchmarkKind.Speedometer, BenchmarkKind.DeveloperCSharp];

    /// <param name="canCreateDevDrive">Windows, its policy, the Agent and the free space allow a Dev Drive.</param>
    public static DiagnosticResult Find(BenchmarkRun run, BenchmarkImprovementContext pc, BenchmarkDns? dns = null, bool canCreateDevDrive = false)
    {
        var actions = new List<AreaAction>();
        bool Ran(BenchmarkKind kind) => run.Get(kind)?.Median is not null;

        if (ProcessorKinds.Any(Ran))
        {
            // The same targets as the battery and power check's fixes.
            if (PowerPlanNames.IsPowerSaver(run.Conditions.PowerPlan))
                actions.Add(new(RemediationKind.SetBalancedPowerPlan, "Switch to Balanced", RemediationService.BalancedPlanGuid, "Power plan"));
            if (run.Conditions.AcMaxProcessorStatePercent is >= 0 and < 100)
                actions.Add(new(RemediationKind.ResetMaxProcessorState, "Set max processor state to 100%", "", "Maximum processor state (AC)"));
        }

        if (Ran(BenchmarkKind.DnsLookup) && dns is { Comparison: { PublicIsFaster: true } times } && !DnsSpeedTest.IsPublicAlready(dns.Servers))
            actions.Add(new(RemediationKind.SetPublicDns, Localization.CoreText.L("Core.Bench.DnsActionLabel", $"{times.Best!.MedianMs:0}", $"{times.Current.MedianMs:0}"), dns.Adapter, dns.Adapter));

        if (Ran(BenchmarkKind.DeveloperCSharp))
        {
            var improvements = BenchmarkImprovements.ForGoal(BenchmarkGoals.Build, pc);
            actions.AddRange(improvements.Where(i => !i.AlreadyApplied && i.Action.Kind switch
            {
                RemediationKind.CreatePersistentDevDrive => canCreateDevDrive,
                RemediationKind.MovePackageCacheToDevDrive => !i.RequiresDevDrive && !string.IsNullOrWhiteSpace(pc.ExistingDevDriveRoot),
                _ => false,
            }).Select(i => i.Action));
        }

        var card = new AreaCard("benchmark-fixes", "Benchmark", actions.Count > 0 ? AreaLevel.Warning : AreaLevel.Ok, "", "", [], [], Actions: actions);
        return new(ModuleSlugs.Benchmark, DiagnosticStatus.Ok, "", run.TimeUtc, new AreaReport([card], "", DiagnosticStatus.Ok));
    }
}
