using Bunit;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Checks;
using RemotePCDiagnostics.TestPlan;
using RemotePCDiagnostics.TestPlan.Components;

namespace RemotePCDiagnostics.Tests;

/// <summary>The benchmark's own tests in the shop's test list: the same list on the portal, the Benchmark page, a service and the certificate.</summary>
public class BenchmarkTestListTests : BunitContext
{
    private static readonly string[] NoSpeedometer = BenchmarkTestList.DefaultIds.Where(id => id != "Speedometer").ToArray();

    private static Dictionary<string, bool> Tick(string id, bool on) => new() { [BenchmarkTestList.TickId(id)] = on };

    [Fact]
    public void The_shared_list_is_the_Benchmark_pages_list()
    {
        Assert.Equal(Benchmarks.All.Select(b => (b.Kind.ToString(), b.Title)), BenchmarkTestList.All.Select(b => (b.Id, b.Title)));
        Assert.Equal(Benchmarks.DefaultEnabled.Order(), ShopBenchmarkTests.Kinds(BenchmarkTestList.DefaultIds).Order());
    }

    [Fact]
    public void A_list_saved_before_the_benchmark_tests_runs_the_default_ones_and_a_choice_survives_a_save()
    {
        Assert.Equal(BenchmarkTestList.DefaultIds, ShopTestPlan.BuiltIn.Normalized().DefaultPreset.EffectiveBenchmarkTests);

        var plan = new ShopTestPlan { Presets = [new() { Id = "a", Name = "A", Tests = [TestCatalog.Benchmark], BenchmarkTests = ["CpuMulti", "nope", "BootTime"] }] }.Normalized();
        var back = TestPlanJson.Deserialize<ShopTestPlan>(TestPlanJson.Serialize(plan))!.Normalized();
        Assert.Equal(["BootTime", "CpuMulti"], back.DefaultPreset.EffectiveBenchmarkTests);
        Assert.False(plan.SameContent(ShopTestPlan.BuiltIn));

        // A default test newer than the saved choice is added; one the shop left out isn't.
        var older = (plan with { KnownTests = TestCatalog.KnownIds.Where(id => id != BenchmarkTestList.TickId("Speedometer")).ToList() }).Normalized();
        Assert.Equal(["BootTime", "CpuMulti", "Speedometer"], older.DefaultPreset.EffectiveBenchmarkTests);
    }

    [Fact]
    public void A_PC_follows_the_shops_benchmark_tests_until_one_is_changed_here()
    {
        var shop = new ShopTestPlan { Presets = [BuiltInPresets.Standard with { BenchmarkTests = NoSpeedometer }] }.Normalized();
        var pc = new PcTestSettings().WithShop(shop);
        Assert.Equal(NoSpeedometer, pc.BenchmarkTests);

        var changed = PcTestSettingsJson.FromJson(PcTestSettingsJson.ToJson(pc.WithTests(Tick("Speedometer", true))))!;
        Assert.True(changed.IsChanged);
        Assert.Equal(BenchmarkTestList.DefaultIds, changed.BenchmarkTests);
        Assert.False(changed.WithTests(Tick("Speedometer", false)).IsChanged);
        Assert.Equal(NoSpeedometer, changed.Reset().BenchmarkTests);
        // The shop saves the same choice: this PC follows it again.
        Assert.False(changed.WithShop(ShopTestPlan.BuiltIn).IsChanged);

        // Unticking the last one turns the benchmark off; ticking one turns it on with just that one.
        var off = pc.WithTests(BenchmarkTestList.TickIds.ToDictionary(id => id, _ => false));
        Assert.False(off.IsOn(TestCatalog.Benchmark));
        Assert.Empty(off.BenchmarkTests);
        var one = off.WithTests(Tick("BootTime", true));
        Assert.True(one.IsOnCertificate(TestCatalog.Benchmark));
        Assert.Equal(["BootTime"], one.BenchmarkTests);
    }

    [Fact]
    public void The_portals_editor_lists_ticks_and_saves_them()
    {
        ShopTestPlan? saved = null;
        var cut = Render<ShopTestPlanEditor>(p => p.Add(e => e.Plan, ShopTestPlan.BuiltIn)
            .Add(e => e.OnSave, plan => { saved = plan; return Task.FromResult<(ShopTestPlan?, string?)>((plan, null)); }));
        Assert.Equal(BenchmarkTestList.All.Count, cut.FindAll("[data-bench-test]").Count);
        Assert.Equal("16 of 19", cut.Find("[data-testid='tp-count-certificate']").TextContent);

        cut.Find("[data-testid='tp-tick-bench-Speedometer']").Change(false);
        cut.Find("[data-testid='tp-tick-bench-DeveloperCSharp']").Change(true);
        Assert.Contains("tp-row-changed", cut.Find("[data-testid='tp-row-bench-Speedometer']").ClassList);
        cut.Find("[data-testid='tp-save']").Click();
        Assert.Equal([.. NoSpeedometer, "DeveloperCSharp"], saved!.DefaultPreset.BenchmarkTests!);

        cut.Find("[data-testid='tp-none-certificate']").Click();
        Assert.Equal("0 of 19", cut.Find("[data-testid='tp-count-certificate']").TextContent);
        Assert.Equal("false", cut.Find("[data-testid='tp-tick-Benchmark']").GetAttribute("data-enabled"));
        cut.Find("[data-testid='tp-all-certificate']").Click();
        Assert.Equal("19 of 19", cut.Find("[data-testid='tp-count-certificate']").TextContent);
        Assert.Equal("true", cut.Find("[data-testid='tp-tick-Benchmark']").GetAttribute("data-enabled"));
    }

    [Fact]
    public void Unavailable_tests_are_shown_but_excluded_from_group_counts()
    {
        var checksGroup = TestCatalog.Groups.Single(g => g.Id == "checks");
        var missingIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "WindowsMaintenance", "OfficeAddins", "StartupItems" };
        var allTicked = checksGroup.Tests.Select(t => t.Id).ToList();

        var cut = Render<TestChecklist>(p => p
            .Add(c => c.Ticked, allTicked)
            .Add(c => c.BenchmarkTicked, Array.Empty<string>())
            .Add(c => c.Availability, t => missingIds.Contains(t.Id) ? "Not on this PC" : null));

        var expected = checksGroup.Tests.Count - missingIds.Count;
        Assert.Equal($"{expected} of {expected}", cut.Find("[data-testid='tp-count-checks']").TextContent);
        Assert.Contains("Not on this PC", cut.Find("[data-testid='tp-row-OfficeAddins']").TextContent);
    }
}
