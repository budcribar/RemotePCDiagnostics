using RemotePCDiagnostics.Core.Checks;
using RemotePCDiagnostics.TestPlan;

namespace RemotePCDiagnostics.Tests;

/// <summary>Builds a PC's test settings from a shop list whose default preset ticks the tests behind the given QA certificate items.</summary>
internal static class TestPlanFixtures
{
    public static TestSettingsService QaTests(IEnumerable<string> certItems, string stage = QaStages.Final, string skipPassing = SkipPassingModes.Interactive,
        bool autoPointerOnBattery = true, bool cleanBootBeforeBenchmark = true)
    {
        var tests = certItems.Select(i => TestCatalog.ForCertItem(i)?.Id ?? throw new ArgumentException($"No test has the certificate row {i}."));
        var settings = new TestSettingsService(new MemoryTestSettingsStore());
        settings.ApplyShopPlan(new ShopTestPlan
        {
            Revision = 1,
            DefaultPresetId = "qa",
            Presets = [new TestPreset { Id = "qa", Name = "QA", Tests = tests.ToList() }],
            DefaultStage = stage,
            SkipPassing = skipPassing,
            AutoPointerOnBattery = autoPointerOnBattery,
            CleanBootBeforeBenchmark = cleanBootBeforeBenchmark,
        });
        return settings;
    }
}
