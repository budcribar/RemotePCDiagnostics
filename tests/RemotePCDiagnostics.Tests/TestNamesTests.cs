using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.TestPlan;

namespace RemotePCDiagnostics.Tests;

/// <summary>A test is called by its declared name everywhere (the QA certificate, the QA page, the Interactive tests page), never a synonym.</summary>
public class TestNamesTests
{
    [Fact]
    public void Every_test_is_a_registered_module_and_uses_its_declared_name()
    {
        var (modules, catalog) = CheckConsistencyTests.LoadBundled();
        foreach (var test in TestCatalog.All)
        {
            Assert.Single(test.Modules);
            var module = modules.SingleOrDefault(m => string.Equals(m.Name, test.Modules[0], StringComparison.OrdinalIgnoreCase));
            Assert.NotNull(module);
            Assert.Same(module, catalog.ModuleFor(module.Id));
            Assert.Equal(module.Id, catalog.Find(test.Modules[0])!.Id);
            var expected = RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(module.Name, module.DisplayName);
            Assert.Equal(expected, TestNames.ForTest(test));
            Assert.Equal(expected, TestNames.ForTest(test, catalog));
        }
    }

    [Fact]
    public void Every_catalog_test_name_matches_its_registered_module_name()
    {
        var (_, catalog) = CheckConsistencyTests.LoadBundled();
        foreach (var test in TestCatalog.All)
            Assert.Equal(catalog.ModuleFor(catalog.Find(test.Modules.Single())!.Id)!.DisplayName, TestNames.ForTest(test, catalog));
    }

    [Fact]
    public void The_webcam_row_on_the_qa_certificate_is_the_webcam_modules_declared_name()
    {
        var declared = BuiltInModules.Find(ModuleSlugs.Webcam)!.DisplayName;
        Assert.Equal("Webcam test", declared);
        Assert.Equal(declared, HardwareQaCertificate.Groups.SelectMany(g => g.Items).Single(i => i.Id == "webcam").Label);
        Assert.Equal(declared, HardwareQaCertificate.Capture(new ResultStore(), "BENCH").Items.Single(i => i.Id == "webcam").Label);
    }

    [Fact]
    public void Certificate_capture_uses_the_registered_module_catalog_for_names()
    {
        var (modules, catalog) = CheckConsistencyTests.LoadBundled();
        var webcam = modules.Single(m => m.Name == ModuleSlugs.Webcam);
        var expected = RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(webcam.Name, catalog.ModuleFor(webcam.Id)!.DisplayName);
        var snapshot = HardwareQaCertificate.Capture(new ResultStore(), "BENCH", catalog: catalog);
        Assert.Equal(expected, snapshot.Items.Single(i => i.Id == "webcam").Label);
    }

    [Fact]
    public void Every_qa_certificate_row_is_named_by_the_test_that_fills_it()
    {
        foreach (var item in HardwareQaCertificate.Groups.SelectMany(g => g.Items))
        {
            Assert.NotNull(TestCatalog.FindByEffectiveCertItem(item.Id));
            Assert.Equal(TestNames.ForCertItem(item.Id), item.Label);
        }

        var extras = TestCatalog.All.Where(t => t.CertItem is null).Select(TestCatalog.EffectiveCertItemId).ToList();
        foreach (var item in HardwareQaCertificate.SelectableGroups(extras).SelectMany(g => g.Items))
            Assert.Equal(TestNames.ForCertItem(item.Id), item.Label);

        foreach (var item in HardwareQaCertificate.Capture(new ResultStore(), "BENCH", includeNpuWhenNotRun: true).Items)
            Assert.Equal(TestNames.ForCertItem(item.Id), item.Label);
    }
}
