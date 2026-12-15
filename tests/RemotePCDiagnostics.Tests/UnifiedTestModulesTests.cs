using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.TestPlan;

namespace RemotePCDiagnostics.Tests;

public sealed class UnifiedTestModulesTests
{
    [Fact]
    public async Task Keyboard_module_waits_for_the_person_and_records_the_outcome_in_the_shared_store()
    {
        var qa = new PhysicalBenchQaService();
        var module = new KeyboardTestModule(qa, true);
        var store = new ResultStore();
        var diagnostics = new DiagnosticsService(store, [module], new ModuleCatalog());

        var run = diagnostics.RunAsync(ModuleSlugs.KeyboardTest);
        for (var attempt = 0; attempt < 100 && !module.IsWaitingForPerson; attempt++) await Task.Delay(5);
        Assert.True(module.IsWaitingForPerson);
        Assert.Equal(DiagnosticStatus.Running, store.Get(ModuleSlugs.KeyboardTest).Status);

        qa.Update(s => s with { UniqueKeysPressed = 86, PeakKeyRollover = 6 });
        Assert.Equal(DiagnosticStatus.Running, store.Get(ModuleSlugs.KeyboardTest).Status);
        Assert.Equal(86, Assert.IsType<PhysicalBenchQaSnapshot>(store.Get(ModuleSlugs.KeyboardTest).Payload).UniqueKeysPressed);

        qa.Update(s => s with
        {
            KeyboardOutcome = PhysicalCheckOutcome.Passed,
        });

        var result = await run;
        Assert.Equal(DiagnosticStatus.Ok, result.Status);
        Assert.Equal(DiagnosticStatus.Ok, store.Get(ModuleSlugs.KeyboardTest).Status);
        Assert.Equal(86, Assert.IsType<PhysicalBenchQaSnapshot>(store.Get(ModuleSlugs.KeyboardTest).Payload).UniqueKeysPressed);
        Assert.False(module.IsWaitingForPerson);

        qa.Update(s => s with { KeyboardOutcome = PhysicalCheckOutcome.Failed });
        Assert.Equal(DiagnosticStatus.Error, store.Get(ModuleSlugs.KeyboardTest).Status);
    }

    [Fact]
    public async Task Windows_integrity_module_runs_both_scans_and_combines_their_results()
    {
        var calls = new List<string>();
        var launcher = new ScriptedLauncher((exe, _) =>
        {
            var name = Path.GetFileName(exe);
            calls.Add(name);
            return name.Equals("dism.exe", StringComparison.OrdinalIgnoreCase)
                ? ScriptedLauncher.Ok("No component store corruption detected.\nThe operation completed successfully.")
                : ScriptedLauncher.Ok("Windows Resource Protection found integrity violations.");
        });
        var commands = new SystemCommandRunner(launcher, isProcessElevated: () => true);
        var module = new WindowsIntegrityDiagnosticModule(new DismScanHealthModule(commands) { FindImages = () => [] }, new SfcVerifyOnlyModule(commands));

        var result = await module.RefreshAsync(null);

        Assert.Equal(["dism.exe", "sfc.exe"], calls);
        Assert.Equal(DiagnosticStatus.Warning, result.Status);
        var details = Assert.IsType<WindowsIntegrityResults>(result.Payload);
        Assert.Equal(DiagnosticStatus.Ok, details.Dism.Status);
        Assert.Equal(DiagnosticStatus.Warning, details.Sfc!.Status);
    }

    [Fact]
    public void Every_test_has_one_module_and_the_certificate_titles_match_it()
    {
        var (modules, catalog) = CheckConsistencyTests.LoadBundled();
        Assert.All(TestCatalog.All, test =>
        {
            var module = Assert.Single(modules, m => string.Equals(m.Name, Assert.Single(test.Modules), StringComparison.OrdinalIgnoreCase));
            Assert.Equal(module.DisplayName, TestNames.ForTest(test, catalog));
        });

        foreach (var item in HardwareQaCertificate.Groups.SelectMany(g => g.Items))
        {
            var test = TestCatalog.FindByEffectiveCertItem(item.Id);
            Assert.NotNull(test);
            var module = catalog.ModuleFor(catalog.Find(test.Modules.Single())!.Id)!;
            Assert.Equal(module.DisplayName, item.Label);
        }
    }
}
