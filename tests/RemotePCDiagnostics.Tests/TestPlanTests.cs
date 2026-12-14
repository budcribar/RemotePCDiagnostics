using Bunit;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Checks;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.TestPlan;
using RemotePCDiagnostics.TestPlan.Components;

namespace RemotePCDiagnostics.Tests;

/// <summary>The shop's test list: one set of tests and presets for Checks, Stress, the Service workflow and the QA certificate.</summary>
public class TestPlanTests : BunitContext
{
    [Fact]
    public void Catalog_ids_are_unique_and_every_certificate_row_maps_back_to_its_test()
    {
        var ids = TestCatalog.All.Select(t => t.Id).ToList();
        Assert.Equal(ids.Count, ids.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        foreach (var t in TestCatalog.All.Where(t => t.CertItem is not null))
            Assert.Same(t, TestCatalog.ForCertItem(t.CertItem));

        // Every certificate row a PC can tick comes from one test (NPU is a stress test with its own row).
        foreach (var item in HardwareQaCertificate.AllSelectableItemIds)
            Assert.NotNull(TestCatalog.ForCertItem(item));
    }

    [Fact]
    public void Built_in_presets_tick_known_tests_and_quick_intake_runs_no_stress()
    {
        Assert.Equal([BuiltInPresets.StandardId, BuiltInPresets.LaptopId, BuiltInPresets.DesktopId, BuiltInPresets.QuickId],
            BuiltInPresets.All.Select(p => p.Id));
        foreach (var p in BuiltInPresets.All)
            Assert.All(p.Tests, id => Assert.NotNull(TestCatalog.Find(id)));
        var quick = BuiltInPresets.All.Single(p => p.Id == BuiltInPresets.QuickId);
        Assert.DoesNotContain(quick.Tests, id => TestCatalog.Find(id)!.Place == TestPlace.Stress);
        Assert.Contains(TestCatalog.KeyboardTest, BuiltInPresets.All.Single(p => p.Id == BuiltInPresets.LaptopId).Tests);
    }

    [Fact]
    public void Normalized_drops_unknown_tests_blank_presets_and_duplicate_ids_and_keeps_a_valid_default()
    {
        var plan = new ShopTestPlan
        {
            DefaultPresetId = "gone",
            Presets =
            [
                new TestPreset { Id = "Bench", Name = "  Bench   one ", Tests = ["Osquery", "Nope", "osquery"] },
                new TestPreset { Id = "bench", Name = "Bench two", Tests = ["Sound"] },
                new TestPreset { Id = "x", Name = "   " },
                new TestPreset { Id = "Bad id!", Name = "Quick Look" },
            ],
            DefaultStage = "INTAKE",
            SkipPassing = "weird",
        }.Normalized();

        Assert.Equal(["bench", "bench-2", "quick-look"], plan.Presets.Select(p => p.Id));
        Assert.Equal("Bench one", plan.Presets[0].Name);
        Assert.Equal(["Osquery"], plan.Presets[0].Tests);
        Assert.Equal("bench", plan.DefaultPresetId);
        Assert.Equal(QaStages.Intake, plan.DefaultStage);
        Assert.Equal(SkipPassingModes.Interactive, plan.SkipPassing);

        var empty = new ShopTestPlan { Presets = [] }.Normalized();
        Assert.Equal(BuiltInPresets.All.Select(p => p.Id), empty.Presets.Select(p => p.Id));
    }

    [Fact]
    public void A_PC_follows_its_preset_until_a_tick_changes_and_Reset_goes_back()
    {
        var pc = new PcTestSettings();
        Assert.Equal("RPCD standard", pc.DisplayName);
        Assert.False(pc.IsChanged);

        var quick = pc.WithPreset(BuiltInPresets.QuickId);
        Assert.Equal(BuiltInPresets.QuickId, quick.Preset!.Id);
        Assert.False(quick.IsOn("CpuStress"));

        var changed = quick.WithTest("CpuStress", true);
        Assert.True(changed.IsChanged);
        Assert.True(changed.IsOn("CpuStress"));

        // Unticking it again matches the preset: no longer "changed".
        Assert.False(changed.WithTest("CpuStress", false).IsChanged);

        var longer = quick.WithStressLength(StressLength.Extended);
        Assert.True(longer.IsChanged);
        Assert.Equal(StressLength.Extended, longer.StressLength);

        var reset = changed.WithStressLength(StressLength.Extended).Reset();
        Assert.False(reset.IsChanged);
        Assert.Equal(BuiltInPresets.QuickId, reset.Preset!.Id);

        // Picking the shop default is stored as "follow the default", so a new default reaches the PC.
        Assert.Null(quick.WithPreset(BuiltInPresets.StandardId).PresetId);
    }

    [Fact]
    public void A_new_shop_list_reaches_a_following_PC_and_a_changed_PC_keeps_its_ticks()
    {
        var shop = Plan(revision: 1, new TestPreset { Id = "bench", Name = "Bench", Tests = ["Osquery", "Sound"] });
        var follower = new PcTestSettings().WithShop(shop);
        Assert.Equal(["Osquery", "Sound"], follower.Tests);

        var edited = Plan(revision: 2, new TestPreset { Id = "bench", Name = "Bench", Tests = ["Osquery", "Network"] });
        Assert.Equal(["Network", "Osquery"], follower.WithShop(edited).Tests.Order());

        var changed = follower.WithTest("Crashes", true);
        var kept = changed.WithShop(edited);
        Assert.True(kept.IsChanged);
        Assert.Equal(["Crashes", "Osquery", "Sound"], kept.Tests.Order());

        // The preset was deleted: a following PC goes to the shop default; a changed one keeps its ticks as Custom.
        var other = Plan(revision: 3, new TestPreset { Id = "other", Name = "Other", Tests = ["Network"] });
        var onBench = new PcTestSettings().WithShop(Plan(1,
            new TestPreset { Id = "first", Name = "First", Tests = ["Sound"] },
            new TestPreset { Id = "bench", Name = "Bench", Tests = ["Osquery"] })).WithPreset("bench");
        Assert.Equal("Other", onBench.WithShop(other).DisplayName);
        var custom = onBench.WithTest("Sound", true).WithShop(other);
        Assert.Equal("Custom", custom.DisplayName);
        Assert.Equal(["Osquery", "Sound"], custom.Tests.Order());
    }

    [Fact]
    public void Settings_round_trip_through_json_with_string_enums()
    {
        var pc = new PcTestSettings().WithShop(Plan(4, new TestPreset { Id = "a", Name = "A", Tests = ["Osquery"], StressLength = StressLength.Extended }))
            with { Order = ["Sound", "Osquery"] };
        var json = PcTestSettingsJson.ToJson(pc);
        Assert.Contains("\"Extended\"", json, StringComparison.Ordinal);
        var back = PcTestSettingsJson.FromJson(json)!;
        Assert.Equal(4, back.Plan.Revision);
        Assert.Equal(StressLength.Extended, back.StressLength);
        Assert.Equal(["Sound", "Osquery"], back.Order);
        Assert.Null(PcTestSettingsJson.FromJson("{ not json"));
    }

    [Fact]
    public void The_service_never_puts_back_an_older_shop_list_the_Agent_replaced()
    {
        var store = new MemoryTestSettingsStore();
        var app = new TestSettingsService(store);
        app.ApplyShopPlan(Plan(1, new TestPreset { Id = "a", Name = "A", Tests = ["Osquery"] }));

        // The Agent saves version 2 into the same file while the app still holds version 1.
        ShopTestPlanSync.Apply(store, Plan(2, new TestPreset { Id = "a", Name = "A", Tests = ["Osquery", "Sound"] }));
        app.SetEnabled("Network", true);
        Assert.Equal(2, store.Saved!.Plan.Revision);

        // A picker drawn with version 1 saves its choice: the shop list stays version 2.
        var stale = new PcTestSettings().WithShop(Plan(1, new TestPreset { Id = "a", Name = "A", Tests = ["Osquery"] }));
        app.Replace(stale);
        Assert.Equal(2, store.Saved!.Plan.Revision);
        Assert.Equal(2, ShopTestPlanSync.SavedRevision(store));
    }

    [Fact]
    public void Sync_saves_only_when_the_list_changed_and_reports_the_saved_version()
    {
        var store = new MemoryTestSettingsStore();
        Assert.Equal(0, ShopTestPlanSync.SavedRevision(store));
        var plan = Plan(5, new TestPreset { Id = "a", Name = "A", Tests = ["Osquery"] });
        Assert.Equal(5, ShopTestPlanSync.Apply(store, plan));
        Assert.Equal(1, store.SaveCount);
        Assert.Equal(5, ShopTestPlanSync.Apply(store, plan));
        Assert.Equal(1, store.SaveCount);

        // The shop has no list (or left it): the PC goes back to the built-in presets.
        Assert.Equal(0, ShopTestPlanSync.Apply(store, null));
        Assert.Null(store.Saved!.Shop);
    }

    [Fact]
    public async Task Sync_downloads_the_list_with_the_shop_branding()
    {
        const string payload = """
            { "group": "acme", "active": true, "shopName": "Acme",
              "testPlan": { "revision": 9, "presets": [ { "id": "a", "name": "A", "tests": ["Sound"] } ], "defaultPresetId": "a" } }
            """;
        using var http = new HttpClient(new StubHandler(payload));
        var store = new MemoryTestSettingsStore();
        var saved = await ShopTestPlanSync.SyncAsync(new ShopRelayClient(http), new Uri("https://portal.example.test"), "acme", store,
            ct: Xunit.TestContext.Current.CancellationToken);
        Assert.Equal(9, saved);
        Assert.Equal(["Sound"], store.Saved!.Tests);
    }

    [Fact]
    public void QA_defaults_are_the_preset_tests_that_have_a_certificate_row()
    {
        var pc = new PcTestSettings().WithShop(Plan(1, new TestPreset { Id = "a", Name = "A", Tests = ["Osquery", "Sound", "CpuStress", "Benchmark"] })
            with { DefaultStage = QaStages.Intake, CleanBootBeforeBenchmark = false });
        var qa = ShopQaDefaults.From(pc);
        Assert.Equal(["benchmark", "cpu-stress", "hardware"], (qa.SelectedItems ?? []).Order());
        Assert.Equal(HardwareQaStage.Intake, qa.DefaultStage);
        Assert.False(qa.CleanBootBeforeBenchmark);
    }

    [Fact]
    public async Task Editor_marks_unsaved_changes_saves_and_shows_the_version_and_who_saved()
    {
        var saved = Plan(3, BuiltInPresets.All.ToArray()) with { UpdatedAt = new DateTimeOffset(2026, 12, 12, 10, 0, 0, TimeSpan.Zero), UpdatedBy = "Bud" };
        ShopTestPlan? sent = null;
        var cut = Render<ShopTestPlanEditor>(p => p
            .Add(x => x.Plan, saved)
            .Add(x => x.RolloutText, "12 of 14 PCs have it")
            .Add(x => x.FormatTime, t => "10:00 AM")
            .Add(x => x.OnSave, plan =>
            {
                sent = plan;
                return Task.FromResult<(ShopTestPlan?, string?)>((plan with { Revision = plan.Revision + 1, UpdatedBy = "Bud" }, null));
            }));

        Assert.Empty(cut.FindAll("[data-testid='tp-dirty']"));
        Assert.Contains("Version 3", cut.Find("[data-testid='tp-version']").TextContent);
        Assert.Contains("saved 10:00 AM by Bud", cut.Find("[data-testid='tp-version']").TextContent);
        Assert.Contains("12 of 14 PCs", cut.Find("[data-testid='tp-rollout']").TextContent);

        // Rename the default preset and untick a test: unsaved, with Save and Discard.
        await cut.InvokeAsync(() => cut.Find("[data-testid='tp-name']").Change("Our standard"));
        await cut.InvokeAsync(() => cut.Find("[data-testid='tp-tick-Sound']").Change(false));
        Assert.Equal("true", cut.Find("[data-testid='tp-editor']").GetAttribute("data-dirty"));
        Assert.NotNull(cut.Find("[data-testid='tp-dirty']"));

        await cut.InvokeAsync(() => cut.Find("[data-testid='tp-save']").Click());
        Assert.NotNull(sent);
        Assert.Equal(3, sent!.Revision);
        Assert.Equal("Our standard", sent.DefaultPreset.Name);
        Assert.DoesNotContain("Sound", sent.DefaultPreset.Tests);
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='tp-saved']")));
        Assert.Contains("Version 4", cut.Find("[data-testid='tp-version']").TextContent);
        Assert.Empty(cut.FindAll("[data-testid='tp-dirty']"));
    }

    [Fact]
    public async Task Editor_adds_renames_deletes_and_discards_presets_and_shows_save_errors()
    {
        var cut = Render<ShopTestPlanEditor>(p => p
            .Add(x => x.Plan, ShopTestPlan.BuiltIn)
            .Add(x => x.OnSave, _ => Task.FromResult<(ShopTestPlan?, string?)>((null, "Someone else saved a newer version."))));
        Assert.Contains("Built-in defaults", cut.Find("[data-testid='tp-version']").TextContent);

        await cut.InvokeAsync(() => cut.Find("[data-testid='tp-new']").Click());
        Assert.Equal(5, cut.FindAll("[data-testid='tp-preset'] option").Count);
        await cut.InvokeAsync(() => cut.Find("[data-testid='tp-make-default']").Click());
        await cut.InvokeAsync(() => cut.Find("[data-testid='tp-delete']").Click());
        Assert.Equal(4, cut.FindAll("[data-testid='tp-preset'] option").Count);

        await cut.InvokeAsync(() => cut.Find("[data-testid='tp-clean-boot']").Change(false));
        await cut.InvokeAsync(() => cut.Find("[data-testid='tp-save']").Click());
        Assert.Contains("newer version", cut.Find("[data-testid='tp-error']").TextContent);
        Assert.NotNull(cut.Find("[data-testid='tp-dirty']"));

        await cut.InvokeAsync(() => cut.Find("[data-testid='tp-discard']").Click());
        Assert.Empty(cut.FindAll("[data-testid='tp-dirty']"));
        Assert.True(cut.Find("[data-testid='tp-clean-boot']").HasAttribute("checked"));
    }

    [Fact]
    public async Task Picker_saves_on_the_PC_says_so_and_offers_Reset_once_changed()
    {
        var settings = new TestSettingsService(new MemoryTestSettingsStore());
        var cut = Render<PcTestPicker>(p => p
            .Add(x => x.Settings, settings.Settings)
            .Add(x => x.OnChange, (PcTestSettings next) => settings.Replace(next)));

        Assert.Empty(cut.FindAll("[data-testid='tp-reset']"));
        await cut.InvokeAsync(() => cut.Find("[data-testid='tp-tick-Sound']").Change(false));
        cut.Render(p => p.Add(x => x.Settings, settings.Settings));
        Assert.Equal("true", cut.Find("[data-testid='tp-picker']").GetAttribute("data-changed"));
        Assert.Contains("Differs from RPCD standard", cut.Find("[data-testid='tp-changed']").TextContent);
        Assert.NotNull(cut.Find("[data-testid='tp-saved']"));

        await cut.InvokeAsync(() => cut.Find("[data-testid='tp-reset']").Click());
        cut.Render(p => p.Add(x => x.Settings, settings.Settings));
        Assert.False(settings.Settings.IsChanged);
        Assert.Empty(cut.FindAll("[data-testid='tp-reset']"));
    }

    [Fact]
    public async Task Editor_toggles_per_test_certificate_selection_and_Capture_renders_generic_rows()
    {
        ShopTestPlan? sent = null;
        var cut = Render<ShopTestPlanEditor>(p => p
            .Add(x => x.Plan, ShopTestPlan.BuiltIn)
            .Add(x => x.OnSave, plan =>
            {
                sent = plan;
                return Task.FromResult<(ShopTestPlan?, string?)>((plan with { Revision = 1 }, null));
            }));

        // BiosFirmware is ticked in Standard but not on the certificate by default; Sensors is on by default.
        Assert.Equal("false", cut.Find("[data-testid='tp-cert-BiosFirmware']").GetAttribute("data-on-certificate"));
        Assert.Equal("true", cut.Find("[data-testid='tp-cert-Sensors']").GetAttribute("data-on-certificate"));

        await cut.InvokeAsync(() => cut.Find("[data-testid='tp-cert-BiosFirmware']").Click());
        await cut.InvokeAsync(() => cut.Find("[data-testid='tp-cert-Sensors']").Click());
        Assert.Equal("true", cut.Find("[data-testid='tp-editor']").GetAttribute("data-dirty"));
        Assert.Equal("true", cut.Find("[data-testid='tp-cert-BiosFirmware']").GetAttribute("data-on-certificate"));
        Assert.Equal("false", cut.Find("[data-testid='tp-cert-Sensors']").GetAttribute("data-on-certificate"));

        await cut.InvokeAsync(() => cut.Find("[data-testid='tp-save']").Click());
        Assert.NotNull(sent);
        var certItems = TestCatalog.CertItemsFor(sent!.DefaultPreset.Tests, sent.DefaultPreset.EffectiveCertificateTests);
        Assert.Contains("BiosFirmware", certItems);
        Assert.DoesNotContain("sensors", certItems);

        var store = new ResultStore();
        store.Set(new DiagnosticResult(ModuleSlugs.BiosFirmware, DiagnosticStatus.Ok, "BIOS 1.12 up to date", DateTimeOffset.UtcNow));
        store.Set(new DiagnosticResult(ModuleSlugs.Sensors, DiagnosticStatus.Ok, "42°C", DateTimeOffset.UtcNow));
        var snap = HardwareQaCertificate.Capture(store, "TEST-PC", certificateItems: certItems);
        Assert.Contains(snap.Items, i => i.Id == "BiosFirmware" && i.Label == "BIOS & firmware" && i.Status == DiagnosticStatus.Ok);
        Assert.DoesNotContain(snap.Items, i => i.Id == "sensors");
    }

    private static ShopTestPlan Plan(long revision, params TestPreset[] presets) => new ShopTestPlan
    {
        Revision = revision,
        Presets = presets,
        DefaultPresetId = presets[0].Id,
    }.Normalized();

    private sealed class StubHandler(string json) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json"),
            });
    }
}
