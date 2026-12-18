using System.Security.Cryptography;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Plans;
using Xunit;

namespace RemotePCDiagnostics.Tests;

/// <summary>The plans (Free, the $9 plan, Bench and up), which features each includes, and the one-PC license for the $9 plan.</summary>
public class PlanTierTests
{
    private const string ThisPc = "6f0a1f7e-5d7c-4c3b-9a43-2f6b2c1d0e11";
    private static readonly DateTimeOffset Now = new(2026, 12, 17, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void The_9_dollar_plan_adds_Agent_checks_repairs_and_undo_but_none_of_the_tech_features()
    {
        foreach (var f in new[] { PlanFeature.SandboxChecks, PlanFeature.InteractiveTests, PlanFeature.AgentChecks, PlanFeature.Repairs, PlanFeature.Undo })
            Assert.True(PlanFeatures.Includes(PlanTier.Home, f), f.ToString());
        foreach (var f in new[] { PlanFeature.History, PlanFeature.LiveSensors, PlanFeature.DriveWear, PlanFeature.Portal, PlanFeature.BackgroundWatching })
            Assert.False(PlanFeatures.Includes(PlanTier.Home, f), f.ToString());
    }

    [Fact]
    public void Free_has_only_what_the_sandbox_runs_and_Bench_and_up_have_everything()
    {
        Assert.True(PlanFeatures.Includes(PlanTier.Free, PlanFeature.SandboxChecks));
        Assert.False(PlanFeatures.Includes(PlanTier.Free, PlanFeature.AgentChecks));
        Assert.False(PlanFeatures.Includes(PlanTier.Free, PlanFeature.Repairs));
        foreach (var tier in new[] { PlanTier.Bench, PlanTier.Shop, PlanTier.Pro, PlanTier.Msp })
            foreach (var f in Enum.GetValues<PlanFeature>())
                Assert.True(PlanFeatures.Includes(tier, f), $"{tier} {f}");
    }

    [Fact]
    public void The_Store_app_shows_the_9_dollar_features_locked_and_leaves_tech_features_out()
    {
        Assert.Equal(PlanAccess.Locked, PlanFeatures.Access(PlanTier.Free, PlanFeature.AgentChecks, storeApp: true));
        Assert.Equal(PlanAccess.Locked, PlanFeatures.Access(PlanTier.Free, PlanFeature.Repairs, storeApp: true));
        Assert.Equal(PlanAccess.Hidden, PlanFeatures.Access(PlanTier.Free, PlanFeature.History, storeApp: true));
        Assert.Equal(PlanAccess.Hidden, PlanFeatures.Access(PlanTier.Home, PlanFeature.LiveSensors, storeApp: true));
        Assert.Equal(PlanAccess.Unlocked, PlanFeatures.Access(PlanTier.Home, PlanFeature.AgentChecks, storeApp: true));
    }

    [Theory]
    [InlineData(ModuleSlugs.Crashes, PlanFeature.AgentChecks)]
    [InlineData(ModuleSlugs.EventLog, PlanFeature.AgentChecks)]
    [InlineData(ModuleSlugs.DriveHealth, PlanFeature.AgentChecks)]
    [InlineData(ModuleSlugs.Services, PlanFeature.AgentChecks)]
    [InlineData(ModuleSlugs.DeviceDrivers, PlanFeature.AgentChecks)]
    [InlineData(ModuleSlugs.Programs, PlanFeature.AgentChecks)]
    [InlineData(ModuleSlugs.BatteryPower, PlanFeature.SandboxChecks)]
    [InlineData(ModuleSlugs.Sound, PlanFeature.SandboxChecks)]
    [InlineData(ModuleSlugs.DiskSpace, PlanFeature.SandboxChecks)]
    public void Checks_that_need_full_trust_are_Agent_checks(string slug, PlanFeature expected) =>
        Assert.Equal(expected, PlanFeatures.ForModule(slug, requiresAgent: false));

    [Fact]
    public void A_module_the_catalog_marks_as_needing_the_Agent_is_an_Agent_check()
    {
        Assert.Equal(PlanFeature.AgentChecks, PlanFeatures.ForModule(ModuleSlugs.WindowsIntegrity, requiresAgent: true));
        Assert.Equal(PlanFeature.StressTests, PlanFeatures.ForModule(ModuleSlugs.CpuStress, false, ModuleKind.StressTest));
        Assert.Equal(PlanFeature.InteractiveTests, PlanFeatures.ForModule(ModuleSlugs.KeyboardTest, false, ModuleKind.OnDemand, "interactive"));
    }

    [Theory]
    [InlineData("home", PlanTier.Home)]
    [InlineData("BENCH", PlanTier.Bench)]
    [InlineData("msp", PlanTier.Msp)]
    public void Plan_ids_round_trip(string id, PlanTier tier)
    {
        Assert.Equal(tier, PlanTiers.Parse(id));
        Assert.Equal(id.ToLowerInvariant(), PlanTiers.Id(tier));
        Assert.Null(PlanTiers.Parse("gold"));
        Assert.Equal(PlanBilling.OneTimeOnePc, PlanTiers.Billing(PlanTier.Home));
        Assert.Equal(PlanBilling.Monthly, PlanTiers.Billing(PlanTier.Bench));
    }

    // --- License -------------------------------------------------------------------------------------------------

    private sealed class Signer : IDisposable
    {
        private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public string PublicPem => _key.ExportSubjectPublicKeyInfoPem();

        public string Issue(string plan, string machineId, DateTimeOffset? expires, Func<PlanLicense, PlanLicense>? tamper = null)
        {
            var unsigned = new PlanLicense(PlanLicenses.CurrentSchemaVersion, "lic-1", plan, machineId, Now.AddDays(-1), expires, "");
            var signed = unsigned with { Signature = Convert.ToBase64String(_key.SignData(PlanLicenses.CanonicalPayload(unsigned), HashAlgorithmName.SHA256)) };
            return System.Text.Json.JsonSerializer.Serialize(tamper is null ? signed : tamper(signed), PlanLicenses.CanonicalJson);
        }

        public void Dispose() => _key.Dispose();
    }

    [Fact]
    public void A_9_dollar_license_is_valid_forever_on_the_PC_it_was_bought_for()
    {
        using var signer = new Signer();
        var json = signer.Issue("home", ThisPc, expires: null);
        var check = PlanLicenses.Check(json, ThisPc, Now.AddYears(5), signer.PublicPem);
        Assert.Equal(PlanLicenseStatus.Valid, check.Status);
        Assert.Equal(PlanTier.Home, check.Tier);
    }

    [Fact]
    public void A_9_dollar_license_does_not_unlock_another_PC()
    {
        using var signer = new Signer();
        var json = signer.Issue("home", ThisPc, expires: null);
        Assert.Equal(PlanLicenseStatus.OtherPc, PlanLicenses.Check(json, Guid.NewGuid().ToString("D"), Now, signer.PublicPem).Status);
    }

    [Fact]
    public void An_edited_license_or_one_signed_by_another_key_unlocks_nothing()
    {
        using var signer = new Signer();
        using var other = new Signer();
        var edited = signer.Issue("home", ThisPc, null, tamper: l => l with { Plan = "msp" });
        Assert.Equal(PlanLicenseStatus.BadSignature, PlanLicenses.Check(edited, ThisPc, Now, signer.PublicPem).Status);
        var foreign = other.Issue("home", ThisPc, null);
        Assert.Equal(PlanLicenseStatus.BadSignature, PlanLicenses.Check(foreign, ThisPc, Now, signer.PublicPem).Status);
        // Until the Portal's key is set, no license verifies.
        Assert.Equal(PlanLicenseStatus.BadSignature, PlanLicenses.Check(signer.Issue("home", ThisPc, null), ThisPc, Now).Status);
    }

    [Fact]
    public void A_one_time_license_with_an_end_date_and_an_expired_monthly_license_are_refused()
    {
        using var signer = new Signer();
        Assert.Equal(PlanLicenseStatus.WrongBilling, PlanLicenses.Check(signer.Issue("home", ThisPc, Now.AddDays(30)), ThisPc, Now, signer.PublicPem).Status);
        Assert.Equal(PlanLicenseStatus.WrongBilling, PlanLicenses.Check(signer.Issue("bench", ThisPc, null), ThisPc, Now, signer.PublicPem).Status);
        Assert.Equal(PlanLicenseStatus.Expired, PlanLicenses.Check(signer.Issue("bench", ThisPc, Now.AddDays(-1)), ThisPc, Now, signer.PublicPem).Status);
        Assert.Equal(PlanLicenseStatus.Valid, PlanLicenses.Check(signer.Issue("bench", ThisPc, Now.AddDays(20)), ThisPc, Now, signer.PublicPem).Status);
        Assert.Equal(PlanLicenseStatus.Missing, PlanLicenses.Check(null, ThisPc, Now, signer.PublicPem).Status);
        Assert.Equal(PlanLicenseStatus.Unreadable, PlanLicenses.Check("{not json", ThisPc, Now, signer.PublicPem).Status);
    }

    // --- Which plan this PC is on --------------------------------------------------------------------------------

    private sealed class LicenseText(string? text) : IPlanLicenseStore
    {
        public string? Text { get; set; } = text;
        public string? Read() => Text;
        public void Write(string json) => Text = json;
    }

    private static PlanEntitlements Entitlements(bool store, bool shop, string? license, string? key) =>
        new(() => store, () => shop, new LicenseText(license), () => ThisPc, () => Now, key);

    [Fact]
    public void The_Store_app_is_Free_until_a_license_or_a_shop_unlocks_more()
    {
        using var signer = new Signer();
        Assert.Equal(PlanTier.Free, Entitlements(store: true, shop: false, license: null, signer.PublicPem).Tier);
        Assert.Equal(PlanTier.Home, Entitlements(true, false, signer.Issue("home", ThisPc, null), signer.PublicPem).Tier);
        Assert.Equal(PlanTier.Bench, Entitlements(true, shop: true, license: null, signer.PublicPem).Tier);
        Assert.Equal(PlanTier.Free, Entitlements(true, false, signer.Issue("home", "another-pc", null), signer.PublicPem).Tier);
    }

    [Fact]
    public void The_shops_own_installer_keeps_everything_it_has_today()
    {
        var plans = Entitlements(store: false, shop: false, license: null, key: null);
        Assert.Equal(PlanTier.Bench, plans.Tier);
        Assert.True(plans.Has(PlanFeature.History));
        Assert.True(plans.Has(PlanFeature.Repairs));
        Assert.Equal(PlanTier.Msp, PlanEntitlements.Unrestricted.Tier);
    }

    [Fact]
    public void A_license_that_arrives_while_the_app_runs_takes_effect()
    {
        using var signer = new Signer();
        var store = new LicenseText(null);
        var plans = new PlanEntitlements(() => true, () => false, store, () => ThisPc, () => Now, signer.PublicPem);
        Assert.Equal(PlanTier.Free, plans.Tier);
        store.Text = signer.Issue("home", ThisPc, null);
        Assert.Equal(PlanTier.Home, plans.Tier);
        Assert.Equal(PlanAccess.Unlocked, plans.Access(PlanFeature.Repairs));
        Assert.Equal(PlanAccess.Hidden, plans.Access(PlanFeature.History));
    }

    // --- Pages and checks ----------------------------------------------------------------------------------------

    [Fact]
    public void On_Free_the_Agent_checks_are_listed_locked_and_never_run()
    {
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [new Stub(ModuleIds.Crashes, ModuleSlugs.Crashes), new Stub(ModuleIds.BatteryPower, ModuleSlugs.BatteryPower)]);
        var free = new ChecksScreenState(diag, store) { Plans = Entitlements(true, false, null, null) };
        Assert.Equal([ModuleSlugs.BatteryPower], free.ChecksModules.Select(m => m.Name));
        Assert.Equal([ModuleSlugs.Crashes], free.LockedChecks.Select(m => m.Name));

        var shop = new ChecksScreenState(diag, store) { Plans = Entitlements(false, false, null, null) };
        Assert.Equal(2, shop.ChecksModules.Count);
        Assert.Empty(shop.LockedChecks);

        var noPlans = new ChecksScreenState(diag, store);
        Assert.Equal(2, noPlans.ChecksModules.Count);
        Assert.Empty(noPlans.LockedChecks);
    }

    [Fact]
    public void Below_Bench_a_drive_s_early_wear_is_dropped_but_a_worn_out_drive_still_shows()
    {
        var young = new DriveHealth("NVMe A", "S1", "SSD", "NVMe", "Healthy", "OK", 512_000_000_000, 40, 12, 0, 0, 100);
        var worn = young with { Serial = "S2", Wear = DriveHealth.WornPercent + 3 };
        var shown = DriveHealthModule.WithoutEarlyWear([young, worn]);
        Assert.Null(shown[0].Wear);
        Assert.Equal(DriveHealth.WornPercent + 3, shown[1].Wear);
    }

    private sealed class Stub(Guid id, string name) : IDiagnosticModule
    {
        public Guid Id => id;
        public string Name => name;
        public string DisplayName => name;
        public bool IncludeInRunAll => true;
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) => Task.FromResult(ModuleAvailability.Available);
        public Task<DiagnosticResult> RefreshAsync(IProgress<string>? p, CancellationToken ct = default) => Task.FromResult(FakeModule.Ok(name));
    }
}
