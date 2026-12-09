using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bunit;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.KnownFixes;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Tests;

public class KnownFixBasicCatalogTests
{
    [Fact]
    public void Embedded_basic_catalog_loads_offline_and_passes_signature_verification()
    {
        var catalog = KnownFixBasicCatalog.LoadEmbedded();

        Assert.True(catalog.IsVerified);
        Assert.Equal(1, catalog.BundleVersion);
        Assert.Equal(2, catalog.Entries.Count);
        Assert.Contains(catalog.Entries, e => e.Id == "kf_hp_synaptics_fs7605_code43_bios");
        Assert.Contains(catalog.Entries, e => e.Id == "kf_umdf_shared_wudfrd_0xc0000365");
    }

    [Fact]
    public void Tampered_bundle_or_invalid_signature_is_rejected()
    {
        var asm = typeof(KnownFixBasicCatalog).Assembly;
        using var stream = asm.GetManifestResourceStream(KnownFixBasicCatalog.EmbeddedResourceName)!;
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var originalJson = reader.ReadToEnd();

        // 1. Valid bundle verifies
        Assert.True(KnownFixBasicCatalog.LoadFromJson(originalJson).IsVerified);

        // 2. Tampering with hint text invalidates signature
        var tamperedText = originalJson.Replace("Reset fingerprint on boot", "Run evil command");
        var badText = KnownFixBasicCatalog.LoadFromJson(tamperedText);
        Assert.False(badText.IsVerified);
        Assert.Empty(badText.Entries);

        // 3. Tampering with signature invalidates bundle
        var parsed = JsonSerializer.Deserialize<KnownFixBasicBundle>(originalJson, KnownFixBasicCatalog.CanonicalJson)!;
        var badSigJson = JsonSerializer.Serialize(parsed with { Signature = Convert.ToBase64String(new byte[64]) }, KnownFixBasicCatalog.CanonicalJson);
        Assert.False(KnownFixBasicCatalog.LoadFromJson(badSigJson).IsVerified);

        // 4. Wrong public key invalidates bundle
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var otherPub = otherKey.ExportSubjectPublicKeyInfoPem();
        Assert.False(KnownFixBasicCatalog.LoadFromJson(originalJson, otherPub).IsVerified);

        // 5. Missing signature invalidates bundle
        var noSigJson = JsonSerializer.Serialize(parsed with { Signature = "" }, KnownFixBasicCatalog.CanonicalJson);
        Assert.False(KnownFixBasicCatalog.LoadFromJson(noSigJson).IsVerified);
    }

    [Fact]
    public void Matches_fs7605_code43_row_offline_and_ignores_unrelated_devices()
    {
        var catalog = KnownFixBasicCatalog.Default;

        var synapticsRow = new AreaRow(
            AreaLevel.Error,
            ["Synaptics FS7605 Touch Fingerprint Sensor", "Code 43", @"USB\VID_06CB&PID_00F0\C339B5BD8711"],
            Key: "Synaptics FS7605",
            Detail: "Windows has stopped this device because it has reported problems. (Code 43)");
        var card = new AreaCard("problems", "Device Manager problems", AreaLevel.Error, "1 device has a problem", "", ["Device", "Status", "Hardware ID"], [synapticsRow]);

        // Matching HP ZBook Firefly 14 G9 -> returns BIOS suggested step
        var hit = Assert.Single(catalog.MatchRow("DeviceDrivers", card, synapticsRow, "HP", "HP ZBook Firefly 14 G9 Mobile Workstation PC"));
        Assert.Equal("kf_hp_synaptics_fs7605_code43_bios", hit.Id);
        Assert.Equal("Try BIOS: Reset fingerprint on boot", hit.Title);
        Assert.True(hit.RequiresPhysicalAccess);
        Assert.NotNull(hit.CustomerNote);

        // Strict requireFailedFixes check
        Assert.Empty(catalog.MatchRow("DeviceDrivers", card, synapticsRow, "HP", "HP ZBook Firefly 14 G9", failedFixes: [], requireFailedFixes: true));
        Assert.Single(catalog.MatchRow("DeviceDrivers", card, synapticsRow, "HP", "HP ZBook Firefly 14 G9", failedFixes: ["ReinstallVendorDriver"], requireFailedFixes: true));

        // Non-HP vendor does not match
        Assert.Empty(catalog.MatchRow("DeviceDrivers", card, synapticsRow, "Dell", "Dell Latitude 7430"));

        // Intel device does not match
        var intelRow = new AreaRow(AreaLevel.Error, ["Intel Wi-Fi 6E AX211", "Code 43", @"PCI\VEN_8086&DEV_51F0\1"]);
        Assert.Empty(catalog.MatchRow("DeviceDrivers", card, intelRow, "HP", "HP ZBook Firefly 14 G9"));

        // Code 10 does not match
        var code10Row = new AreaRow(AreaLevel.Error, ["Synaptics FS7605", "Code 10", @"USB\VID_06CB&PID_00F0\C339"]);
        Assert.Empty(catalog.MatchRow("DeviceDrivers", card, code10Row, "HP", "HP ZBook Firefly 14 G9"));
    }

    [Fact]
    public void Matches_shared_wudfrd_0xc0000365_card_only_with_3_or_more_distinct_devices()
    {
        var catalog = KnownFixBasicCatalog.Default;

        var twoDeviceCard = new AreaCard("windows-errors", "Windows errors", AreaLevel.Error, "2 errors", "", ["Source", "Message"],
        [
            new AreaRow(AreaLevel.Error, ["Microsoft-Windows-WUDFRd", @"Driver load failed 0xC0000365 for USB\VID_06CB&PID_00F0\1"]),
            new AreaRow(AreaLevel.Error, ["Microsoft-Windows-WUDFRd", @"Driver load failed 0xC0000365 for USB\VID_06CB&PID_00F0\1"]),
            new AreaRow(AreaLevel.Error, ["Microsoft-Windows-WUDFRd", @"Driver load failed 0xC0000365 for HID\VID_04F3&PID_0C00\2"]),
        ]);
        Assert.Empty(catalog.MatchCard("EventLog", twoDeviceCard));

        var threeDeviceCard = new AreaCard("windows-errors", "Windows errors", AreaLevel.Error, "3 errors", "", ["Source", "Message"],
        [
            new AreaRow(AreaLevel.Error, ["Microsoft-Windows-WUDFRd", @"Driver load failed 0xC0000365 for USB\VID_06CB&PID_00F0\1"]),
            new AreaRow(AreaLevel.Error, ["Microsoft-Windows-WUDFRd", @"Driver load failed 0xC0000365 for HID\VID_04F3&PID_0C00\2"]),
            new AreaRow(AreaLevel.Error, ["Microsoft-Windows-WUDFRd", @"Driver load failed 0xC0000365 for ACPI\NXP1002\3"]),
        ]);
        var hit = Assert.Single(catalog.MatchCard("EventLog", threeDeviceCard));
        Assert.Equal("kf_umdf_shared_wudfrd_0xc0000365", hit.Id);
        Assert.Equal("info", hit.StepKind);
    }
}

public class KnownFixAreaPageUiTests : Bunit.BunitContext
{
    [Fact]
    public void AreaPage_renders_offline_suggested_step_on_matching_eventlog_card_and_device_row()
    {
        JSInterop.Mode = Bunit.JSRuntimeMode.Loose;
        var store = new RemotePCDiagnostics.Core.ResultStore();
        var driversMod = new FakeModule(RemotePCDiagnostics.Core.ModuleSlugs.DeviceDrivers, _ => Task.FromResult(FakeModule.Ok(RemotePCDiagnostics.Core.ModuleSlugs.DeviceDrivers)));
        var eventMod = new FakeModule(RemotePCDiagnostics.Core.ModuleSlugs.EventLog, _ => Task.FromResult(FakeModule.Ok(RemotePCDiagnostics.Core.ModuleSlugs.EventLog)));
        var diagnostics = new RemotePCDiagnostics.Core.DiagnosticsService(store, [driversMod, eventMod]);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);
        Services.AddSingleton(new RemotePCDiagnostics.Core.ChecksScreenState(diagnostics, store));
        Services.AddSingleton<RemotePCDiagnostics.Core.Session.ISessionContext>(new RemotePCDiagnostics.Core.Session.SessionContext(RemotePCDiagnostics.Core.Session.SessionMode.Local));
        Services.AddSingleton(new RemotePCDiagnostics.UI.AppServices());

        // Populate cached Osquery HP ZBook Firefly 14 G9 hardware info (offline)
        var sys = new SystemInfo(
            "TEST-PC", "TEST-PC", "uuid", "HP", "HP ZBook Firefly 14 G9 Mobile Workstation PC", "", "",
            "HP", "896D", "", "", "Intel", "x64", 12, 16, 1, 32L * 1024 * 1024 * 1024);
        var inv = new HardwareInventory(
            new InventorySection<SystemInfo>(HardwareInventory.SystemSql, [sys], null),
            InventorySection<CpuInfo>.NotCollected(HardwareInventory.CpuSql),
            InventorySection<MemoryDevice>.NotCollected(HardwareInventory.MemorySql),
            InventorySection<DiskInfo>.NotCollected(HardwareInventory.DiskSql));
        store.Set(new RemotePCDiagnostics.Core.DiagnosticResult<HardwareInventory>(
            "Osquery", RemotePCDiagnostics.Core.DiagnosticStatus.Ok, "HP ZBook", DateTimeOffset.UtcNow, inv));

        // 1. DeviceDrivers: FS7605 Code 43 row shows "Suggested step" when expanded
        var fsRow = new AreaRow(AreaLevel.Error, ["Synaptics FS7605", "Code 43", @"USB\VID_06CB&PID_00F0\C339B5BD8711"], Key: "fs7605", Detail: "Code 43");
        var drvReport = new AreaReport(
            [new AreaCard("problems", "Device Manager problems", AreaLevel.Error, "1 problem", "", ["Device", "Status", "Hardware ID"], [fsRow])],
            "1 device problem", RemotePCDiagnostics.Core.DiagnosticStatus.Error);
        store.Set(new RemotePCDiagnostics.Core.DiagnosticResult<AreaReport>(
            RemotePCDiagnostics.Core.ModuleSlugs.DeviceDrivers, RemotePCDiagnostics.Core.DiagnosticStatus.Error, drvReport.Summary, DateTimeOffset.UtcNow, drvReport));

        var drvPage = Render<RemotePCDiagnostics.UI.Pages.AreaPage>(p => p.Add(c => c.Slug, RemotePCDiagnostics.Core.ModuleSlugs.DeviceDrivers));
        drvPage.Find("[data-testid='osquery-card-problems'] .card-summary-toggle").Click();
        drvPage.Find("[data-testid='svc-row-fs7605']").Click();
        var rowHint = drvPage.Find("[data-testid='known-fix-row-hint']");
        Assert.Contains("Suggested step: Try BIOS: Reset fingerprint on boot", rowHint.TextContent);
        Assert.Contains("Reset fingerprint on boot", rowHint.TextContent);

        // 2. EventLog: 3 distinct devices hitting WUDFRd 0xC0000365 shows card-level "Suggested step"
        var evCard = new AreaCard("windows-errors", "Windows errors", AreaLevel.Error, "3 errors", "", ["Source", "Message"],
        [
            new AreaRow(AreaLevel.Error, ["Microsoft-Windows-WUDFRd", @"0xC0000365 on USB\VID_06CB&PID_00F0\1"]),
            new AreaRow(AreaLevel.Error, ["Microsoft-Windows-WUDFRd", @"0xC0000365 on HID\VID_04F3&PID_0C00\2"]),
            new AreaRow(AreaLevel.Error, ["Microsoft-Windows-WUDFRd", @"0xC0000365 on ACPI\NXP1002\3"]),
        ]);
        var evReport = new AreaReport([evCard], "3 errors", RemotePCDiagnostics.Core.DiagnosticStatus.Error);
        store.Set(new RemotePCDiagnostics.Core.DiagnosticResult<AreaReport>(
            RemotePCDiagnostics.Core.ModuleSlugs.EventLog, RemotePCDiagnostics.Core.DiagnosticStatus.Error, evReport.Summary, DateTimeOffset.UtcNow, evReport));

        var evPage = Render<RemotePCDiagnostics.UI.Pages.AreaPage>(p => p.Add(c => c.Slug, RemotePCDiagnostics.Core.ModuleSlugs.EventLog));
        evPage.Find("[data-testid='osquery-card-windows-errors'] .card-summary-toggle").Click();
        var cardHint = evPage.Find("[data-testid='known-fix-card-hint']");
        Assert.Contains("Suggested step: Shared UMDF boot failure across multiple devices", cardHint.TextContent);
    }
}
