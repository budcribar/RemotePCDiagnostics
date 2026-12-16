using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Preferences;
using RemotePCDiagnostics.Core.Stress;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Tests;

public class ClientReportBrandingAndQaTests
{
    private const string SamplePngDataUri =
        "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";

    [Theory]
    [InlineData("HP", "HP OmniBook X Laptop 14-fe0xxx", "HP OmniBook X Laptop 14-fe0xxx")]
    [InlineData("Dell Inc.", "Latitude 7420", "Dell Inc. Latitude 7420")]
    [InlineData("HP", "HPE ProLiant", "HP HPE ProLiant")] // another name that starts with the same letters
    [InlineData("Lenovo", "", "Lenovo")]
    [InlineData(null, " XPS 13 ", "XPS 13")]
    public void The_maker_is_not_repeated_before_the_model(string? vendor, string? model, string expected) =>
        Assert.Equal(expected, RemotePCDiagnostics.Core.Osquery.HardwareInventory.VendorModel(vendor, model));

    [Fact]
    public void ShopBranding_SanitizesLogoAndUrls_RejectingUnsafeSchemesAndSvg()
    {
        Assert.Equal(SamplePngDataUri, ShopBranding.SanitizeLogoDataUri("  " + SamplePngDataUri + " \n"));
        Assert.Equal("data:image/webp;base64,UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA=",
            ShopBranding.SanitizeLogoDataUri("data:image/webp;base64,UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA="));

        // Reject SVG (XSS vector), remote tracking beacons, script URIs, and oversized payloads.
        Assert.Null(ShopBranding.SanitizeLogoDataUri("data:image/svg+xml;base64,PHN2Zz48L3N2Zz4="));
        Assert.Null(ShopBranding.SanitizeLogoDataUri("https://evil.example/pixel.png"));
        Assert.Null(ShopBranding.SanitizeLogoDataUri("javascript:alert(1)"));
        Assert.Null(ShopBranding.SanitizeLogoDataUri("data:image/png;base64," + new string('A', ShopBranding.MaxLogoDataUriLength)));

        Assert.Equal("https://acmerepair.example/", ShopBranding.SanitizeHttpUrl("acmerepair.example"));
        Assert.Equal("https://reports.acmerepair.example/r", ShopBranding.SanitizeHttpUrl("https://reports.acmerepair.example/r"));
        Assert.Null(ShopBranding.SanitizeHttpUrl("javascript:alert(1)"));
        Assert.Null(ShopBranding.SanitizeHttpUrl("data:text/html,hi"));
    }

    [Fact]
    public void ClientReport_WithShopBranding_RendersLetterheadLogoNotesAndWarranty_HtmlEncoded()
    {
        var branding = new ShopBranding
        {
            ShopName = "Acme Repair & Refurb <North>",
            LogoDataUri = SamplePngDataUri,
            Phone = "(555) 010-9988",
            Email = "bench@acmerepair.example",
            Website = "acmerepair.example",
            Address = "42 Bench Way",
            TechnicianName = "Alex Rivera",
            TechnicianNotes = "Cleaned heatsink & replaced thermal paste.\nBoot time improved 38%.",
            WarrantyFooter = "Backed by our 90-Day Parts & Labor Warranty.",
        };

        var state = new WorkflowState
        {
            Stage = WorkflowStage.Done,
            Machine = "LATITUDE-7420",
            HardwareSummary = "Dell Latitude 7420 · 16 GB memory",
            Outcomes = [new FixOutcome("retrim", "Optimize SSD", true, "Retrimmed C:")],
        };

        var html = ClientReport.Build(state, null, null, BenchmarkComparison.Build(null, null),
            new DateTimeOffset(2026, 11, 12, 10, 30, 0, TimeSpan.Zero), branding);

        Assert.Contains("data-testid=\"report-shop-header\"", html);
        Assert.Contains("data-testid=\"report-shop-logo\"", html);
        Assert.Contains(SamplePngDataUri, html);
        Assert.Contains("Acme Repair &amp; Refurb &lt;North&gt;", html);
        Assert.DoesNotContain("<North>", html);
        Assert.Contains("(555) 010-9988", html);
        Assert.Contains("href=\"https://acmerepair.example/\"", html);
        Assert.Contains("data-testid=\"report-technician\"", html);
        Assert.Contains("Alex Rivera", html);
        Assert.Contains("data-testid=\"report-tech-notes\"", html);
        Assert.Contains("Cleaned heatsink &amp; replaced thermal paste.", html);
        Assert.Contains("data-testid=\"report-warranty-footer\"", html);
        Assert.Contains("90-Day Parts &amp; Labor Warranty", html);
        Assert.Contains("Prepared by Acme Repair &amp; Refurb &lt;North&gt; using Remote PC Diagnostics.", html);
    }

    [Fact]
    public void ClientReport_WithoutBranding_PreservesDefaultHeaderAndFooter()
    {
        var state = new WorkflowState { Stage = WorkflowStage.Done, Machine = "PC-01" };
        var html = ClientReport.Build(state, null, null, BenchmarkComparison.Build(null, null), DateTimeOffset.UtcNow);

        Assert.DoesNotContain("data-testid=\"report-shop-header\"", html);
        Assert.DoesNotContain("data-testid=\"report-tech-notes\"", html);
        Assert.DoesNotContain("data-testid=\"report-warranty-footer\"", html);
        Assert.Contains("Generated by Remote PC Diagnostics.", html);
    }

    [Fact]
    public void ClientReport_FormatsHeader_HidesRemoteUser_UsesSortableTable_AndOmitsInternalPlumbing()
    {
        var state = new WorkflowState
        {
            Stage = WorkflowStage.Done,
            Machine = "LAPTOP-VH1IN7UQ",
            HardwareSummary = "LAPTOP-VH1IN7UQ (HP HP OmniBook X Laptop 14-fe0xxx) · Snapdragon(R) X Elite · 16 GB memory · 2 drives",
            Actor = "Remote user",
            StartedUtc = DateTimeOffset.UtcNow.AddMinutes(-15),
            Restarts = [new("before", DateTimeOffset.UtcNow.AddMinutes(-14), true, DateTimeOffset.UtcNow.AddMinutes(-13))],
            SignsInAfterRestart = true,
            ResumeTaskCreated = true,
            ResumeTaskRemoved = true,
            ReportPath = @"C:\Reports\Service report 2026-11-30 1515.html",
            Fixes =
            [
                new("a", "Disable Microsoft Teams startup", "", "Startup", Core.Optimizations.SuggestionRisk.Low, FixSource.Memory, 10, Undo: Core.Changes.UndoSupport.Full),
                new("b", "Clean NuGet cache", "", "Storage", Core.Optimizations.SuggestionRisk.Low, FixSource.Memory, 20, Undo: Core.Changes.UndoSupport.None),
                new("c", "Skipped fix", "", "Services", Core.Optimizations.SuggestionRisk.Low, FixSource.Memory, 30),
                new("d", "Failed fix", "", "Network", Core.Optimizations.SuggestionRisk.Low, FixSource.Remediation, 40),
            ],
            Approved = ["a", "b", "c", "d"],
            Outcomes =
            [
                new("a", "Disable Microsoft Teams startup", true, "Microsoft Teams won't start with Windows"),
                new("b", "Clean NuGet cache", true, "851 files deleted, 1.6 GB freed (can't be undone)"),
                new("c", "Skipped fix", true, "Not needed any more after the restart.", Skipped: true),
                new("d", "Failed fix", false, "Windows didn't allow this change."),
            ],
        };

        var html = ClientReport.Build(state, null, null, BenchmarkComparison.Build(null, null),
            new DateTimeOffset(2026, 11, 30, 15, 15, 0, TimeSpan.FromHours(-8)));

        // 1. Formatted header deduplicates machine name and "HP HP"
        Assert.Contains("data-testid=\"report-details-header\"", html);
        Assert.Contains("LAPTOP-VH1IN7UQ (HP OmniBook X Laptop 14-fe0xxx)", html);
        Assert.DoesNotContain("LAPTOP-VH1IN7UQ · LAPTOP-VH1IN7UQ", html);
        Assert.DoesNotContain("HP HP", html);

        // 2. Hero only says what was applied; skipped/failed/unchanged sections omitted
        Assert.Contains("2 improvements applied.", html);
        Assert.DoesNotContain("couldn't be applied", html);
        Assert.DoesNotContain("skipped", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Failed fix", html);

        // 3. Never prints "Remote user"
        Assert.DoesNotContain("Remote user", html);
        Assert.DoesNotContain("data-testid=\"report-technician\"", html);

        // 5 & 7. Sortable Improvements Applied table with Reversibility column, no duplicate Undoing changes section
        Assert.Contains("data-testid=\"report-fixes-table\"", html);
        Assert.Contains("data-sortable=\"true\"", html);
        Assert.Contains("data-sort-col=\"0\"", html);
        Assert.Contains("Reversibility", html);
        Assert.DoesNotContain("<h2>Undoing changes</h2>", html);
        Assert.DoesNotContain("(can't be undone)", html);

        // 6. No internal "What the service itself did" plumbing
        Assert.DoesNotContain("What the service itself did", html);
        Assert.DoesNotContain("Restarted the PC at", html);
        Assert.DoesNotContain("Task Scheduler", html);
    }

    [Fact]
    public void QrCodeSvg_MatchesIso18004VectorsAndScalesAcrossVersions()
    {
        // ISO/IEC 18004 Annex C / D BCH format & version info test vectors
        Assert.Equal(0x5412, QrCodeSvg.ComputeFormatBits(0, 0));
        Assert.Equal(0x5E7C, QrCodeSvg.ComputeFormatBits(0, 2));
        Assert.Equal(0x07C94, QrCodeSvg.ComputeVersionBits(7));

        // Version 1 (21x21): short payload
        var v1 = QrCodeSvg.EncodeMatrix("QA-123");
        Assert.Equal(21, v1.GetLength(0));
        Assert.Equal(21, v1.GetLength(1));
        Assert.True(v1[0, 0]);           // Top-left finder corner
        Assert.True(v1[3, 3]);           // Top-left finder center
        Assert.False(v1[1, 1]);          // Top-left finder inner ring
        Assert.True(v1[21 - 8, 8]);      // Always-dark module (4*V + 9, 8)

        // Version 7+ (45x45+): longer URL payload triggers multi-block RS + version info bits
        var longUrl = "https://reports.remoteblazorwebview.com/r/QA-20261112-A1B2C3?sn=5CG1234XYZ&model=Dell+Latitude+7420+Refurbished+Grade+A&hash=9f86d081884c7d659a2feaa0";
        var vLarge = QrCodeSvg.EncodeMatrix(longUrl);
        Assert.True(vLarge.GetLength(0) >= 45);
        Assert.True(vLarge[vLarge.GetLength(0) - 8, 8]);

        var svg = QrCodeSvg.Render("RPD-QA|QA-20261112-ABCDEF|PASS", quietZoneModules: 2);
        Assert.StartsWith("<svg ", svg);
        Assert.EndsWith("</svg>", svg);
        Assert.Contains("<path fill=\"#111827\" d=\"M", svg);
    }

    [Fact]
    public void HardwareQaCertificate_BuildsCertifiedPassWithHardwareSpecsDongleFreeAudioAndQr()
    {
        var store = new ResultStore();
        var sys = new SystemInfo(
            Hostname: "refurb-bench-04", ComputerName: "REFURB-04", Uuid: "1111-2222",
            HardwareVendor: "Dell Inc.", HardwareModel: "Latitude 7420", HardwareVersion: "A01", HardwareSerial: "8H9K2L3",
            BoardVendor: "Dell Inc.", BoardModel: "0PKK8F", BoardVersion: "A00", BoardSerial: "CN0PKK8F",
            CpuBrand: "11th Gen Intel(R) Core(TM) i7-1185G7", CpuType: "x86_64", CpuPhysicalCores: 4, CpuLogicalCores: 8, CpuSockets: 1,
            PhysicalMemoryBytes: 16L * 1024 * 1024 * 1024);
        var inv = new HardwareInventory(
            new InventorySection<SystemInfo>(HardwareInventory.SystemSql, [sys], null),
            new InventorySection<CpuInfo>(HardwareInventory.CpuSql, [HardwareInventory.CpuFromSystemPublic(sys)], null),
            new InventorySection<MemoryDevice>(HardwareInventory.MemorySql, [
                new MemoryDevice("DIMM A", "BANK 0", "SODIMM", "LPDDR4", 8192, 4267, 4267, "Micron", "MT53E", "001"),
                new MemoryDevice("DIMM B", "BANK 1", "SODIMM", "LPDDR4", 8192, 4267, 4267, "Micron", "MT53E", "002")
            ], null),
            new InventorySection<DiskInfo>(HardwareInventory.DiskSql, [
                new DiskInfo(0, "Disk0", "NVMe0", "NVMe", "Samsung", "PM991a NVMe 512GB", "S660NX0", "SSD", 512L * 1024 * 1024 * 1024, 3)
            ], null));

        var now = new DateTimeOffset(2026, 11, 12, 14, 0, 0, TimeSpan.Zero);
        store.Set(new DiagnosticResult(ModuleSlugs.Osquery, DiagnosticStatus.Ok, "Hardware collected", now, inv));
        store.Set(new DiagnosticResult(ModuleSlugs.BatteryPower, DiagnosticStatus.Ok, "92% design capacity", now,
            new AreaReport([], "Battery at 92% of original design capacity", DiagnosticStatus.Ok)));
        store.Set(new DiagnosticResult(ModuleSlugs.DriveHealth, DiagnosticStatus.Ok, "Healthy", now,
            new AreaReport([], "Healthy · 2% wear · 34 °C", DiagnosticStatus.Ok)));
        store.Set(new DiagnosticResult(ModuleSlugs.Sensors, DiagnosticStatus.Ok, "Temperatures normal", now));
        store.Set(new DiagnosticResult(ModuleSlugs.CpuStress, DiagnosticStatus.Ok, "Passed (short run)", now));
        store.Set(new DiagnosticResult(ModuleSlugs.MemoryTest, DiagnosticStatus.Ok, "0 errors (Quick)", now));
        store.Set(new DiagnosticResult(ModuleSlugs.DiskSpeed, DiagnosticStatus.Ok, "Passed", now,
            new DiskSpeedReport(DiskSpeedOutcome.Passed, "C:\\", 1024 * 1024 * 256, TimeSpan.FromSeconds(30), 1850, 3120, 42000, 68000, 256, 0, 44, true)));
        store.Set(new DiagnosticResult(ModuleSlugs.SpeakerToMic, DiagnosticStatus.Ok, "Tone detected (+24 dB SNR)", now));
        store.Set(new DiagnosticResult(ModuleSlugs.MicToSpeaker, DiagnosticStatus.Ok, "Confirmed audible", now));
        store.Set(new DiagnosticResult(ModuleSlugs.Webcam, DiagnosticStatus.Ok, "30 fps, normal exposure", now));

        var branding = new ShopBranding
        {
            ShopName = "Metro Refurbished Laptops",
            LogoDataUri = SamplePngDataUri,
            WarrantyFooter = "1-Year Refurbisher Hardware Guarantee",
            VerificationBaseUrl = "https://reports.metrorefurb.example/cert",
        };

        var snap = HardwareQaCertificate.Capture(store, "REFURB-04", now, branding, operatingSystem: "Windows 11 Pro 24H2");
        Assert.Equal(HardwareQaVerdict.CertifiedPass, snap.Verdict);
        Assert.Equal("Dell Inc. Latitude 7420", snap.ManufacturerModel);
        Assert.Equal("8H9K2L3", snap.SerialNumber);
        Assert.Contains("2 DIMMs", snap.Memory);
        Assert.Contains("4267 MT/s", snap.Memory);
        Assert.Contains("PM991a NVMe 512GB", snap.Storage);
        Assert.StartsWith("https://reports.metrorefurb.example/cert/QA-20261112-", snap.QrPayload);

        var html = HardwareQaCertificate.BuildHtml(snap);
        var decodedHtml = System.Net.WebUtility.HtmlDecode(html);
        Assert.Contains("CERTIFIED HARDWARE PASS", html);
        Assert.Contains("Metro Refurbished Laptops — Hardware QA Certificate", decodedHtml);
        Assert.Contains("8H9K2L3", html);
        Assert.Contains("Seq read 3120 MB/s · Seq write 1850 MB/s", decodedHtml);
        Assert.Contains("Speaker→Mic: Tone detected (+24 dB SNR) · Mic→Speaker: Confirmed audible", decodedHtml);
        Assert.Contains("<svg ", html);
        Assert.Contains("1-Year Refurbisher Hardware Guarantee", decodedHtml);

        // UserPreferences round-trip serialization preserves ShopBranding.
        var prefsStore = new MemoryPreferencesStore();
        var prefs = new PreferencesService(prefsStore);
        prefs.Update(p => p with { Branding = branding.Normalized() });
        Assert.Equal("Metro Refurbished Laptops", prefs.Current.Branding?.ShopName);
    }
}
