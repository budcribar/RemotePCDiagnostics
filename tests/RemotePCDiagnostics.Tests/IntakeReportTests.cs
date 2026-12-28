using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Workflow;
using Xunit;

namespace RemotePCDiagnostics.Tests;

public sealed class IntakeReportTests
{
    [Fact]
    public void BuildIntake_IncludesShopBrandingEveryCheckAndRecommendedFixes()
    {
        var branding = new ShopBranding
        {
            ShopName = "Peak PC Repair",
            Phone = "555-0100",
            Email = "help@peakpc.example",
            TechnicianName = "Alex",
            WarrantyFooter = "90-day workmanship warranty.",
        };
        var checks = new WorkflowCheckItem[]
        {
            new("BatteryPower", "Battery & power plan", DiagnosticStatus.Ok, "Battery health 96%"),
            new("SecurityEssentials", "Security essentials", DiagnosticStatus.Warning, "PUA blocking is off"),
            new("DriveHealth", "Drive health & free space", DiagnosticStatus.Error, "SMART warning on C:"),
        };
        var state = new WorkflowState
        {
            Stage = WorkflowStage.Review,
            Machine = "CUSTOMER-LAPTOP",
            HardwareSummary = "CUSTOMER-LAPTOP · Intel Core i7 · 16 GB RAM · 512 GB NVMe",
            Branding = branding,
            Fixes =
            [
                new WorkflowFix("fix-pua", "Turn on PUA blocking", "Blocks adware and junk installers.", "Security", SuggestionRisk.Low, FixSource.Remediation, 1, Undo: UndoSupport.Full),
            ],
        };

        var html = ClientReport.BuildIntake(state, checks, new DateTimeOffset(2026, 12, 28, 15, 0, 0, TimeSpan.Zero), branding);

        Assert.Equal("FAIL", ClientReport.IntakeVerdict(checks));
        Assert.Contains("Peak PC Repair", html);
        Assert.Contains("PC Intake &amp; Diagnostic Report", html);
        Assert.Contains("CUSTOMER-LAPTOP", html);
        Assert.Contains("Read-only intake — no changes made to this PC", html);
        Assert.Contains("Battery health 96%", html);
        Assert.Contains("PUA blocking is off", html);
        Assert.Contains("SMART warning on C:", html);
        Assert.Contains("Turn on PUA blocking", html);
        Assert.Contains("90-day workmanship warranty.", html);

        var upload = ShopRelayClient.CreateIntakeReportRequest("CUSTOMER-LAPTOP", html, ClientReport.IntakeVerdict(checks));
        Assert.Equal(ShopRelayClient.KindIntakeReport, upload.Kind);
        Assert.StartsWith("IR-", upload.Id);
        Assert.Equal("FAIL", upload.Verdict);
        Assert.Equal("PC Intake & Diagnostic Report — CUSTOMER-LAPTOP", upload.Title);
    }

    [Fact]
    public void IntakeVerdict_ReturnsWarnAndPassAppropriately()
    {
        var warnChecks = new WorkflowCheckItem[]
        {
            new("BatteryPower", "Battery & power plan", DiagnosticStatus.Ok, "Good"),
            new("SecurityEssentials", "Security essentials", DiagnosticStatus.Warning, "PUA off"),
        };
        Assert.Equal("WARN", ClientReport.IntakeVerdict(warnChecks));

        var passChecks = new WorkflowCheckItem[]
        {
            new("BatteryPower", "Battery & power plan", DiagnosticStatus.Ok, "Good"),
        };
        Assert.Equal("PASS", ClientReport.IntakeVerdict(passChecks));
    }
}
