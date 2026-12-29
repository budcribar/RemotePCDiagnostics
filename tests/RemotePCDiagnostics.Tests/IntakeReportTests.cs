using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Workflow;
using Xunit;

namespace RemotePCDiagnostics.Tests;

[Collection("Localization")]
public sealed class IntakeReportTests
{
    [Fact]
    public void BuildIntake_IncludesShopBrandingOmitsTurnedOffChecksAndSummarizesServiceScope()
    {
        var branding = new ShopBranding
        {
            ShopName = "Peak PC Repair",
            Phone = "555-0100",
            Email = "help@peakpc.example",
            TechnicianName = "Alex (AI connector)",
            WarrantyFooter = "90-day workmanship warranty.",
        };
        var checks = new WorkflowCheckItem[]
        {
            new("BatteryPower", "BatteryPower", DiagnosticStatus.Ok, "Battery health 96%"),
            new("SecurityEssentials", "SecurityEssentials", DiagnosticStatus.Warning, "PUA blocking is off"),
            new("DriveHealth", "DriveHealth", DiagnosticStatus.Error, "SMART warning on C:"),
            new("DeveloperSetup", "Developer setup", DiagnosticStatus.Warning, "Skipped: this check is turned off"),
            new("OfficeAddins", "Outlook & Office add-ins", DiagnosticStatus.NotRun, "Waiting"),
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
                new WorkflowFix("fix-llmnr", "Turn off LLMNR", "Disables legacy local name resolution.", "Security", SuggestionRisk.Low, FixSource.Remediation, 1, Undo: UndoSupport.Full),
                new WorkflowFix("fix-edge", "Stop Microsoft Edge from starting with Windows", "Microsoft Edge starts by itself.", "Performance & power", SuggestionRisk.Low, FixSource.Remediation, 1, Undo: UndoSupport.Full),
            ],
        };

        var html = ClientReport.BuildIntake(state, checks, new DateTimeOffset(2026, 12, 28, 15, 0, 0, TimeSpan.Zero), branding);

        Assert.Equal("ATTENTION", ClientReport.IntakeVerdict(checks));
        Assert.Contains("Peak PC Repair", html);
        Assert.Contains("PC Intake &amp; Diagnostic Report", html);
        Assert.Contains("CUSTOMER-LAPTOP", html);
        Assert.Contains("Read-only intake — no changes made to this PC", html);
        Assert.Contains("Battery health 96%", html);
        Assert.Contains("PUA blocking is off", html);
        Assert.Contains("SMART warning on C:", html);
        // Raw check IDs are replaced with friendly localized module titles even in English.
        Assert.DoesNotContain(">BatteryPower<", html);
        Assert.DoesNotContain(">SecurityEssentials<", html);
        Assert.DoesNotContain(">DriveHealth<", html);
        Assert.Contains("Security essentials", html);
        Assert.Contains("90-day workmanship warranty.", html);

        // Turned-off checks are omitted completely from the intake table & counts.
        Assert.DoesNotContain("Skipped: this check is turned off", html);
        Assert.DoesNotContain("Developer setup", html);
        Assert.DoesNotContain("Outlook &amp; Office add-ins", html);
        Assert.Contains("1 issue(s) and 1 warning(s) found across 3 checks", html);

        // Technician name strips "(AI connector)" on customer-facing reports.
        Assert.Contains(">Alex<", html);
        Assert.DoesNotContain("AI connector", html);

        // High-level Recommended Service Scope summarizes areas without leaking DIY instructions.
        Assert.Contains("Recommended Service Scope", html);
        Assert.Contains("intake-service-scope", html);
        Assert.Contains("2 items", html);
        Assert.Contains("1 item", html);
        Assert.DoesNotContain("Turn on PUA blocking", html);
        Assert.DoesNotContain("Turn off LLMNR", html);

        var upload = ShopRelayClient.CreateIntakeReportRequest("CUSTOMER-LAPTOP", html, ClientReport.IntakeVerdict(checks), manufacturerModel: "Dell XPS 15", serialNumber: "SN12345");
        Assert.Equal(ShopRelayClient.KindIntakeReport, upload.Kind);
        Assert.StartsWith("IR-", upload.Id);
        Assert.Equal("ATTENTION", upload.Verdict);
        Assert.Equal("Dell XPS 15", upload.ManufacturerModel);
        Assert.Equal("SN12345", upload.SerialNumber);
        Assert.Equal("PC Intake & Diagnostic Report — CUSTOMER-LAPTOP", upload.Title);
    }

    [Fact]
    public void IntakeVerdict_IgnoresTurnedOffChecksAndReturnsWarnAndPassAppropriately()
    {
        var warnChecks = new WorkflowCheckItem[]
        {
            new("BatteryPower", "Battery & power plan", DiagnosticStatus.Ok, "Good"),
            new("SecurityEssentials", "Security essentials", DiagnosticStatus.Warning, "PUA off"),
        };
        Assert.Equal("WARN", ClientReport.IntakeVerdict(warnChecks));

        var passWithTurnedOffChecks = new WorkflowCheckItem[]
        {
            new("BatteryPower", "Battery & power plan", DiagnosticStatus.Ok, "Good"),
            new("DeveloperSetup", "Developer setup", DiagnosticStatus.Warning, "Skipped: this check is turned off"),
            new("GpuStress", "Graphics (GPU) stress test", DiagnosticStatus.Warning, "No graphics chip could be tested"),
            new("DriveSelfTest", "Drive self-test", DiagnosticStatus.Warning, "Not supported: Disk 0: Msft Virtual Disk"),
            new("Cooling", "Cooling test", DiagnosticStatus.Warning, "Not available on this PC: it reports no CPU temperature or fan speed"),
        };
        Assert.Equal("PASS", ClientReport.IntakeVerdict(passWithTurnedOffChecks));
        var html = ClientReport.BuildIntake(new WorkflowState { Stage = WorkflowStage.Review, Machine = "VM-1" }, passWithTurnedOffChecks, new DateTimeOffset(2026, 12, 28, 15, 0, 0, TimeSpan.Zero));
        Assert.DoesNotContain("No graphics chip could be tested", html);
        Assert.DoesNotContain("Not supported:", html);
        Assert.DoesNotContain("Not available on this PC", html);
        Assert.Contains("intake-passed-grid", html);
    }

    [Fact]
    public void BuildIntake_LocalizesAllHeadingsAndLabelsInGerman()
    {
        var prevCulture = System.Globalization.CultureInfo.CurrentCulture;
        var prevUiCulture = System.Globalization.CultureInfo.CurrentUICulture;
        var prevDefaultCulture = System.Globalization.CultureInfo.DefaultThreadCurrentCulture;
        var prevDefaultUiCulture = System.Globalization.CultureInfo.DefaultThreadCurrentUICulture;
        try
        {
            RemotePCDiagnostics.Core.Localization.SupportedLanguages.Apply("de");
            var checks = new WorkflowCheckItem[]
            {
                new("BatteryPower", "Battery & power plan", DiagnosticStatus.Ok, "Akku 100%"),
                new("SecurityEssentials", "Security essentials", DiagnosticStatus.Warning, "PUA aus"),
            };
            var state = new WorkflowState
            {
                Stage = WorkflowStage.Review,
                Machine = "RPCDWIN11DE",
                Fixes =
                [
                    new WorkflowFix("fix-pua", "Turn on PUA blocking", "Blocks adware.", "Security", SuggestionRisk.Low, FixSource.Remediation, 1, Undo: UndoSupport.Full),
                ],
            };
            var html = ClientReport.BuildIntake(state, checks, new DateTimeOffset(2026, 12, 28, 15, 0, 0, TimeSpan.Zero));
            var decoded = System.Net.WebUtility.HtmlDecode(html);
            Assert.Contains("lang=\"de\"", html);
            Assert.Contains("PC-Aufnahme- & Diagnosebericht", decoded);
            Assert.Contains("Nur-Lese-Aufnahme", decoded);
            Assert.Contains("Diagnoseprüfungen & Ergebnisse", decoded);
            Assert.Contains("Empfohlener Leistungsumfang", decoded);
            Assert.Contains("1 Punkt", decoded);
            Assert.DoesNotContain("PC Intake & Diagnostic Report", decoded);
            Assert.DoesNotContain("Recommended Service Fixes", decoded);
            Assert.DoesNotContain("Read-only intake", decoded);
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentCulture = prevCulture;
            System.Globalization.CultureInfo.CurrentUICulture = prevUiCulture;
            System.Globalization.CultureInfo.DefaultThreadCurrentCulture = prevDefaultCulture;
            System.Globalization.CultureInfo.DefaultThreadCurrentUICulture = prevDefaultUiCulture;
            RemotePCDiagnostics.Core.Localization.SupportedLanguages.ResetActiveCultureForTests();
        }
    }
}
