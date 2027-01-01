using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Tests;

public class WindowsRepairTests
{
    private const string DismOk = "Deployment Image Servicing and Management tool\n[==========================100.0%==========================]\nThe restore operation completed successfully.\nThe operation completed successfully.";

    [Fact]
    public void A_repair_that_ran_out_of_time_does_not_blame_missing_admin_rights()
    {
        var dism = WindowsRepair.RanOutOfTimeReason(RepairStep.RestoreHealth, WindowsRepair.DismTimeout)!;
        Assert.Contains("DISM", dism);
        Assert.Contains("45", dism);
        Assert.DoesNotContain(ElevationService.AdminRepairHint, dism);
        Assert.Contains("SFC", WindowsRepair.RanOutOfTimeReason(RepairStep.SfcScanNow, WindowsRepair.SfcTimeout));
        Assert.Null(WindowsRepair.RanOutOfTimeReason(RepairStep.RestoreHealth, TimeSpan.FromSeconds(1)));
    }

    [Fact]
    public void Dism_Success_IsOk() => Assert.Equal(DiagnosticStatus.Ok, WindowsRepair.ParseDism(DismOk, 0).Status);

    [Fact]
    public void Dism_3010_IsOkWithReboot()
    {
        var (st, sum, reboot) = WindowsRepair.ParseDism(DismOk, 3010);
        Assert.Equal(DiagnosticStatus.Ok, st);
        Assert.True(reboot);
        Assert.Contains("restart", sum);
    }

    [Theory]
    [InlineData("0x800f0915", "payload")]
    [InlineData("0x800f081f", "source")]
    [InlineData("0x800f0906", "internet")]
    [InlineData("0x800f0907", "organization's settings")]
    [InlineData("0x800f0954", "organization's settings")]
    [InlineData("0x80073712", "damaged")]
    [InlineData("0x80070002", "path")]
    public void Dism_KnownErrors_HavePlainHints(string code, string word)
    {
        var (st, sum, _) = WindowsRepair.ParseDism($"Error: {code}\nThe operation failed.", 1);
        Assert.Equal(DiagnosticStatus.Error, st);
        Assert.Contains(code, sum, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(word, sum, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Dism_NegativeExitCode_FormatsAsHexWithoutNegativeDecimal()
    {
        // Exit code -2146498283 is 0x800F0915 (DISM_E_SOURCE_NOT_FOUND)
        const int exitCode = -2146498283;
        var (st, sum, _) = WindowsRepair.ParseDism("The operation failed.", exitCode);
        Assert.Equal(DiagnosticStatus.Error, st);
        Assert.Contains("0x800F0915", sum);
        Assert.DoesNotContain("-2146498283", sum);
        Assert.Contains("payload", sum, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Dism_WithDismLogExcerpt_ExtractsFailedPackageAndActionableSummary()
    {
        const string excerpt = @"
2026-11-15 12:34:56, Error DISM DISM Package Manager: PID=1234 TID=5678 Failed to download payload for package: Package_for_RollupFix~31bf3856ad364e35~amd64~~19041.3570.1.7 - CPackageManagerRestoreHealthHandler::DownloadPackagePayload(hr:0x800f0915)
2026-11-15 12:34:56, Error DISM DISM Package Manager: PID=1234 TID=5678 The repair content could not be found anywhere: Package_for_RollupFix~31bf3856ad364e35~amd64~~19041.3570.1.7 - CPackageManagerRestoreHealthHandler::DownloadPackagePayload(hr:0x800f0915)";

        var summary = WindowsRepair.SummarizeDism(excerpt);
        Assert.Contains("Package_for_RollupFix~31bf3856ad364e35~amd64~~19041.3570.1.7", summary);
        Assert.Contains("Missing repair payload", summary);

        var (st, sum, _) = WindowsRepair.ParseDism("The operation failed.", -2146498283, excerpt);
        Assert.Equal(DiagnosticStatus.Error, st);
        Assert.Contains("Package_for_RollupFix~31bf3856ad364e35~amd64~~19041.3570.1.7", sum);
        Assert.Contains("0x800F0915", sum);
    }

    // Bud's service workflow on 2026-11-18: RestoreHealth failed with 0x800F0915. The summary must say why and what to do next.
    private const string PayloadLog = "2026-11-18 18:55:02, Error DISM DISM Package Manager: PID=4321 TID=8765 Failed to download payload for package: "
        + "Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.2314.1.10 - CPackageManagerRestoreHealthHandler::DownloadPackagePayload(hr:0x800f0915)";

    [Fact]
    public void Dism_MissingPayload_GivesReasonAndNextStep()
    {
        var (st, sum, _) = WindowsRepair.ParseDism("Error: 0x800f0915\n\nThe repair content could not be found anywhere.", unchecked((int)0x800f0915));
        Assert.Equal(DiagnosticStatus.Error, st);
        Assert.Contains("0x800F0915", sum);
        Assert.Contains("repair payload not found", sum);
        Assert.Contains("nothing was repaired", sum);
        Assert.Contains($"Mount (double-click) a {RemotePCDiagnostics.Core.Localization.OsTerminology.CurrentOsName} ISO file", sum);
        Assert.Contains("Repair from that image", sum);
    }

    [Fact]
    public void Dism_MissingPayload_OnlyInDismLog_IsStillRecognized()
    {
        // The console showed a generic failure; dism.log names the missing payload.
        var (st, sum, _) = WindowsRepair.ParseDism("The operation failed.", unchecked((int)0x80004005), PayloadLog);
        Assert.Equal(DiagnosticStatus.Error, st);
        Assert.Contains("0x800F0915", sum);
        Assert.Contains("Mount (double-click)", sum);
        Assert.Contains("Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.2314.1.10", sum);
    }

    [Fact]
    public void Dism_Success_IgnoresPayloadFailureThatDismRecoveredFrom()
    {
        var (st, _, _) = WindowsRepair.ParseDism(DismOk, 0, PayloadLog);
        Assert.Equal(DiagnosticStatus.Ok, st);
    }

    [Fact]
    public void Dism_MissingPayload_FromImage_AdvisesMatchingBuild()
    {
        var (st, sum, _) = WindowsRepair.ParseDism("Error: 0x800f081f\nThe source files could not be found.", unchecked((int)0x800f081f), fromImage: true);
        Assert.Equal(DiagnosticStatus.Error, st);
        Assert.Contains("0x800F081F", sum);
        Assert.Contains("image doesn't have the files", sum);
        Assert.Contains($"exactly this PC's {RemotePCDiagnostics.Core.Localization.OsTerminology.CurrentOsName} version and edition", sum);
        Assert.DoesNotContain("Mount (double-click)", sum);
    }

    [Theory]
    [InlineData("Error: 0x800f0915", null, null, "0x800F0915")]
    [InlineData("", -2146498283, null, "0x800F0915")]
    [InlineData("The source files could not be found.", 1, null, "0x800F081F")]
    [InlineData("The operation failed.", 1, "hr:0x800f081f", "0x800F081F")]
    [InlineData("The operation failed.", 1, "Failed to get provider", null)]
    [InlineData("Error: 0x800f0906", 1, null, null)]
    public void MissingPayloadCode_ReadsOutputExitCodeAndLog(string output, int? exitCode, string? log, string? expected) =>
        Assert.Equal(expected, WindowsRepair.MissingPayloadCode(output, exitCode, log));

    [Fact]
    public void Dism_Success_SaysWhetherARestartIsNeeded()
    {
        Assert.Contains("No restart needed", WindowsRepair.ParseDism(DismOk, 0).Summary);
        Assert.Contains("restart finishes", WindowsRepair.ParseDism(DismOk, 3010).Summary);
        Assert.True(WindowsRepair.ParseCleanup("The operation completed successfully.", 3010).Reboot);
        Assert.True(WindowsRepair.ParseCleanup("The operation completed successfully.", 0).Reboot);
    }

    [Fact]
    public void Dism_GenericNegativeExitCode_FormatsHex()
    {
        const int exitCode = unchecked((int)0x80004005); // E_FAIL
        var (st, sum, _) = WindowsRepair.ParseDism("Unknown failure", exitCode);
        Assert.Equal(DiagnosticStatus.Error, st);
        Assert.Contains("0x80004005", sum);
        Assert.DoesNotContain(exitCode.ToString(), sum);
    }

    [Fact]
    public void Dism_GenericFailure_IsError()
    {
        Assert.Equal(DiagnosticStatus.Error, WindowsRepair.ParseDism("Error: 87", 87).Status);
        Assert.Equal(DiagnosticStatus.Error, WindowsRepair.ParseDism("", null).Status);
    }

    [Fact]
    public void Sfc_Clean_IsOk() =>
        Assert.Equal(DiagnosticStatus.Ok, WindowsRepair.ParseSfc("Windows Resource Protection did not find any integrity violations.", 0).Status);

    [Fact]
    public void Sfc_Repaired_IsOkRepaired()
    {
        var (st, sum, _) = WindowsRepair.ParseSfc("Windows Resource Protection found corrupt files and successfully repaired them.", 0);
        Assert.Equal(DiagnosticStatus.Ok, st);
        Assert.Contains("repaired", sum);
    }

    [Fact]
    public void Sfc_UnableToFix_IsError() =>
        Assert.Equal(DiagnosticStatus.Error, WindowsRepair.ParseSfc("Windows Resource Protection found corrupt files but was unable to fix some of them.", 0).Status);

    [Fact]
    public void Sfc_Pending_IsRebootWarning()
    {
        var (st, _, reboot) = WindowsRepair.ParseSfc("There is a system repair pending which requires reboot to complete.", 0);
        Assert.Equal(DiagnosticStatus.Warning, st);
        Assert.True(reboot);
    }

    [Fact]
    public void Sfc_Localized_UsesExitCodeAndCbs()
    {
        const string german = "Der Windows-Ressourcenschutz hat keine Integritätsverletzungen gefunden.";
        Assert.Equal(DiagnosticStatus.Ok, WindowsRepair.ParseSfc(german, 0, ["2026-11-02 10:00:00, Info CSI 00000001 [SR] Verify complete"]).Status);
        Assert.Equal(DiagnosticStatus.Ok, WindowsRepair.ParseSfc(german, 0, ["... [SR] Repairing corrupted file \\??\\C:\\Windows\\x.dll"]).Status);
        Assert.Equal(DiagnosticStatus.Error, WindowsRepair.ParseSfc(german, 0, ["... [SR] Cannot repair member file x.dll"]).Status);
        Assert.Equal(DiagnosticStatus.Error, WindowsRepair.ParseSfc(german, 0).Status); // unknown without CBS evidence
    }

    [Fact]
    public void CleanOutput_StripsProgress()
    {
        var c = WindowsRepair.CleanOutput("Beginning\r\n[====  10.0%   ]\r\nVerification 45% complete.\r\nDone.\0");
        Assert.DoesNotContain("%", c);
        Assert.Contains("Beginning", c);
        Assert.Contains("Done.", c);
    }

    private static DiagnosticResult R(string module, DiagnosticStatus st, string msg = "x", bool cancelled = false) =>
        new(module, st, msg, DateTimeOffset.Now, new AreaReport([], msg, st, Cancelled: cancelled)) { Cancelled = cancelled };
    private static DiagnosticResult Integrity(DiagnosticResult dism, DiagnosticResult? sfc = null) =>
        new(ModuleSlugs.WindowsIntegrity, (DiagnosticStatus)Math.Max((int)dism.Status, (int)(sfc?.Status ?? DiagnosticStatus.NotRun)),
            "Windows integrity scan", DateTimeOffset.Now, new WindowsIntegrityResults(dism, sfc));

    [Fact]
    public void Catalog_DismCorrupt_OffersBoth_DismFirst()
    {
        var fixes = FixCatalog.RepairFixes([Integrity(R(DismScanHealthModule.ModuleName, DiagnosticStatus.Warning), R(SfcVerifyOnlyModule.ModuleName, DiagnosticStatus.Ok))]);
        Assert.Equal([RemediationKind.RepairComponentStore, RemediationKind.RepairSystemFiles], fixes.OrderBy(f => f.Order).Select(f => f.Remediation!.Kind));
        Assert.All(fixes, f => { Assert.True(f.DefaultOn); Assert.True(f.NeedsAdmin); Assert.Equal(UndoSupport.None, f.Undo); });
    }

    [Fact]
    public void Catalog_SfcOnly_OffersSfc() =>
        Assert.Equal(RemediationKind.RepairSystemFiles, Assert.Single(FixCatalog.RepairFixes([Integrity(R(DismScanHealthModule.ModuleName, DiagnosticStatus.Ok), R(SfcVerifyOnlyModule.ModuleName, DiagnosticStatus.Warning))])).Remediation!.Kind);

    [Fact]
    public void Catalog_CleanOrCancelled_OffersNothing()
    {
        Assert.Empty(FixCatalog.RepairFixes([Integrity(R(DismScanHealthModule.ModuleName, DiagnosticStatus.Ok), R(SfcVerifyOnlyModule.ModuleName, DiagnosticStatus.Ok))]));
        Assert.Empty(FixCatalog.RepairFixes([Integrity(R(DismScanHealthModule.ModuleName, DiagnosticStatus.Warning, "Scan cancelled", cancelled: true))]));
    }

    [Fact]
    public void Catalog_CannotBeRepaired_StillOffered_NeedsSource()
    {
        var fix = FixCatalog.RepairFixes([Integrity(R(DismScanHealthModule.ModuleName, DiagnosticStatus.Warning, DismScanHealthModule.CannotBeRepairedSummary))])
            .Single(f => f.Remediation!.Kind == RemediationKind.RepairComponentStore);
        Assert.Equal("needs-source", fix.Remediation!.Target);
    }

    [Fact]
    public async Task Combined_repair_runs_dism_restorehealth_then_sfc_scannow()
    {
        var calls = new List<string>();
        var progress = new List<string>();
        var launcher = new ScriptedLauncher((exe, args) =>
        {
            calls.Add($"{Path.GetFileName(exe)} {string.Join(' ', args)}");
            return Path.GetFileName(exe).Equals("dism.exe", StringComparison.OrdinalIgnoreCase)
                ? ScriptedLauncher.Ok("The restore operation completed successfully.")
                : ScriptedLauncher.Ok("Windows Resource Protection found corrupt files and successfully repaired them.\nNote: Changes will take effect after the next reboot.");
        });
        var runner = new SystemCommandRunner(launcher, isProcessElevated: () => true);

        var result = await WindowsRepair.RunCombinedRepairAsync(runner, new InlineProgress(progress.Add), CancellationToken.None);

        Assert.Equal(WindowsRepair.CombinedId, result.Id);
        Assert.Equal(DiagnosticStatus.Ok, result.Status);
        Assert.True(result.RebootRequired);
        Assert.Equal(2, calls.Count);
        Assert.Equal("dism.exe /English /Online /Cleanup-Image /RestoreHealth", calls[0]);
        Assert.Equal("sfc.exe /scannow", calls[1]);
        Assert.Contains("DISM:", result.Summary);
        Assert.Contains("SFC:", result.Summary);
        Assert.Contains(progress, p => p.StartsWith("Step 1/2 (DISM):", StringComparison.Ordinal));
        Assert.Contains(progress, p => p.StartsWith("Step 2/2 (SFC):", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Combined_repair_stops_after_dism_when_dism_fails()
    {
        var calls = new List<string>();
        var launcher = new ScriptedLauncher((exe, args) =>
        {
            calls.Add(Path.GetFileName(exe));
            return new ProcessResult(unchecked((int)0x800f081f), "Error: 0x800f081f\nThe source files could not be found.", "");
        });
        var runner = new SystemCommandRunner(launcher, isProcessElevated: () => true);

        var result = await WindowsRepair.RunCombinedRepairAsync(runner, null, CancellationToken.None);

        Assert.Equal(DiagnosticStatus.Error, result.Status);
        Assert.Equal(["dism.exe"], calls);
        Assert.Contains("SFC did not run", result.Summary);
    }

    [Fact]
    public void RepairWindowsSystemFiles_is_gated_not_undoable_and_requires_agent()
    {
        Assert.Equal(UndoSupport.None, Undoability.Of(RemediationKind.RepairWindowsSystemFiles));
        Assert.Equal("none", FixTraits.Undo(RemediationKind.RepairWindowsSystemFiles));
        Assert.True(FixAccess.NeedsAgent(RemediationKind.RepairWindowsSystemFiles));
        Assert.True(FixTraits.Slow(RemediationKind.RepairWindowsSystemFiles));
        Assert.True(FixTraits.MayNeedRestart(RemediationKind.RepairWindowsSystemFiles));
        Assert.Equal(SuggestionRisk.Medium, FixCatalog.RiskOf(RemediationKind.RepairWindowsSystemFiles));
        Assert.Equal("repairwindowssystemfiles", FixKeys.Of(RemediationKind.RepairWindowsSystemFiles));
    }

    [Fact]
    public async Task Sfc_card_offers_combined_repair_on_ok_and_warning_and_not_on_error()
    {
        var okLauncher = new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("Windows Resource Protection did not find any integrity violations."));
        var okModule = new SfcVerifyOnlyModule(new SystemCommandRunner(okLauncher, isProcessElevated: () => true));
        var okReport = Assert.IsType<AreaReport>((await okModule.RefreshAsync(null)).Payload);
        Assert.Equal([RemediationKind.RepairWindowsSystemFiles], okReport.Cards[0].Actions!.Select(a => a.Kind));

        var warnLauncher = new ScriptedLauncher((_, _) => new ProcessResult(1, "Windows Resource Protection found integrity violations.", ""));
        var warnModule = new SfcVerifyOnlyModule(new SystemCommandRunner(warnLauncher, isProcessElevated: () => true));
        var warnReport = Assert.IsType<AreaReport>((await warnModule.RefreshAsync(null)).Payload);
        Assert.Equal([RemediationKind.RepairWindowsSystemFiles, RemediationKind.RepairSystemFiles, RemediationKind.ScheduleCleanRestart],
            warnReport.Cards[0].Actions!.Select(a => a.Kind));

        var errLauncher = new ScriptedLauncher((_, _) => new ProcessResult(1, "Windows Resource Protection could not start the repair service.", ""));
        var errModule = new SfcVerifyOnlyModule(new SystemCommandRunner(errLauncher, isProcessElevated: () => true));
        var errReport = Assert.IsType<AreaReport>((await errModule.RefreshAsync(null)).Payload);
        Assert.Null(errReport.Cards[0].Actions);
    }

    private sealed class InlineProgress(Action<string> report) : IProgress<string>
    {
        public void Report(string value) => report(value);
    }
}
