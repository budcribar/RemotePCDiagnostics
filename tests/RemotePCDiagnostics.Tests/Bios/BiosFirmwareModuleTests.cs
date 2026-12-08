using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.Modules.BiosFirmware;

namespace RemotePCDiagnostics.Tests.Bios;

public sealed class BiosFirmwareModuleTests
{
    private static BiosUpdateCheckOutcome MakeOutcome(
        BiosLatestInfo latest,
        string version = "F.34",
        string? providerId = "hp",
        string? providerDisplayName = "HP")
    {
        var identity = BiosIdentityFactory.Hp(
            model: "HP OmniBook X Laptop 14-fe0xxx",
            boardProduct: "8CBE",
            biosVersion: version);
        return new BiosUpdateCheckOutcome(identity, identity.CurrentBios, latest, providerId, providerDisplayName);
    }

    [Fact]
    public void Build_UpdateAvailableRecommended_ReturnsWarningWithInstallAction()
    {
        var latest = BiosLatestInfo.UpdateAvailable(
            "hp",
            latestVersion: "F.36",
            releaseDate: new DateOnly(2026, 9, 15),
            severity: BiosUpdateSeverity.Recommended,
            packageId: "sp160001",
            sizeBytes: 24 * 1024 * 1024,
            releaseSummary: "Improves system stability.");
        var outcome = MakeOutcome(latest);

        var report = BiosFirmwareModule.Build(outcome);

        Assert.Equal(DiagnosticStatus.Warning, report.Status);
        Assert.Contains("F.34", report.Summary, StringComparison.Ordinal);
        Assert.Contains("F.36", report.Summary, StringComparison.Ordinal);
        Assert.Equal(2, report.Cards.Count);

        var updateCard = report.Cards[0];
        Assert.Equal("bios-update", updateCard.Id);
        Assert.Equal(AreaLevel.Warning, updateCard.Level);
        var action = Assert.Single(updateCard.Actions!);
        Assert.Equal(RemediationKind.InstallBiosUpdate, action.Kind);
        Assert.Equal("F.36", action.Target);
        Assert.Contains("F.36", action.ButtonText, StringComparison.Ordinal);

        var currentCard = report.Cards[1];
        Assert.Equal("bios-current", currentCard.Id);
        Assert.Equal("F.34", currentCard.Headline);
    }

    [Fact]
    public void Build_UpdateAvailableCritical_ReturnsErrorWithInstallAction()
    {
        var latest = BiosLatestInfo.UpdateAvailable(
            "hp",
            latestVersion: "F.36",
            severity: BiosUpdateSeverity.Critical);
        var report = BiosFirmwareModule.Build(MakeOutcome(latest));

        Assert.Equal(DiagnosticStatus.Error, report.Status);
        Assert.Equal(AreaLevel.Error, report.Cards[0].Level);
        Assert.Single(report.Cards[0].Actions!);
    }

    [Fact]
    public void Build_UpdateAvailableNonInstallableProvider_OmitsInstallActionAndAddsManualNote()
    {
        var latest = BiosLatestInfo.UpdateAvailable("msi", "1.20");
        var provider = new StubBiosProvider("msi", "MSI", canInstall: false);

        var report = BiosFirmwareModule.Build(MakeOutcome(latest, providerId: "msi", providerDisplayName: "MSI"), provider);

        Assert.Equal(DiagnosticStatus.Warning, report.Status);
        Assert.Null(report.Cards[0].Actions);
        Assert.False(string.IsNullOrWhiteSpace(report.Cards[0].Note));
    }

    [Fact]
    public void Build_UpToDate_ReturnsOkWithNoActions()
    {
        var latest = BiosLatestInfo.UpToDate("hp", "F.34");
        var report = BiosFirmwareModule.Build(MakeOutcome(latest));

        Assert.Equal(DiagnosticStatus.Ok, report.Status);
        Assert.Equal(AreaLevel.Ok, report.Cards[0].Level);
        Assert.Null(report.Cards[0].Actions);
        Assert.Contains("up to date", report.Summary, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("F.34", report.Summary, StringComparison.Ordinal);
        Assert.Equal("Up to date", report.Cards[0].Headline);
        Assert.DoesNotContain("F.34", report.Cards[0].Meta, StringComparison.Ordinal);
        Assert.Equal("F.34", report.Cards[1].Headline);
    }

    [Fact]
    public void Build_UpToDate_LabelsCatalogDateSeparatelyFromTheInstalledDate()
    {
        var current = new BiosCurrentInfo("HP", "01.19.00", new DateOnly(2026, 6, 12), Family: "U70");
        var latest = BiosLatestInfo.UpToDate("hp", "01.19.00", new DateOnly(2026, 8, 6));
        var identity = new BiosSystemIdentity("HP", "warpath", "", "HP", "896D", "", "", "", "", current);
        var report = BiosFirmwareModule.Build(new BiosUpdateCheckOutcome(identity, current, latest, "hp", "HP"));

        Assert.Equal(DiagnosticStatus.Ok, report.Status);
        Assert.Equal("Up to date", report.Cards[0].Headline);
        Assert.Contains("Installed 2026-06-12", report.Cards[0].Meta, StringComparison.Ordinal);
        Assert.Contains("catalog package 2026-08-06", report.Cards[0].Meta, StringComparison.Ordinal);
        Assert.Contains(report.Cards[0].Rows, row => row.Values[0] == "Latest release date" && row.Values[1] == "2026-08-06");
        Assert.DoesNotContain(report.Cards[0].Rows, row => row.Values[0] == "Installed release date");
        Assert.Contains(report.Cards[1].Rows, row => row.Values[0] == "Installed release date" && row.Values[1] == "2026-06-12");
    }

    [Fact]
    public void Build_UnsupportedHardware_ReturnsOkNeutralWithoutErrorBadge()
    {
        var latest = BiosLatestInfo.Unsupported("hp", "No catalog entry.");
        var report = BiosFirmwareModule.Build(MakeOutcome(latest));

        Assert.Equal(DiagnosticStatus.Ok, report.Status);
        Assert.Equal(AreaLevel.Neutral, report.Cards[0].Level);
        Assert.Null(report.Cards[0].Actions);
    }

    [Theory]
    [InlineData(BiosCheckStatus.Offline)]
    [InlineData(BiosCheckStatus.ProviderUnavailable)]
    [InlineData(BiosCheckStatus.Failed)]
    public void Build_TransientOrErrorStatuses_ReturnWarning(BiosCheckStatus status)
    {
        var latest = new BiosLatestInfo(status, "hp", Message: "Catalog unreachable.");
        var report = BiosFirmwareModule.Build(MakeOutcome(latest));

        Assert.Equal(DiagnosticStatus.Warning, report.Status);
        Assert.Equal(AreaLevel.Warning, report.Cards[0].Level);
        Assert.Null(report.Cards[0].Actions);
    }

    [Fact]
    public async Task RefreshAsync_WithStubService_ProducesAreaReportWithIncludeInRunAll()
    {
        var latest = BiosLatestInfo.UpdateAvailable("hp", "F.36");
        var svc = new StubBiosService(MakeOutcome(latest), new StubBiosProvider("hp", "HP", canInstall: true));
        var module = new BiosFirmwareModule(svc);

        Assert.True(((IDiagnosticModule)module).IncludeInRunAll);
        Assert.Equal(ModuleIds.BiosFirmware, module.Id);
        Assert.Equal(ModuleSlugs.BiosFirmware, module.Name);

        var result = await module.RefreshAsync(progress: null);
        Assert.Equal(DiagnosticStatus.Warning, result.Status);
        var report = Assert.IsType<AreaReport>(result.Payload);
        Assert.Single(report.Cards[0].Actions!);
    }

    [Fact]
    public async Task RemediationService_InstallBiosUpdate_PlansAndExecutesViaBiosService()
    {
        var latest = BiosLatestInfo.UpdateAvailable("hp", "F.36");
        var outcome = MakeOutcome(latest);
        var installResult = new BiosInstallResult(
            Succeeded: true,
            Status: BiosInstallStatus.StagedForReboot,
            RequiresReboot: true,
            PreviousVersion: "F.34",
            TargetVersion: "F.36",
            Message: "BIOS F.36 staged; restart to finish.");
        var biosSvc = new StubBiosService(outcome, new StubBiosProvider("hp", "HP", canInstall: true), installResult);

        var remediation = new RemediationService(new SystemCommandRunner(), bios: biosSvc);
        var action = new AreaAction(RemediationKind.InstallBiosUpdate, "Update BIOS to F.36", "F.36", "BIOS F.36");

        var plan = remediation.Plan(action);
        Assert.True(plan.Allowed);
        Assert.Contains("F.36", plan.Title, StringComparison.Ordinal);

        var exec = await remediation.ExecuteAsync(action);
        Assert.True(exec.Success);
        Assert.Equal(1, exec.UpdatesInstalled);
        Assert.True(exec.RestartNeeded);
        Assert.NotNull(biosSvc.LastInstallRequest);
        Assert.True(biosSvc.LastInstallRequest!.Approved);
        Assert.True(biosSvc.LastInstallRequest.SuspendBitLocker);
        Assert.False(biosSvc.LastInstallRequest.AllowReboot);
    }

    [Theory]
    [InlineData("F.36", "F.36", false)]
    [InlineData("f.36 ", "F.36", false)]
    [InlineData("latest", "F.37", false)]
    [InlineData("", "F.37", false)]
    [InlineData(null, "F.37", false)]
    [InlineData("F.36", "F.37", true)]
    [InlineData("F.36", null, true)]
    public void BiosVersionChanged_OnlyWhenTheApprovedVersionDiffers(string? approved, string? offered, bool changed) =>
        Assert.Equal(changed, RemediationService.BiosVersionChanged(approved, offered));

    [Fact]
    public async Task RemediationService_InstallBiosUpdate_RefusesWhenTheCatalogOffersANewerVersionThanApproved()
    {
        var outcome = MakeOutcome(BiosLatestInfo.UpdateAvailable("hp", "F.37"));
        var biosSvc = new StubBiosService(outcome, new StubBiosProvider("hp", "HP", canInstall: true));
        var remediation = new RemediationService(new SystemCommandRunner(), bios: biosSvc);

        var exec = await remediation.ExecuteAsync(new AreaAction(RemediationKind.InstallBiosUpdate, "Update BIOS to F.36", "F.36", "BIOS F.36"));

        Assert.False(exec.Success);
        Assert.Contains("F.36 to F.37", exec.Message, StringComparison.Ordinal);
        Assert.Null(biosSvc.LastInstallRequest); // nothing was installed
    }

    [Fact]
    public async Task RunTracked_InstallBiosUpdate_StagedUpdateRestartsThePcAndTheRemoteSessionResumes()
    {
        var staged = new BiosInstallResult(true, BiosInstallStatus.StagedForReboot, RequiresReboot: true, PreviousVersion: "F.34", TargetVersion: "F.36", Message: "BIOS F.36 staged.");
        var biosSvc = new StubBiosService(MakeOutcome(BiosLatestInfo.UpdateAvailable("hp", "F.36")), new StubBiosProvider("hp", "HP", canInstall: true), staged);
        var launcher = new ScriptedLauncher((_, _) => ScriptedLauncher.Ok(""));
        var runner = new SystemCommandRunner(launcher);
        var statePath = Path.Combine(Path.GetTempPath(), "rpd-bios-reboot-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var session = new SessionContext(SessionMode.Remote);
            var remediation = new RemediationService(runner, session, bios: biosSvc,
                rebootResume: new RebootResumeCoordinator(runner, stateFilePath: statePath, executablePath: @"C:\App\RemotePCDiagnostics.Host.exe"));

            var r = await remediation.RunTrackedAsync(new AreaAction(RemediationKind.InstallBiosUpdate, "Update BIOS to F.36", "F.36", "BIOS F.36"), "BiosFirmware");

            Assert.True(r.Success);
            Assert.Contains("restarts in 60 seconds", r.Message, StringComparison.Ordinal);
            Assert.Contains("reconnects", r.Message, StringComparison.Ordinal);
            // The same restart as "Restart PC in 60s": shutdown /g (sign back in where Windows allows) with the resume state saved.
            Assert.Contains(launcher.Calls, c => c.File.EndsWith("shutdown.exe", StringComparison.OrdinalIgnoreCase) && c.Args.Contains("/g"));
            Assert.True(File.Exists(statePath));
            Assert.True(biosSvc.LastInstallRequest!.SuspendBitLocker);
            Assert.False(biosSvc.LastInstallRequest.AllowReboot); // the vendor tool never reboots by itself
        }
        finally
        {
            if (File.Exists(statePath)) File.Delete(statePath);
        }
    }

    [Fact]
    public async Task Execute_InstallBiosUpdate_FromTheWorkflowDoesNotScheduleItsOwnRestart()
    {
        var staged = new BiosInstallResult(true, BiosInstallStatus.StagedForReboot, RequiresReboot: true, PreviousVersion: "F.34", TargetVersion: "F.36", Message: "BIOS F.36 staged.");
        var biosSvc = new StubBiosService(MakeOutcome(BiosLatestInfo.UpdateAvailable("hp", "F.36")), new StubBiosProvider("hp", "HP", canInstall: true), staged);
        var launcher = new ScriptedLauncher((_, _) => ScriptedLauncher.Ok(""));
        var remediation = new RemediationService(new SystemCommandRunner(launcher), bios: biosSvc);

        // The service workflow calls ExecuteAsync and restarts the PC itself once every fix has run.
        var r = await remediation.ExecuteAsync(new AreaAction(RemediationKind.InstallBiosUpdate, "Update BIOS to F.36", "F.36", "BIOS F.36"));

        Assert.True(r.Success);
        Assert.True(r.RestartNeeded);
        Assert.DoesNotContain(launcher.Calls, c => c.File.EndsWith("shutdown.exe", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void RemediationService_InstallBiosUpdate_NotAllowedWhenBiosServiceMissing()
    {
        var remediation = new RemediationService(new SystemCommandRunner());
        var plan = remediation.Plan(new AreaAction(RemediationKind.InstallBiosUpdate, "Update BIOS", "F.36", "BIOS F.36"));
        Assert.False(plan.Allowed);
    }

    [Fact]
    public void FixMetadata_ForInstallBiosUpdate_IsOptInSlowPermanentAndKeyed()
    {
        Assert.Equal("installbiosupdate", FixKeys.Of(RemediationKind.InstallBiosUpdate));
        Assert.True(FixTraits.Slow(RemediationKind.InstallBiosUpdate));
        Assert.True(FixTraits.MayNeedRestart(RemediationKind.InstallBiosUpdate));
        Assert.Equal(UndoSupport.None, Undoability.Of(RemediationKind.InstallBiosUpdate));

        var latest = BiosLatestInfo.UpdateAvailable("hp", "F.36");
        var report = BiosFirmwareModule.Build(MakeOutcome(latest));
        var result = new DiagnosticResult(ModuleSlugs.BiosFirmware, report.Status, report.Summary, DateTimeOffset.Now, report);
        var fixes = FixCatalog.Build([result], []);

        var fix = Assert.Single(fixes, f => f.Remediation?.Kind == RemediationKind.InstallBiosUpdate);
        Assert.False(fix.DefaultOn);
        Assert.Equal("BIOS & firmware", fix.AreaKey);
    }

    [Fact]
    public void Build_UpdateAvailable_DoesNotRepeatVersionInHeadlineOrMetaAndTitleDoesNotDoubleBios()
    {
        var latest = BiosLatestInfo.UpdateAvailable("hp", "01.19.00");
        var report = BiosFirmwareModule.Build(MakeOutcome(latest, version: "01.17.00"));
        var updateCard = report.Cards[0];

        Assert.Equal("Update available", updateCard.Headline);
        Assert.DoesNotContain("01.19.00", updateCard.Headline, StringComparison.Ordinal);
        Assert.DoesNotContain("01.19.00", updateCard.Meta, StringComparison.Ordinal);

        var action = Assert.Single(updateCard.Actions!);
        Assert.Equal("01.19.00", action.TargetLabel);

        var remediation = new RemediationService(new SystemCommandRunner(), bios: new StubBiosService(MakeOutcome(latest), new StubBiosProvider("hp", "HP", true)));
        var plan = remediation.Plan(action);
        Assert.Equal("Update BIOS to 01.19.00?", plan.Title);

        // Even if a caller passes "BIOS 01.19.00", Plan() must not produce "Update BIOS to BIOS 01.19.00?"
        var planLegacy = remediation.Plan(action with { TargetLabel = "BIOS 01.19.00" });
        Assert.Equal("Update BIOS to 01.19.00?", planLegacy.Title);
    }

    [Fact]
    public async Task ScheduleCleanRestart_FallsBackFromGToR_WhenGIsRejectedInSession0()
    {
        var calls = new List<IReadOnlyList<string>>();
        var runner = new SystemCommandRunner(new ScriptedLauncher((file, args) =>
        {
            if (file.EndsWith("shutdown.exe", StringComparison.OrdinalIgnoreCase))
            {
                calls.Add(args);
                var isG = args.Count > 0 && args[0] == "/g";
                return isG
                    ? new ProcessResult(1191, "", "The /g option is not supported.")
                    : new ProcessResult(0, "", "");
            }
            return new ProcessResult(0, "", "");
        }));

        var remediation = new RemediationService(runner);
        var res = await remediation.ExecuteAsync(new AreaAction(RemediationKind.ScheduleCleanRestart, "Restart", "", "Restart"));

        Assert.True(res.Success);
        Assert.Equal(2, calls.Count);
        Assert.Equal("/g", calls[0][0]);
        Assert.Equal("/r", calls[1][0]);
    }

    private sealed class StubBiosProvider(string vendorId, string displayName, bool canInstall) : IBiosUpdateProvider
    {
        public string VendorId => vendorId;
        public string DisplayName => displayName;
        public int Priority => 100;
        public BiosProviderCapabilities Capabilities => new(CanCheckLatest: true, CanInstall: canInstall, RequiresReboot: true, RequiresElevation: true, RequiresInternet: true);
        public bool CanHandle(BiosSystemIdentity system) => true;
        public Task<BiosCurrentInfo> GetCurrentVersionAsync(BiosSystemIdentity system, CancellationToken ct = default) => Task.FromResult(system.CurrentBios);
        public Task<BiosLatestInfo> GetLatestVersionAsync(BiosSystemIdentity system, BiosCurrentInfo current, CancellationToken ct = default) => throw new NotImplementedException();
        public Task<BiosInstallResult> InstallAsync(BiosInstallRequest request, IProgress<BiosInstallProgress>? progress = null, CancellationToken ct = default) => throw new NotImplementedException();
    }

    private sealed class StubBiosService(BiosUpdateCheckOutcome outcome, IBiosUpdateProvider provider, BiosInstallResult? installResult = null) : IBiosUpdateService
    {
        public BiosInstallRequest? LastInstallRequest { get; private set; }
        public IReadOnlyList<IBiosUpdateProvider> Providers => [provider];
        public IBiosUpdateProvider? ResolveProvider(BiosSystemIdentity system) => provider;
        public Task<BiosCurrentInfo> GetCurrentVersionAsync(CancellationToken ct = default) => Task.FromResult(outcome.Current);
        public Task<BiosUpdateCheckOutcome> CheckForUpdateAsync(CancellationToken ct = default) => Task.FromResult(outcome);
        public Task<BiosSafetyCheckResult> EvaluateInstallSafetyAsync(BiosInstallRequest request, CancellationToken ct = default) =>
            Task.FromResult(new BiosSafetyCheckResult(true, [], []));
        public Task<BiosInstallResult> InstallUpdateAsync(BiosInstallRequest request, IProgress<BiosInstallProgress>? progress = null, CancellationToken ct = default)
        {
            LastInstallRequest = request;
            progress?.Report(new BiosInstallProgress(BiosInstallStage.Installing, 50, "Staging BIOS update…"));
            return Task.FromResult(installResult ?? new BiosInstallResult(true, BiosInstallStatus.Completed, PreviousVersion: request.Current.Version, TargetVersion: request.Target.LatestVersion));
        }
    }
}
