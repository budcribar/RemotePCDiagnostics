using Bunit;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;
using RemotePCDiagnostics.UI.Shared;

namespace RemotePCDiagnostics.Tests;

public class DashboardUiPolishTests : BunitContext
{
    private void RegisterDashboardServices(ResultStore store, params IDiagnosticModule[] modules)
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var diagnostics = new DiagnosticsService(store, modules);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);
        Services.AddSingleton(new ChecksScreenState(diagnostics, store));
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Local));
        Services.AddSingleton(new AppServices());
    }

    [Fact]
    public void AreaPage_hides_a_fix_message_after_a_newer_check_finishes_but_keeps_it_while_rechecking()
    {
        var fixedAt = DateTimeOffset.UtcNow;
        var fix = new FixRunResult(1, new AreaAction(RemediationKind.InstallLinuxUpdates, "Install updates"), ModuleSlugs.Programs,
            Success: true, Message: "Installed 8 updates.", RestartNeeded: false, FinishedUtc: fixedAt);
        var newerResult = new DiagnosticResult(ModuleSlugs.Programs, DiagnosticStatus.Ok, "Up to date", fixedAt.AddMinutes(1));
        var rechecking = newerResult with { Status = DiagnosticStatus.Running };

        Assert.True(AreaPage.ShouldShowRemediationResult(rechecking, fix));
        Assert.False(AreaPage.ShouldShowRemediationResult(newerResult, fix));
        Assert.True(AreaPage.ShouldShowRemediationResult(newerResult with { Timestamp = fixedAt.AddSeconds(-1) }, fix));
    }

    [Fact]
    public void Dashboard_FreshLaunch_HidesUnrunGroups_AndHasNoRunButtons()
    {
        var store = new ResultStore();
        var driveMod = new FakeModule(ModuleSlugs.DriveHealth, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.DriveHealth)));
        RegisterDashboardServices(store, driveMod);

        var cut = Render<Dashboard>();

        Assert.NotNull(cut.Find("[data-testid='dashboard-identity']"));
        Assert.NotNull(cut.Find("[data-testid='dashboard-summary-health-monitor']"));
        Assert.Empty(cut.FindAll("[data-testid='dashboard-summary-checks']"));
        Assert.Empty(cut.FindAll("[data-testid='dashboard-summary-stress']"));
        Assert.Empty(cut.FindAll("[data-testid='dashboard-summary-interactive']"));
        Assert.Empty(cut.FindAll("[data-testid='dashboard-summary-security']"));
        Assert.Empty(cut.FindAll("[data-testid='dashboard-summary-benchmark']"));
        Assert.Empty(cut.FindAll("[data-testid='dashboard-summary-changes']"));
        Assert.Empty(cut.FindAll("[data-testid='dashboard-summary-qa']"));
        Assert.Empty(cut.FindAll("[data-testid='dashboard-runall']"));
    }

    private sealed class StoppedAgent : IElevationContext
    {
        public bool IsProcessElevated => false;
        public bool IsAdminHelperConnected { get; private set; }
        public bool AgentStopped => !IsAdminHelperConnected;
        public bool CanStart { get; set; }
        public int Prompts;
        public event Action? Changed;
        public Task<ElevationResult> EnableAdminModeAsync(CancellationToken ct = default) { Prompts++; return Task.FromResult(new ElevationResult(false, true, "")); }
        public Task<ElevationResult> StartAgentAsync(CancellationToken ct = default)
        {
            IsAdminHelperConnected = CanStart;
            if (CanStart) Changed?.Invoke();
            return Task.FromResult(new ElevationResult(CanStart, false, ""));
        }
    }

    [Fact]
    public void Dashboard_says_the_agent_is_stopped_and_starts_it_without_asking_for_permission()
    {
        RegisterDashboardServices(new ResultStore());
        var agent = new StoppedAgent();
        Services.AddSingleton(new AppServices(Elevation: agent));
        var cut = Render<Dashboard>();
        Assert.Contains("The Agent is stopped", cut.Find("[data-testid='dashboard-agent-stopped']").TextContent);

        cut.Find("[data-testid='dashboard-agent-start']").Click();
        cut.WaitForAssertion(() => Assert.Contains("didn't start", cut.Find("[data-testid='dashboard-agent-stopped']").TextContent));

        agent.CanStart = true;
        cut.Find("[data-testid='dashboard-agent-start']").Click();
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[data-testid='dashboard-agent-stopped']")));
        Assert.Equal(0, agent.Prompts);
    }

    [Fact]
    public void Dashboard_ChecksSummary_StartsCollapsed_AndFiltersByPillType()
    {
        var store = new ResultStore();
        var drive = new FakeModule(ModuleSlugs.DriveHealth, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.DriveHealth)));
        var crashes = new FakeModule(ModuleSlugs.Crashes, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.Crashes)));
        var battery = new FakeModule(ModuleSlugs.BatteryPower, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.BatteryPower)));
        RegisterDashboardServices(store, drive, crashes, battery);
        store.Set(new DiagnosticResult(ModuleSlugs.DriveHealth, DiagnosticStatus.Error, "SMART failure", DateTimeOffset.Now));
        store.Set(new DiagnosticResult(ModuleSlugs.Crashes, DiagnosticStatus.Warning, "2 app crashes", DateTimeOffset.Now));
        store.Set(new DiagnosticResult(ModuleSlugs.BatteryPower, DiagnosticStatus.Ok, "Healthy", DateTimeOffset.Now));

        var cut = Render<Dashboard>();

        // Starts collapsed by default.
        var toggle = cut.Find("[data-testid='dashboard-toggle-checks']");
        Assert.Equal("false", toggle.GetAttribute("aria-expanded"));
        Assert.Empty(cut.FindAll("[data-testid='dashboard-drawer-checks']"));

        // Clicking the Failed pill expands and filters to failed items only.
        cut.Find("[data-testid='dashboard-pill-error-checks']").Click();
        var findings = cut.FindAll("[data-testid='dashboard-finding-checks']");
        Assert.Single(findings);
        Assert.Contains("SMART failure", findings[0].TextContent);

        // Clicking the Warning pill switches filter to warnings only.
        cut.Find("[data-testid='dashboard-pill-warning-checks']").Click();
        findings = cut.FindAll("[data-testid='dashboard-finding-checks']");
        Assert.Single(findings);
        Assert.Contains("2 app crashes", findings[0].TextContent);

        // Clicking the active Warning pill again collapses the drawer.
        cut.Find("[data-testid='dashboard-pill-warning-checks']").Click();
        Assert.Empty(cut.FindAll("[data-testid='dashboard-drawer-checks']"));

        // Clicking the card header/caret expands all findings.
        cut.Find("[data-testid='dashboard-toggle-checks']").Click();
        Assert.Equal(2, cut.FindAll("[data-testid='dashboard-finding-checks']").Count);
    }

    [Fact]
    public void Dashboard_ChangesCard_FiltersByUndoableReinstallableAndPermanentPills()
    {
        var store = new ResultStore();
        var journal = new RemotePCDiagnostics.Core.Changes.MemoryChangeJournal();
        journal.Add(RemotePCDiagnostics.Core.Changes.ChangeRecord.New(RemotePCDiagnostics.Core.Changes.ChangeKind.StartupApp, "Teams", "02", "Disable Teams startup", "local"));
        journal.Add(RemotePCDiagnostics.Core.Changes.ChangeRecord.New(RemotePCDiagnostics.Core.Changes.ChangeKind.StoreReinstall, "Pkg1", "9WZ", "Remove OEM app", "local"));
        journal.Add(RemotePCDiagnostics.Core.Changes.ChangeRecord.New(RemotePCDiagnostics.Core.Changes.ChangeKind.TempFiles, "Temp", "10:1024", "Clean temp files", "local"));
        Services.AddSingleton<RemotePCDiagnostics.Core.Changes.IChangeJournal>(journal);
        RegisterDashboardServices(store, new FakeModule(ModuleSlugs.DriveHealth, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.DriveHealth))));

        var cut = Render<Dashboard>();

        Assert.NotNull(cut.Find("[data-testid='dashboard-summary-changes']"));
        Assert.Empty(cut.FindAll("[data-testid='dashboard-drawer-changes']"));

        cut.Find("[data-testid='dashboard-changes-pill-permanent']").Click();
        var items = cut.FindAll("[data-testid='dashboard-drawer-changes'] details");
        Assert.Single(items);
        Assert.Contains("Clean temp files", items[0].TextContent);

        cut.Find("[data-testid='dashboard-changes-pill-reinstallable']").Click();
        items = cut.FindAll("[data-testid='dashboard-drawer-changes'] details");
        Assert.Single(items);
        Assert.Contains("Remove OEM app", items[0].TextContent);
    }

    /// <summary>Bud, Nov 28: hardware should be read first so the header shows up. Opening the Dashboard reads it when nothing has.</summary>
    [Fact]
    public void Dashboard_FirstRender_ReadsHardwareInventory_SoTheHeaderFillsIn()
    {
        var store = new ResultStore();
        var calls = 0;
        RegisterDashboardServices(store,
            new FakeModule(ModuleSlugs.Osquery, _ => { Interlocked.Increment(ref calls); return Task.FromResult(new DiagnosticResult(ModuleSlugs.Osquery, DiagnosticStatus.Error, "osquery missing", DateTimeOffset.Now)); }),
            new FakeModule(ModuleSlugs.DriveHealth, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.DriveHealth))));

        var cut = Render<Dashboard>();

        cut.WaitForAssertion(() => Assert.Contains("osquery missing", cut.Find("[data-testid='dashboard-status']").TextContent));
        Assert.Equal(1, calls);
        Assert.Equal(DiagnosticStatus.NotRun, store.Get(ModuleSlugs.DriveHealth).Status); // only the hardware inventory, not the checks
    }

    /// <summary>VH1: a check that couldn't run is never counted as a failure on the Dashboard or NavRail.</summary>
    [Fact]
    public void Dashboard_CouldNotRun_IsNotCountedAsFailed()
    {
        var store = new ResultStore();
        var drive = new FakeModule(ModuleSlugs.DriveHealth, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.DriveHealth)));
        RegisterDashboardServices(store, drive);
        var report = new RemotePCDiagnostics.Core.Areas.AreaReport([], "The test couldn't start", DiagnosticStatus.Error) { CouldNotRunReason = "The test couldn't start" };
        store.Set(new DiagnosticResult(ModuleSlugs.DriveHealth, DiagnosticStatus.Error, report.Summary, DateTimeOffset.Now, report));

        var dash = Render<Dashboard>();
        Assert.Empty(dash.FindAll("[data-testid='dashboard-pill-error-checks']"));

        var nav = Render<NavRail>();
        Assert.Empty(nav.FindAll("[data-testid='nav-checks-errors']"));
    }

    [Fact]
    public void NavRail_ShowsSeparateRedErrorAndYellowWarningBadges()
    {
        var store = new ResultStore();
        var m1 = new FakeModule(ModuleSlugs.DriveHealth, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.DriveHealth)));
        var m2 = new FakeModule(ModuleSlugs.Crashes, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.Crashes)));
        var m3 = new FakeModule(ModuleSlugs.EventLog, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.EventLog)));
        RegisterDashboardServices(store, m1, m2, m3); // registering a module resets its stored result, so register first
        store.Set(new DiagnosticResult(ModuleSlugs.DriveHealth, DiagnosticStatus.Error, "SMART failure", DateTimeOffset.Now));
        store.Set(new DiagnosticResult(ModuleSlugs.Crashes, DiagnosticStatus.Warning, "2 app faults", DateTimeOffset.Now));
        store.Set(new DiagnosticResult(ModuleSlugs.EventLog, DiagnosticStatus.Warning, "4 errors", DateTimeOffset.Now));

        var cut = Render<NavRail>();

        Assert.Equal("1", cut.Find("[data-testid='nav-checks-errors']").TextContent.Trim());
        Assert.Equal("2", cut.Find("[data-testid='nav-checks-warnings']").TextContent.Trim());
    }

    [Fact]
    public void StatusChip_And_NotRunResult_UseNotRunConsistently()
    {
        Assert.Equal("Not run", StatusChip.Label(DiagnosticStatus.NotRun));
        Assert.Equal("Not run", DiagnosticResult.NotRun("Test").Message);

        var cut = Render<StatusChip>(p => p.Add(c => c.Status, DiagnosticStatus.NotRun));
        Assert.Equal("Not run", cut.Find(".chip").TextContent.Trim());
    }

    [Fact]
    public void AppCss_CardHeadDotRule_DoesNotOffsetDotsInsideStatusPills()
    {
        var root = RepoRoot();
        var css = File.ReadAllText(Path.Combine(root, "src", "RemotePCDiagnostics.UI", "wwwroot", "app.css"));

        // Descendant `.card-head .dot` would leak margin-top: 6px into `.card-head .chip .dot` and knock pill dots off-center.
        Assert.DoesNotContain(".card-head .dot", css);
        Assert.Contains(".card-head > .dot { margin-top: var(--space-3); }", css);
        Assert.Contains(".chip { font-size: var(--fs-xs); line-height: 1; padding: 5px 9px; }", css);
        Assert.Contains(".chip .dot { margin: 0; }", css);
    }

    [Fact]
    public void AppCss_DashCardTitle_OverridesCardHeadStrongMinWidthSoPillsStayInsideCard()
    {
        var root = RepoRoot();
        var css = File.ReadAllText(Path.Combine(root, "src", "RemotePCDiagnostics.UI", "wwwroot", "app.css"));

        // .card-head strong (specificity 0,1,1) sets min-width: min(9em, 100%).
        // .dash-card-head .dash-card-title (specificity 0,2,0) must override min-width: 0 so right-side status pills never overflow the card boundary.
        Assert.Contains(".dash-card-head .dash-card-title { flex: 1 1 0; min-width: 0;", css);
    }

    [Fact]
    public void ThemeSwitcher_UpdatesActiveButtonAndTriggersThumbSync()
    {
        Services.AddSingleton(new AppServices());
        JSInterop.Mode = JSRuntimeMode.Loose;

        var cut = Render<ThemeSwitcher>();
        Assert.Contains("on", cut.Find("[data-testid='theme-system']").GetAttribute("class") ?? "");

        cut.Find("[data-testid='theme-light']").Click();
        Assert.Contains("on", cut.Find("[data-testid='theme-light']").GetAttribute("class") ?? "");
        Assert.DoesNotContain("on", cut.Find("[data-testid='theme-system']").GetAttribute("class") ?? "");
        Assert.Contains(JSInterop.Invocations, i => i.Identifier == "rpdTheme.set");
        Assert.Contains(JSInterop.Invocations, i => i.Identifier == "rpdSyncSegmentedControls");

        cut.Find("[data-testid='theme-dark']").Click();
        Assert.Contains("on", cut.Find("[data-testid='theme-dark']").GetAttribute("class") ?? "");
        Assert.DoesNotContain("on", cut.Find("[data-testid='theme-light']").GetAttribute("class") ?? "");
    }

    [Fact]
    public void DialogsJs_ObservesSegmentedButtonClassChangesWithoutGlobalAttributeObserver()
    {
        var root = RepoRoot();
        var js = File.ReadAllText(Path.Combine(root, "src", "RemotePCDiagnostics.UI", "wwwroot", "dialogs.js"));

        Assert.Contains("m.target.tagName === 'BUTTON'", js);
        Assert.Contains("attributeFilter: ['class', 'aria-checked', 'aria-pressed']", js);
        Assert.Contains("window.rpdSyncSegmentedControls = syncSegmentedControls;", js);
        // Global document.body observer must stay free of attributes: true so Blazor renders never loop.
        Assert.Contains(".observe(document.body, { childList: true, subtree: true, characterData: true });", js);
    }

    [Fact]
    public void NavRail_InvokesOnNavigate_And_MobileNavHidesControlBar()
    {
        var store = new ResultStore();
        RegisterDashboardServices(store);
        var navigated = 0;

        var cut = Render<NavRail>(p => p.Add(c => c.OnNavigate, () => { navigated++; }));
        cut.Find("#main-navigation").Click();
        Assert.Equal(1, navigated);

        var root = RepoRoot();
        var css = File.ReadAllText(Path.Combine(root, "src", "RemotePCDiagnostics.UI", "wwwroot", "app.css"));
        Assert.Contains("body:has(.app.nav-open) .rbwv-control-bar", css);
    }

    [Fact]
    public void HostIndexAndDialogs_SetRpcdFaviconAndComputerNameTabTitle()
    {
        var root = RepoRoot();
        var indexHtml = File.ReadAllText(Path.Combine(root, "src", "RemotePCDiagnostics.Host", "wwwroot", "index.html"));
        var svg = File.ReadAllText(Path.Combine(root, "src", "RemotePCDiagnostics.Host", "Assets", "diagnostics-icon.svg")).Trim();
        var expectedSvgHref = "data:image/svg+xml," + Uri.EscapeDataString(svg);

        Assert.Contains($"<link rel=\"icon\" type=\"image/svg+xml\" href=\"{expectedSvgHref}\" />", indexHtml);
        Assert.Contains("<link rel=\"alternate icon\" type=\"image/png\" sizes=\"32x32\" href=\"data:image/png;base64,", indexHtml);
        Assert.Contains("new URLSearchParams(window.location.search).get('pc')", indexHtml);

        var mainLayout = File.ReadAllText(Path.Combine(root, "src", "RemotePCDiagnostics.UI", "Shared", "MainLayout.razor"));
        Assert.Contains("data-rpcd-machine=\"@Session.MachineName\"", mainLayout);

        var dialogsJs = File.ReadAllText(Path.Combine(root, "src", "RemotePCDiagnostics.UI", "wwwroot", "dialogs.js"));
        Assert.Contains("function updateDocumentTitle()", dialogsJs);
        Assert.Contains("document.querySelector('.app[data-rpcd-machine]')", dialogsJs);
        Assert.Contains("document.title = machine;", dialogsJs);
    }

    [Fact]
    public void AppCss_DashCardDetails_HidesRedundantToolbarAndStatusLine()
    {
        var root = RepoRoot();
        var css = File.ReadAllText(Path.Combine(root, "src", "RemotePCDiagnostics.UI", "wwwroot", "app.css"));

        Assert.Contains(".dash-card-details .toolbar > h1, .dash-card-details .toolbar > .page-icon { display: none; }", css);
        Assert.Contains(".dash-card-details > .toolbar:not(:has(button, select, input, label)), .dash-card-details > .status-line { display: none; }", css);
    }

    [Fact]
    public void ModuleDetailsView_DiskSpace_OffersEachFixedVolume_AndKeepsTheSystemDriveUntilOneIsPicked()
    {
        var disk = new DiskSpaceModule(volumes: () =>
        [
            new DriveCapacityInfo(@"C:\", "Windows", "NTFS", 200L << 30, 80L << 30),
            new DriveCapacityInfo(@"D:\", "Data", "NTFS", 400L << 30, 100L << 30),
        ]);
        var store = new ResultStore();
        RegisterDashboardServices(store, disk);
        var cut = Render<ModuleDetailsView>(p => p.Add(c => c.DiagnosticModule, disk));

        var pills = cut.FindAll("[data-testid='stress-instance-pill']");
        Assert.Equal(2, pills.Count);
        Assert.Equal("C: Windows", pills[0].QuerySelector(".hw-instance-label")!.TextContent);
        Assert.Equal("D: Data", pills[1].QuerySelector(".hw-instance-label")!.TextContent);
        Assert.Contains("is-active", pills[0].ClassName);
        Assert.Equal(DiskSpaceModule.SystemRoot, disk.RootPath);

        pills[1].Click();
        Assert.Equal(@"D:\", disk.RootPath);
        Assert.Contains("is-active", cut.FindAll("[data-testid='stress-instance-pill']")[1].ClassName);
    }

    [Fact]
    public void ModuleDetailsView_DiskSpace_HidesThePickerWhenThereIsOneVolume()
    {
        var disk = new DiskSpaceModule(volumes: () =>
            [new DriveCapacityInfo(@"C:\", "Windows", "NTFS", 200L << 30, 80L << 30)]);
        var store = new ResultStore();
        RegisterDashboardServices(store, disk);
        var cut = Render<ModuleDetailsView>(p => p.Add(c => c.DiagnosticModule, disk));
        Assert.Empty(cut.FindAll("[data-testid='stress-instance-picker']"));
        Assert.Equal(DiskSpaceModule.SystemRoot, disk.RootPath);
    }

    [Fact]
    public void AreaPage_Cards_ExpandAndCollapseInline_WithoutClickForDetails()
    {
        var store = new ResultStore();
        var biosMod = new FakeModule(ModuleSlugs.BiosFirmware, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.BiosFirmware)));
        RegisterDashboardServices(store, biosMod);
        var report = new AreaReport(
        [
            new AreaCard("update", "BIOS update status", AreaLevel.Warning, "BIOS update check failed", "Catalog error",
                ["Detail", "Value"], [new AreaRow(AreaLevel.Warning, ["Status", "Catalog error"])]),
            new AreaCard("current", "Current BIOS / UEFI", AreaLevel.Ok, "F.34", "Insyde",
                ["Detail", "Value"], [new AreaRow(AreaLevel.Ok, ["Version", "F.34"])]),
        ], "BIOS F.34 (update check failed)", DiagnosticStatus.Warning);
        store.Set(new DiagnosticResult<AreaReport>(ModuleSlugs.BiosFirmware, DiagnosticStatus.Warning, report.Summary, DateTimeOffset.Now, report));

        var cut = Render<AreaPage>(p => p.Add(c => c.Slug, ModuleSlugs.BiosFirmware));

        Assert.DoesNotContain("Click for details", cut.Markup, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(cut.FindAll("[data-testid='area-drawer-update']"));
        Assert.Empty(cut.FindAll("[data-testid='area-drawer-current']"));

        cut.Find("[data-testid='osquery-card-update'] .card-summary-toggle").Click();
        var updateCard = cut.Find("[data-testid='osquery-card-update']");
        Assert.Contains("card-expanded", updateCard.GetAttribute("class") ?? "");
        Assert.Equal("true", updateCard.QuerySelector(".card-summary-toggle")?.GetAttribute("aria-expanded"));
        Assert.NotNull(updateCard.QuerySelector("[data-testid='area-drawer-update']"));
        Assert.Contains("Catalog error", updateCard.TextContent);

        cut.Find("[data-testid='osquery-card-current'] .card-summary-toggle").Click();
        Assert.NotNull(cut.Find("[data-testid='osquery-card-update'] [data-testid='area-drawer-update']"));
        Assert.NotNull(cut.Find("[data-testid='osquery-card-current'] [data-testid='area-drawer-current']"));

        cut.Find("[data-testid='osquery-card-update'] .card-summary-toggle").Click();
        Assert.Empty(cut.FindAll("[data-testid='area-drawer-update']"));
        Assert.Equal("false", cut.Find("[data-testid='osquery-card-update'] .card-summary-toggle").GetAttribute("aria-expanded"));
    }

    [Fact]
    public void AppCss_CardDetailsNoteAndRowDetailActions_AreFormattedCleanly()
    {
        var root = RepoRoot();
        var css = File.ReadAllText(Path.Combine(root, "src", "RemotePCDiagnostics.UI", "wwwroot", "app.css"));

        Assert.Contains(".card-details p.meta { max-width: none; }", css);
        Assert.Contains(".card-details > p { margin: 0 0 var(--space-4); }", css);
        Assert.Contains("a.btn-small {", css);
        Assert.Contains(".row-detail-actions {", css);
        Assert.Contains(".issue-group-actions {", css);
        Assert.Contains("td.svc-actions { display: table-cell; white-space: nowrap; word-break: normal; width: 1%; }", css);
        Assert.Contains(".svc-actions button { min-height: 28px; padding: 3px 9px; font-size: var(--fs-xs); white-space: nowrap; word-break: normal; }", css);
    }

    [Fact]
    public void AppCss_HistoryDetails_WrapsWithoutOverlappingColumns()
    {
        var root = RepoRoot();
        var css = File.ReadAllText(Path.Combine(root, "src", "RemotePCDiagnostics.UI", "wwwroot", "app.css"));

        Assert.Contains("table.sortable td:first-child:where(:not([colspan])) { white-space: nowrap; }", css);
        Assert.Contains(".history-details td { background: var(--surface-2); white-space: normal; overflow-wrap: anywhere; }", css);
        Assert.Contains(".history-details ul { margin: var(--space-2) 0; padding-left: var(--space-9); columns: 2 260px; column-gap: var(--space-12); }", css);
        Assert.Contains(".history-details li { break-inside: avoid; margin-bottom: var(--space-1); overflow-wrap: anywhere; }", css);
    }

    [Fact]
    public void AreaPage_ExpandedRowDetail_ReviewWithCopilotCopiesPromptBeforeOpening()
    {
        var store = new ResultStore();
        var crashMod = new FakeModule(ModuleSlugs.Crashes, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.Crashes)));
        RegisterDashboardServices(store, crashMod);
        var report = new AreaReport(
        [
            new AreaCard("apps", "Most affected apps", AreaLevel.Neutral, "Host.exe", "3 problems",
                ["App", "Crashes"], [
                    new AreaRow(AreaLevel.Neutral, ["Host.exe", "2"],
                        Detail: "Unhandled error: NotImplementedException",
                        EventCopyText: "Event ID 1026: System.NotImplementedException",
                        ReviewKeys: ["k1"])
                ]),
        ], "3 problems", DiagnosticStatus.Ok);
        store.Set(new DiagnosticResult<AreaReport>(ModuleSlugs.Crashes, DiagnosticStatus.Ok, report.Summary, DateTimeOffset.Now, report));

        var cut = Render<AreaPage>(p => p.Add(c => c.Slug, ModuleSlugs.Crashes));
        cut.Find("[data-testid='osquery-card-apps'] .card-summary-toggle").Click();
        cut.Find("tr.row-expandable").Click();

        var actions = cut.Find("[data-testid='area-row-detail'] .row-detail-actions");
        var copilot = actions.QuerySelector("button.btn-small[data-action='review-copilot-row']");
        var review = actions.QuerySelector("button.btn-small[data-action='review-row']");
        Assert.NotNull(copilot);
        Assert.Equal("Review with Copilot", copilot!.TextContent.Trim());
        Assert.NotNull(review);
        Assert.Equal("Mark as reviewed", review!.TextContent.Trim());

        copilot.Click();

        var invocations = JSInterop.Invocations.ToList();
        var copyIdx = invocations.FindIndex(i => i.Identifier == "navigator.clipboard.writeText");
        var openIdx = invocations.FindIndex(i => i.Identifier == "window.open");
        Assert.True(copyIdx >= 0, "Expected clipboard write invocation");
        Assert.True(openIdx > copyIdx, "Expected Copilot window.open after clipboard copy");

        var copiedPrompt = Assert.IsType<string>(invocations[copyIdx].Arguments[0]);
        Assert.Contains("Help someone triage this Windows diagnostic finding.", copiedPrompt);
        Assert.Contains("Diagnostic group: Most affected apps", copiedPrompt);
        Assert.Contains("App: Host.exe", copiedPrompt);
        Assert.Contains("Unhandled error: NotImplementedException", copiedPrompt);
        Assert.Contains("Event ID 1026: System.NotImplementedException", copiedPrompt);
        Assert.Equal("https://copilot.microsoft.com/", invocations[openIdx].Arguments[0]);
    }

    [Fact]
    public void AreaPage_ExpandedRowDetail_ReviewWithGeminiOpensGeminiUrl()
    {
        var store = new ResultStore();
        var crashMod = new FakeModule(ModuleSlugs.Crashes, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.Crashes)));
        RegisterDashboardServices(store, crashMod);
        var prefs = new RemotePCDiagnostics.Core.Preferences.PreferencesService(new RemotePCDiagnostics.Core.Preferences.MemoryPreferencesStore());
        prefs.Update(p => p with { AiAssistant = AiAssistants.GeminiId });
        Services.AddSingleton(new AppServices { Preferences = prefs });
        var report = new AreaReport(
        [
            new AreaCard("apps", "Most affected apps", AreaLevel.Neutral, "Host.exe", "1 problem",
                ["App", "Crashes"], [
                    new AreaRow(AreaLevel.Neutral, ["Host.exe", "1"],
                        Detail: "Unhandled error",
                        EventCopyText: "Event ID 1026",
                        ReviewKeys: ["k1"])
                ]),
        ], "1 problem", DiagnosticStatus.Ok);
        store.Set(new DiagnosticResult<AreaReport>(ModuleSlugs.Crashes, DiagnosticStatus.Ok, report.Summary, DateTimeOffset.Now, report));

        var cut = Render<AreaPage>(p => p.Add(c => c.Slug, ModuleSlugs.Crashes));
        cut.Find("[data-testid='osquery-card-apps'] .card-summary-toggle").Click();
        cut.Find("tr.row-expandable").Click();

        var btn = cut.Find("[data-testid='area-row-detail'] button.btn-small[data-action='review-copilot-row']");
        Assert.Equal("Review with Gemini", btn.TextContent.Trim());

        btn.Click();

        var open = JSInterop.Invocations.Single(i => i.Identifier == "window.open");
        Assert.Equal("https://gemini.google.com/app", open.Arguments[0]);
    }

    [Fact]
    public void AreaPage_ExpandedRowDetail_ShowsRowRemediationButtonBelowExplanation()
    {
        var store = new ResultStore();
        var eventLogMod = new FakeModule(ModuleSlugs.EventLog, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.EventLog)));
        RegisterDashboardServices(store, eventLogMod);
        var rem = new RemediationService(new SystemCommandRunner(new FakeLauncher()));
        Services.AddSingleton(new AppServices(rem));

        var volsnapEvent = new WinEvent(
            DateTimeOffset.UtcNow,
            "System",
            "Volsnap",
            25,
            2,
            "The shadow copies of volume C: were deleted because the shadow copy storage could not grow in time.",
            [],
            new Dictionary<string, string>());
        var report = EventLogModule.Build([volsnapEvent], []);
        store.Set(new DiagnosticResult<AreaReport>(ModuleSlugs.EventLog, DiagnosticStatus.Ok, report.Summary, DateTimeOffset.Now, report));

        var cut = Render<AreaPage>(p => p.Add(c => c.Slug, ModuleSlugs.EventLog));
        cut.Find("[data-testid='osquery-card-system'] .card-summary-toggle").Click();
        cut.Find("tr.row-expandable").Click();

        var detailFix = cut.Find("[data-testid='area-row-detail'] [data-testid='remediation-detail-EnlargeRestorePointStorage']");
        Assert.Equal("Give restore points more room", detailFix.TextContent.Trim());
        // Still keeps a single data-action='remediate' marker per row for automation/MCP DOM queries
        Assert.Single(cut.FindAll("[data-action='remediate']"));
    }

    [Fact]
    public void RemediationService_ClearsStaleCleanRestartAfterReboot()
    {
        var tempPath = Path.Combine(Path.GetTempPath(), $"rpcd-last-fix-{Guid.NewGuid():N}.json");
        try
        {
            var store = new FileLastFixRunStore(tempPath);
            var preBoot = DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64) - TimeSpan.FromMinutes(2);
            store.Save(new FixRunResult(
                1,
                new AreaAction(RemediationKind.ScheduleCleanRestart, "Restart", "", "Clean restart"),
                ModuleSlugs.Programs,
                Success: true,
                Message: "Clean restart scheduled for 60 seconds from now.",
                RestartNeeded: false,
                FinishedUtc: preBoot));

            var service = new RemediationService(
                new SystemCommandRunner(new FakeLauncher()),
                lastRunStore: store);

            Assert.Null(service.LastRun);
            Assert.False(File.Exists(tempPath));

            // A non-restart fix result from before reboot is still preserved.
            store.Save(new FixRunResult(
                2,
                new AreaAction(RemediationKind.InstallUpdate, "Install update", "", "Update"),
                ModuleSlugs.Programs,
                Success: true,
                Message: "Installed update.",
                RestartNeeded: false,
                FinishedUtc: preBoot));
            var service2 = new RemediationService(
                new SystemCommandRunner(new FakeLauncher()),
                lastRunStore: store);
            Assert.NotNull(service2.LastRun);
            Assert.Equal(RemediationKind.InstallUpdate, service2.LastRun!.Action.Kind);
        }
        finally
        {
            try { File.Delete(tempPath); } catch { }
        }
    }

    [Fact]
    public void AppDiagnosis_And_ProgramsDetails_StartCollapsed_AndExpandOnClick()
    {
        var store = new ResultStore();
        var progMod = new FakeModule(ModuleSlugs.Programs, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.Programs)));
        RegisterDashboardServices(store, progMod);

        var diagCut = Render<AppDiagnosis>();
        Assert.Empty(diagCut.FindAll("[data-testid='app-diagnosis-details']"));
        diagCut.Find("[data-testid='app-diagnosis-toggle']").Click();
        Assert.Single(diagCut.FindAll("[data-testid='app-diagnosis-details']"));

        var report = new AreaReport(
        [
            new AreaCard("programs", "Installed programs", AreaLevel.Ok, "1 program", "", ["Name", "Version", "Publisher", "Installed"],
                [new AreaRow(AreaLevel.Ok, ["GitHub CLI", "2.106.1", "GitHub, Inc.", "5 Dec 2026"])]),
        ], "1 program", DiagnosticStatus.Ok);
        var result = new DiagnosticResult<AreaReport>(ModuleSlugs.Programs, DiagnosticStatus.Ok, "1 program", DateTimeOffset.Now, report);

        var progCut = Render<RemotePCDiagnostics.Modules.Programs.ProgramsDetails>(p => p
            .AddCascadingValue(RemotePCDiagnostics.Core.Plugins.ModuleDetails.LastResult, result));
        Assert.Empty(progCut.FindAll("[data-testid='programs-find-results']"));
        progCut.Find("[data-testid='programs-find-toggle']").Click();
        Assert.Single(progCut.FindAll("[data-testid='programs-find-results']"));
        Assert.Single(progCut.FindAll("[data-testid='programs-find-row']"));
    }

    [Fact]
    public void StressThermalChart_RendersGpuAndCpuCurves_LimitLine_AndLiveDots()
    {
        var series = new RemotePCDiagnostics.Core.Stress.StressThermalSeries(
            PrimaryLabel: "GPU °C",
            LimitC: 95,
            LimitLabel: "GPU limit (95 °C)",
            SecondaryLabel: "CPU °C",
            PlannedDurationSeconds: 60,
            Samples:
            [
                new(0, 48, 42, 1800),
                new(5, 62, 51, 2400),
                new(10, 71, 56, 3000),
            ]);

        var cut = Render<StressThermalChart>(p => p
            .Add(c => c.Series, series)
            .Add(c => c.Running, true)
            .Add(c => c.TestId, "gpustress-thermal-chart"));

        var svg = cut.Find("[data-testid='gpustress-thermal-chart']");
        Assert.Equal("3", svg.GetAttribute("data-points"));
        Assert.Equal("true", svg.GetAttribute("data-live"));
        Assert.Equal(3, svg.QuerySelectorAll("polyline").Length); // GPU + CPU + Fan
        Assert.Equal(2, svg.QuerySelectorAll(".chart-dot").Length);   // Live GPU + CPU dots
        Assert.Contains("GPU limit (95 °C)", cut.Markup);
        Assert.Contains("GPU (0 to 100 °C)", cut.Markup);
        Assert.Contains("CPU °C", cut.Markup);
        Assert.Contains("Fan (0 to 3,000 RPM)", cut.Markup);
        Assert.Contains("GPU 48 to 71 °C", svg.GetAttribute("aria-label"));
        Assert.Contains("CPU 42 to 56 °C", svg.GetAttribute("aria-label"));
        Assert.Equal("71°C", cut.Find("[data-testid='gpustress-thermal-chart-primary-label']").TextContent);
        Assert.Equal("56°C", cut.Find("[data-testid='gpustress-thermal-chart-secondary-label']").TextContent);
    }

    [Fact]
    public void StressThermalChart_RendersUtilizationCurve_AndLivePercentLabel()
    {
        var series = new RemotePCDiagnostics.Core.Stress.StressThermalSeries(
            PrimaryLabel: "CPU °C",
            LimitC: 100,
            LimitLabel: "Tjmax (100 °C)",
            PlannedDurationSeconds: 30,
            Samples:
            [
                new(0, 52, null, null, 20),
                new(5, 64, null, null, 88),
                new(10, 68, null, null, 94),
            ],
            UtilizationLabel: "NPU load %");

        var cut = Render<StressThermalChart>(p => p
            .Add(c => c.Series, series)
            .Add(c => c.Running, true)
            .Add(c => c.TestId, "npu-thermal-chart"));

        var svg = cut.Find("[data-testid='npu-thermal-chart']");
        Assert.Equal("3", svg.GetAttribute("data-points"));
        Assert.Equal(2, svg.QuerySelectorAll("polyline").Length); // CPU temp + NPU load %
        Assert.Equal(2, svg.QuerySelectorAll(".chart-dot").Length);   // Live CPU temp + NPU load dots
        Assert.Contains("CPU (0 to 105 °C)", cut.Markup);
        Assert.Contains("NPU load %", cut.Markup);
        Assert.Contains("Tjmax (100 °C)", cut.Markup);
        Assert.Equal("68°C", cut.Find("[data-testid='npu-thermal-chart-primary-label']").TextContent);
        Assert.Equal("94%", cut.Find("[data-testid='npu-thermal-chart-util-label']").TextContent);
    }

    [Fact]
    public void StressThermalChart_PlacesCustomUnitAfterRangeMax()
    {
        var series = new RemotePCDiagnostics.Core.Stress.StressThermalSeries(
            PrimaryLabel: "NPU GFLOPS",
            LimitC: null,
            PlannedDurationSeconds: 60,
            Samples:
            [
                new(0, 180),
                new(10, 200),
            ],
            PrimaryUnit: "GFLOPS");

        var cut = Render<StressThermalChart>(p => p
            .Add(c => c.Series, series)
            .Add(c => c.Running, false)
            .Add(c => c.TestId, "npu-gflops-chart"));

        Assert.Contains("NPU (0 to 250 GFLOPS)", cut.Markup);
        Assert.DoesNotContain("NPU GFLOPS (0 to", cut.Markup);
    }

    private sealed class FakeLauncher : RemotePCDiagnostics.Core.Osquery.IProcessLauncher
    {
        public Task<RemotePCDiagnostics.Core.Osquery.ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken) =>
            Task.FromResult(new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "", ""));
    }

    [Fact]
    public void AreaPage_MarkAsReviewed_MovesRowAtOnceWhileTheCheckRefreshes()
    {
        var store = new ResultStore();
        var key = "pending-review-test-" + Guid.NewGuid().ToString("N");
        var row = new AreaRow(AreaLevel.Warning, ["Host.exe", "2"], Detail: "Faulting module: x.dll", ReviewKeys: [key]);
        AreaReport Report(bool reviewed) => new(
            [new AreaCard("crashes", "Apps that closed unexpectedly", AreaLevel.Warning, "1 crash", "", ["App", "Crashes"], reviewed ? [] : [row])],
            "1 crash", DiagnosticStatus.Warning,
            ReviewedCards: [new AreaCard("crashes", "Apps that closed unexpectedly", AreaLevel.Ok, "", "", ["App", "Crashes"], reviewed ? [row] : [])]);
        DiagnosticResult Result(bool reviewed) =>
            new DiagnosticResult<AreaReport>(ModuleSlugs.Crashes, DiagnosticStatus.Warning, "1 crash", DateTimeOffset.Now, Report(reviewed));
        var refreshes = new List<TaskCompletionSource<DiagnosticResult>>();
        var started = new SemaphoreSlim(0);
        var crashMod = new FakeModule(ModuleSlugs.Crashes, _ =>
        {
            var gate = new TaskCompletionSource<DiagnosticResult>(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (refreshes) refreshes.Add(gate);
            started.Release();
            return gate.Task;
        });
        // A refresh starting doesn't render anything, and WaitForAssertion only checks again on a render, so wait for the module itself.
        void WaitForRefreshes(int count)
        {
            Assert.True(started.Wait(TimeSpan.FromSeconds(10)), $"Refresh {count} never started.");
            lock (refreshes) Assert.Equal(count, refreshes.Count);
        }
        RegisterDashboardServices(store, crashMod);
        store.Set(Result(reviewed: false));

        var cut = Render<AreaPage>(p => p.Add(c => c.Slug, ModuleSlugs.Crashes));
        cut.Find("[data-testid='osquery-card-crashes'] .card-summary-toggle").Click();
        cut.Find("tr.row-expandable").Click();
        try
        {
            cut.Find("button[data-action='review-row']").Click();

            // The check's refresh (which reads every event log again) hasn't finished, and the row has already moved.
            Assert.Empty(cut.FindAll("[data-testid='area-drawer-crashes'] tr.row-expandable"));
            Assert.Equal("Show reviewed", cut.Find("[data-testid='area-show-reviewed']").TextContent.Trim());
            WaitForRefreshes(1);
            refreshes[0].SetResult(Result(reviewed: true));
            var diagnostics = Services.GetRequiredService<DiagnosticsService>();
            cut.WaitForAssertion(() => Assert.False(diagnostics.IsRunning(ModuleSlugs.Crashes)));
            cut.WaitForAssertion(() => Assert.Equal("Show reviewed", cut.Find("[data-testid='area-show-reviewed']").TextContent.Trim()));
            Assert.Empty(cut.FindAll("[data-testid='area-drawer-crashes'] tr.row-expandable"));

            cut.Find("[data-testid='area-show-reviewed']").Click();
            // "Show reviewed" was already showing before the refresh's result rendered (the row moves at once), so the reviewed row
            // appears only once that render lands: wait for it rather than look straight away.
            cut.WaitForElement("tr.row-expandable", TimeSpan.FromSeconds(5)).Click();
            var undo = cut.WaitForElement("button[data-action='review-row']");
            Assert.Equal("Undo review", undo.TextContent.Trim());
            undo.Click();

            Assert.Empty(cut.FindAll("[data-testid='area-show-reviewed']"));
            Assert.Single(cut.FindAll("[data-testid='area-drawer-crashes'] tr.row-expandable"));
            WaitForRefreshes(2);
            refreshes[1].SetResult(Result(reviewed: false));
            cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[data-testid='area-drawer-crashes'] tr.row-expandable")));
        }
        finally
        {
            EventReviews.Set([key], reviewed: false);
            lock (refreshes) foreach (var gate in refreshes) gate.TrySetResult(Result(reviewed: false));
        }
    }

    [Fact]
    public async Task RefreshQuietlyAsync_UpdatesResultWithoutEmittingRunningState()
    {
        var store = new ResultStore();
        var tcs = new TaskCompletionSource<DiagnosticResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var mod = new FakeModule(ModuleSlugs.Crashes, _ => tcs.Task);
        var diagnostics = new DiagnosticsService(store, [mod]);

        var initial = new DiagnosticResult(ModuleSlugs.Crashes, DiagnosticStatus.Warning, "2 crashes", DateTimeOffset.Now);
        store.Set(initial);

        var observedStatuses = new List<DiagnosticStatus>();
        store.Changed += (_, r) => { if (r.ModuleName == ModuleSlugs.Crashes) observedStatuses.Add(r.Status); };

        var refreshTask = diagnostics.RefreshQuietlyAsync(ModuleSlugs.Crashes);
        Assert.Equal(DiagnosticStatus.Warning, store.Get(ModuleSlugs.Crashes).Status);
        Assert.Empty(observedStatuses);

        tcs.SetResult(new DiagnosticResult(ModuleSlugs.Crashes, DiagnosticStatus.Ok, "1 crash", DateTimeOffset.Now));
        await refreshTask;

        Assert.Equal([DiagnosticStatus.Ok], observedStatuses);
        Assert.Equal("1 crash", store.Get(ModuleSlugs.Crashes).Message);
    }

    [Fact]
    public void AreaPage_KeepsCardsMountedWhileRunning_AndIgnoresUnrelatedStoreUpdates()
    {
        var store = new ResultStore();
        var crashMod = new FakeModule(ModuleSlugs.Crashes, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.Crashes)));
        var otherMod = new FakeModule(ModuleSlugs.DriveHealth, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.DriveHealth)));
        RegisterDashboardServices(store, crashMod, otherMod);
        var report = new AreaReport(
        [
            new AreaCard("crashes", "Apps that closed unexpectedly", AreaLevel.Warning, "1 crash", "Latest: Preview.exe",
                ["App"], [new AreaRow(AreaLevel.Warning, ["Preview.exe"])]),
        ], "1 crash", DiagnosticStatus.Warning);
        store.Set(new DiagnosticResult<AreaReport>(ModuleSlugs.Crashes, DiagnosticStatus.Warning, report.Summary, DateTimeOffset.Now, report));

        var cut = Render<AreaPage>(p => p.Add(c => c.Slug, ModuleSlugs.Crashes));
        var rendersBefore = cut.RenderCount;

        // Updating an unrelated module must not re-render this AreaPage.
        store.Set(new DiagnosticResult(ModuleSlugs.DriveHealth, DiagnosticStatus.Ok, "Healthy", DateTimeOffset.Now));
        Assert.Equal(rendersBefore, cut.RenderCount);

        // Even while the module itself is Running, existing cards stay mounted instead of disappearing.
        store.Set(new DiagnosticResult(ModuleSlugs.Crashes, DiagnosticStatus.Running, "Checking…", DateTimeOffset.Now));
        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-testid='osquery-card-crashes']")));
    }

    [Fact]
    public void AreaPage_ReviewWithCopilot_CrashRow_CollectsTimelineAndReportContext()
    {
        var store = new ResultStore();
        var crashMod = new FakeEvidenceModule(ModuleSlugs.Crashes, "Matching report ID · Windows Error Reporting 1001\nFault bucket 999");
        var dismMod = new FakeModule(ModuleSlugs.DismScanHealth, _ => Task.FromResult(FakeModule.Ok(ModuleSlugs.DismScanHealth)));
        RegisterDashboardServices(store, crashMod, dismMod);
        JSInterop.SetupVoid("navigator.clipboard.writeText", _ => true);
        JSInterop.SetupVoid("window.open", _ => true);

        var occurrence = new HangOccurrence(new DateTimeOffset(2026, 11, 8, 19, 33, 0, TimeSpan.Zero),
            "backgroundTaskHost.exe", @"C:\WINDOWS\system32\backgroundTaskHost.exe",
            "Microsoft.Windows.Photos_2026.1.0_x64__8wekyb3d8bbwe", "Crash", "0539dbfd-0e36-43ad-b6b4-b8accd228383");
        var report = new AreaReport(
        [
            new AreaCard("crashes", "Apps that closed unexpectedly", AreaLevel.Warning, "1 crash", "Latest: backgroundTaskHost.exe",
                ["When", "App", "Type"], [
                    new AreaRow(AreaLevel.Warning, ["Nov 8, 7:33 PM", "backgroundTaskHost.exe", "Crash"],
                        Detail: "Access violation (in combase.dll)\nEvent ID: 1000 (Application Error)",
                        ReviewKeys: ["k1"],
                        EvidenceOccurrences: [occurrence])
                ]) { EventCount = 1 },
            new AreaCard("hangs", "Apps that stopped responding", AreaLevel.Warning, "2 times", "Latest: olk.exe",
                ["When", "App"], []) { EventCount = 2 },
        ], "1 crash, 2 freezes", DiagnosticStatus.Warning);
        store.Set(new DiagnosticResult<AreaReport>(ModuleSlugs.Crashes, DiagnosticStatus.Warning, report.Summary, DateTimeOffset.Now, report));
        store.Set(new DiagnosticResult(ModuleSlugs.DismScanHealth, DiagnosticStatus.Warning, "DISM found repairable corruption.", DateTimeOffset.Now));

        var cut = Render<AreaPage>(p => p.Add(c => c.Slug, ModuleSlugs.Crashes));
        cut.Find("[data-testid='osquery-card-crashes'] .card-summary-toggle").Click();
        cut.Find("tr.row-expandable").Click();
        cut.Find("button.btn-small[data-action='review-copilot-row']").Click();

        var invocations = JSInterop.Invocations.ToList();
        var copyIdx = invocations.FindIndex(i => i.Identifier == "navigator.clipboard.writeText");
        Assert.True(copyIdx >= 0, "Expected clipboard write invocation");
        var copiedPrompt = Assert.IsType<string>(invocations[copyIdx].Arguments[0]);
        Assert.Contains("Event ID: 1000 (Application Error)", copiedPrompt);
        Assert.Contains("Other findings in this diagnostic report", copiedPrompt);
        Assert.Contains("Apps that stopped responding: 2 times", copiedPrompt);
        Assert.Contains("Other completed checks at scan time:", copiedPrompt);
        Assert.Contains("DISM found repairable corruption.", copiedPrompt);
        Assert.Contains("Matching report ID · Windows Error Reporting 1001", copiedPrompt);
    }

    private sealed class FakeEvidenceModule(string name, string evidence) : IDiagnosticModule, IHangEvidenceSource
    {
        public string Name => name;
        public Guid Id => TestIds.For(name);
        public string HangCardId => CrashesModule.HangsCardId;
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) =>
            Task.FromResult(ModuleAvailability.Available);
        public Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress, CancellationToken ct = default) =>
            Task.FromResult(FakeModule.Ok(name));
        public Task<string> FindHangEvidenceAsync(IReadOnlyList<HangOccurrence> occurrences, CancellationToken ct) =>
            Task.FromResult(evidence);
    }

    [Fact]
    public void CardList_CapitalizesBulletLines_PreservingIdentifiers()
    {
        var cut = Render<CardList>(p => p.Add(c => c.Text, "2 drives · all healthy · no errors · last update 2 days ago · most: olk.exe · on battery · chrome.exe"));
        var items = cut.FindAll("li").Select(li => li.TextContent).ToList();
        Assert.Equal([
            "2 drives",
            "All healthy",
            "No errors",
            "Last update 2 days ago",
            "Most: olk.exe",
            "On battery",
            "chrome.exe",
        ], items);
    }

    private static string RepoRoot()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "RemotePCDiagnostics.sln"))) return d.FullName;
        throw new InvalidOperationException("Repository root (RemotePCDiagnostics.sln) not found.");
    }
}
