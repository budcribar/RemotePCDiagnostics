using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Workflow;
using Xunit;

namespace RemotePCDiagnostics.Tests;

/// <summary>A failed audit setting fails the audit (and the QA row), offers its fix, and can be re-run on its own.</summary>
public sealed class SecurityAuditFixTests
{
    private static AuditFinding F(string id, AuditOutcome o, string severity = "Medium") => new(id, "Cat", "Setting " + id, severity, "now", "want", o);

    private static SecurityAuditReport Home(params AuditFinding[] f) => new(f, Profile: new PcProfile(false, false, false, "Professional"));

    [Fact]
    public void One_medium_failure_fails_the_audit_and_low_ones_are_a_warning()
    {
        Assert.Equal(DiagnosticStatus.Error, Home(F("1601", AuditOutcome.Failed), F("1704", AuditOutcome.Passed)).Status);
        Assert.Equal(DiagnosticStatus.Warning, Home(F("1100", AuditOutcome.Warning, "Low"), F("1704", AuditOutcome.Passed)).Status);
        Assert.Equal(DiagnosticStatus.Ok, Home(F("1704", AuditOutcome.Passed)).Status);
        // On a home PC an enterprise-only failure is hidden, so it doesn't fail the audit.
        Assert.Equal(DiagnosticStatus.Ok, Home(F("1500", AuditOutcome.Failed), F("1704", AuditOutcome.Passed)).Status);
    }

    [Theory]
    [InlineData("1000", RemediationKind.ApplySecuritySetting, SecurityFixes.SmbV1)]
    [InlineData("1100", RemediationKind.ApplySecuritySetting, SecurityFixes.AccountLockout)]
    [InlineData("1103", RemediationKind.ApplySecuritySetting, SecurityFixes.ReversibleEncryption)]
    [InlineData("1326", RemediationKind.ApplySecuritySetting, SecurityFixes.NoLmHash)]
    [InlineData("1329", RemediationKind.ApplySecuritySetting, SecurityFixes.SmbPlaintextPassword)]
    [InlineData("1418", RemediationKind.ApplySecuritySetting, SecurityFixes.FirewallDomain)]
    [InlineData("1419", RemediationKind.ApplySecuritySetting, SecurityFixes.FirewallDomainInbound)]
    [InlineData("1424", RemediationKind.ApplySecuritySetting, SecurityFixes.FirewallPrivate)]
    [InlineData("1425", RemediationKind.ApplySecuritySetting, SecurityFixes.FirewallPrivateInbound)]
    [InlineData("1430", RemediationKind.ApplySecuritySetting, SecurityFixes.FirewallPublic)]
    [InlineData("1431", RemediationKind.ApplySecuritySetting, SecurityFixes.FirewallPublicInbound)]
    [InlineData("1601", RemediationKind.ApplySecuritySetting, SecurityFixes.Llmnr)]
    [InlineData("1602", RemediationKind.ApplySecuritySetting, SecurityFixes.GuestLogons)]
    [InlineData("1614", RemediationKind.ApplySecuritySetting, SecurityFixes.Vbs)]
    [InlineData("1620", RemediationKind.ApplySecuritySetting, SecurityFixes.Hvci)]
    [InlineData("1704", RemediationKind.ApplySecuritySetting, SecurityFixes.AutoRun)]
    [InlineData("1764", RemediationKind.ApplySecuritySetting, SecurityFixes.PrintNightmareInstall)]
    [InlineData("1765", RemediationKind.ApplySecuritySetting, SecurityFixes.PrintNightmareUpdate)]
    [InlineData("1925", RemediationKind.ApplySecuritySetting, SecurityFixes.AsrRules)]
    [InlineData("2203", RemediationKind.ApplySecuritySetting, SecurityFixes.WDigest)]
    [InlineData("1826", RemediationKind.OpenSettings, "windowsdefender://threatsettings")]
    [InlineData("1708", RemediationKind.OpenSettings, "ms-settings:deviceencryption")]
    public void Failed_settings_get_the_fix_for_them(string id, RemediationKind kind, string target)
    {
        var a = SecurityAuditFixes.For(F(id, AuditOutcome.Failed));
        Assert.NotNull(a);
        Assert.Equal((kind, target), (a!.Kind, a.Target));
        Assert.False(string.IsNullOrWhiteSpace(a.ButtonText));
    }

    [Fact]
    public void Every_home_audit_setting_has_a_fix_and_ToAreaReport_projects_them()
    {
        foreach (var id in HomeAuditProfile.RelevantIds)
            Assert.NotNull(SecurityAuditFixes.ForId(id));

        var rep = Home(F("1602", AuditOutcome.Failed), F("1614", AuditOutcome.Failed), F("1620", AuditOutcome.Failed), F("1100", AuditOutcome.Warning, "Low"), F("1704", AuditOutcome.Passed));
        var area = SecurityAuditFixes.ToAreaReport(rep);
        var card = Assert.Single(area.Cards);
        Assert.Equal("security-audit", card.Id);
        Assert.Equal(4, card.Rows.Count);
        Assert.Contains(card.Rows, r => r.Actions![0].Target == SecurityFixes.GuestLogons);
        Assert.Contains(card.Rows, r => r.Actions![0].Target == SecurityFixes.Vbs);
        Assert.Contains(card.Rows, r => r.Actions![0].Target == SecurityFixes.Hvci);
        Assert.Contains(card.Rows, r => r.Actions![0].Target == SecurityFixes.AccountLockout);
    }

    [Fact]
    public void Passed_and_unknown_settings_get_no_fix_and_the_ASR_fix_is_offered_once()
    {
        Assert.Null(SecurityAuditFixes.For(F("1601", AuditOutcome.Passed)));
        Assert.Null(SecurityAuditFixes.For(F("9999", AuditOutcome.Failed)));
        var fixes = SecurityAuditFixes.ForReport(Home(F("1916", AuditOutcome.Failed), F("1921", AuditOutcome.Failed), F("1601", AuditOutcome.Failed), F("9999", AuditOutcome.Failed)));
        Assert.Equal([SecurityFixes.AsrRules, SecurityFixes.Llmnr], fixes.Select(x => x.Action.Target).Order());
        Assert.Equal(2, fixes.Single(x => x.Action.Target == SecurityFixes.AsrRules).Findings.Count);
    }

    [Fact]
    public void Merge_replaces_rechecked_findings_and_keeps_the_rest()
    {
        var rep = Home(F("1601", AuditOutcome.Failed), F("1704", AuditOutcome.Passed));
        var merged = rep.Merge([F("1601", AuditOutcome.Passed)]);
        Assert.Equal([("1601", AuditOutcome.Passed), ("1704", AuditOutcome.Passed)], merged.Findings.Select(f => (f.Id, f.Outcome)));
        Assert.Equal(DiagnosticStatus.Ok, merged.Status);
    }

    private static DiagnosticResult Essentials(params AreaCard[] cards) =>
        new(ModuleSlugs.SecurityEssentials, AreaReport.Worst(cards.Select(c => c.Level)), "x", DateTimeOffset.Now, new AreaReport(cards, "x", AreaReport.Worst(cards.Select(c => c.Level))));
    private static AreaCard Card(string id, AreaLevel level, params AreaRow[] rows) => new(id, id, level, "", "", ["A", "B"], rows);

    [Fact]
    public void What_Security_essentials_shows_as_a_problem_is_not_counted_again()
    {
        var essentials = Essentials(Card("llmnr", AreaLevel.Warning), Card("autorun", AreaLevel.Ok), Card("encryption", AreaLevel.Warning),
            Card("firewall", AreaLevel.Error, new AreaRow(AreaLevel.Ok, ["Private networks", "On"]), new AreaRow(AreaLevel.Warning, ["Public networks", "Off"])));
        var listed = SecurityAuditOverlap.ListedIn(essentials);
        Assert.Equal(["1430", "1601", "1708"], listed!.Order());
        Assert.Null(SecurityAuditOverlap.ListedIn(Essentials(Card("llmnr", AreaLevel.Ok))));
        Assert.Null(SecurityAuditOverlap.ListedIn(null));

        // LLMNR and the public firewall are listed there; AutoRun and the account lockout are only here.
        var rep = Home(F("1601", AuditOutcome.Failed), F("1430", AuditOutcome.Failed), F("1708", AuditOutcome.Passed), F("1704", AuditOutcome.Failed), F("1100", AuditOutcome.Warning)) with { InEssentials = listed };
        Assert.Equal((1, 1, 1), (rep.Failed, rep.Warnings, rep.Passed));
        Assert.Equal(["1704", "1100"], rep.NeedsAttention.Select(f => f.Id));
        Assert.Equal(["1601", "1430"], rep.ListedInEssentials.Select(f => f.Id));
        Assert.Contains("2 more listed under Security essentials", rep.Summary);
        Assert.Equal([SecurityFixes.AccountLockout, SecurityFixes.AutoRun], SecurityAuditFixes.ForReport(rep).Select(x => x.Action.Target).Order());
        var json = AgentExports.Audit(rep);
        Assert.Contains("listedInSecurityEssentials", json);

        // Everything it found is listed there: the audit itself passes, but the certificate, which has no Security essentials row, still says FAIL.
        var all = Home(F("1601", AuditOutcome.Failed), F("1704", AuditOutcome.Passed)) with { InEssentials = listed };
        Assert.Equal(DiagnosticStatus.Ok, all.Status);
        var store = new ResultStore();
        store.Set(new DiagnosticResult<SecurityAuditReport>(ModuleSlugs.SecurityAudit, all.Status, all.Summary, DateTimeOffset.Now, all));
        var item = HardwareQaCertificate.Capture(store, "BENCH", DateTimeOffset.Now).Items.Single(i => i.Id == "security");
        Assert.Equal(DiagnosticStatus.Error, item.Status);
        Assert.DoesNotContain("Security essentials", item.Summary);
    }

    [Fact]
    public void Service_workflow_offers_the_audits_fixes_and_each_one_once()
    {
        var rep = Home(F("1602", AuditOutcome.Failed), F("1326", AuditOutcome.Failed), F("1100", AuditOutcome.Failed));
        var guest = SecurityFixes.Find(SecurityFixes.GuestLogons)!;
        var essentials = Essentials(Card("guest", AreaLevel.Warning) with { Actions = [new AreaAction(RemediationKind.ApplySecuritySetting, guest.ButtonText, guest.Key, guest.Label)] });
        var audit = new DiagnosticResult<SecurityAuditReport>(ModuleSlugs.SecurityAudit, rep.Status, rep.Summary, DateTimeOffset.Now, rep);
        var fixes = FixCatalog.Build([essentials, audit], []);
        Assert.Equal([SecurityFixes.AccountLockout, SecurityFixes.GuestLogons, SecurityFixes.NoLmHash], fixes.Select(f => f.Remediation!.Target).Order());
        Assert.False(fixes.Single(f => f.Remediation!.Target == SecurityFixes.AccountLockout).DefaultOn);
    }

    [Fact]
    public void Audit_is_one_of_the_checks_and_hidden_there_with_no_Agent()
    {
        var ready = true;
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [new SecurityAuditModule(new SecurityAuditOptions { AgentReady = () => ready })]);
        var screen = new ChecksScreenState(diag, store) { NoAgentRunning = () => !ready };
        Assert.Equal([ModuleSlugs.SecurityAudit], screen.ChecksModules.Select(m => m.Name));
        Assert.Empty(screen.StressModules);
        Assert.Equal(CheckGroup.Checks, screen.GroupOf(ModuleSlugs.SecurityAudit));
        ready = false;
        diag.RefreshPresence();
        Assert.Empty(screen.ChecksModules);

        var test = TestPlan.TestCatalog.Find(ModuleSlugs.SecurityAudit)!;
        Assert.Equal(("checks", TestPlan.TestPlace.Checks, "security"), (test.GroupId, test.Place, test.CertItem));
        Assert.All(TestPlan.BuiltInPresets.All, p => Assert.Contains(ModuleSlugs.SecurityAudit, p.Tests));
    }

    [Fact]
    public void Qa_row_shows_FAIL_for_a_failed_audit()
    {
        var store = new ResultStore();
        var now = DateTimeOffset.Now;
        var rep = Home(F("1601", AuditOutcome.Failed), F("1704", AuditOutcome.Passed));
        store.Set(new DiagnosticResult<SecurityAuditReport>(ModuleSlugs.SecurityAudit, rep.Status, rep.Summary, now, rep));
        var snap = HardwareQaCertificate.Capture(store, "BENCH", now);
        var item = snap.Items.Single(i => i.Id == "security");
        Assert.Equal(DiagnosticStatus.Error, item.Status);
        Assert.Equal(HardwareQaVerdict.AttentionRequired, snap.Verdict);
        Assert.Contains(">FAIL<", HardwareQaCertificate.BuildHtml(snap));
        Assert.Contains(snap.Items.Single(i => i.Id == "security"), BenchQaRunner.RerunnableProblems(snap));
    }

    [Theory]
    [InlineData("security", ModuleSlugs.SecurityAudit)]
    [InlineData("sensors", ModuleSlugs.Sensors)]
    [InlineData("cpu-stress", ModuleSlugs.CpuStress)]
    [InlineData("integrity", ModuleSlugs.WindowsIntegrity)]
    public void Rerun_maps_items_to_their_checks(string item, string slug) => Assert.Contains(slug, BenchQaRunner.SlugsForItem(item));

    [Theory]
    [InlineData("keyboard")]
    [InlineData("display")]
    [InlineData("nope")]
    public void Interactive_items_cannot_be_rerun_unattended(string item) => Assert.False(BenchQaRunner.CanRerun(item));
}
