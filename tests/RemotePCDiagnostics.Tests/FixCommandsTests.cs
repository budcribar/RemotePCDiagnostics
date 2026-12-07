using RemotePCDiagnostics.Commands;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

/// <summary>fixes.apply and fixes.state: the fixes a check's report offers, run as the confirmation dialog runs them.</summary>
public class FixCommandsTests
{
    private const string Display = "ms-settings:display";

    private sealed record Rig(FixCommands Commands, RemediationService Remediation, ResultStore Store, List<string> Opened);

    private static async Task<Rig> BuildAsync(AreaReport report, bool canOpen = true)
    {
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [new FixedReportCheck(report)]);
        await diag.RedetectAsync();
        await diag.RunAsync(ModuleSlugs.Displays);
        var opened = new List<string>();
        var remediation = new RemediationService(new SystemCommandRunner(new ScriptedLauncher((_, _) => new ProcessResult(0, "", "", false))),
            new SessionContext(SessionMode.Local), openUri: canOpen ? opened.Add : null);
        return new Rig(new FixCommands(diag, store, new ChecksScreenState(diag, store), remediation), remediation, store, opened);
    }

    private static AreaReport ReportWith(AreaAction action) =>
        new([new AreaCard("monitors", "Monitors", AreaLevel.Warning, "", "", [], []) { }.WithActions(action)], "", DiagnosticStatus.Warning);

    private static async Task WaitDoneAsync(RemediationService remediation)
    {
        for (var i = 0; i < 300 && remediation.Running is not null; i++) await Task.Delay(10);
        Assert.Null(remediation.Running);
    }

    [Fact]
    public async Task Apply_runs_the_offered_fix_and_state_reports_its_result()
    {
        var rig = await BuildAsync(ReportWith(new AreaAction(RemediationKind.OpenSettings, "Open display settings", Display, "Display settings")));

        var reply = await rig.Commands.ApplyAsync(new ApplyFixRequest("displays", "opensettings", Display), CancellationToken.None);

        Assert.Equal(FixOutcomes.FixStarted, reply.Outcome);
        Assert.Equal(Display, reply.Target);
        await WaitDoneAsync(rig.Remediation);
        Assert.Equal([Display], rig.Opened);
        var state = (await rig.Commands.StateAsync(new FixStateRequest(), CancellationToken.None)).Json;
        Assert.Contains("\"last\"", state);
        Assert.Contains("succeeded", state);
    }

    [Fact]
    public async Task Apply_refuses_a_fix_the_report_does_not_offer_or_rpcd_does_not_allow()
    {
        var rig = await BuildAsync(ReportWith(new AreaAction(RemediationKind.OpenSettings, "Open display settings", Display)), canOpen: false);

        Assert.Equal(FixOutcomes.UnknownCheck, (await rig.Commands.ApplyAsync(new ApplyFixRequest("Nope", "OpenSettings", Display), CancellationToken.None)).Outcome);
        Assert.Equal(FixOutcomes.FixNotOffered, (await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", "ms-settings:sound"), CancellationToken.None)).Outcome);
        var refused = await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", Display), CancellationToken.None);
        Assert.Equal(FixOutcomes.NotAllowed, refused.Outcome);
        Assert.Contains("not available", refused.Message);
        Assert.Null(rig.Remediation.Running);
    }

    [Fact]
    public async Task A_fix_with_choices_needs_an_offered_enabled_choice_and_runs_on_it()
    {
        var action = new AreaAction(RemediationKind.OpenSettings, "Open settings", "pick")
        {
            Choices = [new AreaChoice("ms-settings:sound", "Sound"), new AreaChoice("ms-settings:bluetooth", "Bluetooth", DisabledReason: "Off")],
        };
        var rig = await BuildAsync(ReportWith(action));

        Assert.Equal(FixOutcomes.ChoiceRequired, (await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", "pick"), CancellationToken.None)).Outcome);
        Assert.Equal(FixOutcomes.ChoiceNotOffered, (await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", "pick", "ms-settings:x"), CancellationToken.None)).Outcome);
        var unavailable = await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", "pick", "ms-settings:bluetooth"), CancellationToken.None);
        Assert.Equal((FixOutcomes.ChoiceUnavailable, "Off"), (unavailable.Outcome, unavailable.Message));

        var started = await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", "pick", "ms-settings:sound"), CancellationToken.None);
        Assert.Equal((FixOutcomes.FixStarted, "ms-settings:sound"), (started.Outcome, started.Target));
        await WaitDoneAsync(rig.Remediation);
        Assert.Equal(["ms-settings:sound"], rig.Opened);
    }

    [Fact]
    public async Task A_fix_with_a_consent_box_needs_consent()
    {
        var rig = await BuildAsync(ReportWith(new AreaAction(RemediationKind.OpenSettings, "Open display settings", Display) { Consent = "I agree" }));

        var refused = await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", Display), CancellationToken.None);
        var started = await rig.Commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", Display, Consent: true), CancellationToken.None);

        Assert.Equal((FixOutcomes.ConsentRequired, "I agree"), (refused.Outcome, refused.Message));
        Assert.Equal(FixOutcomes.FixStarted, started.Outcome);
        await WaitDoneAsync(rig.Remediation);
    }

    [Fact]
    public async Task Apply_before_the_check_ran_says_run_it_first()
    {
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [new FixedReportCheck(ReportWith(new AreaAction(RemediationKind.OpenSettings, "Open", Display)))]);
        await diag.RedetectAsync();
        var commands = new FixCommands(diag, store, new ChecksScreenState(diag, store),
            new RemediationService(new SystemCommandRunner(new ScriptedLauncher((_, _) => new ProcessResult(0, "", "", false)))));

        Assert.Equal(FixOutcomes.RunCheckFirst, (await commands.ApplyAsync(new ApplyFixRequest("Displays", "OpenSettings", Display), CancellationToken.None)).Outcome);
    }

    private sealed class FixedReportCheck(AreaReport report) : IDiagnosticModule
    {
        public Guid Id => ModuleIds.Displays;
        public string Name => ModuleSlugs.Displays;
        public string DisplayName => "Displays & video outputs";
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) => Task.FromResult(ModuleAvailability.Available);
        public Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress, CancellationToken ct = default) =>
            Task.FromResult(new DiagnosticResult(Name, DiagnosticStatus.Warning, "One monitor below native", DateTimeOffset.Now, report));
    }
}

internal static class AreaCardTestExtensions
{
    public static AreaCard WithActions(this AreaCard card, params AreaAction[] actions) => card with { Actions = actions };
}
