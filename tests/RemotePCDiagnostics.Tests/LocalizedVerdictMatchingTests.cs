using System.Globalization;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Cooling;
using RemotePCDiagnostics.Core.Localization;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Storage;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Tests;

/// <summary>Code that reads the app's own messages has to recognize them in every language, not only in English.</summary>
public class LocalizedVerdictMatchingTests
{
    public static TheoryData<string> Languages => [.. SupportedLanguages.All.Select(l => l.Code)];

    private static AreaCard Card(string headline, AreaLevel level = AreaLevel.Neutral, string meta = "", string? empty = null) =>
        new("x", "Title", level, headline, meta, ["A"], [], EmptyText: empty);

    [Theory, MemberData(nameof(Languages))]
    public void Cooling_cards_split_the_verdict_label_from_its_sentence(string lang)
    {
        using var _ = SupportedLanguages.WithRequestCulture(lang);
        var full = CoreText.L("Core.Cool.IdlePassed", "45 °C", "70 °C");
        var compact = CoolingJudge.Compact(Card(full, AreaLevel.Ok, "limit"));

        Assert.True(compact.Headline.Length is > 0 and < 15, compact.Headline);
        Assert.DoesNotContain("45 °C", compact.Headline);
        Assert.Contains("45 °C", compact.Meta);
        Assert.EndsWith(" · limit", compact.Meta);
        Assert.StartsWith(compact.Headline, CoolingJudge.PassedLabel);
        Assert.Equal(full, CoolingJudge.PassedLabel + CoolingJudge.WithoutPassedLabel(full));
        Assert.DoesNotContain(compact.Headline, CoolingJudge.WithoutPassedLabel(CoreText.L("Core.Cool.FanPassedCool", "X")));
    }

    [Theory, MemberData(nameof(Languages))]
    public void Self_test_failure_detail_drops_the_leading_failed(string lang)
    {
        using var _ = SupportedLanguages.WithRequestCulture(lang);
        var segment = SelfTestDecoder.FailureDetail(SelfTestOutcome.FailedSegment);
        Assert.NotEmpty(segment);
        Assert.EndsWith(segment, SelfTestDecoder.Describe(SelfTestOutcome.FailedSegment));
        Assert.DoesNotContain(':', segment);
        Assert.DoesNotContain('：', segment);
        Assert.True(SelfTestDecoder.FailureDetail(SelfTestOutcome.FailedUnknownElement)[0] is '(' or '（');
    }

    [Theory, MemberData(nameof(Languages))]
    public void Cards_that_only_need_the_Agent_are_left_out_without_an_Agent(string lang)
    {
        AreaReport report;
        using (SupportedLanguages.WithRequestCulture(lang))
            report = new AreaReport([
                Card(CoreText.L("Core.Cool.NeedsAgent")), Card(CoreText.L("Core.Sensor.NeedsAgent")),
                Card("None", empty: CoreText.L("Core.Cool.InstallAgentToSwitch")), Card("None", empty: CoreText.L("Mod.WinMemTest.NeedsAgent")),
                Card("Keep me"),
            ], "s", DiagnosticStatus.Ok);

        Assert.Equal("Keep me", Assert.Single(FixAccess.WithoutAgentHints(report, noAgent: true)!.Cards).Headline);
    }

    [Theory, MemberData(nameof(Languages))]
    public void Checks_without_hardware_dont_count_in_the_intake_verdict(string lang)
    {
        using var _ = SupportedLanguages.WithRequestCulture(lang);
        string[] messages =
        [
            CoreText.L("Core.Audio.VerdictNoDevice"), CoreText.L("Core.Webcam.NoDevice"), CoreText.L("Area.WifiConnect.NoAdapter"),
            CoreText.L("Core.GpuMem.NotSupportedWin"), CoreText.L("Core.GpuMem.NoneTested", "no driver"), CoreText.L("Sensors.None"),
        ];
        foreach (var message in messages)
            Assert.Equal("PASS", ClientReport.IntakeVerdict([new WorkflowCheckItem("x", "X", DiagnosticStatus.Warning, message)]));
        Assert.Equal("WARN", ClientReport.IntakeVerdict([new WorkflowCheckItem("x", "X", DiagnosticStatus.Warning, CoreText.L("Core.Cool.IdlePassed", 1, 2))]));
    }

    [Theory, MemberData(nameof(Languages))]
    public void Restart_advice_goes_away_once_the_PC_restarted(string lang)
    {
        using var _ = SupportedLanguages.WithRequestCulture(lang);
        foreach (var advice in new[] { "Fix.Outcome.RestartToFinish", "Fix.Outcome.TakesFullEffectRestart", "Opt.TakesEffectRestart" })
            foreach (var key in new[] { "Sec.Vbs.Done", "Sec.Hvci.Done", "Sec.SmbV1.Done", "Repair.SfcDoneRestart", "Fix.Outcome.PnpUtilReboot", "Undo.TurnedBackOn", "Opt.PageFile.Increased" })
            {
                var english = CoreText.Resources.GetString(key, CultureInfo.InvariantCulture)!;
                if (!english.Contains(CoreText.Resources.GetString(advice, CultureInfo.InvariantCulture)!, StringComparison.Ordinal)) continue;
                var message = CoreText.L(key, "A", "B", "C");
                var after = WorkflowService.AfterRestart(new FixOutcome("x", "X", true, message)).Message;
                Assert.True(after.Length < message.Length && !after.Contains(CoreText.L(advice), StringComparison.Ordinal), $"{key}: {after}");
            }
    }

    [Fact]
    public void Says_matches_the_text_around_placeholders_in_order()
    {
        foreach (var lang in SupportedLanguages.All)
        {
            string text;
            using (SupportedLanguages.WithRequestCulture(lang.Code))
                text = CoreText.L("Area.CmdRunner.AgentRunError", "powercfg", "no pipe");
            Assert.True(CoreText.Says(text, "Area.CmdRunner.AgentRunError"), text);
        }
        Assert.False(CoreText.Says("The Agent is fine", "Area.CmdRunner.AgentRunError"));
        Assert.False(CoreText.SaysAny(null, "Area.CmdRunner.AgentRunError"));
    }

    [Fact]
    public void The_portals_agent_too_old_texts_are_not_translated()
    {
        // RemoteWebViewAdmin recognizes these two sentences, whatever language Windows runs in.
        Assert.Null(CoreText.Resources.GetString("Agent.Update.NotSupported"));
        Assert.Null(CoreText.Resources.GetString("Agent.Uninstall.NotSupported"));
    }
}
