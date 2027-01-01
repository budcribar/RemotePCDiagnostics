using System.Globalization;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.History;
using RemotePCDiagnostics.Core.Localization;
using RemotePCDiagnostics.Core.Optimizations;

namespace RemotePCDiagnostics.Tests;

/// <summary>History, undo and report titles give the same result in every supported language, not only in English.</summary>
[Collection("Localization")]
public sealed class LocalizedFixHistoryTests : IDisposable
{
    private readonly CultureInfo _previous = CultureInfo.CurrentUICulture;
    private readonly CultureInfo? _previousDefault = CultureInfo.DefaultThreadCurrentUICulture;

    public static TheoryData<string> Languages => [.. SupportedLanguages.All.Select(l => l.Code)];

    public void Dispose()
    {
        SupportedLanguages.ResetActiveCultureForTests();
        CultureInfo.DefaultThreadCurrentUICulture = _previousDefault;
        CultureInfo.CurrentUICulture = _previous;
    }

    private static string L(string key, params object?[] args) => CoreText.L(key, args);

    /// <summary>A memory fix as <see cref="MemorySuggestionService"/> logs it, read back.</summary>
    private static HistoryEntry MemoryFix(DateTimeOffset at, MemoryActionType action, string target, string message) =>
        HistoryEventParser.Parse($"Memory suggestion applied\r\nActor: Local user\r\nSuggestion: s\r\nAction: {action}\r\nTarget: {target}\r\nResult: Success\r\nMessage: {L("Fix.DonePrefix", message)}", at)!;

    /// <summary>An automated fix as the Host logs it, read back.</summary>
    private static HistoryEntry Fix(DateTimeOffset at, RemediationKind kind, string target, string message) =>
        HistoryEventParser.Parse(HistorySummary.FormatRemediationEvent(new(at.LocalDateTime, "Local user", kind, target, true, message), "PC", "1.0"), at)!;

    [Theory, MemberData(nameof(Languages))]
    public void A_service_stopped_by_a_suggestion_counts_once(string language)
    {
        SupportedLanguages.Apply(language);
        var now = DateTimeOffset.UtcNow;
        HistoryEntry Stopped(string service) => HistoryEventParser.Parse(HistorySummary.FormatServiceEvent(
            new(now.LocalDateTime, "Local user", ServiceAction.Stop, service, service, true, service + " stopped"), "PC", "1.0"), now)!;

        var summary = HistorySummary.Build(
            [Stopped("SysMain"), Stopped("Spooler"), MemoryFix(now.AddSeconds(2), MemoryActionType.StopService, "SysMain", "SysMain stopped until the next restart.")], now: now);

        // SysMain once (the suggestion), and Spooler, which no suggestion stopped.
        Assert.Equal(2, summary.TotalFixesCount);
        Assert.Equal(1, summary.MemoryFixesCount);
        Assert.Equal(1, summary.ServicesAdjustedCount);
    }

    [Theory, MemberData(nameof(Languages))]
    public void Every_reversible_fix_keeps_its_own_undo_button(string language)
    {
        SupportedLanguages.Apply(language);
        var now = DateTimeOffset.UtcNow;
        var none = RegistryAllowlist.Describe(null);
        var cases = new (HistoryEntry Fix, ChangeKind Kind, string Target, string Label)[]
        {
            (MemoryFix(now, MemoryActionType.DisableWidgets, "", L("Fix.Outcome.WidgetsOff")), ChangeKind.RegistryValue, RegistryAllowlist.WidgetsPolicy.Target, L("Change.WidgetsOffPolicy", none)),
            (MemoryFix(now, MemoryActionType.DisableSearchHighlights, "", L("Fix.Outcome.SearchHighlightsOff")), ChangeKind.RegistryValue, RegistryAllowlist.SearchHighlightsPolicy.Target, L("Change.SearchHighlightsOffPolicy", none)),
            (MemoryFix(now, MemoryActionType.StopSilentAppInstalls, "", L("Fix.Outcome.PromotedAppsOff")), ChangeKind.RegistryValue, RegistryAllowlist.SilentInstalledApps.Target, L("Change.SettingOffForAccount", L("Change.Setting.SilentInstalledApps"), none)),
            (MemoryFix(now, MemoryActionType.DisableTransparency, "", L("Fix.Outcome.TransparencyOff")), ChangeKind.Transparency, "", L("Change.TransparencyOff")),
            (MemoryFix(now, MemoryActionType.SetServiceManual, "SysMain", L("Fix.Outcome.ServiceSetTo", "SysMain", "Manual", "Automatic")), ChangeKind.ServiceStartType, "SysMain", MemorySuggestionService.ServiceLabel("SysMain", "Manual", "Automatic")),
            (Fix(now, RemediationKind.DisableFastStartup, "", L("Fix.Outcome.FastStartupOff")), ChangeKind.FastStartup, "", L("Change.FastStartupOff")),
            (Fix(now, RemediationKind.DisableSystemProxy, "", L("Fix.Outcome.SystemProxyOff")), ChangeKind.SystemProxy, "", L("Change.SystemProxyOff")),
            (Fix(now, RemediationKind.SetBalancedPowerPlan, "", L("Fix.Outcome.PowerPlanBalanced")), ChangeKind.PowerPlan, "", L("Change.PowerPlanBalanced")),
            (Fix(now, RemediationKind.EnableSystemProtection, "C", L("Fix.Outcome.SystemProtectionOn", "C")), ChangeKind.SystemProtection, "C", L("Change.SystemProtectionOn", "C")),
            (Fix(now, RemediationKind.SetPublicDns, "Ethernet", L("Fix.Outcome.ConfiguredPublicDns", "Ethernet")), ChangeKind.AdapterDns, "Ethernet", L("Change.PublicDnsSet", "Ethernet")),
            (Fix(now, RemediationKind.DisableStartupItem, "OneDrive", L("Fix.Outcome.StartupDisabled", "OneDrive")), ChangeKind.StartupApp, "OneDrive", L("Change.WontStartWithWindows", "OneDrive")),
        };
        var journal = cases.Select(c => ChangeRecord.New(c.Kind, c.Target, "1", c.Label, "Local user")).ToList();

        // All at once, so a fix can't take another's undo.
        var fixes = HistorySummary.Build([.. cases.Select(c => c.Fix)], now: now).Fixes;
        var matched = HistorySummary.MatchUndoableChanges(fixes, journal);

        for (var i = 0; i < cases.Length; i++)
        {
            var row = fixes.Single(f => f.Summary == cases[i].Fix.Summary);
            Assert.True(matched.TryGetValue(row, out var change), $"No undo for: {row.Summary}");
            Assert.Equal(journal[i].Label, change.Label);
        }
    }

    [Theory, MemberData(nameof(Languages))]
    public void The_old_service_setting_is_shown_once(string language)
    {
        SupportedLanguages.Apply(language);
        var label = MemorySuggestionService.ServiceLabel("SysMain", "Manual", "Automatic");
        Assert.Equal(label, Undoability.Describe(ChangeRecord.New(ChangeKind.ServiceStartType, "SysMain", "Automatic", label, "Local user")));
    }

    [Theory, MemberData(nameof(Languages))]
    public void Fix_titles_have_no_question_marks_as_labels(string language)
    {
        SupportedLanguages.Apply(language);
        var keys = CoreText.Resources.GetResourceSet(CultureInfo.InvariantCulture, true, true)!
            .Cast<System.Collections.DictionaryEntry>().Select(e => (string)e.Key).Where(k => k.StartsWith("Fix.Title.", StringComparison.Ordinal)).ToList();
        Assert.True(keys.Count > 30);
        foreach (var key in keys)
        {
            var label = new RemediationPlan(new(RemediationKind.RestartDevice, "", ""), L(key, "X", "Y"), "", "", null, true).Label();
            Assert.Equal(label.Trim(), label);
            Assert.DoesNotContain(label, c => c is '?' or '\uFF1F' or '\u00BF');
        }
    }
}
