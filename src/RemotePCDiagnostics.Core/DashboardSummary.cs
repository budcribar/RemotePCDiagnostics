using RemotePCDiagnostics.Core.Localization;

namespace RemotePCDiagnostics.Core;

/// <summary>One module as seen by the Dashboard banner.</summary>
public sealed record BannerModule(string Name, string DisplayName, bool OnDemand, bool IsStress, DiagnosticStatus Status, string? Message = null, bool Cancelled = false, bool Skipped = false, bool CouldNotRun = false);

/// <summary>A module that needs a look, in the banner title.</summary>
public sealed record BannerProblem(string Name, string DisplayName, bool IsError);

/// <summary>What the Dashboard banner shows: the problem list and the "on-demand tests not run" note.</summary>
public sealed class DashboardSummary
{
    public IReadOnlyList<BannerProblem> Problems { get; }
    public IReadOnlyList<BannerModule> NotRun { get; }
    public bool HasError => Problems.Any(p => p.IsError);

    private DashboardSummary(IReadOnlyList<BannerProblem> problems, IReadOnlyList<BannerModule> notRun) { Problems = problems; NotRun = notRun; }

    /// <summary>"1 thing to look at" / "3 things to look at".</summary>
    public string TitleLead => Problems.Count == 1
        ? CoreText.L("Banner.ThingSingular")
        : CoreText.L("Banner.ThingPlural", Problems.Count);

    /// <summary>"On-demand tests not run: 3 (stress tests and security audit)", or null when everything ran.</summary>
    public string? NotRunNote => Note(NotRun);

    /// <summary>The same note for the Stress tests page, without the security audit (it has its own page and is counted separately,
    /// so this matches <see cref="StressNotRunCount"/> and the group pills), or null when every test there ran.</summary>
    public string? StressNotRunNote => Note(StressPageNotRun);

    private string? Note(IReadOnlyList<BannerModule> notRun)
    {
        if (notRun.Count == 0) return null;
        var parts = new List<string>();
        var stress = notRun.Where(m => m.IsStress).ToList();
        if (stress.Count > 1 && stress.Count == stressTotal) parts.Add("stress tests");
        else parts.AddRange(stress.Select(m => Lower(m.DisplayName)));
        parts.AddRange(notRun.Where(m => !m.IsStress).Select(m => Lower(m.DisplayName)));
        return $"On-demand tests not run: {notRun.Count} ({JoinList(parts)})";
    }

    /// <summary>Hint shown after the note when the stress suite would run the missing tests.</summary>
    public string? NotRunHint => NotRun.Any(m => m.IsStress) ? "for stress tests, use Run checks + stress tests" : null;

    /// <summary>On-demand tests on the Stress tests page that haven't run (the security audit is counted separately). Interactive
    /// tests and other on-demand modules that live on another page are left out when the Stress tests page's list was given.</summary>
    public int StressNotRunCount => StressPageNotRun.Count;

    private IReadOnlyList<BannerModule> StressPageNotRun =>
        NotRun.Where(m => !IsAudit(m) && (stressPage is null || stressPage.Contains(m.Name))).ToList();

    /// <summary>True when the security audit (its own page) hasn't run.</summary>
    public bool AuditNotRun => NotRun.Any(IsAudit);

    private static bool IsAudit(BannerModule m) => string.Equals(m.Name, Security.SecurityAuditModule.ModuleName, StringComparison.OrdinalIgnoreCase);

    private int stressTotal;
    private HashSet<string>? stressPage;

    /// <summary>Messages that mean the user cancelled the module, not that something is wrong.</summary>
    public static bool IsCancelled(BannerModule m) => m.Cancelled;

    /// <param name="modules">Modules in Dashboard order.</param>
    /// <param name="suite">Last stress suite progress; finished steps marked Skipped (not available on this PC) are not counted as not run.</param>
    /// <param name="stressPage">Names of the modules the Stress tests page lists, so <see cref="StressNotRunCount"/> counts only those
    /// (the Dashboard passes every module, including interactive tests). Null counts every on-demand module but the security audit.</param>
    public static DashboardSummary Build(IEnumerable<BannerModule> modules, StressSuiteProgress? suite, IEnumerable<string>? stressPage = null)
    {
        var list = modules.ToList();
        var problems = list
            .Select((m, i) => (m, i))
            .Where(x => x.m.Status is DiagnosticStatus.Warning or DiagnosticStatus.Error && !IsCancelled(x.m) && !x.m.Skipped && !x.m.CouldNotRun)
            .OrderBy(x => x.m.Status == DiagnosticStatus.Error ? 0 : 1).ThenBy(x => x.i)
            .Select(x => new BannerProblem(x.m.Name, x.m.DisplayName, x.m.Status == DiagnosticStatus.Error))
            .ToList();
        var skipped = suite is { Finished: true }
            ? suite.Steps.Where(s => s.State == StressSuiteStepState.Skipped).Select(s => s.ModuleName).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>();
        var candidates = list.Where(m => m.OnDemand && !(m.IsStress && skipped.Contains(m.Name))).ToList();
        var notRun = candidates.Where(m => m.Status == DiagnosticStatus.NotRun).ToList();
        return new DashboardSummary(problems, notRun) {
            stressTotal = candidates.Count(m => m.IsStress),
            stressPage = stressPage?.ToHashSet(StringComparer.OrdinalIgnoreCase),
        };
    }

    private static string Lower(string s) => s.Length > 1 && char.IsUpper(s[0]) && char.IsLower(s[1]) ? char.ToLowerInvariant(s[0]) + s[1..] : s;
    private static string JoinList(IEnumerable<string> items)
    {
        var a = items.ToList();
        return a.Count switch { 0 => "", 1 => a[0], 2 => $"{a[0]} and {a[1]}", _ => string.Join(", ", a.Take(a.Count - 1)) + " and " + a[^1] };
    }
}
