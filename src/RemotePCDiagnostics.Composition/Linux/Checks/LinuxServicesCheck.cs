using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// Services on Linux (Windows: ServicesModule, automatic services that aren't running): systemd units that failed, the
/// system's and the signed-in user's. A failed unit is one systemd started and that crashed or exited with an error.
/// </summary>
public sealed class LinuxServicesCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log = null) : LinuxCheck(files, commands, log)
{
    public override string Name => ModuleSlugs.Services;
    public override Guid Id => ModuleIds.Services;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Services");
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Services.Failed");

    private static readonly string[] ListArgs = ["list-units", "--state=failed", "--all", "--no-legend", "--plain", "--no-pager"];

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress.ReportStep(1, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.Services"));
        var system = await RunAsync("systemctl", ListArgs, ct).ConfigureAwait(false);
        if (system is null) return AreaReport.Failed(FailedMessage);
        progress.ReportStep(2, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.UserServices"));
        var user = await RunAsync("systemctl", ["--user", .. ListArgs], ct).ConfigureAwait(false);
        var running = await RunAsync("systemctl", ["list-units", "--type=service", "--state=running", "--no-legend", "--plain", "--no-pager"], ct).ConfigureAwait(false);
        var systemUnits = ParseUnits(system);
        var userUnits = user is null ? [] : ParseUnits(user);
        var reasons = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (u, isUser) in systemUnits.Select(u => (u, false)).Concat(userUnits.Select(u => (u, true))).Take(10))
        {
            string[] jArgs = isUser
                ? ["--user", "-u", u.Name, "-b", "-n", "3", "--no-pager", "-o", "cat"]
                : ["-u", u.Name, "-b", "-n", "3", "--no-pager", "-o", "cat"];
            var journal = await RunAsync("journalctl", jArgs, ct).ConfigureAwait(false);
            var snippet = FormatJournalSnippet(journal);
            if (snippet is not null) reasons[(isUser ? "user:" : "sys:") + u.Name] = snippet;
        }
        return Build(systemUnits, userUnits, running is null ? null : ParseUnits(running).Count, reasons);
    }

    internal static string? FormatJournalSnippet(string? journal)
    {
        if (string.IsNullOrWhiteSpace(journal)) return null;
        var lines = journal.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim())
            .Where(l => l.Length > 0 && !l.StartsWith("-- ", StringComparison.Ordinal))
            .TakeLast(3)
            .ToList();
        if (lines.Count == 0) return null;
        var joined = string.Join(" · ", lines);
        return joined.Length <= 240 ? joined : joined[..239] + "…";
    }

    public sealed record Unit(string Name, string Load, string Active, string Sub, string Description);

    /// <summary>"unit load active sub description…" per line (<c>--plain --no-legend</c>; a leading ● marks a failed unit on older systemd).</summary>
    public static IReadOnlyList<Unit> ParseUnits(string output)
    {
        var list = new List<Unit>();
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim().TrimStart('●', '*').Trim();
            var f = line.Split(' ', 5, StringSplitOptions.RemoveEmptyEntries);
            if (f.Length < 4) continue;
            list.Add(new Unit(f[0], f[1], f[2], f[3], f.Length > 4 ? f[4].Trim() : ""));
        }
        return list;
    }

    public static AreaReport Build(IReadOnlyList<Unit> system, IReadOnlyList<Unit> user, int? runningCount, IReadOnlyDictionary<string, string>? reasons = null)
    {
        // A system service restarts through the root Agent; the person's own services they can restart themselves (systemctl --user).
        AreaRow Row(Unit u, string scope)
        {
            var key = (scope == "Yours" ? "user:" : "sys:") + u.Name;
            var fallback = $"See why: journalctl {(scope == "Yours" ? "--user " : "")}-u {u.Name} -b";
            var detail = reasons is not null && reasons.TryGetValue(key, out var why) && !string.IsNullOrWhiteSpace(why)
                ? why
                : fallback;
            return new(AreaLevel.Warning, [u.Name, u.Description, scope, $"{u.Active} ({u.Sub})"], Key: u.Name,
                Actions: scope == "System" && AdminCommandAllowlist.IsServiceUnitName(u.Name)
                    ? [
                        new AreaAction(RemediationKind.RestartLinuxService, "Restart", u.Name, u.Name),
                        new AreaAction(RemediationKind.ResetFailedLinuxService, "Clear failed state", u.Name, u.Name),
                      ]
                    : null,
                Detail: detail);
        }
        var rows = system.Select(u => Row(u, "System")).Concat(user.Select(u => Row(u, "Yours"))).ToList();
        var card = new AreaCard("failed", "Failed services", rows.Count > 0 ? AreaLevel.Warning : AreaLevel.Ok,
            rows.Count == 0 ? "No failed services" : AreaModuleBase.Plural(rows.Count, "service") + " failed",
            runningCount is { } n ? $"{n} running" : "", ["Service", "Description", "Whose", "State"], rows, EmptyText: global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Services.EmptyText"));
        var summary = rows.Count == 0 ? "All services are fine" + (runningCount is { } r ? $" · {r} running" : "") : AreaModuleBase.Plural(rows.Count, "service") + " failed";
        return new AreaReport([card], summary, AreaReport.Worst([card.Level]));
    }
}
