using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Core.Security;

/// <summary>
/// The settings both Security essentials and the security audit check. When Security essentials shows one as a problem it is listed there,
/// where its explanation and fix are, and the audit leaves it out of its own counts.
/// </summary>
public static class SecurityAuditOverlap
{
    /// <summary>The finding IDs that <paramref name="essentials"/> (Security essentials' latest result) already shows as a problem; null when none.</summary>
    public static IReadOnlyList<string>? ListedIn(DiagnosticResult? essentials)
    {
        if (essentials is null || essentials.Status is not (DiagnosticStatus.Warning or DiagnosticStatus.Error) || essentials.Cancelled
            || essentials.Report() is not AreaReport report) return null;
        var ids = new List<string>();
        foreach (var card in report.Cards.Where(c => IsProblem(c.Level)))
        {
            // On Windows each subject is a card; on Linux they are the rows of one card.
            ids.AddRange(card.Id == "firewall" ? FirewallIds(card) : IdsFor(card.Id));
            foreach (var row in card.Rows.Where(r => IsProblem(r.Level) && r.Key is not null)) ids.AddRange(LinuxIdsFor(row.Key!));
        }
        return ids.Count == 0 ? null : ids;
    }

    private static bool IsProblem(AreaLevel level) => level is AreaLevel.Warning or AreaLevel.Error;

    private static IEnumerable<string> IdsFor(string card) => card switch
    {
        "encryption" => ["1708"],
        "asr" => SecurityAuditFixes.AsrFindingIds,
        "llmnr" => ["1601"],
        "autorun" => ["1704"],
        "guest" => ["1602"],
        _ => [],
    };

    /// <summary>Only the networks whose firewall is off; blocking incoming connections is a setting Security essentials doesn't check.</summary>
    private static IEnumerable<string> FirewallIds(AreaCard card) => card.Rows.Where(r => IsProblem(r.Level) && r.Values.Count > 0)
        .Select(r => r.Values[0].Split(' ')[0].ToLowerInvariant() switch { "domain" => "1418", "private" => "1424", "public" => "1430", _ => null })
        .OfType<string>();

    private static IEnumerable<string> LinuxIdsFor(string row) => row switch
    {
        "firewall" => ["LNX-1001"],
        "auto-updates" => ["LNX-1002"],
        "encryption" => ["LNX-1004"],
        _ => [],
    };
}
