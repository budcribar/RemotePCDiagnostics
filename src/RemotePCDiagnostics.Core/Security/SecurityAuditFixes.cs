using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Core.Security;

/// <summary>
/// The fix the app offers for a security audit finding that didn't pass: one of the Security essentials settings the Agent can change
/// (<see cref="SecurityFixes"/>), or the Windows Security / Settings page where the person changes it. Null when there is neither.
/// </summary>
public static class SecurityAuditFixes
{
    /// <summary>The Attack Surface Reduction rules in the baseline that the "Turn on 5 protection rules" fix turns on.</summary>
    public static readonly IReadOnlySet<string> AsrFindingIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "1916", "1917", "1921", "1925", "1932" };

    /// <summary>The firewall checks (on, and blocking unsolicited inbound connections) for the domain, private and public profiles.</summary>
    public static readonly IReadOnlySet<string> FirewallFindingIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "1418", "1419", "1424", "1425", "1430", "1431" };

    private static AreaAction Apply(string key)
    {
        var fix = SecurityFixes.Find(key) ?? throw new ArgumentException(key, nameof(key));
        return new(RemediationKind.ApplySecuritySetting, fix.ButtonText, fix.Key, fix.Label);
    }

    private static AreaAction Open(string button, string uri, string label) => new(RemediationKind.OpenSettings, button, uri, label);

    /// <summary>The fix for one finding ID, whatever its outcome.</summary>
    public static AreaAction? ForId(string? id)
    {
        id = id?.Trim() ?? "";
        if (AsrFindingIds.Contains(id)) return Apply(SecurityFixes.AsrRules);
        return id switch
        {
            "1000" => Apply(SecurityFixes.SmbV1),
            "1100" => Apply(SecurityFixes.AccountLockout),
            "1103" => Apply(SecurityFixes.ReversibleEncryption),
            "1326" => Apply(SecurityFixes.NoLmHash),
            "1329" => Apply(SecurityFixes.SmbPlaintextPassword),
            "1418" => Apply(SecurityFixes.FirewallDomain),
            "1419" => Apply(SecurityFixes.FirewallDomainInbound),
            "1424" => Apply(SecurityFixes.FirewallPrivate),
            "1425" => Apply(SecurityFixes.FirewallPrivateInbound),
            "1430" => Apply(SecurityFixes.FirewallPublic),
            "1431" => Apply(SecurityFixes.FirewallPublicInbound),
            "1601" => Apply(SecurityFixes.Llmnr),
            "1602" => Apply(SecurityFixes.GuestLogons),
            "1614" => Apply(SecurityFixes.Vbs),
            "1620" => Apply(SecurityFixes.Hvci),
            "1704" => Apply(SecurityFixes.AutoRun),
            "1764" => Apply(SecurityFixes.PrintNightmareInstall),
            "1765" => Apply(SecurityFixes.PrintNightmareUpdate),
            "2203" => Apply(SecurityFixes.WDigest),
            // Windows kernel blocks programmatic Tamper Protection changes; BitLocker requires saving a recovery key.
            "1826" => Open("Open Windows Security", "windowsdefender://threatsettings", "Windows Security (Virus & threat protection settings)"),
            "1708" => Open("Open Device encryption", "ms-settings:deviceencryption", "Settings (Device encryption)"),
            // Linux security audit fixes
            "LNX-1001" => new AreaAction(RemediationKind.EnableLinuxFirewall, "Turn on firewall (ufw)", "", "Firewall (ufw)"),
            "LNX-1002" => new AreaAction(RemediationKind.EnableLinuxAutoUpdates, "Enable automatic updates", "", "Automatic security updates"),
            "LNX-1005" => new AreaAction(RemediationKind.RebootToUefiSetup, "Reboot to UEFI setup", "", "UEFI Secure Boot"),
            _ when LinuxSysctlFixes.FindByFindingId(id) is { } sysctl =>
                new AreaAction(RemediationKind.ApplyLinuxSysctl, sysctl.ButtonText, sysctl.Key, sysctl.Label),
            _ when LinuxSshFixes.FindByFindingId(id) is { } ssh =>
                new AreaAction(RemediationKind.ApplyLinuxSshSetting, ssh.ButtonText, ssh.Key, ssh.Label),
            _ => null,
        };
    }

    /// <summary>The findings a security setting (<see cref="SecurityFixes"/> key) decides.</summary>
    public static IReadOnlyList<string> FindingIdsOf(string key) =>
        [.. KnownIds.Where(id => ForId(id) is { Kind: RemediationKind.ApplySecuritySetting } a && string.Equals(a.Target, key, StringComparison.OrdinalIgnoreCase))];

    private static readonly IReadOnlyList<string> KnownIds =
        ["1000", "1100", "1103", "1326", "1329", .. FirewallFindingIds, "1601", "1602", "1614", "1620", "1704", "1764", "1765", .. AsrFindingIds, "2203"];

    /// <summary>The fix for a finding that failed or has a warning; null for one that passed or wasn't checked.</summary>
    public static AreaAction? For(AuditFinding f) => f.Outcome is AuditOutcome.Failed or AuditOutcome.Warning ? ForId(f.Id) : null;

    /// <summary>The distinct fixes for the report's findings that need attention, in the order of those findings (the ASR fix once for all five rules).</summary>
    public static IReadOnlyList<(AreaAction Action, IReadOnlyList<AuditFinding> Findings)> ForReport(SecurityAuditReport report)
    {
        var list = new List<(AreaAction Action, List<AuditFinding> Findings)>();
        foreach (var f in report.NeedsAttention)
        {
            if (For(f) is not { } a) continue;
            var i = list.FindIndex(x => x.Action.Kind == a.Kind && string.Equals(x.Action.Target, a.Target, StringComparison.OrdinalIgnoreCase));
            if (i < 0) list.Add((a, [f]));
            else list[i].Findings.Add(f);
        }
        return list.Select(x => (x.Action, (IReadOnlyList<AuditFinding>)x.Findings)).ToList();
    }

    /// <summary>
    /// Projects a <see cref="SecurityAuditReport"/> into an <see cref="AreaReport"/> so <c>list_fixes</c> and <c>apply_fix</c>
    /// can list and execute every offered Security Audit fix through the standard remediation pipeline.
    /// </summary>
    public static AreaReport ToAreaReport(SecurityAuditReport report)
    {
        var grouped = ForReport(report);
        var rows = new List<AreaRow>(grouped.Count);
        foreach (var (action, findings) in grouped)
        {
            var first = findings[0];
            var level = findings.Any(f => f.Outcome == AuditOutcome.Failed) ? AreaLevel.Error : AreaLevel.Warning;
            var ids = string.Join(", ", findings.Select(f => f.Id));
            var name = findings.Count == 1 ? first.Name : $"{action.TargetLabel ?? action.ButtonText} ({findings.Count} rules)";
            rows.Add(new AreaRow(level, [ids, name, first.CurrentValue, first.RecommendedValue], Actions: [action], Key: first.Id));
        }
        var cardLevel = report.Failed > 0 ? AreaLevel.Error : report.Warnings > 0 ? AreaLevel.Warning : AreaLevel.Ok;
        var card = new AreaCard("security-audit", "Security audit findings", cardLevel, report.Summary,
            rows.Count > 0 ? $"{rows.Count} fix{(rows.Count == 1 ? "" : "es")} available" : "No fixes needed",
            ["ID", "Setting", "Current", "Recommended"], rows);
        return new AreaReport([card], report.Summary, report.Status);
    }
}
