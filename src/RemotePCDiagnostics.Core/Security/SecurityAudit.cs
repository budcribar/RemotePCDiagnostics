using System.Text;

namespace RemotePCDiagnostics.Core.Security;

/// <summary>End-user result of one check.</summary>
public enum AuditOutcome { Passed, Warning, Failed, NotChecked }

/// <summary>One HardeningKitty finding, already mapped to friendly fields.</summary>
/// <param name="NeedsAdmin">A check HardeningKitty skipped because the audit ran without administrator rights (always Not checked).</param>
public sealed record AuditFinding(
    string Id, string Category, string Name, string Severity, string CurrentValue, string RecommendedValue, AuditOutcome Outcome,
    bool NeedsAdmin = false)
{
    public string OutcomeText => Outcome switch
    {
        AuditOutcome.Passed => "Passed",
        AuditOutcome.Warning => "Warning",
        AuditOutcome.Failed => "Failed",
        _ => "Not checked",
    };

    public string SeverityText => string.IsNullOrWhiteSpace(Severity) ? "—" : Severity;

    /// <summary>Worth a home user's attention (see <see cref="HomeAuditProfile"/>); the rest are enterprise-only settings.</summary>
    public bool HomeRelevant => HomeAuditProfile.IsRelevant(Id);

    public string Explanation => Outcome switch
    {
        AuditOutcome.Passed => "This setting matches the recommended value.",
        AuditOutcome.Warning => "This setting differs from the recommendation. The risk is low, but consider changing it.",
        AuditOutcome.Failed => "This setting differs from the recommendation and weakens this PC's security. Consider changing it.",
        _ when NeedsAdmin => "Checking this setting needs administrator rights, which the audit didn't have.",
        _ => "This setting couldn't be checked on this PC.",
    };
}

/// <summary>Payload of the Security audit module.</summary>
/// <param name="Profile">Whether an organization manages this PC; null = not detected (nothing is hidden).</param>
/// <param name="InEssentials">IDs of findings that Security essentials already shows as a problem (<see cref="SecurityAuditOverlap"/>):
/// left out of the counts, the status and the fixes here, so one problem is listed once. Null = none.</param>
public sealed record SecurityAuditReport(IReadOnlyList<AuditFinding> Findings, string? Notice = null, PcProfile? Profile = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? InEssentials = null)
{
    private static bool NeedsLook(AuditFinding f) => f.Outcome is AuditOutcome.Failed or AuditOutcome.Warning;
    private bool Counted(AuditFinding f) => InEssentials is null || !InEssentials.Contains(f.Id, StringComparer.OrdinalIgnoreCase);

    /// <summary>Shown findings that need attention but are listed under Security essentials instead.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<AuditFinding> ListedInEssentials => InEssentials is null ? [] : Shown.Where(f => NeedsLook(f) && !Counted(f)).ToList();

    /// <summary>The whole audit, with nothing left to Security essentials: what the QA certificate prints, as that has no row of its own there.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public SecurityAuditReport Whole => InEssentials is null ? this : this with { InEssentials = null };

    /// <summary>A home PC (detected as not managed): enterprise-only settings are left out of the counts and the list.</summary>
    public bool HomePc => Profile is { Managed: false };

    /// <summary>The findings the counts and the page show: on a home PC only the <see cref="AuditFinding.HomeRelevant"/> ones.</summary>
    public IReadOnlyList<AuditFinding> Shown => GetShown();
    private IReadOnlyList<AuditFinding> GetShown() => HomePc ? Findings.Where(f => f.HomeRelevant).ToList() : Findings;

    /// <summary>Enterprise-only findings left out on a home PC.</summary>
    public int Hidden => Findings.Count - Shown.Count;

    public int Passed => Shown.Count(f => f.Outcome == AuditOutcome.Passed);
    public int Warnings => Shown.Count(f => f.Outcome == AuditOutcome.Warning && Counted(f));
    public int Failed => Shown.Count(f => f.Outcome == AuditOutcome.Failed && Counted(f));
    public int NotChecked => Shown.Count(f => f.Outcome == AuditOutcome.NotChecked);

    /// <summary>Failed checks the baseline rates High or Critical: the ones that make this PC clearly less safe.</summary>
    public int HighRisk => Shown.Count(f => f.Outcome == AuditOutcome.Failed && Counted(f)
        && (f.Severity.Equals("High", StringComparison.OrdinalIgnoreCase) || f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase)));

    /// <summary>
    /// A failed setting (one the baseline rates Medium or higher) fails the audit; low-risk differences are a warning. On a home PC only the
    /// settings a home PC can sensibly change are counted (<see cref="HomeAuditProfile"/>), so a failure here is one worth fixing.
    /// </summary>
    public DiagnosticStatus Status => Failed > 0 ? DiagnosticStatus.Error : Warnings > 0 ? DiagnosticStatus.Warning : DiagnosticStatus.Ok;

    /// <summary>The shown findings that failed or have a warning, failed first: the ones to fix and re-check.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<AuditFinding> NeedsAttention => Shown.Where(f => NeedsLook(f) && Counted(f))
        .OrderBy(f => f.Outcome == AuditOutcome.Failed ? 0 : 1).ThenBy(f => f.Id, StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>This report with <paramref name="rechecked"/> (a re-check of some of its findings) in place of the findings with the same IDs.</summary>
    public SecurityAuditReport Merge(IReadOnlyList<AuditFinding> rechecked)
    {
        var byId = new Dictionary<string, AuditFinding>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in rechecked) byId.TryAdd(f.Id, f);
        var merged = Findings.Select(f => byId.Remove(f.Id, out var again) ? again : f).ToList();
        merged.AddRange(byId.Values);
        return this with { Findings = merged };
    }

    public string Summary => Findings.Count == 0
        ? "The audit finished but returned no results."
        : (Warnings == 1
            ? Localization.CoreText.L("Summary.SecurityAuditOneWarning", Failed, Passed)
            : Localization.CoreText.L("Summary.SecurityAudit", Failed, Warnings, Passed))
          + (NotChecked > 0 ? $", {NotChecked} not checked" : "")
          + (ListedInEssentials.Count is var listed and > 0 ? Localization.CoreText.L("Summary.SecurityAuditListed", listed) : "");
}

/// <summary>Whether an organization manages this PC: joined to a domain or Microsoft Entra ID, enrolled in MDM, or an Enterprise/Education edition.</summary>
public sealed record PcProfile(bool Domain, bool EntraJoined, bool Mdm, string? Edition)
{
    public const string Marker = "RPD_PROFILE=";

    public bool EnterpriseEdition => Edition is { } e && (e.StartsWith("Enterprise", StringComparison.OrdinalIgnoreCase)
        || e.StartsWith("Education", StringComparison.OrdinalIgnoreCase) || e.StartsWith("Server", StringComparison.OrdinalIgnoreCase));

    public bool Managed => Domain || EntraJoined || Mdm || EnterpriseEdition;

    /// <summary>Plain words for the page, e.g. "joined to a domain".</summary>
    public string Reason => Domain ? Localization.CoreText.L("SecurityAudit.ReasonDomain")
        : EntraJoined ? Localization.CoreText.L("SecurityAudit.ReasonEntra")
        : Mdm ? Localization.CoreText.L("SecurityAudit.ReasonMdm")
        : EnterpriseEdition ? Localization.CoreText.L("SecurityAudit.ReasonEnterprise", Edition ?? "")
        : Localization.CoreText.L("SecurityAudit.ReasonUnmanaged");

    /// <summary>Read-only PowerShell that prints one <see cref="Marker"/> line; never throws.</summary>
    public const string DetectScript =
        @"try{$d=(Get-CimInstance Win32_ComputerSystem).PartOfDomain;" +
        @"$a=@(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo' -ErrorAction SilentlyContinue).Count -gt 0;" +
        @"$m=@(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue|Where-Object{(Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ProviderID -eq 'MS DM Server'}).Count -gt 0;" +
        @"$e=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID;" +
        @"Write-Output ('" + Marker + @"domain='+$d+';entra='+$a+';mdm='+$m+';edition='+$e)}catch{}";

    /// <summary>The profile from the <see cref="Marker"/> line in <paramref name="stdout"/>; null when it's missing or unreadable.</summary>
    public static PcProfile? Parse(string? stdout)
    {
        var line = (stdout ?? "").Split('\n').Select(l => l.Trim()).LastOrDefault(l => l.StartsWith(Marker, StringComparison.Ordinal));
        if (line is null) return null;
        var kv = line[Marker.Length..].Split(';').Select(p => p.Split('=', 2)).Where(p => p.Length == 2)
            .GroupBy(p => p[0].Trim(), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.Last()[1].Trim(), StringComparer.OrdinalIgnoreCase);
        bool? B(string k) => kv.TryGetValue(k, out var v) && bool.TryParse(v, out var b) ? b : null;
        if (B("domain") is not { } domain || B("entra") is not { } entra || B("mdm") is not { } mdm) return null;
        return new(domain, entra, mdm, kv.TryGetValue("edition", out var ed) && ed.Length > 0 ? ed : null);
    }
}

/// <summary>
/// The audit items that matter on a home PC. Everything else in the baseline is an enterprise setting (user rights, audit policy, firewall
/// logging, Group Policy-only templates, NTLM/SMB signing, Credential Guard, ...) that a PC nobody manages never sets, so on a home PC it only
/// adds hundreds of "Failed" rows. Defender settings the baseline reads from Group Policy are left out too: Security essentials reads the real
/// values and can fix them.
/// </summary>
public static class HomeAuditProfile
{
    public static readonly IReadOnlySet<string> RelevantIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        // High severity: SMBv1, reversible passwords, LM hashes, plaintext WDigest credentials, drive encryption, PrintNightmare.
        "1000", "1103", "1326", "2203", "1708", "1764", "1765",
        // Account lockout after repeated wrong passwords.
        "1100",
        // Firewall on and blocking unsolicited inbound connections (the live settings, not the Group Policy copies).
        "1418", "1419", "1424", "1425", "1430", "1431",
        // Never sending SMB passwords unencrypted. (The UAC items are left out: the baseline wants stricter prompts than Windows' default.)
        "1329",
        // LLMNR and insecure guest logons (public Wi-Fi attacks); AutoRun off on all drives (what Security essentials sets).
        "1601", "1602", "1704",
        // Virtualization-based security and memory integrity (HVCI) running.
        "1614", "1620",
        // Defender Tamper Protection and the Attack Surface Reduction rules Security essentials can turn on.
        "1826", "1916", "1917", "1921", "1925", "1932",
    };

    public static bool IsRelevant(string? id) => id is not null && RelevantIds.Contains(id.Trim());
}

/// <summary>
/// The checks HardeningKitty skipped for want of administrator rights. It leaves them out of its report and only prints
/// "[!] &lt;time&gt; - ID 1103, Store passwords using reversible encryption, Method secedit requires admin privileges. Test skipped."
/// for each, so they are read back from its output and added to the report as Not checked.
/// </summary>
public static class SkippedForAdmin
{
    private const string Tail = " requires admin privileges";
    private const string MethodSeparator = ", Method ";

    /// <summary>Plain names for the skipped checks a home PC cares about (the baseline's own names are written for administrators).</summary>
    private static readonly Dictionary<string, string> PlainNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["1000"] = "SMBv1 file sharing turned off",
        ["1103"] = "Passwords not stored with reversible encryption",
        ["1708"] = "BitLocker drive encryption",
    };

    /// <summary>The skipped checks in <paramref name="output"/>, in order, one per ID. <paramref name="catalog"/> (the finding list, by ID)
    /// fills in each one's category and severity when it's known.</summary>
    public static IReadOnlyList<AuditFinding> Parse(string? output, IReadOnlyDictionary<string, (string Category, string Severity)>? catalog = null)
    {
        var list = new List<AuditFinding>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in (output ?? "").Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            var end = line.IndexOf(Tail, StringComparison.Ordinal);
            if (end < 0) continue;
            var start = line.IndexOf("ID ", StringComparison.Ordinal);
            if (start < 0 || start > end) continue;
            var body = line[(start + 3)..end];
            var method = body.LastIndexOf(MethodSeparator, StringComparison.Ordinal);
            if (method < 0) continue;
            var head = body[..method];
            var comma = head.IndexOf(", ", StringComparison.Ordinal);
            if (comma <= 0) continue;
            var id = head[..comma].Trim();
            var name = head[(comma + 2)..].Trim();
            if (id.Length == 0 || name.Length == 0 || !seen.Add(id)) continue;
            var (category, severity) = catalog is not null && catalog.TryGetValue(id, out var known) ? known : ("", "");
            list.Add(new AuditFinding(id, category, name, severity, "", "", AuditOutcome.NotChecked, NeedsAdmin: true));
        }
        return list;
    }

    /// <summary>Category and severity by ID from a HardeningKitty finding list CSV; empty when it doesn't read.</summary>
    public static IReadOnlyDictionary<string, (string Category, string Severity)> Catalog(string? findingListCsv)
    {
        var map = new Dictionary<string, (string, string)>(StringComparer.OrdinalIgnoreCase);
        var rows = HardeningKittyCsv.ParseRows(findingListCsv ?? "");
        if (rows.Count == 0) return map;
        var header = rows[0].Select(h => h.Trim().TrimStart('\uFEFF')).ToList();
        int id = header.FindIndex(h => h.Equals("ID", StringComparison.OrdinalIgnoreCase)),
            cat = header.FindIndex(h => h.Equals("Category", StringComparison.OrdinalIgnoreCase)),
            sev = header.FindIndex(h => h.Equals("Severity", StringComparison.OrdinalIgnoreCase));
        if (id < 0) return map;
        foreach (var r in rows.Skip(1))
        {
            string Get(int i) => i >= 0 && i < r.Count ? r[i].Trim() : "";
            if (Get(id) is { Length: > 0 } key) map.TryAdd(key, (Get(cat), Get(sev)));
        }
        return map;
    }

    /// <summary>
    /// What the page says when the audit ran without administrator rights: the skipped checks it shows, by name (three at most, home ones first),
    /// and how to include them. Null when it shows none of them (on a home PC the skipped ones can all be enterprise-only settings).
    /// </summary>
    public static string? Notice(SecurityAuditReport report)
    {
        // The ones that matter on any PC first, so those are the ones named.
        var shown = report.Shown.Where(f => f.NeedsAdmin).OrderBy(f => f.HomeRelevant ? 0 : 1).ToList();
        if (shown.Count == 0) return null;
        var names = shown.Take(3).Select(f => PlainNames.TryGetValue(f.Id, out var plain) ? plain : f.Name).ToList();
        var more = shown.Count - names.Count;
        var list = more > 0 ? string.Join(", ", names) + $" and {more} more"
            : names.Count == 1 ? names[0] : string.Join(", ", names.Take(names.Count - 1)) + " and " + names[^1];
        var what = shown.Count == 1 ? "1 check needs administrator rights and wasn't run" : $"{shown.Count} checks need administrator rights and weren't run";
        var how = "To include them, update the Agent on this PC and start the audit again.";
        if (shown.Count == 1) how = how.Replace("include them", "include it");
        return $"{what}: {list}. {how}";
    }
}

/// <summary>Parses the HardeningKitty report CSV (Export-Csv: ID,Category,Name,Severity,Result,Recommended,TestResult,SeverityFinding,DefaultValue,Filter).</summary>
public static class HardeningKittyCsv
{
    public static IReadOnlyList<AuditFinding> Parse(string csv)
    {
        var rows = ParseRows(csv);
        if (rows.Count == 0) return [];
        var header = rows[0].Select(h => h.Trim().TrimStart('\uFEFF')).ToList();
        int Col(string name) => header.FindIndex(h => h.Equals(name, StringComparison.OrdinalIgnoreCase));
        int id = Col("ID"), cat = Col("Category"), name = Col("Name"), sev = Col("Severity"), res = Col("Result"),
            rec = Col("Recommended"), test = Col("TestResult"), sevF = Col("SeverityFinding");
        if (id < 0 || name < 0 || (test < 0 && sev < 0))
            throw new FormatException("Report CSV is missing expected columns (ID, Name, TestResult/Severity). Header: " + string.Join(",", header));

        var list = new List<AuditFinding>();
        foreach (var r in rows.Skip(1))
        {
            if (r.Count == 1 && string.IsNullOrWhiteSpace(r[0])) continue;
            string Get(int i) => i >= 0 && i < r.Count ? r[i].Trim() : "";
            var severityField = Get(sev);
            var findingSeverity = Get(sevF);
            if (findingSeverity.Length == 0 && !severityField.Equals("Passed", StringComparison.OrdinalIgnoreCase)) findingSeverity = severityField;
            list.Add(new AuditFinding(Get(id), Get(cat), Get(name), findingSeverity, Get(res), Get(rec),
                Classify(Get(test), severityField, findingSeverity)));
        }
        return list;
    }

    /// <summary>Passed → Passed; failed Low → Warning; failed Medium/High/Critical → Failed; otherwise Not checked.</summary>
    public static AuditOutcome Classify(string testResult, string severity, string findingSeverity)
    {
        if (testResult.Equals("Passed", StringComparison.OrdinalIgnoreCase)) return AuditOutcome.Passed;
        if (testResult.Equals("Failed", StringComparison.OrdinalIgnoreCase))
            return findingSeverity.Equals("Low", StringComparison.OrdinalIgnoreCase) ? AuditOutcome.Warning : AuditOutcome.Failed;
        if (testResult.Length == 0)
        {
            if (severity.Equals("Passed", StringComparison.OrdinalIgnoreCase)) return AuditOutcome.Passed;
            if (severity.Equals("Low", StringComparison.OrdinalIgnoreCase)) return AuditOutcome.Warning;
            if (severity.Equals("Medium", StringComparison.OrdinalIgnoreCase)
                || severity.Equals("High", StringComparison.OrdinalIgnoreCase)
                || severity.Equals("Critical", StringComparison.OrdinalIgnoreCase))
                return AuditOutcome.Failed;
        }
        return AuditOutcome.NotChecked;
    }

    /// <summary>RFC 4180 reader: quoted fields, doubled quotes, embedded commas/newlines.</summary>
    public static List<List<string>> ParseRows(string text)
    {
        var rows = new List<List<string>>();
        var row = new List<string>();
        var field = new StringBuilder();
        bool inQuotes = false, any = false;
        for (int i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < text.Length && text[i + 1] == '"') { field.Append('"'); i++; }
                    else inQuotes = false;
                }
                else field.Append(c);
                continue;
            }
            switch (c)
            {
                case '"': inQuotes = true; any = true; break;
                case ',': row.Add(field.ToString()); field.Clear(); any = true; break;
                case '\r': break;
                case '\n':
                    row.Add(field.ToString()); field.Clear();
                    if (any || row.Count > 1 || row[0].Length > 0) rows.Add(row);
                    row = new List<string>(); any = false; break;
                default: field.Append(c); any = true; break;
            }
        }
        if (any || field.Length > 0) { row.Add(field.ToString()); rows.Add(row); }
        return rows;
    }
}
