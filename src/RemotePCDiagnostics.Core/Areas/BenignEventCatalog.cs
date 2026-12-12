using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>
/// One declarative rule that classifies a known-harmless Windows Event Log or Linux systemd journal entry as "Likely benign".
/// Shared by both built-in rules (<c>benign-events.json</c>) and shop-level custom rules (<c>benign-events.shop.json</c> / shop sync).
/// </summary>
public sealed record BenignEventRule
{
    /// <summary>Optional stable rule identifier (e.g. <c>win.dcom.10010</c>, <c>shop.acme-rmm</c>).</summary>
    public string? Id { get; init; }

    /// <summary>Target operating system: <c>"windows"</c>, <c>"linux"</c>, or <c>"any"</c>.</summary>
    public string Os { get; init; } = "any";

    /// <summary>Exact case-insensitive match against the normalized event source/provider (optional).</summary>
    public string? Source { get; init; }

    /// <summary>Windows Event IDs that match this rule (optional; ignored on Linux).</summary>
    public int[]? EventIds { get; init; }

    /// <summary>Linux journal kernel filter: <c>true</c> = kernel only, <c>false</c> = non-kernel only, <c>null</c> = either.</summary>
    public bool? Kernel { get; init; }

    /// <summary>Whether critical events (Windows Level 1 / Linux Priority &lt;= 2) may match. Always <c>false</c> for shop custom rules.</summary>
    public bool AllowCritical { get; init; }

    /// <summary>Every substring listed here must appear in the event message (case-insensitive).</summary>
    public string[]? MessageContainsAll { get; init; }

    /// <summary>At least one substring listed here must appear in the event message (case-insensitive).</summary>
    public string[]? MessageContainsAny { get; init; }

    /// <summary>Plain-English explanation shown in the "Likely benign" card detail.</summary>
    public string Reason { get; init; } = "";

    /// <summary>True when the rule has a reason and at least one concrete match predicate so it cannot match every event.</summary>
    [JsonIgnore]
    public bool IsValid =>
        !string.IsNullOrWhiteSpace(Reason)
        && (!string.IsNullOrWhiteSpace(Source)
            || EventIds is { Length: > 0 }
            || MessageContainsAll is { Length: > 0 }
            || MessageContainsAny is { Length: > 0 });

    /// <summary>Trims fields, normalizes OS token, and drops blank substrings. When <paramref name="forCustom"/> is true, clears <see cref="AllowCritical"/>.</summary>
    public BenignEventRule Normalized(bool forCustom = false)
    {
        var os = (Os ?? "any").Trim().ToLowerInvariant();
        if (os is not ("windows" or "linux" or "any")) os = "any";
        var all = CleanStrings(MessageContainsAll);
        var any = CleanStrings(MessageContainsAny);
        var ids = EventIds is { Length: > 0 } ? EventIds.Distinct().OrderBy(x => x).ToArray() : null;
        return new BenignEventRule
        {
            Id = string.IsNullOrWhiteSpace(Id) ? null : Id.Trim(),
            Os = os,
            Source = string.IsNullOrWhiteSpace(Source) ? null : Source.Trim(),
            EventIds = ids,
            Kernel = Kernel,
            AllowCritical = !forCustom && AllowCritical,
            MessageContainsAll = all,
            MessageContainsAny = any,
            Reason = (Reason ?? "").Trim(),
        };
    }

    public bool MatchesWindows(string source, int eventId, int level, string message)
    {
        if (!IsValid) return false;
        if (!Os.Equals("windows", StringComparison.OrdinalIgnoreCase) && !Os.Equals("any", StringComparison.OrdinalIgnoreCase)) return false;
        if (level == 1 && !AllowCritical) return false;
        if (!string.IsNullOrWhiteSpace(Source) && !source.Equals(Source, StringComparison.OrdinalIgnoreCase)) return false;
        if (EventIds is { Length: > 0 } && !EventIds.Contains(eventId)) return false;
        return MatchesMessage(message);
    }

    public bool MatchesLinux(string source, int priority, bool kernel, string message)
    {
        if (!IsValid) return false;
        if (!Os.Equals("linux", StringComparison.OrdinalIgnoreCase) && !Os.Equals("any", StringComparison.OrdinalIgnoreCase)) return false;
        if (priority <= 2 && !AllowCritical) return false;
        if (Kernel is { } wantKernel && wantKernel != kernel) return false;
        if (!string.IsNullOrWhiteSpace(Source) && !source.Equals(Source, StringComparison.OrdinalIgnoreCase)) return false;
        return MatchesMessage(message);
    }

    private bool MatchesMessage(string message)
    {
        var m = message ?? "";
        if (MessageContainsAll is { Length: > 0 })
        {
            foreach (var needle in MessageContainsAll)
                if (!m.Contains(needle, StringComparison.OrdinalIgnoreCase)) return false;
        }
        if (MessageContainsAny is { Length: > 0 })
        {
            var matched = false;
            foreach (var needle in MessageContainsAny)
                if (m.Contains(needle, StringComparison.OrdinalIgnoreCase)) { matched = true; break; }
            if (!matched) return false;
        }
        return true;
    }

    private static string[]? CleanStrings(string[]? values)
    {
        if (values is null) return null;
        var clean = values.Select(v => (v ?? "").Trim()).Where(v => v.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        return clean.Length > 0 ? clean : null;
    }
}

/// <summary>Serialized JSON envelope for built-in and shop custom benign event rule files.</summary>
public sealed record BenignEventRuleSet(int SchemaVersion = 1, IReadOnlyList<BenignEventRule>? Rules = null);

/// <summary>
/// Shared declarative catalog of benign Windows and Linux error-log rules: loads the embedded <c>benign-events.json</c>
/// baseline and overlays shop-level custom rules (from <c>benign-events.shop.json</c>, <c>RPCD_BENIGN_RULES_FILE</c>, or
/// shop branding sync) live with no rebuild or restart required.
/// </summary>
public static class BenignEventCatalog
{
    public const string ResourceName = "Areas/benign-events.json";
    public const string CustomFileEnvVar = "RPCD_BENIGN_RULES_FILE";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private static readonly Lazy<IReadOnlyList<BenignEventRule>> BuiltInLazy = new(LoadBuiltIn);
    private static readonly object CustomGate = new();
    private static string? _cachedCustomPath;
    private static DateTime _cachedCustomWriteUtc = DateTime.MinValue;
    private static IReadOnlyList<BenignEventRule> _cachedCustomRules = [];
    private static IReadOnlyList<BenignEventRule> _shopSyncedRules = [];

    /// <summary>Built-in Windows and Linux benign rules loaded from the embedded <c>benign-events.json</c> resource.</summary>
    public static IReadOnlyList<BenignEventRule> BuiltInRules => BuiltInLazy.Value;

    /// <summary>Raised when local custom shop rules or synced shop rules change.</summary>
    public static event EventHandler? Changed;

    /// <summary>Path to the live shop-level custom benign rules JSON file (env var <c>RPCD_BENIGN_RULES_FILE</c> or local app data).</summary>
    public static string DefaultCustomFilePath
    {
        get
        {
            var env = Environment.GetEnvironmentVariable(CustomFileEnvVar);
            if (!string.IsNullOrWhiteSpace(env)) return env.Trim();
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "RemotePCDiagnostics", "benign-events.shop.json");
        }
    }

    /// <summary>Active shop-level custom rules from the local file (reloaded live whenever the file's mtime changes).</summary>
    public static IReadOnlyList<BenignEventRule> ReadCustomRules(string? path = null)
    {
        var target = string.IsNullOrWhiteSpace(path) ? DefaultCustomFilePath : path;
        lock (CustomGate)
        {
            try
            {
                if (!File.Exists(target))
                {
                    if (string.Equals(_cachedCustomPath, target, StringComparison.Ordinal))
                    {
                        _cachedCustomWriteUtc = DateTime.MinValue;
                        _cachedCustomRules = [];
                    }
                    return [];
                }
                var writeUtc = File.GetLastWriteTimeUtc(target);
                if (string.Equals(_cachedCustomPath, target, StringComparison.Ordinal) && writeUtc == _cachedCustomWriteUtc)
                    return _cachedCustomRules;

                var parsed = ParseJson(File.ReadAllText(target), forCustom: true);
                _cachedCustomPath = target;
                _cachedCustomWriteUtc = writeUtc;
                _cachedCustomRules = parsed;
                return parsed;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                return [];
            }
        }
    }

    /// <summary>Saves shop-level custom benign rules atomically to disk so the next EventLog run uses them immediately.</summary>
    public static IReadOnlyList<BenignEventRule> SaveCustomRules(IReadOnlyList<BenignEventRule> rules, string? path = null)
    {
        var target = string.IsNullOrWhiteSpace(path) ? DefaultCustomFilePath : path;
        var clean = Sanitize(rules, forCustom: true);
        lock (CustomGate)
        {
            var dir = Path.GetDirectoryName(target);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var tmp = target + ".tmp";
            File.WriteAllText(tmp, ToJson(clean));
            File.Move(tmp, target, overwrite: true);
            _cachedCustomPath = target;
            _cachedCustomWriteUtc = File.GetLastWriteTimeUtc(target);
            _cachedCustomRules = clean;
        }
        Changed?.Invoke(null, EventArgs.Empty);
        return clean;
    }

    /// <summary>Shop rules synced from <c>GET /api/shops/{group}/branding</c> (in-memory overlay).</summary>
    public static IReadOnlyList<BenignEventRule> ShopSyncedRules
    {
        get { lock (CustomGate) return _shopSyncedRules; }
    }

    public static void SetShopSyncedRules(IReadOnlyList<BenignEventRule>? rules)
    {
        var clean = rules is null ? [] : Sanitize(rules, forCustom: true);
        lock (CustomGate) _shopSyncedRules = clean;
        Changed?.Invoke(null, EventArgs.Empty);
    }

    /// <summary>Parses either a <see cref="BenignEventRuleSet"/> object or a bare JSON array of <see cref="BenignEventRule"/>.</summary>
    public static IReadOnlyList<BenignEventRule> ParseJson(string json, bool forCustom = false)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        var trimmed = json.TrimStart();
        IReadOnlyList<BenignEventRule>? raw = trimmed.StartsWith('[')
            ? JsonSerializer.Deserialize<List<BenignEventRule>>(trimmed, JsonOptions)
            : JsonSerializer.Deserialize<BenignEventRuleSet>(trimmed, JsonOptions)?.Rules;
        return Sanitize(raw, forCustom);
    }

    /// <summary>Serializes rules into the standard versioned JSON envelope.</summary>
    public static string ToJson(IReadOnlyList<BenignEventRule> rules) =>
        JsonSerializer.Serialize(new BenignEventRuleSet(1, Sanitize(rules, forCustom: true)), JsonOptions);

    /// <summary>Matches a Windows event against built-in, shop-synced, local shop-custom, and optional extra rules.</summary>
    public static string? MatchWindows(string source, int eventId, int level, string message, IReadOnlyList<BenignEventRule>? extraRules = null)
    {
        foreach (var rule in BuiltInRules)
            if (rule.MatchesWindows(source, eventId, level, message)) return rule.Reason;
        foreach (var rule in ShopSyncedRules)
            if (rule.MatchesWindows(source, eventId, level, message)) return rule.Reason;
        foreach (var rule in ReadCustomRules())
            if (rule.MatchesWindows(source, eventId, level, message)) return rule.Reason;
        if (extraRules is not null)
        {
            foreach (var rule in extraRules)
                if (rule.MatchesWindows(source, eventId, level, message)) return rule.Reason;
        }
        return null;
    }

    /// <summary>Matches a Linux journal entry against built-in, shop-synced, local shop-custom, and optional extra rules.</summary>
    public static string? MatchLinux(string source, int priority, bool kernel, string message, IReadOnlyList<BenignEventRule>? extraRules = null)
    {
        foreach (var rule in BuiltInRules)
            if (rule.MatchesLinux(source, priority, kernel, message)) return rule.Reason;
        foreach (var rule in ShopSyncedRules)
            if (rule.MatchesLinux(source, priority, kernel, message)) return rule.Reason;
        foreach (var rule in ReadCustomRules())
            if (rule.MatchesLinux(source, priority, kernel, message)) return rule.Reason;
        if (extraRules is not null)
        {
            foreach (var rule in extraRules)
                if (rule.MatchesLinux(source, priority, kernel, message)) return rule.Reason;
        }
        return null;
    }

    private static IReadOnlyList<BenignEventRule> Sanitize(IReadOnlyList<BenignEventRule>? rules, bool forCustom)
    {
        if (rules is null || rules.Count == 0) return [];
        return rules.Select(r => r.Normalized(forCustom)).Where(r => r.IsValid).ToList();
    }

    private static IReadOnlyList<BenignEventRule> LoadBuiltIn()
    {
        var asm = typeof(BenignEventCatalog).Assembly;
        using var stream = asm.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException($"Missing embedded resource '{ResourceName}' in {asm.GetName().Name}.");
        using var reader = new StreamReader(stream);
        return ParseJson(reader.ReadToEnd(), forCustom: false);
    }
}
