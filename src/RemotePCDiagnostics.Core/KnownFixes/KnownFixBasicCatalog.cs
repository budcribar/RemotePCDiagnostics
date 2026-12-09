using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Core.KnownFixes;

public sealed record KnownFixBasicEventMatch(
    string? Provider = null,
    int? Id = null,
    string? Status = null);

public sealed record KnownFixBasicAlsoSeen(
    string CheckId,
    string? Status = null,
    string? Provider = null,
    int? EventId = null);

public sealed record KnownFixBasicSuggestedFix(
    string Kind,
    string? Target = null);

public sealed record KnownFixBasicMatch(
    IReadOnlyList<string>? Vendor = null,
    IReadOnlyList<string>? Model = null,
    IReadOnlyList<string>? Board = null,
    IReadOnlyList<string>? HardwareId = null,
    IReadOnlyList<int>? ProblemCode = null,
    IReadOnlyList<KnownFixBasicEventMatch>? EventId = null,
    IReadOnlyList<string>? CheckId = null,
    IReadOnlyList<string>? CardId = null,
    IReadOnlyList<string>? RowKey = null,
    IReadOnlyList<KnownFixBasicAlsoSeen>? AlsoSeen = null,
    IReadOnlyList<string>? RequiresFailedFixes = null,
    int? MinDistinctDevices = null);

public sealed record KnownFixBasicHintContent(
    string Title,
    string Text,
    string StepKind = "manual",
    bool RequiresPhysicalAccess = false,
    KnownFixBasicSuggestedFix? SuggestsFix = null,
    IReadOnlyList<string>? TryBefore = null,
    string? CustomerNote = null);

public sealed record KnownFixBasicEntry(
    string Id,
    int Version,
    KnownFixBasicMatch Match,
    KnownFixBasicHintContent Hint,
    string Confidence);

public sealed record KnownFixBasicBundle(
    int SchemaVersion,
    int BundleVersion,
    DateTimeOffset GeneratedUtc,
    IReadOnlyList<KnownFixBasicEntry> Entries,
    string Signature);

/// <summary>Read-only offline hint shown on a matching card or row in the RPCD UI.</summary>
public sealed record OfflineSuggestedStep(
    string Id,
    string Title,
    string Text,
    string StepKind,
    bool RequiresPhysicalAccess,
    string? CustomerNote);

/// <summary>
/// Loads and verifies the embedded signed <c>known-fixes.basic.json</c> bundle offline and matches curated basic-tier
/// hints against check cards and rows. Never calls the network and never auto-runs any fix.
/// </summary>
public sealed partial class KnownFixBasicCatalog
{
    public const string EmbeddedResourceName = "KnownFixes/known-fixes.basic.json";

    /// <summary>ECDSA P-256 public key for verifying signed <c>known-fixes.basic.json</c> bundles.</summary>
    public const string TrustedPublicKeyPem = """
        -----BEGIN PUBLIC KEY-----
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE33IKtJvCdThNspjIRct9FHn24xw5
        NVyIXPwANqLLS54i27A8RsKTOHDaYYkxYeBVfGEsSBYs7Sesn+rIur0y8A==
        -----END PUBLIC KEY-----
        """;

    public static readonly JsonSerializerOptions CanonicalJson = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    private static readonly Lazy<KnownFixBasicCatalog> LazyDefault = new(LoadEmbedded);

    /// <summary>Verified embedded basic catalog (empty if verification fails).</summary>
    public static KnownFixBasicCatalog Default => LazyDefault.Value;

    public IReadOnlyList<KnownFixBasicEntry> Entries { get; }
    public int BundleVersion { get; }
    public bool IsVerified { get; }

    private KnownFixBasicCatalog(IReadOnlyList<KnownFixBasicEntry> entries, int bundleVersion, bool isVerified)
    {
        Entries = entries;
        BundleVersion = bundleVersion;
        IsVerified = isVerified;
    }

    public static KnownFixBasicCatalog Empty { get; } = new([], 0, false);

    public static KnownFixBasicCatalog LoadEmbedded()
    {
        try
        {
            var asm = typeof(KnownFixBasicCatalog).Assembly;
            using var stream = asm.GetManifestResourceStream(EmbeddedResourceName);
            if (stream is null)
                return Empty;
            using var reader = new StreamReader(stream, Encoding.UTF8);
            return LoadFromJson(reader.ReadToEnd(), TrustedPublicKeyPem);
        }
        catch
        {
            return Empty;
        }
    }

    /// <summary>
    /// Parses and cryptographically verifies a <c>known-fixes.basic.json</c> payload.
    /// Returns <see cref="Empty"/> (<see cref="IsVerified"/> == false) when JSON is malformed or the signature does not verify.
    /// </summary>
    public static KnownFixBasicCatalog LoadFromJson(string json, string? publicKeyPem = null)
    {
        if (string.IsNullOrWhiteSpace(json))
            return Empty;
        try
        {
            var bundle = JsonSerializer.Deserialize<KnownFixBasicBundle>(json, CanonicalJson);
            if (bundle is null || bundle.SchemaVersion != 1 || bundle.Entries is null)
                return Empty;
            if (!VerifySignature(bundle, publicKeyPem ?? TrustedPublicKeyPem))
                return Empty;
            return new KnownFixBasicCatalog(bundle.Entries, bundle.BundleVersion, isVerified: true);
        }
        catch
        {
            return Empty;
        }
    }

    public static bool VerifySignature(KnownFixBasicBundle bundle, string publicKeyPem)
    {
        if (string.IsNullOrWhiteSpace(bundle.Signature) || string.IsNullOrWhiteSpace(publicKeyPem))
            return false;
        try
        {
            var sigBytes = Convert.FromBase64String(bundle.Signature);
            var payload = CanonicalPayload(bundle.SchemaVersion, bundle.BundleVersion, bundle.GeneratedUtc, bundle.Entries);
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem);
            return ecdsa.VerifyData(payload, sigBytes, HashAlgorithmName.SHA256);
        }
        catch
        {
            return false;
        }
    }

    public static byte[] CanonicalPayload(int schemaVersion, int bundleVersion, DateTimeOffset generatedUtc, IReadOnlyList<KnownFixBasicEntry> entries)
    {
        var payload = new
        {
            schemaVersion,
            bundleVersion,
            generatedUtc = generatedUtc.UtcDateTime.ToString("O"),
            entries,
        };
        return Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload, CanonicalJson));
    }

    /// <summary>Matches card-level basic hints (such as multi-device EventLog WUDFRd 0xC0000365).</summary>
    public IReadOnlyList<OfflineSuggestedStep> MatchCard(
        string checkId,
        AreaCard card,
        string? vendor = null,
        string? model = null,
        string? board = null,
        IReadOnlyCollection<string>? failedFixes = null,
        bool requireFailedFixes = false)
    {
        if (Entries.Count == 0 || card.Level is not (AreaLevel.Warning or AreaLevel.Error))
            return [];

        var distinctDevices = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var events = new List<(string? Provider, int? Id, string? Status, string? Device)>();
        var hwIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var problemCodes = new HashSet<int>();

        foreach (var row in card.Rows)
        {
            if (row.Level == AreaLevel.Ok)
                continue;
            var combined = CombineRowText(row);
            ExtractSignals(combined, checkId, hwIds, problemCodes, events, distinctDevices);
        }

        var results = new List<OfflineSuggestedStep>();
        foreach (var entry in Entries)
        {
            // Card-level hints are multi-row / card-wide clues (like minDistinctDevices or event rules without hardwareId).
            if (entry.Match.MinDistinctDevices is null && entry.Match.HardwareId is { Count: > 0 })
                continue;
            if (MatchesEntry(entry, checkId, card.Id, null, hwIds, problemCodes, events, distinctDevices.Count, vendor, model, board, failedFixes, requireFailedFixes))
                results.Add(ToStep(entry));
        }
        return results;
    }

    /// <summary>Matches row-level basic hints (such as HP Synaptics FS7605 Code 43 BIOS reset).</summary>
    public IReadOnlyList<OfflineSuggestedStep> MatchRow(
        string checkId,
        AreaCard card,
        AreaRow row,
        string? vendor = null,
        string? model = null,
        string? board = null,
        IReadOnlyCollection<string>? failedFixes = null,
        bool requireFailedFixes = false)
    {
        if (Entries.Count == 0 || row.Level is not (AreaLevel.Warning or AreaLevel.Error))
            return [];

        var distinctDevices = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var events = new List<(string? Provider, int? Id, string? Status, string? Device)>();
        var hwIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var problemCodes = new HashSet<int>();

        ExtractSignals(CombineRowText(row), checkId, hwIds, problemCodes, events, distinctDevices);

        var results = new List<OfflineSuggestedStep>();
        foreach (var entry in Entries)
        {
            if (entry.Match.MinDistinctDevices is > 1)
                continue;
            if (MatchesEntry(entry, checkId, card.Id, row.Key, hwIds, problemCodes, events, distinctDevices.Count, vendor, model, board, failedFixes, requireFailedFixes))
                results.Add(ToStep(entry));
        }
        return results;
    }

    private static string CombineRowText(AreaRow row)
    {
        var sb = new StringBuilder();
        if (!string.IsNullOrWhiteSpace(row.Key)) sb.Append(row.Key).Append(' ');
        foreach (var v in row.Values)
            if (!string.IsNullOrWhiteSpace(v)) sb.Append(v).Append(' ');
        if (!string.IsNullOrWhiteSpace(row.Detail)) sb.Append(row.Detail).Append(' ');
        if (row.Actions is not null)
        {
            foreach (var a in row.Actions)
            {
                if (!string.IsNullOrWhiteSpace(a.Target)) sb.Append(a.Target).Append(' ');
                if (!string.IsNullOrWhiteSpace(a.TargetLabel)) sb.Append(a.TargetLabel).Append(' ');
            }
        }
        return sb.ToString();
    }

    private static void ExtractSignals(
        string text,
        string checkId,
        HashSet<string> hwIds,
        HashSet<int> problemCodes,
        List<(string? Provider, int? Id, string? Status, string? Device)> events,
        HashSet<string> distinctDevices)
    {
        string? firstRawDevice = null;
        foreach (Match m in HardwareIdPattern().Matches(text))
        {
            var raw = m.Value.TrimEnd('.', ',', ';', ')', ']', '"', '\'');
            firstRawDevice ??= raw;
            if (StripHardwareInstance(raw) is { } stripped)
                hwIds.Add(stripped);
            distinctDevices.Add(raw);
        }
        foreach (Match m in ProblemCodePattern().Matches(text))
            if (int.TryParse(m.Groups[1].Value, out var code) && code is > 0 and <= 60)
                problemCodes.Add(code);

        if (string.Equals(checkId, "EventLog", StringComparison.OrdinalIgnoreCase))
        {
            string? provider = text.Contains("WUDFRd", StringComparison.OrdinalIgnoreCase) ? "Microsoft-Windows-WUDFRd" : null;
            var hexMatch = HexErrorPattern().Match(text);
            var status = hexMatch.Success ? hexMatch.Value : null;
            var evIdMatch = EventIdPattern().Match(text);
            int? evId = evIdMatch.Success && int.TryParse(evIdMatch.Groups[1].Value, out var parsed) ? parsed : null;
            if (provider is not null || status is not null || evId is not null)
                events.Add((provider, evId, status, firstRawDevice));
        }
    }

    private static bool MatchesEntry(
        KnownFixBasicEntry entry,
        string checkId,
        string cardId,
        string? rowKey,
        HashSet<string> hwIds,
        HashSet<int> problemCodes,
        List<(string? Provider, int? Id, string? Status, string? Device)> events,
        int distinctDeviceCount,
        string? vendor,
        string? model,
        string? board,
        IReadOnlyCollection<string>? failedFixes,
        bool requireFailedFixes)
    {
        var m = entry.Match;
        if (m.CheckId is { Count: > 0 } && !m.CheckId.Any(c => string.Equals(c, checkId, StringComparison.OrdinalIgnoreCase)))
            return false;
        if (m.Vendor is { Count: > 0 })
        {
            if (string.IsNullOrWhiteSpace(vendor) || !m.Vendor.Any(v => MatchesVendor(v, vendor)))
                return false;
        }
        if (m.Model is { Count: > 0 })
        {
            if (string.IsNullOrWhiteSpace(model) || !m.Model.Any(p => MatchesGlob(p, model)))
                return false;
        }
        if (m.Board is { Count: > 0 })
        {
            if (string.IsNullOrWhiteSpace(board) || !m.Board.Any(p => MatchesGlob(p, board)))
                return false;
        }
        if (m.HardwareId is { Count: > 0 })
        {
            if (hwIds.Count == 0 || !m.HardwareId.Any(pat =>
                {
                    var norm = StripHardwareInstance(pat);
                    return norm is not null && hwIds.Any(q => q.StartsWith(norm, StringComparison.OrdinalIgnoreCase));
                }))
                return false;
        }
        if (m.ProblemCode is { Count: > 0 })
        {
            if (problemCodes.Count == 0 || !m.ProblemCode.Any(problemCodes.Contains))
                return false;
        }
        if (m.EventId is { Count: > 0 })
        {
            var evMatched = m.EventId.Any(expected => events.Any(obs =>
                (string.IsNullOrWhiteSpace(expected.Provider) || (obs.Provider is not null && obs.Provider.Contains(expected.Provider, StringComparison.OrdinalIgnoreCase)))
                && (expected.Id is null || obs.Id == expected.Id)
                && (string.IsNullOrWhiteSpace(expected.Status) || string.Equals(obs.Status, expected.Status, StringComparison.OrdinalIgnoreCase))));
            if (!evMatched)
                return false;
        }
        if (m.CardId is { Count: > 0 } && !m.CardId.Any(c => string.Equals(c, cardId, StringComparison.OrdinalIgnoreCase)))
            return false;
        if (m.RowKey is { Count: > 0 } && (string.IsNullOrWhiteSpace(rowKey) || !m.RowKey.Any(r => rowKey.Contains(r, StringComparison.OrdinalIgnoreCase))))
            return false;
        if (m.MinDistinctDevices is > 0 and var minDev)
        {
            var matchedDevices = events
                .Where(obs => !string.IsNullOrWhiteSpace(obs.Device)
                    && (m.EventId is not { Count: > 0 } || m.EventId.Any(exp =>
                        (string.IsNullOrWhiteSpace(exp.Provider) || (obs.Provider is not null && obs.Provider.Contains(exp.Provider, StringComparison.OrdinalIgnoreCase)))
                        && (string.IsNullOrWhiteSpace(exp.Status) || string.Equals(obs.Status, exp.Status, StringComparison.OrdinalIgnoreCase)))))
                .Select(obs => obs.Device!)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count();
            if (Math.Max(matchedDevices, distinctDeviceCount) < minDev)
                return false;
        }
        if (requireFailedFixes && m.RequiresFailedFixes is { Count: > 0 })
        {
            if (failedFixes is null || failedFixes.Count == 0
                || !m.RequiresFailedFixes.Any(req => failedFixes.Any(f => string.Equals(f, req, StringComparison.OrdinalIgnoreCase))))
                return false;
        }
        return true;
    }

    public static string? StripHardwareInstance(string? hardwareId)
    {
        if (string.IsNullOrWhiteSpace(hardwareId))
            return null;
        var parts = hardwareId.Trim().Split('\\', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 3 ? $"{parts[0]}\\{parts[1]}" : hardwareId.Trim();
    }

    private static bool MatchesVendor(string pattern, string candidate)
    {
        var p = NormalizeVendor(pattern);
        var c = NormalizeVendor(candidate);
        return string.Equals(p, c, StringComparison.OrdinalIgnoreCase)
            || MatchesGlob(pattern, candidate)
            || c.StartsWith(p + " ", StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizeVendor(string vendor)
    {
        var trimmed = vendor.Trim();
        if (trimmed.StartsWith("Hewlett-Packard", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("HP Inc", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("HP", StringComparison.OrdinalIgnoreCase))
            return "HP";
        if (trimmed.StartsWith("Dell", StringComparison.OrdinalIgnoreCase))
            return "Dell";
        if (trimmed.StartsWith("Lenovo", StringComparison.OrdinalIgnoreCase))
            return "Lenovo";
        return trimmed;
    }

    private static bool MatchesGlob(string pattern, string value)
    {
        if (string.IsNullOrWhiteSpace(pattern) || string.IsNullOrWhiteSpace(value))
            return false;
        var regex = "^" + Regex.Escape(pattern.Trim()).Replace(@"\*", ".*").Replace(@"\?", ".") + "$";
        return Regex.IsMatch(value.Trim(), regex, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    private static OfflineSuggestedStep ToStep(KnownFixBasicEntry entry) => new(
        entry.Id, entry.Hint.Title, entry.Hint.Text, entry.Hint.StepKind, entry.Hint.RequiresPhysicalAccess, entry.Hint.CustomerNote);

    [GeneratedRegex(@"\b(?:USB|PCI|HID|ACPI|BTHENUM|BTH|SWD|HDAUDIO|SCSI|IDE|DISPLAY|STORAGE|ROOT|UMB|INTELAUDIO|NVME|PCIEXPRESS|SD|USBSTOR|WPD)\\[^\s,;)\""'|]+", RegexOptions.IgnoreCase)]
    private static partial Regex HardwareIdPattern();

    [GeneratedRegex(@"\b(?:Problem\s*(?:Code)?\s*[:=#]?\s*|Code\s+)(\d{1,2})\b", RegexOptions.IgnoreCase)]
    private static partial Regex ProblemCodePattern();

    [GeneratedRegex(@"\b0x[0-9A-Fa-f]{8}\b")]
    private static partial Regex HexErrorPattern();

    [GeneratedRegex(@"\bEvent\s*(?:ID)?\s*[:=#]?\s*(\d{1,5})\b", RegexOptions.IgnoreCase)]
    private static partial Regex EventIdPattern();
}
