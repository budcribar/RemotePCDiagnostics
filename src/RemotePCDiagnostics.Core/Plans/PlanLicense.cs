using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RemotePCDiagnostics.Core.Plans;

/// <summary>
/// A plan bought for this PC, as the Portal issues it: which plan, the PC it is locked to (Windows' MachineGuid, see
/// <see cref="Benchmarks.MachineIdentity"/>), and when it ends. The $9 plan is paid once, so its license has no end date and only
/// works on the one PC named in it. The Portal signs the license (ECDSA P-256 over the canonical JSON of every field but the
/// signature, like the known-fixes catalog), so editing the file on the PC unlocks nothing.
/// </summary>
public sealed record PlanLicense(
    int SchemaVersion,
    string LicenseId,
    string Plan,
    string MachineId,
    DateTimeOffset IssuedUtc,
    DateTimeOffset? ExpiresUtc,
    string Signature);

/// <summary>Why a license does or doesn't unlock a plan on this PC.</summary>
public enum PlanLicenseStatus
{
    Valid,
    Missing,
    Unreadable,
    BadSignature,
    UnknownPlan,
    OtherPc,
    Expired,
    /// <summary>A one-time plan's license with an end date, or a monthly plan's without one.</summary>
    WrongBilling,
}

public sealed record PlanLicenseCheck(PlanLicenseStatus Status, PlanTier? Tier, PlanLicense? License)
{
    public bool IsValid => Status == PlanLicenseStatus.Valid;
}

public static class PlanLicenses
{
    public const int CurrentSchemaVersion = 1;

    /// <summary>
    /// The Portal's public key for plan licenses (ECDSA P-256). The private half is the Portal's
    /// <c>ShopIdentity:PlanLicenses:SigningKeyPem</c> on Railway; the Portal serves this same key at <c>/api/plan-licenses/public-key</c>.
    /// Replacing the Portal's key means shipping its new public key here, and every license issued before stops verifying.
    /// </summary>
    public const string TrustedPublicKeyPem = """
        -----BEGIN PUBLIC KEY-----
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEU1vTipGa+ePZ1HWYnf4mM+Elw92j
        ZsvSHDCNyG4XtGOQ5wLV7w1Z70o0grC0/FZespYgzIWlzJX2Xvk54k7p+w==
        -----END PUBLIC KEY-----
        """;

    public static readonly JsonSerializerOptions CanonicalJson = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    /// <summary>The bytes the Portal signs: every field but the signature, in a fixed order.</summary>
    public static byte[] CanonicalPayload(PlanLicense license) => JsonSerializer.SerializeToUtf8Bytes(new
    {
        schemaVersion = license.SchemaVersion,
        licenseId = license.LicenseId,
        plan = license.Plan,
        machineId = license.MachineId,
        issuedUtc = license.IssuedUtc.ToUniversalTime(),
        expiresUtc = license.ExpiresUtc?.ToUniversalTime(),
    }, CanonicalJson);

    public static bool VerifySignature(PlanLicense license, string? publicKeyPem)
    {
        if (string.IsNullOrWhiteSpace(license.Signature) || string.IsNullOrWhiteSpace(publicKeyPem)) return false;
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem);
            return ecdsa.VerifyData(CanonicalPayload(license), Convert.FromBase64String(license.Signature), HashAlgorithmName.SHA256);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            return false;
        }
    }

    /// <summary>
    /// Checks <paramref name="json"/> (a license file's text) for this PC (<paramref name="machineId"/>) at <paramref name="now"/>.
    /// Only a <see cref="PlanLicenseStatus.Valid"/> answer unlocks its plan.
    /// </summary>
    public static PlanLicenseCheck Check(string? json, string machineId, DateTimeOffset now, string? publicKeyPem = TrustedPublicKeyPem)
    {
        if (string.IsNullOrWhiteSpace(json)) return new(PlanLicenseStatus.Missing, null, null);
        PlanLicense? license;
        try { license = JsonSerializer.Deserialize<PlanLicense>(json, CanonicalJson); }
        catch (JsonException) { return new(PlanLicenseStatus.Unreadable, null, null); }
        if (license is null || license.SchemaVersion != CurrentSchemaVersion || string.IsNullOrWhiteSpace(license.MachineId))
            return new(PlanLicenseStatus.Unreadable, null, license);
        if (!VerifySignature(license, publicKeyPem)) return new(PlanLicenseStatus.BadSignature, null, license);
        if (PlanTiers.Parse(license.Plan) is not { } tier || tier == PlanTier.Free) return new(PlanLicenseStatus.UnknownPlan, null, license);
        if (!string.Equals(license.MachineId.Trim(), machineId.Trim(), StringComparison.OrdinalIgnoreCase))
            return new(PlanLicenseStatus.OtherPc, tier, license);
        var oneTime = PlanTiers.Billing(tier) == PlanBilling.OneTimeOnePc;
        if (oneTime != (license.ExpiresUtc is null)) return new(PlanLicenseStatus.WrongBilling, tier, license);
        if (license.ExpiresUtc is { } end && end <= now) return new(PlanLicenseStatus.Expired, tier, license);
        return new(PlanLicenseStatus.Valid, tier, license);
    }
}

/// <summary>Where the app keeps the license the Portal issued for this PC.</summary>
public interface IPlanLicenseStore
{
    /// <summary>The license file's text, or null when there is none.</summary>
    string? Read();

    /// <summary>Saves a license the Portal issued for this PC (<see cref="PlanPurchase"/>), replacing any earlier one.</summary>
    void Write(string json);
}

/// <summary>The license in a file under the app's local data folder (the Store app's own folder when packaged).</summary>
public sealed class PlanLicenseFile(string path) : IPlanLicenseStore
{
    public string Path { get; } = path;

    public static PlanLicenseFile Default() => new(System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "RemotePCDiagnostics", "plan-license.json"));

    public string? Read()
    {
        try { return File.Exists(Path) ? File.ReadAllText(Path, Encoding.UTF8) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    public void Write(string json)
    {
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path)!);
        // Write then move, so a crash never leaves half a license.
        var temp = Path + ".tmp";
        File.WriteAllText(temp, json, Encoding.UTF8);
        File.Move(temp, Path, overwrite: true);
    }
}
