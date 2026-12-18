using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace RemotePCDiagnostics.Core.Plans;

/// <summary>What happened when the app asked the Portal for the license it bought.</summary>
public enum PlanPurchaseState
{
    /// <summary>No purchase was started on this PC.</summary>
    None,
    /// <summary>Started, but Stripe hasn't told the Portal it's paid (or checkout was left).</summary>
    Pending,
    /// <summary>The license arrived, checked out for this PC and is saved: the plan is unlocked.</summary>
    Installed,
    /// <summary>The Portal couldn't be reached or answered with something unusable. Try again later.</summary>
    Failed,
}

/// <summary>
/// Buying the $9 plan for this PC, with no Portal account:
/// <list type="number">
/// <item><see cref="BuyUrl"/> makes a random claim code (kept in a file next to the license) and returns the Portal's
/// <c>/buy/home?machine=&lt;MachineGuid&gt;&amp;claim=&lt;code&gt;</c> link, which starts a one-time Stripe Checkout.</item>
/// <item>After payment, <see cref="TryClaimAsync"/> fetches the signed license with the code, checks it is for this PC and saves it
/// where <see cref="PlanEntitlements"/> reads it. The code is then forgotten.</item>
/// </list>
/// The license is signed by the Portal and locked to this PC, so the claim code is the only thing to keep secret, and only until then.
/// </summary>
public sealed class PlanPurchase
{
    private readonly string _folder;
    private readonly IPlanLicenseStore _licenses;
    private readonly Func<string> _machineId;
    private readonly HttpClient _http;
    private readonly string? _publicKeyPem;
    private readonly Func<DateTimeOffset> _clock;

    public PlanPurchase(string folder, IPlanLicenseStore licenses, Func<string> machineId, HttpClient? http = null,
        string? publicKeyPem = PlanLicenses.TrustedPublicKeyPem, Func<DateTimeOffset>? clock = null)
    {
        _folder = folder;
        _licenses = licenses;
        _machineId = machineId;
        _http = http ?? new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        _publicKeyPem = publicKeyPem;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>The usual place: next to the license, in the app's local data folder.</summary>
    public static PlanPurchase Default(IPlanLicenseStore licenses, Func<string> machineId) => new(
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "RemotePCDiagnostics"),
        licenses, machineId);

    private string ClaimPath => Path.Combine(_folder, "plan-claim.txt");

    /// <summary>
    /// True when this app can verify a license it buys (a key is built in) and this PC has a Windows MachineGuid to lock it to.
    /// Without both, offering to sell the plan would take money for nothing.
    /// </summary>
    public bool CanBuy => !string.IsNullOrWhiteSpace(_publicKeyPem) && Guid.TryParse(SafeMachineId(), out _);

    /// <summary>True when a purchase was started here and its license hasn't arrived yet.</summary>
    public bool HasPendingClaim => ReadClaim() is not null;

    /// <summary>The Portal link that starts checkout for this PC, keeping (or making) the claim code it carries.</summary>
    public string BuyUrl(string portalOrigin)
    {
        var claim = ReadClaim() ?? WriteNewClaim();
        return portalOrigin.TrimEnd('/') + "/buy/" + PlanTiers.Id(PlanTier.Home)
            + "?machine=" + Uri.EscapeDataString(SafeMachineId())
            + "&claim=" + Uri.EscapeDataString(claim);
    }

    /// <summary>
    /// The Portal's download of the $9 plan's Agent for this PC (<c>/buy/home/agent?machine=&lt;MachineGuid&gt;&amp;arch=x64|arm64</c>).
    /// The Store app can't install the Agent itself; the person runs the installer, and the Agent fetches this PC's license.
    /// </summary>
    public string AgentDownloadUrl(string portalOrigin) =>
        portalOrigin.TrimEnd('/') + "/buy/" + PlanTiers.Id(PlanTier.Home) + "/agent"
        + "?machine=" + Uri.EscapeDataString(SafeMachineId())
        + "&arch=" + (System.Runtime.InteropServices.RuntimeInformation.OSArchitecture == System.Runtime.InteropServices.Architecture.Arm64 ? "arm64" : "x64");

    /// <summary>Asks the Portal once for the license bought with this PC's claim code, and saves it when it's there.</summary>
    public async Task<PlanPurchaseState> TryClaimAsync(string portalOrigin, CancellationToken cancellationToken = default)
    {
        var claim = ReadClaim();
        if (claim is null) return PlanPurchaseState.None;
        try
        {
            using var response = await _http.GetAsync(
                portalOrigin.TrimEnd('/') + "/api/plan-licenses/claim?code=" + Uri.EscapeDataString(claim), cancellationToken).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.NotFound) return PlanPurchaseState.Pending;
            if (!response.IsSuccessStatusCode) return PlanPurchaseState.Failed;
            var json = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            // Only a license that unlocks this PC is kept; anything else leaves the claim in place to try again.
            if (!PlanLicenses.Check(json, SafeMachineId(), _clock(), _publicKeyPem).IsValid) return PlanPurchaseState.Failed;
            _licenses.Write(json);
            TryDelete(ClaimPath);
            return PlanPurchaseState.Installed;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or UnauthorizedAccessException)
        {
            if (cancellationToken.IsCancellationRequested) throw;
            return PlanPurchaseState.Failed;
        }
    }

    private string? ReadClaim()
    {
        try
        {
            if (!File.Exists(ClaimPath)) return null;
            var text = File.ReadAllText(ClaimPath, Encoding.UTF8).Trim();
            return text.Length == 43 ? text : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private string WriteNewClaim()
    {
        var claim = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        Directory.CreateDirectory(_folder);
        File.WriteAllText(ClaimPath, claim, Encoding.UTF8);
        return claim;
    }

    private string SafeMachineId()
    {
        try { return _machineId() ?? ""; }
        catch { return ""; }
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
