using System.Net;
using RemotePCDiagnostics.Core.Plans;
using Xunit;

namespace RemotePCDiagnostics.Tests;

/// <summary>Buying the $9 plan from the app: the Portal checkout link, then claiming and saving the signed license.</summary>
public sealed class PlanPurchaseTests : IDisposable
{
    private const string ThisPc = "6f1c2b7e-1d2a-4c3b-9e8f-0a1b2c3d4e5f";
    private const string Portal = "https://portal.example";

    /// <summary>A license exactly as the Portal (RemoteWebViewAdmin ShopPlanLicenses.Sign) issues it, with its test key.</summary>
    private const string PortalSignedLicense = @"{""schemaVersion"":1,""licenseId"":""lic_fixture"",""plan"":""home"",""machineId"":""6f1c2b7e-1d2a-4c3b-9e8f-0a1b2c3d4e5f"",""issuedUtc"":""2026-12-18T04:00:00+00:00"",""signature"":""zD7BfM7dZwCDz4RePUseQ2g06/7beI36fhgj9osOrB8X6/iUWKbCUZKPygemyDbzzDvkPYaCmiLtHB6vZaOA/Q==""}";

    private const string PortalPublicKey = """
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEmVWigi2QHOAuZ8YYFGSjXOyKJliw
ZiShPS/UE6X5wP+KFLn8rj/dratkOcNFogbSzq0zjlWqQBMzjUMhLHGOaw==
-----END PUBLIC KEY-----
""";

    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("rpcd-plan-purchase-");
    private static readonly DateTimeOffset Now = new(2026, 12, 18, 5, 0, 0, TimeSpan.Zero);

    public void Dispose()
    {
        try { _dir.Delete(true); } catch { }
    }

    private sealed class Answer(HttpStatusCode status, string body) : HttpMessageHandler
    {
        public List<string> Urls { get; } = [];
        public HttpStatusCode Status { get; set; } = status;
        public string Body { get; set; } = body;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Urls.Add(request.RequestUri!.ToString());
            return Task.FromResult(new HttpResponseMessage(Status) { Content = new StringContent(Body) });
        }
    }

    private (PlanPurchase Purchase, PlanLicenseFile File, Answer Portal) Make(string? key = PortalPublicKey, string machine = ThisPc)
    {
        var file = new PlanLicenseFile(Path.Combine(_dir.FullName, "plan-license.json"));
        var answer = new Answer(HttpStatusCode.NotFound, "{\"status\":\"pending\"}");
        return (new PlanPurchase(_dir.FullName, file, () => machine, new HttpClient(answer), key, () => Now), file, answer);
    }

    [Fact]
    public void The_portal_signed_license_unlocks_the_9_dollar_plan_on_its_own_PC_only()
    {
        var check = PlanLicenses.Check(PortalSignedLicense, ThisPc, Now, PortalPublicKey);
        Assert.Equal((PlanLicenseStatus.Valid, PlanTier.Home), (check.Status, check.Tier));
        Assert.Equal(PlanLicenseStatus.OtherPc, PlanLicenses.Check(PortalSignedLicense, "00000000-0000-0000-0000-000000000001", Now, PortalPublicKey).Status);
    }

    [Fact]
    public void The_built_in_portal_key_is_a_P256_public_key_and_lets_the_Store_app_buy()
    {
        using var key = System.Security.Cryptography.ECDsa.Create();
        key.ImportFromPem(PlanLicenses.TrustedPublicKeyPem);
        Assert.Equal(256, key.KeySize);
        // The test license was signed with another key, so the real key refuses it.
        Assert.Equal(PlanLicenseStatus.BadSignature, PlanLicenses.Check(PortalSignedLicense, ThisPc, Now).Status);
        var file = new PlanLicenseFile(Path.Combine(_dir.FullName, "plan-license.json"));
        Assert.True(new PlanPurchase(_dir.FullName, file, () => ThisPc).CanBuy);
    }

    [Fact]
    public void Buy_link_names_this_PC_and_keeps_one_claim_code_until_it_is_used()
    {
        var (purchase, _, _) = Make();
        Assert.True(purchase.CanBuy);
        Assert.False(purchase.HasPendingClaim);
        var url = purchase.BuyUrl(Portal + "/");
        Assert.StartsWith(Portal + "/buy/home?machine=" + ThisPc + "&claim=", url);
        Assert.Equal(43, url[(url.IndexOf("claim=", StringComparison.Ordinal) + 6)..].Length);
        Assert.Equal(url, purchase.BuyUrl(Portal));
        Assert.True(purchase.HasPendingClaim);

        Assert.False(Make(key: "").Purchase.CanBuy);
        Assert.False(Make(machine: "name-budslaptop").Purchase.CanBuy);
    }

    [Fact]
    public async Task The_license_is_saved_once_paid_and_the_claim_code_is_forgotten()
    {
        var (purchase, file, portal) = Make();
        Assert.Equal(PlanPurchaseState.None, await purchase.TryClaimAsync(Portal));
        Assert.Empty(portal.Urls);

        var url = purchase.BuyUrl(Portal);
        var claim = url[(url.IndexOf("claim=", StringComparison.Ordinal) + 6)..];
        Assert.Equal(PlanPurchaseState.Pending, await purchase.TryClaimAsync(Portal));
        Assert.Equal(Portal + "/api/plan-licenses/claim?code=" + claim, portal.Urls.Single());
        Assert.Null(file.Read());

        // A Portal error leaves everything as it was.
        portal.Status = HttpStatusCode.ServiceUnavailable;
        Assert.Equal(PlanPurchaseState.Failed, await purchase.TryClaimAsync(Portal));

        portal.Status = HttpStatusCode.OK;
        portal.Body = PortalSignedLicense;
        Assert.Equal(PlanPurchaseState.Installed, await purchase.TryClaimAsync(Portal));
        Assert.Equal(PortalSignedLicense, file.Read());
        Assert.False(purchase.HasPendingClaim);

        var plans = new PlanEntitlements(() => true, () => false, file, () => ThisPc, () => Now, PortalPublicKey);
        Assert.Equal(PlanTier.Home, plans.Tier);
    }

    [Fact]
    public async Task A_license_that_does_not_unlock_this_PC_is_not_saved()
    {
        var (purchase, file, portal) = Make(machine: "11111111-2222-3333-4444-555555555555");
        purchase.BuyUrl(Portal);
        portal.Status = HttpStatusCode.OK;
        portal.Body = PortalSignedLicense;
        Assert.Equal(PlanPurchaseState.Failed, await purchase.TryClaimAsync(Portal));
        Assert.Null(file.Read());
        Assert.True(purchase.HasPendingClaim);
    }
}
