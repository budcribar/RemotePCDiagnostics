using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using RemotePCDiagnostics.Core.Plans;
using Xunit;

namespace RemotePCDiagnostics.Tests;

/// <summary>The $9 plan's Agent works only once it holds this PC's license, saved or fetched from the Portal.</summary>
public sealed class HomeAgentLicenseTests : IDisposable
{
    private const string ThisPc = "6f1c2b7e-1d2a-4c3b-9e8f-0a1b2c3d4e5f";
    private const string Portal = "https://portal.example";
    private static readonly DateTimeOffset Now = new(2026, 12, 18, 5, 0, 0, TimeSpan.Zero);

    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("rpcd-home-agent-");
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public void Dispose()
    {
        _key.Dispose();
        try { _dir.Delete(true); } catch { }
    }

    private string PublicKey => _key.ExportSubjectPublicKeyInfoPem();

    private string Signed(string plan = "home", string machine = ThisPc, DateTimeOffset? expires = null)
    {
        var unsigned = new PlanLicense(1, "lic_" + plan, plan, machine, Now.AddHours(-1), expires, "");
        var signature = Convert.ToBase64String(_key.SignData(PlanLicenses.CanonicalPayload(unsigned), HashAlgorithmName.SHA256));
        return JsonSerializer.Serialize(unsigned with { Signature = signature }, PlanLicenses.CanonicalJson);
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

    private string LicensePath => Path.Combine(_dir.FullName, "state", HomeAgentLicense.FileName);

    private HomeAgentLicense Make(Answer answer, string machine = ThisPc) =>
        new(LicensePath, Portal + "/", () => machine, new HttpClient(answer), PublicKey, () => Now);

    [Fact]
    public async Task Fetches_this_PCs_license_from_the_portal_and_saves_it()
    {
        var answer = new Answer(HttpStatusCode.OK, Signed());
        var license = Make(answer);
        Assert.Equal(PlanLicenseStatus.Missing, license.CheckSaved().Status);

        var fetched = await license.TryFetchAsync();

        Assert.True(fetched.IsValid);
        Assert.Equal([Portal + "/api/plan-licenses/machine?machine=" + ThisPc], answer.Urls);
        Assert.True(File.Exists(LicensePath));
        Assert.True(license.CheckSaved().IsValid);
        Assert.False(File.Exists(LicensePath + ".tmp"));
    }

    [Fact]
    public async Task Nothing_bought_for_this_PC_leaves_the_agent_off()
    {
        var license = Make(new Answer(HttpStatusCode.NotFound, "{\"status\":\"none\"}"));
        Assert.Equal(PlanLicenseStatus.Missing, (await license.TryFetchAsync()).Status);
        Assert.False(File.Exists(LicensePath));
    }

    [Fact]
    public async Task Another_PCs_license_a_forged_one_or_a_shop_plan_is_not_kept()
    {
        var otherPc = Make(new Answer(HttpStatusCode.OK, Signed(machine: "00000000-0000-0000-0000-000000000001")));
        Assert.Equal(PlanLicenseStatus.OtherPc, (await otherPc.TryFetchAsync()).Status);

        using var forger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var unsigned = new PlanLicense(1, "lic_x", "home", ThisPc, Now, null, "");
        var forged = JsonSerializer.Serialize(unsigned with
        {
            Signature = Convert.ToBase64String(forger.SignData(PlanLicenses.CanonicalPayload(unsigned), HashAlgorithmName.SHA256)),
        }, PlanLicenses.CanonicalJson);
        Assert.Equal(PlanLicenseStatus.BadSignature, (await Make(new Answer(HttpStatusCode.OK, forged)).TryFetchAsync()).Status);

        // A shop plan's license is for a shop's Agent, which has its own key: it doesn't turn on a keyless Agent.
        var bench = Make(new Answer(HttpStatusCode.OK, Signed(plan: "bench", expires: Now.AddDays(20))));
        Assert.Equal(PlanLicenseStatus.UnknownPlan, (await bench.TryFetchAsync()).Status);
        Assert.False(File.Exists(LicensePath));
    }

    [Fact]
    public async Task Wait_uses_the_saved_license_without_asking_and_keeps_asking_until_one_comes()
    {
        var answer = new Answer(HttpStatusCode.NotFound, "");
        var license = Make(answer);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var log = new List<string>();

        var waiting = license.WaitAsync(log.Add, cts.Token, TimeSpan.FromMilliseconds(20), TimeSpan.FromMilliseconds(40));
        while (answer.Urls.Count < 2) await Task.Delay(10, cts.Token);
        Assert.False(waiting.IsCompleted);
        answer.Status = HttpStatusCode.OK;
        answer.Body = Signed();
        Assert.True(await waiting);
        Assert.Contains(log, l => l.Contains("stays off", StringComparison.Ordinal));

        var asked = answer.Urls.Count;
        Assert.True(await Make(answer).WaitAsync(null, cts.Token));
        Assert.Equal(asked, answer.Urls.Count);
    }

    [Fact]
    public async Task Wait_returns_false_when_the_agent_stops()
    {
        using var cts = new CancellationTokenSource();
        var waiting = Make(new Answer(HttpStatusCode.ServiceUnavailable, "")).WaitAsync(null, cts.Token, TimeSpan.FromSeconds(30));
        await Task.Delay(50);
        cts.Cancel();
        Assert.False(await waiting);
    }

    [Fact]
    public void Agent_download_link_names_this_PC_and_its_processor()
    {
        var file = new PlanLicenseFile(Path.Combine(_dir.FullName, "plan-license.json"));
        var url = new PlanPurchase(_dir.FullName, file, () => ThisPc).AgentDownloadUrl(Portal + "/");
        Assert.StartsWith(Portal + "/buy/home/agent?machine=" + ThisPc + "&arch=", url);
        Assert.True(url.EndsWith("arch=x64", StringComparison.Ordinal) || url.EndsWith("arch=arm64", StringComparison.Ordinal));
    }
}
