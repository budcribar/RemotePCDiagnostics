using System.Net;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Tests;

public class SupportDiagnosticsTests
{
    [Theory]
    [InlineData("https://example.com/resource", "example.com", true)]
    [InlineData(@"\\fileserver\shared\folder", "fileserver", false)]
    public void Endpoint_RecognizesWebAndShareTargets(string input, string host, bool web)
    {
        Assert.True(SupportDiagnostics.TryEndpoint(input, out var endpoint));
        Assert.Equal(host, endpoint.Host);
        Assert.Equal(web, endpoint.Web is not null);
    }

    [Theory]
    [InlineData("https://user:password@example.com/")]
    [InlineData("https://example.com/?token=secret")]
    [InlineData("file:///C:/Windows")]
    [InlineData(@"\\fileserver")]
    public void Endpoint_RejectsUnsupportedOrCredentialBearingTargets(string input) =>
        Assert.False(SupportDiagnostics.TryEndpoint(input, out _));

    [Fact]
    public void WebProbe_DistinguishesAuthenticationFromDenial()
    {
        Assert.Contains("Authentication required", SupportDiagnostics.DescribeHttp(HttpStatusCode.Unauthorized));
        Assert.Contains("denied this anonymous request", SupportDiagnostics.DescribeHttp(HttpStatusCode.Forbidden));
        Assert.Contains("redirected", SupportDiagnostics.DescribeHttp(HttpStatusCode.Found));
    }

    [Fact]
    public void SignIn_ReportsOnlyJoinFlagsAndQualifiedClockEvidence()
    {
        var join = SupportDiagnostics.ParseJoin("AzureAdJoined : YES\r\nDomainJoined : NO\r\nTenantId : private").ToList();
        Assert.Equal(["Joined", "Not joined"], join.Select(r => r.Result));
        Assert.Contains("not synchronized", SupportDiagnostics.DescribeClock("Leap Indicator: 3\nPhase Offset: 0.0000000s"));
        Assert.Contains("Last reported phase offset", SupportDiagnostics.DescribeClock("Leap Indicator: 0\nPhase Offset: -0.0020000s"));
        Assert.Contains("unavailable", SupportDiagnostics.DescribeClock(null));
    }

    [Fact]
    public void DockComparison_UsesInstanceIdRatherThanDisplayName()
    {
        DockDevice monitor = new("Display-1", "Display", "Monitor", "OK", null, true);
        DockDevice hub = new("Hub-1", "USB hub", "Hub", "OK", null, null);
        Assert.Equal(hub, Assert.Single(SupportDiagnostics.MissingDevices([monitor, hub], [monitor with { Id = "display-1", Name = "New name" }])));
    }

    [Fact]
    public async Task SyncWindowsClock_ForcesResyncWithW32tm()
    {
        var calls = new List<(string File, string Args)>();
        var launcher = new ScriptedLauncher((file, args) =>
        {
            calls.Add((Path.GetFileName(file), string.Join(' ', args)));
            return ScriptedLauncher.Ok("The command completed successfully.");
        });
        var diag = new SupportDiagnostics(launcher);

        var (ok, msg) = await diag.SyncWindowsClockAsync(CancellationToken.None);
        Assert.True(ok);
        Assert.Contains("synchronized", msg, StringComparison.OrdinalIgnoreCase);
        var call = Assert.Single(calls);
        Assert.Equal("w32tm.exe", call.File, StringComparer.OrdinalIgnoreCase);
        Assert.Equal("/resync /force", call.Args);
    }

    [Fact]
    public void SecurityEssentials_ClockCard_And_LinuxClockRow_OfferSyncFixWhenUnsynced()
    {
        var synced = Core.Security.WmiSecurityEssentialsSource.ParseW32tmStatus("Leap Indicator: 0(no warning)\nSource: time.windows.com\nPhase Offset: +0.0012345s");
        Assert.NotNull(synced);
        Assert.True(synced!.Synchronized);

        var unsynced = Core.Security.WmiSecurityEssentialsSource.ParseW32tmStatus("Leap Indicator: 3(not synchronized)\nSource: Local CMOS Clock");
        Assert.NotNull(unsynced);
        Assert.False(unsynced!.Synchronized);

        var winReport = Core.Security.SecurityEssentialsModule.Build(new Core.Security.SecurityFacts(true, "UEFI", "Professional", 1, new(true, "2.0", true, "MSFT", "Bound")) { ClockSync = unsynced });
        var clockCard = Assert.Single(winReport.Cards, c => c.Id == "clock");
        Assert.Equal(AreaLevel.Warning, clockCard.Level);
        Assert.Contains(clockCard.Actions!, a => a.Kind == RemediationKind.SyncSystemClock);

        // Not synced since Windows started, but right: nothing to warn about or fix. Really off: say by how much.
        var facts = new Core.Security.SecurityFacts(true, "UEFI", "Professional", 1, new(true, "2.0", true, "MSFT", "Bound"));
        var right = Assert.Single(Core.Security.SecurityEssentialsModule.Build(facts with
            { ClockSync = Core.Security.WmiSecurityEssentialsSource.WithMeasuredOffset(unsynced, 0.4, false) }).Cards, c => c.Id == "clock");
        Assert.Equal(AreaLevel.Ok, right.Level);
        Assert.Null(right.Actions);
        var off = Assert.Single(Core.Security.SecurityEssentialsModule.Build(facts with
            { ClockSync = Core.Security.WmiSecurityEssentialsSource.WithMeasuredOffset(unsynced, -300, true) }).Cards, c => c.Id == "clock");
        Assert.Equal(AreaLevel.Warning, off.Level);
        Assert.Equal("PC clock is off by 300 s", off.Headline);
        Assert.Contains(off.Actions!, a => a.Kind == RemediationKind.SyncSystemClock);

        var linuxReport = global::RemotePCDiagnostics.Composition.Linux.Checks.LinuxSecurityCheck.Build(new(global::RemotePCDiagnostics.Composition.Linux.Checks.LinuxSecurityCheck.Firewall.Ufw, true, true, true, "AppArmor", false, ClockSynchronized: false, NtpEnabled: false));
        var clockRow = Assert.Single(linuxReport.Cards[0].Rows, r => r.Key == "clock");
        Assert.Equal(AreaLevel.Warning, clockRow.Level);
        Assert.Contains(clockRow.Actions!, a => a.Kind == RemediationKind.SyncSystemClock);
    }
}
