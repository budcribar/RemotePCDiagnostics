using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

public sealed class StorePackageIdentityTests
{
    [Theory]
    // Well-known publisher IDs Windows itself uses.
    [InlineData("CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US", "8wekyb3d8bbwe")]
    [InlineData("CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US", "cw5n1h2txyewy")]
    public void PublisherId_MatchesWindows(string publisher, string expected) =>
        Assert.Equal(expected, StorePackageIdentity.PublisherId(publisher));

    [Fact]
    public void ParseFullName_ReadsAnInstallFolder()
    {
        var parsed = StorePackageIdentity.ParseFullName("BudCribar.RemotePCDiagnostics_1.4.6.0_x64__8wekyb3d8bbwe");
        Assert.NotNull(parsed);
        Assert.Equal("BudCribar.RemotePCDiagnostics", parsed!.Name);
        Assert.Equal(new Version(1, 4, 6, 0), parsed.Version);
        Assert.Equal("BudCribar.RemotePCDiagnostics_8wekyb3d8bbwe", parsed.FamilyName);
    }

    [Theory]
    [InlineData("")]
    [InlineData("BudCribar.RemotePCDiagnostics_8wekyb3d8bbwe")]
    [InlineData("BudCribar.RemotePCDiagnostics_notaversion_x64__8wekyb3d8bbwe")]
    [InlineData("BudCribar.RemotePCDiagnostics_1.0.0.0_x64__short")]
    public void ParseFullName_RejectsOtherNames(string name) =>
        Assert.Null(StorePackageIdentity.ParseFullName(name));

    private const string Root = @"C:\Program Files\WindowsApps";
    private const string Family = "BudCribar.RemotePCDiagnostics_8wekyb3d8bbwe";

    [Fact]
    public void IsStoreHostPath_AcceptsTheHostInAnyVersionFolder()
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.True(StorePackageIdentity.IsStoreHostPath(
            @"C:\Program Files\WindowsApps\BudCribar.RemotePCDiagnostics_1.4.6.0_x64__8wekyb3d8bbwe\RemotePCDiagnostics.Host.exe", Root, Family));
        Assert.True(StorePackageIdentity.IsStoreHostPath(
            @"c:\program files\windowsapps\BudCribar.RemotePCDiagnostics_1.5.0.0_arm64__8wekyb3d8bbwe\RemotePCDiagnostics.Host.exe", Root + @"\", Family));
    }

    [Theory]
    // Another publisher's package of the same name.
    [InlineData(@"C:\Program Files\WindowsApps\BudCribar.RemotePCDiagnostics_1.4.6.0_x64__aaaaaaaaaaaaa\RemotePCDiagnostics.Host.exe")]
    // Another exe in the right package.
    [InlineData(@"C:\Program Files\WindowsApps\BudCribar.RemotePCDiagnostics_1.4.6.0_x64__8wekyb3d8bbwe\osqueryi.exe")]
    // A copy outside WindowsApps, or one level too deep.
    [InlineData(@"C:\Users\Public\BudCribar.RemotePCDiagnostics_1.4.6.0_x64__8wekyb3d8bbwe\RemotePCDiagnostics.Host.exe")]
    [InlineData(@"C:\Program Files\WindowsApps\BudCribar.RemotePCDiagnostics_1.4.6.0_x64__8wekyb3d8bbwe\sub\RemotePCDiagnostics.Host.exe")]
    [InlineData(@"C:\Program Files\WindowsApps\..\WindowsApps2\BudCribar.RemotePCDiagnostics_1.4.6.0_x64__8wekyb3d8bbwe\RemotePCDiagnostics.Host.exe")]
    public void IsStoreHostPath_RejectsEverythingElse(string exe)
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.False(StorePackageIdentity.IsStoreHostPath(exe, Root, Family));
    }

    [Fact]
    public void TryDerivePackageSid_GivesAnAppContainerSid()
    {
        if (!OperatingSystem.IsWindows()) return;
        var sid = StorePipeSecurity.TryDerivePackageSid(Family);
        Assert.NotNull(sid);
        Assert.StartsWith("S-1-15-2-", sid!.Value);
    }
}
