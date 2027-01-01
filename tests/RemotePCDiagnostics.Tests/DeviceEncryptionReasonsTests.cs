using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

/// <summary>The Drive encryption card's real reasons (FveQueryDeviceEncryptionSupport, decoded as msinfo32.exe does) and its fix.</summary>
public class DeviceEncryptionReasonsTests
{
    private static TpmFacts Tpm2NoPcr7 => new(true, "2.0", true, "Infineon", "Binding Not Possible");

    // A desktop-class PC: no Modern Standby, HSTI not passed, a Thunderbolt/PCI bridge Windows doesn't allow (0x80 and 0x02/0x40 clear).
    private static DeviceEncryptionSupport ZBookLike => new(0, unchecked((int)0x80310085), DeviceEncryptionSupport.FlagAvailable
        | DeviceEncryptionSupport.FlagTpm | DeviceEncryptionSupport.FlagNotWindowsToGo, WinReEnabled: true);

    private static AreaCard Encryption(SecurityFacts f) => SecurityEssentialsModule.Build(f).Cards.Single(c => c.Id == "encryption");
    private static string Value(AreaCard c, string label) => c.Rows.Single(r => r.Values[0] == label).Values[1];

    [Fact]
    public void Flags_decode_like_system_information()
    {
        Assert.Equal([AutoEncryptionReason.Pcr7NotSupported, AutoEncryptionReason.HstiOrModernStandby, AutoEncryptionReason.UnallowedDma], ZBookLike.Reasons());

        var allMet = new DeviceEncryptionSupport(0, 0, 0xDF, true);
        Assert.Empty(allMet.Reasons());
        Assert.True(allMet.MeetsPrerequisites);

        // Modern Standby alone satisfies the HSTI/Modern Standby requirement.
        var modernStandby = new DeviceEncryptionSupport(0, 1, 0xFF & ~DeviceEncryptionSupport.FlagHsti & ~DeviceEncryptionSupport.FlagDma, true);
        Assert.Equal([AutoEncryptionReason.UnallowedDma], modernStandby.Reasons());

        var winReOffAndPolicy = new DeviceEncryptionSupport(0, 0, 0xDF, WinReEnabled: false);
        Assert.Equal([AutoEncryptionReason.WinReNotConfigured, AutoEncryptionReason.DisabledByPolicy], winReOffAndPolicy.Reasons(disabledByPolicy: true));
        Assert.False(winReOffAndPolicy.MeetsPrerequisites);

        // Without administrator rights Windows refuses (0x80070522): no reasons rather than wrong ones.
        Assert.Empty(new DeviceEncryptionSupport(unchecked((int)0x80070522), 0, 0).Reasons());
    }

    [Fact]
    public void Pro_shows_the_real_reasons_and_offers_bitlocker()
    {
        var f = new SecurityFacts(true, "UEFI", "Professional", 2, Tpm2NoPcr7) { AutoEncryption = ZBookLike };
        Assert.Null(SecurityEssentialsModule.EncryptionBlocker(f));
        var card = Encryption(f);
        Assert.Equal("Not supported: PCR7 binding is not supported; Hardware Security Test Interface failed and device is not Modern Standby; "
            + "Un-allowed DMA capable bus/device(s) detected", Value(card, "Automatic Device encryption"));
        Assert.Equal("Yes, with BitLocker", Value(card, "Can it be turned on?"));
        Assert.Contains("doesn't stop BitLocker", card.Note);
        Assert.Contains("rules for automatic encryption", card.Note);
        Assert.Contains("recovery key", card.Note);
        var open = Assert.Single(card.Actions!);
        Assert.Equal(RemediationKind.OpenSettings, open.Kind);
        Assert.Equal(SecurityEssentialsModule.BitLockerPanelUri, open.Target);
        Assert.True(MemoryCommandAllowlist.IsAllowedSettingsUri(open.Target));
    }

    [Fact]
    public void Pro_without_the_agent_no_longer_blames_pcr7()
    {
        var card = Encryption(new SecurityFacts(true, "UEFI", "Professional", 2, Tpm2NoPcr7));
        Assert.Equal("Yes, with BitLocker", Value(card, "Can it be turned on?"));
        Assert.DoesNotContain(card.Rows, r => r.Values[0] == "Automatic Device encryption");
        Assert.DoesNotContain("meet the", card.Note);
    }

    [Fact]
    public void Pro_with_an_unusable_tpm_names_the_tpm()
    {
        var tpmOff = ZBookLike with { SupportFlags = DeviceEncryptionSupport.FlagAvailable | DeviceEncryptionSupport.FlagNotWindowsToGo };
        var f = new SecurityFacts(true, "UEFI", "Professional", 2, Tpm2NoPcr7) { AutoEncryption = tpmOff };
        Assert.Contains("TPM", SecurityEssentialsModule.EncryptionBlocker(f));
        Assert.Null(Encryption(f).Actions);
    }

    [Fact]
    public void Home_names_the_reasons_and_mentions_pro()
    {
        var f = new SecurityFacts(true, "UEFI", "Core", 2, Tpm2NoPcr7) { AutoEncryption = ZBookLike };
        var card = Encryption(f);
        Assert.StartsWith("Not yet: Windows won't turn on Device encryption on this PC.", Value(card, "Can it be turned on?"));
        Assert.Contains("Thunderbolt", card.Note);
        Assert.Contains("Windows Pro could still turn on BitLocker", card.Note);
        Assert.Null(card.Actions);

        var policy = new SecurityFacts(true, "UEFI", "Core", 2, Tpm2NoPcr7)
            { AutoEncryption = new(0, 0, 0xDF, true), PreventDeviceEncryptionPolicy = 1 };
        Assert.Contains("your organization stops", Encryption(policy).Note);
    }

    [Fact]
    public void Home_without_the_agent_says_what_windows_reported()
    {
        var card = Encryption(new SecurityFacts(true, "UEFI", "Core", 2, Tpm2NoPcr7));
        Assert.Contains("link the encryption key to Secure Boot", Value(card, "Can it be turned on?"));
    }

    [Fact]
    public void Paused_bitlocker_offers_the_control_panel()
    {
        var card = Encryption(new SecurityFacts(true, "UEFI", "Professional", 5, Tpm2NoPcr7));
        Assert.Equal(SecurityEssentialsModule.BitLockerPanelUri, Assert.Single(card.Actions!).Target);
    }

    [Theory]
    [InlineData("<WindowsRE version=\"2.0\"><WinreBCD id=\"{x}\"/><InstallState state=\"1\"/></WindowsRE>", true)]
    [InlineData("<WindowsRE version=\"2.0\"><InstallState state=\"0\"/></WindowsRE>", false)]
    [InlineData("<WindowsRE/>", null)]
    [InlineData("not xml", null)]
    public void WinRe_state_comes_from_reagent_xml(string xml, bool? expected) =>
        Assert.Equal(expected, WindowsDeviceEncryptionProbe.WinReEnabled(xml));

    [Fact]
    public async Task The_agent_answers_over_the_pipe_and_standard_users_may_read_it()
    {
        Assert.Contains(
            "/rpcd.agent.v1.AgentControl/ReadDeviceEncryptionSupport",
            (IReadOnlySet<string>)RemotePCDiagnostics.Agent.Grpc.Security.ReadOnlyOpsInterceptor.AllowedMethods);
        var json = System.Text.Json.JsonSerializer.Serialize(new AdminPipeResponse(true, DeviceEncryption: ZBookLike),
            new System.Text.Json.JsonSerializerOptions { DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull });
        var back = System.Text.Json.JsonSerializer.Deserialize<AdminPipeResponse>(json)!;
        Assert.Equal(ZBookLike, back.DeviceEncryption);

        var source = new WmiSecurityEssentialsSource(new NoWmi(), new NoRegistry(), new SystemCommandRunner(new NoLauncher()),
            autoEncryption: _ => Task.FromResult<DeviceEncryptionSupport?>(ZBookLike));
        var facts = await source.ReadAsync(null, CancellationToken.None);
        Assert.Equal(ZBookLike, facts!.AutoEncryption);
    }

    [Theory]
    [InlineData("Local CMOS Clock", "3(not synchronized)", true)]
    [InlineData("time.windows.com", "0(no warning)", false)]
    public async Task The_clock_is_compared_with_a_server_only_when_Windows_says_it_isnt_synced(string source, string leap, bool compared)
    {
        var asked = 0;
        var reader = new WmiSecurityEssentialsSource(new NoWmi(), new NoRegistry(), new SystemCommandRunner(new W32tm($"Leap Indicator: {leap}\nSource: {source}\nPhase Offset: 0.0000000s")),
            new OneAntivirus(), compareClock: _ => { asked++; return Task.FromResult<(double, bool)?>((0.4, false)); });
        var facts = await reader.ReadAsync(null, CancellationToken.None);
        Assert.Equal(compared ? 1 : 0, asked);
        Assert.Equal(compared, facts!.ClockSync!.RightWithoutSync);
    }

    private sealed class W32tm(string output) : IProcessLauncher
    {
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct = default) =>
            Task.FromResult(fileName.Contains("w32tm", StringComparison.OrdinalIgnoreCase) ? new ProcessResult(0, output, "", false) : new ProcessResult(1, "", "", false));
    }

    private sealed class OneAntivirus : IAntivirusProductSource
    {
        public Task<AntivirusInventoryResult> ReadAsync(CancellationToken ct) => Task.FromResult(new AntivirusInventoryResult(AntivirusInventoryStatus.Ok, []));
    }

    private sealed class NoWmi : Core.DataSources.IWmiSource
    {
        public Task<Core.DataSources.WmiQueryResult> QueryAsync(string ns, string wql, CancellationToken ct) =>
            Task.FromResult(Core.DataSources.WmiQueryResult.Failed(ns, wql, "none"));
    }

    private sealed class NoRegistry : Core.DataSources.IRegistrySource
    {
        public Task<Core.DataSources.WmiQueryResult> ReadAsync(Core.DataSources.RegistryRead read, CancellationToken ct) =>
            Task.FromResult(new Core.DataSources.WmiQueryResult("registry", read.Path, []));
    }

    private sealed class NoLauncher : IProcessLauncher
    {
        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct = default) =>
            Task.FromResult(new ProcessResult(1, "", "", false));
    }
}
