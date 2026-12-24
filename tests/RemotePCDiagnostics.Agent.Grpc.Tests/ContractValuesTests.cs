using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Tests;

/// <summary>Windows' own numbers come back out of the contract's names unchanged.</summary>
public sealed class ContractValuesTests
{
    [Fact]
    public void Windows_numbers_survive_the_round_trip()
    {
        foreach (var code in new int?[] { null, 0, 5, 9, 12 }) Assert.Equal(code, ContractValues.ToWindows(ContractValues.ToCpuArchitecture(code)));
        foreach (var status in new int?[] { null, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 }) Assert.Equal(status, ContractValues.ToWindows(ContractValues.ToConnectionState(status)));
        foreach (var mode in new int?[] { null, 0, 1, 2, 6 }) Assert.Equal(mode, ContractValues.ToWindows(ContractValues.ToDefenderMode(mode)));
        foreach (var cloud in new int?[] { null, 0, 1, 2 }) Assert.Equal(cloud, ContractValues.ToWindows(ContractValues.ToCloudProtection(cloud)));
        for (var type = 0; type <= 6; type++) Assert.Equal(type, (int)ContractValues.ToVolumeKind(type));

        Assert.Equal(NetworkConnectionState.Connected, ContractValues.ToConnectionState(2));
        Assert.Equal(VolumeKind.Fixed, ContractValues.ToVolumeKind(3));
        Assert.Equal(DefenderCloudProtection.Advanced, ContractValues.ToCloudProtection(2));
    }

    [Fact]
    public void A_number_without_a_name_is_not_known()
    {
        Assert.Equal(CpuArchitecture.Unspecified, ContractValues.ToCpuArchitecture(77));
        Assert.Equal(NetworkConnectionState.Unspecified, ContractValues.ToConnectionState(77));
        Assert.Equal(VolumeKind.Unspecified, ContractValues.ToVolumeKind(77));
        Assert.Null(ContractValues.ToWindows((NetworkConnectionState)77));
        Assert.Null(ContractValues.ToWindows((DefenderCloudProtection)77));
    }

    [Fact]
    public void Drive_numbers_survive_the_round_trip()
    {
        foreach (var code in new long?[] { null, 3, 4, 5 }) Assert.Equal(code, ContractValues.ToWindows(ContractValues.ToDiskMedia(code)));
        foreach (var code in new long?[] { null, 1, 7, 11, 13, 15, 17 }) Assert.Equal(code, ContractValues.ToWindows(ContractValues.ToDriveBus(code)));
        foreach (var code in new long?[] { null, 0, 1, 2 }) Assert.Equal(code, ContractValues.ToWindows(ContractValues.ToDriveHealth(code)));

        Assert.Equal(DriveHealthState.Healthy, ContractValues.ToDriveHealth(0));
        Assert.Equal(DriveHealthState.Unspecified, ContractValues.ToDriveHealth(77));
        Assert.Equal(DriveBusType.Unspecified, ContractValues.ToDriveBus(14));
        Assert.Null(ContractValues.ToWindows((DiskMediaKind)77));
    }

    [Fact]
    public void Names_survive_the_round_trip()
    {
        foreach (var channel in new[] { "stable", "prerelease" }) Assert.Equal(channel, ContractValues.ToChannelName(ContractValues.ToUpdateChannel(channel)));
        foreach (var key in new[] { "PermitRootLogin", "PermitEmptyPasswords", "X11Forwarding" }) Assert.Equal(key, ContractValues.ToSshKey(ContractValues.ToSshSetting(key)));
        foreach (var name in new[] { "X86", "X64", "Arm", "Arm64", "Neutral", "X86OnArm64", "Unknown" })
            Assert.Equal(name, ContractValues.ToName(ContractValues.ToPackageArchitecture(name)));

        Assert.Equal(AppUpdateChannel.Unspecified, ContractValues.ToUpdateChannel("beta"));
        Assert.Equal(AppUpdateChannel.Unspecified, ContractValues.ToUpdateChannel(null));
        Assert.Null(ContractValues.ToChannelName(AppUpdateChannel.Unspecified));
        Assert.Equal(LinuxSshSetting.Unspecified, ContractValues.ToSshSetting("Port"));
        Assert.Equal(ServiceDelayedStart.Remove, ContractValues.ToDelayedStart(null));
        Assert.Equal(ServiceDelayedStart.Unspecified, ContractValues.ToDelayedStart(7));
    }

    [Fact]
    public void Antivirus_state_is_named()
    {
        var defender = ContractValues.ToAntivirusProduct("Microsoft Defender Antivirus", 397568); // 0x61100: on, current
        Assert.Equal(AntivirusState.On, defender.State);
        Assert.True(defender.SignaturesCurrent);

        var stale = ContractValues.ToAntivirusProduct("Other", 0x40010); // off, out of date
        Assert.Equal(AntivirusState.Off, stale.State);
        Assert.False(stale.SignaturesCurrent);
        Assert.Equal(0x10u, ContractValues.ToWindows(stale));

        var unread = ContractValues.ToAntivirusProduct("Other", null);
        Assert.Equal(AntivirusState.Unspecified, unread.State);
        Assert.False(unread.HasSignaturesCurrent);
    }

    [Fact]
    public void Dates_that_do_not_exist_are_no_date()
    {
        var day = new DateOnly(2024, 2, 29);
        Assert.Equal(day, ContractValues.ToDate(ContractValues.ToCalendarDate(day)));
        Assert.Null(ContractValues.ToCalendarDate(null));
        Assert.Null(ContractValues.ToDate(null));
        Assert.Null(ContractValues.ToDate(new CalendarDate()));
        Assert.Null(ContractValues.ToDate(new CalendarDate { Year = 2025, Month = 2, Day = 29 }));
    }

    [Fact]
    public void Named_enums_survive_the_round_trip_and_reject_unknown_strings()
    {
        foreach (var profile in new[] { "Domain", "Private", "Public" })
            Assert.Equal(profile, ContractValues.ToWindows(ContractValues.ToFirewallProfile(profile)));
        Assert.Equal(FirewallProfileKind.Unspecified, ContractValues.ToFirewallProfile("Guest"));
        Assert.Equal("", ContractValues.ToWindows(FirewallProfileKind.Unspecified));

        foreach (var browser in new[] { "Chrome", "Edge" })
            Assert.Equal(browser, ContractValues.ToWindows(ContractValues.ToBrowserKind(browser)));
        Assert.Equal(BrowserKind.Unspecified, ContractValues.ToBrowserKind("Firefox"));

        foreach (var vendor in new[] { "hp", "dell", "lenovo", "microsoft", "framework" })
            Assert.Equal(vendor, ContractValues.ToVendorId(ContractValues.ToBiosVendor(vendor)));
        Assert.Equal(BiosVendor.Unspecified, ContractValues.ToBiosVendor("acme"));

        Assert.Equal("irq", ContractValues.ToResourceType(ContractValues.ToNicResourceKind("irq")));
        Assert.Equal(NicResourceKind.Unspecified, ContractValues.ToNicResourceKind("dma"));
    }
}
