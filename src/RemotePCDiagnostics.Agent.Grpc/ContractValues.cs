using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc;

/// <summary>
/// The contract's dates and named states, to and from the numbers Windows uses for them. The Agent turns what it read into the contract's
/// values; the app turns them back for the checks, which are written against Windows' own. Both ways are here so they can't drift apart.
/// </summary>
public static class ContractValues
{
    public static CalendarDate? ToCalendarDate(DateOnly? date) =>
        date is { } d ? new CalendarDate { Year = d.Year, Month = d.Month, Day = d.Day } : null;

    /// <summary>Null for a missing date and for one that doesn't exist (a newer or faulty Agent).</summary>
    public static DateOnly? ToDate(CalendarDate? date) =>
        date is { Year: >= 1 and <= 9999, Month: >= 1 and <= 12, Day: >= 1 } && date.Day <= DateTime.DaysInMonth(date.Year, date.Month)
            ? new DateOnly(date.Year, date.Month, date.Day)
            : null;

    /// <summary>Win32_Processor.Architecture.</summary>
    public static CpuArchitecture ToCpuArchitecture(int? code) => code switch
    {
        0 => CpuArchitecture.X86,
        5 => CpuArchitecture.Arm,
        9 => CpuArchitecture.X64,
        12 => CpuArchitecture.Arm64,
        _ => CpuArchitecture.Unspecified,
    };

    public static int? ToWindows(CpuArchitecture architecture) => architecture switch
    {
        CpuArchitecture.X86 => 0,
        CpuArchitecture.Arm => 5,
        CpuArchitecture.X64 => 9,
        CpuArchitecture.Arm64 => 12,
        _ => null,
    };

    /// <summary>Win32_LogicalDisk.DriveType. The contract has the same numbers.</summary>
    public static VolumeKind ToVolumeKind(int? driveType) => Known((VolumeKind)(driveType ?? 0));

    /// <summary>Win32_NetworkAdapter.NetConnectionStatus: 0 is Disconnected there, so the contract's numbers are one higher.</summary>
    public static NetworkConnectionState ToConnectionState(int? status) => Known((NetworkConnectionState)((status ?? -1) + 1));

    public static int? ToWindows(NetworkConnectionState state) =>
        Known(state) == NetworkConnectionState.Unspecified ? null : (int)state - 1;

    /// <summary>MSFT_MpPreference's PUAProtection, EnableNetworkProtection and attack surface reduction actions.</summary>
    public static DefenderFeatureMode ToDefenderMode(int? value) => value switch
    {
        0 => DefenderFeatureMode.Off,
        1 => DefenderFeatureMode.Block,
        2 => DefenderFeatureMode.Audit,
        6 => DefenderFeatureMode.Warn,
        _ => DefenderFeatureMode.Unspecified,
    };

    public static int? ToWindows(DefenderFeatureMode mode) => mode switch
    {
        DefenderFeatureMode.Off => 0,
        DefenderFeatureMode.Block => 1,
        DefenderFeatureMode.Audit => 2,
        DefenderFeatureMode.Warn => 6,
        _ => null,
    };

    /// <summary>MSFT_MpPreference.MAPSReporting.</summary>
    public static DefenderCloudProtection ToCloudProtection(int? value) => Known((DefenderCloudProtection)((value ?? -1) + 1));

    public static int? ToWindows(DefenderCloudProtection value) =>
        Known(value) == DefenderCloudProtection.Unspecified ? null : (int)value - 1;

    // Security Center's productState: the second byte says whether the product is on, the last one whether its signatures are current.
    private const long StateMask = 0xF000, Off = 0x0000, On = 0x1000, Snoozed = 0x2000, Expired = 0x3000, SignatureMask = 0xF0, OutOfDate = 0x10;

    public static AntivirusProduct ToAntivirusProduct(string displayName, long? productState)
    {
        var product = new AntivirusProduct { DisplayName = displayName };
        if (productState is not (>= 0 and <= uint.MaxValue and var state)) return product;
        product.State = (state & StateMask) switch
        {
            Off => AntivirusState.Off,
            On => AntivirusState.On,
            Snoozed => AntivirusState.Snoozed,
            Expired => AntivirusState.Expired,
            _ => AntivirusState.Unspecified,
        };
        product.SignaturesCurrent = (state & SignatureMask) == 0;
        return product;
    }

    /// <summary>A productState that says the same; the bits the contract leaves out (who made the product) are 0.</summary>
    public static uint ToWindows(AntivirusProduct product) => (uint)((product.State switch
    {
        AntivirusState.On => On,
        AntivirusState.Snoozed => Snoozed,
        AntivirusState.Expired => Expired,
        _ => Off,
    }) | (product.HasSignaturesCurrent && !product.SignaturesCurrent ? OutOfDate : 0));

    public static FirewallProfileKind ToFirewallProfile(string? name) => (name ?? "").Trim().ToLowerInvariant() switch
    {
        "domain" => FirewallProfileKind.Domain,
        "private" => FirewallProfileKind.Private,
        "public" => FirewallProfileKind.Public,
        _ => FirewallProfileKind.Unspecified,
    };

    public static string ToWindows(FirewallProfileKind profile) => profile switch
    {
        FirewallProfileKind.Domain => "Domain",
        FirewallProfileKind.Private => "Private",
        FirewallProfileKind.Public => "Public",
        _ => string.Empty,
    };

    public static BrowserKind ToBrowserKind(string? name) => (name ?? "").Trim().ToLowerInvariant() switch
    {
        "chrome" => BrowserKind.Chrome,
        "edge" => BrowserKind.Edge,
        _ => BrowserKind.Unspecified,
    };

    public static string ToWindows(BrowserKind browser) => browser switch
    {
        BrowserKind.Chrome => "Chrome",
        BrowserKind.Edge => "Edge",
        _ => string.Empty,
    };

    public static BiosVendor ToBiosVendor(string? vendorId) => (vendorId ?? "").Trim().ToLowerInvariant() switch
    {
        "hp" => BiosVendor.Hp,
        "dell" => BiosVendor.Dell,
        "lenovo" => BiosVendor.Lenovo,
        "microsoft" => BiosVendor.Microsoft,
        "framework" => BiosVendor.Framework,
        _ => BiosVendor.Unspecified,
    };

    public static string ToVendorId(BiosVendor vendor) => vendor switch
    {
        BiosVendor.Hp => "hp",
        BiosVendor.Dell => "dell",
        BiosVendor.Lenovo => "lenovo",
        BiosVendor.Microsoft => "microsoft",
        BiosVendor.Framework => "framework",
        _ => string.Empty,
    };

    public static NicResourceKind ToNicResourceKind(string? type) => (type ?? "").Trim().ToLowerInvariant() switch
    {
        "irq" => NicResourceKind.Irq,
        _ => NicResourceKind.Unspecified,
    };

    public static string ToResourceType(NicResourceKind kind) => kind switch
    {
        NicResourceKind.Irq => "irq",
        _ => string.Empty,
    };

    /// <summary>"stable" or "prerelease", as the updater writes it; anything else is no channel.</summary>
    public static AppUpdateChannel ToUpdateChannel(string? name) => (name ?? "").Trim().ToLowerInvariant() switch
    {
        "stable" => AppUpdateChannel.Stable,
        "prerelease" => AppUpdateChannel.Prerelease,
        _ => AppUpdateChannel.Unspecified,
    };

    public static string? ToChannelName(AppUpdateChannel channel) => channel switch
    {
        AppUpdateChannel.Stable => "stable",
        AppUpdateChannel.Prerelease => "prerelease",
        _ => null,
    };

    /// <summary>A service's DelayedAutostart: null means there is no value, so undo removes it.</summary>
    public static ServiceDelayedStart ToDelayedStart(int? value) => value switch
    {
        null => ServiceDelayedStart.Remove,
        0 => ServiceDelayedStart.Off,
        1 => ServiceDelayedStart.On,
        _ => ServiceDelayedStart.Unspecified,
    };

    /// <summary>MSFT_PhysicalDisk.MediaType. The contract has the same numbers.</summary>
    public static DiskMediaKind ToDiskMedia(long? code) => Known((DiskMediaKind)(code ?? 0));

    public static long? ToWindows(DiskMediaKind media) => Known(media) == DiskMediaKind.Unspecified ? null : (long)media;

    /// <summary>MSFT_PhysicalDisk.BusType. The contract has the same numbers.</summary>
    public static DriveBusType ToDriveBus(long? code) => Known((DriveBusType)(code ?? 0));

    public static long? ToWindows(DriveBusType bus) => Known(bus) == DriveBusType.Unspecified ? null : (long)bus;

    /// <summary>MSFT_PhysicalDisk.HealthStatus: 0 is Healthy there, so the contract's numbers are one higher.</summary>
    public static DriveHealthState ToDriveHealth(long? code) => Known((DriveHealthState)((code ?? -1) + 1));

    public static long? ToWindows(DriveHealthState health) => Known(health) == DriveHealthState.Unspecified ? null : (long)health - 1;

    /// <summary>sshd's name for the setting, as LinuxSshFixes has it.</summary>
    public static LinuxSshSetting ToSshSetting(string? key) => (key ?? "").Trim().ToLowerInvariant() switch
    {
        "permitrootlogin" => LinuxSshSetting.PermitRootLogin,
        "permitemptypasswords" => LinuxSshSetting.PermitEmptyPasswords,
        "x11forwarding" => LinuxSshSetting.X11Forwarding,
        _ => LinuxSshSetting.Unspecified,
    };

    public static string ToSshKey(LinuxSshSetting setting) => setting switch
    {
        LinuxSshSetting.PermitRootLogin => "PermitRootLogin",
        LinuxSshSetting.PermitEmptyPasswords => "PermitEmptyPasswords",
        LinuxSshSetting.X11Forwarding => "X11Forwarding",
        _ => string.Empty,
    };

    /// <summary>The names AllUsersPackagesReader uses.</summary>
    public static PackageArchitecture ToPackageArchitecture(string? name) =>
        Enum.TryParse<PackageArchitecture>(name, ignoreCase: true, out var architecture) ? Known(architecture) : PackageArchitecture.Unspecified;

    public static string ToName(PackageArchitecture architecture) =>
        Known(architecture) == PackageArchitecture.Unspecified ? "Unknown" : architecture.ToString();

    /// <summary>A number this version has no name for reads as "not known".</summary>
    private static T Known<T>(T value) where T : struct, Enum => Enum.IsDefined(value) ? value : default;
}
