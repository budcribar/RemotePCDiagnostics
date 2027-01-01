using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// Security basics on Linux (Windows: <c>SecurityEssentials</c>: Defender, firewall, BitLocker, Secure Boot…): the firewall (ufw or
/// firewalld), automatic security updates (unattended-upgrades or dnf-automatic), whether the system disk is encrypted (LUKS, seen through
/// device-mapper in sysfs), Secure Boot (the firmware's EFI variable), and the kernel's app confinement (AppArmor or SELinux). Everything
/// is read without administrator rights. Linux needs no antivirus, so none is asked for.
/// </summary>
public sealed class LinuxSecurityCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log = null) : LinuxCheck(files, commands, log)
{
    public const string SecureBootVariable = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-e39b5e5f2a8c";
    public override string Name => ModuleSlugs.SecurityEssentials;
    public override Guid Id => ModuleIds.SecurityEssentials;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Security basics");
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Security.Failed");

    public enum Firewall { Unknown, Off, Ufw, Firewalld, Nftables }

    /// <param name="UfwInstalled">ufw is there to turn on (the Turn on fix, through the Agent).</param>
    public sealed record Facts(Firewall Firewall, bool? AutoUpdates, bool? DiskEncrypted, bool? SecureBoot, string? Confinement, bool IsLaptop, bool UfwInstalled = false, bool? ClockSynchronized = null, bool? NtpEnabled = null);

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress.ReportStep(1, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.Firewall"));
        var facts = await ReadFactsAsync(ct, progress).ConfigureAwait(false);
        return Build(facts);
    }

    internal async Task<Facts> ReadFactsAsync(CancellationToken ct, IProgress<string>? progress = null)
    {
        var firewall = await ReadFirewallAsync(ct).ConfigureAwait(false);
        var autoUpdates = await ReadAutoUpdatesAsync(ct).ConfigureAwait(false);
        var (clockSynced, ntpEnabled) = await ReadClockSyncAsync(ct).ConfigureAwait(false);
        progress?.ReportStep(2, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.Encryption"));
        var isLaptop = Files.Names(LinuxBatteryPowerSource.PowerSupply).Any(n => Files.Text(LinuxBatteryPowerSource.PowerSupply + n + "/type") == "Battery"
            && Files.Text(LinuxBatteryPowerSource.PowerSupply + n + "/scope") is null or "System");
        return new Facts(firewall, autoUpdates, RootEncrypted(), SecureBoot(), Confinement(), isLaptop,
            Files.Exists("/usr/sbin/ufw") || Files.Exists("/sbin/ufw"), clockSynced, ntpEnabled);
    }

    private async Task<(bool? Synchronized, bool? NtpEnabled)> ReadClockSyncAsync(CancellationToken ct)
    {
        var output = await RunAsync("timedatectl", ["show", "--property=NTPSynchronized", "--property=NTP"], ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(output)) return (null, null);
        bool? synced = null, ntp = null;
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (raw.StartsWith("NTPSynchronized=", StringComparison.OrdinalIgnoreCase))
                synced = raw.EndsWith("=yes", StringComparison.OrdinalIgnoreCase);
            else if (raw.StartsWith("NTP=", StringComparison.OrdinalIgnoreCase))
                ntp = raw.EndsWith("=yes", StringComparison.OrdinalIgnoreCase);
        }
        return (synced, ntp);
    }

    private async Task<bool> ActiveAsync(string unit, CancellationToken ct) =>
        (await RunAsync("systemctl", ["is-active", unit], ct, 3, 4).ConfigureAwait(false))?.Trim() == "active";

    private async Task<Firewall> ReadFirewallAsync(CancellationToken ct)
    {
        // ufw keeps its on/off switch in a file anyone can read (ufw status itself needs root).
        var ufw = Files.KeyValues("/etc/ufw/ufw.conf");
        if (ufw.GetValueOrDefault("ENABLED")?.Equals("yes", StringComparison.OrdinalIgnoreCase) == true) return Firewall.Ufw;
        if (await ActiveAsync("firewalld", ct).ConfigureAwait(false)) return Firewall.Firewalld;
        if (await ActiveAsync("nftables", ct).ConfigureAwait(false)) return Firewall.Nftables;
        return ufw.Count > 0 || Files.Exists("/usr/sbin/firewalld") || Files.Exists("/usr/sbin/nft") ? Firewall.Off : Firewall.Unknown;
    }

    private async Task<bool?> ReadAutoUpdatesAsync(CancellationToken ct)
    {
        if (Files.Exists("/etc/apt/apt.conf.d"))
        {
            if (!Files.Exists("/usr/bin/unattended-upgrade")) return false;
            foreach (var file in Files.Names("/etc/apt/apt.conf.d"))
                foreach (var line in Files.Lines("/etc/apt/apt.conf.d/" + file))
                    if (line.Contains("APT::Periodic::Unattended-Upgrade", StringComparison.Ordinal))
                        return !line.Contains("\"0\"", StringComparison.Ordinal);
            return false;
        }
        foreach (var timer in new[] { "dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer" })
            if (await ActiveAsync(timer, ct).ConfigureAwait(false)) return true;
        return Files.Exists("/usr/bin/dnf") ? false : null;
    }

    /// <summary>Whether / sits on a LUKS volume: its device-mapper device, or one under it (LVM on LUKS), has a CRYPT- uuid.</summary>
    public bool? RootEncrypted()
    {
        var root = LinuxDriveSource.Mounts(Files.Lines("/proc/self/mounts")).FirstOrDefault(m => m.MountPoint == "/");
        if (root.Source is null) return null;
        var dm = root.Source.StartsWith("/dev/dm-", StringComparison.Ordinal) ? root.Source[5..] : null;
        if (root.Source.StartsWith("/dev/mapper/", StringComparison.Ordinal))
        {
            var name = root.Source["/dev/mapper/".Length..];
            dm = Files.Names("/sys/block").FirstOrDefault(b => b.StartsWith("dm-", StringComparison.Ordinal) && Files.Text($"/sys/block/{b}/dm/name") == name);
        }
        return dm is not null && IsCrypt(dm, 0);
    }

    private bool IsCrypt(string dm, int depth)
    {
        if (depth > 8) return false;
        if (Files.Text($"/sys/block/{dm}/dm/uuid")?.StartsWith("CRYPT-", StringComparison.Ordinal) == true) return true;
        return Files.Names($"/sys/block/{dm}/slaves").Where(s => s.StartsWith("dm-", StringComparison.Ordinal)).Any(s => IsCrypt(s, depth + 1));
    }

    /// <summary>The SecureBoot EFI variable: 4 attribute bytes, then 1 when Secure Boot is on. Null on a BIOS (not UEFI) computer.</summary>
    public bool? SecureBoot()
    {
        if (!Files.Exists("/sys/firmware/efi")) return null;
        return Files.Bytes(SecureBootVariable) is { Length: >= 5 } b ? b[4] == 1 : false;
    }

    private string? Confinement()
    {
        if (Files.Text("/sys/module/apparmor/parameters/enabled") == "Y") return "AppArmor";
        return Files.Text("/sys/fs/selinux/enforce") switch { "1" => "SELinux (enforcing)", "0" => "SELinux (permissive)", _ => null };
    }

    public static AreaReport Build(Facts f)
    {
        var rows = new List<AreaRow>
        {
            f.Firewall switch
            {
                Firewall.Off => new AreaRow(AreaLevel.Warning, ["Firewall", "Off"], Key: "firewall",
                    Actions: f.UfwInstalled ? [new AreaAction(RemediationKind.EnableLinuxFirewall, "Turn on")] : null,
                    Detail: global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Security.FirewallHint")),
                Firewall.Unknown => new AreaRow(AreaLevel.Neutral, ["Firewall", "No firewall found"]),
                var on => new AreaRow(AreaLevel.Ok, ["Firewall", $"On ({on.ToString().ToLowerInvariant()})"]),
            },
            f.AutoUpdates switch
            {
                true => new AreaRow(AreaLevel.Ok, ["Automatic security updates", "On"]),
                false => new AreaRow(AreaLevel.Warning, ["Automatic security updates", "Off"], Key: "auto-updates",
                    Actions: [new AreaAction(RemediationKind.EnableLinuxAutoUpdates, "Enable automatic updates")],
                    Detail: "Ubuntu/Debian: sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades. Fedora: sudo dnf install dnf-automatic && sudo systemctl enable --now dnf-automatic.timer."),
                null => new AreaRow(AreaLevel.Neutral, ["Automatic security updates", "Not reported"]),
            },
            f.DiskEncrypted switch
            {
                true => new AreaRow(AreaLevel.Ok, ["Disk encryption", "On (LUKS)"]),
                // A lost laptop is the case encryption is for; on a desktop it's a choice.
                false => new AreaRow(f.IsLaptop ? AreaLevel.Warning : AreaLevel.Neutral, ["Disk encryption", "Off"], Key: "encryption",
                    Detail: global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Security.EncryptionHint")),
                null => new AreaRow(AreaLevel.Neutral, ["Disk encryption", "Not reported"]),
            },
            f.SecureBoot switch
            {
                true => new AreaRow(AreaLevel.Ok, ["Secure Boot", "On"]),
                false => new AreaRow(AreaLevel.Neutral, ["Secure Boot", "Off"], Detail: global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Security.SecureBootOffHint")),
                null => new AreaRow(AreaLevel.Neutral, ["Secure Boot", "Not available (legacy BIOS start)"]),
            },
            new AreaRow(f.Confinement is null ? AreaLevel.Neutral : AreaLevel.Ok, ["App confinement", f.Confinement ?? "None"]),
        };
        if (f.ClockSynchronized is { } synced)
        {
            rows.Add(synced
                ? new AreaRow(AreaLevel.Ok, ["PC clock", "Synchronized (NTP)"])
                : new AreaRow(AreaLevel.Warning, ["PC clock", f.NtpEnabled == false ? "Not synchronized (NTP off)" : "Not synchronized"], Key: "clock",
                    Actions: [new AreaAction(RemediationKind.SyncSystemClock, "Sync clock now")],
                    Detail: global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Security.ClockHint")));
        }
        var card = new AreaCard("security", "Security basics", rows.Any(r => r.Level == AreaLevel.Warning) ? AreaLevel.Warning : AreaLevel.Ok,
            rows.Count(r => r.Level == AreaLevel.Warning) is var n and > 0 ? AreaModuleBase.Plural(n, "setting") + " to fix" : "All set", "",
            ["Setting", "State"], rows, PreserveRowOrder: true);
        var summary = string.Join(" · ", rows.Where(r => r.Level == AreaLevel.Warning).Select(r => $"{r.Values[0]} {r.Values[1].ToLowerInvariant()}")) is { Length: > 0 } bad
            ? bad : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Security.AllFine");
        return new AreaReport([card], summary, AreaReport.Worst([card.Level]));
    }
}
