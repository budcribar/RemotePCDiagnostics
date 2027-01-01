using System.Globalization;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Security;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// Read-only Linux security baseline audit (<see cref="ModuleIds.SecurityAudit"/>). Checks firewall,
/// automatic updates, mandatory access control, disk encryption, Secure Boot, kernel/network sysctl hardening,
/// SSH configuration, and local account hygiene — returning a standard <see cref="SecurityAuditReport"/> so
/// the Security audit page, filters, drawer, and fix buttons work identically to Windows.
/// </summary>
public sealed class LinuxSecurityAuditModule(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log = null,
    Func<DiagnosticResult?>? essentials = null) : OnDemandModuleBase(log), ICancellableScan
{
    public override bool IncludeInRunAll => true;
    public override string Name => SecurityAuditModule.ModuleName;
    public override Guid Id => ModuleIds.SecurityAudit;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Security audit");

    public override Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(ModuleAvailability.Available);

    protected override async Task<DiagnosticResult> RunCoreAsync(IProgress<string>? progress, CancellationToken ct)
    {
        try
        {
            progress?.Report(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.SecurityAudit.ProgressBasics"));
            var security = new LinuxSecurityCheck(files, commands, Logger);
            var basics = await security.ReadFactsAsync(ct).ConfigureAwait(false);

            progress?.Report(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.SecurityAudit.ProgressHardening"));
            var findings = BuildFindings(files, basics);
            var report = new SecurityAuditReport(findings, InEssentials: SecurityAuditOverlap.ListedIn(essentials?.Invoke()));
            return new DiagnosticResult(Name, report.Status, report.Summary, DateTimeOffset.UtcNow, report);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogWarn($"Linux security audit failed: {ex.Message}");
            return new DiagnosticResult(Name, DiagnosticStatus.Error, $"Security audit failed: {ex.Message}", DateTimeOffset.UtcNow);
        }
    }

    public static IReadOnlyList<AuditFinding> BuildFindings(LinuxSystemFiles files, LinuxSecurityCheck.Facts basics)
    {
        var list = new List<AuditFinding>();

        // 1. Core host protections (aligned with Security basics)
        list.Add(basics.Firewall switch
        {
            LinuxSecurityCheck.Firewall.Off => new("LNX-1001", "Firewall", "Host firewall active", "High", "Off", "On (ufw/firewalld/nftables)", AuditOutcome.Failed),
            LinuxSecurityCheck.Firewall.Unknown => new("LNX-1001", "Firewall", "Host firewall active", "High", "Not installed", "On (ufw/firewalld/nftables)", AuditOutcome.Warning),
            var on => new("LNX-1001", "Firewall", "Host firewall active", "High", $"On ({on.ToString().ToLowerInvariant()})", "On (ufw/firewalld/nftables)", AuditOutcome.Passed),
        });

        list.Add(basics.AutoUpdates switch
        {
            true => new("LNX-1002", "Updates", "Automatic security updates enabled", "High", "On", "On", AuditOutcome.Passed),
            false => new("LNX-1002", "Updates", "Automatic security updates enabled", "High", "Off", "On", AuditOutcome.Failed),
            null => new("LNX-1002", "Updates", "Automatic security updates enabled", "High", "Unknown", "On", AuditOutcome.NotChecked),
        });

        list.Add(new("LNX-1003", "Access Control", "Mandatory access control (AppArmor / SELinux)", "High",
            basics.Confinement ?? "None", "AppArmor or SELinux enforcing",
            basics.Confinement is not null && !basics.Confinement.Contains("permissive", StringComparison.OrdinalIgnoreCase)
                ? AuditOutcome.Passed : AuditOutcome.Warning));

        list.Add(basics.DiskEncrypted switch
        {
            true => new("LNX-1004", "Storage", "System disk encryption (LUKS)", basics.IsLaptop ? "High" : "Low", "On (LUKS)", "On (LUKS)", AuditOutcome.Passed),
            false => new("LNX-1004", "Storage", "System disk encryption (LUKS)", basics.IsLaptop ? "High" : "Low", "Off", "On (LUKS)",
                basics.IsLaptop ? AuditOutcome.Failed : AuditOutcome.Warning),
            null => new("LNX-1004", "Storage", "System disk encryption (LUKS)", "Low", "Unknown", "On (LUKS)", AuditOutcome.NotChecked),
        });

        if (basics.SecureBoot is { } sb)
        {
            list.Add(new("LNX-1005", "Boot", "UEFI Secure Boot", "Low", sb ? "On" : "Off", "On",
                sb ? AuditOutcome.Passed : AuditOutcome.Warning));
        }

        // 2. Kernel hardening (/proc/sys/kernel, /proc/sys/fs)
        CheckSysctlEq(list, files, "LNX-2001", "Kernel", "Address Space Layout Randomization (kernel.randomize_va_space)", "/proc/sys/kernel/randomize_va_space", "2", "High");
        CheckSysctlMin(list, files, "LNX-2002", "Kernel", "Hide kernel pointers (kernel.kptr_restrict)", "/proc/sys/kernel/kptr_restrict", 1, "Medium");
        CheckSysctlEq(list, files, "LNX-2003", "Kernel", "Restrict kernel log access (kernel.dmesg_restrict)", "/proc/sys/kernel/dmesg_restrict", "1", "Low");
        CheckSysctlMin(list, files, "LNX-2004", "Kernel", "Restrict process tracing (kernel.yama.ptrace_scope)", "/proc/sys/kernel/yama/ptrace_scope", 1, "Medium");
        CheckSysctlEq(list, files, "LNX-2005", "Filesystem", "Protected hardlinks (fs.protected_hardlinks)", "/proc/sys/fs/protected_hardlinks", "1", "Medium");
        CheckSysctlEq(list, files, "LNX-2006", "Filesystem", "Protected symlinks (fs.protected_symlinks)", "/proc/sys/fs/protected_symlinks", "1", "Medium");
        CheckSysctlEq(list, files, "LNX-2007", "Kernel", "Disable SUID core dumps (fs.suid_dumpable)", "/proc/sys/fs/suid_dumpable", "0", "Medium");

        // 3. Network stack hardening (/proc/sys/net)
        CheckSysctlEq(list, files, "LNX-3001", "Network", "TCP SYN flood protection (net.ipv4.tcp_syncookies)", "/proc/sys/net/ipv4/tcp_syncookies", "1", "High");
        CheckSysctlMin(list, files, "LNX-3002", "Network", "Reverse path filtering (net.ipv4.conf.all.rp_filter)", "/proc/sys/net/ipv4/conf/all/rp_filter", 1, "Medium");
        CheckSysctlEq(list, files, "LNX-3003", "Network", "Ignore IPv4 ICMP redirects (net.ipv4.conf.all.accept_redirects)", "/proc/sys/net/ipv4/conf/all/accept_redirects", "0", "Medium");
        CheckSysctlEq(list, files, "LNX-3004", "Network", "Disable IPv4 ICMP redirect sending (net.ipv4.conf.all.send_redirects)", "/proc/sys/net/ipv4/conf/all/send_redirects", "0", "Low");
        CheckSysctlEq(list, files, "LNX-3005", "Network", "IPv4 packet forwarding disabled (net.ipv4.ip_forward)", "/proc/sys/net/ipv4/ip_forward", "0", "Low");
        CheckSysctlEq(list, files, "LNX-3006", "Network", "Ignore IPv6 ICMP redirects (net.ipv6.conf.all.accept_redirects)", "/proc/sys/net/ipv6/conf/all/accept_redirects", "0", "Medium");
        CheckSysctlEq(list, files, "LNX-3007", "Network", "Ignore IPv4 source-routed packets (net.ipv4.conf.all.accept_source_route)", "/proc/sys/net/ipv4/conf/all/accept_source_route", "0", "Medium");

        // 4. Local account hygiene (/etc/passwd)
        var passwdLines = files.Lines("/etc/passwd").ToList();
        if (passwdLines.Count > 0)
        {
            var uid0 = passwdLines
                .Select(l => l.Split(':'))
                .Where(p => p.Length >= 3 && p[2] == "0")
                .Select(p => p[0])
                .ToList();
            var onlyRoot = uid0.Count == 1 && uid0[0] == "root";
            list.Add(new("LNX-4001", "Accounts", "Only root has UID 0", "High",
                uid0.Count == 0 ? "None" : string.Join(", ", uid0), "root",
                onlyRoot ? AuditOutcome.Passed : AuditOutcome.Failed));
        }

        // 5. SSH server hardening (only when sshd_config exists)
        if (files.Exists("/etc/ssh/sshd_config"))
        {
            var sshConfig = ParseSshdConfig(files);
            var rootLogin = sshConfig.GetValueOrDefault("PermitRootLogin") ?? "prohibit-password (default)";
            var rootSafe = rootLogin.StartsWith("no", StringComparison.OrdinalIgnoreCase)
                || rootLogin.StartsWith("prohibit-password", StringComparison.OrdinalIgnoreCase)
                || rootLogin.StartsWith("without-password", StringComparison.OrdinalIgnoreCase);
            list.Add(new("LNX-4002", "SSH", "SSH PermitRootLogin restricted", "High", rootLogin, "no or prohibit-password",
                rootSafe ? AuditOutcome.Passed : AuditOutcome.Failed));

            var emptyPw = sshConfig.GetValueOrDefault("PermitEmptyPasswords") ?? "no (default)";
            var emptySafe = emptyPw.StartsWith("no", StringComparison.OrdinalIgnoreCase);
            list.Add(new("LNX-4003", "SSH", "SSH PermitEmptyPasswords disabled", "High", emptyPw, "no",
                emptySafe ? AuditOutcome.Passed : AuditOutcome.Failed));

            var x11 = sshConfig.GetValueOrDefault("X11Forwarding") ?? "no (default)";
            var x11Safe = x11.StartsWith("no", StringComparison.OrdinalIgnoreCase);
            list.Add(new("LNX-4004", "SSH", "SSH X11Forwarding disabled", "Low", x11, "no",
                x11Safe ? AuditOutcome.Passed : AuditOutcome.Warning));
        }

        return list;
    }

    private static void CheckSysctlEq(List<AuditFinding> list, LinuxSystemFiles files, string id, string category, string name, string path, string expected, string severity)
    {
        var raw = files.Text(path)?.Trim();
        if (raw is null) return;
        var ok = string.Equals(raw, expected, StringComparison.Ordinal);
        list.Add(new(id, category, name, severity, raw, expected,
            ok ? AuditOutcome.Passed : severity == "Low" ? AuditOutcome.Warning : AuditOutcome.Failed));
    }

    private static void CheckSysctlMin(List<AuditFinding> list, LinuxSystemFiles files, string id, string category, string name, string path, int min, string severity)
    {
        var raw = files.Text(path)?.Trim();
        if (raw is null) return;
        var ok = int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var val) && val >= min;
        list.Add(new(id, category, name, severity, raw, $">= {min}",
            ok ? AuditOutcome.Passed : severity == "Low" ? AuditOutcome.Warning : AuditOutcome.Failed));
    }

    public static Dictionary<string, string> ParseSshdConfig(LinuxSystemFiles files)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var paths = new List<string>();
        foreach (var dropIn in files.Names("/etc/ssh/sshd_config.d").Where(n => n.EndsWith(".conf", StringComparison.OrdinalIgnoreCase)).OrderBy(n => n, StringComparer.Ordinal))
            paths.Add("/etc/ssh/sshd_config.d/" + dropIn);
        paths.Add("/etc/ssh/sshd_config");

        foreach (var path in paths)
        {
            foreach (var raw in files.Lines(path))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line[0] == '#') continue;
                var parts = line.Split([' ', '\t', '='], 2, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length == 2)
                    map.TryAdd(parts[0].Trim(), parts[1].Trim()); // sshd uses first-match-wins
            }
        }
        return map;
    }
}
