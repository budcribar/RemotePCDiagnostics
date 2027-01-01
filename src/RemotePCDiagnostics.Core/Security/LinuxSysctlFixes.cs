namespace RemotePCDiagnostics.Core.Security;

/// <summary>One allowlisted Linux kernel/network <c>sysctl</c> hardening fix offered by the Linux Security Audit.</summary>
public sealed record LinuxSysctlFix(
    string FindingId,
    string Key,
    string ButtonText,
    string Label,
    string WhatItIs,
    string WhatChanges,
    string Done,
    IReadOnlyList<(string SysctlName, string Value)> Assignments);

/// <summary>
/// Strictly allowlisted Linux <c>sysctl</c> hardening settings that the root Agent can apply both immediately
/// (via <c>/proc/sys/...</c>) and persistently (via <c>/etc/sysctl.d/99-rpcd-hardening.conf</c>).
/// </summary>
public static class LinuxSysctlFixes
{
    public const string PersistenceFile = "/etc/sysctl.d/99-rpcd-hardening.conf";

    public static IReadOnlyList<LinuxSysctlFix> All =>
    [
        new("LNX-2001", "kernel.randomize_va_space", "Enable full ASLR",
            "Address Space Layout Randomization (kernel.randomize_va_space)",
            Localization.CoreText.L("Sec.LinuxSysctl.Aslr.Why"),
            Localization.CoreText.L("Sec.LinuxSysctl.Aslr.How"),
            Localization.CoreText.L("Sec.LinuxSysctl.Aslr.Done"),
            [("kernel.randomize_va_space", "2")]),

        new("LNX-2002", "kernel.kptr_restrict", "Hide kernel pointers",
            "Hide kernel pointers (kernel.kptr_restrict)",
            Localization.CoreText.L("Sec.LinuxSysctl.KptrRestrict.Why"),
            Localization.CoreText.L("Sec.LinuxSysctl.KptrRestrict.How"),
            Localization.CoreText.L("Sec.LinuxSysctl.KptrRestrict.Done"),
            [("kernel.kptr_restrict", "1")]),

        new("LNX-2003", "kernel.dmesg_restrict", "Restrict kernel log",
            "Restrict kernel log access (kernel.dmesg_restrict)",
            Localization.CoreText.L("Sec.LinuxSysctl.DmesgRestrict.Why"),
            Localization.CoreText.L("Sec.LinuxSysctl.DmesgRestrict.How"),
            Localization.CoreText.L("Sec.LinuxSysctl.DmesgRestrict.Done"),
            [("kernel.dmesg_restrict", "1")]),

        new("LNX-2004", "kernel.yama.ptrace_scope", "Restrict ptrace",
            "Restrict process tracing (kernel.yama.ptrace_scope)",
            Localization.CoreText.L("Sec.LinuxSysctl.PtraceScope.Why"),
            Localization.CoreText.L("Sec.LinuxSysctl.PtraceScope.How"),
            Localization.CoreText.L("Sec.LinuxSysctl.PtraceScope.Done"),
            [("kernel.yama.ptrace_scope", "1")]),

        new("LNX-2005", "fs.protected_hardlinks", "Protect hardlinks",
            "Protected hardlinks (fs.protected_hardlinks)",
            Localization.CoreText.L("Sec.LinuxSysctl.ProtectedHardlinks.Why"),
            Localization.CoreText.L("Sec.LinuxSysctl.ProtectedHardlinks.How"),
            Localization.CoreText.L("Sec.LinuxSysctl.ProtectedHardlinks.Done"),
            [("fs.protected_hardlinks", "1")]),

        new("LNX-2006", "fs.protected_symlinks", "Protect symlinks",
            "Protected symlinks (fs.protected_symlinks)",
            Localization.CoreText.L("Sec.LinuxSysctl.ProtectedSymlinks.Why"),
            Localization.CoreText.L("Sec.LinuxSysctl.ProtectedSymlinks.How"),
            Localization.CoreText.L("Sec.LinuxSysctl.ProtectedSymlinks.Done"),
            [("fs.protected_symlinks", "1")]),

        new("LNX-2007", "fs.suid_dumpable", "Disable SUID core dumps",
            "Disable SUID core dumps (fs.suid_dumpable)",
            Localization.CoreText.L("Sec.LinuxSysctl.SuidDumpable.Why"),
            Localization.CoreText.L("Sec.LinuxSysctl.SuidDumpable.How"),
            Localization.CoreText.L("Sec.LinuxSysctl.SuidDumpable.Done"),
            [("fs.suid_dumpable", "0")]),

        new("LNX-3001", "net.ipv4.tcp_syncookies", "Enable SYN cookies",
            "TCP SYN flood protection (net.ipv4.tcp_syncookies)",
            Localization.CoreText.L("Sec.LinuxSysctl.TcpSyncookies.Why"),
            Localization.CoreText.L("Sec.LinuxSysctl.TcpSyncookies.How"),
            Localization.CoreText.L("Sec.LinuxSysctl.TcpSyncookies.Done"),
            [("net.ipv4.tcp_syncookies", "1")]),

        new("LNX-3002", "net.ipv4.conf.all.rp_filter", "Enable RP filtering",
            "Reverse path filtering (net.ipv4.conf.all.rp_filter)",
            Localization.CoreText.L("Sec.LinuxSysctl.RpFilter.Why"),
            Localization.CoreText.L("Sec.LinuxSysctl.RpFilter.How"),
            Localization.CoreText.L("Sec.LinuxSysctl.RpFilter.Done"),
            [("net.ipv4.conf.all.rp_filter", "1"), ("net.ipv4.conf.default.rp_filter", "1")]),

        new("LNX-3003", "net.ipv4.conf.all.accept_redirects", "Ignore IPv4 redirects",
            "Ignore IPv4 ICMP redirects (net.ipv4.conf.all.accept_redirects)",
            Localization.CoreText.L("Sec.LinuxSysctl.Ipv4AcceptRedirects.Why"),
            Localization.CoreText.L("Sec.LinuxSysctl.Ipv4AcceptRedirects.How"),
            "Disabled accepting IPv4 ICMP redirects.",
            [("net.ipv4.conf.all.accept_redirects", "0"), ("net.ipv4.conf.default.accept_redirects", "0")]),

        new("LNX-3004", "net.ipv4.conf.all.send_redirects", "Disable redirect sending",
            "Disable IPv4 ICMP redirect sending (net.ipv4.conf.all.send_redirects)",
            Localization.CoreText.L("Sec.LinuxSysctl.Ipv4SendRedirects.Why"),
            Localization.CoreText.L("Sec.LinuxSysctl.Ipv4SendRedirects.How"),
            "Disabled sending IPv4 ICMP redirects.",
            [("net.ipv4.conf.all.send_redirects", "0"), ("net.ipv4.conf.default.send_redirects", "0")]),

        new("LNX-3005", "net.ipv4.ip_forward", "Disable IPv4 forwarding",
            "IPv4 packet forwarding disabled (net.ipv4.ip_forward)",
            Localization.CoreText.L("Sec.LinuxSysctl.Ipv4Forward.Why"),
            Localization.CoreText.L("Sec.LinuxSysctl.Ipv4Forward.How"),
            Localization.CoreText.L("Sec.LinuxSysctl.Ipv4Forward.Done"),
            [("net.ipv4.ip_forward", "0")]),

        new("LNX-3006", "net.ipv6.conf.all.accept_redirects", "Ignore IPv6 redirects",
            "Ignore IPv6 ICMP redirects (net.ipv6.conf.all.accept_redirects)",
            Localization.CoreText.L("Sec.LinuxSysctl.Ipv6AcceptRedirects.Why"),
            Localization.CoreText.L("Sec.LinuxSysctl.Ipv6AcceptRedirects.How"),
            "Disabled accepting IPv6 ICMP redirects.",
            [("net.ipv6.conf.all.accept_redirects", "0"), ("net.ipv6.conf.default.accept_redirects", "0")]),

        new("LNX-3007", "net.ipv4.conf.all.accept_source_route", "Ignore source routing",
            "Ignore IPv4 source-routed packets (net.ipv4.conf.all.accept_source_route)",
            Localization.CoreText.L("Sec.LinuxSysctl.Ipv4SourceRoute.Why"),
            Localization.CoreText.L("Sec.LinuxSysctl.Ipv4SourceRoute.How"),
            "Disabled accepting IPv4 source-routed packets.",
            [("net.ipv4.conf.all.accept_source_route", "0"), ("net.ipv4.conf.default.accept_source_route", "0")]),
    ];

    public static LinuxSysctlFix? Find(string? key) =>
        string.IsNullOrWhiteSpace(key) ? null : All.FirstOrDefault(f => string.Equals(f.Key, key.Trim(), StringComparison.Ordinal));

    public static LinuxSysctlFix? FindByFindingId(string? findingId) =>
        string.IsNullOrWhiteSpace(findingId) ? null : All.FirstOrDefault(f => string.Equals(f.FindingId, findingId.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>Converts a sysctl key like <c>fs.suid_dumpable</c> to <c>/proc/sys/fs/suid_dumpable</c>.</summary>
    public static string ProcSysPath(string sysctlName, string? root = null)
    {
        var rel = Path.Combine("proc", "sys", sysctlName.Replace('.', Path.DirectorySeparatorChar));
        return string.IsNullOrEmpty(root) ? "/" + rel.Replace('\\', '/') : Path.Combine(root, rel);
    }

    /// <summary>Applies <paramref name="fix"/> to <c>/proc/sys/...</c> and persists it to <c>/etc/sysctl.d/99-rpcd-hardening.conf</c>.</summary>
    public static (bool Ok, string? Error) Apply(LinuxSysctlFix fix, string? root = null)
    {
        foreach (var (name, value) in fix.Assignments)
        {
            var procPath = ProcSysPath(name, root);
            if (!File.Exists(procPath))
                return (false, Localization.CoreText.L("Sec.LinuxSysctl.ErrNotAvailable", name, procPath));
            File.WriteAllText(procPath, value + "\n");
            var readBack = File.ReadAllText(procPath).Trim();
            if (!string.Equals(readBack, value, StringComparison.Ordinal))
                return (false, Localization.CoreText.L("Sec.LinuxSysctl.ErrReadBackMismatch", name, readBack, value));
        }

        var confPath = string.IsNullOrEmpty(root)
            ? PersistenceFile
            : Path.Combine(root, PersistenceFile.TrimStart('/').Replace('/', Path.DirectorySeparatorChar));
        UpsertSysctlConf(confPath, fix.Assignments);
        return (true, null);
    }

    /// <summary>Updates or appends the given <c>key = value</c> lines in <paramref name="confPath"/> atomically.</summary>
    public static void UpsertSysctlConf(string confPath, IReadOnlyList<(string SysctlName, string Value)> assignments)
    {
        var dir = Path.GetDirectoryName(confPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        var lines = File.Exists(confPath)
            ? File.ReadAllLines(confPath).ToList()
            : ["# Managed by Remote PC Diagnostics security hardening"];

        var byName = assignments.ToDictionary(a => a.SysctlName, a => a.Value, StringComparer.Ordinal);
        var updated = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < lines.Count; i++)
        {
            var trimmed = lines[i].Trim();
            if (trimmed.Length == 0 || trimmed[0] == '#') continue;
            var eq = trimmed.IndexOf('=');
            if (eq <= 0) continue;
            var existingKey = trimmed[..eq].Trim();
            if (byName.TryGetValue(existingKey, out var newVal))
            {
                lines[i] = $"{existingKey} = {newVal}";
                updated.Add(existingKey);
            }
        }
        foreach (var (name, value) in assignments)
        {
            if (updated.Add(name))
                lines.Add($"{name} = {value}");
        }

        var tmp = confPath + ".tmp";
        File.WriteAllText(tmp, string.Join("\n", lines) + "\n");
        File.Move(tmp, confPath, overwrite: true);
    }
}
