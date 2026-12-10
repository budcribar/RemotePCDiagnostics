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

    public static readonly IReadOnlyList<LinuxSysctlFix> All =
    [
        new("LNX-2001", "kernel.randomize_va_space", "Enable full ASLR",
            "Address Space Layout Randomization (kernel.randomize_va_space)",
            "Randomizes memory layout for programs and libraries so memory-corruption exploits are much harder to pull off.",
            "Sets kernel.randomize_va_space = 2 immediately and saves it in /etc/sysctl.d/99-rpcd-hardening.conf.",
            "Enabled full ASLR (kernel.randomize_va_space = 2).",
            [("kernel.randomize_va_space", "2")]),

        new("LNX-2002", "kernel.kptr_restrict", "Hide kernel pointers",
            "Hide kernel pointers (kernel.kptr_restrict)",
            "Prevents unprivileged programs from reading kernel memory addresses from /proc.",
            "Sets kernel.kptr_restrict = 1 immediately and saves it in /etc/sysctl.d/99-rpcd-hardening.conf.",
            "Restricted kernel pointer exposure (kernel.kptr_restrict = 1).",
            [("kernel.kptr_restrict", "1")]),

        new("LNX-2003", "kernel.dmesg_restrict", "Restrict kernel log",
            "Restrict kernel log access (kernel.dmesg_restrict)",
            "Limits reading the kernel ring buffer (dmesg) to privileged accounts.",
            "Sets kernel.dmesg_restrict = 1 immediately and saves it in /etc/sysctl.d/99-rpcd-hardening.conf.",
            "Restricted kernel log access (kernel.dmesg_restrict = 1).",
            [("kernel.dmesg_restrict", "1")]),

        new("LNX-2004", "kernel.yama.ptrace_scope", "Restrict ptrace",
            "Restrict process tracing (kernel.yama.ptrace_scope)",
            "Prevents arbitrary processes from attaching to and inspecting the memory of other user processes.",
            "Sets kernel.yama.ptrace_scope = 1 immediately and saves it in /etc/sysctl.d/99-rpcd-hardening.conf.",
            "Restricted process tracing (kernel.yama.ptrace_scope = 1).",
            [("kernel.yama.ptrace_scope", "1")]),

        new("LNX-2005", "fs.protected_hardlinks", "Protect hardlinks",
            "Protected hardlinks (fs.protected_hardlinks)",
            "Blocks users from creating hardlinks to files they do not own or cannot read/write.",
            "Sets fs.protected_hardlinks = 1 immediately and saves it in /etc/sysctl.d/99-rpcd-hardening.conf.",
            "Enabled protected hardlinks (fs.protected_hardlinks = 1).",
            [("fs.protected_hardlinks", "1")]),

        new("LNX-2006", "fs.protected_symlinks", "Protect symlinks",
            "Protected symlinks (fs.protected_symlinks)",
            "Blocks following untrusted symlinks inside world-writable sticky directories like /tmp.",
            "Sets fs.protected_symlinks = 1 immediately and saves it in /etc/sysctl.d/99-rpcd-hardening.conf.",
            "Enabled protected symlinks (fs.protected_symlinks = 1).",
            [("fs.protected_symlinks", "1")]),

        new("LNX-2007", "fs.suid_dumpable", "Disable SUID core dumps",
            "Disable SUID core dumps (fs.suid_dumpable)",
            "Prevents privileged (setuid) programs from writing core dumps that could leak sensitive memory to disk.",
            "Sets fs.suid_dumpable = 0 immediately and saves it in /etc/sysctl.d/99-rpcd-hardening.conf.",
            "Disabled SUID core dumps (fs.suid_dumpable = 0).",
            [("fs.suid_dumpable", "0")]),

        new("LNX-3001", "net.ipv4.tcp_syncookies", "Enable SYN cookies",
            "TCP SYN flood protection (net.ipv4.tcp_syncookies)",
            "Protects the TCP stack from SYN flood denial-of-service attacks.",
            "Sets net.ipv4.tcp_syncookies = 1 immediately and saves it in /etc/sysctl.d/99-rpcd-hardening.conf.",
            "Enabled TCP SYN flood protection (net.ipv4.tcp_syncookies = 1).",
            [("net.ipv4.tcp_syncookies", "1")]),

        new("LNX-3002", "net.ipv4.conf.all.rp_filter", "Enable RP filtering",
            "Reverse path filtering (net.ipv4.conf.all.rp_filter)",
            "Drops incoming packets with spoofed source IP addresses that don't match the routing table.",
            "Sets net.ipv4.conf.all.rp_filter = 1 and net.ipv4.conf.default.rp_filter = 1 immediately and saves them in /etc/sysctl.d/99-rpcd-hardening.conf.",
            "Enabled reverse path filtering (rp_filter = 1).",
            [("net.ipv4.conf.all.rp_filter", "1"), ("net.ipv4.conf.default.rp_filter", "1")]),

        new("LNX-3003", "net.ipv4.conf.all.accept_redirects", "Ignore IPv4 redirects",
            "Ignore IPv4 ICMP redirects (net.ipv4.conf.all.accept_redirects)",
            "Prevents untrusted devices on the local network from altering this computer's IPv4 routing table via ICMP redirects.",
            "Sets net.ipv4.conf.all.accept_redirects = 0 and net.ipv4.conf.default.accept_redirects = 0 immediately and saves them in /etc/sysctl.d/99-rpcd-hardening.conf.",
            "Disabled accepting IPv4 ICMP redirects.",
            [("net.ipv4.conf.all.accept_redirects", "0"), ("net.ipv4.conf.default.accept_redirects", "0")]),

        new("LNX-3004", "net.ipv4.conf.all.send_redirects", "Disable redirect sending",
            "Disable IPv4 ICMP redirect sending (net.ipv4.conf.all.send_redirects)",
            "Stops this workstation from sending IPv4 ICMP routing redirects (only needed on dedicated routers).",
            "Sets net.ipv4.conf.all.send_redirects = 0 and net.ipv4.conf.default.send_redirects = 0 immediately and saves them in /etc/sysctl.d/99-rpcd-hardening.conf.",
            "Disabled sending IPv4 ICMP redirects.",
            [("net.ipv4.conf.all.send_redirects", "0"), ("net.ipv4.conf.default.send_redirects", "0")]),

        new("LNX-3005", "net.ipv4.ip_forward", "Disable IPv4 forwarding",
            "IPv4 packet forwarding disabled (net.ipv4.ip_forward)",
            "Prevents this workstation from forwarding IPv4 traffic between network interfaces.",
            "Sets net.ipv4.ip_forward = 0 immediately and saves it in /etc/sysctl.d/99-rpcd-hardening.conf.",
            "Disabled IPv4 packet forwarding (net.ipv4.ip_forward = 0).",
            [("net.ipv4.ip_forward", "0")]),

        new("LNX-3006", "net.ipv6.conf.all.accept_redirects", "Ignore IPv6 redirects",
            "Ignore IPv6 ICMP redirects (net.ipv6.conf.all.accept_redirects)",
            "Prevents untrusted devices on the local network from altering this computer's IPv6 routing table via ICMP redirects.",
            "Sets net.ipv6.conf.all.accept_redirects = 0 and net.ipv6.conf.default.accept_redirects = 0 immediately and saves them in /etc/sysctl.d/99-rpcd-hardening.conf.",
            "Disabled accepting IPv6 ICMP redirects.",
            [("net.ipv6.conf.all.accept_redirects", "0"), ("net.ipv6.conf.default.accept_redirects", "0")]),

        new("LNX-3007", "net.ipv4.conf.all.accept_source_route", "Ignore source routing",
            "Ignore IPv4 source-routed packets (net.ipv4.conf.all.accept_source_route)",
            "Blocks legacy source-routed IPv4 packets that can bypass network routing controls.",
            "Sets net.ipv4.conf.all.accept_source_route = 0 and net.ipv4.conf.default.accept_source_route = 0 immediately and saves them in /etc/sysctl.d/99-rpcd-hardening.conf.",
            "Disabled accepting IPv4 source-routed packets.",
            [("net.ipv4.conf.all.accept_source_route", "0"), ("net.ipv4.conf.default.accept_source_route", "0")]),
    ];

    private static readonly Dictionary<string, LinuxSysctlFix> ByKey = All.ToDictionary(f => f.Key, StringComparer.Ordinal);
    private static readonly Dictionary<string, LinuxSysctlFix> ByFindingId = All.ToDictionary(f => f.FindingId, StringComparer.OrdinalIgnoreCase);

    public static LinuxSysctlFix? Find(string? key) =>
        string.IsNullOrWhiteSpace(key) ? null : ByKey.GetValueOrDefault(key.Trim());

    public static LinuxSysctlFix? FindByFindingId(string? findingId) =>
        string.IsNullOrWhiteSpace(findingId) ? null : ByFindingId.GetValueOrDefault(findingId.Trim());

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
                return (false, $"Kernel setting '{name}' is not available on this computer ({procPath} does not exist).");
            File.WriteAllText(procPath, value + "\n");
            var readBack = File.ReadAllText(procPath).Trim();
            if (!string.Equals(readBack, value, StringComparison.Ordinal))
                return (false, $"The kernel kept '{name}' as '{readBack}' instead of '{value}'.");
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
