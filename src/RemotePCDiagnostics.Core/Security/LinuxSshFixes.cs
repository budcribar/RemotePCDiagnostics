namespace RemotePCDiagnostics.Core.Security;

/// <summary>One Linux SSH server hardening setting that the root Agent can persist in <see cref="LinuxSshFixes.PersistenceFile"/>.</summary>
public sealed record LinuxSshFix(
    string FindingId,
    string Key,
    string Value,
    string ButtonText,
    string Label,
    string WhatItIs,
    string WhatWillHappen,
    string DoneMessage);

/// <summary>
/// Allowlisted SSH server (<c>sshd</c>) hardening fixes for <see cref="SecurityAuditFixes"/> on Linux.
/// Writes to <c>/etc/ssh/sshd_config.d/00-rpcd-hardening.conf</c> (sshd uses first-match-wins, so <c>00-</c> overrides later defaults).
/// </summary>
public static class LinuxSshFixes
{
    public const string PersistenceFile = "/etc/ssh/sshd_config.d/00-rpcd-hardening.conf";
    public const string AptAutoUpgradesFile = "/etc/apt/apt.conf.d/20auto-upgrades";

    public static IReadOnlyList<LinuxSshFix> All =>
    [
        new("LNX-4002", "PermitRootLogin", "prohibit-password", "Restrict root SSH login",
            "SSH PermitRootLogin",
            Localization.CoreText.L("Sec.LinuxSsh.PermitRootLogin.Why"),
            Localization.CoreText.L("Sec.LinuxSsh.PermitRootLogin.How", PersistenceFile),
            Localization.CoreText.L("Sec.LinuxSsh.PermitRootLogin.Done")),
        new("LNX-4003", "PermitEmptyPasswords", "no", "Disable empty SSH passwords",
            "SSH PermitEmptyPasswords",
            Localization.CoreText.L("Sec.LinuxSsh.PermitEmptyPasswords.Why"),
            Localization.CoreText.L("Sec.LinuxSsh.PermitEmptyPasswords.How", PersistenceFile),
            Localization.CoreText.L("Sec.LinuxSsh.PermitEmptyPasswords.Done")),
        new("LNX-4004", "X11Forwarding", "no", "Disable SSH X11 forwarding",
            "SSH X11Forwarding",
            Localization.CoreText.L("Sec.LinuxSsh.X11Forwarding.Why"),
            Localization.CoreText.L("Sec.LinuxSsh.X11Forwarding.How", PersistenceFile),
            Localization.CoreText.L("Sec.LinuxSsh.X11Forwarding.Done")),
    ];

    public static LinuxSshFix? Find(string? key) =>
        string.IsNullOrWhiteSpace(key) ? null : All.FirstOrDefault(f => string.Equals(f.Key, key.Trim(), StringComparison.OrdinalIgnoreCase));

    public static LinuxSshFix? FindByFindingId(string? findingId) =>
        string.IsNullOrWhiteSpace(findingId) ? null : All.FirstOrDefault(f => string.Equals(f.FindingId, findingId.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>Updates or appends <c>Key Value</c> in <see cref="PersistenceFile"/> atomically.</summary>
    public static (bool Ok, string? Error) Apply(LinuxSshFix fix, string? root = null)
    {
        var confPath = string.IsNullOrEmpty(root)
            ? PersistenceFile
            : Path.Combine(root, PersistenceFile.TrimStart('/').Replace('/', Path.DirectorySeparatorChar));

        var dir = Path.GetDirectoryName(confPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        var lines = File.Exists(confPath)
            ? File.ReadAllLines(confPath).ToList()
            : ["# Managed by Remote PC Diagnostics SSH hardening"];

        var replaced = false;
        for (var i = 0; i < lines.Count; i++)
        {
            var trimmed = lines[i].Trim();
            if (trimmed.Length == 0 || trimmed[0] == '#') continue;
            var parts = trimmed.Split([' ', '\t', '='], 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 1 && string.Equals(parts[0], fix.Key, StringComparison.OrdinalIgnoreCase))
            {
                lines[i] = $"{fix.Key} {fix.Value}";
                replaced = true;
                break;
            }
        }
        if (!replaced)
            lines.Add($"{fix.Key} {fix.Value}");

        var tmp = confPath + ".tmp";
        File.WriteAllText(tmp, string.Join('\n', lines) + "\n");
        File.Move(tmp, confPath, overwrite: true);
        return (true, null);
    }

    /// <summary>Writes <c>/etc/apt/apt.conf.d/20auto-upgrades</c> to enable daily apt list updates and unattended security upgrades.</summary>
    public static (bool Ok, string? Error) EnableAptAutoUpgrades(string? root = null)
    {
        var confPath = string.IsNullOrEmpty(root)
            ? AptAutoUpgradesFile
            : Path.Combine(root, AptAutoUpgradesFile.TrimStart('/').Replace('/', Path.DirectorySeparatorChar));

        var dir = Path.GetDirectoryName(confPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        var lines = File.Exists(confPath) ? File.ReadAllLines(confPath).ToList() : [];
        foreach (var (key, value) in new[]
        {
            ("APT::Periodic::Update-Package-Lists", "1"),
            ("APT::Periodic::Unattended-Upgrade", "1"),
        })
        {
            var setting = $"{key} \"{value}\";";
            var found = false;
            for (var i = 0; i < lines.Count; i++)
            {
                var line = lines[i].TrimStart();
                if (!line.StartsWith(key + " ", StringComparison.Ordinal) && !line.StartsWith(key + "\t", StringComparison.Ordinal)) continue;
                lines[i] = setting;
                found = true;
            }
            if (!found) lines.Add(setting);
        }

        var tmp = confPath + ".tmp";
        File.WriteAllText(tmp, string.Join('\n', lines) + "\n");
        File.Move(tmp, confPath, overwrite: true);
        return (true, null);
    }
}
