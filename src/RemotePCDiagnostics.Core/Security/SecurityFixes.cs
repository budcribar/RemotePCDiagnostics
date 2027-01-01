using System.Globalization;

namespace RemotePCDiagnostics.Core.Security;

/// <summary>One security setting this app can turn on (and put back). All text is end-user friendly.</summary>
/// <param name="Key">Stable id: the <see cref="Areas.AreaAction.Target"/> of the fix and the change journal's target. Never rename.</param>
/// <param name="DefaultOn">Ticked by default in the fix list; false for a fix that can get in the way (guest logons and old NAS drives).</param>
public sealed record SecurityFix(string Key, string Label, string ButtonText, string WhatItIs, string WhatHappens, string? Caveat, string Done, bool DefaultOn = true, bool RestartNeeded = false);

/// <summary>
/// The fixed set of security settings the Security essentials check offers to change. The Agent reads, applies and restores them in C#
/// (<see cref="AgentSecuritySettings"/>) from the constants here; a journaled previous value is parsed and validated
/// (<see cref="ParsePrevious"/>) before the Agent uses it.
/// </summary>
public static class SecurityFixes
{
    public const string Pua = "pua", NetworkProtection = "network-protection", CloudProtection = "cloud-protection", AsrRules = "asr", Llmnr = "llmnr", AutoRun = "autorun", GuestLogons = "guest-logons";
    public const string NoLmHash = "no-lm-hash", SmbPlaintextPassword = "smb-plaintext-password", WDigest = "wdigest",
        PrintNightmareInstall = "print-nightmare-install", PrintNightmareUpdate = "print-nightmare-update",
        FirewallDomain = "firewall-domain", FirewallDomainInbound = "firewall-domain-inbound",
        FirewallPrivate = "firewall-private", FirewallPrivateInbound = "firewall-private-inbound",
        FirewallPublic = "firewall-public", FirewallPublicInbound = "firewall-public-inbound",
        Vbs = "vbs", Hvci = "hvci",
        AccountLockout = "account-lockout", ReversibleEncryption = "reversible-encryption", SmbV1 = "smbv1";

    /// <summary>Attack Surface Reduction rules that rarely get in a home user's way (the ones Microsoft suggests starting with).</summary>
    public static IReadOnlyList<(string Id, string Name)> SafeAsrRules =>
    [
        ("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", Localization.CoreText.L("Sec.Asr.Lsass")),
        ("56a863a9-875e-4185-98a7-b882c64b5ce5", Localization.CoreText.L("Sec.Asr.Drivers")),
        ("5beb7efe-fd9a-4556-801d-275e5ffc04cc", Localization.CoreText.L("Sec.Asr.ObfuscatedScripts")),
        ("d4f940ab-401b-4efc-aadc-ad5f3c50688a", Localization.CoreText.L("Sec.Asr.OfficeChildProcess")),
        ("be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", Localization.CoreText.L("Sec.Asr.EmailWebmail")),
    ];

    public const string LlmnrKey = @"HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
    public const string LlmnrValue = "EnableMulticast";
    public const string AutoRunKey = @"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
    public const string AutoRunValue = "NoDriveTypeAutoRun";
    /// <summary>The same policy for the signed-in user; the machine value (<see cref="AutoRunKey"/>) wins when both are set.</summary>
    public const string AutoRunUserKey = @"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
    /// <summary>Policy NoDriveAutoRun: bit 0 = A: … bit 25 = Z:, a set bit turns AutoRun off for that drive letter.</summary>
    public const string AutoRunLettersValue = "NoDriveAutoRun";
    /// <summary>0xFF: AutoRun off on every kind of drive.</summary>
    public const int AutoRunAllDrives = 255;
    /// <summary>Policy "Enable insecure guest logons" (Lanman Workstation): 0 = off.</summary>
    public const string GuestKey = @"HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation";
    public const string GuestValue = "AllowInsecureGuestAuth";

    // Additional HomeAuditProfile registry policies (all REG_DWORD under HKLM).
    public const string NoLmHashKey = @"HKLM:\SYSTEM\CurrentControlSet\Control\Lsa";
    public const string NoLmHashValue = "NoLMHash";
    public const string SmbPlaintextKey = @"HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters";
    public const string SmbPlaintextValue = "EnablePlainTextPassword";
    public const string WDigestKey = @"HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";
    public const string WDigestValue = "UseLogonCredential";
    public const string PointAndPrintKey = @"HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint";
    public const string PointAndPrintInstallValue = "NoWarningNoElevationOnInstall";
    public const string PointAndPrintUpdateValue = "UpdatePromptSettings";
    public const string FirewallDomainKey = @"HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile";
    public const string FirewallPrivateKey = @"HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile";
    public const string FirewallPublicKey = @"HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile";
    public const string FirewallEnableValue = "EnableFirewall";
    public const string FirewallInboundValue = "DefaultInboundAction";
    public const string VbsKey = @"HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard";
    public const string VbsValue = "EnableVirtualizationBasedSecurity";
    public const string HvciKey = @"HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity";
    public const string HvciValue = "Enabled";
    public const int RecommendedLockoutThreshold = 10;

    public static IReadOnlyList<SecurityFix> All =>
    [
        new(Pua, "Potentially unwanted app blocking", Localization.CoreText.L("Sec.Pua.Button"),
            Localization.CoreText.L("Sec.Pua.Why"),
            Localization.CoreText.L("Sec.Pua.How"),
            Localization.CoreText.L("Sec.Pua.Note"),
            Localization.CoreText.L("Sec.Pua.Done")),
        new(NetworkProtection, "Network protection", Localization.CoreText.L("Sec.NetworkProtection.Button"),
            Localization.CoreText.L("Sec.NetworkProtection.Why"),
            Localization.CoreText.L("Sec.NetworkProtection.How"),
            Localization.CoreText.L("Sec.NetworkProtection.Note"),
            Localization.CoreText.L("Sec.NetworkProtection.Done")),
        new(CloudProtection, "Cloud-delivered protection", Localization.CoreText.L("Sec.CloudProtection.Button"),
            Localization.CoreText.L("Sec.CloudProtection.Why"),
            Localization.CoreText.L("Sec.CloudProtection.How"),
            Localization.CoreText.L("Sec.CloudProtection.Note"),
            Localization.CoreText.L("Sec.CloudProtection.Done")),
        new(AsrRules, "Attack Surface Reduction rules", Localization.CoreText.L("Sec.AsrRules.Button"),
            Localization.CoreText.L("Sec.AsrRules.Why"),
            "Turns on 5 Microsoft Defender rules: " + string.Join("; ", SafeAsrRules.Select(r => r.Name)) + ".",
            Localization.CoreText.L("Sec.AsrRules.Note"),
            Localization.CoreText.L("Sec.AsrRules.Done")),
        new(Llmnr, "Local name lookups (LLMNR)", Localization.CoreText.L("Sec.Llmnr.Button"),
            Localization.CoreText.L("Sec.Llmnr.Why"),
            Localization.CoreText.L("Sec.Llmnr.How"),
            null,
            Localization.CoreText.L("Sec.Llmnr.Done")),
        new(AutoRun, "AutoRun for drives", Localization.CoreText.L("Sec.AutoRun.Button"),
            Localization.CoreText.L("Sec.AutoRun.Why"),
            Localization.CoreText.L("Sec.AutoRun.How"),
            null,
            Localization.CoreText.L("Sec.AutoRun.Done")),
        new(GuestLogons, "Network drive guest logons", Localization.CoreText.L("Sec.GuestLogons.Button"),
            Localization.CoreText.L("Sec.GuestLogons.Why"),
            Localization.CoreText.L("Sec.GuestLogons.How"),
            Localization.CoreText.L("Sec.GuestLogons.Note"),
            Localization.CoreText.L("Sec.GuestLogons.Done"), DefaultOn: false),
        new(NoLmHash, "LAN Manager password hashes", Localization.CoreText.L("Sec.NoLmHash.Button"),
            Localization.CoreText.L("Sec.NoLmHash.Why"),
            Localization.CoreText.L("Sec.NoLmHash.How"),
            null,
            Localization.CoreText.L("Sec.NoLmHash.Done")),
        new(SmbPlaintextPassword, "Unencrypted SMB passwords", Localization.CoreText.L("Sec.SmbPlaintext.Button"),
            Localization.CoreText.L("Sec.SmbPlaintext.Why"),
            Localization.CoreText.L("Sec.SmbPlaintext.How"),
            null,
            Localization.CoreText.L("Sec.SmbPlaintext.Done")),
        new(WDigest, "WDigest plaintext credentials", Localization.CoreText.L("Sec.WDigest.Button"),
            Localization.CoreText.L("Sec.WDigest.Why"),
            Localization.CoreText.L("Sec.WDigest.How"),
            null,
            Localization.CoreText.L("Sec.WDigest.Done")),
        new(PrintNightmareInstall, "Point and Print driver installs", Localization.CoreText.L("Sec.PrintNightmareInstall.Button"),
            Localization.CoreText.L("Sec.PrintNightmareInstall.Why"),
            Localization.CoreText.L("Sec.PrintNightmareInstall.How"),
            null,
            Localization.CoreText.L("Sec.PrintNightmareInstall.Done")),
        new(PrintNightmareUpdate, "Point and Print driver updates", Localization.CoreText.L("Sec.PrintNightmareUpdate.Button"),
            Localization.CoreText.L("Sec.PrintNightmareUpdate.Why"),
            Localization.CoreText.L("Sec.PrintNightmareUpdate.How"),
            null,
            Localization.CoreText.L("Sec.PrintNightmareUpdate.Done")),
        new(FirewallDomain, "Windows Firewall (Domain)", Localization.CoreText.L("Sec.FirewallDomain.Button"),
            Localization.CoreText.L("Sec.FirewallDomain.Why"),
            Localization.CoreText.L("Sec.FirewallDomain.How"),
            null,
            Localization.CoreText.L("Sec.FirewallDomain.Done")),
        new(FirewallDomainInbound, "Firewall inbound blocking (Domain)", Localization.CoreText.L("Sec.FirewallDomainInbound.Button"),
            Localization.CoreText.L("Sec.FirewallDomainInbound.Why"),
            Localization.CoreText.L("Sec.FirewallDomainInbound.How"),
            null,
            Localization.CoreText.L("Sec.FirewallDomainInbound.Done")),
        new(FirewallPrivate, "Windows Firewall (Private)", Localization.CoreText.L("Sec.FirewallPrivate.Button"),
            Localization.CoreText.L("Sec.FirewallPrivate.Why"),
            Localization.CoreText.L("Sec.FirewallPrivate.How"),
            null,
            Localization.CoreText.L("Sec.FirewallPrivate.Done")),
        new(FirewallPrivateInbound, "Firewall inbound blocking (Private)", Localization.CoreText.L("Sec.FirewallPrivateInbound.Button"),
            Localization.CoreText.L("Sec.FirewallPrivateInbound.Why"),
            Localization.CoreText.L("Sec.FirewallPrivateInbound.How"),
            null,
            Localization.CoreText.L("Sec.FirewallPrivateInbound.Done")),
        new(FirewallPublic, "Windows Firewall (Public)", Localization.CoreText.L("Sec.FirewallPublic.Button"),
            Localization.CoreText.L("Sec.FirewallPublic.Why"),
            Localization.CoreText.L("Sec.FirewallPublic.How"),
            null,
            Localization.CoreText.L("Sec.FirewallPublic.Done")),
        new(FirewallPublicInbound, "Firewall inbound blocking (Public)", Localization.CoreText.L("Sec.FirewallPublicInbound.Button"),
            Localization.CoreText.L("Sec.FirewallPublicInbound.Why"),
            Localization.CoreText.L("Sec.FirewallPublicInbound.How"),
            null,
            Localization.CoreText.L("Sec.FirewallPublicInbound.Done")),
        new(Vbs, "Virtualization-based security (VBS)", Localization.CoreText.L("Sec.Vbs.Button"),
            Localization.CoreText.L("Sec.Vbs.Why"),
            Localization.CoreText.L("Sec.Vbs.How"),
            Localization.CoreText.L("Sec.Vbs.Note"),
            Localization.CoreText.L("Sec.Vbs.Done"), DefaultOn: false, RestartNeeded: true),
        new(Hvci, "Memory integrity (HVCI)", Localization.CoreText.L("Sec.Hvci.Button"),
            Localization.CoreText.L("Sec.Hvci.Why"),
            Localization.CoreText.L("Sec.Hvci.How"),
            Localization.CoreText.L("Sec.Hvci.Note"),
            Localization.CoreText.L("Sec.Hvci.Done"), DefaultOn: false, RestartNeeded: true),
        new(AccountLockout, "Account lockout threshold", Localization.CoreText.L("Sec.AccountLockout.Button"),
            Localization.CoreText.L("Sec.AccountLockout.Why"),
            Localization.CoreText.L("Sec.AccountLockout.How"),
            Localization.CoreText.L("Sec.AccountLockout.Note"),
            Localization.CoreText.L("Sec.AccountLockout.Done"), DefaultOn: false),
        new(ReversibleEncryption, "Reversible password encryption", Localization.CoreText.L("Sec.ReversibleEncryption.Button"),
            Localization.CoreText.L("Sec.ReversibleEncryption.Why"),
            Localization.CoreText.L("Sec.ReversibleEncryption.How"),
            null,
            Localization.CoreText.L("Sec.ReversibleEncryption.Done")),
        new(SmbV1, "SMBv1 file sharing", Localization.CoreText.L("Sec.SmbV1.Button"),
            Localization.CoreText.L("Sec.SmbV1.Why"),
            Localization.CoreText.L("Sec.SmbV1.How"),
            Localization.CoreText.L("Sec.SmbV1.Note"),
            Localization.CoreText.L("Sec.SmbV1.Done"), DefaultOn: false, RestartNeeded: true),
    ];

    public static SecurityFix? Find(string? key) => All.FirstOrDefault(f => string.Equals(f.Key, key, StringComparison.OrdinalIgnoreCase));

    /// <summary>A journaled previous value: one number ("2"), "" (the registry value didn't exist), or for ASR "guid=action;guid=" (empty = rule not set).</summary>
    public sealed record Previous(long? Value, IReadOnlyList<(string Id, int? Action)> Rules);

    /// <summary>Validates a journaled value for <paramref name="key"/>; null when it isn't one this app wrote.</summary>
    public static Previous? ParsePrevious(string key, string? text)
    {
        text = (text ?? "").Trim();
        switch (Find(key)?.Key)
        {
            case Pua or NetworkProtection or CloudProtection:
                return int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) && n is >= 0 and <= 6 ? new(n, []) : null;
            case Llmnr or AutoRun or GuestLogons
                or NoLmHash or SmbPlaintextPassword or WDigest
                or PrintNightmareInstall or PrintNightmareUpdate
                or FirewallDomain or FirewallDomainInbound
                or FirewallPrivate or FirewallPrivateInbound
                or FirewallPublic or FirewallPublicInbound
                or Vbs or Hvci:
                if (text.Length == 0) return new(null, []);
                return long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var d) && d is >= 0 and <= uint.MaxValue ? new(d, []) : null;
            case AccountLockout:
                return int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var threshold) && threshold is >= 0 and <= 999 ? new(threshold, []) : null;
            case ReversibleEncryption or SmbV1:
                return int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var flag) && flag is 0 or 1 ? new(flag, []) : null;
            case AsrRules:
                var rules = new List<(string, int?)>();
                foreach (var part in text.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    var eq = part.IndexOf('=');
                    if (eq <= 0) return null;
                    var id = part[..eq].ToLowerInvariant();
                    if (!SafeAsrRules.Any(r => r.Id == id)) return null;
                    var a = part[(eq + 1)..];
                    if (a.Length == 0) rules.Add((id, null));
                    else if (int.TryParse(a, NumberStyles.Integer, CultureInfo.InvariantCulture, out var act) && act is >= 0 and <= 6) rules.Add((id, act));
                    else return null;
                }
                return rules.Count > 0 ? new(null, rules) : null;
            default:
                return null;
        }
    }
}
