using System.Globalization;

namespace RemotePCDiagnostics.Core.Security;

/// <summary>One security setting this app can turn on (and put back). All text is end-user friendly.</summary>
/// <param name="Key">Stable id: the <see cref="Areas.AreaAction.Target"/> of the fix and the change journal's target. Never rename.</param>
/// <param name="DefaultOn">Ticked by default in the fix list; false for a fix that can get in the way (guest logons and old NAS drives).</param>
public sealed record SecurityFix(string Key, string Label, string ButtonText, string WhatItIs, string WhatHappens, string? Caveat, string Done, string UndoDone, bool DefaultOn = true, bool RestartNeeded = false);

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
    public static readonly IReadOnlyList<(string Id, string Name)> SafeAsrRules =
    [
        ("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "Block password theft from the Windows sign-in process (LSASS)"),
        ("56a863a9-875e-4185-98a7-b882c64b5ce5", "Block abuse of vulnerable signed drivers"),
        ("5beb7efe-fd9a-4556-801d-275e5ffc04cc", "Block scripts that hide what they do (obfuscated)"),
        ("d4f940ab-401b-4efc-aadc-ad5f3c50688a", "Block Office apps from starting other programs"),
        ("be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "Block programs in email attachments and webmail"),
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

    public static readonly IReadOnlyList<SecurityFix> All =
    [
        new(Pua, "Potentially unwanted app blocking", "Turn on PUA blocking",
            "Microsoft Defender can block adware, browser hijackers and junk bundled with free downloads.",
            "Turns on Defender's potentially unwanted app (PUA) blocking (the Settings toggle under Windows Security > App & browser control > Reputation-based protection).",
            "Some download helpers and toolbars may be blocked; you can allow one in Windows Security > Protection history.",
            "Turned on potentially unwanted app blocking.", "Potentially unwanted app blocking is back to how it was."),
        new(NetworkProtection, "Network protection", "Turn on network protection",
            "Network protection stops every app, not just Edge, from connecting to known phishing and malware sites.",
            "Turns on Microsoft Defender network protection.",
            "A site Microsoft rates as dangerous is blocked in every browser and app.",
            "Turned on network protection.", "Network protection is back to how it was."),
        new(CloudProtection, "Cloud-delivered protection", "Turn on cloud-delivered protection",
            "Microsoft Defender checks suspicious files against Microsoft's cloud threat intelligence in real time to block brand-new malware before definition updates arrive.",
            "Turns on Microsoft Defender cloud-delivered protection (Advanced MAPS reporting).",
            "If Tamper Protection is already on, Windows may require switching this on locally in Windows Security > Virus & threat protection > Manage settings.",
            "Turned on cloud-delivered protection.", "Cloud-delivered protection is back to how it was."),
        new(AsrRules, "Attack Surface Reduction rules", "Turn on 5 protection rules",
            "Attack Surface Reduction rules block the most common ways malware gets in: Office macros starting programs, disguised scripts, email attachments, and password theft. Windows doesn't turn them on by itself.",
            "Turns on 5 Microsoft Defender rules: " + string.Join("; ", SafeAsrRules.Select(r => r.Name)) + ".",
            "Rarely, an Office add-in or an old script tool is blocked; Windows Security shows a notice when that happens.",
            "Turned on 5 Attack Surface Reduction rules.", "Attack Surface Reduction rules are back to how they were."),
        new(Llmnr, "Local name lookups (LLMNR)", "Turn off LLMNR",
            "LLMNR is an old way of finding PCs by name on a local network. On public Wi-Fi, an attacker can answer these lookups and capture your sign-in details.",
            "Turns off LLMNR with the Windows policy (EnableMulticast = 0). Normal DNS keeps working.",
            null,
            "Turned off LLMNR.", "LLMNR is back to how it was."),
        new(AutoRun, "AutoRun for drives", "Turn off AutoRun",
            "Windows can start a program automatically when a USB stick or disc is inserted, which is a way malware spreads.",
            "Turns off AutoRun on all drives (policy NoDriveTypeAutoRun = 255). You can still open a drive yourself in File Explorer.",
            null,
            "Turned off AutoRun for all drives.", "AutoRun is back to how it was."),
        new(GuestLogons, "Network drive guest logons", "Turn off insecure guest logons",
            "Guest logons let this PC open shared folders without a password. Someone on the same network can pretend to be that shared folder and send this PC harmful files.",
            "Turns off insecure guest logons with the Windows policy (AllowInsecureGuestAuth = 0), so shared folders need a user name and password.",
            "An older network drive (NAS) that only allows guest access stops opening until you set a password on it. Not ticked by default for that reason.",
            "Turned off insecure guest logons.", "Insecure guest logons are back to how they were.", DefaultOn: false),
        new(NoLmHash, "LAN Manager password hashes", "Stop storing LM password hashes",
            "Older LAN Manager (LM) password hashes are weak and can be cracked quickly if stolen.",
            "Sets NoLMHash = 1 so Windows does not store LM hashes on future password changes.",
            null,
            "Disabled storing LAN Manager password hashes.", "LAN Manager hash storage is back to how it was."),
        new(SmbPlaintextPassword, "Unencrypted SMB passwords", "Block unencrypted SMB passwords",
            "Sending unencrypted passwords to third-party file servers lets anyone on the network read your sign-in password.",
            "Sets EnablePlainTextPassword = 0 on the Lanman Workstation client.",
            null,
            "Blocked unencrypted SMB passwords.", "Unencrypted SMB password setting is back to how it was."),
        new(WDigest, "WDigest plaintext credentials", "Disable WDigest credential caching",
            "WDigest authentication can cache plaintext passwords in memory where credential-theft tools look for them.",
            "Sets WDigest UseLogonCredential = 0 so Windows does not store plaintext credentials in memory.",
            null,
            "Disabled WDigest plaintext credential caching.", "WDigest credential caching is back to how it was."),
        new(PrintNightmareInstall, "Point and Print driver installs", "Require admin prompt for new printer drivers",
            "Allowing non-administrators to silently install printer drivers from network print servers exposes the PC to PrintNightmare (CVE-2021-34527).",
            "Sets PointAndPrint NoWarningNoElevationOnInstall = 0 so installing a new network printer driver shows a security prompt.",
            null,
            "Required elevation prompt for new Point and Print driver installs.", "Point and Print install prompt is back to how it was."),
        new(PrintNightmareUpdate, "Point and Print driver updates", "Require admin prompt for printer driver updates",
            "Allowing silent printer driver updates without a prompt exposes the PC to PrintNightmare (CVE-2021-34527).",
            "Sets PointAndPrint UpdatePromptSettings = 0 so updating a network printer driver shows a security prompt.",
            null,
            "Required elevation prompt for Point and Print driver updates.", "Point and Print update prompt is back to how it was."),
        new(FirewallDomain, "Windows Firewall (Domain)", "Turn on Domain firewall",
            "Windows Firewall blocks unwanted network traffic when connected to a domain network.",
            "Turns on Windows Firewall for the Domain profile (EnableFirewall = 1).",
            null,
            "Turned on Windows Firewall (Domain profile).", "Domain firewall setting is back to how it was."),
        new(FirewallDomainInbound, "Firewall inbound blocking (Domain)", "Block inbound connections (Domain)",
            "Blocking unsolicited inbound connections prevents other devices on a domain network from reaching services on this PC.",
            "Sets Windows Firewall Domain profile default inbound action to Block (DefaultInboundAction = 1).",
            null,
            "Blocked unsolicited inbound connections (Domain profile).", "Domain firewall inbound rule is back to how it was."),
        new(FirewallPrivate, "Windows Firewall (Private)", "Turn on Private firewall",
            "Windows Firewall protects this PC from unsolicited connections on home and private networks.",
            "Turns on Windows Firewall for the Private profile (EnableFirewall = 1).",
            null,
            "Turned on Windows Firewall (Private profile).", "Private firewall setting is back to how it was."),
        new(FirewallPrivateInbound, "Firewall inbound blocking (Private)", "Block inbound connections (Private)",
            "Blocking unsolicited inbound connections prevents other devices on your home network from reaching services on this PC unless allowed.",
            "Sets Windows Firewall Private profile default inbound action to Block (DefaultInboundAction = 1).",
            null,
            "Blocked unsolicited inbound connections (Private profile).", "Private firewall inbound rule is back to how it was."),
        new(FirewallPublic, "Windows Firewall (Public)", "Turn on Public firewall",
            "Windows Firewall is essential on public Wi-Fi and untrusted networks.",
            "Turns on Windows Firewall for the Public profile (EnableFirewall = 1).",
            null,
            "Turned on Windows Firewall (Public profile).", "Public firewall setting is back to how it was."),
        new(FirewallPublicInbound, "Firewall inbound blocking (Public)", "Block inbound connections (Public)",
            "Blocking unsolicited inbound connections stops strangers on public Wi-Fi from connecting to this PC.",
            "Sets Windows Firewall Public profile default inbound action to Block (DefaultInboundAction = 1).",
            null,
            "Blocked unsolicited inbound connections (Public profile).", "Public firewall inbound rule is back to how it was."),
        new(Vbs, "Virtualization-based security (VBS)", "Enable Virtualization-based security",
            "Virtualization-based security isolates sensitive Windows security features in a hardware-protected region of memory.",
            "Sets DeviceGuard EnableVirtualizationBasedSecurity = 1. Takes effect after a PC reboot.",
            "Requires a PC reboot and CPU virtualization enabled in BIOS/UEFI.",
            "Enabled Virtualization-based security (PC reboot required to take effect).", "Virtualization-based security setting is back to how it was.", DefaultOn: false, RestartNeeded: true),
        new(Hvci, "Memory integrity (HVCI)", "Enable Memory integrity (HVCI)",
            "Memory integrity prevents attackers from injecting malicious code into high-security Windows processes and drivers.",
            "Enables DeviceGuard HypervisorEnforcedCodeIntegrity (and VBS). Takes effect after a PC reboot.",
            "Requires a PC reboot. If an older unsigned or incompatible driver is installed, Windows may keep Memory integrity off until that driver is updated.",
            "Enabled Memory integrity (HVCI) (PC reboot required to take effect).", "Memory integrity (HVCI) setting is back to how it was.", DefaultOn: false, RestartNeeded: true),
        new(AccountLockout, "Account lockout threshold", "Set account lockout threshold to 10",
            "Locking an account briefly after repeated wrong passwords stops brute-force sign-in guessing.",
            "Sets the Windows account lockout threshold to 10 invalid sign-in attempts (net accounts /lockoutthreshold:10).",
            "After 10 wrong passwords in a row, the account locks temporarily before you can try again.",
            "Set account lockout threshold to 10 invalid attempts.", "Account lockout threshold is back to how it was.", DefaultOn: false),
        new(ReversibleEncryption, "Reversible password encryption", "Turn off reversible password encryption",
            "Storing passwords with reversible encryption is nearly as risky as storing plaintext passwords.",
            "Configures Windows security policy ClearTextPassword = 0 via secedit.",
            null,
            "Turned off storing passwords with reversible encryption.", "Reversible password encryption policy is back to how it was."),
        new(SmbV1, "SMBv1 file sharing", "Disable SMBv1 support",
            "SMBv1 is a 30-year-old file-sharing protocol exploited by ransomware such as WannaCry.",
            "Disables the SMB1Protocol Windows optional feature via DISM (/NoRestart).",
            "Requires a PC reboot to finish removing SMBv1. Very old NAS devices or printers that only speak SMBv1 will no longer connect.",
            "Disabled SMBv1 support (PC reboot required to complete).", "SMBv1 support is back to how it was.", DefaultOn: false, RestartNeeded: true),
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
