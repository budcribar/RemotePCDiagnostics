using System.Globalization;
using System.Management;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Security;

/// <summary><see cref="AgentScripts.SecurityRead"/>: prints the <see cref="SecurityFixes"/> setting's current value in journal form.</summary>
public sealed record SecurityReadAction(string Key) : AgentNativeAction;

/// <summary><see cref="AgentScripts.SecurityApply"/>: makes the change and reads it back (exit 3 when Windows didn't keep it).</summary>
public sealed record SecurityApplyAction(string Key) : AgentNativeAction;

/// <summary><see cref="AgentScripts.SecurityRestore"/>: puts the setting back to the journaled value (already checked by <see cref="SecurityFixes.ParsePrevious"/>).</summary>
public sealed record SecurityRestoreAction(string Key, SecurityFixes.Previous Previous) : AgentNativeAction;

/// <summary>Defender's settings the Security fixes read (<c>MSFT_MpPreference</c>).</summary>
public sealed record DefenderPreferences(int PuaProtection, int NetworkProtection, IReadOnlyList<string> AsrIds, IReadOnlyList<int> AsrActions, int CloudProtection = 2);

/// <summary>The calls behind the Security fixes (<see cref="WindowsSecuritySettingsStore"/> on Windows, a fake in tests).</summary>
public interface ISecuritySettingsStore
{
    DefenderPreferences ReadDefender();
    /// <summary><c>MSFT_MpPreference.Set</c> with one byte setting (PUAProtection, EnableNetworkProtection, MAPSReporting).</summary>
    void SetDefender(string name, int value);
    void AddAsrRules(IReadOnlyList<string> ids, IReadOnlyList<int> actions);
    void RemoveAsrRules(IReadOnlyList<string> ids);
    /// <summary>A value under HKLM; null when it doesn't exist.</summary>
    long? ReadDword(string key, string name);
    /// <summary>Writes a REG_DWORD under HKLM, creating the key.</summary>
    void WriteDword(string key, string name, long value);
    void DeleteValue(string key, string name);
    /// <summary>Windows account lockout threshold (0 = Never).</summary>
    int ReadLockoutThreshold() => 0;
    void SetLockoutThreshold(int threshold) => throw new NotSupportedException("Account lockout threshold is not supported on this store.");
    /// <summary>Windows secedit System Access\ClearTextPassword (true = 1, false = 0).</summary>
    bool ReadClearTextPassword() => false;
    void SetClearTextPassword(bool enabled) => throw new NotSupportedException("Reversible password encryption policy is not supported on this store.");
    /// <summary>Windows optional feature SMB1Protocol (true = Enabled, false = Disabled).</summary>
    bool ReadSmbV1Enabled() => false;
    void SetSmbV1Enabled(bool enabled) => throw new NotSupportedException("SMBv1 optional feature is not supported on this store.");
}

/// <summary>
/// The Security fixes the Agent makes, in C# (they were PowerShell: Get/Set/Add/Remove-MpPreference and the registry cmdlets). Same
/// output and exit codes: the value on stdout for a read, exit 3 when a change didn't stick, exit 1 with Windows' reason on stderr.
/// </summary>
public static class AgentSecuritySettings
{
    public const int NotKeptExitCode = 3;
    private const int AsrEnabled = 1;

    private static ProcessResult Ok(string stdOut = "") => new(0, stdOut, "");

    public static ProcessResult Run(ISecuritySettingsStore store, AgentNativeAction action)
    {
        try
        {
            return action switch
            {
                SecurityReadAction r => Read(store, r.Key),
                SecurityApplyAction a => Apply(store, a.Key),
                SecurityRestoreAction r => Restore(store, r.Key, r.Previous),
                _ => throw new ArgumentException($"{action.GetType().Name} isn't a security setting change.", nameof(action)),
            };
        }
        catch (Exception ex) when (ex is ManagementException or COMException or UnauthorizedAccessException or IOException
            or System.Security.SecurityException or InvalidOperationException)
        {
            return new ProcessResult(1, "", ex.Message.Trim());
        }
    }

    /// <summary>The registry value behind a policy fix (key without the hive), or null for a Defender/command fix.</summary>
    public static (string Key, string Name)? RegistryValue(string key) => SecurityFixes.Find(key)?.Key switch
    {
        SecurityFixes.Llmnr => (Hklm(SecurityFixes.LlmnrKey), SecurityFixes.LlmnrValue),
        SecurityFixes.AutoRun => (Hklm(SecurityFixes.AutoRunKey), SecurityFixes.AutoRunValue),
        SecurityFixes.GuestLogons => (Hklm(SecurityFixes.GuestKey), SecurityFixes.GuestValue),
        SecurityFixes.NoLmHash => (Hklm(SecurityFixes.NoLmHashKey), SecurityFixes.NoLmHashValue),
        SecurityFixes.SmbPlaintextPassword => (Hklm(SecurityFixes.SmbPlaintextKey), SecurityFixes.SmbPlaintextValue),
        SecurityFixes.WDigest => (Hklm(SecurityFixes.WDigestKey), SecurityFixes.WDigestValue),
        SecurityFixes.PrintNightmareInstall => (Hklm(SecurityFixes.PointAndPrintKey), SecurityFixes.PointAndPrintInstallValue),
        SecurityFixes.PrintNightmareUpdate => (Hklm(SecurityFixes.PointAndPrintKey), SecurityFixes.PointAndPrintUpdateValue),
        SecurityFixes.FirewallDomain => (Hklm(SecurityFixes.FirewallDomainKey), SecurityFixes.FirewallEnableValue),
        SecurityFixes.FirewallDomainInbound => (Hklm(SecurityFixes.FirewallDomainKey), SecurityFixes.FirewallInboundValue),
        SecurityFixes.FirewallPrivate => (Hklm(SecurityFixes.FirewallPrivateKey), SecurityFixes.FirewallEnableValue),
        SecurityFixes.FirewallPrivateInbound => (Hklm(SecurityFixes.FirewallPrivateKey), SecurityFixes.FirewallInboundValue),
        SecurityFixes.FirewallPublic => (Hklm(SecurityFixes.FirewallPublicKey), SecurityFixes.FirewallEnableValue),
        SecurityFixes.FirewallPublicInbound => (Hklm(SecurityFixes.FirewallPublicKey), SecurityFixes.FirewallInboundValue),
        SecurityFixes.Vbs => (Hklm(SecurityFixes.VbsKey), SecurityFixes.VbsValue),
        SecurityFixes.Hvci => (Hklm(SecurityFixes.HvciKey), SecurityFixes.HvciValue),
        _ => null,
    };

    /// <summary>The value each policy fix writes.</summary>
    private static long AppliedValue(string key) => key switch
    {
        SecurityFixes.AutoRun => SecurityFixes.AutoRunAllDrives,
        SecurityFixes.NoLmHash
            or SecurityFixes.FirewallDomain or SecurityFixes.FirewallDomainInbound
            or SecurityFixes.FirewallPrivate or SecurityFixes.FirewallPrivateInbound
            or SecurityFixes.FirewallPublic or SecurityFixes.FirewallPublicInbound
            or SecurityFixes.Vbs or SecurityFixes.Hvci => 1,
        _ => 0,
    };

    /// <summary>The Defender preference behind a Defender fix (PUA, network protection, and cloud-delivered protection).</summary>
    private static string? DefenderSetting(string key) => key switch
    {
        SecurityFixes.Pua => "PUAProtection",
        SecurityFixes.NetworkProtection => "EnableNetworkProtection",
        SecurityFixes.CloudProtection => "MAPSReporting",
        _ => null,
    };

    /// <summary>The value each Defender fix writes (1 = block/enable, 2 = Advanced MAPS reporting).</summary>
    private static int DefenderAppliedValue(string key) => key == SecurityFixes.CloudProtection ? 2 : 1;

    private static string Hklm(string psPath)
    {
        const string prefix = @"HKLM:\";
        return psPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            ? psPath[prefix.Length..]
            : throw new InvalidOperationException($"{psPath} isn't under HKLM.");
    }

    private static string Fixed(string key) => SecurityFixes.Find(key)?.Key ?? throw new InvalidOperationException($"'{key}' isn't a security setting this app changes.");

    private static string Number(long n) => n.ToString(CultureInfo.InvariantCulture);

    public static ProcessResult Read(ISecuritySettingsStore store, string key)
    {
        key = Fixed(key);
        if (RegistryValue(key) is { } reg) return Ok(store.ReadDword(reg.Key, reg.Name) is { } v ? Number(v) : "");
        if (key == SecurityFixes.AccountLockout) return Ok(Number(store.ReadLockoutThreshold()));
        if (key == SecurityFixes.ReversibleEncryption) return Ok(store.ReadClearTextPassword() ? "1" : "0");
        if (key == SecurityFixes.SmbV1) return Ok(store.ReadSmbV1Enabled() ? "1" : "0");
        var p = store.ReadDefender();
        return key switch
        {
            SecurityFixes.Pua => Ok(Number(p.PuaProtection)),
            SecurityFixes.NetworkProtection => Ok(Number(p.NetworkProtection)),
            SecurityFixes.CloudProtection => Ok(Number(p.CloudProtection)),
            SecurityFixes.AsrRules => Ok(AsrJournal(p)),
            _ => throw new InvalidOperationException($"'{key}' can't be read here."),
        };
    }

    /// <summary>"guid=action;guid=" for <see cref="SecurityFixes.SafeAsrRules"/>, in their order (empty action = the rule isn't set).</summary>
    public static string AsrJournal(DefenderPreferences p)
    {
        var actions = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < p.AsrIds.Count; i++)
            if (!string.IsNullOrEmpty(p.AsrIds[i]) && i < p.AsrActions.Count) actions[p.AsrIds[i]] = p.AsrActions[i];
        return string.Join(';', SecurityFixes.SafeAsrRules.Select(r => r.Id + "=" + (actions.TryGetValue(r.Id, out var a) ? Number(a) : "")));
    }

    public static ProcessResult Apply(ISecuritySettingsStore store, string key)
    {
        key = Fixed(key);
        if (RegistryValue(key) is { } reg)
        {
            if (key == SecurityFixes.Hvci)
            {
                var vbs = RegistryValue(SecurityFixes.Vbs)!.Value;
                if (store.ReadDword(vbs.Key, vbs.Name) != 1)
                    store.WriteDword(vbs.Key, vbs.Name, 1);
            }
            store.WriteDword(reg.Key, reg.Name, AppliedValue(key));
            return Ok();
        }
        if (key == SecurityFixes.AccountLockout)
        {
            store.SetLockoutThreshold(SecurityFixes.RecommendedLockoutThreshold);
            return store.ReadLockoutThreshold() == SecurityFixes.RecommendedLockoutThreshold ? Ok() : NotKept();
        }
        if (key == SecurityFixes.ReversibleEncryption)
        {
            store.SetClearTextPassword(false);
            return !store.ReadClearTextPassword() ? Ok() : NotKept();
        }
        if (key == SecurityFixes.SmbV1)
        {
            store.SetSmbV1Enabled(false);
            return Ok();
        }
        if (DefenderSetting(key) is { } setting)
        {
            var target = DefenderAppliedValue(key);
            store.SetDefender(setting, target);
            var after = store.ReadDefender();
            var actual = key switch
            {
                SecurityFixes.Pua => after.PuaProtection,
                SecurityFixes.NetworkProtection => after.NetworkProtection,
                SecurityFixes.CloudProtection => after.CloudProtection,
                _ => -1,
            };
            return actual == target ? Ok() : NotKept();
        }
        if (key != SecurityFixes.AsrRules) throw new InvalidOperationException($"'{key}' can't be changed here.");

        var ids = SecurityFixes.SafeAsrRules.Select(r => r.Id).ToList();
        store.AddAsrRules(ids, ids.Select(_ => AsrEnabled).ToList());
        var set = store.ReadDefender().AsrIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return ids.All(set.Contains) ? Ok() : NotKept();
    }

    /// <summary>Tamper Protection or an organization's policy can silently refuse a Defender change.</summary>
    private static ProcessResult NotKept() => new(NotKeptExitCode, "", "Windows didn't keep the change.");

    public static ProcessResult Restore(ISecuritySettingsStore store, string key, SecurityFixes.Previous previous)
    {
        key = Fixed(key);
        if (RegistryValue(key) is { } reg)
        {
            if (previous.Value is { } v) store.WriteDword(reg.Key, reg.Name, v);
            else store.DeleteValue(reg.Key, reg.Name);
            return Ok();
        }
        if (key == SecurityFixes.AccountLockout)
        {
            store.SetLockoutThreshold((int)(previous.Value ?? throw new InvalidOperationException("No previous value was recorded.")));
            return Ok();
        }
        if (key == SecurityFixes.ReversibleEncryption)
        {
            store.SetClearTextPassword((previous.Value ?? throw new InvalidOperationException("No previous value was recorded.")) != 0);
            return Ok();
        }
        if (key == SecurityFixes.SmbV1)
        {
            store.SetSmbV1Enabled((previous.Value ?? throw new InvalidOperationException("No previous value was recorded.")) != 0);
            return Ok();
        }
        if (DefenderSetting(key) is { } setting)
        {
            store.SetDefender(setting, (int)(previous.Value ?? throw new InvalidOperationException("No previous value was recorded.")));
            return Ok();
        }
        if (key != SecurityFixes.AsrRules) throw new InvalidOperationException($"'{key}' can't be put back here.");
        foreach (var (id, action) in previous.Rules)
        {
            if (action is { } a) store.AddAsrRules([id], [a]);
            else store.RemoveAsrRules([id]);
        }
        return Ok();
    }
}

/// <summary>Defender through its WMI provider (what the Defender PowerShell module calls) and policy values in the 64-bit registry.</summary>
[SupportedOSPlatform("windows")]
[RemotePCDiagnostics.Core.Simulation.HardwareAccess]
public sealed class WindowsSecuritySettingsStore : ISecuritySettingsStore
{
    private const string DefenderNamespace = @"root\Microsoft\Windows\Defender";
    private const string PreferenceClass = "MSFT_MpPreference";

    public DefenderPreferences ReadDefender()
    {
        using var searcher = new ManagementObjectSearcher(new ManagementScope(DefenderNamespace), new ObjectQuery("SELECT * FROM " + PreferenceClass));
        using var results = searcher.Get();
        using var o = results.OfType<ManagementObject>().FirstOrDefault();
        if (o is not null)
        {
            return new DefenderPreferences(
                Convert.ToInt32(o["PUAProtection"] ?? 0, CultureInfo.InvariantCulture),
                Convert.ToInt32(o["EnableNetworkProtection"] ?? 0, CultureInfo.InvariantCulture),
                o["AttackSurfaceReductionRules_Ids"] is string[] ids ? ids : [],
                o["AttackSurfaceReductionRules_Actions"] is Array actions
                    ? actions.Cast<object>().Select(a => Convert.ToInt32(a, CultureInfo.InvariantCulture)).ToList() : [],
                Convert.ToInt32(o["MAPSReporting"] ?? 0, CultureInfo.InvariantCulture));
        }
        throw new InvalidOperationException("Microsoft Defender's settings aren't available (Defender may be turned off or replaced by another antivirus).");
    }

    /// <summary>Calls a static <c>MSFT_MpPreference</c> method; its ReturnValue is an HRESULT (0 = done).</summary>
    private static void Invoke(string method, Action<ManagementBaseObject> fill)
    {
        using var cls = new ManagementClass(new ManagementScope(DefenderNamespace), new ManagementPath(PreferenceClass), null);
        using var input = cls.GetMethodParameters(method);
        fill(input);
        using var output = cls.InvokeMethod(method, input, null);
        var hr = output?["ReturnValue"] is { } rv ? Convert.ToUInt32(rv, CultureInfo.InvariantCulture) : 0u;
        if (hr != 0) throw new COMException($"Microsoft Defender refused the change (0x{hr:X8}).", unchecked((int)hr));
    }

    public void SetDefender(string name, int value) => Invoke("Set", p => p[name] = checked((byte)value));

    public void AddAsrRules(IReadOnlyList<string> ids, IReadOnlyList<int> actions) => Invoke("Add", p =>
    {
        p["AttackSurfaceReductionRules_Ids"] = ids.ToArray();
        p["AttackSurfaceReductionRules_Actions"] = actions.Select(a => checked((byte)a)).ToArray();
    });

    public void RemoveAsrRules(IReadOnlyList<string> ids) => Invoke("Remove", p => p["AttackSurfaceReductionRules_Ids"] = ids.ToArray());

    private static RegistryKey Hklm() => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);

    public long? ReadDword(string key, string name)
    {
        using var root = Hklm();
        using var k = root.OpenSubKey(key);
        return k?.GetValue(name) switch
        {
            null => null,
            int dword => unchecked((uint)dword),
            long qword => qword,
            string s when long.TryParse(s.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) => n,
            var other => throw new InvalidOperationException($@"HKLM\{key}\{name} holds {other.GetType().Name}, not a number."),
        };
    }

    public void WriteDword(string key, string name, long value)
    {
        using var root = Hklm();
        using var k = root.CreateSubKey(key, writable: true) ?? throw new UnauthorizedAccessException($@"Can't open HKLM\{key}.");
        k.SetValue(name, unchecked((int)checked((uint)value)), RegistryValueKind.DWord);
    }

    public void DeleteValue(string key, string name)
    {
        using var root = Hklm();
        using var k = root.OpenSubKey(key, writable: true);
        k?.DeleteValue(name, throwOnMissingValue: false);
    }

    public int ReadLockoutThreshold()
    {
        // Use secedit /export (locale-independent key LockoutBadCount) instead of parsing localized `net accounts` stdout.
        var dir = Path.Combine(Path.GetTempPath(), "rpcd-sec-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var inf = Path.Combine(dir, "sec.inf");
            var (exit, _, stderr) = RunTool("secedit.exe", $"/export /areas SECURITYPOLICY /cfg \"{inf}\" /quiet");
            if (exit != 0 || !File.Exists(inf))
                throw new InvalidOperationException($"secedit /export failed (exit {exit}): {stderr}".Trim());
            foreach (var raw in File.ReadAllLines(inf))
            {
                var line = raw.Trim();
                if (!line.StartsWith("LockoutBadCount", StringComparison.OrdinalIgnoreCase)) continue;
                var eq = line.IndexOf('=');
                if (eq >= 0 && int.TryParse(line[(eq + 1)..].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) && n >= 0)
                    return n;
            }
            return 0;
        }
        finally { try { Directory.Delete(dir, recursive: true); } catch { } }
    }

    public void SetLockoutThreshold(int threshold)
    {
        if (threshold is < 0 or > 999) throw new InvalidOperationException($"Invalid lockout threshold: {threshold}.");
        var (exit, _, stderr) = RunTool("net.exe", $"accounts /lockoutthreshold:{threshold.ToString(CultureInfo.InvariantCulture)}");
        if (exit != 0) throw new InvalidOperationException($"net accounts /lockoutthreshold failed (exit {exit}): {stderr}".Trim());
    }

    public bool ReadClearTextPassword()
    {
        var dir = Path.Combine(Path.GetTempPath(), "rpcd-sec-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var inf = Path.Combine(dir, "sec.inf");
            var (exit, _, stderr) = RunTool("secedit.exe", $"/export /areas SECURITYPOLICY /cfg \"{inf}\" /quiet");
            if (exit != 0 || !File.Exists(inf))
                throw new InvalidOperationException($"secedit /export failed (exit {exit}): {stderr}".Trim());
            foreach (var raw in File.ReadAllLines(inf))
            {
                var line = raw.Trim();
                if (!line.StartsWith("ClearTextPassword", StringComparison.OrdinalIgnoreCase)) continue;
                var eq = line.IndexOf('=');
                if (eq >= 0 && int.TryParse(line[(eq + 1)..].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var v))
                    return v != 0;
            }
            return false;
        }
        finally { try { Directory.Delete(dir, recursive: true); } catch { } }
    }

    public void SetClearTextPassword(bool enabled)
    {
        var dir = Path.Combine(Path.GetTempPath(), "rpcd-sec-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var inf = Path.Combine(dir, "sec.inf");
            var sdb = Path.Combine(dir, "sec.sdb");
            File.WriteAllText(inf,
                $"[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nClearTextPassword = {(enabled ? 1 : 0)}\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n",
                System.Text.Encoding.Unicode);
            var (exit, _, stderr) = RunTool("secedit.exe", $"/configure /db \"{sdb}\" /cfg \"{inf}\" /areas SECURITYPOLICY /quiet");
            if (exit != 0) throw new InvalidOperationException($"secedit /configure failed (exit {exit}): {stderr}".Trim());
        }
        finally { try { Directory.Delete(dir, recursive: true); } catch { } }
    }

    public bool ReadSmbV1Enabled()
    {
        var (exit, stdout, stderr) = RunTool("dism.exe", "/English /Online /Get-FeatureInfo /FeatureName:SMB1Protocol");
        if (exit != 0) throw new InvalidOperationException($"DISM Get-FeatureInfo failed (exit {exit}): {stderr}".Trim());
        foreach (var raw in stdout.Split('\n'))
        {
            var line = raw.Trim();
            if (!line.StartsWith("State", StringComparison.OrdinalIgnoreCase)) continue;
            var colon = line.IndexOf(':');
            if (colon >= 0)
                return line[(colon + 1)..].Trim().StartsWith("Enable", StringComparison.OrdinalIgnoreCase);
        }
        return false;
    }

    public void SetSmbV1Enabled(bool enabled)
    {
        var verb = enabled ? "/Enable-Feature" : "/Disable-Feature";
        var (exit, _, stderr) = RunTool("dism.exe", $"/Online {verb} /FeatureName:SMB1Protocol /NoRestart", timeoutMs: 180_000);
        // 0 = success, 3010 = ERROR_SUCCESS_REBOOT_REQUIRED
        if (exit is not (0 or 3010))
            throw new InvalidOperationException($"DISM {verb} SMB1Protocol failed (exit {exit}): {stderr}".Trim());
    }

    private static (int ExitCode, string StdOut, string StdErr) RunTool(string exeName, string arguments, int timeoutMs = 30_000)
    {
        var fullPath = Path.Combine(Environment.SystemDirectory, exeName);
        using var proc = new System.Diagnostics.Process
        {
            StartInfo = new System.Diagnostics.ProcessStartInfo
            {
                FileName = File.Exists(fullPath) ? fullPath : exeName,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            },
        };
        proc.Start();
        var stdOutTask = proc.StandardOutput.ReadToEndAsync();
        var stdErrTask = proc.StandardError.ReadToEndAsync();
        if (!proc.WaitForExit(timeoutMs))
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            throw new InvalidOperationException($"{exeName} timed out after {timeoutMs / 1000}s.");
        }
        return (proc.ExitCode, stdOutTask.GetAwaiter().GetResult(), stdErrTask.GetAwaiter().GetResult());
    }
}
