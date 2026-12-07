using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json.Serialization;
using System.Xml.Linq;

namespace RemotePCDiagnostics.Core.Security;

/// <summary>Why Windows won't turn on automatic Device encryption, in the order System Information lists them.</summary>
public enum AutoEncryptionReason
{
    /// <summary>"Feature is not available": this Windows has no automatic Device encryption.</summary>
    FeatureNotAvailable,
    /// <summary>"Windows To Go is not supported": Windows runs from a removable drive.</summary>
    WindowsToGo,
    /// <summary>"TPM is not usable".</summary>
    TpmNotUsable,
    /// <summary>"PCR7 binding is not supported".</summary>
    Pcr7NotSupported,
    /// <summary>"Hardware Security Test Interface failed and device is not Modern Standby".</summary>
    HstiOrModernStandby,
    /// <summary>"Un-allowed DMA capable bus/device(s) detected".</summary>
    UnallowedDma,
    /// <summary>"WinRE is not configured".</summary>
    WinReNotConfigured,
    /// <summary>"Disabled by policy" (PreventDeviceEncryption, or the Entra-joined policy).</summary>
    DisabledByPolicy,
}

/// <summary>
/// What fveapi.dll's <c>FveQueryDeviceEncryptionSupport</c> answered, read in the Agent (Windows refuses it without administrator rights:
/// 0x80070522, which System Information shows as "Elevation Required to View"). It is the call System Information makes for "Automatic
/// Device Encryption Support"; <see cref="Reasons"/> decodes it the way msinfo32.exe does, so the card shows the same reasons.
/// </summary>
/// <param name="QueryResult">The call's HRESULT (0 = it answered).</param>
/// <param name="SupportStatus">0 = "Meets prerequisites"; anything else = automatic encryption won't happen, see <see cref="Reasons"/>.</param>
/// <param name="SupportFlags">One bit per requirement that is met (0x01 available, 0x04 TPM usable, 0x08 PCR7, 0x02/0x40 HSTI or
/// Modern Standby, 0x10 not Windows To Go, 0x80 no un-allowed DMA).</param>
/// <param name="WinReEnabled">Windows Recovery Environment is turned on (ReAgent.xml InstallState 1); null when it couldn't be read.</param>
public sealed record DeviceEncryptionSupport(
    [property: JsonPropertyName("queryResult")] int QueryResult,
    [property: JsonPropertyName("supportStatus")] int SupportStatus,
    [property: JsonPropertyName("supportFlags")] uint SupportFlags,
    [property: JsonPropertyName("winReEnabled")] bool? WinReEnabled = null)
{
    public const uint FlagAvailable = 0x01, FlagHsti = 0x02, FlagTpm = 0x04, FlagPcr7 = 0x08, FlagNotWindowsToGo = 0x10, FlagModernStandby = 0x40, FlagDma = 0x80;

    /// <summary>The call answered (it can fail for lack of rights, or on a Windows without it).</summary>
    [JsonIgnore] public bool Answered => QueryResult == 0;

    /// <summary>Windows would turn on Device encryption by itself (System Information's "Meets prerequisites").</summary>
    [JsonIgnore] public bool MeetsPrerequisites => Answered && SupportStatus == 0 && WinReEnabled != false;

    /// <summary>
    /// The reasons, as msinfo32.exe lists them: a requirement bit that isn't set is a reason (HSTI and Modern Standby are one reason, met
    /// when either bit is set), then WinRE, then the policy (read from the registry by the app, so passed in). Empty when it meets them.
    /// </summary>
    public IReadOnlyList<AutoEncryptionReason> Reasons(bool disabledByPolicy = false)
    {
        var list = new List<AutoEncryptionReason>();
        if (!Answered) return list;
        if (SupportStatus != 0)
        {
            var f = SupportFlags;
            if ((f & FlagAvailable) == 0) list.Add(AutoEncryptionReason.FeatureNotAvailable);
            if ((f & FlagNotWindowsToGo) == 0) list.Add(AutoEncryptionReason.WindowsToGo);
            if ((f & FlagTpm) == 0) list.Add(AutoEncryptionReason.TpmNotUsable);
            if ((f & FlagPcr7) == 0) list.Add(AutoEncryptionReason.Pcr7NotSupported);
            if ((f & (FlagHsti | FlagModernStandby)) == 0) list.Add(AutoEncryptionReason.HstiOrModernStandby);
            if ((f & FlagDma) == 0) list.Add(AutoEncryptionReason.UnallowedDma);
        }
        if (WinReEnabled == false) list.Add(AutoEncryptionReason.WinReNotConfigured);
        if (disabledByPolicy) list.Add(AutoEncryptionReason.DisabledByPolicy);
        return list;
    }

    /// <summary>System Information's own words for <paramref name="reason"/>, which a technician can search for.</summary>
    public static string WindowsText(AutoEncryptionReason reason) => reason switch
    {
        AutoEncryptionReason.FeatureNotAvailable => "Feature is not available",
        AutoEncryptionReason.WindowsToGo => "Windows To Go is not supported",
        AutoEncryptionReason.TpmNotUsable => "TPM is not usable",
        AutoEncryptionReason.Pcr7NotSupported => "PCR7 binding is not supported",
        AutoEncryptionReason.HstiOrModernStandby => "Hardware Security Test Interface failed and device is not Modern Standby",
        AutoEncryptionReason.UnallowedDma => "Un-allowed DMA capable bus/device(s) detected",
        AutoEncryptionReason.WinReNotConfigured => "WinRE is not configured",
        AutoEncryptionReason.DisabledByPolicy => "Disabled by policy",
        _ => reason.ToString(),
    };

    /// <summary>The reason in plain words, with what can be done about it.</summary>
    public static string Explain(AutoEncryptionReason reason) => reason switch
    {
        AutoEncryptionReason.FeatureNotAvailable => "This copy of Windows doesn't offer automatic Device encryption.",
        AutoEncryptionReason.WindowsToGo => "Windows is running from a removable drive (Windows To Go), which Device encryption doesn't support.",
        AutoEncryptionReason.TpmNotUsable => "The security chip (TPM) isn't ready for Windows to use. Turn it on, or clear it, in the firmware setup's Security tab, then restart.",
        AutoEncryptionReason.Pcr7NotSupported => "Windows can't tie the key to Secure Boot (PCR7 binding). Usually Secure Boot is off, a dock or display adapter was plugged in at start-up, or the firmware needs an update.",
        AutoEncryptionReason.HstiOrModernStandby => "The PC doesn't use Modern Standby and its maker didn't pass Windows' hardware security test (HSTI). That is how the PC was built; no setting changes it.",
        AutoEncryptionReason.UnallowedDma => "Windows found a port or device that can read memory directly (DMA), such as Thunderbolt or a PCI bridge, that it hasn't been told is safe. A firmware update with Kernel DMA Protection usually fixes it.",
        AutoEncryptionReason.WinReNotConfigured => "Windows Recovery Environment is turned off. The shop can turn it back on.",
        AutoEncryptionReason.DisabledByPolicy => "A setting or an organization policy (PreventDeviceEncryption) stops Windows from encrypting on its own.",
        _ => WindowsText(reason),
    };

    /// <summary>
    /// True when <paramref name="reason"/> only stops Windows from encrypting by itself: BitLocker, turned on by hand on Pro, Enterprise or
    /// Education, doesn't need it. A TPM that isn't usable is the one that also stops BitLocker with the security chip.
    /// </summary>
    public static bool OnlyBlocksAutomatic(AutoEncryptionReason reason) => reason != AutoEncryptionReason.TpmNotUsable;
}

/// <summary>Reads <see cref="DeviceEncryptionSupport"/>; the Agent's is <see cref="WindowsDeviceEncryptionProbe"/>.</summary>
public interface IDeviceEncryptionProbe
{
    DeviceEncryptionSupport? Read();
}

/// <summary>
/// <c>FveQueryDeviceEncryptionSupport</c> (fveapi.dll, undocumented; the structure is the one in Process Hacker's phnt ntfve.h and what
/// msinfo32.exe passes: Size 20, Version 1, QueryFlags 1) and WinRE's state from ReAgent.xml. Needs administrator rights: run it in the Agent.
/// </summary>
[Simulation.SimulationAllowed("only asks Windows whether it would encrypt the drive by itself; changes nothing")]
public sealed class WindowsDeviceEncryptionProbe : IDeviceEncryptionProbe
{
    public static readonly WindowsDeviceEncryptionProbe Instance = new();

    [StructLayout(LayoutKind.Sequential)]
    private struct FveDeSupport
    {
        public uint Size;
        public uint Version;
        public uint QueryFlags;
        public int SupportStatus;
        public uint SupportFlags;
    }

    [DllImport("fveapi.dll", ExactSpelling = true)]
    private static extern int FveQueryDeviceEncryptionSupport(ref FveDeSupport support);

    public DeviceEncryptionSupport? Read()
    {
        if (!OperatingSystem.IsWindows()) return null;
        return Query();
    }

    [SupportedOSPlatform("windows")]
    private static DeviceEncryptionSupport? Query()
    {
        FveDeSupport s = new() { Size = (uint)Marshal.SizeOf<FveDeSupport>(), Version = 1, QueryFlags = 1 };
        int hr;
        try { hr = FveQueryDeviceEncryptionSupport(ref s); }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException) { return null; }
        return new(hr, hr == 0 ? s.SupportStatus : 0, hr == 0 ? s.SupportFlags : 0, ReadWinRe());
    }

    /// <summary>
    /// ReAgent.xml's &lt;InstallState state="1"/&gt; (1 = WinRE on, 0 = off; reagentc /enable and /disable set it). Only administrators can
    /// read the file. Null when it's missing or unreadable.
    /// </summary>
    public static bool? ReadWinRe()
    {
        try
        {
            var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Recovery", "ReAgent.xml");
            return File.Exists(path) ? WinReEnabled(File.ReadAllText(path)) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>InstallState's state attribute from ReAgent.xml's text: true for 1, false for 0, null otherwise.</summary>
    public static bool? WinReEnabled(string xml)
    {
        try
        {
            var state = XDocument.Parse(xml).Descendants("InstallState").FirstOrDefault()?.Attribute("state")?.Value;
            return state switch { "1" => true, "0" => false, _ => null };
        }
        catch (System.Xml.XmlException) { return null; }
    }
}
