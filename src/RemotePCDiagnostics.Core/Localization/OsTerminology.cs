using System.Text.RegularExpressions;
using RemotePCDiagnostics.Core.Simulation;

namespace RemotePCDiagnostics.Core.Localization;

/// <summary>
/// Adapts user-facing strings authored with Windows terminology when running on a real non-Windows OS
/// (Linux or macOS, never when simulating a Windows PC). Uses generic terms where clearer (e.g. "system logs",
/// "apps", "system default") and the actual OS name (e.g. "Ubuntu", "Linux", "macOS") where an OS name is natural.
/// </summary>
public static partial class OsTerminology
{
    private static readonly Lazy<string> DetectedOsName = new(DetectOsName);

    /// <summary>True when running on a real non-Windows OS (not Windows, and not a simulated Windows PC on Linux).</summary>
    public static bool IsNonWindows => !OperatingSystem.IsWindows() && !SimulationMode.IsOn;

    /// <summary>Short user-facing OS name for the current host ("Windows", "Ubuntu", "Fedora", "Linux", "macOS", ...).</summary>
    public static string CurrentOsName => IsNonWindows && !KeepWindowsWording ? DetectedOsName.Value : "Windows";

    /// <summary>Tests only: keeps the Windows wording on any OS, so the expected texts are the same on Linux as on Windows.</summary>
    internal static bool KeepWindowsWording { get; set; }

    /// <summary>
    /// Adapts <paramref name="text"/> for the current host OS. On Windows (or a simulated Windows PC) returns
    /// <paramref name="text"/> unchanged.
    /// </summary>
    public static string Adapt(string text) =>
        IsNonWindows && !KeepWindowsWording && !string.IsNullOrEmpty(text)
        && (text.Contains("Windows", StringComparison.Ordinal) || text.Contains("DISM", StringComparison.Ordinal))
            ? AdaptFor(text, DetectedOsName.Value)
            : text;

    /// <summary>Pure transformation for <paramref name="osName"/> (e.g. "Ubuntu", "Linux", "macOS").</summary>
    public static string AdaptFor(string text, string osName)
    {
        if (string.IsNullOrEmpty(text)
            || (!text.Contains("Windows", StringComparison.Ordinal) && !text.Contains("DISM", StringComparison.Ordinal)))
            return text;

        var os = string.IsNullOrWhiteSpace(osName) ? "Linux" : osName.Trim();
        var s = text;

        // Compound phrases first so replacements read naturally instead of awkward literal swaps.
        s = s.Replace("Windows image & system files (DISM, SFC)", "System packages & integrity", StringComparison.Ordinal);
        s = s.Replace("DISM/SFC repairs", "system repairs", StringComparison.Ordinal);
        s = s.Replace("(DISM, SFC, network resets)", "(package repairs, service restarts, network resets)", StringComparison.Ordinal);
        s = s.Replace("the Windows Event Log", "the local history log", StringComparison.Ordinal);
        s = s.Replace("Windows Event Log", "Local history log", StringComparison.Ordinal);
        s = s.Replace("the Windows error log", "the system error log", StringComparison.Ordinal);
        s = s.Replace("Windows error log", "System error log", StringComparison.Ordinal);
        s = s.Replace("Windows integrity scans", "system integrity checks", StringComparison.Ordinal);
        s = s.Replace("Windows integrity", "system integrity", StringComparison.Ordinal);
        s = s.Replace("Windows logs", "system logs", StringComparison.Ordinal);
        s = s.Replace("the Windows default", "the system default", StringComparison.Ordinal);
        s = s.Replace("Windows default", "System default", StringComparison.Ordinal);
        s = s.Replace("Windows group", "Device group", StringComparison.Ordinal);
        s = s.Replace("Windows grouping", "Device grouping", StringComparison.Ordinal);
        s = s.Replace("Windows sign-in", "System sign-in", StringComparison.Ordinal);
        s = s.Replace("Windows Audio services", "System audio services", StringComparison.Ordinal);
        s = s.Replace("Windows Audio", "system audio", StringComparison.Ordinal);
        s = s.Replace("Windows apps", "apps", StringComparison.Ordinal);
        s = s.Replace("Windows power mode", "system power mode", StringComparison.Ordinal);
        s = s.Replace("Windows repairs", "system repairs", StringComparison.Ordinal);
        s = s.Replace("Windows repair", "System repair", StringComparison.Ordinal);
        s = s.Replace("Windows updates", "system updates", StringComparison.Ordinal);
        s = s.Replace("Windows PC's", "PC's", StringComparison.Ordinal);
        s = s.Replace("any Windows PC", "any PC", StringComparison.Ordinal);
        s = s.Replace("Windows PC", $"{os} PC", StringComparison.Ordinal);
        s = s.Replace("this Windows app", "this app", StringComparison.Ordinal);
        s = s.Replace("Windows device inventory", "Device inventory", StringComparison.Ordinal);
        s = s.Replace("Windows input from", "System input from", StringComparison.Ordinal);
        s = s.Replace("Non-Windows ", "Third-party ", StringComparison.Ordinal);
        s = s.Replace("Windows & security", "System & security", StringComparison.Ordinal);
        s = s.Replace("Windows Hello", "face unlock", StringComparison.Ordinal);
        s = s.Replace("change it in Windows", "change it on this computer", StringComparison.Ordinal);
        s = s.Replace("as shown in Windows", "as shown on this PC", StringComparison.Ordinal);
        s = s.Replace("start with Windows", "start at sign-in", StringComparison.Ordinal);
        s = s.Replace("Windows' ", $"{os}'s ", StringComparison.Ordinal);

        // Remaining standalone "Windows" word (e.g. "switched from Windows", "Follow Windows", "Windows reports no battery").
        s = StandaloneWindowsRegex().Replace(s, os);
        return s;
    }

    /// <summary>Extracts a short distro name from <c>/etc/os-release</c> content (e.g. "Ubuntu", "Fedora", "Debian").</summary>
    public static string? ParseOsReleaseName(string? content)
    {
        if (string.IsNullOrWhiteSpace(content)) return null;
        foreach (var raw in content.Split('\n'))
        {
            var line = raw.Trim();
            if (!line.StartsWith("NAME=", StringComparison.Ordinal)) continue;
            var value = line[5..].Trim().Trim('"', '\'').Trim();
            if (value.Length == 0) return null;
            // Shorten verbose distro names like "Debian GNU/Linux" -> "Debian", "Fedora Linux" -> "Fedora".
            foreach (var suffix in new[] { " GNU/Linux", " Linux" })
            {
                if (value.Length > suffix.Length && value.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                {
                    value = value[..^suffix.Length].Trim();
                    break;
                }
            }
            return value.Length > 0 ? value : null;
        }
        return null;
    }

    private static string DetectOsName()
    {
        if (OperatingSystem.IsMacOS()) return "macOS";
        if (OperatingSystem.IsLinux())
        {
            try
            {
                if (File.Exists("/etc/os-release") && ParseOsReleaseName(File.ReadAllText("/etc/os-release")) is { } name)
                    return name;
            }
            catch { }
            return "Linux";
        }
        return "Windows";
    }

    [GeneratedRegex(@"\bWindows\b", RegexOptions.CultureInvariant)]
    private static partial Regex StandaloneWindowsRegex();
}
