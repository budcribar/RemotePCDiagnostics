using System.Text.RegularExpressions;

namespace RemotePCDiagnostics.TestPlan;

/// <summary>The kinds of PC a shop can have a test list picked for by itself (<see cref="TestPreset.AutoFor"/>).</summary>
public static partial class PcKinds
{
    public const string Laptop = "laptop", Desktop = "desktop", Gaming = "gaming";

    public static string? Normalize(string? v) => v?.Trim().ToLowerInvariant() switch
    {
        Laptop => Laptop,
        Desktop => Desktop,
        Gaming => Gaming,
        _ => null,
    };

    /// <summary>
    /// What kind of PC this is, from the case type Windows reports (SMBIOS chassis codes) and the graphics cards' names. A laptop is a
    /// laptop whatever its graphics. A desktop with a gaming card is a gaming PC; workstation cards (Quadro, RTX A-series, Radeon Pro) and
    /// basic display cards (GT, MX) aren't. Null when Windows doesn't say what the case is (a virtual machine, a server).
    /// </summary>
    public static string? From(IEnumerable<int> chassisTypes, IEnumerable<string> graphicsCards)
    {
        foreach (var type in chassisTypes)
        {
            if (type is 8 or 9 or 10 or 11 or 14 or 30 or 31 or 32) return Laptop; // also tablets and 2-in-1s
            if (type is 3 or 4 or 5 or 6 or 7 or 13 or 15 or 16 or 24 or 35 or 36) // also all-in-ones and mini PCs
                return graphicsCards.Any(IsGamingCard) ? Gaming : Desktop;
        }
        return null;
    }

    public static bool IsGamingCard(string name) => GamingCard().IsMatch(name);

    // Not "Radeon RX Vega 11 Graphics" (built into the processor): a gaming Radeon has its model number right after RX.
    [GeneratedRegex(@"GeForce\W+(GTX|RTX)\b|Radeon.*\bRX\s*\d{3,4}|\bArc\b.*\b[AB]\d{3}\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GamingCard();
}
