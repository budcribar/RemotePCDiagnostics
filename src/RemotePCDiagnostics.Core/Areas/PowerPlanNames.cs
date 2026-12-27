namespace RemotePCDiagnostics.Core.Areas;

/// <summary>
/// Locale-independent Windows power plan recognition (matches well-known scheme GUIDs as well as
/// Tier 1 localized plan names when only the display name is available).
/// </summary>
public static class PowerPlanNames
{
    /// <summary>Well-known Windows Power Saver scheme GUID.</summary>
    public const string PowerSaverGuid = "a1841308-3541-4fab-bc81-f71556f20b4a";

    private static readonly string[] SaverIndicators =
    [
        PowerSaverGuid,
        "Power saver",
        "Energy Saver",
        "Low power",
        "Energiesparmodus",
        "Economizador",
        "Économie d'énergie",
        "Economia de energia",
        "省電力",
        "节能",
    ];

    public static bool IsPowerSaver(string? planOrScheme) =>
        !string.IsNullOrWhiteSpace(planOrScheme)
        && SaverIndicators.Any(s => planOrScheme.Contains(s, StringComparison.OrdinalIgnoreCase));
}
