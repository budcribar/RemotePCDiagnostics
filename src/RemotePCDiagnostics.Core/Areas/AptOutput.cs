using System.Text.RegularExpressions;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>Why apt is not installing a waiting update yet.</summary>
public enum AptHold
{
    None,
    /// <summary>Ubuntu is rolling the update out gradually and has not offered it to this PC yet.</summary>
    Phased,
    /// <summary>Installing it would remove or change other packages, so a plain upgrade leaves it alone.</summary>
    KeptBack,
}

/// <summary>
/// Reads the package lists apt prints for an upgrade (real or <c>-s</c> simulated). Handles both the apt 2.x wording
/// ("The following upgrades have been deferred due to phasing:", "kept back", "N upgraded, …") and apt 3.x
/// ("Not upgrading yet due to phasing:", "Not upgrading:", "Summary: Upgrading: N, …").
/// </summary>
public static partial class AptOutput
{
    /// <summary>The packages apt left alone, by reason.</summary>
    public static IReadOnlyDictionary<string, AptHold> Held(string? output)
    {
        var held = new Dictionary<string, AptHold>(StringComparer.Ordinal);
        if (string.IsNullOrEmpty(output)) return held;
        var current = AptHold.None;
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (line.Length == 0) { current = AptHold.None; continue; }
            if (!char.IsWhiteSpace(line[0]))
            {
                current = HeaderHold(line);
                continue;
            }
            if (current == AptHold.None) continue;
            foreach (var pkg in line.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                held.TryAdd(pkg.Split(':')[0], current);
        }
        return held;
    }

    /// <summary>How many packages the run upgraded, when apt printed its summary line.</summary>
    public static int? Upgraded(string? output)
    {
        if (string.IsNullOrEmpty(output)) return null;
        var m = Apt2Summary().Match(output);
        if (m.Success) return int.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        m = Apt3Summary().Match(output);
        return m.Success ? int.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture) : null;
    }

    /// <summary>How many packages apt left un-upgraded, from the summary line ("and N not upgraded" / "Not Upgrading: N").</summary>
    public static int? NotUpgraded(string? output)
    {
        if (string.IsNullOrEmpty(output)) return null;
        var m = Apt2NotUpgraded().Match(output);
        if (m.Success) return int.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        m = Apt3NotUpgraded().Match(output);
        return m.Success ? int.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture) : null;
    }

    private static AptHold HeaderHold(string header)
    {
        if (!header.EndsWith(':')) return AptHold.None;
        if (header.Contains("phasing", StringComparison.OrdinalIgnoreCase)) return AptHold.Phased;
        if (header.Contains("kept back", StringComparison.OrdinalIgnoreCase)
            || header.Equals("Not upgrading:", StringComparison.OrdinalIgnoreCase))
            return AptHold.KeptBack;
        return AptHold.None;
    }

    [GeneratedRegex(@"^(\d+) upgraded,", RegexOptions.Multiline)]
    private static partial Regex Apt2Summary();

    [GeneratedRegex(@"^\s*Upgrading: (\d+)", RegexOptions.Multiline)]
    private static partial Regex Apt3Summary();

    [GeneratedRegex(@"and (\d+) not upgraded\.?", RegexOptions.Multiline)]
    private static partial Regex Apt2NotUpgraded();

    [GeneratedRegex(@"Not Upgrading: (\d+)", RegexOptions.Multiline)]
    private static partial Regex Apt3NotUpgraded();
}
