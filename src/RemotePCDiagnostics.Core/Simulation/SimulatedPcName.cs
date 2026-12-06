using System.Text;
using System.Text.Json;
using RemotePCDiagnostics.Core.Recording;

namespace RemotePCDiagnostics.Core.Simulation;

/// <summary>
/// A recording has the recorded PC's name replaced with a placeholder (<c>&lt;pc:d5a3a4&gt;</c>, <see cref="RecordingScrubber"/>). A simulated PC
/// shows its own name there instead, so the Dashboard reads "LAB-1 (simulated) (HP OmniBook …)", not "&lt;pc:d5a3a4&gt; (HP OmniBook …)".
/// Event log XML holds the placeholder escaped (<c>&amp;lt;pc:…&amp;gt;</c>), so that form is replaced too, with the name escaped the same way.
/// </summary>
public static class SimulatedPcName
{
    private const string Open = "<pc:", Close = ">";
    private const string XmlOpen = "&lt;pc:", XmlClose = "&gt;";
    /// <summary>The scrubber's ids are a few hex characters; anything longer isn't a placeholder.</summary>
    private const int MaxIdLength = 16;

    public static RecordedCall Apply(RecordedCall call, string name)
    {
        var stdOut = Replace(call.StdOut, name);
        var stdErr = Replace(call.StdErr, name);
        var rows = call.Rows is { } r && r.Any(row => row.Values.Any(Holds)) ? r.Select(row => Row(row, name)).ToList() : call.Rows;
        return ReferenceEquals(stdOut, call.StdOut) && ReferenceEquals(stdErr, call.StdErr) && ReferenceEquals(rows, call.Rows)
            ? call
            : call with { StdOut = stdOut, StdErr = stdErr, Rows = rows };
    }

    /// <summary><paramref name="text"/> with every PC placeholder replaced by <paramref name="name"/>; the same instance when there is none.</summary>
    public static string? Replace(string? text, string name)
    {
        if (text is null || (!text.Contains(Open, StringComparison.Ordinal) && !text.Contains(XmlOpen, StringComparison.Ordinal))) return text;
        var plain = ReplaceForm(text, Open, Close, name);
        return ReplaceForm(plain, XmlOpen, XmlClose, System.Security.SecurityElement.Escape(name) ?? name);
    }

    private static string ReplaceForm(string text, string open, string close, string name)
    {
        var result = new StringBuilder(text.Length);
        var at = 0;
        while (at < text.Length)
        {
            var start = text.IndexOf(open, at, StringComparison.Ordinal);
            if (start < 0) break;
            var idStart = start + open.Length;
            var end = text.IndexOf(close, idStart, StringComparison.Ordinal);
            if (end < 0 || end - idStart is 0 or > MaxIdLength || !IsId(text.AsSpan(idStart, end - idStart)))
            {
                result.Append(text, at, idStart - at);
                at = idStart;
                continue;
            }
            result.Append(text, at, start - at).Append(name);
            at = end + close.Length;
        }
        return result.Append(text, at, text.Length - at).ToString();
    }

    private static bool IsId(ReadOnlySpan<char> id)
    {
        foreach (var c in id)
            if (!char.IsAsciiLetterOrDigit(c)) return false;
        return true;
    }

    private static bool Holds(JsonElement value) =>
        value.ValueKind == JsonValueKind.String && value.GetString() is { } s
        && (s.Contains(Open, StringComparison.Ordinal) || s.Contains(XmlOpen, StringComparison.Ordinal));

    private static Dictionary<string, JsonElement> Row(Dictionary<string, JsonElement> row, string name) =>
        row.ToDictionary(e => e.Key, e => Holds(e.Value) ? JsonSerializer.SerializeToElement(Replace(e.Value.GetString(), name)) : e.Value,
            row.Comparer);
}
