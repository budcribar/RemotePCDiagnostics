using System.Resources;

namespace RemotePCDiagnostics.Core.Localization;

/// <summary>
/// Core string lookup backed by <c>Resources/CoreStrings.resx</c> satellite assemblies for exported reports and Core diagnostics.
/// </summary>
public static class CoreText
{
    public static ResourceManager Resources { get; } =
        new("RemotePCDiagnostics.Core.Resources.CoreStrings", typeof(CoreText).Assembly);

    public static string L(string key) =>
        OsTerminology.Adapt(Resources.GetString(key, SupportedLanguages.ActiveCulture) ?? key);

    public static string L(string key, params object?[] args)
    {
        var culture = SupportedLanguages.ActiveCulture;
        var template = Resources.GetString(key, culture);
        if (template is null) return key;
        return OsTerminology.Adapt(string.Format(culture, template, args));
    }

    /// <summary>
    /// Whether <paramref name="text"/> contains the text of <paramref name="key"/> in any supported language. The Agent
    /// answers in Windows' language, which can differ from the language chosen in the app. Placeholders in the text
    /// match anything: the parts around them have to appear in order.
    /// </summary>
    public static bool Says(string? text, string key) =>
        text is not null
        && SupportedLanguages.All.Any(l =>
            Resources.GetString(key, System.Globalization.CultureInfo.GetCultureInfo(l.Code)) is { } said
            && ContainsTemplate(text, OsTerminology.Adapt(said)));

    /// <summary>Whether <paramref name="text"/> contains the text of any of <paramref name="keys"/> in any supported language.</summary>
    public static bool SaysAny(string? text, params ReadOnlySpan<string> keys)
    {
        if (string.IsNullOrWhiteSpace(text)) return false;
        foreach (var key in keys)
            if (Says(text, key)) return true;
        return false;
    }

    /// <summary>
    /// Where a verdict's short label ends: the index of the first colon that separates it from the sentence ("Passed: ...",
    /// French "Réussi : ...", Japanese and Chinese "合格：..."), and where the sentence starts. Null when there's no such colon.
    /// </summary>
    public static (int LabelEnd, int DetailStart)? SplitLabel(string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] != '：' && !(text[i] == ':' && i + 1 < text.Length && text[i + 1] == ' ')) continue;
            var end = i;
            while (end > 0 && char.IsWhiteSpace(text[end - 1])) end--;
            var start = i + 1;
            while (start < text.Length && char.IsWhiteSpace(text[start])) start++;
            return (end, start);
        }
        return null;
    }

    private static bool ContainsTemplate(string text, string template)
    {
        var at = 0;
        var from = 0;
        var matched = false;
        while (from < template.Length)
        {
            var open = template.IndexOf('{', from);
            var close = open < 0 ? -1 : template.IndexOf('}', open);
            var part = close < 0 ? template[from..] : template[from..open];
            from = close < 0 ? template.Length : close + 1;
            if (string.IsNullOrWhiteSpace(part)) continue;
            var found = text.IndexOf(part, at, StringComparison.OrdinalIgnoreCase);
            if (found < 0) return false;
            at = found + part.Length;
            matched = true;
        }
        return matched;
    }

    public static string ModuleName(string? slug, string fallback)
    {
        if (string.IsNullOrWhiteSpace(slug)) return OsTerminology.Adapt(fallback);
        var found = Resources.GetString($"Module.{slug}", SupportedLanguages.ActiveCulture);
        if (!string.IsNullOrWhiteSpace(found))
            return OsTerminology.Adapt(found);
        return OsTerminology.Adapt(fallback);
    }
}
