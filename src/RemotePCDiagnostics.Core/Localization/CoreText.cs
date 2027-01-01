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
    /// Whether <paramref name="text"/> contains the text of <paramref name="key"/>, in the active language or in English.
    /// The Agent always answers in English, whatever language the app uses.
    /// </summary>
    public static bool Says(string? text, string key) =>
        text is not null
        && (text.Contains(L(key), StringComparison.OrdinalIgnoreCase)
            || Resources.GetString(key, System.Globalization.CultureInfo.InvariantCulture) is { } english
               && text.Contains(OsTerminology.Adapt(english), StringComparison.OrdinalIgnoreCase));

    public static string ModuleName(string? slug, string fallback)
    {
        if (string.IsNullOrWhiteSpace(slug)) return OsTerminology.Adapt(fallback);
        var found = Resources.GetString($"Module.{slug}", SupportedLanguages.ActiveCulture);
        if (!string.IsNullOrWhiteSpace(found))
            return OsTerminology.Adapt(found);
        return OsTerminology.Adapt(fallback);
    }
}
