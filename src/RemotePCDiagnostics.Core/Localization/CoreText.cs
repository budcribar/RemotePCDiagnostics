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
        Resources.GetString(key, SupportedLanguages.ActiveCulture) ?? key;

    public static string L(string key, params object?[] args)
    {
        var culture = SupportedLanguages.ActiveCulture;
        var template = Resources.GetString(key, culture);
        if (template is null) return key;
        return string.Format(culture, template, args);
    }

    public static string ModuleName(string? slug, string fallback)
    {
        if (string.IsNullOrWhiteSpace(slug)) return fallback;
        if (!string.IsNullOrWhiteSpace(fallback)
            && SupportedLanguages.CurrentCode.Equals(SupportedLanguages.DefaultCode, StringComparison.OrdinalIgnoreCase))
            return fallback;
        var found = Resources.GetString($"Module.{slug}", SupportedLanguages.ActiveCulture);
        return string.IsNullOrWhiteSpace(found) ? fallback : found;
    }
}
