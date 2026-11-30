using System.Globalization;

namespace RemotePCDiagnostics.Core.Localization;

/// <summary>One supported UI language shipped in the app's satellite resource assemblies.</summary>
public sealed record SupportedLanguage(string Code, string NativeName, string StripeLocale);

/// <summary>
/// Tier 1 languages supported by Remote PC Diagnostics: English (neutral fallback), Spanish, German, French, Portuguese (Brazil), and Japanese.
/// </summary>
public static class SupportedLanguages
{
    public const string DefaultCode = "en-US";

    public static IReadOnlyList<SupportedLanguage> All { get; } =
    [
        new("en-US", "English", "en"),
        new("es", "Español", "es"),
        new("de", "Deutsch", "de"),
        new("fr", "Français", "fr"),
        new("pt-BR", "Português (Brasil)", "pt-BR"),
        new("ja", "日本語", "ja"),
    ];

    /// <summary>
    /// Normalizes a culture tag or preference value to one of <see cref="All"/>'s canonical codes,
    /// or <see langword="null"/> for automatic (follow Windows UI language) or unrecognized values.
    /// </summary>
    public static string? Normalize(string? code)
    {
        if (string.IsNullOrWhiteSpace(code)) return null;
        var trimmed = code.Trim().Replace('_', '-');
        if (trimmed.Equals("auto", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("system", StringComparison.OrdinalIgnoreCase))
            return null;

        if (trimmed.Equals("en", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("en-", StringComparison.OrdinalIgnoreCase))
            return "en-US";
        if (trimmed.Equals("es", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("es-", StringComparison.OrdinalIgnoreCase))
            return "es";
        if (trimmed.Equals("de", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("de-", StringComparison.OrdinalIgnoreCase))
            return "de";
        if (trimmed.Equals("fr", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("fr-", StringComparison.OrdinalIgnoreCase))
            return "fr";
        if (trimmed.Equals("pt", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("pt-", StringComparison.OrdinalIgnoreCase))
            return "pt-BR";
        if (trimmed.Equals("ja", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("ja-", StringComparison.OrdinalIgnoreCase))
            return "ja";

        return null;
    }

    /// <summary>Resolves the effective Tier 1 language code from an explicit preference (if any) or the OS UI culture.</summary>
    public static string ResolveEffectiveCode(string? preference, CultureInfo? systemUiCulture = null) =>
        Normalize(preference)
        ?? Normalize((systemUiCulture ?? CultureInfo.InstalledUICulture).Name)
        ?? DefaultCode;

    /// <summary>Returns the canonical Tier 1 code for the current thread's UI culture.</summary>
    public static string CurrentCode =>
        Normalize(CultureInfo.CurrentUICulture.Name) ?? DefaultCode;

    /// <summary>Applies the resolved UI culture to the current thread and as the default for new threads.</summary>
    public static CultureInfo Apply(string? preference, CultureInfo? systemUiCulture = null)
    {
        var code = ResolveEffectiveCode(preference, systemUiCulture);
        var culture = CultureInfo.GetCultureInfo(code);
        CultureInfo.DefaultThreadCurrentUICulture = culture;
        CultureInfo.CurrentUICulture = culture;
        return culture;
    }

    /// <summary>Appends <c>?lang=&lt;code&gt;</c> (or <c>&amp;lang=&lt;code&gt;</c>) to an external Relay URL when the UI is non-English.</summary>
    public static string AppendLangQuery(string url, string? effectiveCode = null)
    {
        if (string.IsNullOrWhiteSpace(url)) return url;
        var code = Normalize(effectiveCode) ?? CurrentCode;
        if (code.Equals(DefaultCode, StringComparison.OrdinalIgnoreCase))
            return url;
        var sep = url.Contains('?', StringComparison.Ordinal) ? "&" : "?";
        return $"{url}{sep}lang={Uri.EscapeDataString(code)}";
    }
}
