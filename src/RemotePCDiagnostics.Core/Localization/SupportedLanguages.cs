using System.Globalization;

namespace RemotePCDiagnostics.Core.Localization;

/// <summary>One supported UI language shipped in the app's satellite resource assemblies.</summary>
public sealed record SupportedLanguage(string Code, string NativeName, string StripeLocale);

/// <summary>
/// Tier 1 languages supported by Remote PC Diagnostics: English (neutral fallback), Spanish, German, French, Portuguese (Brazil), Japanese, and Simplified Chinese.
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
        new("zh-Hans", "\u7B80\u4F53\u4E2D\u6587", "zh"),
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
        if (trimmed.Equals("zh", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("zh-Hans", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("zh-Hans-", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("zh-CN", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("zh-SG", StringComparison.OrdinalIgnoreCase))
            return "zh-Hans";

        return null;
    }

    private static readonly CultureInfo StartupSystemUiCulture = CultureInfo.CurrentUICulture;
    private static readonly AsyncLocal<CultureInfo?> RequestCulture = new();
    private static volatile CultureInfo? _activeCulture;

    /// <summary>
    /// The active UI culture: a per-request <see cref="WithRequestCulture"/> override when set on the current async flow,
    /// otherwise the process-wide culture applied via <see cref="Apply"/> (so Blazor Dispatcher / ThreadPool
    /// execution contexts that captured the startup culture still render in the user's chosen language),
    /// falling back to <see cref="CultureInfo.CurrentUICulture"/>.
    /// </summary>
    public static CultureInfo ActiveCulture => RequestCulture.Value ?? _activeCulture ?? CultureInfo.CurrentUICulture;

    /// <summary>
    /// Scopes <see cref="ActiveCulture"/> for the current async execution flow (for example, an incoming Agent gRPC request)
    /// without altering the process-wide culture used by background work or concurrent requests.
    /// When <paramref name="languageCode"/> is null, empty, or unrecognized, returns a no-op scope so the process/OS culture stays active.
    /// </summary>
    public static IDisposable WithRequestCulture(string? languageCode)
    {
        var normalized = Normalize(languageCode);
        if (normalized is null)
            return NoopDisposable.Instance;
        var previous = RequestCulture.Value;
        RequestCulture.Value = CultureInfo.GetCultureInfo(normalized);
        return new RequestCultureScope(previous);
    }

    private sealed class RequestCultureScope(CultureInfo? previous) : IDisposable
    {
        private bool _disposed;

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            RequestCulture.Value = previous;
        }
    }

    private sealed class NoopDisposable : IDisposable
    {
        public static readonly NoopDisposable Instance = new();
        public void Dispose() { }
    }

    /// <summary>Resolves the effective Tier 1 language code from an explicit preference (if any) or the OS UI culture.</summary>
    public static string ResolveEffectiveCode(string? preference, CultureInfo? systemUiCulture = null) =>
        Normalize(preference)
        ?? Normalize((systemUiCulture ?? StartupSystemUiCulture).Name)
        ?? DefaultCode;

    /// <summary>Returns the canonical Tier 1 code for the active UI culture.</summary>
    public static string CurrentCode =>
        Normalize(ActiveCulture.Name) ?? DefaultCode;

    /// <summary>Applies the resolved UI culture process-wide, to the current thread, and as the default for new threads.</summary>
    public static CultureInfo Apply(string? preference, CultureInfo? systemUiCulture = null)
    {
        var code = ResolveEffectiveCode(preference, systemUiCulture);
        var culture = CultureInfo.GetCultureInfo(code);
        _activeCulture = culture;
        CultureInfo.DefaultThreadCurrentUICulture = culture;
        CultureInfo.CurrentUICulture = culture;
        return culture;
    }

    /// <summary>Clears the process-wide and request-scoped overrides (intended for unit tests restoring thread-local culture).</summary>
    internal static void ResetActiveCultureForTests()
    {
        RequestCulture.Value = null;
        _activeCulture = null;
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
