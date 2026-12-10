using System.Resources;
using RemotePCDiagnostics.Core.Localization;

namespace RemotePCDiagnostics.UI.Localization;

/// <summary>
/// Lightweight UI string lookup backed by <c>Resources/UiStrings.resx</c> satellite assemblies.
/// Imported statically in <c>_Imports.razor</c> so Razor components can write <c>@L("Nav.Dashboard")</c>.
/// </summary>
public static class UiText
{
    public static ResourceManager Resources { get; } =
        new("RemotePCDiagnostics.UI.Resources.UiStrings", typeof(UiText).Assembly);

    /// <summary>Returns the localized string for <paramref name="key"/> in <see cref="SupportedLanguages.ActiveCulture"/>.</summary>
    public static string L(string key) =>
        OsTerminology.Adapt(Resources.GetString(key, SupportedLanguages.ActiveCulture) ?? key);

    /// <summary>Returns the localized composite-formatted string for <paramref name="key"/>.</summary>
    public static string L(string key, params object?[] args)
    {
        var culture = SupportedLanguages.ActiveCulture;
        var template = Resources.GetString(key, culture);
        if (template is null) return key;
        return OsTerminology.Adapt(string.Format(culture, template, args));
    }
}
