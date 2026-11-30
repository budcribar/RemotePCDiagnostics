using System.Globalization;
using System.Resources;

namespace RemotePCDiagnostics.UI.Localization;

/// <summary>
/// Lightweight UI string lookup backed by <c>Resources/UiStrings.resx</c> satellite assemblies.
/// Imported statically in <c>_Imports.razor</c> so Razor components can write <c>@L("Nav.Dashboard")</c>.
/// </summary>
public static class UiText
{
    public static ResourceManager Resources { get; } =
        new("RemotePCDiagnostics.UI.Resources.UiStrings", typeof(UiText).Assembly);

    /// <summary>Returns the localized string for <paramref name="key"/> in <see cref="CultureInfo.CurrentUICulture"/>.</summary>
    public static string L(string key) =>
        Resources.GetString(key, CultureInfo.CurrentUICulture) ?? key;

    /// <summary>Returns the localized composite-formatted string for <paramref name="key"/>.</summary>
    public static string L(string key, params object?[] args)
    {
        var template = Resources.GetString(key, CultureInfo.CurrentUICulture);
        if (template is null) return key;
        return string.Format(CultureInfo.CurrentUICulture, template, args);
    }
}
