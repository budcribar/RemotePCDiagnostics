using System.Globalization;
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
        Resources.GetString(key, CultureInfo.CurrentUICulture) ?? key;

    public static string L(string key, params object?[] args)
    {
        var template = Resources.GetString(key, CultureInfo.CurrentUICulture);
        if (template is null) return key;
        return string.Format(CultureInfo.CurrentUICulture, template, args);
    }
}
