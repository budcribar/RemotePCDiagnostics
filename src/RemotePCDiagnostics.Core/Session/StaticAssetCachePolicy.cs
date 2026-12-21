namespace RemotePCDiagnostics.Core.Session;

/// <summary>
/// Shared HTTP <c>Cache-Control</c> policy for RPCD's static WebView assets (Windows WPF and Unix Photino hosts).
/// HTML stays unstored so the relay's rewritten host page and session routing are always fresh; static assets
/// (CSS, JS, WASM, images, fonts) may be cached by browsers for an hour instead of MAUI's default <c>no-store</c>.
/// </summary>
public static class StaticAssetCachePolicy
{
    public const string NoStore = "no-cache, max-age=0, must-revalidate, no-store";
    public const string StaticAsset = "public, max-age=3600";

    private static readonly string[] CacheableExtensions =
    [
        ".css", ".js", ".mjs", ".wasm",
        ".gif", ".png", ".jpg", ".jpeg", ".webp", ".svg", ".ico",
        ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ];

    public static string CacheControlFor(Uri uri, string? contentType)
    {
        if (string.Equals(contentType, "text/html", StringComparison.OrdinalIgnoreCase))
            return NoStore;

        var path = uri.AbsolutePath;
        if (string.IsNullOrEmpty(path) || path == "/" || path.EndsWith(".html", StringComparison.OrdinalIgnoreCase))
            return NoStore;

        var dot = path.LastIndexOf('.');
        if (dot >= 0)
        {
            var ext = path[dot..];
            foreach (var allowed in CacheableExtensions)
            {
                if (ext.Equals(allowed, StringComparison.OrdinalIgnoreCase))
                    return StaticAsset;
            }
        }

        return NoStore;
    }
}
