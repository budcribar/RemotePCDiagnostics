using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

public sealed class StaticAssetCachePolicyTests
{
    [Theory]
    [InlineData("https://0.0.0.0/", "text/html")]
    [InlineData("https://0.0.0.0/index.html", "text/html")]
    [InlineData("https://0.0.0.0/index.html", "")]
    [InlineData("https://0.0.0.0/api/data.json", "application/json")]
    [InlineData("https://0.0.0.0/secret.txt", "text/plain")]
    public void Html_and_non_static_paths_stay_no_store(string url, string contentType)
    {
        Assert.Equal(StaticAssetCachePolicy.NoStore, StaticAssetCachePolicy.CacheControlFor(new Uri(url), contentType));
    }

    [Theory]
    [InlineData("https://0.0.0.0/_content/RemotePCDiagnostics.UI/app.css", "text/css")]
    [InlineData("https://0.0.0.0/_content/RemotePCDiagnostics.UI/dialogs.js", "text/javascript")]
    [InlineData("https://0.0.0.0/_framework/blazor.webview.js", "text/javascript")]
    [InlineData("https://0.0.0.0/_framework/dotnet.native.wasm", "application/wasm")]
    [InlineData("https://0.0.0.0/img/diagnostic-pulse.gif", "image/gif")]
    [InlineData("https://0.0.0.0/fonts/inter.woff2", "font/woff2")]
    public void Static_assets_are_cacheable(string url, string contentType)
    {
        Assert.Equal(StaticAssetCachePolicy.StaticAsset, StaticAssetCachePolicy.CacheControlFor(new Uri(url), contentType));
    }
}
