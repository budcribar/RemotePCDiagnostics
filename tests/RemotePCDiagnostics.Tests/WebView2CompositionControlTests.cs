namespace RemotePCDiagnostics.Tests;

/// <summary>
/// The app's windows must stay on the HWND WebView2. The composition control (WebView2CompositionControl) builds a Direct3D 9 device for
/// WPF's D3DImage, and 1.2.0 crashed in Direct3DHelper.CreateD3D9Device on window load and after display changes (Nov 21 on the Lenovo).
/// RemoteBlazorWebView defaults to the HWND control; nothing in this repo may turn the composition control back on.
/// </summary>
public sealed class WebView2CompositionControlTests
{
    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "RemotePCDiagnostics.sln"))) return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repository root containing RemotePCDiagnostics.sln.");
    }

    private static bool IsBuildOutput(string path) =>
        path.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Any(p => p is "bin" or "obj");

    [Fact]
    public void No_window_in_the_app_turns_on_the_WebView2_composition_control()
    {
        var src = Path.Combine(FindRepoRoot(), "src");
        var files = Directory.EnumerateFiles(src, "*.*", SearchOption.AllDirectories)
            .Where(f => f.EndsWith(".cs", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".xaml", StringComparison.OrdinalIgnoreCase))
            .Where(f => !IsBuildOutput(Path.GetRelativePath(src, f)))
            .ToList();
        Assert.NotEmpty(files);
        var offenders = files.Where(f =>
        {
            var text = File.ReadAllText(f);
            return text.Contains("UseCompositionControl", StringComparison.Ordinal) || text.Contains("WebView2CompositionControl", StringComparison.Ordinal);
        }).Select(f => Path.GetRelativePath(src, f)).ToList();
        Assert.True(offenders.Count == 0,
            "The WebView2 composition control (Direct3D 9 interop) crashed 1.2.0; keep the HWND WebView2. Found in: " + string.Join(", ", offenders));
    }
}
