using PeakSWC.RemoteBlazorWebView.Wpf;

namespace RemotePCDiagnostics.Host.Tests;

/// <summary>
/// The RemoteBlazorWebView the app ships with starts on the HWND WebView2, not the composition control whose Direct3D 9 interop
/// crashed 1.2.0 (Direct3DHelper.CreateD3D9Device). A RemoteBlazorWebView update that changes that default fails here.
/// </summary>
public class WebView2ControlDefaultTests
{
    [Fact]
    public void RemoteBlazorWebView_defaults_to_the_HWND_WebView2() =>
        Assert.Equal(false, BlazorWebViewBase.UseCompositionControlProperty.GetMetadata(typeof(BlazorWebView)).DefaultValue);
}
