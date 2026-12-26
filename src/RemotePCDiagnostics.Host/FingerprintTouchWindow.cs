using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Threading;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Localization;

namespace RemotePCDiagnostics.Host;

/// <summary>
/// The small window that asks for a touch in the fingerprint reader test. On a real PC the reader's touches never reached RPCD while its
/// main window was the active one (its page is drawn, and holds the keyboard focus, in WebView2's own process), and did reach a plain
/// window. It has its own thread, so a slow answer from Windows' biometric service doesn't freeze RPCD.
/// </summary>
internal sealed class FingerprintTouchWindow : IFingerprintTouchWindow
{
    private readonly CancellationTokenSource _closed = new();
    private readonly Window _window;
    private readonly TextBlock _text;
    private readonly IntPtr _handle;

    private FingerprintTouchWindow()
    {
        _text = new TextBlock
        {
            FontSize = 20,
            TextAlignment = TextAlignment.Center,
            TextWrapping = TextWrapping.Wrap,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(24)
        };
        _window = new Window
        {
            Title = "RPCD",
            Width = 460,
            Height = 220,
            Content = _text,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterScreen,
            // Above RPCD's own window, which may be full screen, so the person can click it when Windows doesn't activate it.
            Topmost = true
        };
        _window.Closed += (_, _) =>
        {
            _closed.Cancel();
            Dispatcher.CurrentDispatcher.BeginInvokeShutdown(DispatcherPriority.Background);
        };
        _window.Show();
        _handle = new WindowInteropHelper(_window).Handle;
    }

    public static Task<IFingerprintTouchWindow?> OpenAsync()
    {
        var opened = new TaskCompletionSource<IFingerprintTouchWindow?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try { opened.SetResult(new FingerprintTouchWindow()); }
            catch (Exception ex)
            {
                opened.SetException(ex);
                return;
            }
            Dispatcher.Run();
        })
        { IsBackground = true, Name = "Fingerprint touch window" };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return opened.Task;
    }

    public bool IsActive => !_closed.IsCancellationRequested && GetForegroundWindow() == _handle;

    public CancellationToken Closed => _closed.Token;

    public void Show(string text) => _ = _window.Dispatcher.InvokeAsync(() => _text.Text = text);

    public async Task<bool> ActivateAsync()
    {
        if (_closed.IsCancellationRequested) return false;
        try { await _window.Dispatcher.InvokeAsync(_window.Activate); }
        catch (TaskCanceledException) { return false; }
        return IsActive;
    }

    public async Task<T> RunAsync<T>(Func<T> work) => await _window.Dispatcher.InvokeAsync(work);

    public void Dispose()
    {
        if (!_closed.IsCancellationRequested) _ = _window.Dispatcher.InvokeAsync(_window.Close);
    }

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();
}
