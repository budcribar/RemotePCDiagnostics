using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Host;

/// <summary>
/// The one-pixel window that receives the touch in the fingerprint reader test. On a real PC the reader's touches never reached RPCD while
/// its main window was the active one (its page holds the keyboard focus in WebView2's own process), and did reach a plain window. The
/// prompts are on RPCD's page. It has its own thread, so a slow answer from Windows' biometric service doesn't freeze RPCD.
/// </summary>
[RemotePCDiagnostics.Core.Simulation.HardwareAccess]
internal sealed class FingerprintTouchWindow : IFingerprintTouchWindow
{
    private const int VkLeftButton = 0x01;

    private readonly CancellationTokenSource _closed = new();
    private readonly Window _window;
    private readonly IntPtr _handle;
    private readonly DispatcherTimer _keepActive;
    /// <summary>RPCD's window that was active before this one: it becomes active again at the end.</summary>
    private IntPtr _previous;

    private FingerprintTouchWindow()
    {
        _window = new Window
        {
            Title = "RPCD",
            Left = 0,
            Top = 0,
            Width = 1,
            Height = 1,
            WindowStyle = WindowStyle.None,
            ResizeMode = ResizeMode.NoResize,
            ShowInTaskbar = false,
            ShowActivated = false,
            Topmost = true
        };
        _window.Show();
        _handle = new WindowInteropHelper(_window).Handle;

        // A click on RPCD (its Cancel button, or the click the prompt asks for) makes the main window active: take the touch back from it.
        _keepActive = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(100) };
        _keepActive.Tick += (_, _) => ActivateFromRpcd();
        _keepActive.Start();
        _window.Closed += (_, _) =>
        {
            _keepActive.Stop();
            _closed.Cancel();
            Dispatcher.CurrentDispatcher.BeginInvokeShutdown(DispatcherPriority.Background);
        };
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

    public async Task<bool> ActivateAsync()
    {
        try { await _window.Dispatcher.InvokeAsync(ActivateFromRpcd); }
        catch (TaskCanceledException) { return false; }
        return IsActive;
    }

    public async Task<T> RunAsync<T>(Func<T> work) => await _window.Dispatcher.InvokeAsync(work);

    public void Dispose() => _ = _window.Dispatcher.InvokeAsync(() =>
    {
        if (_closed.IsCancellationRequested) return;
        if (_previous != IntPtr.Zero && GetForegroundWindow() == _handle) _ = SetForegroundWindow(_previous);
        _window.Close();
    });

    /// <summary>Only takes over from RPCD's own window, never from another app the person is using, and not in the middle of a click.</summary>
    private void ActivateFromRpcd()
    {
        var active = GetForegroundWindow();
        if (active == _handle || GetAsyncKeyState(VkLeftButton) < 0) return;
        _ = GetWindowThreadProcessId(active, out var processId);
        if (processId != (uint)Environment.ProcessId) return;
        _previous = active;
        _window.Activate();
    }

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(IntPtr window);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);

    [DllImport("user32.dll")]
    private static extern short GetAsyncKeyState(int key);
}
