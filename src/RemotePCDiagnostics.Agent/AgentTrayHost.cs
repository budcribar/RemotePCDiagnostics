using System.Diagnostics;
using System.Runtime.InteropServices;
using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// User-session taskbar notification-area (system tray) icon shown while the agent service is connected to the relay.
/// Uses pure Win32 (<c>Shell_NotifyIconW</c> + a hidden top-level window) so the agent stays free of WinForms/WPF dependencies.
/// </summary>
internal static class AgentTrayHost
{
    private const int CallbackMessage = 0x8000 + 1; // WM_APP + 1
    private const int WM_NULL = 0x0000;
    private const int WM_DESTROY = 0x0002;
    private const int WM_CLOSE = 0x0010;
    private const int WM_QUERYENDSESSION = 0x0011;
    private const int WM_ENDSESSION = 0x0016;
    private const int WM_COMMAND = 0x0111;
    private const int WM_TIMER = 0x0113;
    private const int WM_LBUTTONUP = 0x0202;
    private const int WM_LBUTTONDBLCLK = 0x0203;
    private const int WM_RBUTTONUP = 0x0205;

    private const int NIM_ADD = 0;
    private const int NIM_MODIFY = 1;
    private const int NIM_DELETE = 2;
    private const int NIM_SETVERSION = 4;
    private const int NOTIFYICON_VERSION_4 = 4;
    private const int NIF_MESSAGE = 0x00000001;
    private const int NIF_ICON = 0x00000002;
    private const int NIF_TIP = 0x00000004;
    private const int NIF_INFO = 0x00000010;
    private const int NIIF_INFO = 0x00000001;

    private const uint MF_STRING = 0x00000000;
    private const uint MF_GRAYED = 0x00000001;
    private const uint MF_DISABLED = 0x00000002;
    private const uint MF_SEPARATOR = 0x00000800;
    private const uint TPM_RIGHTBUTTON = 0x0002;
    private const uint TPM_BOTTOMALIGN = 0x0020;

    private const uint TimerIdPoll = 1;
    private const uint MenuIdOpenApp = 1001;

    private delegate IntPtr WndProcDelegate(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);

    public static int Run(bool notifyReady)
    {
        if (!OperatingSystem.IsWindows())
            return Program.ExitOk;

        using var mutex = new Mutex(initiallyOwned: true, AgentTrayPolicy.TrayMutexName, out var createdNew);
        if (!createdNew)
        {
            if (notifyReady)
                SignalExistingTrayNotifyReady();
            return Program.ExitOk;
        }

        try
        {
            using var host = new TrayWindow(notifyReady);
            host.RunMessageLoop();
            return Program.ExitOk;
        }
        catch
        {
            return Program.ExitOk;
        }
        finally
        {
            try { mutex.ReleaseMutex(); } catch { }
        }
    }

    private static void SignalExistingTrayNotifyReady()
    {
        try
        {
            var hwnd = FindWindowW(AgentTrayPolicy.TrayWindowClass, null);
            if (hwnd != IntPtr.Zero)
            {
                var msg = RegisterWindowMessageW(AgentTrayPolicy.NotifyReadyMessageName);
                if (msg != 0)
                    PostMessageW(hwnd, msg, IntPtr.Zero, IntPtr.Zero);
            }
        }
        catch { }
    }

    private sealed class TrayWindow : IDisposable
    {
        private readonly WndProcDelegate _wndProc;
        private readonly IntPtr _hInstance;
        private readonly IntPtr _hwnd;
        private readonly IntPtr _icon;
        private readonly bool _ownsIcon;
        private readonly uint _taskbarCreatedMsg;
        private readonly uint _notifyReadyMsg;

        private bool _iconAdded;
        private bool _pendingReadyNotice;
        private string _currentTip = AgentTrayPolicy.Tooltip(null);
        private string? _lastGroup;
        private DateTimeOffset? _disconnectedSinceUtc;
        private bool _disposed;

        public TrayWindow(bool notifyReady)
        {
            _pendingReadyNotice = notifyReady;
            _wndProc = WndProc;
            _hInstance = GetModuleHandleW(null);
            _taskbarCreatedMsg = RegisterWindowMessageW("TaskbarCreated");
            _notifyReadyMsg = RegisterWindowMessageW(AgentTrayPolicy.NotifyReadyMessageName);

            var wc = new WNDCLASSEXW
            {
                cbSize = (uint)Marshal.SizeOf<WNDCLASSEXW>(),
                lpfnWndProc = Marshal.GetFunctionPointerForDelegate(_wndProc),
                hInstance = _hInstance,
                lpszClassName = AgentTrayPolicy.TrayWindowClass,
            };
            RegisterClassExW(ref wc);

            // Top-level hidden window (not HWND_MESSAGE) so we receive TaskbarCreated after Explorer restarts.
            _hwnd = CreateWindowExW(
                0,
                AgentTrayPolicy.TrayWindowClass,
                AgentTrayPolicy.ReadyNotificationTitle,
                0,
                0, 0, 0, 0,
                IntPtr.Zero,
                IntPtr.Zero,
                _hInstance,
                IntPtr.Zero);

            var small = new IntPtr[1];
            var path = Environment.ProcessPath;
            if (path is not null && ExtractIconExW(path, 0, null, small, 1) > 0 && small[0] != IntPtr.Zero)
            {
                _icon = small[0];
                _ownsIcon = true;
            }
            else
            {
                _icon = LoadIconW(IntPtr.Zero, (IntPtr)32512); // IDI_APPLICATION
            }

            if (_hwnd != IntPtr.Zero)
            {
                PollStatus();
                SetTimer(_hwnd, (UIntPtr)TimerIdPoll, (uint)AgentTrayPolicy.StatusPollInterval.TotalMilliseconds, IntPtr.Zero);
            }
        }

        public void RunMessageLoop()
        {
            if (_hwnd == IntPtr.Zero)
                return;

            while (GetMessageW(out var msg, IntPtr.Zero, 0, 0) > 0)
            {
                TranslateMessage(ref msg);
                DispatchMessageW(ref msg);
            }
        }

        private void PollStatus()
        {
            var status = ReadStatusQuiet();
            if (AgentTrayPolicy.ShouldShowIcon(status))
            {
                _disconnectedSinceUtc = null;
                _lastGroup = status?.Group;
                var tip = AgentTrayPolicy.Tooltip(_lastGroup);
                if (!_iconAdded)
                {
                    _currentTip = tip;
                    AddOrUpdateIcon(add: true, showReadyNotice: _pendingReadyNotice);
                    _pendingReadyNotice = false;
                }
                else if (!string.Equals(tip, _currentTip, StringComparison.Ordinal) || _pendingReadyNotice)
                {
                    _currentTip = tip;
                    AddOrUpdateIcon(add: false, showReadyNotice: _pendingReadyNotice);
                    _pendingReadyNotice = false;
                }
            }
            else
            {
                RemoveIcon();
                _disconnectedSinceUtc ??= DateTimeOffset.UtcNow;
                if (DateTimeOffset.UtcNow - _disconnectedSinceUtc.Value >= AgentTrayPolicy.DisconnectedExitDelay)
                {
                    DestroyWindow(_hwnd);
                }
            }
        }

        private void AddOrUpdateIcon(bool add, bool showReadyNotice)
        {
            var baseData = new NOTIFYICONDATAW
            {
                cbSize = Marshal.SizeOf<NOTIFYICONDATAW>(),
                hWnd = _hwnd,
                uID = 1,
                uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP,
                uCallbackMessage = CallbackMessage,
                hIcon = _icon,
                szTip = _currentTip,
                szInfo = string.Empty,
                szInfoTitle = string.Empty,
            };

            if (add || !_iconAdded)
            {
                if (Shell_NotifyIconW(NIM_ADD, ref baseData))
                {
                    _iconAdded = true;
                    var ver = new NOTIFYICONDATAW
                    {
                        cbSize = Marshal.SizeOf<NOTIFYICONDATAW>(),
                        hWnd = _hwnd,
                        uID = 1,
                        uTimeoutOrVersion = NOTIFYICON_VERSION_4,
                        szTip = string.Empty,
                        szInfo = string.Empty,
                        szInfoTitle = string.Empty,
                    };
                    Shell_NotifyIconW(NIM_SETVERSION, ref ver);
                }
            }
            else if (!Shell_NotifyIconW(NIM_MODIFY, ref baseData))
            {
                _iconAdded = Shell_NotifyIconW(NIM_ADD, ref baseData);
            }

            if (showReadyNotice && _iconAdded)
            {
                var infoData = new NOTIFYICONDATAW
                {
                    cbSize = Marshal.SizeOf<NOTIFYICONDATAW>(),
                    hWnd = _hwnd,
                    uID = 1,
                    uFlags = NIF_INFO | NIF_TIP,
                    szTip = _currentTip,
                    szInfoTitle = AgentTrayPolicy.ReadyNotificationTitle,
                    szInfo = AgentTrayPolicy.ReadyNotificationText(_lastGroup),
                    dwInfoFlags = NIIF_INFO,
                };
                Shell_NotifyIconW(NIM_MODIFY, ref infoData);
            }
        }

        private void RemoveIcon()
        {
            if (!_iconAdded)
                return;

            var data = new NOTIFYICONDATAW
            {
                cbSize = Marshal.SizeOf<NOTIFYICONDATAW>(),
                hWnd = _hwnd,
                uID = 1,
                szTip = string.Empty,
                szInfo = string.Empty,
                szInfoTitle = string.Empty,
            };
            Shell_NotifyIconW(NIM_DELETE, ref data);
            _iconAdded = false;
        }

        private void ShowContextMenu()
        {
            var menu = CreatePopupMenu();
            if (menu == IntPtr.Zero)
                return;

            try
            {
                AppendMenuW(menu, MF_STRING | MF_GRAYED | MF_DISABLED, UIntPtr.Zero, _currentTip);
                var hostExe = TryFindDesktopAppExe();
                if (!string.IsNullOrWhiteSpace(hostExe))
                {
                    AppendMenuW(menu, MF_SEPARATOR, UIntPtr.Zero, null);
                    AppendMenuW(menu, MF_STRING, (UIntPtr)MenuIdOpenApp, AgentTrayPolicy.OpenAppMenuText());
                }

                if (GetCursorPos(out var pt))
                {
                    SetForegroundWindow(_hwnd);
                    TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.X, pt.Y, 0, _hwnd, IntPtr.Zero);
                    PostMessageW(_hwnd, WM_NULL, IntPtr.Zero, IntPtr.Zero);
                }
            }
            finally
            {
                DestroyMenu(menu);
            }
        }

        private static void OpenDesktopApp()
        {
            try
            {
                var exe = TryFindDesktopAppExe();
                if (string.IsNullOrWhiteSpace(exe))
                    return;

                Process.Start(new ProcessStartInfo
                {
                    FileName = exe,
                    UseShellExecute = true,
                    WorkingDirectory = Path.GetDirectoryName(exe) ?? "",
                });
            }
            catch { }
        }

        private static string? TryFindDesktopAppExe()
        {
            try { return AgentPaths.TryFindLocalInstalledHostExe() ?? AgentPaths.TryFindStoreHostExe(); }
            catch { return null; }
        }

        private static AgentLinkStatus? ReadStatusQuiet()
        {
            try
            {
                var path = AgentPaths.StatusPath();
                return File.Exists(path) ? AgentLinkStatus.Parse(File.ReadAllText(path)) : null;
            }
            catch
            {
                return null;
            }
        }

        private IntPtr WndProc(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam)
        {
            if (msg == WM_TIMER && wParam == (IntPtr)TimerIdPoll)
            {
                PollStatus();
                return IntPtr.Zero;
            }

            if (msg == CallbackMessage)
            {
                var mouse = (int)(lParam.ToInt64() & 0xFFFF);
                if (mouse is WM_RBUTTONUP or WM_LBUTTONUP)
                    ShowContextMenu();
                else if (mouse == WM_LBUTTONDBLCLK)
                    OpenDesktopApp();
                return IntPtr.Zero;
            }

            if (msg == WM_COMMAND)
            {
                var cmdId = (uint)(wParam.ToInt64() & 0xFFFF);
                if (cmdId == MenuIdOpenApp)
                    OpenDesktopApp();
                return IntPtr.Zero;
            }

            if (_taskbarCreatedMsg != 0 && msg == _taskbarCreatedMsg)
            {
                _iconAdded = false;
                PollStatus();
                return IntPtr.Zero;
            }

            if (_notifyReadyMsg != 0 && msg == _notifyReadyMsg)
            {
                _pendingReadyNotice = true;
                PollStatus();
                return IntPtr.Zero;
            }

            if (msg == WM_QUERYENDSESSION)
                return (IntPtr)1;

            if (msg is WM_ENDSESSION or WM_CLOSE)
            {
                DestroyWindow(hwnd);
                return IntPtr.Zero;
            }

            if (msg == WM_DESTROY)
            {
                KillTimer(hwnd, (UIntPtr)TimerIdPoll);
                RemoveIcon();
                PostQuitMessage(0);
                return IntPtr.Zero;
            }

            return DefWindowProcW(hwnd, msg, wParam, lParam);
        }

        public void Dispose()
        {
            if (_disposed)
                return;
            _disposed = true;
            RemoveIcon();
            if (_hwnd != IntPtr.Zero)
                DestroyWindow(_hwnd);
            if (_ownsIcon && _icon != IntPtr.Zero)
                DestroyIcon(_icon);
            UnregisterClassW(AgentTrayPolicy.TrayWindowClass, _hInstance);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MSG
    {
        public IntPtr hwnd;
        public uint message;
        public IntPtr wParam;
        public IntPtr lParam;
        public uint time;
        public POINT pt;
        public uint lPrivate;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WNDCLASSEXW
    {
        public uint cbSize;
        public uint style;
        public IntPtr lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public IntPtr hInstance;
        public IntPtr hIcon;
        public IntPtr hCursor;
        public IntPtr hbrBackground;
        public string? lpszMenuName;
        public string lpszClassName;
        public IntPtr hIconSm;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NOTIFYICONDATAW
    {
        public int cbSize;
        public IntPtr hWnd;
        public int uID;
        public int uFlags;
        public int uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string szTip;
        public int dwState;
        public int dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string szInfo;
        public int uTimeoutOrVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string szInfoTitle;
        public int dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandleW(string? moduleName);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ushort RegisterClassExW(ref WNDCLASSEXW lpwcx);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool UnregisterClassW(string lpClassName, IntPtr hInstance);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateWindowExW(
        uint dwExStyle, string lpClassName, string lpWindowName, uint dwStyle,
        int x, int y, int nWidth, int nHeight,
        IntPtr hWndParent, IntPtr hMenu, IntPtr hInstance, IntPtr lpParam);

    [DllImport("user32.dll")]
    private static extern bool DestroyWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern IntPtr DefWindowProcW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern int GetMessageW(out MSG lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

    [DllImport("user32.dll")]
    private static extern bool TranslateMessage(ref MSG lpMsg);

    [DllImport("user32.dll")]
    private static extern IntPtr DispatchMessageW(ref MSG lpMsg);

    [DllImport("user32.dll")]
    private static extern void PostQuitMessage(int nExitCode);

    [DllImport("user32.dll")]
    private static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr FindWindowW(string lpClassName, string? lpWindowName);

    [DllImport("user32.dll")]
    private static extern UIntPtr SetTimer(IntPtr hWnd, UIntPtr nIDEvent, uint uElapse, IntPtr lpTimerFunc);

    [DllImport("user32.dll")]
    private static extern bool KillTimer(IntPtr hWnd, UIntPtr uIDEvent);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern uint RegisterWindowMessageW(string lpString);

    [DllImport("user32.dll")]
    private static extern IntPtr CreatePopupMenu();

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool AppendMenuW(IntPtr hMenu, uint uFlags, UIntPtr uIDNewItem, string? lpNewItem);

    [DllImport("user32.dll")]
    private static extern bool DestroyMenu(IntPtr hMenu);

    [DllImport("user32.dll")]
    private static extern bool TrackPopupMenu(IntPtr hMenu, uint uFlags, int x, int y, int nReserved, IntPtr hWnd, IntPtr prcRect);

    [DllImport("user32.dll")]
    private static extern bool GetCursorPos(out POINT lpPoint);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Shell_NotifyIconW(int dwMessage, ref NOTIFYICONDATAW lpData);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern uint ExtractIconExW(string lpszFile, int nIconIndex, IntPtr[]? phiconLarge, IntPtr[]? phiconSmall, uint nIcons);

    [DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr hIcon);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr LoadIconW(IntPtr hInstance, IntPtr lpIconName);
}
