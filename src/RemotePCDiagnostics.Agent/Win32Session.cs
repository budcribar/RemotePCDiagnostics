using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// Win32 session discovery, SCM parent detection, desktop consent dialog (<c>MessageBoxTimeoutW</c>),
/// and <c>CreateProcessAsUserW</c> interactive user-session launcher for Session 0 Windows Services.
/// </summary>
internal static class Win32Session
{
    private const uint NoSessionId = 0xFFFFFFFF;
    private const uint MB_YESNO = 0x00000004;
    private const uint MB_ICONQUESTION = 0x00000020;
    private const uint MB_DEFBUTTON2 = 0x00000100;
    private const uint MB_SETFOREGROUND = 0x00010000;
    private const uint MB_TOPMOST = 0x00040000;
    private const int SW_HIDE = 0;

    /// <summary>
    /// Hides and detaches the console window allocated for this process when running in non-console modes
    /// (such as launcher mode, helper mode, or Windows Service mode).
    /// </summary>
    /// <remarks>
    /// <c>FreeConsole</c> closes the underlying console handles without resetting the process's standard handle table.
    /// Later, Windows can recycle those numeric handle slots for kernel objects that cannot be duplicated (such as ALPC ports
    /// or completion packets), causing child process launches that inherit an unredirected standard handle to fail with
    /// <c>ERROR_NOT_SUPPORTED</c> (50). Resetting freed console/invalid standard handles to <see cref="IntPtr.Zero"/> prevents that.
    /// </remarks>
    public static void SuppressConsoleWindow()
    {
        if (!OperatingSystem.IsWindows())
            return;

        try
        {
            var clear = ConsoleStdHandles.CaptureHandlesToClear();

            var hWnd = GetConsoleWindow();
            if (hWnd != IntPtr.Zero)
            {
                ShowWindow(hWnd, SW_HIDE);
            }

            var freed = FreeConsole();
            ConsoleStdHandles.ClearAfterFreeConsole(clear, freed);
        }
        catch
        {
            // Best effort; ignore failures if running under headless/restricted environments.
        }
    }

    /// <summary>
    /// Attaches to the parent console when a CLI subcommand (status, install, uninstall, help) is invoked interactively
    /// from a terminal, without creating a console window for redirected or background launches.
    /// </summary>
    public static void AttachParentConsole(bool allocateIfNeeded = false)
    {
        if (!OperatingSystem.IsWindows())
            return;

        try
        {
            if (Console.IsOutputRedirected && Console.IsErrorRedirected)
                return;
            ConsoleStdHandles.AttachOrAllocate(allocateIfNeeded);
        }
        catch
        {
            // Best effort.
        }
    }

    [RemotePCDiagnostics.Core.Simulation.SimulationAllowed("manages this process's own console handles so background runs don't flash a window and child launches don't inherit freed handles")]
    private static class ConsoleStdHandles
    {
        private const int STD_INPUT_HANDLE = -10;
        private const int STD_OUTPUT_HANDLE = -11;
        private const int STD_ERROR_HANDLE = -12;
        private const uint FILE_TYPE_UNKNOWN = 0x0000;
        private const uint FILE_TYPE_DISK = 0x0001;
        private const uint FILE_TYPE_CHAR = 0x0002;
        private const uint FILE_TYPE_PIPE = 0x0003;
        private const uint ATTACH_PARENT_PROCESS = 0xFFFFFFFF;
        private static readonly IntPtr InvalidHandleValue = new(-1);

        public static void AttachOrAllocate(bool allocateIfNeeded)
        {
            // AttachConsole / AllocConsole overwrites the process's STD_*_HANDLE slots with the console handles,
            // which would silently swallow piped stdout/stderr (e.g. PowerShell `$out = & agent.exe help`, which
            // redirects stdout without redirecting stderr). Preserve any already-redirected pipe/file handle.
            var savedIn = GetRedirectedHandle(STD_INPUT_HANDLE);
            var savedOut = GetRedirectedHandle(STD_OUTPUT_HANDLE);
            var savedErr = GetRedirectedHandle(STD_ERROR_HANDLE);

            var attached = AttachConsole(ATTACH_PARENT_PROCESS) || (allocateIfNeeded && AllocConsole());
            if (!attached)
                return;

            if (savedIn != IntPtr.Zero) SetStdHandle(STD_INPUT_HANDLE, savedIn);
            if (savedOut != IntPtr.Zero) SetStdHandle(STD_OUTPUT_HANDLE, savedOut);
            if (savedErr != IntPtr.Zero) SetStdHandle(STD_ERROR_HANDLE, savedErr);
        }

        private static IntPtr GetRedirectedHandle(int stdHandle)
        {
            var h = GetStdHandle(stdHandle);
            if (h == IntPtr.Zero || h == InvalidHandleValue)
                return IntPtr.Zero;
            var type = GetFileType(h);
            return type is FILE_TYPE_DISK or FILE_TYPE_PIPE ? h : IntPtr.Zero;
        }

        public static (bool In, bool Out, bool Err) CaptureHandlesToClear() =>
            (ShouldClear(STD_INPUT_HANDLE), ShouldClear(STD_OUTPUT_HANDLE), ShouldClear(STD_ERROR_HANDLE));

        public static void ClearAfterFreeConsole((bool In, bool Out, bool Err) clear, bool freed)
        {
            if (!freed && !clear.In)
                return;
            if (clear.In) SetStdHandle(STD_INPUT_HANDLE, IntPtr.Zero);
            if (clear.Out) SetStdHandle(STD_OUTPUT_HANDLE, IntPtr.Zero);
            if (clear.Err) SetStdHandle(STD_ERROR_HANDLE, IntPtr.Zero);
        }

        private static bool ShouldClear(int stdHandle)
        {
            var h = GetStdHandle(stdHandle);
            if (h == IntPtr.Zero || h == InvalidHandleValue)
                return h == InvalidHandleValue;
            var type = GetFileType(h);
            if (type == FILE_TYPE_CHAR)
                return true;
            return type == FILE_TYPE_UNKNOWN && Marshal.GetLastWin32Error() != 0;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AttachConsole(uint dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AllocConsole();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetStdHandle(int nStdHandle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetStdHandle(int nStdHandle, IntPtr hHandle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint GetFileType(IntPtr hFile);
    }

    /// <summary>
    /// True only when started directly by the Windows Service Control Manager (<c>services.exe</c> in Session 0),
    /// avoiding false positives when run non-interactively under CI runners or PowerShell jobs.
    /// </summary>
    public static bool IsStartedByServiceControlManager()
    {
        if (!OperatingSystem.IsWindows() || Environment.UserInteractive)
            return false;

        try
        {
            var parentPid = GetParentProcessId((uint)Environment.ProcessId);
            if (parentPid == 0)
                return false;

            using var parent = Process.GetProcessById((int)parentPid);
            return string.Equals(parent.ProcessName, "services", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    public static string GetOsVersionText()
    {
        if (!OperatingSystem.IsWindows())
            return RuntimeInformation.OSDescription;

        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            if (key is not null)
            {
                var productName = key.GetValue("ProductName") as string;
                var displayVersion = (key.GetValue("DisplayVersion") as string) ?? (key.GetValue("ReleaseId") as string);
                var build = (key.GetValue("CurrentBuildNumber") as string) ?? (key.GetValue("CurrentBuild") as string);
                return LaunchRules.OsVersionText(productName, displayVersion, build);
            }
        }
        catch
        {
            // Fall through to Environment.OSVersion.
        }

        return LaunchRules.OsVersionText("Windows", null, Environment.OSVersion.Version.Build.ToString());
    }

    /// <summary>
    /// Returns true with the active signed-in interactive console/RDP session ID when a user is signed in.
    /// </summary>
    public static bool TryGetActiveUserSessionId(out uint sessionId)
    {
        sessionId = NoSessionId;
        if (!OperatingSystem.IsWindows())
            return false;

        var id = FindActiveUserSessionId();
        if (id == NoSessionId)
            return false;

        if (string.IsNullOrWhiteSpace(QuerySessionString(id, WTS_INFO_CLASS.WTSUserName)))
            return false;

        sessionId = id;
        return true;
    }

    /// <summary>
    /// Returns <c>DOMAIN\user</c> (or <c>user</c>) for the active interactive console/RDP session, or <c>""</c> when nobody is signed in.
    /// </summary>
    public static string GetActiveSignedInUser()
    {
        if (!OperatingSystem.IsWindows())
            return Environment.UserName;

        var sessionId = FindActiveUserSessionId();
        if (sessionId == NoSessionId)
            return "";

        var user = QuerySessionString(sessionId, WTS_INFO_CLASS.WTSUserName);
        if (string.IsNullOrWhiteSpace(user))
            return "";

        var domain = QuerySessionString(sessionId, WTS_INFO_CLASS.WTSDomainName);
        return string.IsNullOrWhiteSpace(domain) ? user : $"{domain}\\{user}";
    }

    /// <summary>
    /// Returns the SID string (<c>S-1-5-21-...</c>) of the active interactive user session so an elevated Session 0
    /// <c>AgentControlGrpcRunner</c> can grant that user ReadWrite pipe access.
    /// </summary>
    public static string? GetActiveUserSid()
    {
        if (!OperatingSystem.IsWindows())
            return null;

        var sessionId = FindActiveUserSessionId();
        if (sessionId == NoSessionId)
            return null;

        if (!WTSQueryUserToken(sessionId, out var userToken) || userToken == IntPtr.Zero)
            return null;

        try
        {
            using var identity = new System.Security.Principal.WindowsIdentity(userToken);
            return identity.User?.Value;
        }
        catch
        {
            return null;
        }
        finally
        {
            CloseHandle(userToken);
        }
    }

    /// <summary>
    /// Runs the interactive desktop consent prompt inside the active user's session and returns a <see cref="ConsentPolicy"/> exit code.
    /// </summary>
    public static int ShowConsentMessageBox(string requester, int timeoutSeconds)
    {
        if (!OperatingSystem.IsWindows())
            return ConsentPolicy.ExitFailed;

        var text = ConsentPolicy.PromptText(requester);
        var flags = MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST;
        var timeoutMs = (uint)Math.Clamp(timeoutSeconds, AgentCommandLine.MinConsentTimeoutSeconds, AgentCommandLine.MaxConsentTimeoutSeconds) * 1000u;

        try
        {
            var result = MessageBoxTimeoutW(IntPtr.Zero, text, ConsentPolicy.Caption, flags, 0, timeoutMs);
            return ConsentPolicy.ExitCodeForMessageBoxResult(result);
        }
        catch (EntryPointNotFoundException)
        {
            using var timer = new Timer(_ => Environment.Exit(ConsentPolicy.ExitTimedOut), null, (int)timeoutMs, Timeout.Infinite);
            var fallback = MessageBoxW(IntPtr.Zero, text, ConsentPolicy.Caption, flags);
            return ConsentPolicy.ExitCodeForMessageBoxResult(fallback);
        }
        catch
        {
            return ConsentPolicy.ExitFailed;
        }
    }

    private const int ERROR_ELEVATION_REQUIRED = 740;

    /// <summary>
    /// Win32 error 740 from CreateProcessAsUser: the program asks for administrator rights, and the app is always started as
    /// the signed-in user. Builds from before Nov 19 (and local dev builds) still ask for them.
    /// </summary>
    public static string ElevationRequiredMessage(string executablePath) =>
        $"{executablePath} asks for administrator rights, so it can't start as the signed-in user. It is an old build: " +
        "install the current Remote PC Diagnostics on this computer, then try again.";

    /// <summary>
    /// Starts a command line in the active signed-in user's desktop session when running as <c>LocalSystem</c> in Session 0,
    /// or directly via <see cref="Process.Start(ProcessStartInfo)"/> when running interactively in a user console.
    /// </summary>
    /// <summary>
    /// Makes <paramref name="process"/> keep its own handle. A Process from GetProcessById opens a handle only when asked, so once
    /// the process exits and nobody else holds one, its exit code is gone and ExitCode throws (the launch then reported "exit code 1"
    /// for an app that exited 2, "already open").
    /// </summary>
    internal static void HoldHandle(Process process)
    {
        try { _ = process.SafeHandle; }
        catch { } // no access or already gone: HasExited still answers, only the exit code may be missing
    }

    public static (Process? Process, string? Error) StartInActiveUserSession(
        string executablePath,
        string fullCommandLine,
        string workingDirectory,
        bool preferElevatedToken,
        bool createNoWindow)
    {
        if (!OperatingSystem.IsWindows())
            return StartDirectProcess(executablePath, fullCommandLine, workingDirectory, createNoWindow);

        var currentSessionId = 0u;
        var hasCurrentSession = ProcessIdToSessionId((uint)Environment.ProcessId, out currentSessionId);
        var runningInSessionZero = hasCurrentSession && currentSessionId == 0;

        if (!runningInSessionZero)
        {
            // Agent was started interactively by a developer/tester in an existing user session.
            return StartDirectProcess(executablePath, fullCommandLine, workingDirectory, createNoWindow);
        }

        var targetSessionId = FindActiveUserSessionId();
        if (targetSessionId == NoSessionId || string.IsNullOrWhiteSpace(QuerySessionString(targetSessionId, WTS_INFO_CLASS.WTSUserName)))
            return (null, RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.NobodySignedIn"));

        if (!WTSQueryUserToken(targetSessionId, out var userToken) || userToken == IntPtr.Zero)
        {
            var err = Marshal.GetLastWin32Error();
            return (null, $"Could not query the signed-in user's session token (Win32 error {err}).");
        }

        IntPtr tokenToDuplicate = userToken;
        IntPtr linkedToken = IntPtr.Zero;
        IntPtr primaryToken = IntPtr.Zero;
        IntPtr envBlock = IntPtr.Zero;

        try
        {
            if (preferElevatedToken && TryGetLinkedElevatedToken(userToken, out linkedToken) && linkedToken != IntPtr.Zero)
            {
                tokenToDuplicate = linkedToken;
            }

            if (!DuplicateTokenEx(
                    tokenToDuplicate,
                    TOKEN_ALL_ACCESS,
                    IntPtr.Zero,
                    SECURITY_IMPERSONATION_LEVEL.SecurityIdentification,
                    TOKEN_TYPE.TokenPrimary,
                    out primaryToken) || primaryToken == IntPtr.Zero)
            {
                // Fall back to duplicating the base user token if linked token duplication failed.
                if (tokenToDuplicate != userToken)
                {
                    if (!DuplicateTokenEx(
                            userToken,
                            TOKEN_ALL_ACCESS,
                            IntPtr.Zero,
                            SECURITY_IMPERSONATION_LEVEL.SecurityIdentification,
                            TOKEN_TYPE.TokenPrimary,
                            out primaryToken) || primaryToken == IntPtr.Zero)
                    {
                        return (null, $"Could not prepare primary user token (Win32 error {Marshal.GetLastWin32Error()}).");
                    }
                }
                else
                {
                    return (null, $"Could not duplicate user token (Win32 error {Marshal.GetLastWin32Error()}).");
                }
            }

            // Ensure primary token targets the interactive session.
            uint sid = targetSessionId;
            SetTokenInformation(primaryToken, TOKEN_INFORMATION_CLASS.TokenSessionId, ref sid, sizeof(uint));

            uint creationFlags = CREATE_UNICODE_ENVIRONMENT | (createNoWindow ? CREATE_NO_WINDOW : 0u);
            if (!CreateEnvironmentBlock(out envBlock, primaryToken, false))
                envBlock = IntPtr.Zero;

            var si = new STARTUPINFOW
            {
                cb = (uint)Marshal.SizeOf<STARTUPINFOW>(),
                lpDesktop = @"winsta0\default",
                dwFlags = createNoWindow ? 0x00000001u /* STARTF_USESHOWWINDOW */ : 0u,
                wShowWindow = createNoWindow ? (ushort)SW_HIDE : (ushort)0,
            };

            var cmdBuilder = new StringBuilder(fullCommandLine + "\0");
            if (!CreateProcessAsUserW(
                    primaryToken,
                    null,
                    cmdBuilder,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    false,
                    creationFlags,
                    envBlock,
                    string.IsNullOrWhiteSpace(workingDirectory) ? null : workingDirectory,
                    ref si,
                    out var pi))
            {
                var win32Err = Marshal.GetLastWin32Error();
                if (win32Err == ERROR_ELEVATION_REQUIRED)
                    return (null, ElevationRequiredMessage(executablePath));
                return (null, $"Could not start process in user session (Win32 error {win32Err}: {new Win32Exception(win32Err).Message}).");
            }

            CloseHandle(pi.hThread);
            try
            {
                // Opened while pi.hProcess still keeps the process object alive, so even an app that has already exited is found.
                var proc = Process.GetProcessById((int)pi.dwProcessId);
                HoldHandle(proc);
                return (proc, null);
            }
            catch
            {
                return (null, RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Launch.ExitedImmediately"));
            }
            finally
            {
                CloseHandle(pi.hProcess);
            }
        }
        finally
        {
            if (envBlock != IntPtr.Zero) DestroyEnvironmentBlock(envBlock);
            if (primaryToken != IntPtr.Zero) CloseHandle(primaryToken);
            if (linkedToken != IntPtr.Zero) CloseHandle(linkedToken);
            CloseHandle(userToken);
        }
    }

    private static (Process? Process, string? Error) StartDirectProcess(
        string executablePath,
        string fullCommandLine,
        string workingDirectory,
        bool createNoWindow)
    {
        try
        {
            var argsOnly = ExtractArgumentsAfterExecutable(executablePath, fullCommandLine);
            var psi = new ProcessStartInfo
            {
                FileName = executablePath,
                Arguments = argsOnly,
                WorkingDirectory = string.IsNullOrWhiteSpace(workingDirectory)
                    ? (Path.GetDirectoryName(executablePath) ?? AppContext.BaseDirectory)
                    : workingDirectory,
                UseShellExecute = false,
                CreateNoWindow = createNoWindow,
            };
            var proc = Process.Start(psi);
            return proc is null ? (null, $"Failed to start '{executablePath}'.") : (proc, null);
        }
        catch (Exception ex)
        {
            return (null, ex.Message);
        }
    }

    internal static string ExtractArgumentsAfterExecutable(string executablePath, string fullCommandLine)
    {
        var quotedExe = WindowsCommandLine.Quote(executablePath);
        if (fullCommandLine.StartsWith(quotedExe, StringComparison.OrdinalIgnoreCase))
            return fullCommandLine[quotedExe.Length..].TrimStart();

        if (fullCommandLine.StartsWith('"'))
        {
            var closing = fullCommandLine.IndexOf('"', 1);
            if (closing > 0)
                return fullCommandLine[(closing + 1)..].TrimStart();
        }
        else
        {
            var space = fullCommandLine.IndexOf(' ');
            if (space > 0)
                return fullCommandLine[(space + 1)..].TrimStart();
        }
        return "";
    }

    /// <summary>
    /// Seconds since the keyboard or mouse was last used in this process's own session (GetLastInputInfo works only there, so the
    /// agent runs this in the user's session as "idle"). Null when it can't be read.
    /// </summary>
    public static int? SecondsSinceLastInput()
    {
        var info = new LASTINPUTINFO { cbSize = (uint)Marshal.SizeOf<LASTINPUTINFO>() };
        if (!GetLastInputInfo(ref info))
            return null;
        // Both are milliseconds since boot; dwTime is 32-bit and wraps every 49.7 days, as the low half of the tick count does.
        var elapsed = unchecked((uint)Environment.TickCount64 - info.dwTime);
        return (int)Math.Min(elapsed / 1000, int.MaxValue);
    }

    /// <summary>True when the signed-in user's session is locked (WTSSessionInfoEx). False when unlocked or unknown.</summary>
    public static bool IsActiveSessionLocked()
    {
        var sessionId = FindActiveUserSessionId();
        if (sessionId == NoSessionId)
            return false;
        if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, (WTS_INFO_CLASS)WTSSessionInfoEx, out var buffer, out var bytes) || buffer == IntPtr.Zero)
            return false;
        try
        {
            // WTSINFOEXW: DWORD Level, then WTSINFOEX_LEVEL1_W { ULONG SessionId; WTS_CONNECTSTATE_CLASS SessionState; LONG SessionFlags; ... }.
            if (bytes < 16 || Marshal.ReadInt32(buffer, 0) != 1)
                return false;
            return Marshal.ReadInt32(buffer, 12) == WTS_SESSIONSTATE_LOCK;
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }

    private const int WTSSessionInfoEx = 25;
    private const int WTS_SESSIONSTATE_LOCK = 0;

    [StructLayout(LayoutKind.Sequential)]
    private struct LASTINPUTINFO { public uint cbSize; public uint dwTime; }

    [DllImport("user32.dll")]
    private static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);

    private static uint FindActiveUserSessionId()
    {
        var consoleId = WTSGetActiveConsoleSessionId();
        if (consoleId != NoSessionId && !string.IsNullOrWhiteSpace(QuerySessionString(consoleId, WTS_INFO_CLASS.WTSUserName)))
            return consoleId;

        if (WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out var pSessions, out var count) && pSessions != IntPtr.Zero)
        {
            try
            {
                var itemSize = Marshal.SizeOf<WTS_SESSION_INFOW>();
                for (var i = 0; i < count; i++)
                {
                    var ptr = IntPtr.Add(pSessions, i * itemSize);
                    var info = Marshal.PtrToStructure<WTS_SESSION_INFOW>(ptr);
                    if (info.State == WTS_CONNECTSTATE_CLASS.WTSActive && info.SessionId != 0)
                    {
                        if (!string.IsNullOrWhiteSpace(QuerySessionString(info.SessionId, WTS_INFO_CLASS.WTSUserName)))
                            return info.SessionId;
                    }
                }
            }
            finally
            {
                WTSFreeMemory(pSessions);
            }
        }

        return consoleId;
    }

    private static string QuerySessionString(uint sessionId, WTS_INFO_CLASS infoClass)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, infoClass, out var buffer, out var bytesReturned) || buffer == IntPtr.Zero)
            return "";

        try
        {
            if (bytesReturned <= 2)
                return "";
            return Marshal.PtrToStringUni(buffer)?.Trim() ?? "";
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }

    private static bool TryGetLinkedElevatedToken(IntPtr userToken, out IntPtr linkedToken)
    {
        linkedToken = IntPtr.Zero;
        int elevType = 0;
        if (!GetTokenInformationInt(userToken, TOKEN_INFORMATION_CLASS.TokenElevationType, out elevType))
            return false;

        // TokenElevationTypeLimited == 3 means split-token admin whose elevated companion is in TokenLinkedToken.
        if (elevType != 3)
            return false;

        var size = IntPtr.Size;
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetTokenInformation(userToken, TOKEN_INFORMATION_CLASS.TokenLinkedToken, buf, (uint)size, out _))
                return false;
            linkedToken = Marshal.ReadIntPtr(buf);
            return linkedToken != IntPtr.Zero;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static bool GetTokenInformationInt(IntPtr token, TOKEN_INFORMATION_CLASS cls, out int value)
    {
        value = 0;
        var buf = Marshal.AllocHGlobal(sizeof(int));
        try
        {
            if (!GetTokenInformation(token, cls, buf, sizeof(int), out _))
                return false;
            value = Marshal.ReadInt32(buf);
            return true;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static uint GetParentProcessId(uint pid)
    {
        const uint TH32CS_SNAPPROCESS = 0x00000002;
        var snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1))
            return 0;

        try
        {
            var entry = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
            if (!Process32FirstW(snap, ref entry))
                return 0;

            do
            {
                if (entry.th32ProcessID == pid)
                    return entry.th32ParentProcessID;
            }
            while (Process32NextW(snap, ref entry));

            return 0;
        }
        finally
        {
            CloseHandle(snap);
        }
    }

    private const uint TOKEN_ALL_ACCESS = 0x000F01FF;
    private const uint CREATE_NO_WINDOW = 0x08000000;
    private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;

    private enum WTS_INFO_CLASS
    {
        WTSUserName = 5,
        WTSDomainName = 7,
    }

    private enum WTS_CONNECTSTATE_CLASS
    {
        WTSActive = 0,
        WTSConnected = 1,
        WTSConnectQuery = 2,
        WTSShadow = 3,
        WTSDisconnected = 4,
        WTSIdle = 5,
        WTSListen = 6,
        WTSReset = 7,
        WTSDown = 8,
        WTSInit = 9,
    }

    private enum SECURITY_IMPERSONATION_LEVEL
    {
        SecurityAnonymous = 0,
        SecurityIdentification = 1,
        SecurityImpersonation = 2,
        SecurityDelegation = 3,
    }

    private enum TOKEN_TYPE
    {
        TokenPrimary = 1,
        TokenImpersonation = 2,
    }

    private enum TOKEN_INFORMATION_CLASS
    {
        TokenSessionId = 12,
        TokenElevationType = 18,
        TokenLinkedToken = 19,
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WTS_SESSION_INFOW
    {
        public uint SessionId;
        public string pWinStationName;
        public WTS_CONNECTSTATE_CLASS State;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFOW
    {
        public uint cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public uint dwX;
        public uint dwY;
        public uint dwXSize;
        public uint dwYSize;
        public uint dwXCountChars;
        public uint dwYCountChars;
        public uint dwFillAttribute;
        public uint dwFlags;
        public ushort wShowWindow;
        public ushort cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool WTSQuerySessionInformationW(
        IntPtr hServer,
        uint sessionId,
        WTS_INFO_CLASS wtsInfoClass,
        out IntPtr ppBuffer,
        out uint pBytesReturned);

    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool WTSEnumerateSessionsW(
        IntPtr hServer,
        uint reserved,
        uint version,
        out IntPtr ppSessionInfo,
        out uint pCount);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr pMemory);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(
        IntPtr hExistingToken,
        uint dwDesiredAccess,
        IntPtr lpTokenAttributes,
        SECURITY_IMPERSONATION_LEVEL impersonationLevel,
        TOKEN_TYPE tokenType,
        out IntPtr phNewToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(
        IntPtr tokenHandle,
        TOKEN_INFORMATION_CLASS tokenInformationClass,
        IntPtr tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetTokenInformation(
        IntPtr tokenHandle,
        TOKEN_INFORMATION_CLASS tokenInformationClass,
        ref uint tokenInformation,
        uint tokenInformationLength);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessAsUserW(
        IntPtr hToken,
        string? lpApplicationName,
        StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFOW lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, bool bInherit);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int MessageBoxTimeoutW(
        IntPtr hWnd,
        string lpText,
        string lpCaption,
        uint uType,
        ushort wLanguageId,
        uint dwMilliseconds);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int MessageBoxW(
        IntPtr hWnd,
        string lpText,
        string lpCaption,
        uint uType);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetConsoleWindow();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FreeConsole();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
}
