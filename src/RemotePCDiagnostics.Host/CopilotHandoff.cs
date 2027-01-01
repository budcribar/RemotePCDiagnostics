using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows;
using Microsoft.Web.WebView2.Wpf;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Host;

[RemotePCDiagnostics.Core.Simulation.HardwareAccess]
internal sealed class CopilotHandoff : ICopilotHandoff
{
    private static readonly ILogger Logger = HostServices.For<CopilotHandoff>(App.Loggers);

    private const int SwRestore = 9;

    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextW(IntPtr hWnd, char[] lpString, int nMaxCount);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsIconic(IntPtr hWnd);

    public Task<bool> TrySendAsync(string prompt) =>
        Application.Current.Dispatcher.InvokeAsync(() => SendCopilotWebViewAsync(prompt)).Task.Unwrap();

    public IReadOnlyList<DetectedAiAssistant> DetectAvailable()
    {
        var runningIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var installedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    var name = proc.ProcessName;
                    foreach (var provider in AiAssistants.Detectable)
                    {
                        if (MatchesProcess(provider, name))
                            runningIds.Add(provider.Id);
                    }
                }
                catch { /* process exited or access denied */ }
                finally { proc.Dispose(); }
            }
        }
        catch { /* enumeration failed */ }

        DetectRunningWindows(runningIds);
        DetectInstalledDesktopApps(installedIds);

        var result = new List<DetectedAiAssistant>();
        foreach (var provider in AiAssistants.Detectable)
        {
            var isRunning = runningIds.Contains(provider.Id);
            var isInstalled = isRunning || installedIds.Contains(provider.Id);
            if (isRunning || isInstalled)
                result.Add(new DetectedAiAssistant(provider.Id, provider.DisplayName, isRunning, isInstalled));
        }
        return result;
    }

    public Task<AiHandoffResult> SendAsync(string prompt, string? preferredProviderId = null, string? customUrl = null) =>
        Application.Current.Dispatcher.InvokeAsync(() => SendOnUiThreadAsync(prompt, preferredProviderId, customUrl)).Task.Unwrap();

    private async Task<AiHandoffResult> SendOnUiThreadAsync(string prompt, string? preferredProviderId, string? customUrl)
    {
        var detected = DetectAvailable();
        var target = AiAssistants.ResolveTarget(preferredProviderId, detected);

        if (target.Id == AiAssistants.CopyOnlyId)
        {
            TryCopyToClipboard(prompt);
            return new AiHandoffResult(true, target.Id, target.DisplayName, "clipboard", null,
                global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.AiHandoff.Copied"));
        }

        if (target.Id == AiAssistants.CopilotId)
        {
            if (await SendCopilotWebViewAsync(prompt))
                return new AiHandoffResult(true, target.Id, target.DisplayName, "webview", target.WebUrl,
                    $"Prompt sent to {target.DisplayName}.");

            // Fallback: copy to clipboard and focus running Copilot window or open in browser.
            TryCopyToClipboard(prompt);
            if (TryFocusMatchingWindow(target))
                return new AiHandoffResult(true, target.Id, target.DisplayName, "focus-clipboard", target.WebUrl,
                    global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.AiHandoff.CopiedFocused", target.DisplayName));

            if (target.WebUrl is { } copilotUrl && TryOpenUrl(copilotUrl))
                return new AiHandoffResult(true, target.Id, target.DisplayName, "open-clipboard", copilotUrl,
                    global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.AiHandoff.CopiedOpened", target.DisplayName));

            return new AiHandoffResult(false, target.Id, target.DisplayName, "clipboard", target.WebUrl,
                global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.AiHandoff.CopiedOpenManually", target.DisplayName));
        }

        // Other AIs (ChatGPT, Claude, Gemini, Perplexity, Grok, Custom URL).
        var (url, preFilled) = AiAssistants.BuildLaunchUrl(target.Id, prompt, customUrl);

        // Always copy to clipboard as a safety net so Ctrl+V works even if the user needs to sign in or prompt is long.
        TryCopyToClipboard(prompt);

        // If URL pre-fill isn't available (e.g. Gemini or long prompt > 2 KB) and a matching window is already open, focus it.
        if (!preFilled && target.Id != AiAssistants.CustomId && TryFocusMatchingWindow(target))
        {
            return new AiHandoffResult(true, target.Id, target.DisplayName, "focus-clipboard", url,
                global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.AiHandoff.CopiedFocused", target.DisplayName));
        }

        if (!string.IsNullOrWhiteSpace(url) && TryOpenUrl(url))
        {
            var message = preFilled
                ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.AiHandoff.OpenedPreFilled", target.DisplayName)
                : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.AiHandoff.CopiedOpened", target.DisplayName);
            return new AiHandoffResult(true, target.Id, target.DisplayName, preFilled ? "url" : "open-clipboard", url, message);
        }

        return new AiHandoffResult(false, target.Id, target.DisplayName, "clipboard", url,
            global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.AiHandoff.CopiedPasteInto", target.DisplayName));
    }

    private static bool MatchesProcess(AiAssistantProvider provider, string processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return false;
        foreach (var expected in provider.ProcessNames)
        {
            if (string.Equals(processName, expected, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static bool MatchesWindowTitle(AiAssistantProvider provider, string windowTitle)
    {
        if (string.IsNullOrWhiteSpace(windowTitle)) return false;
        foreach (var hint in provider.WindowTitleHints)
        {
            if (windowTitle.Contains(hint, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static void DetectRunningWindows(HashSet<string> runningIds)
    {
        try
        {
            var selfPid = (uint)Environment.ProcessId;
            var buf = new char[256];
            EnumWindows((hWnd, _) =>
            {
                if (!IsWindowVisible(hWnd)) return true;
                GetWindowThreadProcessId(hWnd, out var pid);
                if (pid == 0 || pid == selfPid) return true;
                var len = GetWindowTextW(hWnd, buf, buf.Length);
                if (len <= 0) return true;
                var title = new string(buf, 0, len);
                foreach (var provider in AiAssistants.Detectable)
                {
                    if (!runningIds.Contains(provider.Id) && MatchesWindowTitle(provider, title))
                        runningIds.Add(provider.Id);
                }
                return true;
            }, IntPtr.Zero);
        }
        catch { /* best-effort window enumeration */ }
    }

    private static void DetectInstalledDesktopApps(HashSet<string> installedIds)
    {
        try
        {
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(localAppData)) return;

            if (File.Exists(Path.Combine(localAppData, "AnthropicClaude", "claude.exe"))
                || File.Exists(Path.Combine(localAppData, "Programs", "claude", "Claude.exe")))
                installedIds.Add(AiAssistants.ClaudeId);

            if (File.Exists(Path.Combine(localAppData, "Programs", "Perplexity", "Perplexity.exe")))
                installedIds.Add(AiAssistants.PerplexityId);

            var packagesDir = Path.Combine(localAppData, "Packages");
            if (Directory.Exists(packagesDir))
            {
                foreach (var dir in Directory.EnumerateDirectories(packagesDir))
                {
                    var name = Path.GetFileName(dir);
                    if (name.StartsWith("OpenAI.ChatGPT-Desktop_", StringComparison.OrdinalIgnoreCase))
                        installedIds.Add(AiAssistants.ChatGptId);
                    else if (name.StartsWith("Microsoft.Copilot_", StringComparison.OrdinalIgnoreCase))
                        installedIds.Add(AiAssistants.CopilotId);
                }
            }
        }
        catch { /* best-effort detection */ }
    }

    private static bool TryFocusMatchingWindow(AiAssistantProvider provider)
    {
        try
        {
            IntPtr match = IntPtr.Zero;
            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    var handle = proc.MainWindowHandle;
                    if (handle == IntPtr.Zero) continue;
                    if (MatchesProcess(provider, proc.ProcessName))
                    {
                        match = handle;
                        break;
                    }
                    if (match == IntPtr.Zero && MatchesWindowTitle(provider, proc.MainWindowTitle))
                        match = handle;
                }
                catch { /* ignore */ }
                finally { proc.Dispose(); }
            }

            if (match == IntPtr.Zero) return false;
            if (IsIconic(match)) ShowWindow(match, SwRestore);
            return SetForegroundWindow(match);
        }
        catch
        {
            return false;
        }
    }

    private static void TryCopyToClipboard(string text)
    {
        try { Clipboard.SetText(text); }
        catch (Exception ex) { Logger.Warn($"Clipboard copy failed during AI handoff: {ex.GetType().Name}"); }
    }

    private static bool TryOpenUrl(string url)
    {
        try
        {
            if (!AiAssistants.IsValidHttpUrl(url)) return false;
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            return true;
        }
        catch (Exception ex)
        {
            Logger.Warn($"Could not open AI URL: {ex.GetType().Name}");
            return false;
        }
    }

    private static async Task<bool> SendCopilotWebViewAsync(string prompt)
    {
        var view = new WebView2();
        var window = new Window { Title = "Microsoft Copilot", Width = 920, Height = 720, Content = view };
        var closed = false;
        var keepOpen = false;
        window.Closed += (_, _) => closed = true;
        window.Show();
        try
        {
            await view.EnsureCoreWebView2Async().WaitAsync(TimeSpan.FromSeconds(15));
            view.CoreWebView2.Navigate("https://copilot.microsoft.com/");
            var deadline = DateTime.UtcNow.AddSeconds(15);
            var quoted = JsonSerializer.Serialize(prompt);
            while (!closed && DateTime.UtcNow < deadline)
            {
                await Task.Delay(500);
                if (closed) return false;
                var result = await view.ExecuteScriptAsync($$"""
                    (() => {
                        if (location.origin !== 'https://copilot.microsoft.com') return false;
                        const input = document.querySelector('textarea#userInput');
                        const send = document.querySelector('button[data-testid="submit-button"], button[aria-label="Send message"]');
                        if (!input || !send || !input.getClientRects().length || !send.getClientRects().length) return false;
                        if (input.value) return false;
                        const set = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set;
                        set.call(input, {{quoted}});
                        input.dispatchEvent(new Event('input', { bubbles: true }));
                        if (send.disabled || send.getAttribute('aria-disabled') === 'true' || input.value !== {{quoted}}) {
                            set.call(input, '');
                            input.dispatchEvent(new Event('input', { bubbles: true }));
                            return false;
                        }
                        send.click();
                        return true;
                    })()
                    """).WaitAsync(TimeSpan.FromSeconds(3));
                if (result == "true" && !closed)
                {
                    keepOpen = true;
                    window.Closed += (_, _) => view.Dispose();
                    return true;
                }
            }
        }
        catch (Exception ex)
        {
            Logger.Error($"Copilot handoff unavailable: {ex.GetType().Name}");
        }
        finally
        {
            if (!keepOpen)
            {
                if (!closed) window.Close();
                view.Dispose();
            }
        }
        return false;
    }
}
