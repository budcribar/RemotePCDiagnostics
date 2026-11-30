namespace RemotePCDiagnostics.Core.Areas;

public interface ICopilotHandoff
{
    Task<bool> TrySendAsync(string prompt);

    /// <summary>Detects installed or currently running AI desktop apps / browser windows on this PC.</summary>
    IReadOnlyList<DetectedAiAssistant> DetectAvailable() => [];

    /// <summary>
    /// Sends or hands off <paramref name="prompt"/> to the preferred AI assistant (or auto-detected target) using
    /// WebView2 auto-fill, URL pre-fill, or clipboard + window focus fallback.
    /// </summary>
    async Task<AiHandoffResult> SendAsync(string prompt, string? preferredProviderId = null, string? customUrl = null)
    {
        var target = AiAssistants.ResolveTarget(preferredProviderId, DetectAvailable());
        if (target.Id == AiAssistants.CopilotId && await TrySendAsync(prompt).ConfigureAwait(false))
        {
            return new AiHandoffResult(true, target.Id, target.DisplayName, "webview", target.WebUrl, $"Prompt sent to {target.DisplayName}.");
        }
        var (url, preFilled) = AiAssistants.BuildLaunchUrl(target.Id, prompt, customUrl);
        return new AiHandoffResult(false, target.Id, target.DisplayName, "clipboard", url, null);
    }
}
