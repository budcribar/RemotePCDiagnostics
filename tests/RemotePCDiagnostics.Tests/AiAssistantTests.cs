using Bunit;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Preferences;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Shared;

namespace RemotePCDiagnostics.Tests;

public sealed class AiAssistantTests : BunitContext
{
    private sealed class FakeHandoff(IReadOnlyList<DetectedAiAssistant> detected) : ICopilotHandoff
    {
        public Task<bool> TrySendAsync(string prompt) => Task.FromResult(false);
        public IReadOnlyList<DetectedAiAssistant> DetectAvailable() => detected;
    }

    [Fact]
    public void ResolveTarget_prefers_running_then_installed_then_copilot_in_auto_mode()
    {
        var runningClaude = new DetectedAiAssistant(AiAssistants.ClaudeId, "Claude", IsRunning: true, IsInstalled: true);
        var installedChatGpt = new DetectedAiAssistant(AiAssistants.ChatGptId, "ChatGPT", IsRunning: false, IsInstalled: true);

        Assert.Equal(AiAssistants.ClaudeId, AiAssistants.ResolveTarget(AiAssistants.AutoId, [installedChatGpt, runningClaude]).Id);
        Assert.Equal(AiAssistants.ChatGptId, AiAssistants.ResolveTarget(null, [installedChatGpt]).Id);
        Assert.Equal(AiAssistants.CopilotId, AiAssistants.ResolveTarget(AiAssistants.AutoId, []).Id);
        Assert.Equal(AiAssistants.GeminiId, AiAssistants.ResolveTarget(AiAssistants.GeminiId, [runningClaude]).Id);
    }

    [Fact]
    public void BuildLaunchUrl_prefills_short_prompts_and_falls_back_when_prompt_is_long()
    {
        var (chatUrl, chatFilled) = AiAssistants.BuildLaunchUrl(AiAssistants.ChatGptId, "Check BSOD 0x9F");
        Assert.True(chatFilled);
        Assert.StartsWith("https://chatgpt.com/?q=", chatUrl);
        Assert.Contains("0x9F", chatUrl);

        var (claudeUrl, claudeFilled) = AiAssistants.BuildLaunchUrl(AiAssistants.ClaudeId, "Check crash");
        Assert.True(claudeFilled);
        Assert.StartsWith("https://claude.ai/new?q=", claudeUrl);

        var longPrompt = new string('x', 2500);
        var (fallbackUrl, fallbackFilled) = AiAssistants.BuildLaunchUrl(AiAssistants.ChatGptId, longPrompt);
        Assert.False(fallbackFilled);
        Assert.Equal("https://chatgpt.com/", fallbackUrl);

        var (geminiUrl, geminiFilled) = AiAssistants.BuildLaunchUrl(AiAssistants.GeminiId, "Short");
        Assert.False(geminiFilled);
        Assert.Equal("https://gemini.google.com/app", geminiUrl);

        var (copyUrl, copyFilled) = AiAssistants.BuildLaunchUrl(AiAssistants.CopyOnlyId, "Short");
        Assert.False(copyFilled);
        Assert.Null(copyUrl);
    }

    [Fact]
    public void BuildLaunchUrl_handles_custom_url_templates_and_rejects_non_http_schemes()
    {
        var (filledUrl, preFilled) = AiAssistants.BuildLaunchUrl(AiAssistants.CustomId, "hello world", "https://ai.shop.local/chat?q={prompt}");
        Assert.True(preFilled);
        Assert.Equal("https://ai.shop.local/chat?q=hello%20world", filledUrl);

        var (longUrl, longFilled) = AiAssistants.BuildLaunchUrl(AiAssistants.CustomId, new string('a', 3000), "https://ai.shop.local/chat?q={prompt}");
        Assert.False(longFilled);
        Assert.Equal("https://ai.shop.local/chat", longUrl);

        var (badUrl, badFilled) = AiAssistants.BuildLaunchUrl(AiAssistants.CustomId, "hi", "javascript:alert(1)");
        Assert.False(badFilled);
        Assert.Null(badUrl);
    }

    [Fact]
    public void AiAssistantPicker_shows_detected_apps_and_persists_preferences()
    {
        var prefs = new PreferencesService(new MemoryPreferencesStore());
        var handoff = new FakeHandoff([
            new DetectedAiAssistant(AiAssistants.ClaudeId, "Claude", IsRunning: true, IsInstalled: true),
            new DetectedAiAssistant(AiAssistants.ChatGptId, "ChatGPT", IsRunning: false, IsInstalled: true),
        ]);
        Services.AddSingleton(new AppServices(Copilot: handoff, Preferences: prefs));

        var cut = Render<AiAssistantPicker>(p => p.Add(x => x.ShowDetectedSummary, true));

        var detected = cut.Find("[data-testid='ai-assistant-detected']").TextContent;
        Assert.Contains("Claude (running)", detected);
        Assert.Contains("ChatGPT (installed)", detected);

        cut.Find("[data-testid='ai-assistant-select']").Change(AiAssistants.CustomId);
        Assert.Equal(AiAssistants.CustomId, prefs.Current.AiAssistant);

        var customInput = cut.Find("[data-testid='ai-assistant-custom-url']");
        customInput.Change("https://ai.myshop.com/?q={prompt}");
        Assert.Equal("https://ai.myshop.com/?q={prompt}", prefs.Current.AiAssistantCustomUrl);
    }
}
