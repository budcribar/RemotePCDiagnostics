namespace RemotePCDiagnostics.Core.Areas;

/// <summary>
/// Supported AI assistant targets for reviewing diagnostic summaries and crash/hang evidence.
/// Single source of truth for display names, URL pre-fill templates, and Windows desktop/window detection hints.
/// </summary>
public sealed record AiAssistantProvider(
    string Id,
    string DisplayName,
    string? WebUrl,
    string? QueryParam,
    IReadOnlyList<string> ProcessNames,
    IReadOnlyList<string> WindowTitleHints);

/// <summary>Detection state for an AI assistant on the local PC.</summary>
public sealed record DetectedAiAssistant(
    string ProviderId,
    string DisplayName,
    bool IsRunning,
    bool IsInstalled);

/// <summary>Outcome of attempting to hand off a diagnostic prompt to an AI assistant.</summary>
public sealed record AiHandoffResult(
    bool Handled,
    string ProviderId,
    string ProviderName,
    string Method,
    string? LaunchUrl = null,
    string? StatusMessage = null);

public static class AiAssistants
{
    public const string AutoId = "auto";
    public const string CopilotId = "copilot";
    public const string ChatGptId = "chatgpt";
    public const string ClaudeId = "claude";
    public const string GeminiId = "gemini";
    public const string PerplexityId = "perplexity";
    public const string GrokId = "grok";
    public const string CopyOnlyId = "copy";
    public const string CustomId = "custom";

    /// <summary>Conservative URL length cap so browser/OS shell launch never truncates or rejects long diagnostic prompts.</summary>
    public const int DefaultMaxUrlLength = 2000;

    public static readonly IReadOnlyList<AiAssistantProvider> All =
    [
        new(AutoId, "Auto (detect)", null, null, [], []),
        new(CopilotId, "Microsoft Copilot", "https://copilot.microsoft.com/", null,
            ["Copilot", "Microsoft.Copilot"],
            ["Microsoft Copilot", "Copilot"]),
        new(ChatGptId, "ChatGPT", "https://chatgpt.com/", "q",
            ["ChatGPT"],
            ["ChatGPT"]),
        new(ClaudeId, "Claude", "https://claude.ai/new", "q",
            ["Claude", "claude"],
            ["Claude"]),
        new(GeminiId, "Google Gemini", "https://gemini.google.com/app", null,
            [],
            ["Google Gemini", "Gemini"]),
        new(PerplexityId, "Perplexity", "https://www.perplexity.ai/", "q",
            ["Perplexity"],
            ["Perplexity"]),
        new(GrokId, "Grok", "https://grok.com/", "q",
            [],
            ["Grok"]),
        new(CopyOnlyId, "Copy to clipboard only", null, null, [], []),
        new(CustomId, "Custom URL", null, null, [], []),
    ];

    /// <summary>Concrete AI targets that can be detected on the PC (excludes Auto, CopyOnly, Custom).</summary>
    public static readonly IReadOnlyList<AiAssistantProvider> Detectable =
        All.Where(p => p.Id is not (AutoId or CopyOnlyId or CustomId)).ToList();

    public static AiAssistantProvider Find(string? id)
    {
        if (string.IsNullOrWhiteSpace(id)) return All[0];
        return All.FirstOrDefault(p => string.Equals(p.Id, id.Trim(), StringComparison.OrdinalIgnoreCase)) ?? All[0];
    }

    /// <summary>
    /// Resolves the concrete target provider given a user preference (<c>auto</c> or a specific id) and detected local AIs.
    /// In <c>auto</c> mode, prefers a currently running AI, then an installed desktop AI, then Microsoft Copilot.
    /// </summary>
    public static AiAssistantProvider ResolveTarget(string? preferredId, IReadOnlyList<DetectedAiAssistant>? detected = null)
    {
        var pref = Find(preferredId);
        if (!string.Equals(pref.Id, AutoId, StringComparison.OrdinalIgnoreCase))
            return pref;

        if (detected is { Count: > 0 })
        {
            var running = detected.FirstOrDefault(d => d.IsRunning);
            if (running is not null)
                return Find(running.ProviderId);

            var installed = detected.FirstOrDefault(d => d.IsInstalled);
            if (installed is not null)
                return Find(installed.ProviderId);
        }

        return Find(CopilotId);
    }

    /// <summary>
    /// Builds a launch URL for the target provider, pre-filling the prompt in the query string when supported and within
    /// <paramref name="maxUrlLength"/>. Returns <c>(null, false)</c> when no valid http/https URL applies (e.g. CopyOnly).
    /// </summary>
    public static (string? Url, bool PreFilled) BuildLaunchUrl(
        string? providerId,
        string prompt,
        string? customUrl = null,
        int maxUrlLength = DefaultMaxUrlLength)
    {
        var provider = Find(providerId);
        if (provider.Id == CopyOnlyId)
            return (null, false);

        if (provider.Id == CustomId)
            return BuildCustomUrl(customUrl, prompt, maxUrlLength);

        var baseUrl = provider.WebUrl;
        if (string.IsNullOrWhiteSpace(baseUrl))
            return (null, false);

        if (!string.IsNullOrWhiteSpace(provider.QueryParam) && !string.IsNullOrWhiteSpace(prompt))
        {
            var sep = baseUrl.Contains('?') ? "&" : "?";
            var candidate = $"{baseUrl}{sep}{provider.QueryParam}={Uri.EscapeDataString(prompt)}";
            if (candidate.Length <= maxUrlLength)
                return (candidate, true);
        }

        return (baseUrl, false);
    }

    private static (string? Url, bool PreFilled) BuildCustomUrl(string? customUrl, string prompt, int maxUrlLength)
    {
        if (string.IsNullOrWhiteSpace(customUrl))
            return (null, false);

        var trimmed = customUrl.Trim();
        const string token = "{prompt}";
        if (trimmed.Contains(token, StringComparison.OrdinalIgnoreCase))
        {
            var encoded = Uri.EscapeDataString(prompt ?? "");
            var filled = ReplaceIgnoreCase(trimmed, token, encoded);
            if (filled.Length <= maxUrlLength && IsValidHttpUrl(filled))
                return (filled, true);

            // Too long for URL pre-fill: strip query template back to origin/path if valid.
            var stripped = ReplaceIgnoreCase(trimmed, token, "");
            if (Uri.TryCreate(stripped, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https")
                return (uri.GetLeftPart(UriPartial.Path), false);
            return (null, false);
        }

        return IsValidHttpUrl(trimmed) ? (trimmed, false) : (null, false);
    }

    public static bool IsValidHttpUrl(string? url) =>
        !string.IsNullOrWhiteSpace(url)
        && Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri)
        && uri.Scheme is "http" or "https";

    private static string ReplaceIgnoreCase(string input, string search, string replacement)
    {
        var idx = input.IndexOf(search, StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return input;
        return string.Concat(input.AsSpan(0, idx), replacement, input.AsSpan(idx + search.Length));
    }
}
