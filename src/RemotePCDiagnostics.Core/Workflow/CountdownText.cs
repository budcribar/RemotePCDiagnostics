using System.Globalization;
using System.Text.RegularExpressions;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Core.Workflow;

/// <summary>
/// Tracks an active Windows timed restart (<c>shutdown.exe /t N</c>) so banners and dialogs across the UI can display a live
/// second-by-second countdown and progress bar from a single source of truth.
/// </summary>
public sealed record PendingRestartCountdown(
    DateTimeOffset StartedUtc,
    TimeSpan Duration,
    string Label,
    bool CanCancel = true)
{
    /// <summary>Grace period after 0 s while Windows closes programs before the session disconnects.</summary>
    public static readonly TimeSpan PostZeroGrace = TimeSpan.FromSeconds(15);

    /// <summary>Whole seconds remaining (<c>Duration..0</c>), or <c>null</c> once the countdown + grace window has elapsed.</summary>
    public int? RemainingSeconds(DateTimeOffset now)
    {
        if (Duration <= TimeSpan.Zero) return null;
        var deadline = StartedUtc + Duration;
        if (now > deadline + PostZeroGrace) return null;
        var rem = (deadline - now).TotalSeconds;
        var max = (int)Math.Ceiling(Duration.TotalSeconds);
        return rem <= 0 ? 0 : Math.Clamp((int)Math.Ceiling(rem), 0, max);
    }

    /// <summary>Elapsed fraction (<c>0.0..1.0</c>) for countdown progress bars.</summary>
    public double ElapsedFraction(DateTimeOffset now)
    {
        if (Duration <= TimeSpan.Zero) return 1.0;
        return Math.Clamp((now - StartedUtc).TotalSeconds / Duration.TotalSeconds, 0.0, 1.0);
    }

    /// <summary>Remaining fraction (<c>1.0..0.0</c>) for draining countdown bars.</summary>
    public double RemainingFraction(DateTimeOffset now) => 1.0 - ElapsedFraction(now);
}

/// <summary>
/// Single source of truth for replacing static initial durations (e.g. "60 seconds") with live countdown values and resolving
/// timed prompt windows across UI banners and dialogs.
/// </summary>
public static class CountdownText
{
    private static readonly Regex SixtySecondsPattern = new(
        @"(?<!\d)60(?=\s*(?:seconds|segundos|Sekunden|secondes|秒|s\b))",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private static readonly Regex ThirtySecondsPattern = new(
        @"(?<!\d)30(?=\s*(?:seconds|segundos|Sekunden|secondes|秒|s\b))",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    /// <summary>
    /// Replaces the initial 60 s or 30 s number in a localized restart message with <paramref name="remainingSeconds"/>.
    /// Leaves the message untouched when <paramref name="remainingSeconds"/> is null or matches <paramref name="initialSeconds"/>.
    /// </summary>
    public static string WithLiveSeconds(string? message, int initialSeconds, int? remainingSeconds)
    {
        if (string.IsNullOrEmpty(message) || remainingSeconds is not { } secs || secs == initialSeconds)
            return message ?? string.Empty;

        var replacement = Math.Max(0, secs).ToString(CultureInfo.InvariantCulture);
        if (initialSeconds == 60)
            return SixtySecondsPattern.Replace(message, replacement, count: 1);
        if (initialSeconds == 30)
            return ThirtySecondsPattern.Replace(message, replacement, count: 1);

        var pattern = new Regex(
            $@"(?<!\d){initialSeconds}(?=\s*(?:seconds|segundos|Sekunden|secondes|秒|s\b))",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
            TimeSpan.FromSeconds(1));
        return pattern.Replace(message, replacement, count: 1);
    }

    /// <summary>Returns the timeout window for an active <see cref="ChargerReplug"/> prompt, or null when not a timed prompt.</summary>
    public static TimeSpan? ChargerPromptWindow(string? prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt)) return null;
        if (prompt.Contains(ChargerReplug.PlugInPrompt, StringComparison.Ordinal)) return ChargerReplug.PlugInFirstWindow;
        if (prompt.Contains(ChargerReplug.UnplugPrompt, StringComparison.Ordinal)) return ChargerReplug.StepWindow;
        if (prompt.Contains(ChargerReplug.PlugBackPrompt, StringComparison.Ordinal)) return ChargerReplug.StepWindow;
        if (prompt.Contains(ChargerReplug.ChargingPrompt, StringComparison.Ordinal)) return ChargerReplug.ChargingWindow;
        return null;
    }
}

/// <summary>
/// Tracks when the active <see cref="ChargerReplug"/> step prompt changed and computes live remaining seconds for UI chips.
/// </summary>
public sealed class ChargerPromptCountdown(TimeProvider? clock = null)
{
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private string? _prompt;
    private DateTimeOffset _startedUtc;
    private TimeSpan? _window;

    public int? RemainingSeconds(bool active, string? currentMessage)
    {
        if (!active || CountdownText.ChargerPromptWindow(currentMessage) is not { } win)
        {
            _prompt = null;
            _window = null;
            return null;
        }
        if (!string.Equals(_prompt, currentMessage, StringComparison.Ordinal))
        {
            _prompt = currentMessage;
            _window = win;
            _startedUtc = _clock.GetUtcNow();
        }
        var rem = ((_startedUtc + _window!.Value) - _clock.GetUtcNow()).TotalSeconds;
        var max = (int)Math.Ceiling(win.TotalSeconds);
        return rem <= 0 ? 0 : Math.Clamp((int)Math.Ceiling(rem), 0, max);
    }
}
