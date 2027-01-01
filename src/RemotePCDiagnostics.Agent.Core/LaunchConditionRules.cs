namespace RemotePCDiagnostics.Agent.Core;

/// <summary>Where the PC gets its power, as the agent read it.</summary>
public enum PowerReading { Unknown, Ac, Battery }

/// <summary>Which launch condition failed when a scheduled check could not start.</summary>
public enum LaunchConditionFailureKind
{
    OutsideHours,
    OnBattery,
    PowerUnknown,
    IdleUnknown,
    RecentlyUsed,
}

/// <summary>Structured launch condition failure so callers with localization can format the reason.</summary>
public sealed record LaunchConditionFailure(
    LaunchConditionFailureKind Kind,
    string? Window = null,
    int? IdleSeconds = null,
    int? MinIdleMinutes = null);

/// <summary>
/// The conditions a hidden launch for scheduled checks carries: plugged in, nobody using the PC for a while, and inside the allowed
/// hours in the PC's local time. The agent checks them right before it starts the app; any that fails means nothing starts.
/// </summary>
public static class LaunchConditionRules
{
    /// <summary>True when the local minute of the day is inside the window. start == end is any time; the window may cross midnight.</summary>
    public static bool InWindow(int startMinute, int endMinute, int localMinute)
    {
        if (startMinute == endMinute)
            return true;
        return startMinute < endMinute
            ? localMinute >= startMinute && localMinute < endMinute
            : localMinute >= startMinute || localMinute < endMinute;
    }

    /// <summary>"10:00 PM to 6:00 AM".</summary>
    public static string WindowText(int startMinute, int endMinute) => $"{Clock(startMinute)} to {Clock(endMinute)}";

    private static string Clock(int minute) =>
        new DateTime(2000, 1, 1).AddMinutes(Math.Clamp(minute, 0, 1439)).ToString("h:mm tt", System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>Evaluates launch conditions and returns the first failing condition, or null when every condition holds.</summary>
    public static LaunchConditionFailure? Evaluate(bool requireAcPower, int minIdleMinutes, int windowStartMinute, int windowEndMinute,
        DateTimeOffset localNow, PowerReading power, bool sessionLocked, int? idleSeconds)
    {
        var minute = localNow.Hour * 60 + localNow.Minute;
        if (!InWindow(windowStartMinute, windowEndMinute, minute))
            return new LaunchConditionFailure(LaunchConditionFailureKind.OutsideHours, Window: WindowText(windowStartMinute, windowEndMinute));
        if (requireAcPower && power != PowerReading.Ac)
            return new LaunchConditionFailure(power == PowerReading.Battery ? LaunchConditionFailureKind.OnBattery : LaunchConditionFailureKind.PowerUnknown);
        if (minIdleMinutes > 0 && !sessionLocked)
        {
            if (idleSeconds is null)
                return new LaunchConditionFailure(LaunchConditionFailureKind.IdleUnknown);
            if (idleSeconds.Value < minIdleMinutes * 60)
                return new LaunchConditionFailure(LaunchConditionFailureKind.RecentlyUsed, IdleSeconds: idleSeconds.Value, MinIdleMinutes: minIdleMinutes);
        }
        return null;
    }

    /// <summary>
    /// Why the launch must not start, in plain words, or null when every condition holds. <paramref name="idleSeconds"/> is null when it
    /// couldn't be read (or wasn't read: see <see cref="NeedsIdle"/>): an idle rule then fails, as nothing proves the PC is free. A locked session counts as idle.
    /// </summary>
    public static string? Check(bool requireAcPower, int minIdleMinutes, int windowStartMinute, int windowEndMinute,
        DateTimeOffset localNow, PowerReading power, bool sessionLocked, int? idleSeconds) =>
        Evaluate(requireAcPower, minIdleMinutes, windowStartMinute, windowEndMinute, localNow, power, sessionLocked, idleSeconds) switch
        {
            null => null,
            { Kind: LaunchConditionFailureKind.OutsideHours, Window: var window } => $"It's outside the allowed hours ({window}) on this computer.",
            { Kind: LaunchConditionFailureKind.OnBattery } => "This computer is on battery.",
            { Kind: LaunchConditionFailureKind.PowerUnknown } => "Couldn't tell whether this computer is plugged in.",
            { Kind: LaunchConditionFailureKind.IdleUnknown } => "Couldn't tell whether someone is using this computer.",
            { Kind: LaunchConditionFailureKind.RecentlyUsed, IdleSeconds: var idle, MinIdleMinutes: var min } =>
                $"Someone used this computer {Ago(idle!.Value)} (it needs {min} minutes without use).",
            _ => null,
        };

    /// <summary>Whether <see cref="Check"/> needs the idle time: only with an idle rule on an unlocked session.</summary>
    public static bool NeedsIdle(int minIdleMinutes, bool sessionLocked) => minIdleMinutes > 0 && !sessionLocked;

    private static string Ago(int seconds) => seconds < 90 ? "just now" : $"{seconds / 60} minutes ago";
}
