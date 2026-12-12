using System.Globalization;
using System.Text.Json;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Core.Alerts;

/// <summary>What the Agent remembers between looks: the newest sleep it has rated, and when it last raised the alert.</summary>
public sealed record StandbyDrainState(DateTimeOffset? LastRatedStart, DateTimeOffset? LastRaisedUtc)
{
    public static StandbyDrainState Empty { get; } = new(null, null);

    public static StandbyDrainState Load(string path)
    {
        try { if (File.Exists(path) && JsonSerializer.Deserialize<StandbyDrainState>(File.ReadAllText(path)) is { } s) return s; }
        catch { /* a damaged file means rating the last week again */ }
        return Empty;
    }

    public void Save(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this));
}

/// <summary>The latest rated sleep and the few before it, after a look found at least one new rated sleep.</summary>
public sealed record StandbyDrainVerdict(StandbySession Latest, IReadOnlyList<StandbySession> Recent, int HighCount, bool High, DateTimeOffset NewestStart);

/// <summary>What the Agent read right after the PC woke, to name likely causes. Null counts mean that read failed.</summary>
public sealed record StandbyDrainEvidence(int? Wakes, IReadOnlyList<string> WakeSources, int? WakeTimers, IReadOnlyList<string> ActiveDuringSleep)
{
    public static StandbyDrainEvidence None { get; } = new(null, [], null, []);
}

/// <summary>Where the Agent reads the sleep facts: this PC (the Agent's Windows reader) or a fake in tests. Null means the read failed.</summary>
public interface IStandbyDrainReader
{
    /// <summary><c>powercfg /batteryreport /xml</c> for the last <see cref="StandbyDrain.ReportDays"/> days.</summary>
    Task<string?> BatteryReportXmlAsync(CancellationToken ct);
    /// <summary>Kernel-Power 42 (entering sleep) and Power-Troubleshooter 1 (woke, with the source) from the System log.</summary>
    Task<IReadOnlyList<WinEvent>?> SleepEventsAsync(int days, CancellationToken ct);
    /// <summary><c>powercfg /waketimers</c> output.</summary>
    Task<string?> WakeTimersAsync(CancellationToken ct);
    /// <summary><c>powercfg /sleepstudy /xml</c>; asked only on Modern Standby PCs.</summary>
    Task<string?> SleepStudyXmlAsync(CancellationToken ct);
}

/// <summary>
/// The standby drain alert (Bud, Dec 12): the battery losing too much while the PC sleeps is a fault sign, unlike the charge level. The
/// Agent looks a couple of minutes after each wake. Nothing runs while the PC sleeps (that would keep it awake): Windows already records
/// each sleep's drain in the battery report. A look rates the sleeps on battery of at least <see cref="StandbyDrain.MinSession"/> it
/// hasn't rated yet, and raises when the newest is at <see cref="StandbyDrain.ErrorPercentPerHour"/> or more, or
/// <see cref="HighOfRecent"/> of the last <see cref="RecentCount"/> are at <see cref="StandbyDrain.WarnPercentPerHour"/> or more. While the
/// alert is open each bad sleep counts as a repeat; once handled or cleared it comes back at most every <see cref="ReRaiseAfter"/>.
/// </summary>
public static class StandbyDrainAlert
{
    public const int RecentCount = 3;
    public const int HighOfRecent = 2;
    public static readonly TimeSpan ReRaiseAfter = TimeSpan.FromDays(7);
    /// <summary>How long after a wake the Agent looks: Windows has written the battery report entry and the wake event by then.</summary>
    public static readonly TimeSpan ResumeDelay = TimeSpan.FromMinutes(2);
    public const string InstanceLabel = "Battery while asleep";

    /// <summary>Null when there is no rated sleep newer than the last look's.</summary>
    public static StandbyDrainVerdict? Judge(IReadOnlyList<StandbySession> sleeps, StandbyDrainState state, DateTimeOffset now)
    {
        var rated = StandbyDrain.Rated(sleeps)
            .Where(s => s.Start >= now - TimeSpan.FromDays(StandbyDrain.ReportDays) && s.Start <= now)
            .OrderBy(s => s.Start).ToList();
        var fresh = rated.Where(s => state.LastRatedStart is not { } last || s.Start > last).ToList();
        if (fresh.Count == 0) return null;

        var latest = rated[^1];
        var recent = rated.TakeLast(RecentCount).ToList();
        var highCount = recent.Count(s => s.PercentPerHour >= StandbyDrain.WarnPercentPerHour);
        // A new sleep has to be high itself: old high sleeps alone don't raise it again.
        var freshHigh = fresh.Any(s => s.PercentPerHour >= StandbyDrain.WarnPercentPerHour);
        var high = freshHigh && (latest.PercentPerHour >= StandbyDrain.ErrorPercentPerHour || highCount >= HighOfRecent);
        return new(latest, recent, highCount, high, fresh[^1].Start);
    }

    /// <summary>An open alert takes a repeat; a handled or cleared one waits <see cref="ReRaiseAfter"/> since it was last raised.</summary>
    public static bool ShouldRaise(StandbyDrainVerdict verdict, StandbyDrainState state, DateTimeOffset now, bool open) =>
        verdict.High && (open || state.LastRaisedUtc is not { } raised || now - raised >= ReRaiseAfter);

    /// <summary>The wakes Windows logged during <paramref name="sleep"/> (Power-Troubleshooter 1 whose wake time falls inside it).</summary>
    public static (int Count, IReadOnlyList<string> Sources) WakesDuring(IEnumerable<WinEvent> events, StandbySession sleep)
    {
        var end = sleep.Start + sleep.Duration + StandbyDrain.SleepEventTolerance;
        var sources = new List<string>();
        foreach (var e in events)
        {
            if (e.EventId != 1 || !e.Provider.EndsWith("Power-Troubleshooter", StringComparison.OrdinalIgnoreCase)) continue;
            if (StandbyDrain.Time(e.DataAt(1, "WakeTime")) is not { } woke || woke < sleep.Start || woke > end) continue;
            var timer = e.NamedData.GetValueOrDefault("WakeTimerOwner", "").Trim();
            var source = e.NamedData.GetValueOrDefault("WakeSourceText", "").Trim();
            sources.Add(timer.Length > 0 ? $"Wake timer: {timer}" : source.Length > 0 ? source : "Unknown");
        }
        var top = sources.GroupBy(s => s, StringComparer.OrdinalIgnoreCase).OrderByDescending(g => g.Count()).ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .Take(3).Select(g => g.Count() > 1 ? $"{g.Key} ({g.Count()}x)" : g.Key).ToList();
        return (sources.Count, top);
    }

    /// <summary>Active wake timers in <c>powercfg /waketimers</c> output ("Timer set by …" lines). Null when it couldn't be read.</summary>
    public static int? WakeTimerCount(string? waketimers) =>
        waketimers is null ? null
            : waketimers.Split('\n').Count(l => l.TrimStart().StartsWith("Timer set by ", StringComparison.OrdinalIgnoreCase));

    public static AlertSignal Signal(StandbyDrainVerdict v, bool? modernStandby, StandbyDrainEvidence evidence)
    {
        var latest = v.Latest;
        var why = latest.PercentPerHour >= StandbyDrain.ErrorPercentPerHour
            ? $"The battery lost {Pct(latest.PercentPerHour)} an hour while asleep ({Hours(latest.Duration)} from {Stamp(latest.Start)} UTC)."
            : $"The battery lost {Pct(latest.PercentPerHour)} an hour while asleep ({Hours(latest.Duration)} from {Stamp(latest.Start)} UTC), and {v.HighCount} of the last {v.Recent.Count} sleeps were over {Pct(StandbyDrain.WarnPercentPerHour)}.";
        var cause = evidence.ActiveDuringSleep.Count > 0 ? $" Most active while asleep: {string.Join(", ", evidence.ActiveDuringSleep.Take(3))}."
            : evidence.Wakes is > 0 ? $" Woke {evidence.Wakes} time(s) during that sleep{(evidence.WakeSources.Count > 0 ? $", mostly: {evidence.WakeSources[0]}" : "")}."
            : "";

        var facts = new List<AlertFactItem>
        {
            new("percent_per_hour", Num(latest.PercentPerHour)),
            new("sleep_hours", Num(latest.Duration.TotalHours)),
            new("sleep_start", latest.Start.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture)),
            new("recent_high", $"{v.HighCount} of {v.Recent.Count}"),
            new("recent_percent_per_hour", string.Join(", ", v.Recent.Select(s => Num(s.PercentPerHour)))),
            new("sleep_kind", modernStandby switch { true => "Modern Standby", false => "S3 sleep", _ => "unknown" }),
        };
        if (evidence.Wakes is { } wakes) facts.Add(new("wakes_during_sleep", wakes.ToString(CultureInfo.InvariantCulture)));
        if (evidence.WakeSources.Count > 0) facts.Add(new("wake_sources", string.Join("; ", evidence.WakeSources)));
        if (evidence.WakeTimers is { } timers) facts.Add(new("wake_timers", timers.ToString(CultureInfo.InvariantCulture)));
        if (evidence.ActiveDuringSleep.Count > 0) facts.Add(new("active_during_sleep", string.Join("; ", evidence.ActiveDuringSleep)));

        return new AlertSignal(AlertKinds.StandbyDrain, AlertLevel.Warning, "", InstanceLabel, why + cause, facts);
    }

    private static string Pct(double v) => v.ToString(v < 10 ? "0.0" : "0", CultureInfo.InvariantCulture) + "%";
    private static string Num(double v) => v.ToString("0.0", CultureInfo.InvariantCulture);
    private static string Hours(TimeSpan d) => d.TotalHours >= 1 ? $"{d.TotalHours.ToString("0.#", CultureInfo.InvariantCulture)} h" : $"{(int)d.TotalMinutes} min";
    private static string Stamp(DateTimeOffset t) => t.ToUniversalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
}

/// <summary>
/// One look at the sleeps (<see cref="StandbyDrainAlert"/>): reads the battery report and sleep events, rates the new sleeps and, when
/// the alert is due, reads the evidence (wakes during the sleep, wake timers, and Sleep Study on Modern Standby PCs). Keeps its state in
/// the Agent's protected state folder.
/// </summary>
public sealed class StandbyDrainWatch(string statePath, IStandbyDrainReader reader, Func<DateTimeOffset>? now = null, Action<string>? log = null)
{
    public const string FileName = "standby-drain.json";
    /// <summary>Days of sleep events read: the battery report's week plus a day.</summary>
    public const int EventDays = StandbyDrain.ReportDays + 1;
    private readonly Func<DateTimeOffset> _now = now ?? (() => DateTimeOffset.UtcNow);
    private readonly SemaphoreSlim _gate = new(1, 1);

    /// <summary>The alert to raise, or null. <paramref name="open"/> says whether the PC's standby drain alert is open now.</summary>
    public async Task<AlertSignal?> CheckAsync(Func<bool> open, CancellationToken ct)
    {
        if (!await _gate.WaitAsync(0, ct).ConfigureAwait(false)) return null; // a look is already running
        try
        {
            var state = StandbyDrainState.Load(statePath);
            var xml = await reader.BatteryReportXmlAsync(ct).ConfigureAwait(false);
            if (StandbyDrain.Parse(xml) is not { } sessions) { log?.Invoke("Standby drain: no battery report."); return null; }
            if (sessions.Count == 0) return null; // no battery, or no sleep on battery this week
            var events = await reader.SleepEventsAsync(EventDays, ct).ConfigureAwait(false);
            var sleeps = StandbyDrain.RealSleeps(sessions, events) ?? sessions;
            var at = _now();
            if (StandbyDrainAlert.Judge(sleeps, state, at) is not { } verdict) return null;

            var raise = StandbyDrainAlert.ShouldRaise(verdict, state, at, open());
            log?.Invoke($"Standby drain: latest sleep {verdict.Latest.PercentPerHour:0.0}%/h over {verdict.Latest.Duration.TotalHours:0.0} h, "
                + $"{verdict.HighCount} of last {verdict.Recent.Count} high{(raise ? "; raising the alert" : "")}.");
            if (!raise)
            {
                Save(state with { LastRatedStart = verdict.NewestStart });
                return null;
            }

            var modernStandby = StandbyDrain.ConnectedStandby(xml);
            int? wakeCount = null;
            IReadOnlyList<string> wakeSources = [];
            if (events is not null) (wakeCount, wakeSources) = StandbyDrainAlert.WakesDuring(events, verdict.Latest);
            var timers = StandbyDrainAlert.WakeTimerCount(await reader.WakeTimersAsync(ct).ConfigureAwait(false));
            IReadOnlyList<string> active = [];
            if (modernStandby == true && SleepStudy.Parse(await reader.SleepStudyXmlAsync(ct).ConfigureAwait(false)) is { } study)
                active = SleepStudy.TopOffenders(study, verdict.Recent[0].Start - StandbyDrain.SleepEventTolerance).Select(SleepStudy.Describe).ToList();

            Save(state with { LastRatedStart = verdict.NewestStart, LastRaisedUtc = at });
            return StandbyDrainAlert.Signal(verdict, modernStandby, new StandbyDrainEvidence(wakeCount, wakeSources, timers, active));
        }
        finally { _gate.Release(); }
    }

    private void Save(StandbyDrainState state)
    {
        try { state.Save(statePath); }
        catch (Exception ex) { log?.Invoke($"Standby drain: state not saved: {ex.Message}"); }
    }
}
