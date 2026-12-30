using System.Globalization;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Core.Alerts;

/// <summary>Snapshot of Wi-Fi signal and router reachability read during the Agent's 15-minute level check.</summary>
public sealed record WifiLevelReading(
    bool Connected,
    string? NetworkHash,
    string? ApBssidHash,
    int? SignalDbm,
    bool? GatewayReachable);

/// <summary>
/// Tracks <c>Microsoft-Windows-WLAN-AutoConfig/Operational</c> disconnect and failed-connection events for the <c>wifi-drops</c>
/// alert. Filters out sleep/standby transitions, user-initiated disconnects, and intentional network switches, and raises an alert
/// only when repeats reach <see cref="AlertSettings.WifiDropsThreshold"/> within <see cref="AlertSettings.WifiDropsWindow"/>
/// on the same network (a single drop never alerts). Raw SSIDs are hashed immediately and never stored in alerts.
/// </summary>
public sealed class WifiDropTracker
{
    public const string WlanChannel = "Microsoft-Windows-WLAN-AutoConfig/Operational";

    /// <summary>8001 = connected (for switch detection), 8002 = connect failed, 8003 = disconnected, 11006 = wireless security failed, 12013 = 802.1X sign-in failed.
    /// Not 11004 (security stopped: written at every disconnect) or 11005 (security succeeded).</summary>
    public static readonly IReadOnlyList<int> WlanEventIds = [8001, 8002, 8003, 11006, 12013];

    /// <summary>Ignore drops within this window of a sleep or resume transition.</summary>
    public static readonly TimeSpan SleepTransitionWindow = TimeSpan.FromMinutes(2);

    /// <summary>A disconnect followed (or preceded) within this window by a connect to a different network is an intentional switch.</summary>
    public static readonly TimeSpan NetworkSwitchWindow = TimeSpan.FromSeconds(30);

    private readonly Dictionary<string, List<DateTimeOffset>> _dropsByNetwork = new(StringComparer.Ordinal);
    /// <summary>Networks that dropped and haven't connected again: failed retries belong to the same drop.</summary>
    private readonly HashSet<string> _down = new(StringComparer.Ordinal);
    private (DateTimeOffset TimeUtc, string? NetworkHash)? _lastConnect;
    private DateTimeOffset? _lastPowerTransitionUtc;
    private bool _asleep;

    /// <summary>
    /// XPath query for <see cref="WlanChannel"/>. Does not restrict <c>Level</c> because WLAN-AutoConfig logs 8001/8003 as Level 4 (Information).
    /// </summary>
    public static string Query(long afterRecordId = 0, TimeSpan? lookBack = null)
    {
        var ids = string.Join(" or ", WlanEventIds.Select(id => $"EventID={id}"));
        var extra = afterRecordId > 0 ? $" and EventRecordID>{afterRecordId}" : "";
        if (lookBack is { } back) extra += $" and TimeCreated[timediff(@SystemTime) <= {(long)back.TotalMilliseconds}]";
        return $"*[System[({ids}){extra}]]";
    }

    public void NotifySleep(DateTimeOffset timeUtc)
    {
        _asleep = true;
        _lastPowerTransitionUtc = timeUtc.ToUniversalTime();
    }

    public void NotifyWake(DateTimeOffset timeUtc)
    {
        _asleep = false;
        _lastPowerTransitionUtc = timeUtc.ToUniversalTime();
    }

    /// <summary>
    /// Processes one WLAN-AutoConfig event. Returns an <see cref="AlertSignal"/> only once qualifying drops on the same network
    /// reach <see cref="AlertSettings.WifiDropsThreshold"/> within <see cref="AlertSettings.WifiDropsWindow"/>; otherwise null.
    /// </summary>
    public AlertSignal? Record(AlertEvent e, AlertSettings settings)
    {
        if (!string.Equals(e.Channel, WlanChannel, StringComparison.OrdinalIgnoreCase))
            return null;

        var (ssid, bssid, reason) = ExtractFields(e);
        var networkHash = WifiNetworkHash.ComputeNetworkHash(ssid, bssid);
        var apBssidHash = WifiNetworkHash.ComputeApBssidHash(bssid);
        var now = e.TimeUtc.ToUniversalTime();

        if (e.EventId == 8001)
        {
            // Connected to a network: if we very recently saw a disconnect on a DIFFERENT network, treat that as an intentional switch.
            if (networkHash is not null)
            {
                foreach (var kv in _dropsByNetwork)
                {
                    if (string.Equals(kv.Key, networkHash, StringComparison.Ordinal)) continue;
                    kv.Value.RemoveAll(t => Math.Abs((now - t).TotalSeconds) <= NetworkSwitchWindow.TotalSeconds);
                }
            }
            _lastConnect = (now, networkHash);
            _down.Clear();
            return null;
        }

        if (e.EventId is not (8002 or 8003 or 11006 or 12013))
            return null;

        // Filter out sleep/standby transitions.
        if (_asleep || (_lastPowerTransitionUtc is { } powerTime && Math.Abs((now - powerTime).TotalSeconds) <= SleepTransitionWindow.TotalSeconds))
            return null;

        if (IsSleepOrStandbyReason(reason))
            return null;

        // Filter out user-initiated disconnects.
        if (IsUserInitiatedReason(reason))
            return null;

        // Filter out intentional network switches.
        if (IsIntentionalSwitchReason(reason))
            return null;

        if (networkHash is not null && _lastConnect is { } lastConn
            && lastConn.NetworkHash is not null
            && !string.Equals(lastConn.NetworkHash, networkHash, StringComparison.Ordinal)
            && Math.Abs((now - lastConn.TimeUtc).TotalSeconds) <= NetworkSwitchWindow.TotalSeconds)
            return null;

        var key = networkHash ?? "wifi";
        if (!_down.Add(key) && e.EventId != 8003)
            return null;
        if (!_dropsByNetwork.TryGetValue(key, out var list))
            _dropsByNetwork[key] = list = [];

        var cutoff = now - settings.WifiDropsWindow;
        list.RemoveAll(t => t < cutoff);
        list.Add(now);

        if (list.Count < settings.WifiDropsThreshold)
            return null;

        var windowMinutes = Math.Max(1, (int)Math.Round(settings.WifiDropsWindow.TotalMinutes));
        var facts = new List<AlertFactItem>();
        if (networkHash is not null) facts.Add(new AlertFactItem("network_hash", networkHash));
        if (apBssidHash is not null) facts.Add(new AlertFactItem("ap_bssid_hash", apBssidHash));
        facts.Add(new AlertFactItem("drops", list.Count.ToString(CultureInfo.InvariantCulture)));
        facts.Add(new AlertFactItem("window_minutes", windowMinutes.ToString(CultureInfo.InvariantCulture)));
        facts.Add(new AlertFactItem("event", e.EventId.ToString(CultureInfo.InvariantCulture)));

        var source = new AlertEventRef(e.Channel, e.Provider, e.EventId, e.RecordId);
        return new AlertSignal(
            AlertKinds.WifiDrops,
            AlertLevel.Warning,
            key,
            "Wi-Fi network",
            $"Wi-Fi dropped {list.Count} times in the last {windowMinutes} minutes.",
            facts,
            source);
    }

    /// <summary>
    /// The network and the reason of one event. Windows writes them at fixed places in the event data: 8001, 8002 and 8003 have the SSID
    /// at 4 (8002 and 8003 the reason at 6); 11006 and 12013 have the SSID at 3 (12013 the reason at 9). The message's labels are the
    /// second source; only an English Windows has them.
    /// </summary>
    internal static (string? Ssid, string? Bssid, string Reason) ExtractFields(AlertEvent e)
    {
        var (ssidAt, reasonAt) = e.EventId switch
        {
            8001 => (4, -1),
            8002 or 8003 => (4, 6),
            12013 => (3, 9),
            _ => (3, -1),
        };
        var ssid = Property(e, ssidAt);
        var reason = Property(e, reasonAt);
        string? bssid = null;

        foreach (var rawLine in (e.Message ?? "").Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var colon = rawLine.IndexOf(':');
            if (colon <= 0) continue;
            var value = rawLine[(colon + 1)..].Trim();
            if (value.Length == 0) continue;
            switch (rawLine[..colon].Trim().ToLowerInvariant())
            {
                case "ssid" or "network ssid": ssid ??= value; break;
                case "bssid" or "peer address": bssid ??= value; break;
                case "reason" or "failure reason": reason ??= value; break;
            }
        }
        return (ssid, bssid, reason ?? "");
    }

    private static string? Property(AlertEvent e, int index) =>
        index >= 0 && index < e.Properties.Count && e.Properties[index]?.Trim() is { Length: > 0 } value ? value : null;

    internal static bool IsSleepOrStandbyReason(string reason) =>
        ContainsAny(reason,
            "sleep", "standby", "hibernate", "suspend", "power state", "system shutdown", "shutting down",
            "driver is unloaded", "interface is removed", "radio off", "radio turned off", "airplane");

    internal static bool IsUserInitiatedReason(string reason) =>
        ContainsAny(reason,
            "user-initiated", "user initiated", "user-requested", "disconnected by the user", "the user disconnected",
            "manual disconnect", "explicit disconnect", "requested by the user", "profile deleted", "connection-removed",
            "0x00000001", "application requested disconnect");

    internal static bool IsIntentionalSwitchReason(string reason) =>
        ContainsAny(reason,
            "network switch", "switched to another", "switching network", "profile change",
            "roaming to another", "connecting to another", "new-activation");

    /// <summary>Looks only at the reason: the whole message also holds the network's name, which could be "Sleepy Hollow".</summary>
    private static bool ContainsAny(string reason, params string[] needles) =>
        needles.Any(needle => reason.Contains(needle, StringComparison.OrdinalIgnoreCase));
}

/// <summary>
/// Evaluates the 15-minute Wi-Fi level alerts (<c>wifi-weak</c> and <c>router-unreachable</c>), requiring
/// <see cref="AlertSettings.WifiConsecutiveReads"/> consecutive bad readings before raising and resetting cleanly on recovery or disconnect.
/// </summary>
public sealed class WifiLevelTracker
{
    private int _weakConsecutive;
    private int _routerUnreachableConsecutive;
    /// <summary>Networks whose router has answered a ping. Some routers never do, and that is not a fault.</summary>
    private readonly HashSet<string> _routerAnswered = new(StringComparer.Ordinal);

    public int WeakConsecutiveReads => _weakConsecutive;
    public int RouterUnreachableConsecutiveReads => _routerUnreachableConsecutive;

    public (LevelDecision Decision, AlertSignal? Signal, string InstanceId) EvaluateWeakSignal(
        WifiLevelReading reading, AlertSettings settings, bool open, string? openInstanceId = null)
    {
        var instanceId = reading.NetworkHash ?? openInstanceId ?? "wifi";
        if (!reading.Connected || reading.SignalDbm is not { } dbm)
        {
            _weakConsecutive = 0;
            return (LevelDecision.None, null, instanceId);
        }

        if (dbm < settings.WifiWeakSignalDbm)
        {
            _weakConsecutive++;
            if (_weakConsecutive >= settings.WifiConsecutiveReads)
            {
                var facts = new List<AlertFactItem>();
                if (reading.NetworkHash is not null) facts.Add(new AlertFactItem("network_hash", reading.NetworkHash));
                if (reading.ApBssidHash is not null) facts.Add(new AlertFactItem("ap_bssid_hash", reading.ApBssidHash));
                facts.Add(new AlertFactItem("signal_dbm", dbm.ToString(CultureInfo.InvariantCulture)));
                facts.Add(new AlertFactItem("threshold_dbm", settings.WifiWeakSignalDbm.ToString(CultureInfo.InvariantCulture)));
                facts.Add(new AlertFactItem("consecutive_reads", _weakConsecutive.ToString(CultureInfo.InvariantCulture)));

                return (LevelDecision.Raise, new AlertSignal(
                    AlertKinds.WifiWeak,
                    AlertLevel.Warning,
                    instanceId,
                    "Wi-Fi signal",
                    $"Wi-Fi signal has been weak ({dbm} dBm, below {settings.WifiWeakSignalDbm} dBm) for {_weakConsecutive} consecutive readings.",
                    facts), instanceId);
            }
            return (LevelDecision.None, null, instanceId);
        }

        _weakConsecutive = 0;
        return (open ? LevelDecision.Clear : LevelDecision.None, null, openInstanceId ?? instanceId);
    }

    public (LevelDecision Decision, AlertSignal? Signal, string InstanceId) EvaluateRouterUnreachable(
        WifiLevelReading reading, AlertSettings settings, bool open, string? openInstanceId = null)
    {
        var instanceId = reading.NetworkHash ?? openInstanceId ?? "router";
        if (!reading.Connected)
        {
            _routerUnreachableConsecutive = 0;
            return (LevelDecision.None, null, instanceId);
        }

        if (reading.GatewayReachable == false)
        {
            if (!open && !_routerAnswered.Contains(reading.NetworkHash ?? ""))
                return (LevelDecision.None, null, instanceId);
            _routerUnreachableConsecutive++;
            if (_routerUnreachableConsecutive >= settings.WifiConsecutiveReads)
            {
                var facts = new List<AlertFactItem>();
                if (reading.NetworkHash is not null) facts.Add(new AlertFactItem("network_hash", reading.NetworkHash));
                if (reading.ApBssidHash is not null) facts.Add(new AlertFactItem("ap_bssid_hash", reading.ApBssidHash));
                facts.Add(new AlertFactItem("consecutive_reads", _routerUnreachableConsecutive.ToString(CultureInfo.InvariantCulture)));

                return (LevelDecision.Raise, new AlertSignal(
                    AlertKinds.RouterUnreachable,
                    AlertLevel.Warning,
                    instanceId,
                    "Router",
                    $"Default gateway did not answer while connected to Wi-Fi for {_routerUnreachableConsecutive} consecutive readings.",
                    facts), instanceId);
            }
            return (LevelDecision.None, null, instanceId);
        }

        if (reading.GatewayReachable == true)
        {
            _routerUnreachableConsecutive = 0;
            _routerAnswered.Add(reading.NetworkHash ?? "");
            return (open ? LevelDecision.Clear : LevelDecision.None, null, openInstanceId ?? instanceId);
        }

        return (LevelDecision.None, null, instanceId);
    }
}
