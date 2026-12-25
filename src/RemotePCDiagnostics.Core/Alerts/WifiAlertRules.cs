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

    /// <summary>8001 = connected (for switch detection), 8002 = connect failed, 8003 = disconnected, 11004/11005/12013 = security/driver drop.</summary>
    public static readonly IReadOnlyList<int> WlanEventIds = [8001, 8002, 8003, 11004, 11005, 12013];

    /// <summary>Ignore drops within this window of a sleep or resume transition.</summary>
    public static readonly TimeSpan SleepTransitionWindow = TimeSpan.FromMinutes(2);

    /// <summary>A disconnect followed (or preceded) within this window by a connect to a different network is an intentional switch.</summary>
    public static readonly TimeSpan NetworkSwitchWindow = TimeSpan.FromSeconds(30);

    private readonly Dictionary<string, List<DateTimeOffset>> _dropsByNetwork = new(StringComparer.Ordinal);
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
            return null;
        }

        if (e.EventId is not (8002 or 8003 or 11004 or 11005 or 12013))
            return null;

        // Filter out sleep/standby transitions.
        if (_asleep || (_lastPowerTransitionUtc is { } powerTime && Math.Abs((now - powerTime).TotalSeconds) <= SleepTransitionWindow.TotalSeconds))
            return null;

        if (IsSleepOrStandbyReason(reason, e.Message))
            return null;

        // Filter out user-initiated disconnects.
        if (IsUserInitiatedReason(reason, e.Message))
            return null;

        // Filter out intentional network switches.
        if (IsIntentionalSwitchReason(reason, e.Message))
            return null;

        if (networkHash is not null && _lastConnect is { } lastConn
            && lastConn.NetworkHash is not null
            && !string.Equals(lastConn.NetworkHash, networkHash, StringComparison.Ordinal)
            && Math.Abs((now - lastConn.TimeUtc).TotalSeconds) <= NetworkSwitchWindow.TotalSeconds)
            return null;

        var key = networkHash ?? "wifi";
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

    internal static (string? Ssid, string? Bssid, string Reason) ExtractFields(AlertEvent e)
    {
        string? ssid = null;
        string? bssid = null;
        var reasonParts = new List<string>();

        // 1. Key=Value properties (e.g. "SSID=HomeWifi", "BSSID=aa:bb:cc:dd:ee:ff", "Reason=...")
        foreach (var raw in e.Properties)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var prop = raw.Trim();
            var eq = prop.IndexOf('=');
            if (eq > 0)
            {
                var k = prop[..eq].Trim();
                var v = prop[(eq + 1)..].Trim();
                if (k.Equals("SSID", StringComparison.OrdinalIgnoreCase)) { ssid ??= v; continue; }
                if (k.Equals("BSSID", StringComparison.OrdinalIgnoreCase)) { bssid ??= v; continue; }
                if (k.Equals("Reason", StringComparison.OrdinalIgnoreCase) || k.Equals("ReasonCode", StringComparison.OrdinalIgnoreCase))
                {
                    if (v.Length > 0) reasonParts.Add(v);
                    continue;
                }
            }
        }

        // 2. Parse labeled lines from formatted event message ("SSID: ...", "Reason: ...")
        if (!string.IsNullOrWhiteSpace(e.Message))
        {
            foreach (var rawLine in e.Message.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                var colon = rawLine.IndexOf(':');
                if (colon <= 0) continue;
                var k = rawLine[..colon].Trim();
                var v = rawLine[(colon + 1)..].Trim();
                if (k.Equals("SSID", StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(ssid)) ssid = v;
                else if ((k.Equals("BSSID", StringComparison.OrdinalIgnoreCase) || k.Equals("MAC Address", StringComparison.OrdinalIgnoreCase)) && string.IsNullOrEmpty(bssid)) bssid = v;
                else if (k.Equals("Reason", StringComparison.OrdinalIgnoreCase) || k.Equals("Reason Code", StringComparison.OrdinalIgnoreCase))
                {
                    if (v.Length > 0) reasonParts.Add(v);
                }
            }
        }

        // 3. Fallback to standard Windows WLAN-AutoConfig positional properties (8001/8002/8003: SSID is typically prop 4 or 3, reason is last)
        if (string.IsNullOrEmpty(ssid) && e.Properties.Count >= 5)
        {
            var candidate = e.Properties[4]?.Trim();
            if (!string.IsNullOrEmpty(candidate) && !candidate.Contains('='))
                ssid = candidate;
        }
        if (reasonParts.Count == 0 && e.Properties.Count > 0)
        {
            var last = e.Properties[^1]?.Trim();
            if (!string.IsNullOrEmpty(last) && !last.StartsWith("SSID=", StringComparison.OrdinalIgnoreCase))
                reasonParts.Add(last);
        }

        return (ssid, bssid, string.Join(" ", reasonParts));
    }

    internal static bool IsSleepOrStandbyReason(string reason, string? message) =>
        ContainsAny(reason, message,
            "sleep", "standby", "hibernate", "suspend", "power state", "system shutdown", "shutting down",
            "driver is unloaded", "interface is removed", "radio off", "radio turned off", "airplane");

    internal static bool IsUserInitiatedReason(string reason, string? message) =>
        ContainsAny(reason, message,
            "user-initiated", "user initiated", "disconnected by the user", "the user disconnected",
            "manual disconnect", "explicit disconnect", "requested by the user", "profile deleted",
            "0x00000001", "application requested disconnect");

    internal static bool IsIntentionalSwitchReason(string reason, string? message) =>
        ContainsAny(reason, message,
            "network switch", "switched to another", "switching network", "profile change",
            "roaming to another", "connecting to another");

    private static bool ContainsAny(string reason, string? message, params string[] needles)
    {
        foreach (var needle in needles)
        {
            if (reason.Contains(needle, StringComparison.OrdinalIgnoreCase)) return true;
            if (message is not null && message.Contains(needle, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }
}

/// <summary>
/// Evaluates the 15-minute Wi-Fi level alerts (<c>wifi-weak</c> and <c>router-unreachable</c>), requiring
/// <see cref="AlertSettings.WifiConsecutiveReads"/> consecutive bad readings before raising and resetting cleanly on recovery or disconnect.
/// </summary>
public sealed class WifiLevelTracker
{
    private int _weakConsecutive;
    private int _routerUnreachableConsecutive;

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
            return (open ? LevelDecision.Clear : LevelDecision.None, null, openInstanceId ?? instanceId);
        }

        return (LevelDecision.None, null, instanceId);
    }
}
