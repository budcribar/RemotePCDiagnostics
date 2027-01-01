using System.Globalization;
using System.Text;
using System.Text.Json;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Core.Alerts;

/// <summary>
/// The real Linux Agent's events (docs/linux.md): what the systemd journal says that Windows' System and Application logs say on a Windows
/// PC. The Agent reads <c>journalctl -o json</c> (warnings and worse) every minute and passes each line through <see cref="Classify"/>; the
/// previous boot's last lines tell whether Linux shut down cleanly (<see cref="PreviousBootEnd"/>). Each match becomes an
/// <see cref="AlertEvent"/> on the <see cref="Channel"/> channel: Provider names what was found, EventId is one of the codes below,
/// Properties[0] is the instance (a device, a program, a unit) and RecordId is the entry's time in microseconds, so a catch-up after a
/// restart drops what was already seen. Pure, so it is tested without a journal. Text from the journal is the PC's: it goes into the
/// alert as data.
/// </summary>
public static class LinuxJournalAlerts
{
    public const string Channel = "journal";

    public const int DiskIoError = 1, SmartFailed = 2, SmartBadSectors = 3, FileSystemError = 4, OutOfMemory = 5, Overheating = 6,
        AppCrash = 7, UpdateFailed = 8, UncleanShutdown = 9;

    /// <summary>The automatic update services whose failure is an update that failed to install.</summary>
    public static readonly IReadOnlyList<string> UpdateUnits =
        ["apt-daily-upgrade.service", "apt-daily.service", "unattended-upgrades.service", "dnf-automatic.service", "dnf-automatic-install.service", "packagekit.service"];

    /// <summary>The fields read from each journal entry (less output when the kernel repeats an error many times).</summary>
    public const string OutputFields = "MESSAGE,SYSLOG_IDENTIFIER,_TRANSPORT,COREDUMP_COMM,UNIT,PRIORITY";

    /// <summary><c>journalctl</c>'s arguments for warnings and worse written after <paramref name="sinceUtc"/>.</summary>
    public static IReadOnlyList<string> ReadArguments(DateTimeOffset sinceUtc) =>
        ["--no-pager", "--quiet", "--output=json", "--output-fields=" + OutputFields, "--priority=0..4",
         "--since=@" + sinceUtc.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)];

    /// <summary><c>journalctl</c>'s arguments for NetworkManager and wpa_supplicant lines written after <paramref name="sinceUtc"/>
    /// (includes info/notice priority because Wi-Fi connect and disconnect events are logged below warning).</summary>
    public static IReadOnlyList<string> WifiReadArguments(DateTimeOffset sinceUtc) =>
        ["--no-pager", "--quiet", "--output=json", "--output-fields=" + OutputFields,
         "--since=@" + sinceUtc.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture),
         "-t", "NetworkManager", "-t", "wpa_supplicant"];

    /// <summary><c>journalctl</c>'s arguments for the previous boot's last lines (any priority: a clean shutdown is logged as info).</summary>
    public static readonly IReadOnlyList<string> PreviousBootArguments =
        ["--no-pager", "--quiet", "--output=json", "--output-fields=" + OutputFields, "--boot=-1", "--lines=60"];

    /// <summary>One journal line: its time, who wrote it and what it says.</summary>
    public sealed record Entry(long RealtimeUsec, string Identifier, string Transport, string Message, string? CoredumpComm, string? Unit);

    public static DateTimeOffset TimeOf(Entry e) => DateTimeOffset.FromUnixTimeMilliseconds(e.RealtimeUsec / 1000);

    /// <summary>The entries of <c>journalctl -o json</c> output (one JSON object per line). Lines that aren't one are left out.</summary>
    public static IReadOnlyList<Entry> Parse(string? output)
    {
        var list = new List<Entry>();
        if (string.IsNullOrEmpty(output)) return list;
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] != '{') continue;
            try
            {
                using var doc = JsonDocument.Parse(line);
                var root = doc.RootElement;
                if (!long.TryParse(Text(root, "__REALTIME_TIMESTAMP"), NumberStyles.None, CultureInfo.InvariantCulture, out var usec) || usec <= 0) continue;
                var message = Text(root, "MESSAGE");
                if (message is null) continue;
                list.Add(new Entry(usec, Text(root, "SYSLOG_IDENTIFIER") ?? "", Text(root, "_TRANSPORT") ?? "", message,
                    Text(root, "COREDUMP_COMM"), Text(root, "UNIT")));
            }
            catch (JsonException) { }
        }
        return list;
    }

    /// <summary>A field as text: journald writes a value that isn't valid UTF-8 as an array of bytes.</summary>
    private static string? Text(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var v)) return null;
        if (v.ValueKind == JsonValueKind.String) return v.GetString();
        if (v.ValueKind != JsonValueKind.Array) return null;
        var bytes = new List<byte>();
        foreach (var b in v.EnumerateArray())
        {
            if (b.ValueKind != JsonValueKind.Number || !b.TryGetByte(out var value)) return null;
            bytes.Add(value);
        }
        return Encoding.UTF8.GetString(bytes.ToArray());
    }

    /// <summary>What one journal line means, as an event on <see cref="Channel"/>; null for everything else.</summary>
    public static AlertEvent? Classify(Entry e)
    {
        var m = e.Message;
        var kernel = e.Transport == "kernel" || e.Identifier == "kernel";
        if (kernel)
        {
            // "I/O error, dev sda, sector 123 op 0x0:(READ) ..." (blk_update_request / print_req_error)
            if (After(m, "I/O error, dev ") is { } dev && Word(dev) is { Length: > 0 } device && !IsVirtualDevice(device))
                return Event(e, "kernel", DiskIoError, device);
            // "EXT4-fs error (device sda2): ...", "BTRFS error (device nvme0n1p3): ...", "XFS (sdb1): Metadata corruption detected ..."
            if ((After(m, "EXT4-fs error (device ") ?? After(m, "BTRFS error (device ") ?? After(m, "BTRFS critical (device ")) is { } fsRest)
                return Event(e, "kernel", FileSystemError, Until(fsRest, ')', ':'));
            if (After(m, "XFS (") is { } xfs && m.Contains("corruption", StringComparison.OrdinalIgnoreCase))
                return Event(e, "kernel", FileSystemError, Until(xfs, ')'));
            // "Out of memory: Killed process 4242 (firefox) total-vm:..." (older kernels: "Kill process")
            if (m.Contains("Out of memory: Kill", StringComparison.Ordinal))
                return Event(e, "kernel", OutOfMemory, After(m, "(") is { } name ? Until(name, ')') : "");
            // "CPU3: Core temperature above threshold, cpu clock throttled", "thermal thermal_zone0: critical temperature reached"
            if (m.Contains("temperature above threshold", StringComparison.Ordinal) || m.Contains("critical temperature reached", StringComparison.Ordinal))
                return Event(e, "kernel", Overheating, "");
            return null;
        }
        if (e.Identifier == "systemd-coredump" && m.StartsWith("Process ", StringComparison.Ordinal) && m.Contains("dumped core", StringComparison.Ordinal))
        {
            // "Process 4242 (gedit) of user 1000 dumped core."
            var app = !string.IsNullOrWhiteSpace(e.CoredumpComm) ? e.CoredumpComm.Trim() : After(m, "(") is { } p ? Until(p, ')') : "";
            return app.Length == 0 ? null : Event(e, "systemd-coredump", AppCrash, app);
        }
        if (e.Identifier == "smartd" && After(m, "Device: ") is { } smart)
        {
            // "Device: /dev/sda [SAT], FAILED SMART self-check. BACK UP DATA NOW!", "Device: /dev/sda [SAT], 8 Currently unreadable (pending) sectors"
            var device = Until(smart, ' ', ',');
            if (m.Contains("FAILED SMART self-check", StringComparison.Ordinal) || m.Contains("SMART Failure", StringComparison.Ordinal))
                return Event(e, "smartd", SmartFailed, device);
            if (m.Contains("Currently unreadable", StringComparison.Ordinal) || m.Contains("Offline uncorrectable", StringComparison.Ordinal))
                return Event(e, "smartd", SmartBadSectors, device);
            return null;
        }
        if (e.Identifier == "systemd" && m.Contains("Failed with result", StringComparison.Ordinal))
        {
            // "apt-daily-upgrade.service: Failed with result 'exit-code'."
            var unit = !string.IsNullOrEmpty(e.Unit) ? e.Unit : Until(m, ':');
            return UpdateUnits.Contains(unit, StringComparer.Ordinal) ? Event(e, "systemd", UpdateFailed, unit) : null;
        }
        return null;
    }

    /// <summary>
    /// The previous boot's end, from its last journal lines: null when it shut down or restarted cleanly (journald logs "Journal stopped",
    /// systemd "Reached target ... Power-Off/Reboot/Shutdown"), or when there are none (no persistent journal). Otherwise an event at its
    /// last line's time: Properties[1] is "asleep" when the PC was suspended at the end (a battery that runs out while asleep is not a
    /// failing battery).
    /// </summary>
    public static AlertEvent? PreviousBootEnd(IReadOnlyList<Entry> lastOfPreviousBoot)
    {
        if (lastOfPreviousBoot.Count == 0) return null;
        foreach (var e in lastOfPreviousBoot)
        {
            var m = e.Message;
            if (m.StartsWith("Journal stopped", StringComparison.Ordinal) || e.Identifier == "systemd-shutdown"
                || (e.Identifier == "systemd" && m.StartsWith("Reached target", StringComparison.Ordinal)
                    && (m.Contains("Power-Off", StringComparison.Ordinal) || m.Contains("Power Off", StringComparison.Ordinal)
                        || m.Contains("Reboot", StringComparison.Ordinal) || m.Contains("Shutdown", StringComparison.Ordinal)
                        || m.Contains("Halt", StringComparison.Ordinal) || m.Contains("Hibernat", StringComparison.Ordinal))))
                return null;
        }
        var last = lastOfPreviousBoot.MaxBy(e => e.RealtimeUsec)!;
        var lastEntry = lastOfPreviousBoot.Where(IsSleepEntry).MaxBy(e => e.RealtimeUsec);
        var lastExit = lastOfPreviousBoot.Where(IsSleepExit).MaxBy(e => e.RealtimeUsec);
        var asleep = lastEntry is not null && (lastExit is null || lastExit.RealtimeUsec < lastEntry.RealtimeUsec);
        return new AlertEvent(Channel, "boot", UncleanShutdown, last.RealtimeUsec, TimeOf(last), ["", asleep ? "asleep" : ""], null);
    }

    private static bool IsSleepEntry(Entry e) => e.Message.StartsWith("PM: suspend entry", StringComparison.Ordinal)
        || e.Message.StartsWith("PM: hibernation entry", StringComparison.Ordinal);

    private static bool IsSleepExit(Entry e) => e.Message.StartsWith("PM: suspend exit", StringComparison.Ordinal)
        || e.Message.StartsWith("PM: hibernation exit", StringComparison.Ordinal);

    /// <summary>The alerts one journal event raises (<see cref="AlertRules.FromEvent"/> sends the journal's events here).</summary>
    public static IReadOnlyList<AlertSignal> FromEvent(AlertEvent e, AlertSettings settings, PowerReading? lastPower, out bool readLevelsNow)
    {
        readLevelsNow = false;
        var source = new AlertEventRef(e.Channel, e.Provider, e.EventId, e.RecordId);
        var instance = e.Properties.Count > 0 ? (e.Properties[0] ?? "").Trim() : "";
        var summary = FirstLine(e.Message);
        switch (e.EventId)
        {
            case DiskIoError:
            case SmartBadSectors:
                return [new AlertSignal(AlertKinds.DiskErrors, AlertLevel.Warning, instance, instance,
                    summary.Length > 0 ? summary : Localization.CoreText.L("Core.Alert.DiskIoError"), [new AlertFactItem("journal", e.Provider)], source,
                    new AlertEscalation(3, TimeSpan.FromDays(1), AlertLevel.Critical))];
            case SmartFailed:
                return [new AlertSignal(AlertKinds.SmartFailure, AlertLevel.Critical, instance, instance,
                    summary.Length > 0 ? summary : Localization.CoreText.L("Core.Alert.DiskSmartPredictFail"), null, source)];
            case FileSystemError:
                return [new AlertSignal(AlertKinds.FsCorruption, AlertLevel.Critical, instance, instance,
                    summary.Length > 0 ? summary : "Linux found file system errors.", null, source)];
            case OutOfMemory:
                readLevelsNow = true;
                return [new AlertSignal(AlertKinds.LowMemory, AlertLevel.Warning, "", "Memory",
                    instance.Length > 0 ? Localization.CoreText.L("Core.Alert.LinuxOomNamed", instance) : Localization.CoreText.L("Core.Alert.LinuxOomProgram"),
                    instance.Length > 0 ? [new AlertFactItem("stopped", instance)] : null, source)];
            case Overheating:
                return [new AlertSignal(AlertKinds.Overheating, AlertLevel.Warning, "", "",
                    summary.Length > 0 ? summary : Localization.CoreText.L("Core.Alert.LinuxOverheated"), null, source)];
            case AppCrash:
                if (instance.Length == 0) return [];
                return [new AlertSignal(AlertKinds.AppCrash, AlertLevel.Info, instance.ToLowerInvariant(), instance,
                    summary.Length > 0 ? summary : $"{instance} crashed.",
                    [new AlertFactItem("app", instance), new AlertFactItem("what", "crash")], source,
                    new AlertEscalation(settings.AppCrashRepeats, settings.AppCrashWindow, AlertLevel.Warning))];
            case UpdateFailed:
                return [new AlertSignal(AlertKinds.UpdateFailed, AlertLevel.Warning, instance.ToLowerInvariant(), instance,
                    $"Automatic updates failed ({instance}).", null, source)];
            case UncleanShutdown:
                var shutdown = new AlertSignal(AlertKinds.UnexpectedShutdown, AlertLevel.Warning, "", "",
                    Localization.CoreText.L("Core.Alert.LinuxUncleanRestart"), null, source);
                var asleep = e.Properties.Count > 1 && e.Properties[1] == "asleep";
                if (!asleep && lastPower is { OnBattery: true, Percent: > 10 } p && e.TimeUtc >= p.TimeUtc && e.TimeUtc - p.TimeUtc <= AlertRules.PowerReadingMaxAge)
                    return [shutdown, new AlertSignal(AlertKinds.BatteryFailing, AlertLevel.Warning, "shutoff", "Battery",
                        Localization.CoreText.L("Core.Alert.BatteryShutoff", p.Percent), [new AlertFactItem("percent_before", p.Percent.ToString()!)], source)];
                return [shutdown];
        }
        return [];
    }

    private static AlertEvent Event(Entry e, string provider, int code, string instance) =>
        new(Channel, provider, code, e.RealtimeUsec, TimeOf(e), [instance], e.Message);

    /// <summary>
    /// What <see cref="ClassifyWifi"/> remembers from one journal read to the next. The Agent reads every minute, and NetworkManager names
    /// the network only when it connects: without this, a later drop has no name, and the reconnect looks like a switch to another network.
    /// </summary>
    public sealed class WifiJournalState
    {
        internal Dictionary<string, string> LastBssid { get; } = new(StringComparer.Ordinal);
        internal Dictionary<string, string> LastSsid { get; } = new(StringComparer.Ordinal);
        internal Dictionary<string, long> LastNmFailUsec { get; } = new(StringComparer.Ordinal);
        /// <summary>The last disconnect reported from wpa_supplicant's line, so NetworkManager's line for it in the next read isn't a second drop.</summary>
        internal Dictionary<string, long> LastWpaDropUsec { get; } = new(StringComparer.Ordinal);
        /// <summary>The newest line already looked at. Lines up to it are skipped: <c>--since</c> counts whole seconds and repeats some.</summary>
        public long LastUsec { get; internal set; }
    }

    /// <summary>
    /// Translates NetworkManager and <c>wpa_supplicant</c> journal entries into <see cref="WifiDropTracker.WlanChannel"/> events
    /// (8001 connected, 8002 connect failed, 8003 disconnected, 11006 wireless security failed) so <see cref="WifiDropTracker"/>
    /// applies the same sleep, user-disconnect, network-switch, and repeat-threshold rules on Linux as on Windows.
    /// Deduplicates overlapping NetworkManager and <c>wpa_supplicant</c> events for the same disconnect on the same interface.
    /// </summary>
    /// <param name="state">Kept by the caller between reads of the same journal; null for a single read.</param>
    public static IReadOnlyList<AlertEvent> ClassifyWifi(IReadOnlyList<Entry> entries, Func<string, bool>? isWifiInterface = null, WifiJournalState? state = null)
    {
        state ??= new WifiJournalState();
        var ordered = entries.Where(e => e.RealtimeUsec > state.LastUsec).OrderBy(e => e.RealtimeUsec).ToList();
        if (ordered.Count == 0) return [];
        state.LastUsec = ordered[^1].RealtimeUsec;

        // Track wireless interfaces seen via wpa_supplicant and recent BSSID/SSID per interface.
        var wpaIfaces = new HashSet<string>(StringComparer.Ordinal);
        var nmDisconnectTimesByIface = new Dictionary<string, List<long>>(StringComparer.Ordinal);
        foreach (var e in ordered)
        {
            if (e.Identifier == "wpa_supplicant")
            {
                if (PrefixInterface(e.Message) is { } iface) wpaIfaces.Add(iface);
            }
            else if (e.Identifier == "NetworkManager" && NmDeviceInterface(e.Message) is { } nmIface)
            {
                if (e.Message.Contains("state change: activated -> disconnected", StringComparison.Ordinal)
                    || e.Message.Contains("state change: activated -> unavailable", StringComparison.Ordinal)
                    || e.Message.Contains("state change: activated -> unmanaged", StringComparison.Ordinal)
                    || e.Message.Contains(" -> failed ", StringComparison.Ordinal))
                {
                    if (!nmDisconnectTimesByIface.TryGetValue(nmIface, out var times))
                        nmDisconnectTimesByIface[nmIface] = times = [];
                    times.Add(e.RealtimeUsec);
                }
            }
        }

        bool IsWifi(string iface) =>
            isWifiInterface is not null
                ? isWifiInterface(iface)
                : wpaIfaces.Contains(iface) || iface.StartsWith("wl", StringComparison.OrdinalIgnoreCase);

        var lastBssidByIface = state.LastBssid;
        var lastSsidByIface = state.LastSsid;
        var lastNmFailUsecByIface = state.LastNmFailUsec;
        var result = new List<AlertEvent>();
        const long DedupeWindowUsec = 5_000_000; // 5 seconds

        foreach (var e in ordered)
        {
            var m = e.Message;
            if (e.Identifier == "wpa_supplicant")
            {
                var iface = PrefixInterface(m) ?? "";
                if (m.Contains("CTRL-EVENT-CONNECTED", StringComparison.Ordinal))
                {
                    var bssid = After(m, "Connection to ") is { } rest ? WifiNetworkHash.NormalizeBssid(Until(rest, ' ', ',')) : null;
                    if (iface.Length > 0 && bssid is not null) lastBssidByIface[iface] = bssid;
                    var ssid = iface.Length > 0 ? lastSsidByIface.GetValueOrDefault(iface) : null;
                    result.Add(WifiEvent(e, "wpa_supplicant", 8001, ssid, bssid, null));
                }
                else if (m.Contains("CTRL-EVENT-DISCONNECTED", StringComparison.Ordinal))
                {
                    var bssid = After(m, "bssid=") is { } b ? WifiNetworkHash.NormalizeBssid(Until(b, ' ', ',')) : null;
                    if (iface.Length > 0 && bssid is not null) lastBssidByIface[iface] = bssid;
                    // If NetworkManager already logged this disconnect/failure on the same interface within 5s, don't double-count.
                    if (iface.Length > 0 && nmDisconnectTimesByIface.TryGetValue(iface, out var nmTimes)
                        && nmTimes.Any(t => Math.Abs(t - e.RealtimeUsec) <= DedupeWindowUsec))
                        continue;

                    var reasonCode = After(m, "reason=") is { } r ? Word(r) : "";
                    var locallyGenerated = m.Contains("locally_generated=1", StringComparison.Ordinal);
                    // IEEE 802.11 reason 3 (DEAUTH_LEAVING) locally generated is a normal client-initiated disconnect.
                    var reason = locallyGenerated && reasonCode == "3"
                        ? "user-initiated (wpa_supplicant reason=3 locally_generated=1)"
                        : reasonCode.Length > 0 ? $"wpa_supplicant reason={reasonCode}" : "wpa_supplicant disconnected";
                    var ssid = iface.Length > 0 ? lastSsidByIface.GetValueOrDefault(iface) : null;
                    if (iface.Length > 0) state.LastWpaDropUsec[iface] = e.RealtimeUsec;
                    result.Add(WifiEvent(e, "wpa_supplicant", 8003, ssid, bssid, reason));
                }
                else if (m.Contains("CTRL-EVENT-SSID-TEMP-DISABLED", StringComparison.Ordinal))
                {
                    // NetworkManager's name for the network comes first, so one network keeps one name when the two differ.
                    var ssid = iface.Length > 0 ? lastSsidByIface.GetValueOrDefault(iface) : null;
                    if (string.IsNullOrEmpty(ssid)) ssid = QuotedAfter(m, "ssid=\"", '"');
                    if (iface.Length > 0 && !string.IsNullOrEmpty(ssid)) lastSsidByIface[iface] = ssid;
                    var reason = After(m, "reason=") is { } r ? Word(r) : "temp-disabled";
                    var eventId = reason.Contains("WRONG_KEY", StringComparison.OrdinalIgnoreCase)
                        || reason.Contains("AUTH_FAILED", StringComparison.OrdinalIgnoreCase)
                        ? 11006 : 8002;
                    var bssid = iface.Length > 0 ? lastBssidByIface.GetValueOrDefault(iface) : null;
                    result.Add(WifiEvent(e, "wpa_supplicant", eventId, ssid, bssid, reason));
                }
                continue;
            }

            if (e.Identifier == "NetworkManager")
            {
                var iface = NmDeviceInterface(m);
                if (iface is null || !IsWifi(iface)) continue;

                if (After(m, "Activation: starting connection '") is { } starting)
                {
                    var ssid = Until(starting, '\'');
                    if (ssid.Length > 0) lastSsidByIface[iface] = ssid;
                    continue;
                }
                if (m.Contains("Activation: successful, device activated.", StringComparison.Ordinal))
                {
                    result.Add(WifiEvent(e, "NetworkManager", 8001, lastSsidByIface.GetValueOrDefault(iface), lastBssidByIface.GetValueOrDefault(iface), null));
                    continue;
                }
                if (m.Contains("state change: activated -> disconnected", StringComparison.Ordinal)
                    || m.Contains("state change: activated -> unavailable", StringComparison.Ordinal)
                    || m.Contains("state change: activated -> unmanaged", StringComparison.Ordinal))
                {
                    // Already reported from wpa_supplicant's line in the read before this one.
                    if (state.LastWpaDropUsec.TryGetValue(iface, out var wpaDrop) && e.RealtimeUsec - wpaDrop <= DedupeWindowUsec)
                        continue;
                    var reason = QuotedAfter(m, "reason '", '\'') ?? "";
                    result.Add(WifiEvent(e, "NetworkManager", 8003, lastSsidByIface.GetValueOrDefault(iface), lastBssidByIface.GetValueOrDefault(iface), reason));
                    continue;
                }
                if (m.Contains(" -> failed ", StringComparison.Ordinal))
                {
                    var reason = QuotedAfter(m, "reason '", '\'') ?? "";
                    lastNmFailUsecByIface[iface] = e.RealtimeUsec;
                    var eventId = reason.Contains("no-secrets", StringComparison.OrdinalIgnoreCase)
                        || reason.Contains("secrets", StringComparison.OrdinalIgnoreCase)
                        ? 11006 : 8002;
                    result.Add(WifiEvent(e, "NetworkManager", eventId, lastSsidByIface.GetValueOrDefault(iface), lastBssidByIface.GetValueOrDefault(iface), reason));
                    continue;
                }
                if (After(m, "Activation: failed for connection '") is { } failedConn)
                {
                    var ssid = Until(failedConn, '\'');
                    if (ssid.Length > 0) lastSsidByIface[iface] = ssid;
                    if (lastNmFailUsecByIface.TryGetValue(iface, out var prevFail) && Math.Abs(e.RealtimeUsec - prevFail) <= DedupeWindowUsec)
                        continue;
                    result.Add(WifiEvent(e, "NetworkManager", 8002, ssid, lastBssidByIface.GetValueOrDefault(iface), "activation-failed"));
                }
            }
        }

        return result;
    }

    private static AlertEvent WifiEvent(Entry e, string provider, int eventId, string? ssid, string? bssid, string? reason)
    {
        var sb = new StringBuilder();
        if (!string.IsNullOrWhiteSpace(ssid)) sb.AppendLine("SSID: " + ssid.Trim());
        if (!string.IsNullOrWhiteSpace(bssid)) sb.AppendLine("BSSID: " + bssid.Trim());
        if (!string.IsNullOrWhiteSpace(reason)) sb.AppendLine("Reason: " + reason.Trim());
        return new AlertEvent(WifiDropTracker.WlanChannel, provider, eventId, e.RealtimeUsec, TimeOf(e), [], sb.ToString().TrimEnd());
    }

    private static string? PrefixInterface(string message)
    {
        var colon = message.IndexOf(": ", StringComparison.Ordinal);
        if (colon <= 0 || colon > 32) return null;
        var candidate = message[..colon].Trim();
        return candidate.Length > 0 && !candidate.Contains(' ') ? candidate : null;
    }

    private static string? NmDeviceInterface(string message)
    {
        if (After(message, "device (") is not { } rest) return null;
        var iface = Until(rest, ')');
        return iface.Length > 0 ? iface : null;
    }

    private static string? QuotedAfter(string text, string marker, char quote)
    {
        if (After(text, marker) is not { } rest) return null;
        var end = rest.IndexOf(quote);
        return end > 0 ? rest[..end].Trim() : null;
    }

    /// <summary>Loop, optical, floppy and RAM devices: their I/O errors (an empty drive, a detached image) say nothing about a disk.</summary>
    private static bool IsVirtualDevice(string device) =>
        device.StartsWith("loop", StringComparison.Ordinal) || device.StartsWith("sr", StringComparison.Ordinal)
        || device.StartsWith("fd", StringComparison.Ordinal) || device.StartsWith("zram", StringComparison.Ordinal)
        || device.StartsWith("ram", StringComparison.Ordinal);

    private static string? After(string text, string marker)
    {
        var i = text.IndexOf(marker, StringComparison.Ordinal);
        return i < 0 ? null : text[(i + marker.Length)..];
    }

    /// <summary>The text up to the first of <paramref name="stops"/> (all of it when there is none), trimmed.</summary>
    private static string Until(string text, params char[] stops)
    {
        var i = text.IndexOfAny(stops);
        return (i < 0 ? text : text[..i]).Trim();
    }

    private static string Word(string text) => Until(text, ' ', ',', ':');

    private static string FirstLine(string? message)
    {
        if (string.IsNullOrWhiteSpace(message)) return "";
        var line = message.Trim().Split('\n', 2)[0].Trim();
        return line.Length <= 300 ? line : line[..300];
    }
}
