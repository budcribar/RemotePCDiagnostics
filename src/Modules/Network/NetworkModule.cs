using System.Globalization;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>
/// Network adapters and their error counters, with (<paramref name="includeWifiAndIpConfig"/>) Wi-Fi signal, IP configuration, a DNS speed
/// comparison, recent network events and reachability probes. The adapters and IP configuration come from <paramref name="source"/>: WMI
/// through the Agent, or osquery and PowerShell in the Store edition without an Agent. Wi-Fi (netsh) and the event history (wevtutil) need
/// <paramref name="commands"/>; <paramref name="offline"/> leaves out what asks the live network (the DNS comparison and the probes), for
/// recordings and their replays.
/// </summary>
/// <param name="radio">The Wi-Fi radio and a fresh scan (<see cref="WifiRadio"/>'s cards); null leaves them out.</param>
/// <param name="hardware">The adapter hardware card's readings (<see cref="NicHardware"/>); null leaves the card out.</param>
/// <param name="linkProbe">Pings of each connected wired adapter's own address and DHCP server; not used <paramref name="offline"/>.</param>
public sealed class NetworkModule(INetworkSource source, SystemCommandRunner? commands = null, bool includeWifiAndIpConfig = false, DnsSpeedTest? dnsTest = null,
    ILogger? log = null, bool offline = false, IWifiRadioSource? radio = null, INicHardwareSource? hardware = null, INicLinkProbe? linkProbe = null) : AreaModuleBase(log ?? commands?.Log)
{
    public const string ModuleName = ModuleSlugs.Network;
    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.Network;
    public override string DisplayName => includeWifiAndIpConfig
        ? global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Network & Wi-Fi")
        : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Module.NetworkAdapters");
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Failure.Network");

    public override Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default) => source.CheckAvailabilityAsync(cancellationToken);

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        var total = includeWifiAndIpConfig ? 4 : 1;
        progress.ReportStep(1, total, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Network.Adapters"));
        if (await source.ReadAdaptersAsync(ct).ConfigureAwait(false) is not { } adapters) return AreaReport.Failed(FailedMessage);
        var hardwareCard = ReadHardwareCardAsync(ct);
        var baseReport = Build(adapters);
        if (!includeWifiAndIpConfig)
            return WithHardware(baseReport, await hardwareCard.ConfigureAwait(false));

        progress.ReportStep(2, total, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Network.Wifi"));
        var connectedAdapters = ConnectedCount(adapters);
        var (wlanRes, ipSnap) = await ReadWifiAndIpAsync(ct).ConfigureAwait(false);
        if (connectedAdapters > 0 && ipSnap is not { Adapters.Count: > 0 })
        {
            // The adapter list says we're connected but the IP read came back empty: usually the network stack was mid-change
            // (resume, roaming, adapter reset). Read once more before reporting it, so the check doesn't claim the PC is offline.
            Log($"{Name}: {connectedAdapters} adapter(s) connected but no IP configuration was read; retrying in {IpConfigRetryDelay.TotalSeconds:0.#} s");
            await Task.Delay(IpConfigRetryDelay, ct).ConfigureAwait(false);
            (wlanRes, ipSnap) = await ReadWifiAndIpAsync(ct).ConfigureAwait(false);
        }
        var isRealLinux = OperatingSystem.IsLinux() && !Simulation.SimulationMode.IsOn && (commands is null || !commands.IsScripted);
        var wlanOk = WifiConfigModule.WlanAnswered(wlanRes);
        var ipOk = ipSnap is { Adapters.Count: > 0 };
        var gateway = ipSnap is null ? null : WifiConfigModule.PrimaryAdapter(ipSnap)?.Gateway;
        // Start independent stages (event history, reachability probes, Wi-Fi radio scan) in parallel with the DNS comparison.
        var history = commands is null ? Task.FromResult<AreaCard?>(null) : Nullable(NetworkDiagnostics.ReadHistoryAsync(commands, ct));
        var probes = offline ? Task.FromResult<AreaCard?>(null) : Nullable(NetworkDiagnostics.ProbeAsync(gateway, ct));
        var hasWifiHardware = adapters.Any(a => WmiNetworkSource.IsWifiName(a.Name) || WmiNetworkSource.IsWifiName(a.Description));
        var radioReadingTask = ReadRadioWithReadingAsync(hasWifiHardware, ct);
        // Measure the current DNS against Cloudflare/Google (a few seconds; nothing changed) so switching is only suggested when it's faster.
        DnsComparison? dns = null;
        if (!offline && ipSnap is not null && WifiConfigModule.PrimaryAdapter(ipSnap) is { } primary && !DnsSpeedTest.IsPublicAlready(primary.Dns))
        {
            progress.ReportStep(3, total, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Network.Dns"));
            try { dns = await (dnsTest ?? new DnsSpeedTest(log: Logger)).CompareAsync(primary.Dns, ct).ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException) { LogWarn($"DNS speed test failed: {ex.Message}"); }
        }
        progress.ReportStep(4, total, radio is null ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Network.Events") : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Network.WifiEvents"));
        await Task.WhenAll(history, probes, radioReadingTask).ConfigureAwait(false);
        var (radioList, radioReading) = await radioReadingTask.ConfigureAwait(false);
        WifiInterfaceInfo? wifi;
        if (isRealLinux)
        {
            wifi = BuildWifiInfoFromRadio(radioReading);
            wlanOk = radioReading is { Error: null };
        }
        else
        {
            wifi = wlanOk ? WifiConfigModule.ParseNetshWlan(wlanRes!.StdOut) : null;
        }
        var bandContext = !isRealLinux && !offline && commands is not null && wifi is { Connected: true } && WifiConfigModule.Is24Ghz(wifi)
            ? await WifiConfigModule.ReadBandContextAsync(commands, wifi.Ssid, ct).ConfigureAwait(false)
            : null;
        var wifiRep = wlanOk || ipOk ? WifiConfigModule.Build(wifi, wlanOk, ipSnap, dns, connectedAdapters, bandContext, locationOff: WifiConfigModule.IsLocationRefusal(wlanRes)) : null;
        // Without commands netsh wasn't asked, so there is no Wi-Fi card to show (rather than one saying it couldn't be read). A PC without
        // a Wi-Fi adapter gets none either, as a PC without an NPU gets no NPU test. One that is there but off or broken is on radioList.
        var noWifiAdapter = wlanOk && wifi is null && !hasWifiHardware && radioReading is not null && radioList.Count == 0;
        var showWifiCard = commands is not null && !noWifiAdapter;
        var combinedCards = (wifiRep?.Cards ?? []).Where(c => showWifiCard || c.Id != "wifi").Concat(radioList).Concat(baseReport.Cards)
            .Concat(new[] { await history.ConfigureAwait(false), await probes.ConfigureAwait(false) }.OfType<AreaCard>()).ToList();
        var combinedStatus = AreaReport.Worst(combinedCards.Select(c => c.ErrorText is not null ? AreaLevel.Warning : c.Level));
        var combinedSummary = wifiRep is null ? baseReport.Summary : $"{wifiRep.Summary} · {baseReport.Summary}";
        combinedSummary = LeadWithProblem(combinedCards.Where(c => radioList.Contains(c) || c.Id == NetworkDiagnostics.ReachabilityCardId), combinedSummary);
        return WithHardware(new(combinedCards, combinedSummary, combinedStatus) { KeyMetrics = baseReport.KeyMetrics }, await hardwareCard.ConfigureAwait(false));
    }

    /// <summary>The worst problem of these cards leads the summary: without it a warning would read as "no errors".</summary>
    public static string LeadWithProblem(IEnumerable<AreaCard> cards, string summary) =>
        cards.Where(c => c.Level is AreaLevel.Warning or AreaLevel.Error).OrderByDescending(c => c.Level).FirstOrDefault() is { Headline.Length: > 0 } problem
            ? $"{problem.Headline} · {summary}" : summary;

    /// <summary>The report with the adapter hardware card after the adapters' own cards; a hardware problem leads the summary.</summary>
    private static AreaReport WithHardware(AreaReport report, AreaCard? card)
    {
        if (card is null) return report;
        var cards = report.Cards.ToList();
        var lastNic = cards.FindLastIndex(c => c.Id.StartsWith("nic", StringComparison.Ordinal));
        cards.Insert(lastNic < 0 ? cards.Count : lastNic + 1, card);
        var summary = card.Level is AreaLevel.Warning or AreaLevel.Error ? $"{card.Headline} · {report.Summary}" : report.Summary;
        var status = AreaReport.Worst(cards.Select(c => c.ErrorText is not null ? AreaLevel.Warning : c.Level));
        return report with { Cards = cards, Summary = summary, Status = (DiagnosticStatus)Math.Max((int)status, (int)report.Status) };
    }

    /// <summary>The adapter hardware card, with live pings of each connected wired adapter unless offline; null without a hardware source.</summary>
    private async Task<AreaCard?> ReadHardwareCardAsync(CancellationToken ct)
    {
        if (hardware is null) return null;
        NicHardwareSnapshot? snapshot;
        try { snapshot = await hardware.ReadAsync(ct).ConfigureAwait(false); }
        catch (Exception ex) when (ex is not OperationCanceledException) { LogWarn($"{Name}: adapter hardware not read: {ex.Message}"); return null; }
        if (snapshot is null) return null;
        Dictionary<string, IReadOnlyList<NicPing>>? pings = null;
        var probe = offline ? null : linkProbe ?? new NicLinkProbe();
        if (probe is not null)
        {
            var connectedEthernet = snapshot.Adapters.Where(a => a.Medium == NicMedium.Ethernet && a.Connected == true).ToList();
            if (connectedEthernet.Count > 0)
            {
                var pingTasks = connectedEthernet.Select(async a =>
                {
                    try { return (a.Name, Pings: (IReadOnlyList<NicPing>?)await probe.ProbeAsync(a.Name, ct).ConfigureAwait(false)); }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        LogWarn($"{Name}: pings on {a.Name} failed: {ex.Message}");
                        return (a.Name, Pings: (IReadOnlyList<NicPing>?)null);
                    }
                });
                var results = await Task.WhenAll(pingTasks).ConfigureAwait(false);
                pings = new(StringComparer.OrdinalIgnoreCase);
                foreach (var (name, result) in results)
                {
                    if (result is not null) pings[name] = result;
                }
            }
        }
        var card = NicHardware.Build(snapshot, pings);
        Log($"{Name}: adapter hardware: {snapshot.Adapters.Count} adapter(s), devices={snapshot.Devices?.Count}, irqs={snapshot.InterruptsRead}, level={card?.Level}");
        return card;
    }

    private static async Task<AreaCard?> Nullable(Task<AreaCard> card) => await card.ConfigureAwait(false);

    /// <summary>The Wi-Fi radio and scan cards (a few seconds for the scan); none without a radio source or a Wi-Fi adapter.</summary>
    private async Task<(IReadOnlyList<AreaCard> Cards, WifiRadioReading? Reading)> ReadRadioWithReadingAsync(bool hasWifiHardware, CancellationToken ct)
    {
        if (radio is null) return ([], null);
        var readingTask = radio.ReadAsync(scan: true, ct);
        var problemsTask = source.ReadWifiDeviceProblemsAsync(ct);
        var reading = await readingTask.ConfigureAwait(false);
        IReadOnlyList<WifiDeviceProblem>? problems = null;
        try { problems = await problemsTask.ConfigureAwait(false); }
        catch (Exception ex) when (ex is not OperationCanceledException) { LogWarn($"{Name}: Wi-Fi device problems not read: {ex.Message}"); }
        Log($"{Name}: Wi-Fi radio: {reading.Interfaces.Count} adapter(s), service={reading.ServiceRunning}, airplane={reading.AirplaneMode}, strongest={WifiRadio.StrongestRssi(reading)}, problems={problems?.Count}");
        return (WifiRadio.BuildCards(reading, problems, hasWifiHardware), reading);
    }

    private static WifiInterfaceInfo? BuildWifiInfoFromRadio(WifiRadioReading? reading)
    {
        if (reading is null || reading.Interfaces.Count == 0) return null;
        var active = reading.Interfaces.FirstOrDefault(i => i.IsConnected) ?? reading.Interfaces[0];
        var band = WifiRadio.BandOf(active.ConnectedFrequencyMhz);
        var channel = WifiRadio.ChannelOf(active.ConnectedFrequencyMhz)?.ToString(CultureInfo.InvariantCulture) ?? "";
        int? signalPct = active.Rssi is { } rssi ? Math.Clamp((rssi + 100) * 2, 0, 100) : null;
        if (signalPct is null && active.Networks.FirstOrDefault(n => n.Connected)?.SignalPercent is { } netSig)
            signalPct = netSig;
        return new WifiInterfaceInfo(
            Name: active.Id,
            Description: active.Description,
            State: active.State.ToLowerInvariant(),
            Connected: active.IsConnected,
            Ssid: active.ConnectedSsid ?? "",
            Band: band,
            Channel: channel,
            RadioType: "",
            ReceiveRateMbps: "",
            TransmitRateMbps: "",
            SignalPercent: signalPct);
    }

    /// <summary>Wait before re-reading IP configuration when it came back empty while an adapter is connected.</summary>
    public static TimeSpan IpConfigRetryDelay { get; set; } = TimeSpan.FromSeconds(2);

    private async Task<(ProcessResult? Wlan, IpConfigSnapshot? Ip)> ReadWifiAndIpAsync(CancellationToken ct)
    {
        var skipNetsh = OperatingSystem.IsLinux() && !Simulation.SimulationMode.IsOn && (commands is null || !commands.IsScripted);
        var wlanRes = commands is null || skipNetsh ? null : await commands.RunAsync(WifiConfigModule.Netsh, ["wlan", "show", "interfaces"], ct).ConfigureAwait(false);
        return (wlanRes, await source.ReadIpConfigAsync(ct).ConfigureAwait(false));
    }

    /// <summary>The adapters the report shows: real network cards when Windows says which are physical, else any with a MAC or link.</summary>
    private static List<NetworkAdapter> Shown(IReadOnlyList<NetworkAdapter> all) =>
        all.Any(a => a.Physical == true) ? all.Where(a => a.Physical == true).ToList() : all.Where(a => a.Mac.Length > 0 || a.IsConnected).ToList();

    /// <summary>How many of the shown adapters are connected (the "N of M adapters connected" count).</summary>
    public static int ConnectedCount(IReadOnlyList<NetworkAdapter> all) => Shown(all).Count(a => a.IsConnected);

    private static string N(long? v) => v?.ToString("N0", CultureInfo.InvariantCulture) ?? "Not reported";

    public static AreaReport Build(IReadOnlyList<NetworkAdapter> all)
    {
        // Prefer real network cards; hide virtual/loopback adapters when Windows tells us which are physical.
        var list = Shown(all);
        // Every PC should have a network adapter. None at all is a warning, not Skipped and not hidden.
        if (list.Count == 0) return AreaReport.MissingHardware("No network adapters were found.");
        list = list.OrderByDescending(a => a.IsConnected).ThenBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase).ToList();

        var cards = list.Select((a, i) =>
        {
            var meta = !a.HasCounters ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Network.NoErrorCountersMeta")
                : a.Errors == 0 && a.Drops == 0 ? "No errors"
                : string.Join(" · ", new[] { a.Errors > 0 ? AreaModuleBase.Plural((int)Math.Min(a.Errors, int.MaxValue), "error") : null,
                                             a.Drops > 0 ? $"{a.Drops:N0} dropped" : null }.Where(x => x is not null));
            var head = a.FriendlyConnection + (a.IsConnected && NetworkAdapter.FormatSpeed(a.SpeedBps) is { Length: > 0 } s ? $" · {s}" : "");
            var rows = new List<AreaRow>();
            void Add(string l, string v, AreaLevel lv = AreaLevel.Neutral) { if (v.Length > 0) rows.Add(new(lv, [l, v])); }
            // Only a connected adapter has a speed: Windows keeps a nominal one for an unplugged adapter (3 Mbps for Bluetooth).
            Add("Status", a.FriendlyConnection, a.IsConnected ? AreaLevel.Ok : AreaLevel.Neutral);
            Add("Adapter", a.Description);
            Add("Manufacturer", a.Manufacturer);
            if (a.IsConnected)
            {
                Add("Speed", NetworkAdapter.FormatSpeed(a.SpeedBps));
            }
            Add("Hardware address", a.Mac);
            if (a.HasCounters)
            {
                Add("Packets received", N(a.PacketsIn)); Add("Packets sent", N(a.PacketsOut));
                Add("Receive errors", N(a.ErrorsIn), a.ErrorsIn is > 0 ? a.Level : AreaLevel.Neutral);
                Add("Send errors", N(a.ErrorsOut), a.ErrorsOut is > 0 ? a.Level : AreaLevel.Neutral);
                Add("Incoming packets dropped", N(a.DropsIn)); Add("Outgoing packets dropped", N(a.DropsOut));
            }
            return new AreaCard($"nic{i}", a.Name.Length > 0 ? a.Name : $"Adapter {i + 1}", a.Level, head, meta, ["Detail", "Value"], rows,
                Note: global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.Network.CountersNote"));
        }).ToList();

        var connected = list.Count(a => a.IsConnected);
        var errored = list.Count(a => a.Level == AreaLevel.Warning);
        var summary = (connected == 0 ? "Not connected to a network" : list.Count == 1 ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.AdaptersConnectedOne", connected) : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.AdaptersConnectedMany", connected, list.Count))
            + (errored > 0 ? $" · {errored} with errors"
               : list.Any(a => a.Errors > 0) ? " · errors within normal range"
               : list.Any(a => a.HasCounters) ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Summary.NetworkNoErrors") : "");
        var status = errored > 0 || connected == 0 ? DiagnosticStatus.Warning : DiagnosticStatus.Ok;
        var metrics = new List<KeyMetric> { new("net.connected", "Adapters connected", connected, "", MetricTrend.HigherIsBetter) };
        foreach (var a in list)
        {
            // A damaged counter (negative) is not a trend point. The card still shows the reading.
            if ((a.ErrorsIn ?? 0) < 0 || (a.ErrorsOut ?? 0) < 0) continue;
            var raw = a.Mac.Length > 0 ? a.Mac : a.Name;
            if (raw.Length == 0) continue;
            var id = list.Count == 1 ? "net.errors" : "net." + InstanceKeys.From(raw) + ".errors";
            var label = list.Count == 1 ? "Adapter errors" : (a.Name.Length > 0 ? a.Name : "Adapter") + " errors";
            metrics.Add(new(id, label, a.Errors, "", MetricTrend.LowerIsBetter));
        }
        return new(cards, summary, status) { KeyMetrics = metrics };
    }
}
