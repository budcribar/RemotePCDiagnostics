using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Simulation;

namespace RemotePCDiagnostics.Core.Metrics;

/// <summary>Result of a small ICMP ping burst (e.g., 3–4 pings).</summary>
public sealed record PingBurstResult(int Sent, int Received, double? MedianMs)
{
    public double LossPercent => Sent <= 0 ? 100.0 : Math.Round(100.0 * (Sent - Received) / Sent, 1);
}

/// <summary>The default gateway the pings go through, and whether it is reached over a cable instead of Wi-Fi.</summary>
public sealed record DefaultGateway(string Address, bool Wired);

/// <summary>
/// Scheduled network &amp; Wi-Fi metrics probe for the Agent: measures router (default gateway) vs internet ping latency &amp; loss
/// over time, plus active Wi-Fi signal (dBm) and link speed (Mbps) without scanning nearby BSSIDs.
/// Automatically skips the internet ping burst on metered connections so metered data cost is zero.
/// Never stores or emits raw SSIDs.
/// </summary>
public sealed class NetworkMetricsProbe
{
    public const string DefaultInternetTarget = "1.1.1.1";
    public const int DefaultPingCount = 4;
    public static readonly TimeSpan DefaultPingTimeout = TimeSpan.FromSeconds(2);

    // Exact metric keys shared with RemoteWebViewAdmin (#399)
    public const string GatewayPingMsId = "gateway_ping_ms";
    public const string GatewayLossPctId = "gateway_loss_pct";
    public const string InternetPingMsId = "internet_ping_ms";
    public const string InternetLossPctId = "internet_loss_pct";
    public const string WifiSignalDbmId = "wifi_signal_dbm";
    public const string WifiLinkMbpsId = "wifi_link_mbps";

    private readonly string _internetTarget;
    private readonly int _pingCount;
    private readonly TimeSpan _pingTimeout;
    private readonly Func<DefaultGateway?> _getGateway;
    private readonly Func<bool> _isMetered;
    private readonly Func<IPAddress, int, TimeSpan, CancellationToken, Task<PingBurstResult?>> _pingBurst;
    private readonly Func<WifiCurrentConnection?> _readWifi;

    public NetworkMetricsProbe(
        string internetTarget = DefaultInternetTarget,
        int pingCount = DefaultPingCount,
        TimeSpan? pingTimeout = null,
        Func<DefaultGateway?>? getGateway = null,
        Func<bool>? isMetered = null,
        Func<IPAddress, int, TimeSpan, CancellationToken, Task<PingBurstResult?>>? pingBurst = null,
        Func<WifiCurrentConnection?>? readWifi = null)
    {
        _internetTarget = string.IsNullOrWhiteSpace(internetTarget) ? DefaultInternetTarget : internetTarget.Trim();
        _pingCount = Math.Clamp(pingCount, 1, 10);
        _pingTimeout = pingTimeout ?? DefaultPingTimeout;
        _getGateway = getGateway ?? ReadDefaultGateway;
        _isMetered = isMetered ?? MeteredNetworkDetector.IsMeteredConnection;
        _pingBurst = pingBurst ?? SendPingBurstAsync;
        _readWifi = readWifi ?? ReadCurrentWifiConnection;
    }

    public async Task<IReadOnlyList<DiagnosticResult>> MeasureAsync(CancellationToken ct)
    {
        var metrics = new List<KeyMetric>();
        var summaryParts = new List<string>();
        var warn = false;

        DefaultGateway? gateway = null;
        try { gateway = _getGateway(); } catch { }

        // 1. Active Wi-Fi connection (RSSI dBm + TxRate Mbps) via WlanQueryInterface — gracefully omitted if not on Wi-Fi or API fails.
        WifiCurrentConnection? wifi = null;
        try { wifi = _readWifi(); } catch { }
        if (wifi is { Connected: true })
        {
            if (wifi.SignalDbm is { } dbm)
            {
                metrics.Add(new KeyMetric(WifiSignalDbmId, "Wi-Fi signal", dbm, "dBm", MetricTrend.HigherIsBetter));
                summaryParts.Add($"Wi-Fi {dbm.ToString(CultureInfo.InvariantCulture)} dBm");
                if (dbm < WifiRadio.WeakRssiDbm) warn = true;
            }
            if (wifi.LinkSpeedMbps is { } mbps and > 0)
            {
                var rounded = Math.Round(mbps, 1);
                metrics.Add(new KeyMetric(WifiLinkMbpsId, "Wi-Fi link speed", rounded, "Mbps", MetricTrend.HigherIsBetter));
                summaryParts.Add($"{rounded.ToString("0.#", CultureInfo.InvariantCulture)} Mbps");
            }
        }

        // 2. Default gateway ping burst (router latency & loss)
        KeyMetric? unansweredRouter = null;
        var routerPart = summaryParts.Count;
        if (IPAddress.TryParse(gateway?.Address?.Trim(), out var gwIp))
        {
            var gwBurst = await SafePingAsync(gwIp, ct).ConfigureAwait(false);
            if (gwBurst is { Sent: > 0 })
            {
                var loss = gwBurst.LossPercent;
                var routerLoss = new KeyMetric(GatewayLossPctId, "Router packet loss", loss, "%", MetricTrend.LowerIsBetter);
                metrics.Add(routerLoss);
                if (gwBurst.MedianMs is { } ms)
                {
                    var roundedMs = Math.Round(ms, 1);
                    metrics.Add(new KeyMetric(GatewayPingMsId, "Router latency", roundedMs, "ms", MetricTrend.LowerIsBetter));
                    summaryParts.Add($"Router {roundedMs.ToString("0.#", CultureInfo.InvariantCulture)} ms");
                }
                else
                {
                    unansweredRouter = routerLoss; // the internet ping below tells an unreachable router from one that ignores pings
                }
                if (loss >= 50 && unansweredRouter is null) warn = true;
            }
        }

        // 3. Internet ping burst — automatically skipped on metered connections to keep metered data cost zero.
        var metered = false;
        try { metered = _isMetered(); } catch { }
        if (!metered && IPAddress.TryParse(_internetTarget, out var inetIp))
        {
            var inetBurst = await SafePingAsync(inetIp, ct).ConfigureAwait(false);
            if (inetBurst is { Sent: > 0 })
            {
                var loss = inetBurst.LossPercent;
                metrics.Add(new KeyMetric(InternetLossPctId, "Internet packet loss", loss, "%", MetricTrend.LowerIsBetter));
                if (inetBurst.MedianMs is { } ms)
                {
                    var roundedMs = Math.Round(ms, 1);
                    metrics.Add(new KeyMetric(InternetPingMsId, "Internet latency", roundedMs, "ms", MetricTrend.LowerIsBetter));
                    summaryParts.Add($"Internet {roundedMs.ToString("0.#", CultureInfo.InvariantCulture)} ms");
                }
                else
                {
                    summaryParts.Add($"Internet {loss.ToString("0.#", CultureInfo.InvariantCulture)}% loss");
                }
                if (loss >= 50) warn = true;
            }
        }

        if (unansweredRouter is not null)
        {
            if (metrics.Any(m => m.Id == InternetPingMsId))
                metrics.Remove(unansweredRouter); // the internet answered through it (Hyper-V's virtual router never answers), so nothing is lost
            else
            {
                warn = true;
                summaryParts.Insert(routerPart, "Router 100% loss");
            }
        }

        if (metrics.Count == 0) return [];

        var status = warn ? DiagnosticStatus.Warning : DiagnosticStatus.Ok;
        var summary = string.Join(" · ", summaryParts);
        var report = new AreaReport([], summary, status) { KeyMetrics = metrics };
        var result = new DiagnosticResult(ModuleSlugs.Network, status, summary, DateTimeOffset.Now, report);
        // The network's scrubbed hash names the run, so Admin can compare PCs on the same Wi-Fi. A run whose pings went over a cable
        // says nothing about the Wi-Fi's router, so it doesn't carry the hash.
        return [wifi is { Connected: true, NetworkHash: { Length: > 0 } hash } && gateway is not { Wired: true }
            ? result with { InstanceKey = hash, InstanceLabel = "Wi-Fi network" }
            : result];
    }

    private async Task<PingBurstResult?> SafePingAsync(IPAddress target, CancellationToken ct)
    {
        try { return await _pingBurst(target, _pingCount, _pingTimeout, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return null; }
    }

    /// <summary>Queries the active Wi-Fi connection (signal dBm, link speed, scrubbed hashes) without scanning nearby BSSIDs.</summary>
    public static WifiCurrentConnection? ReadCurrentWifiConnection() =>
        OperatingSystem.IsWindows() ? WlanApi.ReadCurrentConnection()
        : OperatingSystem.IsLinux() ? LinuxWifiConnectionReader.ReadCurrentConnection()
        : null;

    /// <summary>Finds the active IPv4 default gateway: a cable's first, as Windows prefers it, then Wi-Fi's, then any other adapter's.</summary>
    public static DefaultGateway? ReadDefaultGateway()
    {
        try
        {
            string? wifi = null, fallback = null;
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                var props = nic.GetIPProperties();
                var gw = props.GatewayAddresses
                    .Select(g => g.Address)
                    .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any));
                if (gw is null) continue;
                // On Linux, .NET reports ARPHRD_ETHER (Ethernet) for both wired NICs and Wi-Fi (wlp*/wlan*).
                // Check sysfs wireless markers before treating the interface as wired.
                var isLinuxWifi = OperatingSystem.IsLinux() && LinuxWifiConnectionReader.IsLinuxWirelessInterface(nic.Name);
                if (!isLinuxWifi && nic.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet)
                    return new DefaultGateway(gw.ToString(), Wired: true);
                if (isLinuxWifi || nic.NetworkInterfaceType is NetworkInterfaceType.Wireless80211) wifi ??= gw.ToString();
                else fallback ??= gw.ToString();
            }
            return (wifi ?? fallback) is { } address ? new DefaultGateway(address, Wired: false) : null;
        }
        catch { return null; }
    }

    /// <summary>Sends <paramref name="count"/> sequential ICMP echo requests and returns median RTT (ms) and reply counts.</summary>
    public static async Task<PingBurstResult?> SendPingBurstAsync(IPAddress target, int count, TimeSpan timeout, CancellationToken ct)
    {
        var rtts = new List<double>(count);
        var sent = 0;
        try
        {
            using var ping = new Ping();
            for (var i = 0; i < count; i++)
            {
                ct.ThrowIfCancellationRequested();
                sent++;
                var reply = await ping.SendPingAsync(target, timeout, cancellationToken: ct).ConfigureAwait(false);
                if (reply.Status == IPStatus.Success)
                    rtts.Add(reply.RoundtripTime);
            }
        }
        catch (PingException) when (sent == 0) { return null; }
        catch (SocketException) when (sent == 0) { return null; }
        catch (PlatformNotSupportedException) { return null; }

        if (sent == 0) return null;
        double? median = null;
        if (rtts.Count > 0)
        {
            rtts.Sort();
            var mid = rtts.Count / 2;
            median = rtts.Count % 2 == 1 ? rtts[mid] : (rtts[mid - 1] + rtts[mid]) / 2.0;
        }
        return new PingBurstResult(sent, rtts.Count, median);
    }
}

/// <summary>
/// Detects whether the current Windows internet connection is metered (Fixed, Variable, Roaming, or Over/Approaching Data Limit)
/// via COM <c>INetworkCostManager</c> so scheduled internet pings are skipped with zero metered data usage.
/// </summary>
[SimulationAllowed("Read-only Windows NetworkListManager cost query for metered connection detection")]
internal static class MeteredNetworkDetector
{
    private const uint CostFixed = 0x0002;
    private const uint CostVariable = 0x0004;
    private const uint CostOverDataLimit = 0x10000;
    private const uint CostRoaming = 0x40000;
    private const uint CostApproachingDataLimit = 0x80000;
    private const uint MeteredMask = CostFixed | CostVariable | CostOverDataLimit | CostRoaming | CostApproachingDataLimit;

    private static readonly Guid NetworkListManagerClsid = new("DCB00C01-570F-4A9B-8D69-199FDBA5723B");

    [ComImport]
    [Guid("DCB00008-570F-4A9B-8D69-199FDBA5723B")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface INetworkCostManager
    {
        [PreserveSig]
        int GetCost(out uint pCost, IntPtr pDestIPAddr);
    }

    public static bool IsMeteredConnection()
    {
        if (!OperatingSystem.IsWindows()) return false;
        object? manager = null;
        try
        {
            var type = Type.GetTypeFromCLSID(NetworkListManagerClsid);
            if (type is null) return false;
            manager = Activator.CreateInstance(type);
            if (manager is INetworkCostManager costManager && costManager.GetCost(out var cost, IntPtr.Zero) == 0)
                return (cost & MeteredMask) != 0;
            return false;
        }
        catch { return false; }
        finally
        {
            if (manager is not null && OperatingSystem.IsWindows())
            {
                try { Marshal.ReleaseComObject(manager); } catch { }
            }
        }
    }
}
