using System.Diagnostics;
using System.Globalization;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Live Linux GPU utilization sampler (0 to 100 %) for <see cref="LinuxGpuDeviceFactory"/>:
/// <list type="number">
/// <item>AMD (<c>amdgpu</c>): <c>/sys/class/drm/cardN/device/gpu_busy_percent</c>.</item>
/// <item>Intel (<c>i915</c> / <c>xe</c>) and other DRM drivers: <c>/proc/self/fdinfo/*</c> standard DRM fdinfo counters
/// (<c>drm-engine-*: N ns</c> or <c>drm-cycles-*</c> / <c>drm-total-cycles-*</c>), deduplicated by <c>drm-client-id</c>, taking the busiest engine.</item>
/// <item>NVIDIA proprietary driver: <c>nvidia-smi --query-gpu=utilization.gpu --format=csv,noheader,nounits</c> (latches off if absent).</item>
/// </list>
/// </summary>
public sealed class LinuxGpuLoadSampler : IGpuLoadSampler
{
    private readonly LinuxSystemFiles _files;
    private readonly SystemCommandRunner? _commands;
    private readonly string? _cardName;
    private readonly string? _driverName;
    private readonly uint _vendorId;
    private readonly Func<long> _nowNs;

    private Dictionary<string, FdinfoEngineSample>? _prevEngines;
    private long _prevTimestampNs;
    private bool _nvidiaUnavailable;

    public LinuxGpuLoadSampler(
        LinuxSystemFiles? files = null,
        SystemCommandRunner? commands = null,
        string? cardName = null,
        string? driverName = null,
        uint vendorId = 0,
        Func<long>? nowNs = null)
    {
        _files = files ?? LinuxSystemFiles.Live;
        _commands = commands;
        _cardName = cardName;
        _driverName = driverName;
        _vendorId = vendorId;
        _nowNs = nowNs ?? (() => (long)(Stopwatch.GetTimestamp() * (1_000_000_000.0 / Stopwatch.Frequency)));

        // Prime DRM fdinfo baseline so the first Sample() call (~1 s later) immediately returns a delta %.
        var baseline = ReadFdinfoEngines(_files, _driverName);
        if (baseline.Count > 0)
        {
            _prevEngines = baseline;
            _prevTimestampNs = _nowNs();
        }
    }

    public double? Sample()
    {
        // 1. Direct sysfs busy percent (amdgpu and any other DRM driver exposing gpu_busy_percent).
        if (ReadSysfsBusyPercent(_files, _cardName) is { } sysfsPct)
            return sysfsPct;

        // 2. DRM fdinfo counters from our own open render/card fds (/proc/self/fdinfo/*) — works on Intel i915/xe and AMD without root.
        if (SampleFdinfo() is { } fdinfoPct)
            return fdinfoPct;

        // 3. NVIDIA proprietary driver via nvidia-smi.
        if (_commands is not null && !_nvidiaUnavailable && (_vendorId is 0 or 0x10DE || string.Equals(_driverName, "nvidia", StringComparison.OrdinalIgnoreCase)))
        {
            if (ReadNvidiaSmiUtilization() is { } nvPct)
                return nvPct;
        }

        return null;
    }

    public void Dispose() { }

    internal static double? ReadSysfsBusyPercent(LinuxSystemFiles files, string? preferredCard)
    {
        if (!string.IsNullOrWhiteSpace(preferredCard)
            && files.Long($"/sys/class/drm/{preferredCard}/device/gpu_busy_percent") is >= 0 and <= 100 and var direct)
            return direct;

        foreach (var entry in files.Names("/sys/class/drm"))
        {
            if (!entry.StartsWith("card", StringComparison.Ordinal) || entry.Contains('-')) continue;
            if (files.Long($"/sys/class/drm/{entry}/device/gpu_busy_percent") is >= 0 and <= 100 and var pct)
                return pct;
        }
        return null;
    }

    private double? SampleFdinfo()
    {
        var now = _nowNs();
        var current = ReadFdinfoEngines(_files, _driverName);
        if (current.Count == 0)
            return null;

        var prev = _prevEngines;
        var prevTime = _prevTimestampNs;
        _prevEngines = current;
        _prevTimestampNs = now;

        if (prev is null || prev.Count == 0)
            return null;

        var dtNs = now - prevTime;
        double? busiest = null;

        foreach (var (engineKey, cur) in current)
        {
            if (!prev.TryGetValue(engineKey, out var old))
                continue;

            double? pct = null;
            if (cur.Cycles is { } c1 && old.Cycles is { } c0
                && cur.TotalCycles is { } t1 && old.TotalCycles is { } t0
                && t1 > t0 && c1 >= c0)
            {
                pct = (c1 - c0) * 100.0 / (t1 - t0);
            }
            else if (cur.TimeNs is { } n1 && old.TimeNs is { } n0 && n1 >= n0 && dtNs > 0)
            {
                pct = (n1 - n0) * 100.0 / dtNs;
            }

            if (pct is { } v && double.IsFinite(v))
            {
                var clamped = Math.Clamp(v, 0, 100);
                busiest = busiest is { } b ? Math.Max(b, clamped) : clamped;
            }
        }

        return busiest is { } result ? Math.Round(result, 1) : null;
    }

    internal readonly record struct FdinfoEngineSample(long? TimeNs, long? Cycles, long? TotalCycles);

    internal static Dictionary<string, FdinfoEngineSample> ReadFdinfoEngines(LinuxSystemFiles files, string? preferredDriver)
    {
        var totals = new Dictionary<string, FdinfoEngineSample>(StringComparer.OrdinalIgnoreCase);
        var seenClients = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var fd in files.Names("/proc/self/fdinfo"))
        {
            var lines = files.Lines("/proc/self/fdinfo/" + fd);
            if (lines.Count == 0) continue;

            string? driver = null;
            string? clientId = null;
            Dictionary<string, long>? engineNs = null;
            Dictionary<string, long>? cycles = null;
            Dictionary<string, long>? totalCycles = null;

            foreach (var raw in lines)
            {
                var colon = raw.IndexOf(':');
                if (colon <= 0) continue;
                var key = raw[..colon].Trim();
                var val = raw[(colon + 1)..].Trim();

                if (key.Equals("drm-driver", StringComparison.OrdinalIgnoreCase))
                {
                    driver = val;
                }
                else if (key.Equals("drm-client-id", StringComparison.OrdinalIgnoreCase))
                {
                    clientId = val;
                }
                else if (key.StartsWith("drm-engine-", StringComparison.OrdinalIgnoreCase))
                {
                    var engine = key["drm-engine-".Length..];
                    if (engine.Length > 0 && TryParseFirstLong(val, out var ns))
                        (engineNs ??= new(StringComparer.OrdinalIgnoreCase))[engine] = ns;
                }
                else if (key.StartsWith("drm-cycles-", StringComparison.OrdinalIgnoreCase))
                {
                    var engine = key["drm-cycles-".Length..];
                    if (engine.Length > 0 && TryParseFirstLong(val, out var c))
                        (cycles ??= new(StringComparer.OrdinalIgnoreCase))[engine] = c;
                }
                else if (key.StartsWith("drm-total-cycles-", StringComparison.OrdinalIgnoreCase))
                {
                    var engine = key["drm-total-cycles-".Length..];
                    if (engine.Length > 0 && TryParseFirstLong(val, out var tc))
                        (totalCycles ??= new(StringComparer.OrdinalIgnoreCase))[engine] = tc;
                }
            }

            if (engineNs is null && (cycles is null || totalCycles is null))
                continue;
            if (!string.IsNullOrWhiteSpace(preferredDriver)
                && !string.IsNullOrWhiteSpace(driver)
                && !string.Equals(driver, preferredDriver, StringComparison.OrdinalIgnoreCase))
                continue;

            // Duplicate fds pointing at the same DRM client report identical counters; count each client once.
            if (!string.IsNullOrWhiteSpace(clientId))
            {
                var dedupKey = $"{driver ?? ""}|{clientId}";
                if (!seenClients.Add(dedupKey))
                    continue;
            }

            if (engineNs is not null)
            {
                foreach (var (engine, ns) in engineNs)
                {
                    var k = $"{driver ?? "drm"}:{engine}";
                    totals[k] = totals.TryGetValue(k, out var existing)
                        ? existing with { TimeNs = (existing.TimeNs ?? 0) + ns }
                        : new FdinfoEngineSample(ns, null, null);
                }
            }

            if (cycles is not null && totalCycles is not null)
            {
                foreach (var (engine, c) in cycles)
                {
                    if (!totalCycles.TryGetValue(engine, out var tc)) continue;
                    var k = $"{driver ?? "drm"}:{engine}";
                    totals[k] = totals.TryGetValue(k, out var existing)
                        ? existing with { Cycles = (existing.Cycles ?? 0) + c, TotalCycles = Math.Max(existing.TotalCycles ?? 0, tc) }
                        : new FdinfoEngineSample(null, c, tc);
                }
            }
        }

        return totals;
    }

    private double? ReadNvidiaSmiUtilization()
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            var res = _commands!.RunAsync("nvidia-smi", ["--query-gpu=utilization.gpu", "--format=csv,noheader,nounits"],
                TimeSpan.FromSeconds(2), cts.Token).GetAwaiter().GetResult();
            if (res is not { ExitCode: 0 } || string.IsNullOrWhiteSpace(res.StdOut))
            {
                _nvidiaUnavailable = true;
                return null;
            }
            double? maxPct = null;
            foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var pct) && pct is >= 0 and <= 100)
                    maxPct = maxPct is { } m ? Math.Max(m, pct) : pct;
            }
            return maxPct;
        }
        catch
        {
            _nvidiaUnavailable = true;
            return null;
        }
    }

    private static bool TryParseFirstLong(string text, out long value)
    {
        value = 0;
        var span = text.Trim();
        var len = 0;
        while (len < span.Length && char.IsAsciiDigit(span[len]))
            len++;
        return len > 0 && long.TryParse(span[..len], NumberStyles.None, CultureInfo.InvariantCulture, out value);
    }
}
