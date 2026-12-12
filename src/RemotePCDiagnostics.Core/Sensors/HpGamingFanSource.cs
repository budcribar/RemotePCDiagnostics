using RemotePCDiagnostics.Core.Cooling;

namespace RemotePCDiagnostics.Core.Sensors;

/// <summary>
/// Fan speeds from HP's BIOS WMI gaming command (<c>hpqBIOSInt128</c>, command 0x20008), the same call OMEN Gaming Hub uses and that
/// Linux's hp-wmi driver reads: query 0x10 is the fan count, 0x11 one fan's speed (bytes 2 and 3, high byte first) and, on Victus S
/// models, 0x2D every fan's speed in hundreds of RPM (one byte per fan). Needs administrator rights, so only the Agent reads it.
/// No model list: the PC has to answer with a believable speed. HPs without the gaming interface answer with an error, and firmware that
/// answers "done" with nothing behind it (zeros) never shows a fan, because a fan is only shown once it read above 0 this session.
/// Never throws.
/// </summary>
public sealed class HpGamingFanSource(IHpBiosCalls bios, ILogger? log = null, Func<DateTimeOffset>? now = null, TimeSpan? pollInterval = null) : IEcFanSource
{
    public const int GamingCommand = HpFanMaxSetting.GamingCommand;
    public const int FanCountQuery = 0x10, FanSpeedQuery = 0x11, VictusSFanSpeedQuery = 0x2D;
    public const string HardwareName = "HP fan control";
    /// <summary>Fastest believable laptop fan.</summary>
    public const double MaxPlausibleRpm = 8000;
    /// <summary>Fans asked for when the count query doesn't answer (Linux reads two).</summary>
    public const int DefaultFans = 2, MaxFans = 4;

    private enum Mode { Unknown, Off, Speed, VictusS }

    private readonly Func<DateTimeOffset> _now = now ?? (() => DateTimeOffset.Now);
    private readonly TimeSpan _interval = pollInterval ?? TimeSpan.FromSeconds(2);
    private readonly object _gate = new();
    private Mode _mode;
    private int _fans;
    private bool[] _seenNonZero = [];
    private double?[] _min = [], _max = [];
    private DateTimeOffset? _lastPoll;
    private IReadOnlyList<SensorReading> _cached = [];
    private bool _stressLogging, _firstLogged;

    public void SetStressLogging(bool on) { lock (_gate) _stressLogging = on; }

    public IReadOnlyList<SensorReading> Read()
    {
        try
        {
            lock (_gate)
            {
                if (_mode == Mode.Unknown) Probe();
                if (_mode == Mode.Off) return [];
                var t = _now();
                if (_lastPoll is { } last && t - last < _interval) return _cached;
                _lastPoll = t;
                _cached = Poll();
                return _cached;
            }
        }
        catch (Exception ex) { log.Warn($"HP fan speed: unexpected error, turned off: {ex.Message}"); lock (_gate) { _mode = Mode.Off; _cached = []; } return []; }
    }

    private void Probe()
    {
        var (countCode, countData) = bios.Call(GamingCommand, FanCountQuery, [0, 0, 0, 0]);
        _fans = countCode == 0 && countData is { Length: > 0 } && countData[0] is >= 1 and <= MaxFans ? countData[0] : DefaultFans;
        var (code, data) = bios.Call(GamingCommand, FanSpeedQuery, [0, 0, 0, 0]);
        if (code == 0 && data is { Length: >= 4 }) _mode = Mode.Speed;
        else
        {
            var (vCode, vData) = bios.Call(GamingCommand, VictusSFanSpeedQuery, [0, 0, 0, 0]);
            _mode = vCode == 0 && vData is { Length: > 0 } ? Mode.VictusS : Mode.Off;
            data = vData;
            code = vCode;
        }
        _seenNonZero = new bool[_fans];
        _min = new double?[_fans];
        _max = new double?[_fans];
        log.Info($"HP fan speed: fan count query 0x10 answered {HpThermalProfileSetting.Describe(countCode)} ({Bytes(countData)}), using {_fans} fan(s); " +
            (_mode == Mode.Off ? $"no fan speed query answered ({HpThermalProfileSetting.Describe(code)}), off on this PC"
                : $"{(_mode == Mode.Speed ? "query 0x11" : "Victus S query 0x2D")} answered ({Bytes(data)})"));
    }

    private List<SensorReading> Poll()
    {
        var list = new List<SensorReading>(_fans);
        byte[]? all = null;
        if (_mode == Mode.VictusS)
        {
            var (code, data) = bios.Call(GamingCommand, VictusSFanSpeedQuery, [0, 0, 0, 0]);
            if (code != 0 || data is null) return [];
            all = data;
        }
        var raw = new List<double?>(_fans);
        for (var i = 0; i < _fans; i++)
        {
            double? rpm = null;
            if (_mode == Mode.Speed)
            {
                var (code, data) = bios.Call(GamingCommand, FanSpeedQuery, [(byte)i, 0, 0, 0]);
                if (code == 0 && data is { Length: >= 4 }) rpm = (data[2] << 8) | data[3];
            }
            else if (all is not null && i < all.Length) rpm = all[i] * 100.0;
            raw.Add(rpm);
            if (Accept(i, rpm) is not { } shown) continue;
            _min[i] = Math.Min(_min[i] ?? shown, shown);
            _max[i] = Math.Max(_max[i] ?? shown, shown);
            list.Add(new(HardwareName, HardwareKind.Controller, $"Fan #{i + 1}", SensorKind.Fan, shown, _min[i], _max[i], "RPM"));
        }
        if (!_firstLogged || _stressLogging)
        {
            _firstLogged = true;
            log.Info($"HP fan speed: raw {string.Join(", ", raw.Select((r, i) => $"fan {i + 1}={(r is { } v ? v.ToString("0", System.Globalization.CultureInfo.InvariantCulture) : "-")}"))}; shown {list.Count}");
        }
        return list;
    }

    /// <summary>The RPM to show, or null to keep the fan hidden: out of range never shows, and 0 only once the fan has read above 0.</summary>
    private double? Accept(int fan, double? rpm)
    {
        if (rpm is not { } v || v < 0 || v > MaxPlausibleRpm) return null;
        if (v > 0) _seenNonZero[fan] = true;
        return _seenNonZero[fan] ? v : null;
    }

    private static string Bytes(byte[]? d) => d is null ? "no data" : string.Join(" ", d.Take(8).Select(b => b.ToString("X2", System.Globalization.CultureInfo.InvariantCulture)));

    public void Dispose() { }
}

/// <summary>The first source that gives fan readings (the Lenovo EC reader, then HP's BIOS): each is silent where it doesn't apply.</summary>
public sealed class FirstFanSource(params IEcFanSource[] sources) : IEcFanSource
{
    public IReadOnlyList<SensorReading> Read()
    {
        foreach (var s in sources)
            if (s.Read() is { Count: > 0 } r) return r;
        return [];
    }

    public void SetStressLogging(bool on) { foreach (var s in sources) s.SetStressLogging(on); }

    public void Dispose() { foreach (var s in sources) try { s.Dispose(); } catch { } }
}
