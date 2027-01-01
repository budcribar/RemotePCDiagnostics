namespace RemotePCDiagnostics.Core.Input;

/// <summary>
/// Decides whether an input the page saw (a key press, click, scroll or touch in the browser) counts toward an interactive test: it counts
/// only when Windows saw matching input from this PC's own hardware just before. A remote technician's browser input never reaches Windows,
/// and injected input (Remote Desktop, remote control tools, SendInput) is marked as such, so neither can pass a test.
/// </summary>
/// <remarks>
/// When the monitor can't verify input (not Windows, a Remote Desktop session, registration failed) input counts only while no remote session
/// is active, and the result says it was not verified.
/// </remarks>
public sealed class PhysicalInputGate : IDisposable
{
    /// <summary>How far back a hardware report may be and still back up a page event.</summary>
    public static readonly TimeSpan Window = TimeSpan.FromMilliseconds(2000);
    private static readonly TimeSpan TouchpadPressWindow = TimeSpan.FromMilliseconds(750);
    private static readonly TimeSpan Keep = TimeSpan.FromSeconds(4);

    private readonly IPhysicalInputMonitor? _monitor;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _grace;
    private readonly object _gate = new();
    private readonly LinkedList<PhysicalInputEvent> _recent = new();
    private readonly List<Waiter> _waiters = [];
    private IDisposable? _lease;
    private int _ignored;
    private int _injected;
    private DateTimeOffset? _lastTouchpadPress;
    private string? _otherDevice;
    private int _otherEvents;
    private int _deviceEvents;

    private sealed class Waiter(PhysicalInputKind kind, PointerButton? button, int minContacts)
    {
        public PhysicalInputKind Kind { get; } = kind;
        public PointerButton? Button { get; } = button;
        public int MinContacts { get; } = minContacts;
        public TaskCompletionSource<bool> Ready { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    /// <param name="grace">How long to wait for the hardware report when the page event got here first.</param>
    public PhysicalInputGate(IPhysicalInputMonitor? monitor, TimeProvider? clock = null, TimeSpan? grace = null)
    {
        _monitor = monitor;
        _clock = clock ?? TimeProvider.System;
        _grace = grace ?? TimeSpan.FromMilliseconds(200);
    }

    /// <summary>Input is checked against Windows' hardware input.</summary>
    public bool Verified => _monitor is { UnavailableReason: null };

    public string? UnverifiedReason => _monitor is null ? Localization.CoreText.L("Core.Input.CantCheckHere") : _monitor.UnavailableReason;

    /// <summary>A remote session is connected. Without verification, input then never counts.</summary>
    public bool RemoteSessionActive { get; set; }

    /// <summary>Only this pointing device's input counts (null: any device). Keys are never filtered.</summary>
    public string? DeviceId { get; set; }

    /// <summary>Page events that did not count: no matching hardware input behind them.</summary>
    public int Ignored { get { lock (_gate) return _ignored; } }

    /// <summary>Injected (non-hardware) input reports Windows delivered while listening, moves left out.</summary>
    public int InjectedSeen { get { lock (_gate) return _injected; } }

    /// <summary>Hardware input reports (not injected, from the selected device) as they arrive, on the monitor's thread.</summary>
    public event Action<PhysicalInputEvent>? Physical;

    public void Start()
    {
        if (_monitor is null || _lease is not null) return;
        _monitor.Input += OnInput;
        _lease = _monitor.Listen();
    }

    public void Stop()
    {
        if (_lease is null) return;
        _monitor!.Input -= OnInput;
        _lease.Dispose();
        _lease = null;
        List<TaskCompletionSource<bool>>? pending = null;
        lock (_gate)
        {
            _recent.Clear();
            _lastTouchpadPress = null;
            if (_waiters.Count > 0)
            {
                pending = _waiters.Select(w => w.Ready).ToList();
                _waiters.Clear();
            }
        }
        if (pending is not null)
        {
            foreach (var tcs in pending) tcs.TrySetResult(false);
        }
    }

    public void ResetCounts()
    {
        lock (_gate) { _ignored = 0; _injected = 0; _otherDevice = null; _otherEvents = 0; _deviceEvents = 0; }
    }

    /// <summary>Hardware reports from the chosen device (moves included) since the counts were reset.</summary>
    public int DeviceEvents { get { lock (_gate) return _deviceEvents; } }

    /// <summary>The last other pointing device Windows saw input from, and how many of its reports were left out.</summary>
    public (string? Id, int Events) OtherDevice { get { lock (_gate) return (_otherDevice, _otherEvents); } }

    public void Dispose() => Stop();

    /// <summary>Feeds one report in (the monitor does this; tests call it directly).</summary>
    public void OnInput(PhysicalInputEvent e)
    {
        var forward = false;
        List<TaskCompletionSource<bool>>? wake = null;
        lock (_gate)
        {
            if (e.Injected)
            {
                if (e.Kind != PhysicalInputKind.Move) _injected++;
                return;
            }
            if (e.Kind != PhysicalInputKind.Key && DeviceId is not null && e.DeviceId != DeviceId)
            {
                if (e.DeviceId is not null) { _otherDevice = e.DeviceId; _otherEvents++; }
                return;
            }
            if (e.Kind != PhysicalInputKind.Key) _deviceEvents++;
            if (e.Kind == PhysicalInputKind.ButtonDown && e.DeviceKind == PointerDeviceKind.Touchpad) _lastTouchpadPress = e.At;
            var consumed = false;
            if (_waiters.Count > 0 && _clock.GetUtcNow() - e.At <= Window)
            {
                for (var i = 0; i < _waiters.Count; i++)
                {
                    var w = _waiters[i];
                    if (!Matches(e, w.Kind, w.Button, w.MinContacts)) continue;
                    _waiters.RemoveAt(i);
                    i--;
                    (wake ??= []).Add(w.Ready);
                    if (e.Kind is PhysicalInputKind.Key or PhysicalInputKind.ButtonDown)
                    {
                        consumed = true;
                        break;
                    }
                }
            }
            if (!consumed)
            {
                _recent.AddLast(e);
                while (_recent.First is { } first && e.At - first.Value.At > Keep) _recent.RemoveFirst();
            }
            forward = e.Kind != PhysicalInputKind.Key;
        }
        if (wake is not null)
        {
            foreach (var tcs in wake) tcs.TrySetResult(true);
        }
        if (forward)
        {
            try { Physical?.Invoke(e); } catch { }
        }
    }

    /// <summary>Whether a page event of this kind counts, waiting briefly for the hardware report when it has not arrived yet.</summary>
    /// <param name="minContacts">For <see cref="PhysicalInputKind.Contacts"/>: at least this many fingers.</param>
    public async Task<bool> AcceptAsync(PhysicalInputKind kind, PointerButton? button = null, int minContacts = 1)
    {
        if (!Verified) return AcceptUnverified();
        Waiter waiter;
        lock (_gate)
        {
            if (TryMatchLocked(kind, button, minContacts, countMiss: _grace <= TimeSpan.Zero)) return true;
            if (_grace <= TimeSpan.Zero) return false;
            waiter = new Waiter(kind, button, minContacts);
            _waiters.Add(waiter);
        }

        try
        {
            return await waiter.Ready.Task.WaitAsync(_grace, _clock).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            lock (_gate)
            {
                _waiters.Remove(waiter);
                if (waiter.Ready.Task.IsCompletedSuccessfully) return waiter.Ready.Task.Result;
                return TryMatchLocked(kind, button, minContacts, countMiss: true);
            }
        }
    }

    /// <summary>The same as <see cref="AcceptAsync"/> without the wait.</summary>
    public bool Accept(PhysicalInputKind kind, PointerButton? button = null, int minContacts = 1) =>
        Verified ? TryMatch(kind, button, minContacts, countMiss: true) : AcceptUnverified();

    /// <summary>Hardware reported a button press of a touchpad in the last <see cref="TouchpadPressWindow"/> (a press, not a tap).</summary>
    public bool RecentTouchpadPress()
    {
        lock (_gate)
            return _lastTouchpadPress is { } at && _clock.GetUtcNow() - at <= TouchpadPressWindow;
    }

    private bool AcceptUnverified()
    {
        if (!RemoteSessionActive) return true;
        lock (_gate) _ignored++;
        return false;
    }

    private bool TryMatch(PhysicalInputKind kind, PointerButton? button, int minContacts, bool countMiss)
    {
        lock (_gate) return TryMatchLocked(kind, button, minContacts, countMiss);
    }

    private bool TryMatchLocked(PhysicalInputKind kind, PointerButton? button, int minContacts, bool countMiss)
    {
        var now = _clock.GetUtcNow();
        for (var node = _recent.Last; node is not null; node = node.Previous)
        {
            var e = node.Value;
            if (now - e.At > Window) break;
            if (!Matches(e, kind, button, minContacts)) continue;
            // One key press or click backs up one page event; contact and movement reports stream, so they are not used up.
            if (e.Kind is PhysicalInputKind.Key or PhysicalInputKind.ButtonDown) _recent.Remove(node);
            return true;
        }
        if (countMiss) _ignored++;
        return false;
    }

    internal static bool Matches(PhysicalInputEvent e, PhysicalInputKind kind, PointerButton? button, int minContacts)
    {
        var digitizer = e.DeviceKind is PointerDeviceKind.Touchpad or PointerDeviceKind.Touchscreen or PointerDeviceKind.Pen;
        return kind switch
        {
            PhysicalInputKind.Key => e.Kind == PhysicalInputKind.Key,
            PhysicalInputKind.Move => e.Kind != PhysicalInputKind.Key,
            // A touchpad reports one physical button; Windows makes it a right click by where or with how many fingers it is pressed.
            PhysicalInputKind.ButtonDown => e.Kind == PhysicalInputKind.ButtonDown && (e.Button == button || e.DeviceKind == PointerDeviceKind.Touchpad)
                || e.Kind == PhysicalInputKind.Contacts && digitizer && e.Value >= (button == PointerButton.Right ? 2 : 1),
            PhysicalInputKind.Wheel or PhysicalInputKind.HWheel => e.Kind == kind || e.Kind == PhysicalInputKind.Contacts && e.Value >= 2,
            PhysicalInputKind.Contacts => e.Kind == PhysicalInputKind.Contacts && e.Value >= minContacts,
            _ => false,
        };
    }
}
