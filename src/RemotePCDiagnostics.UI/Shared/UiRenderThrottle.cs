using System.Diagnostics;

namespace RemotePCDiagnostics.UI.Shared;

/// <summary>
/// Leading + trailing edge render throttle for Blazor components that react to high-frequency background progress events.
/// Renders immediately when quiet (so single changes and tests see zero latency), then coalesces bursts to at most one
/// render per <see cref="_minIntervalTicks"/> while guaranteeing the final state is flushed on the trailing edge.
/// </summary>
internal sealed class UiRenderThrottle : IDisposable
{
    private readonly Func<Action, Task> _invokeAsync;
    private readonly Action _render;
    private readonly long _minIntervalTicks;
    private readonly object _gate = new();
    private Timer? _timer;
    private long _lastDispatchTicks;
    private bool _queued;
    private bool _timerScheduled;
    private bool _disposed;

    public UiRenderThrottle(Func<Action, Task> invokeAsync, Action render, TimeSpan minInterval)
    {
        _invokeAsync = invokeAsync;
        _render = render;
        _minIntervalTicks = (long)(minInterval.TotalSeconds * Stopwatch.Frequency);
    }

    public void Trigger()
    {
        bool dispatchNow;
        int delayMs = 0;

        lock (_gate)
        {
            if (_disposed || _queued) return;

            var now = Stopwatch.GetTimestamp();
            var elapsed = _lastDispatchTicks == 0 ? _minIntervalTicks : now - _lastDispatchTicks;
            if (elapsed >= _minIntervalTicks)
            {
                _queued = true;
                _lastDispatchTicks = now;
                dispatchNow = true;
            }
            else
            {
                dispatchNow = false;
                if (!_timerScheduled)
                {
                    _timerScheduled = true;
                    var remainingTicks = _minIntervalTicks - elapsed;
                    delayMs = Math.Max(15, (int)Math.Ceiling(remainingTicks * 1000.0 / Stopwatch.Frequency));
                    _timer ??= new Timer(OnTimer, null, Timeout.Infinite, Timeout.Infinite);
                    try { _timer.Change(delayMs, Timeout.Infinite); }
                    catch (ObjectDisposedException) { _timerScheduled = false; }
                }
            }
        }

        if (dispatchNow)
            Dispatch();
    }

    private void OnTimer(object? _)
    {
        lock (_gate)
        {
            _timerScheduled = false;
            if (_disposed || _queued) return;
            _queued = true;
            _lastDispatchTicks = Stopwatch.GetTimestamp();
        }
        Dispatch();
    }

    private void Dispatch()
    {
        try
        {
            _ = _invokeAsync(() =>
            {
                lock (_gate)
                {
                    _queued = false;
                    if (_disposed) return;
                }
                _render();
            });
        }
        catch
        {
            lock (_gate) _queued = false;
        }
    }

    public void Dispose()
    {
        Timer? timer;
        lock (_gate)
        {
            _disposed = true;
            timer = _timer;
            _timer = null;
            _timerScheduled = false;
        }
        timer?.Dispose();
    }
}
