using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Audio;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>Every speaker and microphone. Starting it only lists the devices; each one plays or records when the person presses its button.</summary>
public sealed class AudioDevicesInteractiveTest(InteractiveTestContext page) : InteractiveTest(page)
{
    private readonly object _watchLock = new();
    private IAudioDevicesTestModule? _attached;
    private IDisposable? _watcher;
    private CancellationTokenSource? _debounceCts;
    private bool _pendingRefresh;
    private bool _refreshing;
    private long _lastMeterTick;

    /// <summary>Coalesces burst WASAPI notifications (e.g. USB/Bluetooth headset speaker + mic + default change).</summary>
    internal TimeSpan WatchDebounce { get; set; } = TimeSpan.FromMilliseconds(350);

    public override string Id => "audiodevices";
    public override string Slug => ModuleSlugs.AudioDevices;
    public override string Icon => "sound";
    public override Type Pane => typeof(AudioDevicesPane);

    public AudioDevicesReport? Report => Result.Payload as AudioDevicesReport;
    public IAudioDevicesTestModule? Module => Page.Module<IAudioDevicesTestModule>(Slug);
    /// <summary>The device playing or recording now.</summary>
    public string? BusyId => Module?.BusyId;

    public override InteractiveTestStatus Status
    {
        get
        {
            var status = FromResult(L("Interactive.AudioDevices.SummaryDefault"));
            if (Running) return status with { Chip = "run" };
            // Devices left to test, or a played speaker waiting for the person's answer: not a warning yet.
            var answer = Report?.Devices.Any(d => d.WaitingForAnswer) == true;
            var inProgress = Result.Status == DiagnosticStatus.Warning && !Page.PersonResults.ContainsKey(Slug) && (answer || Report is { Untested: > 0 });
            return !inProgress ? answer ? status with { Label = L("Interactive.Status.WaitingForAnswer") } : status
                : answer ? Waiting(status.Summary)
                : status with { Chip = "run", Dot = "running", Label = L("Interactive.Status.InProgress") };
        }
    }

    public override bool WaitsForPerson => EndedWithoutVerdict;
    public override bool AwaitsAnswer => !Page.PersonResults.ContainsKey(Slug) && Report is { Untested: > 0 };

    public override void Attach()
    {
        _attached = Module;
        if (_attached is not null) _attached.LevelChanged += OnLevel;
    }

    /// <summary>Redraws the meter while a microphone records, at most 10 times a second.</summary>
    private void OnLevel()
    {
        var now = Environment.TickCount64;
        if (now - Interlocked.Read(ref _lastMeterTick) < 100 && _attached?.BusyId is not null) return;
        Interlocked.Exchange(ref _lastMeterTick, now);
        _ = Page.RenderAsync();
    }

    /// <summary>Lists the devices when the test opens, if they aren't yet, and watches for hot-plugged devices.</summary>
    public override async Task OpenedAsync()
    {
        try
        {
            if (Page.Closed) return;
            if (Module is { } m)
            {
                Hydrate(m);
                StartWatching(m);
            }
            // A result restored from an earlier app session can name devices that are gone by now: read them again once (devices still there
            // keep their results). Not on an empty list, which would replace the person's own Pass or Fail on a PC with no sound devices.
            if (Result.Status == DiagnosticStatus.NotRun || Store.IsRestored(Slug)) await RunAsync();
        }
        catch (Exception) { }
    }

    /// <summary>A module that has read nothing yet takes the saved report's devices.</summary>
    private void Hydrate(IAudioDevicesTestModule m)
    {
        if (m.Report.Devices.Count == 0 && Report is { Devices.Count: > 0 } saved) m.Restore(saved);
    }

    public override Task RunInBatchAsync(CancellationToken ct)
    {
        if (Module is { } m) StartWatching(m);
        return RunAsync();
    }

    private void StartWatching(IAudioDevicesTestModule module)
    {
        lock (_watchLock)
        {
            if (_watcher is not null || Page.Closed) return;
            _watcher = module.WatchDevices(OnDevicesChanged);
        }
    }

    /// <summary>Stops watching for live device changes (called when the pane closes or the page disposes).</summary>
    internal void StopWatching()
    {
        IDisposable? watcher;
        CancellationTokenSource? debounce;
        lock (_watchLock)
        {
            watcher = _watcher;
            _watcher = null;
            debounce = _debounceCts;
            _debounceCts = null;
            _pendingRefresh = false;
        }
        try { debounce?.Cancel(); } catch { }
        try { debounce?.Dispose(); } catch { }
        try { watcher?.Dispose(); } catch { }
    }

    private void OnDevicesChanged()
    {
        CancellationToken ct;
        lock (_watchLock)
        {
            if (_watcher is null || Page.Closed) return;
            _debounceCts?.Cancel();
            _debounceCts?.Dispose();
            _debounceCts = new CancellationTokenSource();
            ct = _debounceCts.Token;
        }
        _ = DebouncedRefreshAsync(ct);
    }

    private async Task DebouncedRefreshAsync(CancellationToken ct)
    {
        try
        {
            if (WatchDebounce > TimeSpan.Zero)
                await Task.Delay(WatchDebounce, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { return; }

        if (ct.IsCancellationRequested || Page.Closed) return;
        try
        {
            await Page.InvokeAsync(() => RefreshFromWatchAsync(ct));
        }
        catch (ObjectDisposedException) { }
        catch (OperationCanceledException) { }
    }

    private async Task RefreshFromWatchAsync(CancellationToken ct)
    {
        if (ct.IsCancellationRequested || Page.Closed || Page.Open != this || Page.PersonResults.ContainsKey(Slug)) return;

        bool defer;
        lock (_watchLock)
        {
            defer = _refreshing || BusyId is not null || Running || Diagnostics.IsStressSuiteRunning;
            if (defer) _pendingRefresh = true;
            else { _refreshing = true; _pendingRefresh = false; }
        }
        if (defer) return;

        var again = false;
        try
        {
            if (Module is { } m)
            {
                Hydrate(m);
                await m.RefreshDevicesAsync(ct);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception) { }
        finally
        {
            lock (_watchLock)
            {
                _refreshing = false;
                if (_pendingRefresh && _watcher is not null && !Page.Closed)
                {
                    _pendingRefresh = false;
                    again = true;
                }
            }
        }

        if (again && !Page.Closed && Page.Open == this) OnDevicesChanged();
    }

    private void FlushPendingRefresh()
    {
        bool flush;
        lock (_watchLock)
        {
            flush = _pendingRefresh && _watcher is not null && !Page.Closed;
            if (flush) _pendingRefresh = false;
        }
        if (flush && Page.Open == this) OnDevicesChanged();
    }

    /// <summary>Check again: the answers and the note are cleared and the devices read again.</summary>
    public Task CheckAgainAsync() => AtThePcAsync(() =>
    {
        ClearForNewRun();
        Module?.Reset();
        return RunAsync();
    });

    public Task PlayAsync(string id) => StepAsync(m => m.PlayAsync(id));
    public Task RecordAsync(string id) => StepAsync(m => m.RecordAsync(id));
    public Task PlayBackAsync(string id) => StepAsync(m => m.PlayBackAsync(id));

    /// <summary>
    /// Runs one device step; control stays at the PC until every device is tested. A cancelled step stores the report as it stands
    /// (cancelling doesn't change a device's result).
    /// </summary>
    private async Task StepAsync(Func<IAudioDevicesTestModule, Task<DiagnosticResult>> step)
    {
        if (Page.Closed || StartDisabled || Module is not { BusyId: null } m) return;
        await AtThePcAsync(async () =>
        {
            Hydrate(m);
            Page.PersonResults.Remove(Slug);
            var r = await step(m);
            if (r.Cancelled) Store.Set(AudioDevicesTest.ToResult(m.Report));
        });
        await Page.RenderAsync();
        FlushPendingRefresh();
    }

    public void Answer(string id, SoundCheckAnswer answer)
    {
        Page.PersonResults.Remove(Slug);
        if (Module is { } m)
        {
            Hydrate(m);
            m.Answer(id, answer);
        }
        _ = Page.InvokeAsync(ReturnControlIfDoneAsync);
    }

    public override void Cancel() => Module?.Cancel();

    public override void Dispose()
    {
        StopWatching();
        if (_attached is not null) _attached.LevelChanged -= OnLevel;
        _attached = null;
        Cancel();
    }
}
