using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.DeviceSensors;
using RemotePCDiagnostics.Core.Localization;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>Tilt, cover the light sensor, presence. Its service runs the test and keeps its state; the pane starts it.</summary>
public sealed class DeviceSensorsInteractiveTest(InteractiveTestContext page) : InteractiveTest(page)
{
    private DeviceSensorTestService? _fallback;
    private bool _hasSensors = true;

    public override string Id => "devicesensors";
    public override string Slug => ModuleSlugs.DeviceSensors;
    public override Type Pane => typeof(DeviceSensorsPane);
    public override bool Visible => _hasSensors;
    public override bool RunsLast => true;

    public DeviceSensorTestService Service => Page.App.SensorTest ?? (_fallback ??= new DeviceSensorTestService());
    public override bool Running => Service.Current.Verdict == SensorTestVerdict.Running;

    public override InteractiveTestStatus Status
    {
        get
        {
            var now = Service.Current;
            var (chip, dot, label) = now.Verdict switch
            {
                SensorTestVerdict.Passed => ("ok", "ok", CheckRows.OkText),
                SensorTestVerdict.Failed => ("err", "critical", CheckRows.ProblemText),
                SensorTestVerdict.Running => ("run", "running", CoreText.L("Status.RunningWord")),
                SensorTestVerdict.Skipped => ("na", "na", CoreText.L("Status.Skipped")),
                SensorTestVerdict.Cancelled => ("na", "na", L("Interactive.Status.Stopped")),
                _ => ("na", "na", L("Interactive.Status.NotTested")),
            };
            return new(chip, dot, label, DeviceSensorTestService.Summary(now), Running);
        }
    }

    public override void Attach()
    {
        Service.Changed += OnChanged;
        if (Service.HasTestableSensors == false) Hide();
        else _ = ProbeAsync();
    }

    public override void Cancel() => Service.Cancel();

    private void Hide()
    {
        _hasSensors = false;
        Page.Hide(this);
    }

    private async Task ProbeAsync()
    {
        try
        {
            var has = await Task.Run(() => Service.ProbeTestableSensorsAsync()).ConfigureAwait(false);
            if (has || Page.Closed) return;
            await Page.InvokeAsync(() =>
            {
                if (Page.Closed) return Task.CompletedTask;
                Hide();
                Page.Redraw();
                return Task.CompletedTask;
            });
        }
        catch { }
    }

    /// <summary>Run selected: the pane starts the test when it opens; waits until it ends (passed, failed, skipped or stopped).</summary>
    public override async Task RunInBatchAsync(CancellationToken ct)
    {
        var ended = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var before = Service.Current.StartedUtc;
        void Check()
        {
            var now = Service.Current;
            if (now.StartedUtc != before && now.Verdict != SensorTestVerdict.Running) ended.TrySetResult();
        }
        using var reg = ct.Register(() => ended.TrySetCanceled(ct));
        Service.Changed += Check;
        try
        {
            Check();
            await Page.RenderAsync();
            Check();
            await ended.Task;
        }
        finally { Service.Changed -= Check; }
    }

    private void OnChanged()
    {
        if (Service.Current.Verdict is not (SensorTestVerdict.NotRun or SensorTestVerdict.Running))
            _ = Page.InvokeAsync(() => Page.Control.ReturnAsync(Id));
        _ = Page.RenderAsync();
    }

    public override void Dispose()
    {
        if ((Page.App.SensorTest ?? _fallback) is not { } service) return;
        service.Changed -= OnChanged;
        if (service.IsRunning) service.Cancel();
        _fallback?.Dispose();
        _fallback = null;
    }
}
