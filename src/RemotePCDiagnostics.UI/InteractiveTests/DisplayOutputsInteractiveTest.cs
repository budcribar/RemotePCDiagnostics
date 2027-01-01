using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Display;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>Watches the display configuration until the person presses Finish; each monitor they plug in shows live with its connector.</summary>
public sealed class DisplayOutputsInteractiveTest(InteractiveTestContext page) : InteractiveTest(page)
{
    private IDisplayOutputCheckModule? _attached;

    public override string Id => "displayoutputs";
    public override string Slug => ModuleSlugs.DisplayOutputCheck;
    public override string Icon => "eye";
    public override Type Pane => typeof(DisplayOutputsPane);
    public override bool HasResult => Report is not null;
    public override bool StartDisabled => base.StartDisabled || Module is null;

    /// <summary>The port the person is typing for "nothing was seen".</summary>
    public string NoSignalPort { get; set; } = "";

    public IDisplayOutputCheckModule? Module => Page.Module<IDisplayOutputCheckModule>(Slug);
    /// <summary>What was plugged in so far while watching, else the last result's.</summary>
    public DisplayOutputCheckReport? Report => Running ? Module?.Live : Result.Payload as DisplayOutputCheckReport;

    private bool Asking => !Running && Report is { Watching: false, Unanswered: > 0 };
    public override bool AwaitsAnswer => Asking && !Result.Cancelled;

    public override InteractiveTestStatus Status =>
        Running ? new("run", "running", L("Interactive.Status.WatchingEllipsis"), Report is { } seen ? DisplayOutputCheck.Outcome(seen).Message : Result.Message, true)
        : Asking ? Waiting(Result.Message)
        : FromResult(L("Interactive.DisplayOutputs.SummaryDefault"));

    public override void Attach()
    {
        _attached = Module;
        if (_attached is not null) _attached.Changed += OnChanged;
    }

    private void OnChanged(object? sender, EventArgs e) => _ = Page.RenderAsync();

    protected override void ClearForNewRun()
    {
        base.ClearForNewRun();
        NoSignalPort = "";
    }

    public void Finish() => Module?.Finish();
    public override void Cancel() => Module?.Cancel();

    /// <summary>Records "Did the picture appear?" for one port: on the live watch while it runs, else on the finished result.</summary>
    public void Answer(string key, bool pictureAppeared)
    {
        if (Running) Module?.Answer(key, pictureAppeared);
        else Save(DisplayOutputCheck.Answer(Result, key, pictureAppeared));
    }

    /// <summary>Records a port where the person plugged a monitor in and nothing was seen at all.</summary>
    public void ReportNoSignal()
    {
        var port = string.IsNullOrWhiteSpace(NoSignalPort) ? L("Interactive.DisplayOutputs.DefaultPortName") : NoSignalPort.Trim();
        NoSignalPort = "";
        if (Running) Module?.ReportNoSignal(port);
        else Save(DisplayOutputCheck.NoSignal(Result, port));
    }

    private void Save(DiagnosticResult? updated)
    {
        if (updated is null) return;
        Store.Set(updated);
        if (updated.Payload is DisplayOutputCheckReport { Unanswered: 0 }) Page.PersonResults[Slug] = updated;
        else Page.PersonResults.Remove(Slug);
        _ = Page.InvokeAsync(ReturnControlIfDoneAsync);
    }

    public override void Dispose()
    {
        if (_attached is not null) _attached.Changed -= OnChanged;
        _attached = null;
    }
}
