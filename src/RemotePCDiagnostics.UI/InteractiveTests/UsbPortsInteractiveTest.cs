using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Usb;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>Watches the USB tree until the person presses Finish; each device they plug in shows live with its port and speed.</summary>
public sealed class UsbPortsInteractiveTest(InteractiveTestContext page) : InteractiveTest(page)
{
    private IUsbPortCheckModule? _attached;

    public override string Id => "usbports";
    public override string Slug => ModuleSlugs.UsbPortCheck;
    public override string Icon => "usb";
    public override Type Pane => typeof(UsbPortsPane);
    public override bool HasResult => Report is not null;
    public override bool StartDisabled => base.StartDisabled || Module is null;

    public IUsbPortCheckModule? Module => Page.Module<IUsbPortCheckModule>(Slug);
    /// <summary>What was plugged in so far while watching, else the last result's.</summary>
    public UsbPortCheckReport? Report => Running ? Module?.Live : Result.Payload as UsbPortCheckReport;

    /// <summary>"Did every device work?" is on the page.</summary>
    public bool Asking => Result is { Status: DiagnosticStatus.Warning, Payload: UsbPortCheckReport { EveryDeviceWorked: null, Watching: false } };
    public override bool WaitsForPerson => EndedWithoutVerdict && Asking;

    public override InteractiveTestStatus Status =>
        Running ? new("run", "running", L("Interactive.Status.WatchingEllipsis"), Report is { } seen ? UsbPortCheck.Outcome(seen).Message : Result.Message, true)
        : Asking ? Waiting(Result.Message)
        : FromResult(L("Interactive.UsbPorts.SummaryDefault"));

    public override void Attach()
    {
        _attached = Module;
        if (_attached is not null) _attached.Changed += OnChanged;
    }

    private void OnChanged(object? sender, EventArgs e) => _ = Page.RenderAsync();
    public void Finish() => Module?.Finish();
    public override void Cancel() => Module?.Cancel();

    /// <summary>Records the person's answer to "Did every device work?".</summary>
    public void Answer(bool everyDeviceWorked)
    {
        if (UsbPortCheck.Answer(Result, everyDeviceWorked) is not { } updated) return;
        Store.Set(updated);
        Page.PersonResults[Slug] = updated;
        Page.PersonFinished(this);
    }

    public override void Dispose()
    {
        if (_attached is not null) _attached.Changed -= OnChanged;
        _attached = null;
    }
}
