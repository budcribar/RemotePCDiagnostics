using Microsoft.JSInterop;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>
/// Who has control of the session on the Interactive tests page. The hands-on tests count only input from this PC's own hardware, and only the
/// page in control reaches the app. So when the technician (in control) presses Start, control moves to the window at the PC for the test, and
/// comes back to them when it ends.
/// </summary>
public sealed class ControlHandOff(IJSRuntime js, Func<Task> render)
{
    /// <summary>What a hand-off for Run selected is called; one for a single test carries the test's id.</summary>
    public const string RunSelected = "run-selected";

    /// <summary>The technician's connection while control is with the PC for a test they started (null: no hand-off).</summary>
    private string? _technician;
    /// <summary>What gives control back when it ends: a test's id, or <see cref="RunSelected"/>.</summary>
    private string? _owner;
    /// <summary>The PC's window was seen in control after the hand-off (so a later "technician has control" means it came back).</summary>
    private bool _confirmed;

    /// <summary>This page is in the technician's browser and has control.</summary>
    public bool IsRemoteDisplay { get; private set; }
    public bool HasRemoteSession { get; private set; }
    public bool TechnicianHasControl { get; private set; }

    /// <summary>Control is at the PC for a test the technician started.</summary>
    public bool AtThePc => _technician is not null && !IsRemoteDisplay;

    /// <summary>The tooltip of every Start button on the technician's page while they have control.</summary>
    public string? StartTitle => IsRemoteDisplay ? L("Interactive.Remote.HandOffTitle") : null;

    /// <summary>The session says who has control now.</summary>
    public void Update(bool isRemoteDisplay, bool hasRemoteSession, bool technicianHasControl)
    {
        IsRemoteDisplay = isRemoteDisplay;
        HasRemoteSession = hasRemoteSession;
        TechnicianHasControl = technicianHasControl;
        // A hand-off ends once the technician has control again: they took it back, or the PC's window gave it back (nobody there).
        if (_technician is null) return;
        if (!technicianHasControl) _confirmed = true;
        else if (_confirmed) End();
    }

    /// <summary>
    /// Moves control to the person at the PC for <paramref name="owner"/>. True when the test can start: no hand-off was needed, or control is
    /// on its way to the PC. Nested starts (Run selected) keep the first hand-off.
    /// </summary>
    public async Task<bool> ToPersonAsync(string owner)
    {
        if (!IsRemoteDisplay) return true;
        string? technician;
        try { technician = await js.InvokeAsync<string?>("rpdSession.handControlToLocal"); }
        catch { return false; }
        // A late update can still say the technician has control while it is on its way to the PC. Nobody to hand over from then means it arrived.
        if (string.IsNullOrEmpty(technician) && _technician is null) return false;
        if (!string.IsNullOrEmpty(technician)) _technician = technician;
        if (_owner != RunSelected) _owner = owner; // a test inside Run selected doesn't take the hand-off over: its end must not give control back
        _confirmed = false;
        IsRemoteDisplay = false; // control is moving to this PC's window; the next control update confirms it
        await render();
        return true;
    }

    /// <summary>Gives control back to the technician once <paramref name="owner"/> (the one that took it) ends; null: now, whatever took it.</summary>
    public async Task ReturnAsync(string? owner)
    {
        if (_technician is not { } technician || (owner is not null && owner != _owner)) return;
        End();
        try { await js.InvokeVoidAsync("rpdSession.giveControlTo", technician); } catch { }
        await render();
    }

    /// <summary>The technician's own "give control to the person at the PC" button.</summary>
    public async Task ReleaseAsync()
    {
        try { await js.InvokeVoidAsync("rpdSession.releaseControlToLocal"); } catch { }
    }

    /// <summary>Leaving the page ends any test started with a hand-off: control goes back to the technician.</summary>
    public void PageClosed()
    {
        if (_technician is not { } technician) return;
        End();
        try { _ = js.InvokeVoidAsync("rpdSession.giveControlTo", technician); } catch { }
    }

    private void End()
    {
        _technician = null;
        _owner = null;
        _confirmed = false;
    }
}
