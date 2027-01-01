using Microsoft.AspNetCore.Components;
using RemotePCDiagnostics.Core;

namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>
/// The base of a test's pane. It only shows the test and passes the person's clicks on to it: anything that must survive opening another test
/// belongs in the <see cref="InteractiveTest"/>. The page draws it again with every change, and every click in it draws the whole page again,
/// so the list, the banner and the agent copy follow.
/// </summary>
public abstract class InteractiveTestPane<TTest> : ComponentBase, IHandleEvent where TTest : InteractiveTest
{
    [Parameter, EditorRequired] public InteractiveTest Definition { get; set; } = default!;

    protected TTest Test => (TTest)Definition;
    protected InteractiveTestContext Page => Definition.Page;
    protected AppServices App => Page.App;
    protected DiagnosticResult Result => Definition.Result;
    protected bool StressRunning => Page.Diagnostics.IsStressSuiteRunning;
    /// <summary>The tooltip of every button here that starts something: pressing it hands control to the person at the PC.</summary>
    protected string? StartTitle => Page.Control.StartTitle;

    async Task IHandleEvent.HandleEventAsync(EventCallbackWorkItem callback, object? arg)
    {
        var task = callback.InvokeAsync(arg);
        if (!Page.Closed) Page.Redraw();
        if (task.IsCompletedSuccessfully) return;
        try { await task; }
        catch when (task.IsCanceled) { return; }
        if (!Page.Closed) Page.Redraw();
    }
}
