using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Localization;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.UI.Shared;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>A test's state as its row in the list and its pane's chip show it. Running: the test itself is going on now.</summary>
public readonly record struct InteractiveTestStatus(string Chip, string Dot, string Label, string? Summary, bool Running = false);

/// <summary>
/// One interactive test: what it is called, its state, and how it starts and ends. It lives as long as the page, so notes, device choices and
/// answers survive opening another test; what the test shows is its <see cref="Pane"/>.
/// <para>
/// Every start goes through <see cref="AtThePcAsync"/>, which hands control to the person at the PC and gives it back to the technician once
/// the run has ended and the person has answered. A new test derives from this class, gets a pane, and is added to <see cref="InteractiveTestSet"/>.
/// </para>
/// </summary>
public abstract class InteractiveTest(InteractiveTestContext page) : IDisposable
{
    public InteractiveTestContext Page { get; } = page;
    protected ResultStore Store => Page.Store;
    protected DiagnosticsService Diagnostics => Page.Diagnostics;

    /// <summary>The test's id on the page, in links (interactive?test=webcam), in element ids and in the agent copy.</summary>
    public abstract string Id { get; }
    /// <summary>The module whose result this test is.</summary>
    public abstract string Slug { get; }
    /// <summary>The icon in the pane's header.</summary>
    public virtual string? Icon => null;
    /// <summary>The component that shows the test, an <see cref="InteractiveTestPane{TTest}"/>.</summary>
    public abstract Type Pane { get; }
    public abstract InteractiveTestStatus Status { get; }

    public virtual string Name => TestNames.ForModule(Slug, Diagnostics.Catalog);
    /// <summary>False when this PC lacks the hardware: the test isn't listed.</summary>
    public virtual bool Visible => true;
    /// <summary>Goes on for hours while other tests run: never part of Run selected, and opening another test doesn't end it.</summary>
    public virtual bool RunsInBackground => false;
    /// <summary>Run selected does these after the tests below them in the list.</summary>
    public virtual bool RunsLast => false;

    public DiagnosticResult Result => Store.Get(Slug);
    public virtual bool Running => Result.Status == DiagnosticStatus.Running;
    public virtual bool HasResult => Result.Status != DiagnosticStatus.NotRun;
    /// <summary>The Start button can't be pressed: a stress test runs, or something the test needs isn't there yet.</summary>
    public virtual bool StartDisabled => Diagnostics.IsStressSuiteRunning;
    /// <summary>The person's note.</summary>
    public string Note { get; set; } = "";

    /// <summary>The run is over but the person hasn't said how it went: Run selected stays on this test until they do.</summary>
    public virtual bool WaitsForPerson => false;
    /// <summary>The run is over but its question to the person at the PC isn't answered yet: control stays with them until it is.</summary>
    public virtual bool AwaitsAnswer => WaitsForPerson;
    protected bool EndedWithoutVerdict =>
        Result is { Cancelled: false, Status: not (DiagnosticStatus.NotRun or DiagnosticStatus.Running) } && !Page.PersonResults.ContainsKey(Slug);

    /// <summary>The page opened: follow whatever changes the test's state.</summary>
    public virtual void Attach() { }
    /// <summary>Before the page is drawn: a test that keeps its state in a service of its own takes up the result saved by an earlier app session.</summary>
    public virtual void TakeUpSaved() { }
    /// <summary>The person opened the test's pane.</summary>
    public virtual Task OpenedAsync() => Task.CompletedTask;
    public virtual void Cancel() { }
    /// <summary>The page closed.</summary>
    public virtual void Dispose() { }

    /// <summary>The Start button: the test from the beginning (there is no Reset button), the last answer and note cleared.</summary>
    public async Task StartAsync()
    {
        if (Diagnostics.IsStressSuiteRunning || Page.Closed) return;
        if (await AtThePcAsync(() => { ClearForNewRun(); return RunAsync(); }) && !Page.Closed) await AfterRunAsync();
    }

    /// <summary>Run selected reached this test.</summary>
    public virtual Task RunInBatchAsync(CancellationToken ct) => StartAsync();

    /// <summary>The test itself, control already at the PC.</summary>
    protected virtual Task RunAsync() => Diagnostics.RunAsync(Slug);
    /// <summary>After the run, control already given back (or with the person, who still has to answer).</summary>
    protected virtual Task AfterRunAsync() => Task.CompletedTask;

    protected virtual void ClearForNewRun()
    {
        Note = "";
        Page.PersonResults.Remove(Slug);
    }

    /// <summary>
    /// Hands control to the person at the PC, runs <paramref name="run"/>, and gives control back unless the person still has to answer. False
    /// when control couldn't be handed over, so nothing ran. Every button that starts a part of a test uses this.
    /// </summary>
    protected async Task<bool> AtThePcAsync(Func<Task> run)
    {
        if (!await HandToPersonAsync()) return false;
        try { await run(); }
        finally { await ReturnControlIfDoneAsync(); }
        return true;
    }

    /// <summary>For tests whose pane starts them itself (keyboard, display, pointer, sensors).</summary>
    public Task<bool> HandToPersonAsync() => Page.Control.ToPersonAsync(Id);

    /// <summary>Gives control back to the technician, unless the person still has to answer.</summary>
    protected Task ReturnControlIfDoneAsync() => AwaitsAnswer ? Task.CompletedTask : Page.Control.ReturnAsync(Id);

    /// <summary>The person pressed Pass or Fail. A note on a pass makes it a pass with a warning.</summary>
    public void EnterVerdict(DiagnosticStatus status)
    {
        var note = string.IsNullOrWhiteSpace(Note) ? null : Note.Trim();
        var effective = status == DiagnosticStatus.Ok && note is not null ? DiagnosticStatus.Warning : status;
        var entered = new DiagnosticResult(Slug, effective, note ?? VerdictText(effective), DateTimeOffset.Now, ResultForVerdict.Payload);
        Store.Set(entered);
        Page.PersonResults[Slug] = entered;
        Page.PersonFinished(this);
    }

    protected virtual DiagnosticResult ResultForVerdict => Result;

    protected virtual string VerdictText(DiagnosticStatus status) => status switch
    {
        DiagnosticStatus.Ok => L("Interactive.Audio.OutcomeVerified"),
        DiagnosticStatus.Warning => L("Interactive.Audio.OutcomePassedWithNotes"),
        DiagnosticStatus.Error => L("Interactive.Audio.OutcomeFailed"),
        _ => CoreText.L("Status.NotRun"),
    };

    /// <summary>The usual status: the result's own badge and message, or <paramref name="notRun"/> before the first run.</summary>
    protected InteractiveTestStatus FromResult(string notRun, string? running = null)
    {
        var r = Result;
        var summary = r.Status == DiagnosticStatus.Running && running is not null ? running : r.Status == DiagnosticStatus.NotRun ? notRun : r.Message;
        return new(ResultBadge.ChipFor(r.Status), Dot(r.Status), ResultBadge.TextFor(r.Status), summary, Running);
    }

    /// <summary>The test couldn't run on this PC, which says nothing about the hardware.</summary>
    protected InteractiveTestStatus FromResultUnless(bool couldNotRun, string couldNotRunLabel, string notRun) =>
        couldNotRun ? FromResult(notRun) with { Chip = "na", Dot = "na", Label = couldNotRunLabel } : FromResult(notRun);

    /// <summary>The run is over and the page asks the person something.</summary>
    protected static InteractiveTestStatus Waiting(string? summary) => new("run", "running", L("Interactive.Status.WaitingForAnswer"), summary);

    protected static string Dot(DiagnosticStatus status) => status switch
    {
        DiagnosticStatus.Ok => "ok",
        DiagnosticStatus.Warning => "warning",
        DiagnosticStatus.Error => "critical",
        DiagnosticStatus.Running => "running",
        _ => "na",
    };

    protected static string Dot(PhysicalCheckOutcome outcome) => outcome switch
    {
        PhysicalCheckOutcome.Passed => "ok",
        PhysicalCheckOutcome.PassedWithNote => "warning",
        PhysicalCheckOutcome.Failed => "critical",
        _ => "na",
    };
}
