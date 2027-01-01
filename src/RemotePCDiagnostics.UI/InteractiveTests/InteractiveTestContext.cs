using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>What the Interactive tests page shares with its tests. One per open page.</summary>
public sealed class InteractiveTestContext
{
    private readonly PhysicalBenchQaService _fallbackPhysicalQa = new();
    private InteractiveTestSet? _tests;

    public required ResultStore Store { get; init; }
    public required DiagnosticsService Diagnostics { get; init; }
    public required AppServices App { get; init; }
    public required ISessionContext Session { get; init; }
    public required ControlHandOff Control { get; init; }

    /// <summary>Runs work on the page's thread.</summary>
    public required Func<Func<Task>, Task> InvokeAsync { get; init; }
    /// <summary>Draws the page again; only on the page's thread.</summary>
    public required Action Redraw { get; init; }
    /// <summary>Opens a test's pane, leaving the one that was open as it is.</summary>
    public required Action<InteractiveTest> Show { get; init; }
    /// <summary>The person said how a test went: control goes back and the page moves on to the next ticked test.</summary>
    public required Action<InteractiveTest> PersonFinished { get; init; }
    /// <summary>This PC turned out not to have the test's hardware: the page drops it from the list.</summary>
    public required Action<InteractiveTest> Hide { get; init; }

    public InteractiveTestSet Tests => _tests ??= new InteractiveTestSet(this);
    /// <summary>The test whose pane is open.</summary>
    public InteractiveTest? Open { get; set; }
    /// <summary>Run selected is running: it starts each test itself.</summary>
    public bool RunSelectedActive { get; set; }
    public bool Closed { get; set; }

    /// <summary>Results whose verdict a person entered, by module, so the agent copy can tell them from a measured result.</summary>
    public Dictionary<string, DiagnosticResult> PersonResults { get; } = new(StringComparer.Ordinal);

    public PhysicalBenchQaService PhysicalQa => App.PhysicalQa ?? _fallbackPhysicalQa;
    public bool RemoteSessionActive => Session.Mode == SessionMode.Remote || Control.HasRemoteSession;

    /// <summary>Draws the page again, from any thread.</summary>
    public Task RenderAsync()
    {
        if (Closed) return Task.CompletedTask;
        try { return InvokeAsync(() => { if (!Closed) Redraw(); return Task.CompletedTask; }); }
        catch (ObjectDisposedException) { return Task.CompletedTask; }
    }

    /// <summary>The module behind a test, loaded when it isn't yet; null when this PC doesn't have it.</summary>
    public T? Module<T>(string slug) where T : class =>
        Diagnostics.Modules.FirstOrDefault(m => m is T && string.Equals(m.Name, slug, StringComparison.OrdinalIgnoreCase)) as T
        ?? (Diagnostics.Catalog.Find(slug) is { } d ? Diagnostics.Catalog.ModuleFor(d.Id) as T : null);

    public InteractiveExport.ModuleState PersonState(DiagnosticResult r) =>
        new(r, PersonResults.TryGetValue(r.ModuleName, out var entered) && ReferenceEquals(entered, r));
}
