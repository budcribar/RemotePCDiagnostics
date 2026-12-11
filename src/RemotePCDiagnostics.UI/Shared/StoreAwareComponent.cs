using Microsoft.AspNetCore.Components;
using RemotePCDiagnostics.Core;

namespace RemotePCDiagnostics.UI.Shared;

/// <summary>Base component that re-renders when the ResultStore changes.</summary>
public abstract class StoreAwareComponent : ComponentBase, IDisposable
{
    [Inject] protected ResultStore Store { get; set; } = default!;
    [Inject] protected DiagnosticsService Diagnostics { get; set; } = default!;

    private UiRenderThrottle? _throttle;
    private bool _disposed;

    protected virtual bool ShouldReactTo(DiagnosticResult r) => true;

    protected override void OnInitialized() => Store.Changed += OnChanged;
    private void OnChanged(object? s, DiagnosticResult r)
    {
        if (_disposed || !ShouldReactTo(r)) return;
        (_throttle ??= new UiRenderThrottle(InvokeAsync, () =>
        {
            if (!_disposed) StateHasChanged();
        }, TimeSpan.FromMilliseconds(200))).Trigger();
    }
    public virtual void Dispose()
    {
        _disposed = true;
        _throttle?.Dispose();
        _throttle = null;
        Store.Changed -= OnChanged;
    }

    protected internal static string DotClass(DiagnosticStatus s) => "dot dot-" + ResultBadge.DotFor(s);
}
