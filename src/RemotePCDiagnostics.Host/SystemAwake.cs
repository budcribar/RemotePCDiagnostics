using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Host;

/// <summary>
/// Thin Host wrapper around the shared <see cref="WindowsPowerRequest"/> (used only when no <see cref="AppKeepAwakeService"/> is registered).
/// </summary>
internal sealed class SystemAwake : IDisposable
{
    private readonly WindowsPowerRequest _request = new();

    public bool Held => _request.SystemHeld;

    /// <summary>Holds or releases the request. Returns true when the state changed.</summary>
    public bool Set(bool hold, string reason)
    {
        var before = _request.SystemHeld;
        _request.Update(systemRequired: hold, displayRequired: false, reason: hold ? reason : null);
        return _request.SystemHeld != before;
    }

    public void Dispose() => _request.Dispose();
}
