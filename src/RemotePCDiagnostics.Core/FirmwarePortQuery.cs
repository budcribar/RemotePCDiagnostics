namespace RemotePCDiagnostics.Core;

/// <summary>
/// The shared "read BIOS port settings, and if the read throws say so" step used by Displays and USB ports.
/// The maker-specific query stays in each reader; this only keeps the failure from failing the whole check.
/// </summary>
public static class FirmwarePortQuery
{
    /// <summary>Runs <paramref name="read"/>. On any failure except cancellation, logs and returns <paramref name="unread"/> with the reason.</summary>
    public static async Task<T> ReadAsync<T>(
        Func<CancellationToken, Task<T>> read,
        Func<string, T> unread,
        Action<string>? warn,
        string module,
        CancellationToken ct)
    {
        try
        {
            return await read(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            warn?.Invoke($"{module}: BIOS settings unreadable: {ex.Message}");
            return unread(Localization.CoreText.L("Core.Bios.SettingsUnreadable", ex.Message));
        }
    }
}
