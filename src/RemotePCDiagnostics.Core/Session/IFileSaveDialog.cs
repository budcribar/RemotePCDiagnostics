namespace RemotePCDiagnostics.Core.Session;

/// <summary>
/// The Windows "Save As" dialog on this PC, shown to whoever sits at it (the app's own window). The host provides it only where it can show
/// one (the desktop app); pages fall back to saving where they always did when it's missing. A remote technician never gets it: their
/// browser downloads the file instead, because a dialog on the PC is invisible to them.
/// </summary>
public interface IFileSaveDialog
{
    /// <summary>
    /// Asks where to save <paramref name="suggestedName"/>. <paramref name="defaultFolder"/> is where the dialog opens the first time
    /// (afterwards Windows opens the folder the person picked last). Returns the chosen full path, or null when they cancelled.
    /// Runs as the signed-in user (the app is never elevated), so it can only pick places that user may write to.
    /// </summary>
    Task<string?> PickSavePathAsync(string suggestedName, string? defaultFolder, string filterDescription, string extension);
}
