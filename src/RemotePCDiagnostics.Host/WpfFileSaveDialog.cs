using System.IO;
using System.Windows;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Host;

/// <summary>The Windows Save As dialog, owned by the app window so it stays on top of it and the window waits for the answer.</summary>
internal sealed class WpfFileSaveDialog : IFileSaveDialog
{
    public Task<string?> PickSavePathAsync(string suggestedName, string? defaultFolder, string filterDescription, string extension)
    {
        var app = Application.Current;
        if (app is null) return Task.FromResult<string?>(null);
        return app.Dispatcher.InvokeAsync(() =>
        {
            var ext = extension.TrimStart('.');
            var dialog = new Microsoft.Win32.SaveFileDialog
            {
                FileName = suggestedName,
                DefaultExt = "." + ext,
                AddExtension = true,
                OverwritePrompt = true,
                Filter = $"{filterDescription} (*.{ext})|*.{ext}|All files (*.*)|*.*",
            };
            // DefaultDirectory only applies until the person picks a folder; then Windows reopens the one they used last.
            if (!string.IsNullOrEmpty(defaultFolder))
            {
                try { Directory.CreateDirectory(defaultFolder); dialog.DefaultDirectory = defaultFolder; }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
            var owner = app.MainWindow is { IsVisible: true } w ? w : null;
            var ok = owner is null ? dialog.ShowDialog() : dialog.ShowDialog(owner);
            return ok == true ? dialog.FileName : null;
        }).Task;
    }
}
