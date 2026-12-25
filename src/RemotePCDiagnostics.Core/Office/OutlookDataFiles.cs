using System.Text.Json;

namespace RemotePCDiagnostics.Core.Office;

/// <param name="Name">The file's name only, without its folder, and without a mail address in it.</param>
/// <param name="OnNetwork">In a network folder. Microsoft doesn't support opening .pst files from one.</param>
public sealed record OutlookDataFile(string Name, long Bytes, DateTimeOffset LastWrite, bool OnNetwork = false)
{
    /// <summary>A personal archive (.pst). Otherwise the offline copy of a mailbox (.ost).</summary>
    public bool IsArchive => Name.EndsWith(".pst", StringComparison.OrdinalIgnoreCase);
}

/// <param name="Error">Set when a folder couldn't be listed (or isn't in a recording): the files may be incomplete.</param>
public sealed record OutlookDataFiles(IReadOnlyList<OutlookDataFile> Files, string? Error = null)
{
    public string ToJson() => JsonSerializer.Serialize(Files);

    public static OutlookDataFiles FromJson(string? json)
    {
        try { return json is null ? new([], "Not in the recording.") : new(JsonSerializer.Deserialize<List<OutlookDataFile>>(json) ?? []); }
        catch (JsonException) { return new([], "The recorded list could not be read."); }
    }
}

/// <summary>Where the check gets Outlook's data files: this computer's folders, or a recording.</summary>
public interface IOutlookDataFileSource
{
    OutlookDataFiles Read(CancellationToken ct = default);
}

/// <summary>
/// The .ost and .pst files in the two folders classic Outlook uses by itself, for the signed-in user: %LocalAppData%\Microsoft\Outlook and
/// Documents\Outlook Files. Archives kept elsewhere aren't searched for. Only names, sizes and dates are read, never the mail.
/// </summary>
public sealed class LocalOutlookDataFileSource(IReadOnlyList<string>? folders = null) : IOutlookDataFileSource
{
    private static IReadOnlyList<string> DefaultFolders() =>
    [
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "Outlook"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "Outlook Files"),
    ];

    public OutlookDataFiles Read(CancellationToken ct = default)
    {
        var files = new List<OutlookDataFile>();
        string? error = null;
        foreach (var folder in folders ?? DefaultFolders())
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                if (!Directory.Exists(folder)) continue;
                var network = IsNetwork(folder);
                foreach (var path in Directory.EnumerateFiles(folder))
                {
                    var ext = Path.GetExtension(path);
                    if (!ext.Equals(".ost", StringComparison.OrdinalIgnoreCase) && !ext.Equals(".pst", StringComparison.OrdinalIgnoreCase)) continue;
                    // Asked per file: the folder's own listing shows an old size while Outlook has the file open.
                    var f = new FileInfo(path);
                    files.Add(new(ShownName(f.Name), f.Length, f.LastWriteTimeUtc, network));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { error = ex.Message; }
        }
        return new(files, error);
    }

    /// <summary>Outlook names mailbox copies (and many archives) after the mail address, which a report has no need for.</summary>
    internal static string ShownName(string name) =>
        !name.Contains('@') ? name : name.EndsWith(".pst", StringComparison.OrdinalIgnoreCase) ? "archive.pst" : "mailbox.ost";

    private static bool IsNetwork(string folder)
    {
        if (folder.StartsWith(@"\\", StringComparison.Ordinal)) return true;
        try { return Path.GetPathRoot(folder) is { Length: > 0 } root && new DriveInfo(root).DriveType == DriveType.Network; }
        catch (Exception ex) when (ex is ArgumentException or IOException) { return false; }
    }
}
