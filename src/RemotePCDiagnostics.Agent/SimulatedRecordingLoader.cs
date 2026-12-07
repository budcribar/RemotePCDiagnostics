using System.IO.Compression;
using System.Security.Cryptography;
using PeakSWC.RemoteWebView.Agent;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Recording;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// Admin's "Use on simulated computers" (relay <c>use_recording</c>): downloads a recording zip from a one-time https link, checks its
/// SHA-256 before anything changes, unpacks it into this simulated PC's own folder (<c>&lt;state&gt;/recordings/&lt;name&gt;</c>) and points
/// agent.json at it. The caller then stops the simulated app and starts the Agent again, so the hello and the app use the new recording.
/// </summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("loads a recording into the simulated PC's own folder")]
internal sealed class SimulatedRecordingLoader(HttpClient? http = null, Action<string>? log = null)
{
    public const long MaxDownloadBytes = 25L * 1024 * 1024;
    /// <summary>Recordings compress about 10:1; anything that unpacks past this is refused (a zip bomb, or not a recording).</summary>
    public const long MaxUnpackedBytes = 400L * 1024 * 1024;
    public const string RecordingsFolderName = "recordings";

    private readonly HttpClient _http = http ?? new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromMinutes(5) };

    /// <summary>The recording's folder name, as the hello reports it (simulated_recording).</summary>
    public static string RecordingName(string? recordingFolder) =>
        string.IsNullOrWhiteSpace(recordingFolder) ? "" : Path.GetFileName(Path.TrimEndingDirectorySeparator(recordingFolder.Trim()));

    /// <summary>Null when the command is usable, otherwise why not.</summary>
    public static string? Validate(UseRecordingCommand command)
    {
        if (!Uri.TryCreate(command.DownloadUrl?.Trim(), UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
            return "The download link isn't https.";
        var hash = command.Sha256?.Trim() ?? "";
        if (hash.Length != 64 || !hash.All(char.IsAsciiHexDigit))
            return "The SHA-256 isn't 64 hex characters.";
        var name = command.Name?.Trim() ?? "";
        if (name.Length is 0 or > 100 || name.Trim('.').Length == 0 || !name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'))
            return "The recording name isn't usable as a folder name.";
        return null;
    }

    /// <summary>
    /// Downloads, checks and unpacks the recording, then saves agent.json pointing at it. Returns the new recording folder, or throws
    /// <see cref="InvalidDataException"/> with a reason when nothing was changed.
    /// </summary>
    public async Task<string> LoadAsync(UseRecordingCommand command, AgentConfig config, CancellationToken ct)
    {
        var simulation = config.Simulation ?? throw new InvalidDataException("This isn't a simulated PC.");
        if (Validate(command) is { } invalid) throw new InvalidDataException(invalid);
        var name = command.Name.Trim();
        var root = Path.Combine(simulation.State, RecordingsFolderName);
        Directory.CreateDirectory(root);
        var zipPath = Path.Combine(root, $".download-{Guid.NewGuid():N}.zip");
        var unpack = Path.Combine(root, $".unpack-{Guid.NewGuid():N}");
        try
        {
            await DownloadAsync(command.DownloadUrl.Trim(), zipPath, ct).ConfigureAwait(false);
            var actual = await HashAsync(zipPath, ct).ConfigureAwait(false);
            if (!string.Equals(actual, command.Sha256.Trim(), StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("The download's SHA-256 doesn't match. Nothing was changed.");
            Unpack(zipPath, unpack);
            if (!MachineRecording.IsRecording(unpack))
                throw new InvalidDataException($"The zip isn't a recording (no {MachineRecording.CallsFile} and {MachineRecording.MachineFile}).");
            _ = MachineRecording.Load(unpack); // throws on a recording this build can't read

            var target = Path.Combine(root, name);
            string? old = null;
            if (Directory.Exists(target))
            {
                old = Path.Combine(root, $".old-{Guid.NewGuid():N}");
                Directory.Move(target, old);
            }
            Directory.Move(unpack, target);
            if (old is not null) TryDelete(old);

            simulation.Recording = target;
            AgentPaths.WriteSecuredConfig(config);
            log?.Invoke($"Loaded the recording {name} into {target}.");
            return target;
        }
        finally
        {
            TryDelete(zipPath);
            TryDelete(unpack);
        }
    }

    private async Task DownloadAsync(string url, string zipPath, CancellationToken ct)
    {
        using var response = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
            throw new InvalidDataException($"The download link answered {(int)response.StatusCode}. It may have been used already or expired.");
        if (response.Content.Headers.ContentLength > MaxDownloadBytes)
            throw new InvalidDataException("The recording is larger than 25 MB.");
        await using var source = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using var file = new FileStream(zipPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        var buffer = new byte[81920];
        long total = 0;
        int read;
        while ((read = await source.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            total += read;
            if (total > MaxDownloadBytes) throw new InvalidDataException("The recording is larger than 25 MB.");
            await file.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
        }
    }

    private static async Task<string> HashAsync(string path, CancellationToken ct)
    {
        await using var file = File.OpenRead(path);
        return Convert.ToHexStringLower(await SHA256.HashDataAsync(file, ct).ConfigureAwait(false));
    }

    /// <summary>Unpacks every file under <paramref name="folder"/>; an entry that would land outside it, or a zip that unpacks too big, is refused.</summary>
    internal static void Unpack(string zipPath, string folder)
    {
        var root = Path.GetFullPath(folder) + Path.DirectorySeparatorChar;
        Directory.CreateDirectory(root);
        using var zip = ZipFile.OpenRead(zipPath);
        long total = 0;
        foreach (var entry in zip.Entries)
        {
            var relative = entry.FullName.Replace('\\', '/');
            if (relative.EndsWith('/')) continue; // a folder entry
            var path = Path.GetFullPath(Path.Combine(root, relative));
            if (!path.StartsWith(root, StringComparison.Ordinal))
                throw new InvalidDataException($"The zip has a file outside its folder ({entry.FullName}).");
            total += entry.Length;
            if (total > MaxUnpackedBytes) throw new InvalidDataException("The recording unpacks larger than 400 MB.");
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            entry.ExtractToFile(path, overwrite: false);
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (Directory.Exists(path)) Directory.Delete(path, recursive: true);
            else if (File.Exists(path)) File.Delete(path);
        }
        catch { }
    }
}
