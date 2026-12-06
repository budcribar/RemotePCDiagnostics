using System.Text.Json;

namespace RemotePCDiagnostics.Agent.Core;

/// <summary>
/// A request to the Agent to start the app again with a saved command line (the app's restart arguments): after an update the Agent ran
/// (<c>PendingAppRelaunch</c>, in the update staging folder), or, on a simulated PC on Linux, after the computer restarts (the app writes it
/// in the simulated PC's Agent folder before the restart, the Agent reads it when it starts after boot). One format for both.
/// </summary>
public static class AppRelaunchFile
{
    public const string FileName = "pending-app-relaunch.json";

    /// <summary>
    /// The exit code of a simulated PC's app on Linux that saved a request and wants the Agent to start it again now (the relay's Restart
    /// button). The Windows app starts its own copy instead; on Linux the new copy needs a virtual display, which the Agent gives it.
    /// </summary>
    public const int RestartExitCode = 75;

    public sealed record Request(DateTimeOffset SavedUtc, IReadOnlyList<string> Arguments);

    public static string PathIn(string folder) => Path.Combine(folder, FileName);

    /// <summary>Writes the request in <paramref name="folder"/>, replacing an older one (deleted first, so the new file gets the writer's owner).</summary>
    public static void Save(string folder, IReadOnlyList<string> arguments, DateTimeOffset? nowUtc = null)
    {
        Directory.CreateDirectory(folder);
        var path = PathIn(folder);
        if (File.Exists(path)) File.Delete(path);
        File.WriteAllText(path, JsonSerializer.Serialize(new Request(nowUtc ?? DateTimeOffset.UtcNow, arguments), AgentJsonContext.Default.Request));
    }

    /// <summary>The request in <paramref name="path"/>, or null when it can't be read.</summary>
    public static Request? Read(string path)
    {
        try { return JsonSerializer.Deserialize(File.ReadAllText(path), AgentJsonContext.Default.Request); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException) { return null; }
    }

    /// <summary>True when the request was saved within <paramref name="maxAge"/> (and not in the future, beyond a minute of clock skew).</summary>
    public static bool IsFresh(Request request, DateTimeOffset nowUtc, TimeSpan maxAge) =>
        nowUtc - request.SavedUtc <= maxAge && request.SavedUtc <= nowUtc.AddMinutes(1);
}
