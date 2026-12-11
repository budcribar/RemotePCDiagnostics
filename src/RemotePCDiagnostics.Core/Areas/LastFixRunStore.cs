using System.Text.Json;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>Persists the last tracked fix result across restarts so <c>get_status kind=fix</c> stays readable after a reboot.</summary>
public interface ILastFixRunStore
{
    FixRunResult? Load();
    void Save(FixRunResult result);
    void Clear() { }
}

/// <summary>JSON-backed store for <see cref="FixRunResult"/> in the local app state directory.</summary>
public sealed class FileLastFixRunStore(string path, ILogger? log = null) : ILastFixRunStore
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public static string DefaultPath() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "RemotePCDiagnostics", "last-fix-run.json");

    public FixRunResult? Load()
    {
        try
        {
            if (!File.Exists(path)) return null;
            return JsonSerializer.Deserialize<FixRunResult>(File.ReadAllText(path), Json);
        }
        catch (Exception ex)
        {
            log?.Warn($"last-fix-run load failed: {ex.Message}");
            return null;
        }
    }

    public void Save(FixRunResult result)
    {
        try
        {
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var tmp = $"{path}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(result, Json));
            File.Move(tmp, path, overwrite: true);
        }
        catch (Exception ex)
        {
            log?.Warn($"last-fix-run save failed: {ex.Message}");
        }
    }

    public void Clear()
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch (Exception ex)
        {
            log?.Warn($"last-fix-run clear failed: {ex.Message}");
        }
    }
}
