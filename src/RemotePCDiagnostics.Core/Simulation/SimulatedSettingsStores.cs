using System.Text.Json;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Audio;
using RegistryRoot = RemotePCDiagnostics.Core.DataSources.RegistryRoot;

namespace RemotePCDiagnostics.Core.Simulation;

/// <summary>
/// Name/value settings of the simulated PC, kept in one JSON file in its state folder so they survive restarting the app or the PC.
/// A name that was never written reads as absent, as on a PC where nobody set it.
/// </summary>
internal sealed class SimulatedSettingsFile(string path)
{
    private readonly object _gate = new();

    public string? Read(string name)
    {
        lock (_gate) return Load().TryGetValue(name, out var v) ? v : null;
    }

    /// <summary>Sets the value; null removes it.</summary>
    public void Write(string name, string? value)
    {
        lock (_gate)
        {
            var all = Load();
            if (value is null) all.Remove(name); else all[name] = value;
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var tmp = path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(all));
            File.Move(tmp, path, overwrite: true);
        }
    }

    private Dictionary<string, string> Load()
    {
        try
        {
            return File.Exists(path)
                ? JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(path)) ?? new(StringComparer.OrdinalIgnoreCase)
                : new(StringComparer.OrdinalIgnoreCase);
        }
        catch (JsonException) { return new(StringComparer.OrdinalIgnoreCase); }
    }
}

/// <summary>The signed-in user's environment variables on the simulated PC (Dev Drive package caches and their undo).</summary>
public sealed class SimulatedUserEnvironmentStore(string stateFolder) : IUserEnvironmentStore
{
    public const string FileName = "simulated-user-environment.json";
    private readonly SimulatedSettingsFile _file = new(Path.Combine(stateFolder, FileName));

    public string? Read(string name) => _file.Read(name);
    public void Write(string name, string value) => _file.Write(name, value);
    public void Delete(string name) => _file.Write(name, null);
    /// <summary>The cache folder would be on the real disk: nothing is created.</summary>
    public void EnsureDirectory(string path) { }
}

/// <summary>The microphone (and other capture) privacy switches on the simulated PC, per root and per packaged/non-packaged apps.</summary>
public sealed class SimulatedCapturePrivacyStore(string stateFolder) : ICapturePrivacyStore
{
    public const string FileName = "simulated-capture-privacy.json";
    private readonly SimulatedSettingsFile _file = new(Path.Combine(stateFolder, FileName));

    private static string Key(RegistryRoot root, string capability, bool nonPackaged) => $"{root}|{capability}|{(nonPackaged ? "nonpackaged" : "packaged")}";

    public string? Read(RegistryRoot root, string capability, bool nonPackaged) => _file.Read(Key(root, capability, nonPackaged));
    public void Write(RegistryRoot root, string capability, bool nonPackaged, string? value) => _file.Write(Key(root, capability, nonPackaged), value);
}

/// <summary>The simulated PC, as reports, certificates and the top bar show it (stamped Simulated).</summary>
public sealed class SimulatedMachineEnvironment(string computerName, string? operatingSystem = null) : Platform.IMachineEnvironment
{
    public string ComputerName { get; } = computerName;
    public bool Simulated => true;

    /// <summary>The recorded PC's Windows version (its machine.json), so a simulated PC hosted on Linux still shows Windows.</summary>
    public string OperatingSystem { get; } = string.IsNullOrWhiteSpace(operatingSystem) ? "Windows" : operatingSystem;

    /// <summary>"Microsoft Windows 10.0.26100" from a recording's machine description (version and build), or null when it has neither.</summary>
    public static string? OperatingSystemOf(Recording.RecordedMachine machine)
    {
        var version = machine.WindowsVersion.Trim();
        var build = machine.WindowsBuild.Trim();
        if (version.Length == 0 && build.Length == 0) return null;
        if (version.Length == 0) return $"Microsoft Windows (build {build})";
        // Win32_OperatingSystem.Version already ends with the build ("10.0.26100"); add it only when it doesn't.
        return build.Length == 0 || version.EndsWith("." + build, StringComparison.Ordinal) ? $"Microsoft Windows {version}" : $"Microsoft Windows {version}.{build}";
    }
}
