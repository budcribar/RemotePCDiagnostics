using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace RemotePCDiagnostics.Agent.Core;

/// <summary>
/// The simulated PC's Agent settings, kept in its own <c>agent.json</c> (docs/simulation.md). Present only for a simulated copy.
/// </summary>
public sealed class AgentSimulationSettings
{
    /// <summary>The name the simulated PC shows in Admin, such as "Demo laptop (simulated)".</summary>
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    /// <summary>The recording folder the simulated PC plays.</summary>
    [JsonPropertyName("recording")] public string Recording { get; set; } = "";
    /// <summary>The simulated PC's own folder: its changes, History, and this Agent's files (under <see cref="AgentSimulation.AgentFolderName"/>).</summary>
    [JsonPropertyName("state")] public string State { get; set; } = "";
}

/// <summary>
/// How a simulated copy's Agent differs from the real one: it runs as the signed-in user (no service, no administrator rights),
/// starts at sign-in from the user's Run key, keeps its files in the simulated PC's own folder, has its own machine id and
/// name in Admin, holds its own mutex (so it can sit next to a real Agent), and starts the app with <c>--simulate</c>.
/// </summary>
public static class AgentSimulation
{
    public const string AgentFolderName = "agent";
    public const string PidFileName = "agent.pid";
    public const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    public const string RunValuePrefix = "Remote PC Diagnostics simulated PC";

    /// <summary>The app's switches (RemotePCDiagnostics.Core.Simulation.SimulationOptions; Agent.Core doesn't reference Core).</summary>
    public const string SimulateSwitch = "--simulate", RecordingSwitch = "--simulate-recording", NameSwitch = "--simulate-name", StateSwitch = "--simulate-state";

    /// <summary>The default simulated PCs folder, %LOCALAPPDATA%\RemotePCDiagnostics\Simulated.</summary>
    public static string SimulatedRoot() =>
        // DoNotVerify: on Linux the folder (~/.local/share) may not exist yet for a new user, and then the default answer is "".
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify),
            AgentLayout.DataFolderName, "Simulated");

    /// <summary>A name made safe as one folder name: letters, digits, space, dash, underscore, dot and parentheses; anything else becomes '_'.</summary>
    public static string SafeFolderName(string name)
    {
        var chars = name.Trim().Select(c => char.IsLetterOrDigit(c) || c is ' ' or '-' or '_' or '.' or '(' or ')' ? c : '_').ToArray();
        var s = new string(chars).Trim(' ', '.');
        return s.Length == 0 ? "simulated" : s.Length > 80 ? s[..80].TrimEnd(' ', '.') : s;
    }

    public static string DefaultState(string name) => Path.Combine(SimulatedRoot(), SafeFolderName(name));

    public static string AgentFolder(string state) => Path.Combine(state, AgentFolderName);

    /// <summary>The simulated Agent's agent.json; every other Agent file sits next to it (<see cref="AgentLayout.ConfigPathEnvVar"/>).</summary>
    public static string ConfigPath(string state) => Path.Combine(AgentFolder(state), AgentLayout.ConfigFileName);

    public static string PidPath(string state) => Path.Combine(AgentFolder(state), PidFileName);

    /// <summary>The mutex for one simulated PC, per user session: Local\ so it never meets the real Agent's Global\ one.</summary>
    public static string MutexName(string state) => @"Local\RemotePCDiagnostics.Agent.Simulated." + ShortHash(Path.GetFullPath(state));

    /// <summary>The Run value that starts this simulated PC's Agent at sign-in.</summary>
    public static string RunValueName(string name) => $"{RunValuePrefix} - {SafeFolderName(name)}";

    /// <summary>The Run value's command line: the Agent in simulated mode with its agent.json.</summary>
    public static string RunCommand(string agentExe, string configPath) => WindowsCommandLine.Join([agentExe, "simulate", "--config=" + configPath]);

    /// <summary>What the Agent adds to the app's command line so the app simulates the same PC.</summary>
    public static IReadOnlyList<string> HostArguments(AgentSimulationSettings s) =>
        [SimulateSwitch, RecordingSwitch, s.Recording, NameSwitch, s.Name, StateSwitch, s.State];

    /// <summary>
    /// The configuration <c>simulate-install</c> writes. The machine id is kept from an existing file, otherwise new: never the PC's own
    /// MachineGuid, so the simulated PC is a computer of its own in Admin. Consent defaults to unattended (a demo PC has nobody to ask).
    /// </summary>
    public static AgentConfig ForInstall(AgentConfig? existing, AgentArgs args, AgentSimulationSettings settings, Guid? newMachineId = null)
    {
        var config = AgentConfig.ForInstall(existing, args with
        {
            Consent = args.Consent ?? existing?.ConsentCeiling ?? ConsentCeiling.Unattended,
            Lifetime = AgentLifetime.Persistent,
        }, newMachineId ?? Guid.NewGuid());
        config.Simulation = settings;
        return config;
    }

    /// <summary>The settings from <c>simulate-install</c>'s options: the name defaults to "&lt;PC name&gt; (simulated)", the folder to <see cref="DefaultState"/>.</summary>
    public static AgentSimulationSettings SettingsFrom(AgentArgs args)
    {
        var name = string.IsNullOrWhiteSpace(args.SimulationName) ? $"{Environment.MachineName} (simulated)" : args.SimulationName.Trim();
        return new AgentSimulationSettings
        {
            Name = name,
            Recording = Path.GetFullPath(args.SimulationRecording ?? ""),
            State = Path.GetFullPath(string.IsNullOrWhiteSpace(args.SimulationState) ? DefaultState(name) : args.SimulationState),
        };
    }

    /// <summary>Longest simulated-PC name; Admin's MCP tools show at most this many characters (ComputerNames.MaxLength there).</summary>
    public const int MaxNameLength = 64;

    /// <summary>
    /// Admin's rule for computer names (RemoteWebViewAdmin ComputerNames.IsAllowed): letters, digits and combining marks of any
    /// script, space, and <c>- _ . ( ) '</c>. A name made only of these, with single spaces between words, shows in Admin and its MCP
    /// tools exactly as typed (Admin trims and folds runs of spaces). Keep the two in step.
    /// </summary>
    public static bool IsAllowedNameChar(char c) =>
        char.IsLetterOrDigit(c) || IsMark(c) || c is ' ' or '-' or '_' or '.' or '(' or ')' or '\'';

    private static bool IsMark(char c) => char.GetUnicodeCategory(c) is System.Globalization.UnicodeCategory.NonSpacingMark
        or System.Globalization.UnicodeCategory.SpacingCombiningMark or System.Globalization.UnicodeCategory.EnclosingMark;

    /// <summary>Why <paramref name="name"/> can't name a simulated PC, or null when it can.</summary>
    public static string? NameProblem(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
            return "The simulated PC needs a name.";
        if (name.Length > MaxNameLength)
            return $"The simulated PC's name is {name.Length} characters; use at most {MaxNameLength}.";
        foreach (var c in name)
        {
            if (!IsAllowedNameChar(c))
                return $"The simulated PC's name \"{name}\" has '{c}'. Use letters, digits, spaces and - _ . ( ) ' only, so Admin and its AI tools show it as typed.";
        }
        if (name[0] == ' ' || name[^1] == ' ' || name.Contains("  ", StringComparison.Ordinal))
            return $"The simulated PC's name \"{name}\" has extra spaces. Use single spaces between words, so Admin and its AI tools show it as typed.";
        return null;
    }

    private static string ShortHash(string text) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text.ToUpperInvariant())))[..16];
}
