using RemotePCDiagnostics.Core.Platform;

namespace RemotePCDiagnostics.Composition.Unix;

/// <summary>
/// Where the app keeps its files on Linux and macOS, decided in this one place (no Linux path anywhere else in shared code).
/// Linux follows the XDG base directories; macOS uses ~/Library. Each folder ends in the app's own name.
/// </summary>
/// <param name="Config">Settings the person may edit (XDG_CONFIG_HOME; ~/Library/Preferences).</param>
/// <param name="Data">What the app keeps (XDG_DATA_HOME; ~/Library/Application Support): reports, certificates.</param>
/// <param name="State">What the app carries between runs (XDG_STATE_HOME): a simulated PC's state.</param>
/// <param name="Logs">The app's log files (XDG_STATE_HOME/…/logs; ~/Library/Logs).</param>
/// <param name="Runtime">Files that live only while the app runs (XDG_RUNTIME_DIR; $TMPDIR): the single-instance lock.</param>
public sealed record UnixFolders(string Config, string Data, string State, string Logs, string Runtime)
{
    public const string AppFolderName = "RemotePCDiagnostics";

    /// <summary>The folders for the signed-in user on <paramref name="kind"/>, from <paramref name="env"/> (the process environment).</summary>
    public static UnixFolders For(PlatformKind kind, Func<string, string?> env)
    {
        var home = NonEmpty(env("HOME")) ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var user = NonEmpty(env("USER")) ?? NonEmpty(env("LOGNAME")) ?? Environment.UserName;
        var tmp = NonEmpty(env("TMPDIR")) ?? "/tmp";
        if (kind == PlatformKind.MacOS)
        {
            var library = Join(home, "Library");
            var support = Join(library, "Application Support", AppFolderName);
            return new UnixFolders(
                Config: Join(library, "Preferences", AppFolderName),
                Data: support,
                State: Join(support, "state"),
                Logs: Join(library, "Logs", AppFolderName),
                Runtime: Join(tmp, AppFolderName + "-" + user));
        }
        var state = Join(Absolute(env("XDG_STATE_HOME")) ?? Join(home, ".local", "state"), AppFolderName);
        return new UnixFolders(
            Config: Join(Absolute(env("XDG_CONFIG_HOME")) ?? Join(home, ".config"), AppFolderName),
            Data: Join(Absolute(env("XDG_DATA_HOME")) ?? Join(home, ".local", "share"), AppFolderName),
            State: state,
            Logs: Join(state, "logs"),
            // XDG_RUNTIME_DIR is per user and private; without it, a per-user folder under /tmp.
            Runtime: Absolute(env("XDG_RUNTIME_DIR")) is { } runtime ? Join(runtime, AppFolderName) : Join(tmp, AppFolderName + "-" + user));
    }

    /// <summary>The folders for this process.</summary>
    public static UnixFolders Current() => For(UnixPlatform.CurrentKind, Environment.GetEnvironmentVariable);

    /// <summary>The app's log file.</summary>
    public string LogFile => Join(Logs, "RemotePCDiagnostics.log");

    /// <summary>Saved service reports and QA certificates.</summary>
    public string Reports => Join(Data, "reports");

    /// <summary>A simulated PC's own folder (its changes, its Agent's files), by its name.</summary>
    public string SimulatedState(string computerName) => Join(State, "simulated", SafeName(computerName));

    /// <summary>A file or folder name made of the name's letters, digits, '-', '_' and '.' (anything else becomes '_').</summary>
    public static string SafeName(string name)
    {
        var chars = name.Trim().Select(c => char.IsLetterOrDigit(c) || c is '-' or '_' or '.' ? c : '_').ToArray();
        var safe = new string(chars).Trim('.');
        return safe.Length == 0 ? "_" : safe;
    }

    private static string Join(params string[] parts)
    {
        var result = "";
        foreach (var part in parts)
        {
            if (string.IsNullOrEmpty(part)) continue;
            if (result.Length == 0) result = part.Length > 1 ? part.TrimEnd('/') : part;
            else result = result == "/" ? "/" + part.TrimStart('/') : result + "/" + part.TrimStart('/');
        }
        return result;
    }

    private static string? NonEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    // The XDG spec: a relative path in these variables is invalid and is ignored.
    private static string? Absolute(string? value) => NonEmpty(value) is { } v && v.StartsWith('/') ? v : null;
}
