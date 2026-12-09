using System.Globalization;
using System.Text;

namespace RemotePCDiagnostics.Agent.Core;

/// <summary>One login session as systemd-logind reports it (<c>loginctl show-session</c>).</summary>
public sealed record LinuxLoginSession(
    string Id,
    string User,
    uint Uid,
    string Type,
    string Class,
    string State,
    bool Active,
    bool Remote,
    bool Locked,
    bool IdleHint,
    ulong IdleSinceUsec,
    string Seat,
    int Leader);

/// <summary>
/// The real Linux Agent's view of the person at the PC (docs/linux.md, "The Agent on a real Linux PC"): which desktop session is in front of
/// the screen, what its programs need to show a window there, and how the app and the consent prompt are started as that person. Only text in
/// and text out here, so the tests can feed it what loginctl and /proc say on real systems.
/// </summary>
public static class LinuxDesktop
{
    /// <summary>The properties <see cref="ShowSessionArguments"/> asks loginctl for.</summary>
    public static readonly IReadOnlyList<string> SessionProperties =
        ["Id", "Name", "User", "Type", "Class", "State", "Active", "Remote", "LockedHint", "IdleHint", "IdleSinceHint", "Seat", "Leader"];

    /// <summary>The environment a desktop program needs: the display, its key, the session bus, the runtime folder.</summary>
    public static readonly IReadOnlyList<string> DesktopVariables =
        ["DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP", "XDG_SESSION_DESKTOP", "DESKTOP_SESSION"];

    public static readonly IReadOnlyList<string> ListSessionsArguments = ["list-sessions", "--no-legend", "--no-pager"];

    public static IReadOnlyList<string> ShowSessionArguments(string id) =>
        ["show-session", id, "--no-pager", .. SessionProperties.Select(p => "--property=" + p)];

    /// <summary>The session ids in <c>loginctl list-sessions --no-legend</c> output: the first column of each line.</summary>
    public static IReadOnlyList<string> SessionIds(string listOutput)
    {
        var ids = new List<string>();
        foreach (var line in listOutput.Split('\n'))
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0) continue;
            var end = trimmed.IndexOfAny([' ', '\t']);
            var id = end < 0 ? trimmed : trimmed[..end];
            if (!ids.Contains(id, StringComparer.Ordinal)) ids.Add(id);
        }
        return ids;
    }

    /// <summary>A session from <c>loginctl show-session</c> output (Key=value lines), or null when it has no user.</summary>
    public static LinuxLoginSession? ParseSession(string output)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in output.Split('\n'))
        {
            var eq = line.IndexOf('=');
            if (eq <= 0) continue;
            values[line[..eq].Trim()] = line[(eq + 1)..].Trim();
        }
        string Get(string key) => values.TryGetValue(key, out var v) ? v : "";
        if (Get("Name") is not { Length: > 0 } user) return null;
        uint.TryParse(Get("User"), NumberStyles.None, CultureInfo.InvariantCulture, out var uid);
        ulong.TryParse(Get("IdleSinceHint"), NumberStyles.None, CultureInfo.InvariantCulture, out var idleSince);
        int.TryParse(Get("Leader"), NumberStyles.None, CultureInfo.InvariantCulture, out var leader);
        return new LinuxLoginSession(Get("Id"), user, uid, Get("Type"), Get("Class"), Get("State"), Yes(Get("Active")), Yes(Get("Remote")),
            Yes(Get("LockedHint")), Yes(Get("IdleHint")), idleSince, Get("Seat"), leader);
    }

    private static bool Yes(string value) => string.Equals(value, "yes", StringComparison.OrdinalIgnoreCase);

    /// <summary>A session with a screen: X11 or Wayland (tty and ssh sessions have none).</summary>
    public static bool IsGraphical(LinuxLoginSession s) => s.Type is "x11" or "wayland" or "mir";

    /// <summary>
    /// The desktop in front of the screen: a person's (class user, not the login screen's greeter), local, graphical session; the active one
    /// first (several people can be signed in with fast user switching), then the one on seat0. Null when nobody is signed in to a desktop.
    /// </summary>
    public static LinuxLoginSession? PickDesktop(IEnumerable<LinuxLoginSession> sessions) =>
        sessions
            .Where(s => s.Class == "user" && !s.Remote && IsGraphical(s) && s.State is "active" or "online" && s.Uid != 0)
            .OrderByDescending(s => s.Active)
            .ThenByDescending(s => s.Seat == "seat0")
            .FirstOrDefault();

    /// <summary>
    /// The desktop variables out of a process's <c>/proc/&lt;pid&gt;/environ</c> (NUL-separated NAME=value). Empty when it has no display:
    /// a background process of the same person can't show a window either.
    /// </summary>
    public static IReadOnlyDictionary<string, string> DesktopEnvironment(ReadOnlySpan<byte> environ)
    {
        var found = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var entry in Encoding.UTF8.GetString(environ).Split('\0'))
        {
            var eq = entry.IndexOf('=');
            if (eq <= 0) continue;
            var name = entry[..eq];
            if (DesktopVariables.Contains(name, StringComparer.Ordinal) && entry.Length > eq + 1)
                found[name] = entry[(eq + 1)..];
        }
        return found.ContainsKey("DISPLAY") || found.ContainsKey("WAYLAND_DISPLAY") ? found : new Dictionary<string, string>();
    }

    /// <summary>
    /// What a desktop program of user <paramref name="uid"/> needs when no running program of theirs shows it: the runtime folder and its
    /// session bus (both at standard places under systemd), and for Wayland the usual socket.
    /// </summary>
    public static IReadOnlyDictionary<string, string> FallbackEnvironment(LinuxLoginSession s)
    {
        var runtime = $"/run/user/{s.Uid.ToString(CultureInfo.InvariantCulture)}";
        var env = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["XDG_RUNTIME_DIR"] = runtime,
            ["DBUS_SESSION_BUS_ADDRESS"] = $"unix:path={runtime}/bus",
            ["XDG_SESSION_TYPE"] = s.Type,
        };
        if (s.Type == "wayland") env["WAYLAND_DISPLAY"] = "wayland-0";
        else env["DISPLAY"] = ":0";
        return env;
    }

    /// <summary>Seconds the person hasn't used the PC, from logind's idle hint (set by GNOME, KDE and most desktops). Null when not idle or unknown.</summary>
    public static int? IdleSeconds(LinuxLoginSession s, DateTimeOffset now)
    {
        if (!s.IdleHint) return s.IdleSinceUsec == 0 ? null : 0;
        if (s.IdleSinceUsec == 0) return null;
        var since = DateTimeOffset.FromUnixTimeMilliseconds((long)(s.IdleSinceUsec / 1000));
        var seconds = (now - since).TotalSeconds;
        return seconds < 0 ? 0 : (int)Math.Min(seconds, int.MaxValue);
    }

    /// <summary>
    /// <c>runuser</c>'s arguments that run <paramref name="file"/> as <paramref name="user"/> in their desktop: root drops to the person (never
    /// the other way), with only the desktop variables passed on (<c>env</c> sets them; HOME and the rest come from runuser's login of the user).
    /// </summary>
    public static IReadOnlyList<string> RunAsUserArguments(string user, IReadOnlyDictionary<string, string> environment, string file, IEnumerable<string> arguments)
    {
        var list = new List<string> { "-u", user, "--", "env" };
        foreach (var name in DesktopVariables)
            if (environment.TryGetValue(name, out var value)) list.Add(name + "=" + value);
        list.Add(file);
        list.AddRange(arguments);
        return list;
    }

    /// <summary>zenity's answer: 0 Allow, 1 Decline (or the window closed), 5 the timeout passed. Anything else: it couldn't show.</summary>
    public static ConsentOutcome ZenityOutcome(int exitCode) => exitCode switch
    {
        0 => ConsentOutcome.Allowed,
        1 => ConsentOutcome.Declined,
        5 => ConsentOutcome.TimedOut,
        _ => ConsentOutcome.Failed,
    };

    public static IReadOnlyList<string> ZenityConsentArguments(string requester, int timeoutSeconds) =>
    [
        "--question", "--title=" + ConsentPolicy.Caption, "--ok-label=Allow", "--cancel-label=Decline", "--no-wrap",
        "--timeout=" + timeoutSeconds.ToString(CultureInfo.InvariantCulture),
        "--text=" + ConsentText(requester),
    ];

    public static IReadOnlyList<string> KDialogConsentArguments(string requester) =>
        ["--title", ConsentPolicy.Caption, "--yes-label", "Allow", "--no-label", "Decline", "--yesno", ConsentText(requester)];

    public static string ConsentText(string requester)
    {
        var who = string.IsNullOrWhiteSpace(requester) ? "A technician" : requester.Trim();
        return $"{who} wants to start a Remote PC Diagnostics session on this computer.\n\nAllow it?";
    }

    /// <summary>
    /// AC or battery from /sys/class/power_supply: (type, online) of each supply. A "Mains" or USB-PD supply online is AC; batteries and no
    /// mains online is battery; no battery at all (a desktop) is AC.
    /// </summary>
    public static PowerReading PowerSource(IEnumerable<(string Type, string Online)> supplies)
    {
        var list = supplies.ToList();
        if (list.Count == 0) return PowerReading.Unknown;
        if (list.Any(s => s.Type is "Mains" or "USB" or "USB_PD" or "USB_C" && s.Online.Trim() == "1")) return PowerReading.Ac;
        if (list.Any(s => s.Type == "Battery")) return list.Any(s => s.Type is "Mains" or "USB" or "USB_PD" or "USB_C") ? PowerReading.Battery : PowerReading.Unknown;
        return PowerReading.Ac;
    }

    /// <summary>The Agent's systemd service. Root, started at boot, started again when it fails, like the Windows service.</summary>
    public const string ServiceName = "remotepcdiagnostics-agent";
    public const string UnitPath = "/etc/systemd/system/" + ServiceName + ".service";

    public static string SystemdUnit(string agentExe) =>
        $"""
        [Unit]
        Description=Remote PC Diagnostics Agent
        Documentation=https://github.com/budcribar/RemotePCDiagnostics/blob/main/docs/linux.md
        Wants=network-online.target
        After=network-online.target systemd-logind.service

        [Service]
        Type=simple
        ExecStart={agentExe} run
        Restart=on-failure
        RestartSec=10
        # The app it starts keeps running in the person's session when the Agent restarts for an update.
        KillMode=process

        [Install]
        WantedBy=multi-user.target

        """.ReplaceLineEndings("\n");
}
