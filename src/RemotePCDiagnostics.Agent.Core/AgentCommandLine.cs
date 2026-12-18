namespace RemotePCDiagnostics.Agent.Core;

public enum AgentCommand { Help, Install, Uninstall, RemoteUninstall, Status, Run, Consent, Launch, Helper, Idle, Tray, Simulate, SimulateInstall, SimulateUninstall }

/// <summary>What the person who installed the agent allows (the relay and remote users can only be stricter).</summary>
public enum ConsentCeiling { Ask, Unattended }

public enum AgentLifetime { Persistent, Session }

/// <summary>A parsed agent command line. <see cref="Error"/> is set (and <see cref="Command"/> is Help) when it isn't valid.</summary>
public sealed record AgentArgs(
    AgentCommand Command,
    string? Server = null,
    string? Key = null,
    ConsentCeiling? Consent = null,
    AgentLifetime? Lifetime = null,
    string Requester = "",
    int TimeoutSeconds = AgentCommandLine.DefaultConsentTimeoutSeconds,
    bool Pause = false,
    string? Error = null,
    bool SelfCheck = false,
    bool FromMsi = false,
    string? Group = null,
    IReadOnlyList<string>? ForwardedArgs = null,
    int ParentPid = 0,
    string? PipeName = null,
    string? ClientSid = null,
    bool RemoveApp = false,
    bool RemoveAgent = false,
    bool RemoveSavedState = false,
    bool NotifyReady = false,
    string? ConfigPath = null,
    string? SimulationName = null,
    string? SimulationRecording = null,
    string? SimulationState = null,
    string? Plan = null,
    string? Portal = null);

/// <summary>
/// The agent command line (docs/roadmap.md, "Agent program"):
/// <c>install [--server=URL] [--key=KEY] [--group=SHOP] [--consent=ask|unattended] [--lifetime=persistent|session] [--from-msi=PATH]</c>, <c>uninstall</c>, <c>status</c>,
/// <c>run [--self-check]</c> and the internal <c>consent --requester=NAME --timeout=SECONDS</c>. Options are <c>--name=value</c>; names and commands are
/// case-insensitive. <c>--pause</c> (internal) keeps the window of an elevated relaunch open until a key is pressed.
/// </summary>
public static class AgentCommandLine
{
    public const string DefaultServer = RpcdDomains.DefaultRelayOrigin;
    /// <summary>Where a $9 one-PC plan Agent fetches its license.</summary>
    public const string DefaultPortal = RpcdDomains.DefaultPortalOrigin;
    public const int DefaultConsentTimeoutSeconds = 120;
    public const int MinConsentTimeoutSeconds = 10, MaxConsentTimeoutSeconds = 600;
    public const int MaxRequesterLength = 80;

    public const string Usage =
        "Remote PC Diagnostics agent\n" +
        "\n" +
        "  RemotePCDiagnostics.Agent.exe [options]  (launches Remote PC Diagnostics with elevated background worker)\n" +
        "  RemotePCDiagnostics.Agent.exe --launch [options]\n" +
        "  RemotePCDiagnostics.Agent.exe install [--server=" + DefaultServer + "] [--key=<enrollment key>]\n" +
        "                                        [--group=<shop>] [--consent=ask|unattended] [--lifetime=persistent|session]\n" +
        "  RemotePCDiagnostics.Agent.exe install --plan=home [--portal=" + DefaultPortal + "]   ($9 one-PC plan: no shop, no relay)\n" +
        "  RemotePCDiagnostics.Agent.exe uninstall\n" +
        "  RemotePCDiagnostics.Agent.exe status\n" +
        "  RemotePCDiagnostics.Agent.exe run        (what the service runs; also usable in a console for testing)\n" +
        "  RemotePCDiagnostics.Agent.exe simulate-install --recording=<folder> [--name=<name>] [--state=<folder>]\n" +
        "                                        [--server=URL] [--key=KEY] [--group=SHOP] [--consent=ask|unattended]\n" +
        "  RemotePCDiagnostics.Agent.exe simulate --config=<agent.json>   (a simulated PC's Agent, as the signed-in user)\n" +
        "  RemotePCDiagnostics.Agent.exe simulate-uninstall --config=<agent.json> [--remove-saved-state]\n" +
        "\n" +
        "install and uninstall need administrator rights (they ask for them).\n";

    private const string ConsentKeyword = "consent";

    public static AgentArgs Parse(IReadOnlyList<string> args)
    {
        if (args.Count == 0) return new AgentArgs(AgentCommand.Launch, ForwardedArgs: []);

        if (args.Any(a => a.StartsWith("--mode=helper", StringComparison.OrdinalIgnoreCase) || string.Equals(a, "--mode", StringComparison.OrdinalIgnoreCase)))
        {
            if (TryParseHelperArguments(args, out var parentPid, out var pipeName, out var clientSid))
                return new AgentArgs(AgentCommand.Helper, ParentPid: parentPid, PipeName: pipeName, ClientSid: clientSid);
            return Fail("Invalid helper arguments.");
        }

        var verb = args[0].Trim().ToLowerInvariant();
        if (verb == "--self-check")
        {
            return args.Count == 1
                ? new AgentArgs(AgentCommand.Run, SelfCheck: true)
                : Fail($"Unexpected argument '{args[1]}'.");
        }

        if (verb == "--launch")
        {
            var forwarded = args.Skip(1).ToList();
            return new AgentArgs(AgentCommand.Launch, ForwardedArgs: forwarded);
        }

        AgentCommand command;
        switch (verb)
        {
            case "install": command = AgentCommand.Install; break;
            case "uninstall": command = AgentCommand.Uninstall; break;
            case "remote-uninstall": command = AgentCommand.RemoteUninstall; break;
            case "status": command = AgentCommand.Status; break;
            case "run": command = AgentCommand.Run; break;
            case ConsentKeyword: command = AgentCommand.Consent; break;
            case "simulate": command = AgentCommand.Simulate; break;
            case "simulate-install": command = AgentCommand.SimulateInstall; break;
            case "simulate-uninstall": command = AgentCommand.SimulateUninstall; break;
            // Internal: started by the agent in the signed-in user's session; the exit code is the seconds since the last input.
            case "idle": return new AgentArgs(AgentCommand.Idle);
            // Internal: started by the agent in the signed-in user's session to show the taskbar icon while connected to the relay.
            case "tray": command = AgentCommand.Tray; break;
            case "help" or "-h" or "--help" or "/?" or "-?": return new AgentArgs(AgentCommand.Help);
            default:
                if (verb.StartsWith('-'))
                {
                    // Parameter meant for Host (e.g. -u=..., --voice, etc.)
                    return new AgentArgs(AgentCommand.Launch, ForwardedArgs: args.ToArray());
                }
                return Fail($"Unknown command '{args[0]}'.");
        }

        var result = new AgentArgs(command);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        string? fromMsiRaw = null;
        string? serverRaw = null;
        string? keyRaw = null;
        string? consentRaw = null;
        string? lifetimeRaw = null;
        string? groupRaw = null;
        string? planRaw = null;
        string? portalRaw = null;

        for (var i = 1; i < args.Count; i++)
        {
            var a = args[i];
            if (!a.StartsWith("--", StringComparison.Ordinal) || a.Length < 3) return Fail($"Unexpected argument '{a}'.");
            var eq = a.IndexOf('=');
            var name = (eq < 0 ? a[2..] : a[2..eq]).ToLowerInvariant();
            var value = eq < 0 ? null : a[(eq + 1)..];
            if (!seen.Add(name)) return Fail($"--{name} is given more than once.");
            if (!Allowed(command, name)) return Fail($"--{name} isn't an option of '{verb}'.");

            if (name == "pause")
            {
                if (value is not null) return Fail("--pause takes no value.");
                result = result with { Pause = true };
                continue;
            }
            if (name == "self-check")
            {
                if (value is not null) return Fail("--self-check takes no value.");
                result = result with { SelfCheck = true };
                continue;
            }
            if (name == "notify-ready")
            {
                if (value is not null) return Fail("--notify-ready takes no value.");
                result = result with { NotifyReady = true };
                continue;
            }
            if (name is "remove-app" or "remove-agent" or "remove-saved-state")
            {
                if (value is not null) return Fail($"--{name} takes no value.");
                result = name switch
                {
                    "remove-app" => result with { RemoveApp = true },
                    "remove-agent" => result with { RemoveAgent = true },
                    _ => result with { RemoveSavedState = true },
                };
                continue;
            }
            if (value is null) return Fail($"--{name} needs a value (--{name}=...).");

            switch (name)
            {
                case "from-msi":
                    fromMsiRaw = value;
                    break;
                case "server":
                    serverRaw = value;
                    break;
                case "key":
                    keyRaw = value;
                    break;
                case ConsentKeyword:
                    consentRaw = value;
                    break;
                case "lifetime":
                    lifetimeRaw = value;
                    break;
                case "group":
                    groupRaw = value;
                    break;
                case "plan":
                    planRaw = value;
                    break;
                case "portal":
                    portalRaw = value;
                    break;
                case "requester":
                    result = result with { Requester = CleanRequester(value) };
                    break;
                case "config":
                    if (!IsFullPath(value)) return Fail("--config must be the full path of the simulated PC's agent.json.");
                    result = result with { ConfigPath = value };
                    break;
                case "name":
                    var simName = CleanRequester(value);
                    if (simName.Length == 0) return Fail("--name must have printable characters.");
                    result = result with { SimulationName = simName };
                    break;
                case "recording":
                    if (!IsFullPath(value)) return Fail("--recording must be a full folder path.");
                    result = result with { SimulationRecording = value };
                    break;
                case "state":
                    if (!IsFullPath(value)) return Fail("--state must be a full folder path.");
                    result = result with { SimulationState = value };
                    break;
                case "timeout":
                    if (!int.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var t)
                        || t < MinConsentTimeoutSeconds || t > MaxConsentTimeoutSeconds)
                        return Fail($"--timeout must be {MinConsentTimeoutSeconds} to {MaxConsentTimeoutSeconds} seconds.");
                    result = result with { TimeoutSeconds = t };
                    break;
            }
        }

        var fromMsi = fromMsiRaw is not null;
        if (fromMsi)
        {
            if (!AgentMsiParameters.TryParseFileName(fromMsiRaw, out var msiMeta, out var msiError))
                return Fail(msiError ?? "Invalid --from-msi value.");

            result = result with { FromMsi = true };
            if (msiMeta is not null)
            {
                result = result with
                {
                    Server = msiMeta.Server,
                    Key = msiMeta.Key,
                    Consent = msiMeta.Consent,
                    Lifetime = msiMeta.Lifetime,
                    Plan = msiMeta.Plan,
                    Portal = msiMeta.Plan is null ? null : msiMeta.Portal,
                };
            }
        }

        if (serverRaw is not null && (!fromMsi || !string.IsNullOrWhiteSpace(serverRaw)))
        {
            if (!TryNormalizeServer(serverRaw, out var server)) return Fail($"--server must be an https:// address, not '{serverRaw}'.");
            result = result with { Server = server };
        }

        if (keyRaw is not null && (!fromMsi || !string.IsNullOrWhiteSpace(keyRaw)))
        {
            var trimmedKey = keyRaw.Trim();
            if (trimmedKey.Length == 0 || trimmedKey.Length > 256 || trimmedKey.Any(char.IsControl))
                return Fail("--key must be 1 to 256 printable characters.");
            result = result with { Key = trimmedKey };
        }

        if (consentRaw is not null && (!fromMsi || !string.IsNullOrWhiteSpace(consentRaw)))
        {
            ConsentCeiling? c = consentRaw.Trim().ToLowerInvariant() switch { "ask" => ConsentCeiling.Ask, "unattended" => ConsentCeiling.Unattended, _ => null };
            if (c is null) return Fail("--consent must be ask or unattended.");
            result = result with { Consent = c };
        }

        if (lifetimeRaw is not null && (!fromMsi || !string.IsNullOrWhiteSpace(lifetimeRaw)))
        {
            AgentLifetime? l = lifetimeRaw.Trim().ToLowerInvariant() switch { "persistent" => AgentLifetime.Persistent, "session" => AgentLifetime.Session, _ => null };
            if (l is null) return Fail("--lifetime must be persistent or session.");
            result = result with { Lifetime = l };
        }

        if (groupRaw is not null && (!fromMsi || !string.IsNullOrWhiteSpace(groupRaw)))
        {
            var group = AgentLayout.NormalizeShopGroup(groupRaw);
            if (group is null) return Fail("--group must be a shop code of 1 to 64 characters, without quotes or slashes.");
            result = result with { Group = group };
        }

        if (planRaw is not null)
        {
            if (!string.Equals(planRaw.Trim(), AgentMsiParameters.HomeMode, StringComparison.OrdinalIgnoreCase))
                return Fail($"--plan must be {AgentMsiParameters.HomeMode}.");
            result = result with { Plan = AgentMsiParameters.HomeMode, Portal = result.Portal ?? DefaultPortal };
        }

        if (portalRaw is not null)
        {
            if (result.Plan is null) return Fail("--portal goes with --plan=home.");
            if (!TryNormalizeServer(portalRaw, out var portal)) return Fail($"--portal must be an https:// address, not '{portalRaw}'.");
            result = result with { Portal = portal };
        }

        // The $9 plan's Agent belongs to no shop: a key or shop given with it would be ignored, so say so instead.
        if (result.Plan is not null && (!string.IsNullOrWhiteSpace(result.Key) || result.Group is not null))
            return Fail("--plan=home installs an Agent without a shop: leave out --key and --group.");

        if (command is AgentCommand.Simulate or AgentCommand.SimulateUninstall && result.ConfigPath is null)
            return Fail($"'{verb}' needs --config=<the simulated PC's agent.json>.");
        if (command == AgentCommand.SimulateInstall && result.SimulationRecording is null)
            return Fail("'simulate-install' needs --recording=<folder>.");

        return result;

        static AgentArgs Fail(string error) => new(AgentCommand.Help, Error: error);
        static bool IsFullPath(string v) => v.Trim().Length > 0 && Path.IsPathFullyQualified(v.Trim());
    }

    private static bool Allowed(AgentCommand command, string option) => command switch
    {
        AgentCommand.Install => option is "server" or "key" or "group" or ConsentKeyword or "lifetime" or "from-msi" or "pause" or "plan" or "portal",
        AgentCommand.Uninstall => option is "pause",
        AgentCommand.RemoteUninstall => option is "remove-app" or "remove-agent" or "remove-saved-state",
        AgentCommand.Run => option is "self-check",
        AgentCommand.Consent => option is "requester" or "timeout",
        AgentCommand.Tray => option is "notify-ready",
        AgentCommand.Simulate => option is "config",
        AgentCommand.SimulateInstall => option is "name" or "recording" or "state" or "server" or "key" or "group" or ConsentKeyword,
        AgentCommand.SimulateUninstall => option is "config" or "remove-saved-state",
        _ => false,
    };

    /// <summary>Accepts an absolute https URL without user info, query or fragment; returns it without a trailing slash.
    /// Plain http is accepted only for a loopback address (a relay on the same PC, for testing).</summary>
    public static bool TryNormalizeServer(string? value, out string server)
    {
        server = "";
        if (string.IsNullOrWhiteSpace(value)) return false;
        if (!Uri.TryCreate(value.Trim(), UriKind.Absolute, out var uri)) return false;
        var schemeOk = uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback);
        if (!schemeOk || uri.UserInfo.Length > 0 || uri.Query.Length > 0 || uri.Fragment.Length > 0 || uri.Host.Length == 0) return false;
        server = uri.GetLeftPart(UriPartial.Path).TrimEnd('/');
        return true;
    }

    /// <summary>The remote user's display name as shown in the consent prompt: printable, no quotes, at most <see cref="MaxRequesterLength"/> characters.</summary>
    public static string CleanRequester(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "";
        var chars = name.Where(ch => !char.IsControl(ch) && ch != '"').ToArray();
        var s = string.Join(' ', new string(chars).Split(' ', StringSplitOptions.RemoveEmptyEntries));
        return s.Length > MaxRequesterLength ? s[..MaxRequesterLength].TrimEnd() : s;
    }

    public static bool TryParseHelperArguments(
        IReadOnlyList<string> args,
        out int parentPid,
        out string pipeName,
        out string? clientSid)
    {
        parentPid = 0;
        pipeName = "";
        clientSid = null;
        string? mode = null;

        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            if (TryReadOption(args, ref i, "--mode", out var m))
                mode = m;
            else if (TryReadOption(args, ref i, "--parent-pid", out var pidText) && int.TryParse(pidText, out var parsedPid))
                parentPid = parsedPid;
            else if (TryReadOption(args, ref i, "--pipe", out var p))
                pipeName = p;
            else if (TryReadOption(args, ref i, "--client-sid", out var sid))
                clientSid = sid;
        }

        return string.Equals(mode, "helper", StringComparison.OrdinalIgnoreCase)
            && parentPid > 0
            && !string.IsNullOrWhiteSpace(pipeName)
            && !pipeName.Contains('\\')
            && !pipeName.Contains('/');
    }

    private static bool TryReadOption(IReadOnlyList<string> args, ref int index, string prefix, out string value)
    {
        var current = args[index];
        var eqPrefix = prefix + "=";
        if (current.StartsWith(eqPrefix, StringComparison.OrdinalIgnoreCase))
        {
            value = current[eqPrefix.Length..].Trim();
            return true;
        }
        if (string.Equals(current, prefix, StringComparison.OrdinalIgnoreCase) && index + 1 < args.Count)
        {
            index++;
            value = args[index].Trim();
            return true;
        }
        value = "";
        return false;
    }
}
