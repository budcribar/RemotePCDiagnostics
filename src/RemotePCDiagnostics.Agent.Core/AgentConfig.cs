using System.Text.Json;
using System.Text.Json.Serialization;

namespace RemotePCDiagnostics.Agent.Core;

/// <summary><c>%ProgramData%\RemotePCDiagnostics\agent.json</c>, written by <c>install</c> (only Administrators and SYSTEM can change it).</summary>
public sealed class AgentConfig
{
    [JsonPropertyName("machineId")] public string MachineId { get; set; } = "";
    [JsonPropertyName("server")] public string Server { get; set; } = AgentCommandLine.DefaultServer;
    [JsonPropertyName("key")] public string Key { get; set; } = "";
    /// <summary><c>ask</c> or <c>unattended</c>.</summary>
    [JsonPropertyName("consent")] public string Consent { get; set; } = "ask";
    /// <summary><c>persistent</c> or <c>session</c>.</summary>
    [JsonPropertyName("lifetime")] public string Lifetime { get; set; } = "persistent";
    /// <summary>Shop group slug when <c>--group</c> or a later launch supplied one. Empty when unknown. Not the enrollment key.</summary>
    [JsonPropertyName("group")] public string Group { get; set; } = "";
    /// <summary>Per-agent token assigned by the relay authority on first enrollment and presented on every subsequent connect.</summary>
    [JsonPropertyName("agentToken")] public string AgentToken { get; set; } = "";
    /// <summary>
    /// <c>home</c> for the $9 one-PC plan's Agent: it belongs to no shop, never connects to the relay, and serves this PC's app only once
    /// it holds a valid license for this PC from <see cref="Portal"/>. Null for a shop's Agent.
    /// </summary>
    [JsonPropertyName("plan")][JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Plan { get; set; }
    /// <summary>The Portal a <see cref="Plan"/> Agent fetches its license from. Null for a shop's Agent.</summary>
    [JsonPropertyName("portal")][JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Portal { get; set; }
    /// <summary>Set only for a simulated PC's Agent (<see cref="AgentSimulation"/>); null for a real one.</summary>
    [JsonPropertyName("simulation")][JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public AgentSimulationSettings? Simulation { get; set; }

    /// <summary>Anything other than an explicit "unattended" means ask (the safe reading of a damaged file).</summary>
    [JsonIgnore] public ConsentCeiling ConsentCeiling => string.Equals(Consent, "unattended", StringComparison.OrdinalIgnoreCase) ? ConsentCeiling.Unattended : ConsentCeiling.Ask;
    /// <summary>The $9 one-PC plan's Agent (<see cref="Plan"/>), and not a shop's: an enrollment key always wins.</summary>
    [JsonIgnore] public bool IsHomePlan => string.Equals(Plan, AgentMsiParameters.HomeMode, StringComparison.Ordinal) && string.IsNullOrWhiteSpace(Key);
    [JsonIgnore] public AgentLifetime AgentLifetime => string.Equals(Lifetime, "session", StringComparison.OrdinalIgnoreCase) ? AgentLifetime.Session : AgentLifetime.Persistent;

    public static string ConsentText(ConsentCeiling c) => c == ConsentCeiling.Unattended ? "unattended" : "ask";
    public static string LifetimeText(AgentLifetime l) => l == AgentLifetime.Session ? "session" : "persistent";

    /// <summary>Parses agent.json; null when it's missing, not JSON, or has no valid machine id.</summary>
    public static AgentConfig? Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            var c = JsonSerializer.Deserialize(json, AgentJsonContext.Default.AgentConfig);
            if (c is null || !Guid.TryParse(c.MachineId, out var id) || id == Guid.Empty) return null;
            c.MachineId = id.ToString("D");
            if (!AgentCommandLine.TryNormalizeServer(c.Server, out var server)) server = AgentCommandLine.DefaultServer;
            c.Server = server;
            c.Key ??= "";
            c.Consent = ConsentText(c.ConsentCeiling);
            c.Lifetime = LifetimeText(c.AgentLifetime);
            c.Group = AgentLayout.NormalizeShopGroup(c.Group) ?? "";
            c.AgentToken = (c.AgentToken ?? "").Trim();
            c.Plan = string.Equals(c.Plan?.Trim(), AgentMsiParameters.HomeMode, StringComparison.OrdinalIgnoreCase) ? AgentMsiParameters.HomeMode : null;
            c.Portal = c.Plan is null ? null
                : AgentCommandLine.TryNormalizeServer(c.Portal, out var portal) ? portal : AgentCommandLine.DefaultPortal;
            return c;
        }
        catch (JsonException) { return null; }
    }

    public string ToJson() => JsonSerializer.Serialize(this, AgentJsonContext.Default.AgentConfig);

    /// <summary>
    /// Stable machine identifier for the agent on this Windows installation.
    /// Uses HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid so reinstalls and service updates
    /// maintain the same identity on the admin relay portal instead of creating duplicate computer entries.
    /// </summary>
    public static Guid ResolveDefaultMachineId()
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
                var val = key?.GetValue("MachineGuid") as string;
                if (Guid.TryParse(val, out var guid) && guid != Guid.Empty)
                    return guid;
            }
            catch
            {
                // Fall back to random Guid if registry access fails
            }
        }
        return Guid.NewGuid();
    }

    /// <summary>
    /// The configuration <c>install</c> writes: the machine id is kept from an existing file (so a reinstall is the same computer on
    /// the admin site), options given on the command line win, then the existing values, then the defaults (consent ask, persistent).
    /// <para>
    /// Installing the $9 plan's Agent (<see cref="AgentArgs.Plan"/>) over a shop's drops the shop's key, and installing a shop's (a key
    /// given) over the $9 plan's drops the plan: one PC belongs to a shop or to its owner, not both.
    /// </para>
    /// </summary>
    public static AgentConfig ForInstall(AgentConfig? existing, AgentArgs args, Guid? fallbackMachineId = null)
    {
        var server = args.Server ?? existing?.Server ?? AgentCommandLine.DefaultServer;
        var key = args.Plan is not null ? "" : args.Key ?? existing?.Key ?? "";
        var plan = args.Plan ?? (string.IsNullOrWhiteSpace(args.Key) ? existing?.Plan : null);
        var portal = plan is null ? null : args.Portal ?? existing?.Portal ?? AgentCommandLine.DefaultPortal;
        var keepToken = existing != null
            && string.Equals(server, existing.Server, StringComparison.OrdinalIgnoreCase)
            && string.Equals(key, existing.Key, StringComparison.Ordinal);
        return new()
        {
            MachineId = existing?.MachineId ?? (fallbackMachineId ?? ResolveDefaultMachineId()).ToString("D"),
            Server = server,
            Key = key,
            Consent = ConsentText(args.Consent ?? existing?.ConsentCeiling ?? ConsentCeiling.Ask),
            Lifetime = LifetimeText(args.Lifetime ?? existing?.AgentLifetime ?? AgentLifetime.Persistent),
            Group = args.Plan is not null ? "" : AgentLayout.NormalizeShopGroup(args.Group) ?? AgentLayout.NormalizeShopGroup(existing?.Group) ?? "",
            AgentToken = args.Plan is not null ? "" : keepToken ? (existing!.AgentToken ?? "").Trim() : "",
            Plan = plan,
            Portal = portal,
        };
    }
}

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(AgentConfig))]
[JsonSerializable(typeof(AgentCredential))]
[JsonSerializable(typeof(ReleaseManifest))]
[JsonSerializable(typeof(AgentLinkStatus))]
[JsonSerializable(typeof(AgentHostWatchState))]
[JsonSerializable(typeof(ActiveSessionInfo))]
[JsonSerializable(typeof(AppRelaunchFile.Request))]
public partial class AgentJsonContext : JsonSerializerContext;
