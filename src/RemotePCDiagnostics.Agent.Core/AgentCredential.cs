using System.Text.Json;
using System.Text.Json.Serialization;

namespace RemotePCDiagnostics.Agent.Core;

/// <summary>
/// <c>%ProgramData%\RemotePCDiagnostics\agent-credential.json</c>: a copy of the per-agent token the relay issued, kept when the agent
/// is uninstalled (agent.json, which holds the enrollment key, is removed then). Admin requires the token once a computer has
/// presented it, so without this copy uninstalling and reinstalling RPCD locked the computer out until the shop pressed Reset.
/// Only Administrators and SYSTEM can read or change it, like agent.json. A shop Reset in Admin makes the copy worthless.
/// </summary>
public sealed class AgentCredential
{
    [JsonPropertyName("machineId")] public string MachineId { get; set; } = "";
    [JsonPropertyName("server")] public string Server { get; set; } = "";
    [JsonPropertyName("agentToken")] public string AgentToken { get; set; } = "";

    /// <summary>The credential worth keeping for <paramref name="config"/>; null when it has no token.</summary>
    public static AgentCredential? From(AgentConfig config) =>
        string.IsNullOrWhiteSpace(config.AgentToken)
            ? null
            : new() { MachineId = config.MachineId, Server = config.Server, AgentToken = config.AgentToken.Trim() };

    /// <summary>Parses the file; null when it is missing, damaged, or has no machine id or token.</summary>
    public static AgentCredential? Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            var c = JsonSerializer.Deserialize(json, AgentJsonContext.Default.AgentCredential);
            if (c is null || !Guid.TryParse(c.MachineId, out var id) || id == Guid.Empty || string.IsNullOrWhiteSpace(c.AgentToken))
                return null;
            c.MachineId = id.ToString("D");
            c.Server = (c.Server ?? "").Trim();
            c.AgentToken = c.AgentToken.Trim();
            return c;
        }
        catch (JsonException) { return null; }
    }

    public string ToJson() => JsonSerializer.Serialize(this, AgentJsonContext.Default.AgentCredential);

    /// <summary>
    /// Gives a freshly written install configuration its saved token back when it has none: same computer (machine id) and the same
    /// relay. The token belongs to one machine id at one relay, so a credential from another computer or relay is never used.
    /// The enrollment key may differ (a new installer from the same shop): Admin checks the shop on its own and refuses a token
    /// presented to another shop. Returns true when the token was restored.
    /// </summary>
    public static bool Restore(AgentConfig config, AgentCredential? saved)
    {
        if (saved is null || !string.IsNullOrWhiteSpace(config.AgentToken))
            return false;
        if (!string.Equals(saved.MachineId, config.MachineId, StringComparison.OrdinalIgnoreCase))
            return false;
        if (!string.Equals(saved.Server, config.Server, StringComparison.OrdinalIgnoreCase))
            return false;
        config.AgentToken = saved.AgentToken;
        return true;
    }
}
