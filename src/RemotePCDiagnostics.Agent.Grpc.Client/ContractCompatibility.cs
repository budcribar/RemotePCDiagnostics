using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Localization;

namespace RemotePCDiagnostics.Agent.Grpc.Client;

/// <summary>
/// Result classification of checking <see cref="AgentStatus.ContractVersion"/> against the client's required version.
/// </summary>
public enum ContractCompatibilityStatus
{
    /// <summary>The Agent's contract version matches the required version.</summary>
    Compatible = 0,
    /// <summary>The Agent's contract version is below what the caller requires; prompt the user to update the Agent.</summary>
    AgentTooOld = 1,
    /// <summary>The Agent's contract version is newer than the client's baseline (additive-only evolution).</summary>
    AgentNewer = 2,
    /// <summary>Status was null or reported an invalid contract version (0).</summary>
    Invalid = 3,
}

/// <summary>
/// Outcome of checking <see cref="AgentStatus.ContractVersion"/> compatibility.
/// </summary>
public sealed record ContractCompatibilityResult(
    ContractCompatibilityStatus Status,
    uint RequiredVersion,
    uint ActualVersion,
    bool IsCompatible,
    string Message);

/// <summary>
/// Helpers for validating <see cref="AgentStatus"/> contract version, optional capabilities, and restart detection.
/// </summary>
public static class ContractCompatibility
{
    /// <summary>Contract version matching <c>Protos/agent_control.proto</c> (v1).</summary>
    public const uint CurrentContractVersion = 1;

    /// <summary>
    /// The oldest contract this app still talks to: what connecting requires. It stays put when <see cref="CurrentContractVersion"/> goes
    /// up, because an Agent the app won't connect to can't be asked to update itself. Code that needs a newer Agent checks for that
    /// version itself (<see cref="Check"/> with a <c>requiredVersion</c>). Raise it only to drop old Agents on purpose.
    /// </summary>
    public const uint MinimumContractVersion = 1;

    /// <summary>
    /// Checks whether <paramref name="status"/> satisfies <paramref name="requiredVersion"/>.
    /// Per <c>agent_control.proto</c>, an Agent below the required version gets an "update the Agent" outcome rather than a failed RPC.
    /// </summary>
    public static ContractCompatibilityResult Check(AgentStatus? status, uint requiredVersion = MinimumContractVersion)
    {
        if (requiredVersion == 0)
            throw new ArgumentOutOfRangeException(nameof(requiredVersion), "Required contract version must be >= 1.");

        if (status is null)
        {
            return new ContractCompatibilityResult(
                ContractCompatibilityStatus.Invalid,
                requiredVersion,
                ActualVersion: 0,
                IsCompatible: false,
                Message: "Agent status was missing.");
        }

        var actual = status.ContractVersion;
        if (actual == 0)
        {
            return new ContractCompatibilityResult(
                ContractCompatibilityStatus.Invalid,
                requiredVersion,
                ActualVersion: 0,
                IsCompatible: false,
                Message: CoreText.L("Agent.Contract.InvalidZero"));
        }

        if (actual < requiredVersion)
        {
            return new ContractCompatibilityResult(
                ContractCompatibilityStatus.AgentTooOld,
                requiredVersion,
                actual,
                IsCompatible: false,
                Message: CoreText.L("Agent.Contract.TooOld", actual, requiredVersion));
        }

        if (actual == requiredVersion)
        {
            return new ContractCompatibilityResult(
                ContractCompatibilityStatus.Compatible,
                requiredVersion,
                actual,
                IsCompatible: true,
                Message: CoreText.L("Agent.Contract.Compatible", actual));
        }

        return new ContractCompatibilityResult(
            ContractCompatibilityStatus.AgentNewer,
            requiredVersion,
            actual,
            IsCompatible: true,
            Message: CoreText.L("Agent.Contract.Newer", actual, requiredVersion));
    }

    /// <summary>
    /// Checks whether the Agent advertised an optional capability (e.g. <c>"firmware.fwupd"</c>).
    /// </summary>
    public static bool HasCapability(AgentStatus? status, string capability)
    {
        if (status is null || string.IsNullOrWhiteSpace(capability))
            return false;

        foreach (var entry in status.Capabilities)
        {
            if (string.Equals(entry, capability, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    /// <summary>
    /// Returns <c>true</c> when <see cref="AgentStatus.StartedAt"/> differs between two snapshots,
    /// indicating the Agent restarted (so in-memory operation history may have been lost).
    /// </summary>
    public static bool DidAgentRestart(AgentStatus? previous, AgentStatus? current)
    {
        if (previous?.StartedAt is null || current?.StartedAt is null)
            return false;

        return previous.StartedAt != current.StartedAt;
    }
}
