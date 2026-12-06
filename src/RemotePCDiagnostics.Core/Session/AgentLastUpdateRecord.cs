using System.Text.Json;

namespace RemotePCDiagnostics.Core.Session;

/// <summary>
/// The last <c>update_rpcd</c> attempt, kept in the agent data folder (the same admin-only write as <c>agent.json</c>,
/// in its own file). Setup stops the agent that started the install, so this is what the restarted service reports.
/// <see cref="Outcome"/> is <see cref="Succeeded"/>, <see cref="Failed"/>, or <see cref="Refused"/>.
/// </summary>
public sealed record AgentLastUpdateRecord
{
    public const string Succeeded = "succeeded";
    public const string Failed = "failed";
    public const string Refused = "refused";

    public string RequestId { get; init; } = "";
    public string? Channel { get; init; }
    public string? FromVersion { get; init; }
    public string? ToVersion { get; init; }
    /// <summary><see cref="Succeeded"/>, <see cref="Failed"/>, or <see cref="Refused"/>.</summary>
    public string Outcome { get; init; } = "";
    public int? SetupExitCode { get; init; }
    public int? AgentMsiExitCode { get; init; }
    public DateTimeOffset StartedAt { get; init; }
    public DateTimeOffset FinishedAt { get; init; }
    /// <summary>The installed app version read when the attempt finished.</summary>
    public string? AppVersion { get; init; }
    /// <summary>The installed agent service version read when the attempt finished. Empty when no agent service was installed.</summary>
    public string? AgentVersion { get; init; }

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public string ToJson() => JsonSerializer.Serialize(this, Json);

    public static AgentLastUpdateRecord? Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return null;
        try
        {
            var record = JsonSerializer.Deserialize<AgentLastUpdateRecord>(json, Json);
            if (record is null || string.IsNullOrWhiteSpace(record.RequestId) || !IsOutcome(record.Outcome))
                return null;
            return record with
            {
                StartedAt = record.StartedAt.ToUniversalTime(),
                FinishedAt = record.FinishedAt.ToUniversalTime(),
            };
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static bool IsOutcome(string? outcome) =>
        outcome is Succeeded or Failed or Refused;

    /// <summary>
    /// A terminal snapshot becomes the stored result. <see cref="Succeeded"/> is only the install that landed:
    /// the app and, when an agent service was installed, the agent both equal <see cref="RpcdUpdateStatus.NewVersion"/>,
    /// and Setup and the Agent MSI both exited 0. <see cref="RpcdUpdateStages.AlreadyUpToDate"/>, a refusal, and a
    /// cancel did not install anything, so they are <see cref="Refused"/>.
    /// </summary>
    public static AgentLastUpdateRecord? FromStatus(RpcdUpdateStatus status, string? appVersion, string? agentVersion, DateTimeOffset finishedAt)
    {
        if (!status.Terminal || string.IsNullOrWhiteSpace(status.RequestId))
            return null;
        var outcome = OutcomeOf(status);
        if (outcome is null)
            return null;
        var started = status.StartedUtc == default ? status.UpdatedUtc : status.StartedUtc;
        if (started == default)
            started = finishedAt;
        return new AgentLastUpdateRecord
        {
            RequestId = status.RequestId.Trim(),
            Channel = string.IsNullOrWhiteSpace(status.Channel) ? null : status.Channel.Trim(),
            FromVersion = BlankToNull(status.OldVersion),
            ToVersion = BlankToNull(status.NewVersion),
            Outcome = outcome,
            SetupExitCode = status.InstallerExitCode,
            AgentMsiExitCode = status.UpdateAgent ? status.AgentMsiExitCode : null,
            StartedAt = started.ToUniversalTime(),
            FinishedAt = finishedAt.ToUniversalTime(),
            AppVersion = BlankToNull(appVersion) ?? BlankToNull(status.NewVersion),
            AgentVersion = status.UpdateAgent ? BlankToNull(agentVersion) ?? BlankToNull(status.AgentVersion) : null,
        };
    }

    /// <summary>
    /// True when an install that updates the agent service may be called succeeded: both versions equal the target
    /// and both exit codes are 0. A missing exit code is not 0.
    /// </summary>
    public static bool InstalledAgentMatches(RpcdUpdateStatus status, string? appVersion, string? agentVersion)
    {
        var target = status.NewVersion ?? "";
        return status.InstallerExitCode == 0
            && status.AgentMsiExitCode == 0
            && RpcdGitHubRelease.SameBuild(appVersion, target)
            && RpcdGitHubRelease.SameBuild(agentVersion, target);
    }

    public static string? OutcomeOf(RpcdUpdateStatus status)
    {
        if (!status.Terminal)
            return null;
        if (status.Stage == RpcdUpdateStages.Succeeded)
            return Succeeded;
        if (status.Stage is RpcdUpdateStages.Refused or RpcdUpdateStages.Cancelled or RpcdUpdateStages.AlreadyUpToDate)
            return Refused;
        return Failed;
    }

    private static string? BlankToNull(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
