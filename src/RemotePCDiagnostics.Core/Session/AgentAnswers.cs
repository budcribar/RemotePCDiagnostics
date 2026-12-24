using System.Text.Json;
using RemotePCDiagnostics.Core.Drivers;

namespace RemotePCDiagnostics.Core.Session;

/// <summary>
/// The answers of the Agent's actions that have no model of their own elsewhere. Inside the Agent and inside the app an action's answer
/// is JSON in <see cref="Osquery.ProcessResult.StdOut"/>; between the two it is a typed detail of the contract, built from these records.
/// </summary>
public static class AgentAnswers
{
    private static readonly JsonSerializerOptions CamelCase = new(JsonSerializerDefaults.Web);

    public static string ToJson<T>(T answer) => JsonSerializer.Serialize(answer, answer is ICamelCaseAnswer ? CamelCase : null);

    /// <summary>The answer in <paramref name="json"/>, or null when it isn't an object of that kind.</summary>
    public static T? Parse<T>(string? json) where T : class
    {
        if (string.IsNullOrWhiteSpace(json) || !json.AsSpan().TrimStart().StartsWith("{")) return null;
        try { return JsonSerializer.Deserialize<T>(json, CamelCase); }
        catch (JsonException) { return null; }
    }

    private interface ICamelCaseAnswer;

    public sealed record CleanTemp(int RemovedFiles, long FreedBytes);

    public sealed record StoppedProcess(long FreedMemoryBytes);

    /// <summary><see cref="AgentWindowsUpdate.InstallAll"/>. <paramref name="InstallResult"/> is -1 when nothing was installed.</summary>
    public sealed record WindowsUpdates(int Count, int Installed, int InstallResult, int HResult, bool RebootRequired, IReadOnlyList<string>? Titles, string? Error = null);

    public sealed record DotNetSdk(string? SdkVersion, string? InstallDir, bool AlreadyInstalled, int? ExitCode = null);

    public sealed record RestorePoint(bool Created, int Count);

    public sealed record VendorDriverStaged(string? Vendor, string? PackageId, long StagedBytes, string? Sha256) : ICamelCaseAnswer;

    public sealed record VendorDriverInstalled(
        string? Vendor,
        string? PackageId,
        int ExitCode,
        bool RebootRequired,
        string? Method,
        string? ForceDiagnostic,
        bool SetupApiInspected = false,
        string? Outcome = null,
        string? OutcomeReason = null,
        IReadOnlyList<string>? RebootComponents = null,
        IReadOnlyList<VendorInfInstallResult>? InfResults = null,
        IReadOnlyList<VendorPnpUtilCall>? PnputilCalls = null) : ICamelCaseAnswer;
}
