// Typed read-only diagnostic query app messages (AT-19) sent from Admin MCP tools to RPCD without opening browser pages.
// Admin keeps an exact copy at RemoteWebViewAdmin/AiTechnician/Commands/DiagnosticsQueryCommandsContract.cs.
// Uses only the BCL and the app-message contract attributes. Never break wire compatibility: only add optional fields.
using System.Text.Json;
using System.Text.Json.Serialization;
using PeakSWC.RemoteWebView.AppMessages;

namespace RemotePCDiagnostics.Commands;

[AppMessageContract(typeof(DiagnosticsQueryCommandsJson))]
public interface IDiagnosticsQueryCommands
{
    [AppMessage("events.breakdown", 1)]
    Task<DiagnosticsQueryReply> EventsBreakdownAsync(EventsBreakdownRequest request, CancellationToken cancellationToken);

    [AppMessage("programs.list", 1)]
    Task<DiagnosticsQueryReply> ProgramsListAsync(ProgramsListRequest request, CancellationToken cancellationToken);

    [AppMessage("drivers.lookup", 1)]
    Task<DiagnosticsQueryReply> DriversLookupAsync(DriversLookupRequest request, CancellationToken cancellationToken);

    [AppMessage("processes.memory", 1)]
    Task<DiagnosticsQueryReply> ProcessesMemoryAsync(ProcessesMemoryRequest request, CancellationToken cancellationToken);

    [AppMessage("crashes.details", 1)]
    Task<DiagnosticsQueryReply> CrashesDetailsAsync(CrashesDetailsRequest request, CancellationToken cancellationToken);

    [AppMessage("packages.list", 1)]
    Task<DiagnosticsQueryReply> PackagesListAsync(PackagesListRequest request, CancellationToken cancellationToken);

    [AppMessage("updates.log", 1)]
    Task<DiagnosticsQueryReply> UpdatesLogAsync(UpdatesLogRequest request, CancellationToken cancellationToken);

    [AppMessage("reliability.history", 1)]
    Task<DiagnosticsQueryReply> ReliabilityHistoryAsync(ReliabilityHistoryRequest request, CancellationToken cancellationToken);

    [AppMessage("startup.list", 1)]
    Task<DiagnosticsQueryReply> StartupListAsync(StartupListRequest request, CancellationToken cancellationToken);

    [AppMessage("power.requests", 1)]
    Task<DiagnosticsQueryReply> PowerRequestsAsync(PowerRequestsRequest request, CancellationToken cancellationToken);

    [AppMessage("rpcd.logs", 1)]
    Task<DiagnosticsQueryReply> RpcdLogsAsync(RpcdLogsRequest request, CancellationToken cancellationToken);
}

public static class DiagnosticsQueryOutcomes
{
    public const string Ok = "ok", Partial = "partial", InvalidArgument = "invalid_argument",
        AgentUnavailable = "agent_unavailable", Unavailable = "unavailable", CommandFailed = "command_failed";
}

/// <summary>Standard typed reply carrying a 64 KiB-budgeted JSON payload.</summary>
public sealed record DiagnosticsQueryReply(string Outcome, string? Json = null, string? Message = null);

public sealed record EventsBreakdownRequest(
    IReadOnlyList<string>? Logs = null,
    string? Provider = null,
    IReadOnlyList<int>? EventIds = null,
    IReadOnlyList<string>? Levels = null,
    int? WindowHours = null,
    string? Text = null,
    IReadOnlyList<string>? GroupBy = null,
    string? Mode = null,
    IReadOnlyList<string>? EntryIds = null,
    int? MaxMessageChars = null,
    bool ParseExceptions = true,
    int Offset = 0,
    int Limit = 40,
    bool Compact = false);

public sealed record ProgramsListRequest(
    string? Name = null,
    string? Publisher = null,
    string? InstalledSince = null,
    bool IncludeFrameworks = false,
    string? SortBy = null,
    string? SortDir = null,
    int Offset = 0,
    int Limit = 50,
    bool Compact = false);

public sealed record DriversLookupRequest(
    string? Name = null,
    string? HardwareId = null,
    string? DeviceId = null,
    int? ProblemCode = null,
    IReadOnlyList<string>? Include = null,
    int WindowDays = 7,
    int MaxLogLines = 20,
    int Offset = 0,
    int Limit = 20,
    bool Compact = false,
    string? LogFilter = null,
    int? LogOffset = null);

public sealed record ProcessesMemoryRequest(
    string? Name = null,
    string? NameGlob = null,
    double MinWorkingSetMb = 0,
    double MinPrivateMb = 0,
    int TopN = 10,
    int Offset = 0,
    string? SortBy = null,
    bool GroupByApp = true,
    int Samples = 1,
    int SampleIntervalSec = 5,
    bool IncludeDetails = false,
    bool IncludeCommandLine = false,
    bool Compact = false);

public sealed record CrashesDetailsRequest(
    string? App = null,
    string? Module = null,
    string? ExceptionCode = null,
    int WindowDays = 7,
    bool IncludeHangs = false,
    int TopN = 10,
    int Offset = 0,
    string? CrashId = null,
    bool Compact = false);

public sealed record PackagesListRequest(
    string? NameFilter = null,
    bool IncludeFrameworks = false,
    string? UserScope = null,
    IReadOnlyList<string>? Include = null,
    int WindowDays = 7,
    bool ErrorCodeOnly = true,
    int Offset = 0,
    int Limit = 25,
    bool Compact = false);

public sealed record UpdatesLogRequest(
    IReadOnlyList<string>? Sources = null,
    int WindowDays = 7,
    string? UpdateId = null,
    string? MinLevel = null,
    string? Mode = null,
    int MaxLines = 20,
    int Offset = 0,
    bool Compact = false);

public sealed record ReliabilityHistoryRequest(
    int Days = 14,
    IReadOnlyList<string>? Types = null,
    string? App = null,
    string? Mode = null,
    int Offset = 0,
    int Limit = 50,
    bool Compact = false);

public sealed record StartupListRequest(
    string? Name = null,
    IReadOnlyList<string>? Kinds = null,
    bool EnabledOnly = true,
    int Offset = 0,
    int Limit = 50,
    bool Compact = false);

public sealed record PowerRequestsRequest(
    IReadOnlyList<string>? Types = null);

public sealed record RpcdLogsRequest(
    string? Log = null,
    string? Level = null,
    string? Contains = null,
    int? SinceMinutes = null,
    int Tail = 100,
    bool Compact = false);

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(DiagnosticsQueryReply))]
[JsonSerializable(typeof(EventsBreakdownRequest))]
[JsonSerializable(typeof(ProgramsListRequest))]
[JsonSerializable(typeof(DriversLookupRequest))]
[JsonSerializable(typeof(ProcessesMemoryRequest))]
[JsonSerializable(typeof(CrashesDetailsRequest))]
[JsonSerializable(typeof(PackagesListRequest))]
[JsonSerializable(typeof(UpdatesLogRequest))]
[JsonSerializable(typeof(ReliabilityHistoryRequest))]
[JsonSerializable(typeof(StartupListRequest))]
[JsonSerializable(typeof(PowerRequestsRequest))]
[JsonSerializable(typeof(RpcdLogsRequest))]
public sealed partial class DiagnosticsQueryCommandsJson : JsonSerializerContext;
