using RemotePCDiagnostics.Core.Platform;
using static RemotePCDiagnostics.Commands.DiagnosticQuerySupport;

namespace RemotePCDiagnostics.Commands;

/// <summary>
/// Fallback <see cref="IDiagnosticsQueryCommands"/> for operating systems that do not yet have a dedicated implementation
/// (for example, macOS before <c>MacOsDiagnosticsQueryCommands</c> is added).
/// </summary>
public sealed class UnsupportedDiagnosticsQueryCommands(PlatformKind platform) : IDiagnosticsQueryCommands
{
    private Task<DiagnosticsQueryReply> NotSupported() =>
        Task.FromResult(Unavailable($"Focused read-only diagnostic queries are not yet implemented for {platform}."));

    public Task<DiagnosticsQueryReply> EventsBreakdownAsync(EventsBreakdownRequest request, CancellationToken cancellationToken) => NotSupported();
    public Task<DiagnosticsQueryReply> ProgramsListAsync(ProgramsListRequest request, CancellationToken cancellationToken) => NotSupported();
    public Task<DiagnosticsQueryReply> DriversLookupAsync(DriversLookupRequest request, CancellationToken cancellationToken) => NotSupported();
    public Task<DiagnosticsQueryReply> ProcessesMemoryAsync(ProcessesMemoryRequest request, CancellationToken cancellationToken) => NotSupported();
    public Task<DiagnosticsQueryReply> CrashesDetailsAsync(CrashesDetailsRequest request, CancellationToken cancellationToken) => NotSupported();
    public Task<DiagnosticsQueryReply> PackagesListAsync(PackagesListRequest request, CancellationToken cancellationToken) => NotSupported();
    public Task<DiagnosticsQueryReply> UpdatesLogAsync(UpdatesLogRequest request, CancellationToken cancellationToken) => NotSupported();
    public Task<DiagnosticsQueryReply> ReliabilityHistoryAsync(ReliabilityHistoryRequest request, CancellationToken cancellationToken) => NotSupported();
    public Task<DiagnosticsQueryReply> StartupListAsync(StartupListRequest request, CancellationToken cancellationToken) => NotSupported();
    public Task<DiagnosticsQueryReply> PowerRequestsAsync(PowerRequestsRequest request, CancellationToken cancellationToken) => NotSupported();
    public Task<DiagnosticsQueryReply> RpcdLogsAsync(RpcdLogsRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(RpcdLogReader.Read(request));
}
