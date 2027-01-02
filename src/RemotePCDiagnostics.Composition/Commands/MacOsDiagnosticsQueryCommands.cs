// Reference stub for a future macOS implementation of IDiagnosticsQueryCommands.
// Intentionally excluded from compilation in RemotePCDiagnostics.Composition.csproj until a macOS host exists.
// Validates that the OS-neutral contract names and parameters map cleanly onto macOS tools and logs.
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Platform;
using static RemotePCDiagnostics.Commands.DiagnosticQuerySupport;

namespace RemotePCDiagnostics.Commands;

/// <summary>
/// Planned macOS implementation of AT-19 focused read-only diagnostic query commands (<see cref="IDiagnosticsQueryCommands"/>).
/// Wire in <c>RpcdComposition.cs</c> for <see cref="PlatformKind.MacOS"/> once implemented.
/// </summary>
public sealed class MacOsDiagnosticsQueryCommands(SystemCommandRunner commands) : IDiagnosticsQueryCommands
{
    private readonly SystemCommandRunner _commands = commands;

    private static Task<DiagnosticsQueryReply> NotImplemented() =>
        Task.FromResult(Unavailable("macOS diagnostic query commands are not yet implemented."));

    // events.breakdown@1
    // Implement with: `log show --style ndjson --last <windowHours>h --predicate ...`
    // - Map `logs` ("system", "kernel", or a subsystem/process name) to unified-log predicates and `levels` to Fault/Error/Default/Info.
    // - When `ParseExceptions` is true, parse NSException, Swift fatalError, and EXC_BAD_ACCESS/SIGSEGV messages into faultingApp/exceptionType.
    // - Mask `/Users/<name>/` via DiagnosticQuerySupport.MaskUserPaths and page under 64 KiB via SerializePaged.
    public Task<DiagnosticsQueryReply> EventsBreakdownAsync(EventsBreakdownRequest request, CancellationToken cancellationToken) =>
        NotImplemented();

    // programs.list@1
    // Implement with: `system_profiler SPApplicationsDataType -json` (plus optional `brew list --versions` / `--cask`).
    // - Extract name, version, obtained_from/signed_by (publisher), lastModified (installed), arch_kind; skip system frameworks/libs unless `IncludeFrameworks`.
    // - Filter by Name (substring/glob), Publisher, InstalledSince, sort, and page via SerializePaged.
    public Task<DiagnosticsQueryReply> ProgramsListAsync(ProgramsListRequest request, CancellationToken cancellationToken) =>
        NotImplemented();

    // drivers.lookup@1
    // Implement with: `systemextensionsctl list`, `kmutil showloaded` (or `kextstat`), and `system_profiler SPUSBDataType SPPCIDataType -json` / `ioreg`.
    // - `metadata`: bundle ID, version, team ID / notarization status.
    // - `events` / `installLog`: `log show --last <windowDays>d` filtered to matched DriverKit/kext bundle IDs or device IDs.
    public Task<DiagnosticsQueryReply> DriversLookupAsync(DriversLookupRequest request, CancellationToken cancellationToken) =>
        NotImplemented();

    // processes.memory@1
    // Implement by calling shared `DiagnosticQuerySupport.ExecuteProcessMemoryAsync(request, CaptureSnapshotAsync, cancellationToken)`.
    // - Capture processes via `ps -axo pid=,comm=,rss=,vsz=,etime=,cputime=,args=` (or `top -l 1 -stats ...`) and RAM totals via `vm_stat` + `sysctl -n hw.memsize`.
    // - Redact command lines and mask `/Users/<name>/` automatically via ExecuteProcessMemoryAsync.
    public Task<DiagnosticsQueryReply> ProcessesMemoryAsync(ProcessesMemoryRequest request, CancellationToken cancellationToken) =>
        NotImplemented();

    // crashes.details@1
    // Implement by reading `.ips` (JSON header + body) and legacy `.crash` files under `/Library/Logs/DiagnosticReports` and `~/Library/Logs/DiagnosticReports`.
    // - Extract app, faulting image/module, exception/signal (e.g. EXC_BAD_ACCESS / SIGSEGV), timestamp, and report filename as `crashId` (no full dump bytes).
    // - Group by (app, faultingModule, exceptionCode) or return single-report metadata when `CrashId` is supplied.
    public Task<DiagnosticsQueryReply> CrashesDetailsAsync(CrashesDetailsRequest request, CancellationToken cancellationToken) =>
        NotImplemented();

    // packages.list@1
    // Implement with: `pkgutil --pkgs` + `pkgutil --pkg-info-plist <id>`, Mac App Store receipts (`mdfind` / `_MASReceipt`), and `brew list --cask`.
    // - Skip Apple system/runtime receipts unless `IncludeFrameworks` is true; respect `UserScope` (`currentUser` vs `allUsers`).
    // - Optional `deploymentLog`: tail-read `/var/log/install.log` for package install failures.
    public Task<DiagnosticsQueryReply> PackagesListAsync(PackagesListRequest request, CancellationToken cancellationToken) =>
        NotImplemented();

    // updates.log@1
    // Implement by tail-reading `/var/log/install.log`, `/Library/Receipts/InstallHistory.plist`, and `softwareupdate --history`.
    // - Report pending restart / staged macOS update state in `summary.pendingRestart`.
    // - Group install/update errors by `updateId` (macOS update label or package identifier) into `summary.failuresByUpdate`.
    public Task<DiagnosticsQueryReply> UpdatesLogAsync(UpdatesLogRequest request, CancellationToken cancellationToken) =>
        NotImplemented();

    // reliability.history@1
    // Implement by aggregating daily counts over `Days` from `/Library/Logs/DiagnosticReports` (app crashes + `panic-full-*.ips` system failures)
    // and `/Library/Receipts/InstallHistory.plist` (app/OS updates), returning `daily` + optional `events` (with `stabilityIndex: null`).
    public Task<DiagnosticsQueryReply> ReliabilityHistoryAsync(ReliabilityHistoryRequest request, CancellationToken cancellationToken) =>
        NotImplemented();

    // startup.list@1
    // Implement by reading LaunchAgents / LaunchDaemons plists (`/Library/LaunchAgents`, `/Library/LaunchDaemons`, `~/Library/LaunchAgents`),
    // `launchctl list` / `sfltool dumpbtm` (Login Items & Background Tasks), and cron/periodic entries.
    // - Map to kinds: `startupFolder` (Login Items), `autoService` (LaunchDaemons/Agents with RunAtLoad/KeepAlive), `scheduledTask` (StartInterval/StartCalendarInterval).
    // - Redact `ProgramArguments` via DiagnosticQuerySupport.RedactCommandLine.
    public Task<DiagnosticsQueryReply> StartupListAsync(StartupListRequest request, CancellationToken cancellationToken) =>
        NotImplemented();

    public Task<DiagnosticsQueryReply> RpcdLogsAsync(RpcdLogsRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(RpcdLogReader.Read(request));

    // power.requests@1
    // Implement with: `pmset -g assertions`.
    // - Map `PreventUserIdleDisplaySleep` -> `display`, `PreventUserIdleSystemSleep`/`PreventSystemSleep` -> `system`, `BackgroundTask`/`PreventDiskIdle` -> `execution`.
    // - Parse owning process, PID, and assertion reason (masked via MaskUserPaths).
    public Task<DiagnosticsQueryReply> PowerRequestsAsync(PowerRequestsRequest request, CancellationToken cancellationToken) =>
        NotImplemented();
}
