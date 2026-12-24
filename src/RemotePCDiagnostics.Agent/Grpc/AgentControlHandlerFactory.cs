using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Microsoft.Extensions.Logging;
using RemotePCDiagnostics.Agent.Grpc.Reads;
using RemotePCDiagnostics.Agent.Grpc.Server;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;
using CoreChangeRecord = RemotePCDiagnostics.Core.Changes.ChangeRecord;
using CoreChangeKind = RemotePCDiagnostics.Core.Changes.ChangeKind;
using CoreSensorSnapshot = RemotePCDiagnostics.Core.Sensors.SensorSnapshot;
using ProtoChangeRecord = RemotePCDiagnostics.Agent.Grpc.V1.ChangeRecord;
using ProtoChangeKind = RemotePCDiagnostics.Agent.Grpc.V1.ChangeKind;
using CoreKeepAwakeSnapshot = RemotePCDiagnostics.Core.Session.KeepAwakeSnapshot;
using ProtoKeepAwakeSnapshot = RemotePCDiagnostics.Agent.Grpc.V1.KeepAwakeSnapshot;

namespace RemotePCDiagnostics.Agent.Grpc;

/// <summary>
/// Dependencies passed to <see cref="AgentControlHandlerFactory.Create"/> when wiring
/// <see cref="AgentControlGrpcHost"/> inside <c>RemotePCDiagnostics.Agent</c>.
/// All properties are optional; unset handlers return <see cref="StatusCode.Unimplemented"/>.
/// </summary>
public sealed class AgentControlHandlerDependencies
{
    public string? StateFolder { get; init; }
    public Func<IChangeJournal>? ChangeJournalFactory { get; init; }
    public Func<CancellationToken, Task<CoreSensorSnapshot?>>? SensorReader { get; init; }
    public Func<(string? MachineId, string? Group)>? EnrollmentReader { get; init; }
    public AwakeCoordinator? AwakeCoordinator { get; init; }
    public IMachineSetup? MachineSetup { get; init; }
    public IProcessLauncher? ProcessLauncher { get; init; }
    public ILogger? Log { get; init; }
    public IReadOnlyList<string> Capabilities { get; init; } = Array.Empty<string>();
}

/// <summary>
/// Builds <see cref="AgentControlHandlers"/> backed by the Agent's real state folder,
/// change journal, enrollment metadata, awake coordinator, machine setup, sensors, and process launcher.
/// Keeps <see cref="AdminPipeServer"/> untouched so both transports can coexist until final cutover.
/// </summary>
public static class AgentControlHandlerFactory
{
    public static AgentControlHandlers Create(AgentControlHandlerDependencies deps)
    {
        ArgumentNullException.ThrowIfNull(deps);

        var stateFolder = string.IsNullOrWhiteSpace(deps.StateFolder)
            ? ProtectedState.Folder()
            : deps.StateFolder;

        var journalFactory = deps.ChangeJournalFactory
            ?? (() => new FileChangeJournal(FileChangeJournal.DefaultPath(), deps.Log));

        var launcher = deps.ProcessLauncher ?? new SystemProcessLauncher();
        var version = typeof(AgentControlHandlerFactory).Assembly.GetName().Version?.ToString() ?? "1.4.0";

        return new AgentControlHandlers
        {
            ContractVersion = AgentControlHandlers.DefaultContractVersion,
            Version = version,
            Elevated = Environment.IsPrivilegedProcess,
            HelperPid = Environment.ProcessId,
            StartedAt = DateTimeOffset.UtcNow,
            Capabilities = deps.Capabilities,

            GetEnrollmentAsync = deps.EnrollmentReader is null
                ? null
                : _ =>
                {
                    var (machineId, group) = deps.EnrollmentReader();
                    var facts = new EnrollmentFacts();
                    if (!string.IsNullOrWhiteSpace(machineId))
                        facts.MachineId = machineId;
                    if (!string.IsNullOrWhiteSpace(group))
                        facts.Group = group;
                    return Task.FromResult(facts);
                },

            ReadSensorsAsync = deps.SensorReader is null
                ? null
                : async ct =>
                {
                    var snapshot = await deps.SensorReader(ct).ConfigureAwait(false);
                    return CoreReadMappers.ToProto(snapshot);
                },

            ReadStateAsync = (name, ct) =>
            {
                ValidateStateFileName(name);
                var path = Path.Combine(stateFolder, name);
                if (!File.Exists(path))
                    return Task.FromResult<string?>(null);

                return File.ReadAllTextAsync(path, ct)!;
            },

            WriteStateAsync = async (name, contents, ct) =>
            {
                ValidateStateFileName(name);
                var path = Path.Combine(stateFolder, name);

                if (contents is null)
                {
                    if (File.Exists(path))
                        File.Delete(path);
                    return OkOutcome($"Deleted {name}");
                }

                Directory.CreateDirectory(stateFolder);
                var tempPath = $"{path}.{Guid.NewGuid():N}.tmp";
                await File.WriteAllTextAsync(tempPath, contents, ct).ConfigureAwait(false);
                File.Move(tempPath, path, overwrite: true);
                return OkOutcome($"Wrote {name}");
            },

            ListJournalEntriesAsync = _ =>
            {
                var journal = journalFactory();
                var response = new JournalListResponse();
                foreach (var record in journal.All)
                    response.Records.Add(ToProto(record));
                return Task.FromResult(response);
            },

            AddJournalEntryAsync = (record, _) =>
            {
                var journal = journalFactory();
                journal.Add(FromProto(record));
                return Task.FromResult(OkOutcome("Added journal entry"));
            },

            RemoveJournalEntryAsync = (changeId, _) =>
            {
                if (!Guid.TryParse(changeId, out var id))
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "change_id must be a valid GUID."));

                var journal = journalFactory();
                journal.Remove(id);
                return Task.FromResult(OkOutcome("Removed journal entry"));
            },

            GetAwakeStatusAsync = deps.AwakeCoordinator is null
                ? null
                : (_, _) => Task.FromResult(ToProto(deps.AwakeCoordinator.Snapshot())),

            AcquireAwakeLeaseAsync = deps.AwakeCoordinator is null
                ? null
                : (caller, req, _) =>
                {
                    var snapshot = deps.AwakeCoordinator.Acquire(new RemotePCDiagnostics.Core.Session.AwakeLeaseRequest(
                        WorkId: $"{caller.CallerId}:{req.WorkId}",
                        Kind: req.Kind,
                        Reason: req.Reason,
                        NeedsDisplay: req.NeedsDisplay,
                        ExpectedMaxSeconds: req.ExpectedMaxSeconds));
                    return Task.FromResult(ToProto(snapshot));
                },

            ReleaseAwakeLeaseAsync = deps.AwakeCoordinator is null
                ? null
                : (caller, req, _) =>
                {
                    var snapshot = deps.AwakeCoordinator.Release($"{caller.CallerId}:{req.WorkId}");
                    return Task.FromResult(ToProto(snapshot));
                },

            PrepareMachineAsync = deps.MachineSetup is null
                ? null
                : (_, _) =>
                {
                    var result = deps.MachineSetup.Prepare();
                    return Task.FromResult(new OperationOutcome
                    {
                        Result = new OperationResult
                        {
                            Ok = result.StateFolderSecured && result.EventSourceReady,
                            ErrorCode = result.StateFolderSecured && result.EventSourceReady
                                ? ErrorCode.Unspecified
                                : ErrorCode.Failed
                        },
                        MachineSetup = new MachineSetupDetail
                        {
                            StateFolderSecured = result.StateFolderSecured,
                            EventSourceReady = result.EventSourceReady
                        }
                    });
                },

            RunSystemFileRepairAsync = async (req, report, ct) =>
            {
                var (exe, args) = BuildSystemFileRepairCommand(req);
                var result = await launcher.RunAsync(exe, args, timeout: TimeSpan.FromMinutes(30), ct).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(result.StdOut))
                    report(100, result.StdOut);

                var ok = !result.TimedOut && result.ExitCode == 0;
                return new OperationOutcome
                {
                    Result = new OperationResult
                    {
                        Ok = ok,
                        ErrorCode = result.TimedOut ? ErrorCode.TimedOut : (ok ? ErrorCode.Unspecified : ErrorCode.Failed),
                        ExitCode = result.ExitCode,
                        StdOut = result.StdOut ?? string.Empty,
                        StdErr = result.StdErr ?? string.Empty,
                        Error = result.TimedOut ? "Command timed out." : (ok ? string.Empty : (result.StdErr ?? $"Exited with code {result.ExitCode}."))
                    }
                };
            }
        };
    }

    private static void ValidateStateFileName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) ||
            !ProtectedStateFiles.AgentManaged.Contains(name, StringComparer.OrdinalIgnoreCase))
        {
            throw new RpcException(new Status(
                StatusCode.InvalidArgument,
                $"State file '{name}' is not in ProtectedStateFiles.AgentManaged."));
        }
    }

    private static (string Exe, string[] Args) BuildSystemFileRepairCommand(SystemFileRepairRequest req) =>
        req.ActionCase switch
        {
            SystemFileRepairRequest.ActionOneofCase.Sfc => ("sfc.exe", req.Sfc.Mode switch
            {
                SfcAction.Types.Mode.VerifyOnly => ["/verifyonly"],
                SfcAction.Types.Mode.ScanNow => ["/scannow"],
                _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported SFC mode."))
            }),
            SystemFileRepairRequest.ActionOneofCase.Dism => ("dism.exe", req.Dism.Mode switch
            {
                DismAction.Types.Mode.ScanHealth => ["/Online", "/Cleanup-Image", "/ScanHealth"],
                DismAction.Types.Mode.RestoreHealth => ["/Online", "/Cleanup-Image", "/RestoreHealth"],
                DismAction.Types.Mode.AnalyzeComponentStore => ["/Online", "/Cleanup-Image", "/AnalyzeComponentStore"],
                DismAction.Types.Mode.StartComponentCleanup => ["/Online", "/Cleanup-Image", "/StartComponentCleanup"],
                DismAction.Types.Mode.GetCurrentEdition => ["/Online", "/Get-CurrentEdition"],
                _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported DISM mode."))
            }),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "SystemFileRepairRequest.action must be set."))
        };

    private static OperationOutcome OkOutcome(string message) => new()
    {
        Result = new OperationResult
        {
            Ok = true,
            ErrorCode = ErrorCode.Unspecified,
            Message = message
        }
    };

    private static ProtoChangeRecord ToProto(CoreChangeRecord record)
    {
        var proto = new ProtoChangeRecord
        {
            Id = record.Id.ToString("D"),
            TimeUtc = Timestamp.FromDateTimeOffset(record.TimeUtc.ToUniversalTime()),
            Kind = (ProtoChangeKind)(int)record.Kind,
            Target = record.Target,
            Label = record.Label,
            Actor = record.Actor,
            NeedsRestart = record.NeedsRestart
        };
        if (record.Previous is not null)
            proto.Previous = record.Previous;
        if (record.CreatedKey is not null)
            proto.CreatedKey = record.CreatedKey;
        if (record.PreviousExtra is not null)
            proto.PreviousExtra = record.PreviousExtra;
        return proto;
    }

    private static CoreChangeRecord FromProto(ProtoChangeRecord proto)
    {
        if (!Guid.TryParse(proto.Id, out var id))
            id = Guid.NewGuid();

        var timeUtc = proto.TimeUtc?.ToDateTimeOffset() ?? DateTimeOffset.UtcNow;
        var kind = (CoreChangeKind)(int)proto.Kind;

        return new CoreChangeRecord(
            Id: id,
            TimeUtc: timeUtc,
            Kind: kind,
            Target: proto.Target,
            Previous: proto.HasPrevious ? proto.Previous : null,
            Label: proto.Label,
            Actor: proto.Actor,
            NeedsRestart: proto.NeedsRestart,
            CreatedKey: proto.HasCreatedKey ? proto.CreatedKey : null,
            PreviousExtra: proto.HasPreviousExtra ? proto.PreviousExtra : null);
    }

    private static ProtoKeepAwakeSnapshot ToProto(CoreKeepAwakeSnapshot status)
    {
        var proto = new ProtoKeepAwakeSnapshot
        {
            Held = status.Held,
            Display = status.Display
        };
        if (status.Reasons is { Count: > 0 })
            proto.Reasons.AddRange(status.Reasons);
        if (status.Since.HasValue)
            proto.Since = Timestamp.FromDateTimeOffset(status.Since.Value.ToUniversalTime());
        if (status.CapAt.HasValue)
            proto.CapAt = Timestamp.FromDateTimeOffset(status.CapAt.Value.ToUniversalTime());
        if (status.ReleasedBecause is not null)
            proto.ReleasedBecause = status.ReleasedBecause;
        return proto;
    }
}
