using System.Text.Json;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Microsoft.Extensions.Logging;
using RemotePCDiagnostics.Agent.Grpc.Reads;
using RemotePCDiagnostics.Agent.Grpc.Server;
using RemotePCDiagnostics.Agent.Grpc.Transport;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Session;
using CoreChangeRecord = RemotePCDiagnostics.Core.Changes.ChangeRecord;
using CoreChangeKind = RemotePCDiagnostics.Core.Changes.ChangeKind;
using CoreKeepAwakeSnapshot = RemotePCDiagnostics.Core.Session.KeepAwakeSnapshot;
using CoreRpcdUpdateStatus = RemotePCDiagnostics.Core.Session.RpcdUpdateStatus;
using CoreSensorSnapshot = RemotePCDiagnostics.Core.Sensors.SensorSnapshot;
using ProtoChangeRecord = RemotePCDiagnostics.Agent.Grpc.V1.ChangeRecord;
using ProtoChangeKind = RemotePCDiagnostics.Agent.Grpc.V1.ChangeKind;
using ProtoKeepAwakeSnapshot = RemotePCDiagnostics.Agent.Grpc.V1.KeepAwakeSnapshot;
using ProtoRpcdUpdateStatus = RemotePCDiagnostics.Agent.Grpc.V1.RpcdUpdateStatus;
using ProtoRpcdUpdateStage = RemotePCDiagnostics.Agent.Grpc.V1.RpcdUpdateStage;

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
    public IAdminSettingsBackend? AdminSettings { get; init; }
    public IMachineTweaks? MachineTweaks { get; init; }
    public IAgentBiosOperations? BiosOperations { get; init; }
    public Func<string, CancellationToken, Task<string>>? ModuleHostStarter { get; init; }
    public Func<IReadOnlyList<string>?, Action<int?, string?>, CancellationToken, Task<(bool Ok, string ReportCsv, string? Error)>>? SecurityAuditor { get; init; }
    public Func<IReadOnlyList<string>?, TimeSpan?, Action<int?, string?>, CancellationToken, Task<(bool Ok, string ReportCsv, string? Error)>>? SecurityAuditorWithTimeout { get; init; }
    public Func<string, IReadOnlyList<string>?, CancellationToken, Task<(bool Ok, bool Restarting, string? Error)>>? SelfUpdater { get; init; }
    public Func<UpdateRpcdRequest, Action<int?, string?, ProtoRpcdUpdateStatus?>, CancellationToken, Task<OperationOutcome>>? RpcdUpdater { get; init; }
    public Func<string?, CancellationToken, Task<CoreRpcdUpdateStatus?>>? UpdateStatusReader { get; init; }
    public Func<ServerCallContext, PeerInfo?>? PeerResolver { get; init; }
    public ILogger? Log { get; init; }
    public IReadOnlyList<string> Capabilities { get; init; } = Array.Empty<string>();
}

/// <summary>
/// Builds <see cref="AgentControlHandlers"/> backed by the Agent's real state folder,
/// change journal, enrollment metadata, awake coordinator, machine setup, admin settings,
/// machine tweaks, BIOS operations, module host, security audit, updaters, sensors, and process launcher.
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

        return DomainSnapshotReaders.Apply(new AgentControlHandlers
        {
            ContractVersion = AgentControlHandlers.DefaultContractVersion,
            Version = version,
            Elevated = Environment.IsPrivilegedProcess,
            HelperPid = Environment.ProcessId,
            StartedAt = DateTimeOffset.UtcNow,
            Capabilities = deps.Capabilities,
            PeerResolver = deps.PeerResolver,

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

            GetUpdateStatusAsync = deps.UpdateStatusReader is null
                ? null
                : async (req, ct) =>
                {
                    var status = await deps.UpdateStatusReader(req.HasRequestId ? req.RequestId : null, ct).ConfigureAwait(false);
                    return status is null
                        ? new ProtoRpcdUpdateStatus { RequestId = req.HasRequestId ? req.RequestId : string.Empty, Stage = ProtoRpcdUpdateStage.Idle }
                        : ToProto(status);
                },

            ReadSensorsAsync = deps.SensorReader is null
                ? null
                : async ct =>
                {
                    var snapshot = await deps.SensorReader(ct).ConfigureAwait(false);
                    return CoreReadMappers.ToProto(snapshot);
                },

            ReadDefenderStatusAsync = deps.MachineTweaks is null
                ? null
                : async ct =>
                {
                    var json = await deps.MachineTweaks.ReadDefenderAsync(ct).ConfigureAwait(false);
                    return ParseDefenderStatus(json);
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

                if (!Directory.Exists(stateFolder))
                {
                    return new OperationOutcome
                    {
                        Result = new OperationResult
                        {
                            Ok = false,
                            ErrorCode = ErrorCode.Failed,
                            Error = $"State folder '{stateFolder}' does not exist."
                        }
                    };
                }

                if (ProtectedStateFiles.InvalidState(name, contents) is { } invalidReason)
                    return RefusedOutcome(invalidReason);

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

            ManageServiceAsync = deps.AdminSettings is null
                ? null
                : (req, _) =>
                {
                    var setting = ToAdminPipeSetting(req);
                    var refusal = AdminSettingsRules.Refusal(setting, deps.AdminSettings.IsDriver);
                    if (refusal is not null)
                    {
                        return Task.FromResult(RefusedOutcome(refusal));
                    }

                    AdminSettingsRules.Apply(deps.AdminSettings, setting);
                    return Task.FromResult(OkOutcome($"Applied {setting.Action} on {setting.Target}"));
                },

            ApplySystemSettingAsync = deps.AdminSettings is null
                ? null
                : (req, _) =>
                {
                    var setting = ToAdminPipeSetting(req);
                    var refusal = AdminSettingsRules.Refusal(setting, deps.AdminSettings.IsDriver);
                    if (refusal is not null)
                    {
                        return Task.FromResult(RefusedOutcome(refusal));
                    }

                    AdminSettingsRules.Apply(deps.AdminSettings, setting);
                    return Task.FromResult(OkOutcome($"Applied {setting.Action}"));
                },

            ApplyMachineTweakAsync = deps.MachineTweaks is null
                ? null
                : async (req, ct) =>
                {
                    var tweak = ToAdminPipeTweak(req);
                    var refusal = MachineTweakRules.Refusal(tweak);
                    if (refusal is not null)
                    {
                        return RefusedOutcome(refusal);
                    }

                    var (ok, text) = await MachineTweakRules.ApplyAsync(deps.MachineTweaks, tweak, ct).ConfigureAwait(false);
                    return new OperationOutcome
                    {
                        Result = new OperationResult
                        {
                            Ok = ok,
                            ErrorCode = ok ? ErrorCode.Unspecified : ErrorCode.Failed,
                            Message = text ?? string.Empty,
                            Error = ok ? string.Empty : (text ?? "Machine tweak failed.")
                        }
                    };
                },

            StartModuleHostAsync = deps.ModuleHostStarter is null
                ? null
                : async (req, ct) =>
                {
                    var pipeName = await deps.ModuleHostStarter(req.Module, ct).ConfigureAwait(false);
                    return new StartModuleHostResponse { ModulePipe = pipeName };
                },

            RunSecurityAuditAsync = deps.SecurityAuditor is null && deps.SecurityAuditorWithTimeout is null
                ? null
                : async (req, report, ct) =>
                {
                    var onlyIds = req.OnlyIds.Count > 0 ? req.OnlyIds.ToArray() : null;
                    var timeout = OperationTimeouts.ResolveTimeout(
                        req.HasTimeoutMs ? req.TimeoutMs : null,
                        OperationTimeouts.SecurityAuditDefaultMs);
                    var (ok, csv, error) = deps.SecurityAuditorWithTimeout is not null
                        ? await deps.SecurityAuditorWithTimeout(onlyIds, timeout, report, ct).ConfigureAwait(false)
                        : await deps.SecurityAuditor!(onlyIds, report, ct).ConfigureAwait(false);
                    return new OperationOutcome
                    {
                        Result = new OperationResult
                        {
                            Ok = ok,
                            ErrorCode = ok ? ErrorCode.Unspecified : ErrorCode.Failed,
                            Error = error ?? string.Empty
                        },
                        SecurityAudit = new SecurityAuditDetail
                        {
                            ReportCsv = csv ?? string.Empty
                        }
                    };
                },

            SelfUpdateAsync = deps.SelfUpdater is null
                ? null
                : async (req, ct) =>
                {
                    var relaunch = req.RelaunchArguments.Count > 0 ? req.RelaunchArguments.ToArray() : null;
                    var (ok, restarting, error) = await deps.SelfUpdater(req.Channel, relaunch, ct).ConfigureAwait(false);
                    return new OperationOutcome
                    {
                        Result = new OperationResult
                        {
                            Ok = ok,
                            ErrorCode = ok ? ErrorCode.Unspecified : ErrorCode.Failed,
                            Error = error ?? string.Empty
                        },
                        SelfUpdate = new SelfUpdateDetail
                        {
                            Restarting = restarting
                        }
                    };
                },

            UpdateRpcdAsync = deps.RpcdUpdater,

            SuspendBitLockerAsync = deps.BiosOperations is null
                ? null
                : async (req, ct) =>
                {
                    var result = await deps.BiosOperations.SuspendBitLockerAsync(req.SystemDrive, ct).ConfigureAwait(false);
                    return new OperationOutcome
                    {
                        Result = new OperationResult
                        {
                            Ok = result.Suspended,
                            ErrorCode = !result.Allowed
                                ? ErrorCode.Refused
                                : (result.Suspended ? ErrorCode.Unspecified : ErrorCode.Failed),
                            ExitCode = result.ExitCode,
                            Error = result.Error ?? string.Empty
                        }
                    };
                },

            InstallFirmwareAsync = deps.BiosOperations is null
                ? null
                : async (req, report, ct) =>
                {
                    switch (req.SourceCase)
                    {
                        case InstallFirmwareRequest.SourceOneofCase.WindowsUpdate:
                        {
                            if (!Guid.TryParseExact(req.WindowsUpdate.UpdateId, "D", out var updateId))
                                throw new RpcException(new Status(StatusCode.InvalidArgument, "WindowsUpdateFirmware.update_id must be a GUID in hyphenated 'D' format."));

                            var timeout = OperationTimeouts.ResolveTimeout(
                                req.HasTimeoutMs ? req.TimeoutMs : null,
                                OperationTimeouts.InstallFirmwareDefaultMs,
                                isFirmware: true);

                            report(10, $"Installing Windows Update firmware {updateId}");
                            var outcome = await deps.BiosOperations.InstallWindowsUpdateAsync(updateId, timeout, ct).ConfigureAwait(false);
                            return new OperationOutcome
                            {
                                Result = new OperationResult
                                {
                                    Ok = outcome.Succeeded,
                                    ErrorCode = outcome.Succeeded ? ErrorCode.Unspecified : ErrorCode.Failed,
                                    Error = outcome.Succeeded ? string.Empty : (outcome.Message ?? string.Empty),
                                    Message = outcome.Succeeded ? (outcome.Message ?? string.Empty) : string.Empty
                                },
                                WindowsFirmware = new WindowsFirmwareDetail
                                {
                                    ResultCode = outcome.ResultCode,
                                    RebootRequired = outcome.RebootRequired
                                }
                            };
                        }

                        case InstallFirmwareRequest.SourceOneofCase.VendorInstaller:
                        {
                            var vendor = req.VendorInstaller;
                            var timeoutMs = OperationTimeouts.ResolveFirmwareTimeoutMs(req.HasTimeoutMs ? req.TimeoutMs : null);
                            var installRequest = new BiosAgentInstallRequest(
                                VendorId: vendor.VendorId,
                                InstallMode: ToInstallModeString(vendor.InstallMode),
                                PackagePath: vendor.HasPackagePath ? vendor.PackagePath : null,
                                ExpectedSha256: vendor.HasExpectedSha256 ? vendor.ExpectedSha256 : null,
                                AllowReboot: vendor.AllowReboot,
                                InfRelativePath: vendor.HasInfRelativePath ? vendor.InfRelativePath : null,
                                TimeoutMs: timeoutMs);

                            report(10, $"Starting vendor firmware installer ({vendor.VendorId})");
                            var result = await deps.BiosOperations.RunBiosInstallerAsync(installRequest, ct).ConfigureAwait(false);
                            var detail = new VendorFirmwareDetail { Executed = result.Executed };
                            if (result.LogTail is not null)
                                detail.LogTail = result.LogTail;

                            var ok = result.Executed && result.Allowed && !result.TimedOut && result.ExitCode == 0;
                            return new OperationOutcome
                            {
                                Result = new OperationResult
                                {
                                    Ok = ok,
                                    ErrorCode = !result.Allowed
                                        ? ErrorCode.Refused
                                        : result.TimedOut
                                            ? ErrorCode.TimedOut
                                            : (ok ? ErrorCode.Unspecified : ErrorCode.Failed),
                                    ExitCode = result.ExitCode,
                                    Error = result.Error ?? string.Empty
                                },
                                VendorFirmware = detail
                            };
                        }

                        default:
                            throw new RpcException(new Status(StatusCode.Unimplemented, $"Firmware source '{req.SourceCase}' is not handled by IAgentBiosOperations."));
                    }
                },

            RunSystemFileRepairAsync = async (req, report, ct) =>
            {
                var (exe, args) = BuildSystemFileRepairCommand(req);
                var streamed = false;
                var result = await launcher.RunAsync(
                    exe,
                    args,
                    timeout: TimeSpan.FromMinutes(30),
                    cancellationToken: ct,
                    outputLine: line =>
                    {
                        streamed = true;
                        report(null, line);
                    }).ConfigureAwait(false);
                if (!streamed && !string.IsNullOrWhiteSpace(result.StdOut))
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
        });
    }

    private static AdminPipeSetting ToAdminPipeSetting(ManageServiceRequest req) =>
        req.ActionCase switch
        {
            ManageServiceRequest.ActionOneofCase.StartType => new AdminPipeSetting(
                AdminPipeSetting.ServiceStartType,
                Target: req.ServiceName,
                Text: req.StartType switch
                {
                    ServiceStartType.Automatic => "auto",
                    ServiceStartType.AutomaticDelayed => "delayed-auto",
                    ServiceStartType.Manual => "demand",
                    ServiceStartType.Disabled => "disabled",
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported ServiceStartType."))
                }),
            ManageServiceRequest.ActionOneofCase.State => new AdminPipeSetting(
                req.State switch
                {
                    ServiceStateAction.Start => AdminPipeSetting.ServiceStart,
                    ServiceStateAction.Stop => AdminPipeSetting.ServiceStop,
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported ServiceStateAction."))
                },
                Target: req.ServiceName),
            ManageServiceRequest.ActionOneofCase.DelayedStart => new AdminPipeSetting(
                AdminPipeSetting.ServiceValue,
                Target: req.ServiceName,
                Name: "DelayedAutostart",
                Number: req.DelayedStart.HasValue ? req.DelayedStart.Value : null),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "ManageServiceRequest.action must be set."))
        };

    private static AdminPipeSetting ToAdminPipeSetting(SystemSettingRequest req) =>
        req.SettingCase switch
        {
            SystemSettingRequest.SettingOneofCase.StartupApproved => new AdminPipeSetting(
                AdminPipeSetting.StartupApproved,
                Target: req.StartupApproved.Target,
                Bytes: req.StartupApproved.HasValue ? req.StartupApproved.Value.ToByteArray() : null),
            SystemSettingRequest.SettingOneofCase.HibernationFileType => new AdminPipeSetting(
                AdminPipeSetting.HibernateType,
                Number: req.HibernationFileType switch
                {
                    HibernationFileType.Full => 0,
                    HibernationFileType.Reduced => 1,
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported HibernationFileType."))
                }),
            SystemSettingRequest.SettingOneofCase.DeleteHibernateValue => new AdminPipeSetting(
                AdminPipeSetting.HibernateValueDelete,
                Name: req.DeleteHibernateValue),
            SystemSettingRequest.SettingOneofCase.FastStartup => new AdminPipeSetting(
                AdminPipeSetting.FastStartup,
                Number: req.FastStartup ? 1 : 0),
            SystemSettingRequest.SettingOneofCase.AdapterDns => new AdminPipeSetting(
                AdminPipeSetting.AdapterDns,
                Target: req.AdapterDns.Alias,
                Servers: req.AdapterDns.Servers.ToArray()),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "SystemSettingRequest.setting must be set."))
        };

    private static AdminPipeTweak ToAdminPipeTweak(MachineTweakRequest req) =>
        req.TweakCase switch
        {
            MachineTweakRequest.TweakOneofCase.RegistryWrite => new AdminPipeTweak(
                AdminPipeTweak.RegistryWrite, Target: req.RegistryWrite.Target, Number: req.RegistryWrite.Value),
            MachineTweakRequest.TweakOneofCase.RegistryDeleteTarget => new AdminPipeTweak(
                AdminPipeTweak.RegistryDelete, Target: req.RegistryDeleteTarget),
            MachineTweakRequest.TweakOneofCase.RegistryKeyDelete => new AdminPipeTweak(
                AdminPipeTweak.RegistryKeyDelete, Target: req.RegistryKeyDelete),
            MachineTweakRequest.TweakOneofCase.ExtensionBlockAdd => new AdminPipeTweak(
                AdminPipeTweak.ExtensionBlockAdd, Target: req.ExtensionBlockAdd.Browser, Name: req.ExtensionBlockAdd.ValueName, Text: req.ExtensionBlockAdd.ExtensionId),
            MachineTweakRequest.TweakOneofCase.ExtensionBlockRemove => new AdminPipeTweak(
                AdminPipeTweak.ExtensionBlockRemove, Target: req.ExtensionBlockRemove.Browser, Name: req.ExtensionBlockRemove.ValueName, Text: req.ExtensionBlockRemove.ExtensionId),
            MachineTweakRequest.TweakOneofCase.PagefileAuto => new AdminPipeTweak(AdminPipeTweak.PageFileAuto),
            MachineTweakRequest.TweakOneofCase.PagefileRestore => new AdminPipeTweak(AdminPipeTweak.PageFileRestore, Text: req.PagefileRestore),
            MachineTweakRequest.TweakOneofCase.DefenderRemove => new AdminPipeTweak(
                AdminPipeTweak.DefenderRemove, Folders: req.DefenderRemove.Folders.ToArray(), Processes: req.DefenderRemove.Processes.ToArray()),
            MachineTweakRequest.TweakOneofCase.DefenderTempAddFolder => new AdminPipeTweak(AdminPipeTweak.DefenderTempAdd, Target: req.DefenderTempAddFolder),
            MachineTweakRequest.TweakOneofCase.DefenderTempRemoveFolder => new AdminPipeTweak(AdminPipeTweak.DefenderTempRemove, Target: req.DefenderTempRemoveFolder),
            MachineTweakRequest.TweakOneofCase.DevdriveCreate => new AdminPipeTweak(
                AdminPipeTweak.DevDriveCreate,
                Number: req.DevdriveCreate.HasSizeGb ? req.DevdriveCreate.SizeGb : null,
                Text: req.DevdriveCreate.HasUserSid ? req.DevdriveCreate.UserSid : null),
            MachineTweakRequest.TweakOneofCase.DevdriveRemoveVhdxPath => new AdminPipeTweak(AdminPipeTweak.DevDriveRemove, Target: req.DevdriveRemoveVhdxPath),
            MachineTweakRequest.TweakOneofCase.PersistentDevdriveCreate => new AdminPipeTweak(
                AdminPipeTweak.PersistentDevDriveCreate,
                Number: req.PersistentDevdriveCreate.HasSizeGb ? req.PersistentDevdriveCreate.SizeGb : null,
                Text: req.PersistentDevdriveCreate.HasUserSid ? req.PersistentDevdriveCreate.UserSid : null),
            MachineTweakRequest.TweakOneofCase.PersistentDevdriveRemoveVhdxPath => new AdminPipeTweak(AdminPipeTweak.PersistentDevDriveRemove, Target: req.PersistentDevdriveRemoveVhdxPath),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "MachineTweakRequest.tweak must be set."))
        };

    private static string ToInstallModeString(BiosInstallMode mode) => mode switch
    {
        BiosInstallMode.HpSoftpaq => "hp_softpaq",
        BiosInstallMode.HpBiosupdrec => "hp_biosupdrec",
        BiosInstallMode.DellBiosExe => "dell_bios_exe",
        BiosInstallMode.DellDcuCli => "dell_dcu_cli",
        BiosInstallMode.LenovoWinuptp => "lenovo_winuptp",
        BiosInstallMode.LenovoPackageSilent => "lenovo_package_silent",
        BiosInstallMode.MicrosoftSurfaceMsi => "microsoft_surface_msi",
        BiosInstallMode.FrameworkBiosExe => "framework_bios_exe",
        BiosInstallMode.FrameworkCabCapsule => "framework_cab_capsule",
        _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported BiosInstallMode."))
    };

    private static DefenderStatus ParseDefenderStatus(string? json)
    {
        var status = new DefenderStatus();
        if (string.IsNullOrWhiteSpace(json))
            return status;

        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.TryGetProperty("on", out var on) && on.ValueKind is JsonValueKind.True or JsonValueKind.False)
                status.On = on.GetBoolean();
            if (root.TryGetProperty("runningMode", out var mode) && mode.ValueKind == JsonValueKind.String)
                status.RunningMode = mode.GetString() ?? string.Empty;
            if (root.TryGetProperty("exclusionsReadable", out var readable) && readable.ValueKind is JsonValueKind.True or JsonValueKind.False)
                status.ExclusionsReadable = readable.GetBoolean();
            if (root.TryGetProperty("excludedFolders", out var folders) && folders.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in folders.EnumerateArray())
                    if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s)
                        status.ExcludedFolders.Add(s);
            }
            if (root.TryGetProperty("excludedProcesses", out var procs) && procs.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in procs.EnumerateArray())
                    if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s)
                        status.ExcludedProcesses.Add(s);
            }
        }
        catch (JsonException)
        {
        }

        return status;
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

    private static OperationOutcome RefusedOutcome(string reason) => new()
    {
        Result = new OperationResult
        {
            Ok = false,
            ErrorCode = ErrorCode.Refused,
            Error = reason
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

    private static ProtoRpcdUpdateStatus ToProto(CoreRpcdUpdateStatus status)
    {
        var proto = new ProtoRpcdUpdateStatus
        {
            RequestId = status.RequestId ?? string.Empty,
            Stage = System.Enum.TryParse<ProtoRpcdUpdateStage>(status.Stage, ignoreCase: true, out var stage)
                ? stage
                : ProtoRpcdUpdateStage.Unspecified,
            UpdateAgent = status.UpdateAgent,
            Terminal = status.Terminal
        };
        if (status.Detail is not null) proto.Detail = status.Detail;
        if (status.Percent.HasValue) proto.Percent = status.Percent.Value;
        if (status.OldVersion is not null) proto.OldVersion = status.OldVersion;
        if (status.NewVersion is not null) proto.NewVersion = status.NewVersion;
        if (status.OldAgentVersion is not null) proto.OldAgentVersion = status.OldAgentVersion;
        if (status.AgentVersion is not null) proto.AgentVersion = status.AgentVersion;
        if (status.AgentMsiExitCode.HasValue) proto.AgentMsiExitCode = status.AgentMsiExitCode.Value;
        if (status.Channel is not null) proto.Channel = status.Channel;
        if (status.Error is not null) proto.Error = status.Error;
        if (status.ApprovedBy is not null) proto.ApprovedBy = status.ApprovedBy;
        if (status.InstallerExitCode.HasValue) proto.InstallerExitCode = status.InstallerExitCode.Value;
        if (status.InstallerLog is not null) proto.InstallerLog = status.InstallerLog;
        if (status.UpdatedUtc != default) proto.UpdatedAt = Timestamp.FromDateTimeOffset(status.UpdatedUtc.ToUniversalTime());
        if (status.StartedUtc != default) proto.StartedAt = Timestamp.FromDateTimeOffset(status.StartedUtc.ToUniversalTime());
        if (status.OwnerPid.HasValue) proto.OwnerPid = status.OwnerPid.Value;
        if (status.SleptMinutes.HasValue) proto.SleptMinutes = status.SleptMinutes.Value;
        return proto;
    }
}
