using System.Collections.Concurrent;
using System.Text.Json;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Microsoft.Extensions.Logging;
using RemotePCDiagnostics.Agent.Grpc.Reads;
using RemotePCDiagnostics.Agent.Grpc.Server;
using RemotePCDiagnostics.Agent.Grpc.Transport;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Optimizations;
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
using CoreAppUpdateChannel = RemotePCDiagnostics.Core.Session.AppUpdateChannel;
using ProtoAppUpdateChannel = RemotePCDiagnostics.Agent.Grpc.V1.AppUpdateChannel;
using ProtoDelayedStart = RemotePCDiagnostics.Agent.Grpc.V1.ServiceDelayedStart;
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
    public Func<CancellationToken, Task<IReadOnlyList<RemotePCDiagnostics.Core.Areas.DriveHealth>?>>? DriveReader { get; init; }
    public Func<CancellationToken, Task<RemotePCDiagnostics.Core.Security.DeviceEncryptionSupport?>>? EncryptionSupportReader { get; init; }
    public Func<(string? MachineId, string? Group)>? EnrollmentReader { get; init; }
    public string? AppFolder { get; init; }
    public IAgentNativeOps? NativeOps { get; init; }
    public IReadOnlyList<string>? UninstallerRoots { get; init; }
    public Func<string, IReadOnlyList<UninstallEntry>>? MachineUninstallEntries { get; init; }
    public AwakeCoordinator? AwakeCoordinator { get; init; }
    public IMachineSetup? MachineSetup { get; init; }
    public IProcessLauncher? ProcessLauncher { get; init; }
    public IAdminSettingsBackend? AdminSettings { get; init; }
    public IMachineTweaks? MachineTweaks { get; init; }
    public DefenderPaths? DefenderPaths { get; init; }
    public IAgentBiosOperations? BiosOperations { get; init; }
    public Func<string, CancellationToken, Task<string>>? ModuleHostStarter { get; init; }
    public Func<IReadOnlyList<string>?, Action<int?, string?>, CancellationToken, Task<(bool Ok, string ReportCsv, string? Error)>>? SecurityAuditor { get; init; }
    public Func<IReadOnlyList<string>?, TimeSpan?, Action<int?, string?>, CancellationToken, Task<(bool Ok, string ReportCsv, string? Error)>>? SecurityAuditorWithTimeout { get; init; }
    public Func<CoreAppUpdateChannel, IReadOnlyList<string>?, CancellationToken, Task<(bool Ok, bool Restarting, string? Error)>>? SelfUpdater { get; init; }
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
/// </summary>
public static class AgentControlHandlerFactory
{
    public static AgentControlHandlers Create(AgentControlHandlerDependencies deps)
    {
        ArgumentNullException.ThrowIfNull(deps);

        var stateFolder = string.IsNullOrWhiteSpace(deps.StateFolder)
            ? ProtectedState.Folder()
            : deps.StateFolder;

        var journalFactory = deps.ChangeJournalFactory;

        var launcher = deps.ProcessLauncher ?? new SystemProcessLauncher();
        var actions = new AgentActionHandlers(deps, launcher);
        // Every Windows host reads the drives and the encryption support the same way, so a host only names a reader to replace it (tests).
        var driveReader = deps.DriveReader ?? (OperatingSystem.IsWindows()
            ? ct => DriveReader.ReadWmiAsync(new RemotePCDiagnostics.Core.DataSources.SystemWmiSource(deps.Log), ct)
            : null);
        var encryptionSupportReader = deps.EncryptionSupportReader ?? (OperatingSystem.IsWindows()
            ? ct => Task.Run(() => RemotePCDiagnostics.Core.Security.WindowsDeviceEncryptionProbe.Instance.Read(), ct)
            : null);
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

            ReadDrivesAsync = driveReader is null
                ? null
                : async ct =>
                {
                    // An empty list would read as "this PC has no drives".
                    var drives = await driveReader(ct).ConfigureAwait(false)
                        ?? throw new RpcException(new Status(StatusCode.Internal, "Windows' storage management didn't list the drives."));
                    return CoreReadMappers.ToProtoDriveList(drives);
                },

            ReadDeviceEncryptionSupportAsync = encryptionSupportReader is null
                ? null
                : async ct =>
                {
                    var support = await encryptionSupportReader(ct).ConfigureAwait(false);
                    return CoreReadMappers.ToProto(support);
                },

            ReadDefenderStatusAsync = deps.MachineTweaks is null
                ? null
                : async ct =>
                {
                    var json = await deps.MachineTweaks.ReadDefenderAsync(ct).ConfigureAwait(false);
                    return ParseDefenderStatus(json);
                },

            ReadStateAsync = async (name, ct) =>
            {
                ValidateStateFileName(name);
                var path = Path.Combine(stateFolder, name);
                var gate = GetStateFileLock(path);
                await gate.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    if (!File.Exists(path))
                        return null;

                    await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, useAsync: true);
                    using var reader = new StreamReader(fs);
                    return await reader.ReadToEndAsync(ct).ConfigureAwait(false);
                }
                finally
                {
                    gate.Release();
                }
            },

            WriteStateAsync = async (name, contents, ct) =>
            {
                ValidateStateFileName(name);
                var path = Path.Combine(stateFolder, name);

                if (contents is null)
                {
                    var deleteGate = GetStateFileLock(path);
                    await deleteGate.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        if (File.Exists(path))
                            File.Delete(path);
                        return OkOutcome($"Deleted {name}");
                    }
                    finally
                    {
                        deleteGate.Release();
                    }
                }

                if (!Directory.Exists(stateFolder))
                {
                    var missing = $"State folder '{stateFolder}' does not exist.";
                    deps.Log?.LogWarning("[state] WriteState('{Name}') failed: {Error}", name, missing);
                    return new OperationOutcome
                    {
                        Result = new OperationResult
                        {
                            Ok = false,
                            ErrorCode = ErrorCode.Failed,
                            Error = missing
                        }
                    };
                }

                if (ProtectedStateFiles.InvalidState(name, contents) is { } invalidReason)
                {
                    deps.Log?.LogWarning("[state] WriteState('{Name}') refused: {Reason}", name, invalidReason);
                    return RefusedOutcome(invalidReason);
                }

                var gate = GetStateFileLock(path);
                await gate.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    await WriteStateFileAtomicallyAsync(path, contents, deps.Log, name, ct).ConfigureAwait(false);
                    return OkOutcome($"Wrote {name}");
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    deps.Log?.LogWarning("[state] WriteState('{Name}') failed: {Error}", name, ex.Message);
                    throw;
                }
                finally
                {
                    gate.Release();
                }
            },

            ListJournalEntriesAsync = journalFactory is null
                ? null
                : _ =>
                {
                    var journal = journalFactory();
                    var response = new JournalListResponse();
                    foreach (var record in journal.All)
                        response.Records.Add(ToProto(record));
                    return Task.FromResult(response);
                },

            AddJournalEntryAsync = journalFactory is null
                ? null
                : (record, _) =>
                {
                    if (!Guid.TryParse(record.Id, out var id) || id == Guid.Empty)
                        throw new RpcException(new Status(StatusCode.InvalidArgument, "record.id must be a non-empty GUID."));
                    if (record.Kind == ProtoChangeKind.Unspecified || !System.Enum.IsDefined(record.Kind))
                        throw new RpcException(new Status(StatusCode.InvalidArgument, "record.kind must be a known ChangeKind."));
                    if (string.IsNullOrWhiteSpace(record.Target))
                        throw new RpcException(new Status(StatusCode.InvalidArgument, "record.target is required."));

                    var journal = journalFactory();
                    journal.Add(FromProto(record));
                    return Task.FromResult(OkOutcome("Added journal entry"));
                },

            RemoveJournalEntryAsync = journalFactory is null
                ? null
                : (changeId, _) =>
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
                ? OperatingSystem.IsLinux() ? (req, ct) => ManageSystemdUnitAsync(launcher, req, ct) : null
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
                    var refusal = MachineTweakRules.Refusal(tweak, deps.DefenderPaths);
                    if (refusal is not null)
                    {
                        return RefusedOutcome(refusal);
                    }

                    var (ok, text) = await MachineTweakRules.ApplyAsync(deps.MachineTweaks, tweak, ct).ConfigureAwait(false);
                    return ToTweakOutcome(req.TweakCase, ok, text);
                },

            StartModuleHostAsync = deps.ModuleHostStarter is null
                ? null
                : async (req, ct) =>
                {
                    var pipeName = await deps.ModuleHostStarter(
                        req.TargetCase == StartModuleHostRequest.TargetOneofCase.Shared ? AgentModuleHost.Shared : req.ModulePath, ct).ConfigureAwait(false);
                    return new StartModuleHostResponse { ModulePipe = pipeName };
                },

            RemoveAppxAsync = async (req, ct) =>
            {
                var packages = req.Packages.Select(p => (p.Name, p.PublisherId)).ToList();
                var r = await AppRemovalAgent.RemoveAppxAsync(launcher, packages, ct).ConfigureAwait(false);
                var detail = new AppRemovalDetail();
                if (r.Left is not null)
                    detail.Left.AddRange(r.Left);
                return new OperationOutcome
                {
                    Result = new OperationResult
                    {
                        Ok = r.Ok,
                        ErrorCode = r.Ok ? ErrorCode.Unspecified : ErrorCode.Failed,
                        ExitCode = r.ExitCode,
                        Error = r.Error ?? string.Empty
                    },
                    AppRemoval = detail
                };
            },

            RunUninstallerAsync = async (req, ct) =>
            {
                var cmd = new UninstallCommand(req.Msi, req.Path, req.Arguments.ToArray());
                var r = await AppRemovalAgent.RunUninstallerAsync(launcher, cmd, ct, deps.UninstallerRoots, deps.MachineUninstallEntries).ConfigureAwait(false);
                return new OperationOutcome
                {
                    Result = new OperationResult
                    {
                        Ok = r.Ok,
                        ErrorCode = r.Ok ? ErrorCode.Unspecified : ErrorCode.Failed,
                        ExitCode = r.ExitCode,
                        Error = r.Error ?? string.Empty
                    }
                };
            },

            SetScheduledTaskAsync = async (req, ct) =>
            {
                var r = await AppRemovalAgent.SetScheduledTaskAsync(launcher, req.TaskPath, req.Enabled, ct).ConfigureAwait(false);
                var detail = new AppRemovalDetail();
                if (!string.IsNullOrEmpty(r.TaskState))
                    detail.TaskState = r.TaskState;
                return new OperationOutcome
                {
                    Result = new OperationResult
                    {
                        Ok = r.Ok,
                        ErrorCode = r.Ok ? ErrorCode.Unspecified : ErrorCode.Failed,
                        ExitCode = r.ExitCode,
                        Error = r.Error ?? string.Empty
                    },
                    AppRemoval = detail
                };
            },

            SetTaskWakeToRunAsync = actions.SetTaskWakeToRunAsync,
            ManageResumeTaskAsync = actions.ManageResumeTaskAsync,
            ManageSecuritySettingAsync = actions.ManageSecuritySettingAsync,
            ApplyLinuxHardeningAsync = actions.ApplyLinuxHardeningAsync,
            OptimizeVolumesAsync = actions.OptimizeVolumesAsync,
            InstallOsUpdatesAsync = actions.InstallOsUpdatesAsync,
            CleanTempFilesAsync = actions.CleanTempFilesAsync,
            StopProcessAsync = actions.StopProcessAsync,
            AnalyzeCrashDumpAsync = actions.AnalyzeCrashDumpAsync,
            SetCapturePrivacyAsync = actions.SetCapturePrivacyAsync,
            ManageAudioServicesAsync = actions.ManageAudioServicesAsync,
            InstallDotNetSdkAsync = actions.InstallDotNetSdkAsync,
            ManageHpBatteryChargeAsync = actions.ManageHpBatteryChargeAsync,
            ManageMemoryDiagnosticAsync = actions.ManageMemoryDiagnosticAsync,
            ManageDiskReadScanAsync = actions.ManageDiskReadScanAsync,
            ManageDriveSelfTestAsync = actions.ManageDriveSelfTestAsync,
            ManageCoolingModesAsync = actions.ManageCoolingModesAsync,
            ManageBatteryDrainPowerAsync = actions.ManageBatteryDrainPowerAsync,
            RunSleepStudyAsync = actions.RunSleepStudyAsync,
            ListAllUsersPackagesAsync = actions.ListAllUsersPackagesAsync,
            ManageVendorDriverAsync = actions.ManageVendorDriverAsync,
            ManageSystemProtectionAsync = actions.ManageSystemProtectionAsync,
            ManageShadowStorageAsync = actions.ManageShadowStorageAsync,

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
                    var (ok, restarting, error) = await deps.SelfUpdater(
                        req.Channel == ProtoAppUpdateChannel.Prerelease ? CoreAppUpdateChannel.Prerelease : CoreAppUpdateChannel.Stable, relaunch, ct).ConfigureAwait(false);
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

            HandlesFirmwareSource = source => source == InstallFirmwareRequest.SourceOneofCase.LinuxFwupd
                ? OperatingSystem.IsLinux()
                : deps.BiosOperations is not null,

            InstallFirmwareAsync = deps.BiosOperations is null && !OperatingSystem.IsLinux()
                ? null
                : async (req, report, ct) =>
                {
                    // No time limit in here: a started flash runs until it exits. The operation itself ends at timeout_ms.
                    if (req.SourceCase == InstallFirmwareRequest.SourceOneofCase.LinuxFwupd && OperatingSystem.IsLinux())
                    {
                        return FromProcessResult(await launcher.RunAsync(
                            "fwupdmgr", ["update", "--assume-yes", "--no-reboot-check"], Timeout.InfiniteTimeSpan, CancellationToken.None, outputLine: line => report(null, line)).ConfigureAwait(false));
                    }

                    if (deps.BiosOperations is null)
                        throw new RpcException(new Status(StatusCode.Unimplemented, $"Firmware source '{req.SourceCase}' is not available on this computer."));

                    switch (req.SourceCase)
                    {
                        case InstallFirmwareRequest.SourceOneofCase.WindowsUpdate:
                        {
                            if (!Guid.TryParseExact(req.WindowsUpdate.UpdateId, "D", out var updateId))
                                throw new RpcException(new Status(StatusCode.InvalidArgument, "WindowsUpdateFirmware.update_id must be a GUID in hyphenated 'D' format."));

                            report(10, $"Installing Windows Update firmware {updateId}");
                            var outcome = await deps.BiosOperations.InstallWindowsUpdateAsync(updateId, Timeout.InfiniteTimeSpan, CancellationToken.None).ConfigureAwait(false);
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
                                VendorId: ContractValues.ToVendorId(vendor.Vendor),
                                InstallMode: ToInstallModeString(vendor.InstallMode),
                                PackagePath: vendor.HasPackagePath ? vendor.PackagePath : null,
                                ExpectedSha256: vendor.HasExpectedSha256 ? vendor.ExpectedSha256 : null,
                                AllowReboot: vendor.AllowReboot,
                                InfRelativePath: vendor.HasInfRelativePath ? vendor.InfRelativePath : null,
                                TimeoutMs: timeoutMs,
                                InstallerSwitches: [.. vendor.InstallerSwitches]);

                            report(10, $"Starting vendor firmware installer ({ContractValues.ToVendorId(vendor.Vendor)})");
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
                    timeout: OperationTimeouts.ResolveTimeout(req.HasTimeoutMs ? req.TimeoutMs : null, OperationTimeouts.SystemFileRepairDefaultMs),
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
            },

            GetServiceStateAsync = async (serviceName, ct) =>
            {
                if (!AdminCommandAllowlist.IsServiceUnitName(serviceName))
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "service_name must be a systemd .service unit."));
                var pr = await launcher.RunAsync("systemctl", ["is-active", "--", serviceName], TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
                var state = (pr.StdOut ?? string.Empty).Trim();
                return CoreReadMappers.CreateServiceState(pr.ExitCode == 0 && string.Equals(state, "active", StringComparison.OrdinalIgnoreCase), state);
            },

            SetPowerSettingAsync = async (req, ct) =>
            {
                if (req.Value is < 0 or > 100)
                    return RefusedOutcome("Power setting value must be between 0 and 100.");
                var scheme = req.HasSchemeGuid && Guid.TryParse(req.SchemeGuid, out var g) ? g.ToString("D") : "SCHEME_CURRENT";
                var pr = await launcher.RunAsync("powercfg.exe", ["/setacvalueindex", scheme, "SUB_PROCESSOR", "PROCTHROTTLEMAX", req.Value.ToString()], TimeSpan.FromSeconds(60), ct).ConfigureAwait(false);
                if (pr.ExitCode == 0 && (!req.HasActivateIfActive || req.ActivateIfActive))
                    await launcher.RunAsync("powercfg.exe", ["/setactive", scheme], TimeSpan.FromSeconds(30), ct).ConfigureAwait(false);
                return FromProcessResult(pr);
            },

            SyncSystemTimeAsync = async (req, ct) =>
            {
                var (exe, args) = req.Mode switch
                {
                    SyncSystemTimeRequest.Types.Mode.ResyncNow => ("w32tm.exe", new[] { "/resync", "/force" }),
                    SyncSystemTimeRequest.Types.Mode.EnableNtp => ("timedatectl", new[] { "set-ntp", "true" }),
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported SyncSystemTime mode."))
                };
                return FromProcessResult(await launcher.RunAsync(exe, args, TimeSpan.FromSeconds(60), ct).ConfigureAwait(false));
            },

            ManageShutdownAsync = async (req, ct) =>
            {
                if (req.ActionCase == ShutdownRequest.ActionOneofCase.SetSignInNoticeAside)
                    return await actions.ManageSignInNoticeAsync(SignInNoticeAction.SetAside, ct).ConfigureAwait(false);
                if (req.ActionCase == ShutdownRequest.ActionOneofCase.RestoreSignInNotice)
                    return await actions.ManageSignInNoticeAsync(SignInNoticeAction.Restore, ct).ConfigureAwait(false);
                var (exe, args) = req.ActionCase switch
                {
                    ShutdownRequest.ActionOneofCase.Abort => OperatingSystem.IsWindows()
                        ? ("shutdown.exe", new[] { "/a" })
                        : ("shutdown", new[] { "-c" }),
                    ShutdownRequest.ActionOneofCase.Restart => OperatingSystem.IsWindows()
                        ? ("shutdown.exe", WindowsRestartArgs(req.Restart))
                        : ("shutdown", LinuxRestartArgs(req.Restart)),
                    ShutdownRequest.ActionOneofCase.RestartToFirmwareSetup => ("systemctl", new[] { "reboot", "--firmware-setup" }),
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "ShutdownRequest.action must be set."))
                };
                return FromProcessResult(await launcher.RunAsync(exe, args, TimeSpan.FromSeconds(60), ct).ConfigureAwait(false));
            },

            RunNetworkToolAsync = async (req, ct) =>
            {
                var (exe, args) = req.Action switch
                {
                    NetworkToolRequest.Types.Action.IpconfigFlushDns => ("ipconfig.exe", new[] { "/flushdns" }),
                    NetworkToolRequest.Types.Action.IpconfigRenew => ("ipconfig.exe", new[] { "/renew" }),
                    NetworkToolRequest.Types.Action.NetshWlanInterfaces => ("netsh.exe", new[] { "wlan", "show", "interfaces" }),
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported NetworkTool action."))
                };
                var timeout = OperationTimeouts.ResolveTimeout(req.HasTimeoutMs ? req.TimeoutMs : null, OperationTimeouts.NetworkToolDefaultMs);
                return FromProcessResult(await launcher.RunAsync(exe, args, timeout, ct).ConfigureAwait(false));
            },

            RunPowerCfgAsync = async (req, ct) =>
            {
                string[] args = req.ActionCase switch
                {
                    PowerCfgRequest.ActionOneofCase.Read => req.Read switch
                    {
                        PowerCfgRead.ActiveScheme => ["/getactivescheme"],
                        PowerCfgRead.SleepStates => ["/availablesleepstates"],
                        PowerCfgRead.Requests => ["/requests"],
                        PowerCfgRead.WakeTimers => ["/waketimers"],
                        PowerCfgRead.LastWake => ["/lastwake"],
                        PowerCfgRead.WakeArmedDevices => ["/devicequery", "wake_armed"],
                        _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported PowerCfgRead value."))
                    },
                    PowerCfgRequest.ActionOneofCase.SetActiveSchemeGuid => ["/setactive", req.SetActiveSchemeGuid],
                    PowerCfgRequest.ActionOneofCase.DisableDeviceWake => ["/devicedisablewake", req.DisableDeviceWake],
                    PowerCfgRequest.ActionOneofCase.EnableDeviceWake => ["/deviceenablewake", req.EnableDeviceWake],
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "PowerCfgRequest.action must be set."))
                };
                var timeout = OperationTimeouts.ResolveTimeout(req.HasTimeoutMs ? req.TimeoutMs : null, OperationTimeouts.PowerCfgDefaultMs);
                return FromProcessResult(await launcher.RunAsync("powercfg.exe", Checked("powercfg.exe", args), timeout, ct).ConfigureAwait(false));
            },

            QueryEventLogAsync = async (req, ct) =>
            {
                var args = new List<string> { "qe", req.Channel };
                if (req.HasXpathQuery && !string.IsNullOrWhiteSpace(req.XpathQuery))
                {
                    args.Add($"/q:{req.XpathQuery}");
                }
                if (req.HasMaxEvents && req.MaxEvents > 0)
                {
                    args.Add($"/c:{req.MaxEvents}");
                }
                if (req.HasReverseDirection)
                {
                    args.Add($"/rd:{(req.ReverseDirection ? "true" : "false")}");
                }
                args.Add(req.Format switch
                {
                    EventLogQueryRequest.Types.Format.RenderedXml => "/f:RenderedXml",
                    EventLogQueryRequest.Types.Format.Xml => "/f:XML",
                    EventLogQueryRequest.Types.Format.Text => "/f:Text",
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported EventLogQuery format."))
                });
                var timeout = OperationTimeouts.ResolveTimeout(req.HasTimeoutMs ? req.TimeoutMs : null, OperationTimeouts.EventLogQueryDefaultMs);
                return FromProcessResult(await launcher.RunAsync("wevtutil.exe", Checked("wevtutil.exe", args), timeout, ct).ConfigureAwait(false));
            },

            RunPnpToolAsync = async (req, ct) =>
            {
                string[] args = req.ActionCase switch
                {
                    PnpToolRequest.ActionOneofCase.ScanDevices => ["/scan-devices"],
                    PnpToolRequest.ActionOneofCase.EnumDrivers => ["/enum-drivers"],
                    PnpToolRequest.ActionOneofCase.RestartDeviceInstanceId => ["/restart-device", req.RestartDeviceInstanceId],
                    PnpToolRequest.ActionOneofCase.EnableDeviceInstanceId => ["/enable-device", req.EnableDeviceInstanceId],
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "PnpToolRequest.action must be set."))
                };
                var timeout = OperationTimeouts.ResolveTimeout(req.HasTimeoutMs ? req.TimeoutMs : null, OperationTimeouts.PnpToolDefaultMs);
                return FromProcessResult(await launcher.RunAsync("pnputil.exe", Checked("pnputil.exe", args), timeout, ct).ConfigureAwait(false));
            },

            GetSystemInfoToolAsync = async (req, ct) =>
            {
                var (exe, args) = req.Tool switch
                {
                    SystemInfoToolRequest.Types.Tool.TpmDeviceInfo => ("tpmtool.exe", new[] { "getdeviceinformation" }),
                    SystemInfoToolRequest.Types.Tool.DsregcmdStatus => ("dsregcmd.exe", new[] { "/status" }),
                    SystemInfoToolRequest.Types.Tool.W32TmQueryStatus => ("w32tm.exe", new[] { "/query", "/status", "/verbose" }),
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported SystemInfoTool value."))
                };
                var timeout = OperationTimeouts.ResolveTimeout(req.HasTimeoutMs ? req.TimeoutMs : null, OperationTimeouts.SystemInfoToolDefaultMs);
                return FromProcessResult(await launcher.RunAsync(exe, args, timeout, ct).ConfigureAwait(false));
            },

            RunDiskCleanupAsync = async (req, report, ct) =>
            {
                var timeout = OperationTimeouts.ResolveTimeout(req.HasTimeoutMs ? req.TimeoutMs : null, OperationTimeouts.DiskCleanupDefaultMs);
                var pr = await launcher.RunAsync("cleanmgr.exe", RemotePCDiagnostics.Core.Storage.PreviousWindowsCleanup.CleanmgrArgs, timeout, ct, outputLine: line => report(null, line)).ConfigureAwait(false);
                return FromProcessResult(pr);
            },

            EnableFirewallAsync = async (_, ct) =>
                FromProcessResult(await launcher.RunAsync("ufw", ["--force", "enable"], TimeSpan.FromSeconds(60), ct).ConfigureAwait(false)),

            RunLinuxPackageActionAsync = async (req, report, ct) =>
            {
                var (exe, args) = req.Action switch
                {
                    LinuxPackageActionRequest.Types.Action.AptUpdate => ("apt-get", new[] { "update" }),
                    LinuxPackageActionRequest.Types.Action.AptUpgrade => ("apt-get", AdminCommandAllowlist.AptUpgradeArgs.ToArray()),
                    LinuxPackageActionRequest.Types.Action.AptUpgradeFixMissing => ("apt-get", AdminCommandAllowlist.AptUpgradeFixMissingArgs.ToArray()),
                    LinuxPackageActionRequest.Types.Action.DnfUpgrade => ("dnf", new[] { "upgrade", "-y" }),
                    LinuxPackageActionRequest.Types.Action.UbuntuDriversInstall => ("ubuntu-drivers", new[] { "install" }),
                    LinuxPackageActionRequest.Types.Action.UbuntuDriversAutoinstall => ("ubuntu-drivers", new[] { "autoinstall" }),
                    LinuxPackageActionRequest.Types.Action.EnableDnfAutomaticTimer => ("systemctl", new[] { "enable", "--now", "dnf-automatic.timer" }),
                    LinuxPackageActionRequest.Types.Action.InstallAllowlistedPackage => BuildLinuxPackageInstallCommand(req.PackageManager, req.Package),
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported LinuxPackageAction action."))
                };
                var timeout = OperationTimeouts.ResolveTimeout(req.HasTimeoutMs ? req.TimeoutMs : null, OperationTimeouts.LinuxPackageActionDefaultMs);
                var pr = await launcher.RunAsync(exe, args, timeout, ct, outputLine: line => report(null, line)).ConfigureAwait(false);
                return FromProcessResult(pr);
            },

            RunSmartCtlAsync = async (req, ct) =>
            {
                RequireDisk(req.DevicePath);
                var args = req.Action switch
                {
                    SmartCtlRequest.Types.Action.QueryHealth => new[] { "-i", "-H", "-l", "selftest", "-j", req.DevicePath },
                    SmartCtlRequest.Types.Action.QueryHealthWithCaps => new[] { "-i", "-H", "-c", "-l", "selftest", "-j", req.DevicePath },
                    SmartCtlRequest.Types.Action.StartShortTest => new[] { "-t", "short", "-j", req.DevicePath },
                    SmartCtlRequest.Types.Action.StartLongTest => new[] { "-t", "long", "-j", req.DevicePath },
                    SmartCtlRequest.Types.Action.AbortTest => new[] { "-X", "-j", req.DevicePath },
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported SmartCtl action."))
                };
                var timeout = OperationTimeouts.ResolveTimeout(req.HasTimeoutMs ? req.TimeoutMs : null, OperationTimeouts.SmartCtlDefaultMs);
                return FromProcessResult(await launcher.RunAsync("smartctl", args, timeout, ct).ConfigureAwait(false));
            },

            SampleBlockDeviceSurfaceAsync = async (req, ct) =>
            {
                RequireDisk(req.DevicePath);
                if (req.BlockSizeBytes is <= 0 or > MaxSurfaceSampleBytes || req.SkipBytes < 0)
                    return RefusedOutcome("Invalid block size or skip offset.");
                // Reading past the page cache needs whole 4 KB blocks; an unaligned sample is read through it.
                var aligned = req.BlockSizeBytes % 4096 == 0 && req.SkipBytes % 4096 == 0;
                var args = new[] { $"if={req.DevicePath}", "of=/dev/null", $"bs={req.BlockSizeBytes}", "count=1", $"skip={req.SkipBytes}", aligned ? "iflag=skip_bytes,direct" : "iflag=skip_bytes" };
                var timeout = OperationTimeouts.ResolveTimeout(req.HasTimeoutMs ? req.TimeoutMs : null, OperationTimeouts.SurfaceSampleDefaultMs);
                return FromProcessResult(await launcher.RunAsync("dd", args, timeout, ct).ConfigureAwait(false));
            },

            RefreshFirmwareCatalogAsync = async (_, ct) =>
                FromProcessResult(await launcher.RunAsync("fwupdmgr", ["refresh", "--force"], TimeSpan.FromMinutes(2), ct).ConfigureAwait(false)),
        }, deps.Log);
    }

    private const int MaxSurfaceSampleBytes = 4 * 1024 * 1024;

    /// <summary>The arguments, once the tool's own rule accepts them. The app checks too, but the Agent decides what it runs.</summary>
    private static IReadOnlyList<string> Checked(string tool, IReadOnlyList<string> args) =>
        AdminCommandAllowlist.TryValidateArguments(tool, args, out var error)
            ? args
            : throw new RpcException(new Status(StatusCode.InvalidArgument, error ?? "The Agent doesn't run this command."));

    private static void RequireDisk(string devicePath)
    {
        if (!AdminCommandAllowlist.IsSafeBlockDevicePath(devicePath))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "device_path must be a disk under /dev."));
    }

    private static AdminPipeSetting ToAdminPipeSetting(ManageServiceRequest req) =>
        req.ActionCase switch
        {
            ManageServiceRequest.ActionOneofCase.StartType => new AdminPipeSetting(
                AdminPipeSetting.ServiceStartType,
                Target: req.ServiceName,
                Text: req.StartType switch
                {
                    ServiceStartType.Automatic => "Automatic",
                    ServiceStartType.AutomaticDelayed => "AutomaticDelayed",
                    ServiceStartType.Manual => "Manual",
                    ServiceStartType.Disabled => "Disabled",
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
                Number: req.DelayedStart switch
                {
                    ProtoDelayedStart.Remove => null,
                    ProtoDelayedStart.Off => 0,
                    ProtoDelayedStart.On => 1,
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported ServiceDelayedStart."))
                }),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "ManageServiceRequest.action must be set."))
        };

    private static AdminPipeSetting ToAdminPipeSetting(SystemSettingRequest req) =>
        req.SettingCase switch
        {
            SystemSettingRequest.SettingOneofCase.StartupApproved => new AdminPipeSetting(
                AdminPipeSetting.StartupApproved,
                Target: req.StartupApproved.Target,
                Bytes: req.StartupApproved.ChangeCase == StartupApprovedSetting.ChangeOneofCase.Value ? req.StartupApproved.Value.ToByteArray() : null),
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

    /// <summary>The tweaks that answer something have a detail for it; the others' text is a message.</summary>
    internal static OperationOutcome ToTweakOutcome(MachineTweakRequest.TweakOneofCase tweak, bool ok, string? text)
    {
        var outcome = new OperationOutcome { Result = new OperationResult { Ok = ok, ErrorCode = ok ? ErrorCode.Unspecified : ErrorCode.Failed } };
        if (tweak is MachineTweakRequest.TweakOneofCase.DevdriveCreate or MachineTweakRequest.TweakOneofCase.PersistentDevdriveCreate
            && DevDriveMountResult.FromJson(text) is { } mounted)
        {
            if (ok) outcome.DevDrive = AgentAnswerDetails.Map(mounted);
            text = mounted.Error;
        }
        else if (tweak == MachineTweakRequest.TweakOneofCase.RegistryKeyDelete && ok)
        {
            outcome.RegistryKeyDelete = new RegistryKeyDeleteDetail { Deleted = text == "deleted" };
            text = null;
        }
        outcome.Result.StdOut = text ?? string.Empty;
        outcome.Result.Message = text ?? string.Empty;
        outcome.Result.Error = ok ? string.Empty : text ?? "Machine tweak failed.";
        return outcome;
    }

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
                AdminPipeTweak.ExtensionBlockAdd, Target: ContractValues.ToWindows(req.ExtensionBlockAdd.Browser), Name: req.ExtensionBlockAdd.ValueName, Text: req.ExtensionBlockAdd.ExtensionId),
            MachineTweakRequest.TweakOneofCase.ExtensionBlockRemove => new AdminPipeTweak(
                AdminPipeTweak.ExtensionBlockRemove, Target: ContractValues.ToWindows(req.ExtensionBlockRemove.Browser), Name: req.ExtensionBlockRemove.ValueName, Text: req.ExtensionBlockRemove.ExtensionId),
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
        BiosInstallMode.LenovoPackageCommand => "lenovo_package_command",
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
            if (root.TryGetProperty("On", out var onStr) && onStr.ValueKind == JsonValueKind.String)
                status.On = string.Equals(onStr.GetString(), "True", StringComparison.OrdinalIgnoreCase);
            else if (root.TryGetProperty("on", out var on) && on.ValueKind is JsonValueKind.True or JsonValueKind.False)
                status.On = on.GetBoolean();

            if (root.TryGetProperty("Mode", out var modeUpper) && modeUpper.ValueKind == JsonValueKind.String)
                status.RunningMode = modeUpper.GetString() ?? string.Empty;
            else if (root.TryGetProperty("runningMode", out var mode) && mode.ValueKind == JsonValueKind.String)
                status.RunningMode = mode.GetString() ?? string.Empty;

            var parsedFolders = new List<string>();
            if (root.TryGetProperty("Paths", out var pathsUpper))
                AddStringOrArray(pathsUpper, parsedFolders);
            else if (root.TryGetProperty("excludedFolders", out var folders))
                AddStringOrArray(folders, parsedFolders);

            var parsedProcs = new List<string>();
            if (root.TryGetProperty("Procs", out var procsUpper))
                AddStringOrArray(procsUpper, parsedProcs);
            else if (root.TryGetProperty("excludedProcesses", out var procs))
                AddStringOrArray(procs, parsedProcs);

            if (root.TryGetProperty("exclusionsReadable", out var readable) && readable.ValueKind is JsonValueKind.True or JsonValueKind.False)
            {
                status.ExclusionsReadable = readable.GetBoolean();
            }
            else
            {
                status.ExclusionsReadable = !parsedFolders.Concat(parsedProcs)
                    .Any(x => x.StartsWith("N/A", StringComparison.OrdinalIgnoreCase));
            }

            if (status.ExclusionsReadable)
            {
                status.ExcludedFolders.AddRange(parsedFolders);
                status.ExcludedProcesses.AddRange(parsedProcs);
            }
        }
        catch (JsonException)
        {
        }

        return status;

        static void AddStringOrArray(JsonElement element, List<string> target)
        {
            if (element.ValueKind == JsonValueKind.String && element.GetString() is { Length: > 0 } single)
                target.Add(single);
            else if (element.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in element.EnumerateArray())
                    if (item.ValueKind == JsonValueKind.String && item.GetString() is { Length: > 0 } s)
                        target.Add(s);
            }
        }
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
                DismAction.Types.Mode.ScanHealth => ["/English", "/Online", "/Cleanup-Image", "/ScanHealth"],
                DismAction.Types.Mode.RestoreHealth => req.Dism.ImageSource is { } source
                    ? ["/English", "/Online", "/Cleanup-Image", "/RestoreHealth", RemotePCDiagnostics.Core.Areas.WindowsRepair.ImageSourceArg(DismImagePath(source), DismImageIndex(source)), "/LimitAccess"]
                    : ["/English", "/Online", "/Cleanup-Image", "/RestoreHealth"],
                DismAction.Types.Mode.AnalyzeComponentStore => ["/English", "/Online", "/Cleanup-Image", "/AnalyzeComponentStore"],
                DismAction.Types.Mode.StartComponentCleanup => ["/English", "/Online", "/Cleanup-Image", "/StartComponentCleanup"],
                DismAction.Types.Mode.GetCurrentEdition => ["/English", "/Online", "/Get-CurrentEdition"],
                DismAction.Types.Mode.GetWimInfo when req.Dism.ImageSource is { } image => image.HasIndex
                    ? ["/English", "/Get-WimInfo", $"/WimFile:{DismImagePath(image)}", $"/Index:{DismImageIndex(image)}"]
                    : ["/English", "/Get-WimInfo", $"/WimFile:{DismImagePath(image)}"],
                _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported DISM mode."))
            }),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "SystemFileRepairRequest.action must be set."))
        };

    private static string DismImagePath(DismImageSource source) =>
        RemotePCDiagnostics.Core.Areas.WindowsRepair.IsImagePath(source.ImagePath)
            ? source.ImagePath
            : throw new RpcException(new Status(StatusCode.InvalidArgument, "image_path must be a full path to a .wim or .esd file."));

    private static int DismImageIndex(DismImageSource source) =>
        source.HasIndex && source.Index is >= 1 and <= 999
            ? source.Index
            : throw new RpcException(new Status(StatusCode.InvalidArgument, "index must be 1 to 999."));

    private static string[] WindowsRestartArgs(RestartSpec restart)
    {
        string[] args = [restart.ReopenApps ? "/g" : "/r", "/t", Math.Clamp(restart.DelaySeconds, 0, 600).ToString(System.Globalization.CultureInfo.InvariantCulture)];
        return RestartMessage(restart) is { } message ? [.. args, "/c", message] : args;
    }

    private static string[] LinuxRestartArgs(RestartSpec restart)
    {
        string[] args = ["-r", restart.DelaySeconds <= 0 ? "now" : $"+{Math.Max(1, restart.DelaySeconds / 60)}"];
        return RestartMessage(restart) is { } message ? [.. args, message] : args;
    }

    /// <summary>What the person sees before the restart. Windows takes 512 characters at most, and a leading '-' would read as an option.</summary>
    private static string? RestartMessage(RestartSpec restart)
    {
        if (!restart.HasMessage) return null;
        var text = new string([.. restart.Message.Where(c => c != '"' && !char.IsControl(c))]).Trim().TrimStart('-', '/');
        return text.Length == 0 ? null : text.Length > 512 ? text[..512] : text;
    }

    private static async Task<OperationOutcome> ManageSystemdUnitAsync(IProcessLauncher launcher, ManageServiceRequest req, CancellationToken ct)
    {
        if (!AdminCommandAllowlist.IsServiceUnitName(req.ServiceName))
            return RefusedOutcome("The service must be a systemd .service unit.");
        var verb = req.ActionCase == ManageServiceRequest.ActionOneofCase.State
            ? req.State switch
            {
                ServiceStateAction.Restart => "restart",
                ServiceStateAction.ResetFailed => "reset-failed",
                ServiceStateAction.ReloadOrRestart => "reload-or-restart",
                _ => null,
            }
            : null;
        return verb is null
            ? RefusedOutcome("On Linux the Agent restarts, reloads and resets services, nothing else.")
            : FromProcessResult(await launcher.RunAsync("systemctl", [verb, "--", req.ServiceName], TimeSpan.FromMinutes(2), ct).ConfigureAwait(false));
    }

    private static OperationOutcome FromProcessResult(ProcessResult pr)
    {
        var ok = !pr.TimedOut && pr.ExitCode == 0;
        return new OperationOutcome
        {
            Result = new OperationResult
            {
                Ok = ok,
                ErrorCode = pr.TimedOut ? ErrorCode.TimedOut : (ok ? ErrorCode.Unspecified : ErrorCode.Failed),
                ExitCode = pr.ExitCode,
                StdOut = pr.StdOut ?? string.Empty,
                StdErr = pr.StdErr ?? string.Empty,
                Error = pr.TimedOut ? "Command timed out." : (ok ? string.Empty : (pr.StdErr ?? $"Exited with code {pr.ExitCode}."))
            }
        };
    }

    private static (string Exe, string[] Args) BuildLinuxPackageInstallCommand(
        LinuxPackageActionRequest.Types.PackageManager manager,
        LinuxPackageActionRequest.Types.Package pkg)
    {
        var pkgName = pkg switch
        {
            LinuxPackageActionRequest.Types.Package.LinuxFirmware => "linux-firmware",
            LinuxPackageActionRequest.Types.Package.UnattendedUpgrades => "unattended-upgrades",
            LinuxPackageActionRequest.Types.Package.DnfAutomatic => "dnf-automatic",
            LinuxPackageActionRequest.Types.Package.Smartmontools => "smartmontools",
            LinuxPackageActionRequest.Types.Package.Ffmpeg => "ffmpeg",
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported Linux package."))
        };

        return manager switch
        {
            LinuxPackageActionRequest.Types.PackageManager.Apt => ("apt-get", ["install", "-y", pkgName]),
            LinuxPackageActionRequest.Types.PackageManager.Dnf => ("dnf", ["install", "-y", pkgName]),
            LinuxPackageActionRequest.Types.PackageManager.Pacman => ("pacman", ["-S", "--noconfirm", pkgName]),
            LinuxPackageActionRequest.Types.PackageManager.Zypper => ("zypper", ["--non-interactive", "install", pkgName]),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported Linux package manager."))
        };
    }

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
            ChangedAt = Timestamp.FromDateTimeOffset(record.TimeUtc.ToUniversalTime()),
            Kind = CoreReadMappers.ToProtoChangeKind(record.Kind),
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

        var timeUtc = proto.ChangedAt?.ToDateTimeOffset() ?? DateTimeOffset.UtcNow;
        var kind = CoreReadMappers.ToCoreChangeKind(proto.Kind);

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
        proto.Channel = ContractValues.ToUpdateChannel(status.Channel);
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

    private static readonly ConcurrentDictionary<string, SemaphoreSlim> StateFileLocks = new(StringComparer.OrdinalIgnoreCase);

    private static SemaphoreSlim GetStateFileLock(string path) =>
        StateFileLocks.GetOrAdd(Path.GetFullPath(path), static _ => new SemaphoreSlim(1, 1));

    /// <summary>
    /// Atomically replaces <paramref name="path"/> via a unique temp file, retrying transient Windows
    /// <see cref="File.Move(string, string, bool)"/> failures (e.g. Defender/filter-driver scans or concurrent readers
    /// causing <c>FileNotFoundException</c> / <c>IOException</c> / <c>UnauthorizedAccessException</c>), falling back to
    /// an in-place write if atomic rename remains blocked, and always deleting any leftover <c>.tmp</c> file.
    /// </summary>
    public static async Task WriteStateFileAtomicallyAsync(
        string path,
        string contents,
        ILogger? log,
        string name,
        CancellationToken ct,
        Action<string, string>? moveFile = null)
    {
        var mover = moveFile ?? (static (src, dst) => File.Move(src, dst, overwrite: true));
        var tempPath = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            await File.WriteAllTextAsync(tempPath, contents, ct).ConfigureAwait(false);
            Exception? lastMoveError = null;
            int[] backoffMs = [25, 50, 100, 150, 250];
            for (var attempt = 0; attempt <= backoffMs.Length; attempt++)
            {
                try
                {
                    if (!File.Exists(tempPath))
                        await File.WriteAllTextAsync(tempPath, contents, ct).ConfigureAwait(false);
                    mover(tempPath, path);
                    return;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    lastMoveError = ex;
                    if (attempt < backoffMs.Length)
                        await Task.Delay(backoffMs[attempt], ct).ConfigureAwait(false);
                }
            }

            // Fallback: write directly in-place so a filter-driver rename quirk never drops benchmark/workflow state.
            log?.LogWarning("[state] WriteState('{Name}') atomic rename failed after retries ({Error}); writing directly.", name, lastMoveError?.Message);
            await using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read, 4096, useAsync: true);
            await using var writer = new StreamWriter(fs);
            await writer.WriteAsync(contents.AsMemory(), ct).ConfigureAwait(false);
            await writer.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            try
            {
                if (File.Exists(tempPath))
                    File.Delete(tempPath);
            }
            catch
            {
                // Best-effort cleanup of orphaned temp file.
            }
        }
    }
}
