using System.Globalization;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Battery;
using RemotePCDiagnostics.Core.Cooling;
using RemotePCDiagnostics.Core.Drivers;
using RemotePCDiagnostics.Core.Session;
using HpBatterySetting = RemotePCDiagnostics.Agent.Grpc.V1.HpBatterySetting;

namespace RemotePCDiagnostics.Agent.Grpc.Client;

/// <summary>
/// Maps <see cref="AdminPipeScript"/> invocations from <see cref="GrpcElevatedCommandBridge.RunAgentScriptAsync"/>
/// onto their strongly-typed domain RPCs in <c>Protos/agent_control.proto</c>.
/// </summary>
internal static class GrpcAgentActionRouter
{
    public sealed record RouteResult(
        bool Valid,
        OperationOutcome? Outcome,
        IReadOnlyList<string> StreamedLines,
        string? Refusal);

    public static async Task<RouteResult> RunAsync(
        AgentControl.AgentControlClient client,
        string operationId,
        AdminPipeScript script,
        TimeSpan timeout,
        Action<string>? outputLine,
        CancellationToken ct)
    {
        var args = script.Args ?? [];
        var timeoutMs = OperationTimeouts.ToOptionalProtoTimeoutMs(timeout);
        string? Arg(int i) => i < args.Count ? args[i] : null;
        static RouteResult Refuse(string why) => new(false, null, [], why);

        switch (script.Name)
        {
            case AgentScripts.SecurityRead:
                if (args.Count != 1 || string.IsNullOrWhiteSpace(Arg(0)))
                    return Refuse("That isn't a security setting this app changes.");
                return await UnaryAsync(client.ManageSecuritySettingAsync(
                    WithTimeout(new SecuritySettingRequest { OperationId = operationId, ReadKey = Arg(0)! }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);

            case AgentScripts.SecurityApply:
                if (args.Count != 1 || string.IsNullOrWhiteSpace(Arg(0)))
                    return Refuse("That isn't a security setting this app changes.");
                return await UnaryAsync(client.ManageSecuritySettingAsync(
                    WithTimeout(new SecuritySettingRequest { OperationId = operationId, ApplyKey = Arg(0)! }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);

            case AgentScripts.SecurityRestore:
                if (args.Count != 2 || string.IsNullOrWhiteSpace(Arg(0)) || Arg(1) is null)
                    return Refuse("That isn't a security setting this app changes.");
                return await UnaryAsync(client.ManageSecuritySettingAsync(
                    WithTimeout(new SecuritySettingRequest
                    {
                        OperationId = operationId,
                        Restore = new SecuritySettingRestore { Key = Arg(0)!, PreviousValue = Arg(1)! },
                    }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);

            case AgentScripts.OptimizeVolume:
                if (args.Count != 1 || RemediationService.DriveLetters(Arg(0)) is not { Length: > 0 } letters)
                    return Refuse("That isn't a drive letter.");
                return await StreamAsync(
                    operationId,
                    client.OptimizeVolumes(WithTimeout(new OptimizeVolumesRequest { OperationId = operationId, DriveLetters = { letters.Select(c => c.ToString()) } }, timeoutMs), cancellationToken: ct),
                    outputLine,
                    ct).ConfigureAwait(false);

            case AgentScripts.InstallUpdate:
                if (args.Count != 1 || string.IsNullOrWhiteSpace(Arg(0)))
                    return Refuse("That isn't a Windows Update ID.");
                return await StreamAsync(
                    operationId,
                    client.InstallOsUpdates(WithTimeout(new OsUpdateRequest { OperationId = operationId, WindowsUpdateId = Arg(0)! }, timeoutMs), cancellationToken: ct),
                    outputLine,
                    ct).ConfigureAwait(false);

            case AgentScripts.WindowsUpdate:
                if (args.Count != 1 || Arg(0) is not ("drivers" or "software"))
                    return Refuse("Only driver or software updates.");
                return await StreamAsync(
                    operationId,
                    client.InstallOsUpdates(WithTimeout(new OsUpdateRequest { OperationId = operationId, AllOfKind = Arg(0) == "drivers" ? WindowsUpdateKind.Drivers : WindowsUpdateKind.Software }, timeoutMs), cancellationToken: ct),
                    outputLine,
                    ct).ConfigureAwait(false);

            case AgentScripts.CleanTemp:
                if (args.Count != 0)
                    return Refuse("Cleaning temporary files takes no arguments.");
                return await UnaryAsync(client.CleanTempFilesAsync(
                    WithTimeout(new CleanTempRequest { OperationId = operationId }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);

            case AgentScripts.LinuxSysctl:
                if (args.Count != 1 || string.IsNullOrWhiteSpace(Arg(0)))
                    return Refuse("That isn't a Linux sysctl setting this app changes.");
                return await UnaryAsync(client.ApplyLinuxHardeningAsync(
                    WithTimeout(new LinuxHardeningRequest { OperationId = operationId, SysctlKey = Arg(0)! }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);

            case AgentScripts.LinuxSshSetting:
                var sshSetting = ContractValues.ToSshSetting(Arg(0));
                if (args.Count != 1 || sshSetting == LinuxSshSetting.Unspecified)
                    return Refuse("That isn't an SSH setting this app changes.");
                return await UnaryAsync(client.ApplyLinuxHardeningAsync(
                    WithTimeout(new LinuxHardeningRequest { OperationId = operationId, SshSetting = sshSetting }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);

            case AgentScripts.LinuxAptAutoUpgrades:
                if (args.Count != 0)
                    return Refuse("Enabling apt automatic upgrades takes no arguments.");
                return await UnaryAsync(client.ApplyLinuxHardeningAsync(
                    WithTimeout(new LinuxHardeningRequest { OperationId = operationId, EnableAptAutoUpgrades = new Empty() }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);

            case AgentScripts.StopProcess:
                if (args.Count != 1 || string.IsNullOrWhiteSpace(Arg(0)))
                    return Refuse("That process is protected or isn't a process name.");
                return await UnaryAsync(client.StopProcessAsync(
                    WithTimeout(new StopProcessRequest { OperationId = operationId, ProcessName = Arg(0)! }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);

            case AgentScripts.ResumeTaskRegister:
            {
                if (args.Count < 3 || ParseResumeTaskKind(Arg(0)) is not { } kind || string.IsNullOrWhiteSpace(Arg(1)))
                    return Refuse("That isn't a sign-in task this app creates.");
                var spec = new ResumeTaskRegisterSpec { Kind = kind, User = Arg(1)! };
                spec.LaunchArguments.AddRange(args.Skip(2));
                return await UnaryAsync(client.ManageResumeTaskAsync(
                    WithTimeout(new ResumeTaskRequest { OperationId = operationId, Register = spec }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);
            }

            case AgentScripts.ResumeTaskRemove:
                if (args.Count != 1 || ParseResumeTaskKind(Arg(0)) is not { } removeKind)
                    return Refuse("That isn't a sign-in task this app creates.");
                return await UnaryAsync(client.ManageResumeTaskAsync(
                    WithTimeout(new ResumeTaskRequest { OperationId = operationId, Remove = removeKind }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);

            case AgentScripts.SignInNotice:
            {
                if (args.Count != 1 || !SignInNoticeAction.IsVerb(Arg(0)))
                    return Refuse("That isn't something this app does to the sign-in notice.");
                var notice = new ShutdownRequest { OperationId = operationId };
                if (Arg(0) == SignInNoticeAction.SetAside) notice.SetSignInNoticeAside = new Google.Protobuf.WellKnownTypes.Empty();
                else notice.RestoreSignInNotice = new Google.Protobuf.WellKnownTypes.Empty();
                return await UnaryAsync(client.ManageShutdownAsync(notice, cancellationToken: ct), outputLine).ConfigureAwait(false);
            }

            case AgentScripts.TaskWakeToRun:
                if (args.Count != 2 || string.IsNullOrWhiteSpace(Arg(0)) || Arg(1) is not ("true" or "false"))
                    return Refuse("That isn't a valid scheduled task wake setting.");
                return await UnaryAsync(client.SetTaskWakeToRunAsync(
                    WithTimeout(new TaskWakeToRunRequest { OperationId = operationId, TaskPath = Arg(0)!, WakeToRun = Arg(1) == "true" }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);

            case AgentScripts.AnalyzeCrashDump:
                if (args.Count != 1 || string.IsNullOrWhiteSpace(Arg(0)))
                    return Refuse("That dump path isn't in a Windows system dump folder.");
                return await StreamAsync(
                    operationId,
                    client.AnalyzeCrashDump(WithTimeout(new CrashDumpAnalysisRequest { OperationId = operationId, DumpPath = Arg(0)! }, timeoutMs), cancellationToken: ct),
                    outputLine,
                    ct).ConfigureAwait(false);

            case AgentScripts.CapturePrivacySet:
            {
                if (args.Count != 2)
                    return Refuse("That isn't a privacy switch this app changes.");
                var capability = Arg(0) switch
                {
                    "microphone" => CaptureCapability.Microphone,
                    "webcam" => CaptureCapability.Webcam,
                    _ => CaptureCapability.Unspecified,
                };
                var policy = Arg(1) switch
                {
                    "Allow" => CapturePrivacyPolicy.Allow,
                    "Deny" => CapturePrivacyPolicy.Deny,
                    "" => CapturePrivacyPolicy.Clear,
                    _ => CapturePrivacyPolicy.Unspecified,
                };
                if (capability == CaptureCapability.Unspecified || policy == CapturePrivacyPolicy.Unspecified)
                    return Refuse("That isn't a privacy switch this app changes.");
                return await UnaryAsync(client.SetCapturePrivacyAsync(
                    WithTimeout(new CapturePrivacyRequest { OperationId = operationId, Capability = capability, Policy = policy }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);
            }

            case AgentScripts.AudioServices:
            {
                if (args.Count != 1)
                    return Refuse("That isn't something this app does to Windows Audio.");
                var action = Arg(0) switch
                {
                    "start" => AudioServicesRequest.Types.Action.Start,
                    "restart" => AudioServicesRequest.Types.Action.Restart,
                    "restart_all" => AudioServicesRequest.Types.Action.RestartAll,
                    _ => AudioServicesRequest.Types.Action.Unspecified,
                };
                if (action == AudioServicesRequest.Types.Action.Unspecified)
                    return Refuse("That isn't something this app does to Windows Audio.");
                return await UnaryAsync(client.ManageAudioServicesAsync(
                    WithTimeout(new AudioServicesRequest { OperationId = operationId, Action = action }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);
            }

            case AgentScripts.InstallDotNetSdk:
                if (args.Count != 1 || !int.TryParse(Arg(0), NumberStyles.None, CultureInfo.InvariantCulture, out var sdkMajor))
                    return Refuse("Only .NET 10 and .NET 11 SDKs can be installed.");
                return await StreamAsync(
                    operationId,
                    client.InstallDotNetSdk(WithTimeout(new InstallDotNetSdkRequest { OperationId = operationId, MajorVersion = sdkMajor }, timeoutMs), cancellationToken: ct),
                    outputLine,
                    ct).ConfigureAwait(false);

            case AgentScripts.HpBatteryRead:
                if (args.Count != 1 || HpSetting(Arg(0)) is not { } readSetting)
                    return Refuse("That isn't an HP battery setting this app changes.");
                return await UnaryAsync(client.ManageHpBatteryChargeAsync(
                    WithTimeout(new HpBatteryChargeRequest { OperationId = operationId, ReadSetting = readSetting }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);

            case AgentScripts.HpBatterySet:
                if (args.Count != 2 || HpSetting(Arg(0)) is not { } setSetting || Arg(1) is null)
                    return Refuse("That isn't an HP battery setting this app changes.");
                return await UnaryAsync(client.ManageHpBatteryChargeAsync(
                    WithTimeout(new HpBatteryChargeRequest
                    {
                        OperationId = operationId,
                        Set = new HpBatteryChargeSet { Setting = setSetting, Value = Arg(1)! },
                    }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);

            case AgentScripts.MemoryDiagnostic:
            {
                if (args.Count == 0)
                    return Refuse("That isn't a memory test request.");
                var req = WithTimeout(new MemoryDiagnosticRequest { OperationId = operationId }, timeoutMs);
                switch (Arg(0))
                {
                    case "status" when args.Count == 1:
                        req.Action = MemoryDiagnosticRequest.Types.Action.Status;
                        break;
                    case "cancel" when args.Count == 1:
                        req.Action = MemoryDiagnosticRequest.Types.Action.Cancel;
                        break;
                    case "clear" when args.Count == 1:
                        req.Action = MemoryDiagnosticRequest.Types.Action.Clear;
                        break;
                    case "schedule" when args.Count == 2:
                        req.Action = MemoryDiagnosticRequest.Types.Action.Schedule;
                        req.Mix = Arg(1) switch
                        {
                            "standard" => MemoryTestMix.Standard,
                            "extended" => MemoryTestMix.Extended,
                            _ => MemoryTestMix.Unspecified,
                        };
                        if (req.Mix == MemoryTestMix.Unspecified)
                            return Refuse("Choose the standard or extended test.");
                        break;
                    default:
                        return Refuse("That isn't a memory test request.");
                }
                return await UnaryAsync(client.ManageMemoryDiagnosticAsync(req, cancellationToken: ct), outputLine).ConfigureAwait(false);
            }

            case AgentScripts.DiskReadScan:
            {
                if (args.Count < 2 || !int.TryParse(Arg(1), NumberStyles.None, CultureInfo.InvariantCulture, out var disk))
                    return Refuse("That isn't a disk surface scan this app runs.");
                var req = WithTimeout(new DiskReadScanRequest { OperationId = operationId }, timeoutMs);
                switch (Arg(0))
                {
                    case "start" when args.Count == 4 && int.TryParse(Arg(3), NumberStyles.None, CultureInfo.InvariantCulture, out var limit):
                        var mode = Arg(2) switch
                        {
                            "quick" => DiskScanMode.Quick,
                            "full" => DiskScanMode.Full,
                            _ => DiskScanMode.Unspecified,
                        };
                        if (mode == DiskScanMode.Unspecified)
                            return Refuse("That isn't a disk surface scan this app runs.");
                        req.Start = new DiskReadScanStart { DiskNumber = disk, Mode = mode, TimeLimitMinutes = limit };
                        break;
                    case "status" when args.Count == 2:
                        req.StatusDisk = disk;
                        break;
                    case "stop" when args.Count == 2:
                        req.StopDisk = disk;
                        break;
                    default:
                        return Refuse("That isn't a disk surface scan this app runs.");
                }
                return await UnaryAsync(client.ManageDiskReadScanAsync(req, cancellationToken: ct), outputLine).ConfigureAwait(false);
            }

            case AgentScripts.DriveSelfTest:
            {
                if (args.Count == 0)
                    return Refuse("That isn't a drive self-test request.");
                var req = WithTimeout(new DriveSelfTestRequest { OperationId = operationId }, timeoutMs);
                switch (Arg(0))
                {
                    case "list" when args.Count == 1:
                        req.List = new Empty();
                        break;
                    case "status" when args.Count == 2 && int.TryParse(Arg(1), NumberStyles.None, CultureInfo.InvariantCulture, out var statusDisk):
                        req.StatusDisk = statusDisk;
                        break;
                    case "abort" when args.Count == 2 && int.TryParse(Arg(1), NumberStyles.None, CultureInfo.InvariantCulture, out var abortDisk):
                        req.AbortDisk = abortDisk;
                        break;
                    case "start" when args.Count == 3 && int.TryParse(Arg(1), NumberStyles.None, CultureInfo.InvariantCulture, out var startDisk):
                        var kind = Arg(2) switch
                        {
                            "short" => SelfTestKind.Short,
                            "extended" => SelfTestKind.Extended,
                            _ => SelfTestKind.Unspecified,
                        };
                        if (kind == SelfTestKind.Unspecified)
                            return Refuse("That isn't a drive self-test request.");
                        req.Start = new DriveSelfTestStart { DiskNumber = startDisk, Kind = kind };
                        break;
                    default:
                        return Refuse("That isn't a drive self-test request.");
                }
                return await UnaryAsync(client.ManageDriveSelfTestAsync(req, cancellationToken: ct), outputLine).ConfigureAwait(false);
            }

            case AgentScripts.CoolingModes:
            {
                if (args.Count == 0)
                    return Refuse("That isn't a thermal mode request this app sends.");
                var req = WithTimeout(new CoolingModesRequest { OperationId = operationId }, timeoutMs);
                switch (Arg(0))
                {
                    case CoolingModesAction.List when args.Count == 1:
                        req.List = new Empty();
                        break;
                    case CoolingModesAction.Restore when args.Count == 1:
                        req.Restore = new Empty();
                        break;
                    case CoolingModesAction.Set when args.Count == 3 && !string.IsNullOrWhiteSpace(Arg(2)):
                        var kind = Arg(1) switch
                        {
                            CoolingModes.WindowsKind => CoolingModeKind.Windows,
                            CoolingModes.MakerKind => CoolingModeKind.Maker,
                            CoolingModes.FanMaxKind => CoolingModeKind.FanMax,
                            _ => CoolingModeKind.Unspecified,
                        };
                        if (kind == CoolingModeKind.Unspecified)
                            return Refuse("That isn't a thermal mode request this app sends.");
                        req.Set = new CoolingModeSet { Kind = kind, ModeId = Arg(2)! };
                        break;
                    default:
                        return Refuse("That isn't a thermal mode request this app sends.");
                }
                return await UnaryAsync(client.ManageCoolingModesAsync(req, cancellationToken: ct), outputLine).ConfigureAwait(false);
            }

            case AgentScripts.BatteryDrainPower:
            {
                if (args.Count != 1)
                    return Refuse("That isn't a battery drain test request.");
                var action = Arg(0) switch
                {
                    "apply" => BatteryDrainPowerRequest.Types.Action.Apply,
                    "renew" => BatteryDrainPowerRequest.Types.Action.Renew,
                    "restore" => BatteryDrainPowerRequest.Types.Action.Restore,
                    "shutdown" => BatteryDrainPowerRequest.Types.Action.Shutdown,
                    "status" => BatteryDrainPowerRequest.Types.Action.Status,
                    _ => BatteryDrainPowerRequest.Types.Action.Unspecified,
                };
                if (action == BatteryDrainPowerRequest.Types.Action.Unspecified)
                    return Refuse("That isn't a battery drain test request.");
                return await UnaryAsync(client.ManageBatteryDrainPowerAsync(
                    WithTimeout(new BatteryDrainPowerRequest { OperationId = operationId, Action = action }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);
            }

            case AgentScripts.SleepStudy:
                if (args.Count != 0)
                    return Refuse("Sleep Study takes no arguments.");
                return await StreamAsync(
                    operationId,
                    client.RunSleepStudy(WithTimeout(new SleepStudyRequest { OperationId = operationId }, timeoutMs), cancellationToken: ct),
                    outputLine,
                    ct).ConfigureAwait(false);

            case AgentScripts.ListAllUsersPackages:
                if (args.Count != 1 || Arg(0) is not ("true" or "false"))
                    return Refuse("Pass 'true' or 'false' for includeFrameworks.");
                return await UnaryAsync(client.ListAllUsersPackagesAsync(
                    WithTimeout(new ListAllUsersPackagesRequest { OperationId = operationId, IncludeFrameworks = Arg(0) == "true" }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);

            case AgentScripts.InstallVendorDriver:
            {
                if (args.Count is not (4 or 5))
                    return Refuse("Invalid vendor driver install request.");
                var phase = Arg(0)?.Trim().ToLowerInvariant();
                var vendor = VendorDriverInstaller.NormalizeVendor(Arg(1)) switch
                {
                    "HP" => DriverVendor.Hp,
                    "Lenovo" => DriverVendor.Lenovo,
                    "Dell" => DriverVendor.Dell,
                    _ => DriverVendor.Unspecified,
                };
                if (vendor == DriverVendor.Unspecified)
                    return Refuse("Unsupported vendor or package identifier.");
                var req = WithTimeout(new VendorDriverRequest { OperationId = operationId }, timeoutMs);
                if (phase == "stage" && args.Count == 4)
                {
                    req.Stage = new VendorDriverStage
                    {
                        Vendor = vendor,
                        PackageId = Arg(2) ?? string.Empty,
                        DownloadUrl = Arg(3) ?? string.Empty,
                    };
                }
                else if (phase == "install")
                {
                    var install = new VendorDriverInstall
                    {
                        Vendor = vendor,
                        PackageId = Arg(2) ?? string.Empty,
                        Sha256 = Arg(3) ?? string.Empty,
                    };
                    if (args.Count == 5 && Arg(4) is { } dev)
                        install.DeviceInstanceId = dev;
                    req.Install = install;
                }
                else
                {
                    return Refuse("Phase must be 'stage' or 'install'.");
                }
                return await StreamAsync(operationId, client.ManageVendorDriver(req, cancellationToken: ct), outputLine, ct).ConfigureAwait(false);
            }

            case AgentScripts.SystemProtection:
            {
                if (args.Count != 2 || string.IsNullOrWhiteSpace(Arg(1)))
                    return Refuse("System Protection expects a verb and drive letter.");
                var action = Arg(0)?.Trim().ToLowerInvariant() switch
                {
                    "enable" => SystemProtectionRequest.Types.Action.Enable,
                    "disable" => SystemProtectionRequest.Types.Action.Disable,
                    "checkpoint" => SystemProtectionRequest.Types.Action.Checkpoint,
                    _ => SystemProtectionRequest.Types.Action.Unspecified,
                };
                if (action == SystemProtectionRequest.Types.Action.Unspecified)
                    return Refuse("System Protection verb must be 'enable', 'disable', or 'checkpoint'.");
                return await UnaryAsync(client.ManageSystemProtectionAsync(
                    WithTimeout(new SystemProtectionRequest { OperationId = operationId, Action = action, DriveLetter = Arg(1)! }, timeoutMs),
                    cancellationToken: ct), outputLine).ConfigureAwait(false);
            }

            case AgentScripts.ShadowStorage:
            {
                var verb = Arg(0)?.Trim().ToLowerInvariant();
                var req = WithTimeout(new ShadowStorageRequest { OperationId = operationId }, timeoutMs);
                switch (verb)
                {
                    case "read" when args.Count == 2 && !string.IsNullOrWhiteSpace(Arg(1)):
                        req.Action = ShadowStorageRequest.Types.Action.Read;
                        req.DriveLetter = Arg(1)!;
                        break;
                    case "grow" when args.Count == 2 && !string.IsNullOrWhiteSpace(Arg(1)):
                        req.Action = ShadowStorageRequest.Types.Action.Grow;
                        req.DriveLetter = Arg(1)!;
                        break;
                    case "set" when args.Count == 3 && !string.IsNullOrWhiteSpace(Arg(1))
                        && ulong.TryParse(Arg(2), NumberStyles.None, CultureInfo.InvariantCulture, out var bytes):
                        req.Action = ShadowStorageRequest.Types.Action.Set;
                        req.DriveLetter = Arg(1)!;
                        req.Bytes = bytes;
                        break;
                    default:
                        return Refuse("Shadow storage expects 'read' or 'grow' and a drive letter, or 'set', a drive letter and a size in bytes.");
                }
                return await UnaryAsync(client.ManageShadowStorageAsync(req, cancellationToken: ct), outputLine).ConfigureAwait(false);
            }

            default:
                return Refuse($"Unknown agent script: '{script.Name}'.");
        }
    }

    private static HpBatterySetting? HpSetting(string? name) => name switch
    {
        HpBatteryCharge.HealthManager => HpBatterySetting.HealthManager,
        HpBatteryCharge.CareFunction => HpBatterySetting.CareFunction,
        _ => null,
    };

    private static ResumeTaskKind? ParseResumeTaskKind(string? kind) => kind switch
    {
        AgentScripts.RebootTask => ResumeTaskKind.Reboot,
        AgentScripts.WorkflowTask => ResumeTaskKind.Workflow,
        _ => null,
    };

    private static async Task<RouteResult> UnaryAsync(AsyncUnaryCall<OperationOutcome> call, Action<string>? outputLine)
    {
        var outcome = await call.ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(outcome.Result?.StdOut))
            outputLine?.Invoke(outcome.Result.StdOut);
        return new RouteResult(true, outcome, [], null);
    }

    private static async Task<RouteResult> StreamAsync(
        string operationId,
        AsyncServerStreamingCall<OperationUpdate> call,
        Action<string>? outputLine,
        CancellationToken ct)
    {
        var cursor = new WatchOperationCursor(operationId);
        var stdout = new List<string>();
        using (call)
        {
            await foreach (var update in call.ResponseStream.ReadAllAsync(ct).ConfigureAwait(false))
            {
                if (!cursor.Apply(update))
                    continue;
                if (!string.IsNullOrEmpty(update.OutputLine))
                {
                    stdout.Add(update.OutputLine);
                    outputLine?.Invoke(update.OutputLine);
                }
            }
        }
        return new RouteResult(true, cursor.Outcome, stdout, null);
    }

    private static T WithTimeout<T>(T req, int? timeoutMs)
    {
        if (!timeoutMs.HasValue)
            return req;
        switch (req)
        {
            case SecuritySettingRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case LinuxHardeningRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case OptimizeVolumesRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case OsUpdateRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case CleanTempRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case StopProcessRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case ResumeTaskRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case TaskWakeToRunRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case CrashDumpAnalysisRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case CapturePrivacyRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case AudioServicesRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case InstallDotNetSdkRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case HpBatteryChargeRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case MemoryDiagnosticRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case DiskReadScanRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case DriveSelfTestRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case CoolingModesRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case BatteryDrainPowerRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case SleepStudyRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case ListAllUsersPackagesRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case VendorDriverRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case SystemProtectionRequest r: r.TimeoutMs = timeoutMs.Value; break;
            case ShadowStorageRequest r: r.TimeoutMs = timeoutMs.Value; break;
        }
        return req;
    }
}
