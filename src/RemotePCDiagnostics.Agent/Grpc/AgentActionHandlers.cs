using System.Globalization;
using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Battery;
using RemotePCDiagnostics.Core.Cooling;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Session;
using HpBatterySetting = RemotePCDiagnostics.Agent.Grpc.V1.HpBatterySetting;

namespace RemotePCDiagnostics.Agent.Grpc;

/// <summary>
/// Server-side handlers for the 23 typed elevated domain action RPCs that replaced the untyped <c>RunAgentScript</c> RPC.
/// Every action runs natively in C# via <see cref="AgentNativeRunner"/> after allowlist validation through <see cref="AgentScripts.Plan"/>.
/// </summary>
internal sealed class AgentActionHandlers(AgentControlHandlerDependencies deps, IProcessLauncher launcher)
{
    private IAgentNativeOps NativeOps => deps.NativeOps ?? launcher as IAgentNativeOps ?? WindowsAgentNativeOps.Instance;

    public Task<OperationOutcome> ManageSecuritySettingAsync(SecuritySettingRequest req, CancellationToken ct)
    {
        var script = req.ActionCase switch
        {
            SecuritySettingRequest.ActionOneofCase.ReadKey => AgentScripts.Of(AgentScripts.SecurityRead, req.ReadKey),
            SecuritySettingRequest.ActionOneofCase.ApplyKey => AgentScripts.Of(AgentScripts.SecurityApply, req.ApplyKey),
            SecuritySettingRequest.ActionOneofCase.Restore => AgentScripts.Of(AgentScripts.SecurityRestore, req.Restore.Key, req.Restore.PreviousValue),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "SecuritySettingRequest.action must be set.")),
        };
        return RunActionAsync(script, req.HasTimeoutMs ? req.TimeoutMs : null, report: null, ct);
    }

    public Task<OperationOutcome> ApplyLinuxHardeningAsync(LinuxHardeningRequest req, CancellationToken ct)
    {
        var script = req.ActionCase switch
        {
            LinuxHardeningRequest.ActionOneofCase.SysctlKey => AgentScripts.Of(AgentScripts.LinuxSysctl, req.SysctlKey),
            LinuxHardeningRequest.ActionOneofCase.SshSetting => AgentScripts.Of(AgentScripts.LinuxSshSetting, ContractValues.ToSshKey(req.SshSetting)),
            LinuxHardeningRequest.ActionOneofCase.EnableAptAutoUpgrades => AgentScripts.Of(AgentScripts.LinuxAptAutoUpgrades),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "LinuxHardeningRequest.action must be set.")),
        };
        return RunActionAsync(script, req.HasTimeoutMs ? req.TimeoutMs : null, report: null, ct);
    }

    public Task<OperationOutcome> OptimizeVolumesAsync(OptimizeVolumesRequest req, Action<int?, string?> report, CancellationToken ct) =>
        RunActionAsync(AgentScripts.Of(AgentScripts.OptimizeVolume, string.Concat(req.DriveLetters)), req.HasTimeoutMs ? req.TimeoutMs : null, report, ct);

    public Task<OperationOutcome> InstallOsUpdatesAsync(OsUpdateRequest req, Action<int?, string?> report, CancellationToken ct)
    {
        var script = req.TargetCase switch
        {
            OsUpdateRequest.TargetOneofCase.WindowsUpdateId => AgentScripts.Of(AgentScripts.InstallUpdate, req.WindowsUpdateId),
            OsUpdateRequest.TargetOneofCase.AllOfKind => AgentScripts.Of(AgentScripts.WindowsUpdate, req.AllOfKind switch
            {
                WindowsUpdateKind.Drivers => "drivers",
                WindowsUpdateKind.Software => "software",
                _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported WindowsUpdateKind.")),
            }),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "OsUpdateRequest.target must be set.")),
        };
        return RunActionAsync(script, req.HasTimeoutMs ? req.TimeoutMs : null, report, ct);
    }

    public Task<OperationOutcome> CleanTempFilesAsync(CleanTempRequest req, CancellationToken ct) =>
        RunActionAsync(AgentScripts.Of(AgentScripts.CleanTemp), req.HasTimeoutMs ? req.TimeoutMs : null, report: null, ct);

    public Task<OperationOutcome> StopProcessAsync(StopProcessRequest req, CancellationToken ct) =>
        RunActionAsync(AgentScripts.Of(AgentScripts.StopProcess, req.ProcessName), req.HasTimeoutMs ? req.TimeoutMs : null, report: null, ct);

    public Task<OperationOutcome> ManageResumeTaskAsync(ResumeTaskRequest req, CancellationToken ct)
    {
        AdminPipeScript script = req.ActionCase switch
        {
            ResumeTaskRequest.ActionOneofCase.Register => AgentScripts.Of(
                AgentScripts.ResumeTaskRegister,
                [ToResumeTaskKind(req.Register.Kind), req.Register.User, .. req.Register.LaunchArguments]),
            ResumeTaskRequest.ActionOneofCase.Remove => AgentScripts.Of(
                AgentScripts.ResumeTaskRemove,
                ToResumeTaskKind(req.Remove)),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "ResumeTaskRequest.action must be set.")),
        };
        return RunActionAsync(script, req.HasTimeoutMs ? req.TimeoutMs : null, report: null, ct);
    }

    public Task<OperationOutcome> ManageSignInNoticeAsync(string verb, CancellationToken ct) =>
        RunActionAsync(AgentScripts.Of(AgentScripts.SignInNotice, verb), requestedTimeoutMs: null, report: null, ct);

    public Task<OperationOutcome> SetTaskWakeToRunAsync(TaskWakeToRunRequest req, CancellationToken ct) =>
        RunActionAsync(
            AgentScripts.Of(AgentScripts.TaskWakeToRun, req.TaskPath, req.WakeToRun ? "true" : "false"),
            req.HasTimeoutMs ? req.TimeoutMs : null,
            report: null,
            ct);

    public Task<OperationOutcome> AnalyzeCrashDumpAsync(CrashDumpAnalysisRequest req, Action<int?, string?> report, CancellationToken ct) =>
        RunActionAsync(AgentScripts.Of(AgentScripts.AnalyzeCrashDump, req.DumpPath), req.HasTimeoutMs ? req.TimeoutMs : null, report, ct);

    public Task<OperationOutcome> SetCapturePrivacyAsync(CapturePrivacyRequest req, CancellationToken ct)
    {
        var capability = req.Capability switch
        {
            CaptureCapability.Microphone => "microphone",
            CaptureCapability.Webcam => "webcam",
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported CaptureCapability.")),
        };
        var value = req.Policy switch
        {
            CapturePrivacyPolicy.Allow => "Allow",
            CapturePrivacyPolicy.Deny => "Deny",
            CapturePrivacyPolicy.Clear => string.Empty,
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported CapturePrivacyPolicy.")),
        };
        return RunActionAsync(AgentScripts.Of(AgentScripts.CapturePrivacySet, capability, value), req.HasTimeoutMs ? req.TimeoutMs : null, report: null, ct);
    }

    public Task<OperationOutcome> ManageAudioServicesAsync(AudioServicesRequest req, CancellationToken ct)
    {
        var verb = req.Action switch
        {
            AudioServicesRequest.Types.Action.Start => "start",
            AudioServicesRequest.Types.Action.Restart => "restart",
            AudioServicesRequest.Types.Action.RestartAll => "restart_all",
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported AudioServicesRequest.action.")),
        };
        return RunActionAsync(AgentScripts.Of(AgentScripts.AudioServices, verb), req.HasTimeoutMs ? req.TimeoutMs : null, report: null, ct);
    }

    public Task<OperationOutcome> InstallDotNetSdkAsync(InstallDotNetSdkRequest req, Action<int?, string?> report, CancellationToken ct) =>
        RunActionAsync(
            AgentScripts.Of(AgentScripts.InstallDotNetSdk, req.MajorVersion.ToString(CultureInfo.InvariantCulture)),
            req.HasTimeoutMs ? req.TimeoutMs : null,
            report,
            ct);

    public Task<OperationOutcome> ManageHpBatteryChargeAsync(HpBatteryChargeRequest req, CancellationToken ct)
    {
        var script = req.ActionCase switch
        {
            HpBatteryChargeRequest.ActionOneofCase.ReadSetting => AgentScripts.Of(AgentScripts.HpBatteryRead, ToHpSetting(req.ReadSetting)),
            HpBatteryChargeRequest.ActionOneofCase.Set => AgentScripts.Of(AgentScripts.HpBatterySet, ToHpSetting(req.Set.Setting), req.Set.Value),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "HpBatteryChargeRequest.action must be set.")),
        };
        return RunActionAsync(script, req.HasTimeoutMs ? req.TimeoutMs : null, report: null, ct);
    }

    public Task<OperationOutcome> ManageMemoryDiagnosticAsync(MemoryDiagnosticRequest req, CancellationToken ct)
    {
        AdminPipeScript script = req.Action switch
        {
            MemoryDiagnosticRequest.Types.Action.Status => AgentScripts.Of(AgentScripts.MemoryDiagnostic, "status"),
            MemoryDiagnosticRequest.Types.Action.Cancel => AgentScripts.Of(AgentScripts.MemoryDiagnostic, "cancel"),
            MemoryDiagnosticRequest.Types.Action.Clear => AgentScripts.Of(AgentScripts.MemoryDiagnostic, "clear"),
            MemoryDiagnosticRequest.Types.Action.Schedule => AgentScripts.Of(
                AgentScripts.MemoryDiagnostic,
                "schedule",
                req.Mix switch
                {
                    MemoryTestMix.Standard => "standard",
                    MemoryTestMix.Extended => "extended",
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported MemoryTestMix.")),
                }),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported MemoryDiagnosticRequest.action.")),
        };
        return RunActionAsync(script, req.HasTimeoutMs ? req.TimeoutMs : null, report: null, ct);
    }

    public Task<OperationOutcome> ManageDiskReadScanAsync(DiskReadScanRequest req, CancellationToken ct)
    {
        AdminPipeScript script = req.ActionCase switch
        {
            DiskReadScanRequest.ActionOneofCase.Start => AgentScripts.Of(
                AgentScripts.DiskReadScan,
                "start",
                req.Start.DiskNumber.ToString(CultureInfo.InvariantCulture),
                req.Start.Mode switch
                {
                    DiskScanMode.Quick => "quick",
                    DiskScanMode.Full => "full",
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported DiskScanMode.")),
                },
                req.Start.TimeLimitMinutes.ToString(CultureInfo.InvariantCulture)),
            DiskReadScanRequest.ActionOneofCase.StatusDisk => AgentScripts.Of(
                AgentScripts.DiskReadScan,
                "status",
                req.StatusDisk.ToString(CultureInfo.InvariantCulture)),
            DiskReadScanRequest.ActionOneofCase.StopDisk => AgentScripts.Of(
                AgentScripts.DiskReadScan,
                "stop",
                req.StopDisk.ToString(CultureInfo.InvariantCulture)),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "DiskReadScanRequest.action must be set.")),
        };
        return RunActionAsync(script, req.HasTimeoutMs ? req.TimeoutMs : null, report: null, ct);
    }

    public Task<OperationOutcome> ManageDriveSelfTestAsync(DriveSelfTestRequest req, CancellationToken ct)
    {
        AdminPipeScript script = req.ActionCase switch
        {
            DriveSelfTestRequest.ActionOneofCase.List => AgentScripts.Of(AgentScripts.DriveSelfTest, "list"),
            DriveSelfTestRequest.ActionOneofCase.StatusDisk => AgentScripts.Of(
                AgentScripts.DriveSelfTest,
                "status",
                req.StatusDisk.ToString(CultureInfo.InvariantCulture)),
            DriveSelfTestRequest.ActionOneofCase.AbortDisk => AgentScripts.Of(
                AgentScripts.DriveSelfTest,
                "abort",
                req.AbortDisk.ToString(CultureInfo.InvariantCulture)),
            DriveSelfTestRequest.ActionOneofCase.Start => AgentScripts.Of(
                AgentScripts.DriveSelfTest,
                "start",
                req.Start.DiskNumber.ToString(CultureInfo.InvariantCulture),
                req.Start.Kind switch
                {
                    SelfTestKind.Short => "short",
                    SelfTestKind.Extended => "extended",
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported SelfTestKind.")),
                }),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "DriveSelfTestRequest.action must be set.")),
        };
        return RunActionAsync(script, req.HasTimeoutMs ? req.TimeoutMs : null, report: null, ct);
    }

    public Task<OperationOutcome> ManageCoolingModesAsync(CoolingModesRequest req, CancellationToken ct)
    {
        AdminPipeScript script = req.ActionCase switch
        {
            CoolingModesRequest.ActionOneofCase.List => AgentScripts.Of(AgentScripts.CoolingModes, CoolingModesAction.List),
            CoolingModesRequest.ActionOneofCase.Restore => AgentScripts.Of(AgentScripts.CoolingModes, CoolingModesAction.Restore),
            CoolingModesRequest.ActionOneofCase.Set => AgentScripts.Of(
                AgentScripts.CoolingModes,
                CoolingModesAction.Set,
                req.Set.Kind switch
                {
                    CoolingModeKind.Windows => CoolingModes.WindowsKind,
                    CoolingModeKind.Maker => CoolingModes.MakerKind,
                    CoolingModeKind.FanMax => CoolingModes.FanMaxKind,
                    _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported CoolingModeKind.")),
                },
                req.Set.ModeId),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "CoolingModesRequest.action must be set.")),
        };
        return RunActionAsync(script, req.HasTimeoutMs ? req.TimeoutMs : null, report: null, ct);
    }

    public Task<OperationOutcome> ManageBatteryDrainPowerAsync(BatteryDrainPowerRequest req, CancellationToken ct)
    {
        var verb = req.Action switch
        {
            BatteryDrainPowerRequest.Types.Action.Apply => "apply",
            BatteryDrainPowerRequest.Types.Action.Renew => "renew",
            BatteryDrainPowerRequest.Types.Action.Restore => "restore",
            BatteryDrainPowerRequest.Types.Action.Shutdown => "shutdown",
            BatteryDrainPowerRequest.Types.Action.Status => "status",
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported BatteryDrainPowerRequest.action.")),
        };
        return RunActionAsync(AgentScripts.Of(AgentScripts.BatteryDrainPower, verb), req.HasTimeoutMs ? req.TimeoutMs : null, report: null, ct);
    }

    public Task<OperationOutcome> RunSleepStudyAsync(SleepStudyRequest req, Action<int?, string?> report, CancellationToken ct) =>
        RunActionAsync(AgentScripts.Of(AgentScripts.SleepStudy), req.HasTimeoutMs ? req.TimeoutMs : null, report, ct);

    public Task<OperationOutcome> ListAllUsersPackagesAsync(ListAllUsersPackagesRequest req, CancellationToken ct) =>
        RunActionAsync(
            AgentScripts.Of(AgentScripts.ListAllUsersPackages, req.IncludeFrameworks ? "true" : "false"),
            req.HasTimeoutMs ? req.TimeoutMs : null,
            report: null,
            ct);

    public Task<OperationOutcome> ManageVendorDriverAsync(VendorDriverRequest req, Action<int?, string?> report, CancellationToken ct)
    {
        AdminPipeScript script = req.ActionCase switch
        {
            VendorDriverRequest.ActionOneofCase.Stage => AgentScripts.Of(
                AgentScripts.InstallVendorDriver,
                "stage",
                ToVendor(req.Stage.Vendor),
                req.Stage.PackageId,
                req.Stage.DownloadUrl),
            VendorDriverRequest.ActionOneofCase.Install => req.Install.HasDeviceInstanceId && !string.IsNullOrWhiteSpace(req.Install.DeviceInstanceId)
                ? AgentScripts.Of(AgentScripts.InstallVendorDriver, "install", ToVendor(req.Install.Vendor), req.Install.PackageId, req.Install.Sha256, req.Install.DeviceInstanceId)
                : AgentScripts.Of(AgentScripts.InstallVendorDriver, "install", ToVendor(req.Install.Vendor), req.Install.PackageId, req.Install.Sha256),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "VendorDriverRequest.action must be set.")),
        };
        return RunActionAsync(script, req.HasTimeoutMs ? req.TimeoutMs : null, report, ct);
    }

    public Task<OperationOutcome> ManageSystemProtectionAsync(SystemProtectionRequest req, CancellationToken ct)
    {
        var verb = req.Action switch
        {
            SystemProtectionRequest.Types.Action.Enable => "enable",
            SystemProtectionRequest.Types.Action.Disable => "disable",
            SystemProtectionRequest.Types.Action.Checkpoint => "checkpoint",
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported SystemProtectionRequest.action.")),
        };
        return RunActionAsync(AgentScripts.Of(AgentScripts.SystemProtection, verb, req.DriveLetter), req.HasTimeoutMs ? req.TimeoutMs : null, report: null, ct);
    }

    public Task<OperationOutcome> ManageShadowStorageAsync(ShadowStorageRequest req, CancellationToken ct)
    {
        AdminPipeScript script = req.Action switch
        {
            ShadowStorageRequest.Types.Action.Read => AgentScripts.Of(AgentScripts.ShadowStorage, "read", req.DriveLetter),
            ShadowStorageRequest.Types.Action.Grow => AgentScripts.Of(AgentScripts.ShadowStorage, "grow", req.DriveLetter),
            ShadowStorageRequest.Types.Action.Set => AgentScripts.Of(
                AgentScripts.ShadowStorage,
                "set",
                req.DriveLetter,
                req.Bytes.ToString(CultureInfo.InvariantCulture)),
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported ShadowStorageRequest.action.")),
        };
        return RunActionAsync(script, req.HasTimeoutMs ? req.TimeoutMs : null, report: null, ct);
    }

    private async Task<OperationOutcome> RunActionAsync(
        AdminPipeScript script,
        int? requestedTimeoutMs,
        Action<int?, string?>? report,
        CancellationToken ct)
    {
        if (AgentScripts.Plan(script, deps.AppFolder, out var refusal) is not { } plan || plan.Native is not { } native)
        {
            return new OperationOutcome
            {
                Result = new OperationResult
                {
                    Ok = false,
                    ErrorCode = ErrorCode.Refused,
                    Error = refusal ?? "That change isn't allowed.",
                },
            };
        }

        var timeout = OperationTimeouts.ResolveTimeout(requestedTimeoutMs, OperationTimeouts.AgentActionDefaultMs);
        var pr = await AgentNativeRunner.RunAsync(NativeOps, native, timeout, ct).ConfigureAwait(false);

        var outcome = ToOutcome(script.Name, pr);
        AgentAnswerDetails.Fill(script.Name, outcome);
        if (report is not null && !string.IsNullOrWhiteSpace(outcome.Result.StdOut))
            report(100, outcome.Result.StdOut);
        return outcome;
    }

    private static OperationOutcome ToOutcome(string script, ProcessResult pr)
    {
        var ok = !pr.TimedOut && pr.ExitCode == 0;
        var stdErr = pr.StdErr ?? string.Empty;
        return new OperationOutcome
        {
            Result = new OperationResult
            {
                Ok = ok,
                ErrorCode = ok ? ErrorCode.Unspecified
                    : pr.TimedOut ? ErrorCode.TimedOut
                    : pr.ExitCode == AgentSecuritySettings.NotKeptExitCode && (script is AgentScripts.SecurityApply or AgentScripts.SecurityRestore) ? ErrorCode.NotKept
                    : ErrorCode.Failed,
                ExitCode = pr.ExitCode,
                StdOut = pr.StdOut ?? string.Empty,
                StdErr = stdErr,
                Error = ok ? string.Empty
                    : pr.TimedOut ? "The change timed out."
                    : stdErr.Trim() is { Length: > 0 } why ? why
                    : RemotePCDiagnostics.Core.Localization.CoreText.L("Agent.Action.ChangeFailedExitCode", pr.ExitCode),
            },
        };
    }

    private static string ToHpSetting(HpBatterySetting setting) => setting switch
    {
        HpBatterySetting.HealthManager => HpBatteryCharge.HealthManager,
        HpBatterySetting.CareFunction => HpBatteryCharge.CareFunction,
        _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported HpBatterySetting.")),
    };

    private static string ToVendor(DriverVendor vendor) => vendor switch
    {
        DriverVendor.Hp => "HP",
        DriverVendor.Lenovo => "Lenovo",
        DriverVendor.Dell => "Dell",
        _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported DriverVendor.")),
    };

    private static string ToResumeTaskKind(ResumeTaskKind kind) => kind switch
    {
        ResumeTaskKind.Reboot => AgentScripts.RebootTask,
        ResumeTaskKind.Workflow => AgentScripts.WorkflowTask,
        _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "Unsupported ResumeTaskKind.")),
    };
}
