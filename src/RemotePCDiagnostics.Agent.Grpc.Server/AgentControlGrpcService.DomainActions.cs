using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.Operations;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Server;

public sealed partial class AgentControlGrpcService
{
    /// <summary>A value the contract names: not <c>_UNSPECIFIED</c>, and not a number from a newer app.</summary>
    private static bool IsNamed<T>(T value) where T : struct, Enum => Enum.IsDefined(value) && !EqualityComparer<T>.Default.Equals(value, default);

    public override async Task<OperationOutcome> SetTaskWakeToRun(TaskWakeToRunRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (string.IsNullOrWhiteSpace(request.TaskPath))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "task_path is required."));
        if (!request.HasWakeToRun)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "wake_to_run is required."));

        var handler = _handlers.SetTaskWakeToRunAsync ?? throw Unimplemented("SetTaskWakeToRun");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ManageResumeTask(ResumeTaskRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        switch (request.ActionCase)
        {
            case ResumeTaskRequest.ActionOneofCase.Register:
                if (request.Register.Kind == ResumeTaskKind.Unspecified || !Enum.IsDefined(request.Register.Kind))
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "register.kind must be a known non-unspecified value."));
                if (string.IsNullOrWhiteSpace(request.Register.User))
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "register.user is required."));
                break;
            case ResumeTaskRequest.ActionOneofCase.Remove:
                if (request.Remove == ResumeTaskKind.Unspecified || !Enum.IsDefined(request.Remove))
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "remove must be a known non-unspecified value."));
                break;
            default:
                throw new RpcException(new Status(StatusCode.InvalidArgument, "ResumeTaskRequest.action must be set."));
        }

        var handler = _handlers.ManageResumeTaskAsync ?? throw Unimplemented("ManageResumeTask");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ManageSecuritySetting(SecuritySettingRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        switch (request.ActionCase)
        {
            case SecuritySettingRequest.ActionOneofCase.ReadKey when !string.IsNullOrWhiteSpace(request.ReadKey):
            case SecuritySettingRequest.ActionOneofCase.ApplyKey when !string.IsNullOrWhiteSpace(request.ApplyKey):
                break;
            case SecuritySettingRequest.ActionOneofCase.Restore when !string.IsNullOrWhiteSpace(request.Restore.Key):
                break;
            default:
                throw new RpcException(new Status(StatusCode.InvalidArgument, "SecuritySettingRequest.action must be set with a non-empty key."));
        }

        var handler = _handlers.ManageSecuritySettingAsync ?? throw Unimplemented("ManageSecuritySetting");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ApplyLinuxHardening(LinuxHardeningRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        switch (request.ActionCase)
        {
            case LinuxHardeningRequest.ActionOneofCase.SysctlKey when !string.IsNullOrWhiteSpace(request.SysctlKey):
            case LinuxHardeningRequest.ActionOneofCase.SshSetting when IsNamed(request.SshSetting):
            case LinuxHardeningRequest.ActionOneofCase.EnableAptAutoUpgrades:
                break;
            default:
                throw new RpcException(new Status(StatusCode.InvalidArgument, "LinuxHardeningRequest.action must be set."));
        }

        var handler = _handlers.ApplyLinuxHardeningAsync ?? throw Unimplemented("ApplyLinuxHardening");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }

    public override async Task OptimizeVolumes(
        OptimizeVolumesRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.DriveLetters.Count == 0 || !request.DriveLetters.All(d => d.Length == 1 && char.IsAsciiLetter(d[0])))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "drive_letters needs one letter for each drive."));

        var handler = _handlers.OptimizeVolumesAsync ?? throw Unimplemented("OptimizeVolumes");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);

        await RunStreamingOperationAsync(
            "OptimizeVolumes",
            request.OperationId,
            request,
            timeout,
            context,
            (opId, req, ct) => handler(req, (p, line) => _operations.AppendUpdate(opId, p, line), ct)).ConfigureAwait(false);
        await StreamUpdatesAsync(request.OperationId, responseStream, context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task InstallOsUpdates(
        OsUpdateRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        switch (request.TargetCase)
        {
            case OsUpdateRequest.TargetOneofCase.WindowsUpdateId when !string.IsNullOrWhiteSpace(request.WindowsUpdateId):
            case OsUpdateRequest.TargetOneofCase.AllOfKind when IsNamed(request.AllOfKind):
                break;
            default:
                throw new RpcException(new Status(StatusCode.InvalidArgument, "OsUpdateRequest.target must be set."));
        }

        var handler = _handlers.InstallOsUpdatesAsync ?? throw Unimplemented("InstallOsUpdates");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);

        await RunStreamingOperationAsync(
            "InstallOsUpdates",
            request.OperationId,
            request,
            timeout,
            context,
            (opId, req, ct) => handler(req, (p, line) => _operations.AppendUpdate(opId, p, line), ct)).ConfigureAwait(false);
        await StreamUpdatesAsync(request.OperationId, responseStream, context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> CleanTempFiles(CleanTempRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        var handler = _handlers.CleanTempFilesAsync ?? throw Unimplemented("CleanTempFiles");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> StopProcess(StopProcessRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (string.IsNullOrWhiteSpace(request.ProcessName))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "process_name is required."));

        var handler = _handlers.StopProcessAsync ?? throw Unimplemented("StopProcess");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }

    public override async Task AnalyzeCrashDump(
        CrashDumpAnalysisRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (string.IsNullOrWhiteSpace(request.DumpPath))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "dump_path is required."));

        var handler = _handlers.AnalyzeCrashDumpAsync ?? throw Unimplemented("AnalyzeCrashDump");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);

        await RunStreamingOperationAsync(
            "AnalyzeCrashDump",
            request.OperationId,
            request,
            timeout,
            context,
            (opId, req, ct) => handler(req, (p, line) => _operations.AppendUpdate(opId, p, line), ct)).ConfigureAwait(false);
        await StreamUpdatesAsync(request.OperationId, responseStream, context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> SetCapturePrivacy(CapturePrivacyRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.Capability == CaptureCapability.Unspecified || !Enum.IsDefined(request.Capability))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "CapturePrivacyRequest.capability must be a known non-unspecified value."));
        if (request.Policy == CapturePrivacyPolicy.Unspecified || !Enum.IsDefined(request.Policy))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "CapturePrivacyRequest.policy must be a known non-unspecified value."));

        var handler = _handlers.SetCapturePrivacyAsync ?? throw Unimplemented("SetCapturePrivacy");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ManageAudioServices(AudioServicesRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.Action == AudioServicesRequest.Types.Action.Unspecified || !Enum.IsDefined(request.Action))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "AudioServicesRequest.action must be a known non-unspecified value."));

        var handler = _handlers.ManageAudioServicesAsync ?? throw Unimplemented("ManageAudioServices");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }

    public override async Task InstallDotNetSdk(
        InstallDotNetSdkRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.MajorVersion <= 0)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "major_version must be positive."));

        var handler = _handlers.InstallDotNetSdkAsync ?? throw Unimplemented("InstallDotNetSdk");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);

        await RunStreamingOperationAsync(
            "InstallDotNetSdk",
            request.OperationId,
            request,
            timeout,
            context,
            (opId, req, ct) => handler(req, (p, line) => _operations.AppendUpdate(opId, p, line), ct)).ConfigureAwait(false);
        await StreamUpdatesAsync(request.OperationId, responseStream, context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ManageHpBatteryCharge(HpBatteryChargeRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        switch (request.ActionCase)
        {
            case HpBatteryChargeRequest.ActionOneofCase.ReadSetting when IsNamed(request.ReadSetting):
            case HpBatteryChargeRequest.ActionOneofCase.Set when IsNamed(request.Set.Setting):
                break;
            default:
                throw new RpcException(new Status(StatusCode.InvalidArgument, "HpBatteryChargeRequest.action must be set with a known setting."));
        }

        var handler = _handlers.ManageHpBatteryChargeAsync ?? throw Unimplemented("ManageHpBatteryCharge");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ManageMemoryDiagnostic(MemoryDiagnosticRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.Action == MemoryDiagnosticRequest.Types.Action.Unspecified || !Enum.IsDefined(request.Action))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "MemoryDiagnosticRequest.action must be a known non-unspecified value."));
        if (request.Action == MemoryDiagnosticRequest.Types.Action.Schedule
            && (request.Mix == MemoryTestMix.Unspecified || !Enum.IsDefined(request.Mix)))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "MemoryDiagnosticRequest.mix must be set when scheduling."));

        var handler = _handlers.ManageMemoryDiagnosticAsync ?? throw Unimplemented("ManageMemoryDiagnostic");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ManageDiskReadScan(DiskReadScanRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        switch (request.ActionCase)
        {
            case DiskReadScanRequest.ActionOneofCase.Start:
                if (request.Start.Mode == DiskScanMode.Unspecified || !Enum.IsDefined(request.Start.Mode))
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "start.mode must be a known non-unspecified value."));
                if (!request.Start.HasDiskNumber)
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "start.disk_number is required."));
                break;
            case DiskReadScanRequest.ActionOneofCase.StatusDisk:
            case DiskReadScanRequest.ActionOneofCase.StopDisk:
                break;
            default:
                throw new RpcException(new Status(StatusCode.InvalidArgument, "DiskReadScanRequest.action must be set."));
        }

        var handler = _handlers.ManageDiskReadScanAsync ?? throw Unimplemented("ManageDiskReadScan");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ManageDriveSelfTest(DriveSelfTestRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        switch (request.ActionCase)
        {
            case DriveSelfTestRequest.ActionOneofCase.List:
            case DriveSelfTestRequest.ActionOneofCase.StatusDisk:
            case DriveSelfTestRequest.ActionOneofCase.AbortDisk:
                break;
            case DriveSelfTestRequest.ActionOneofCase.Start:
                if (request.Start.Kind == SelfTestKind.Unspecified || !Enum.IsDefined(request.Start.Kind))
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "start.kind must be a known non-unspecified value."));
                if (!request.Start.HasDiskNumber)
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "start.disk_number is required."));
                break;
            default:
                throw new RpcException(new Status(StatusCode.InvalidArgument, "DriveSelfTestRequest.action must be set."));
        }

        var handler = _handlers.ManageDriveSelfTestAsync ?? throw Unimplemented("ManageDriveSelfTest");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ManageCoolingModes(CoolingModesRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        switch (request.ActionCase)
        {
            case CoolingModesRequest.ActionOneofCase.List:
            case CoolingModesRequest.ActionOneofCase.Restore:
                break;
            case CoolingModesRequest.ActionOneofCase.Set:
                if (request.Set.Kind == CoolingModeKind.Unspecified || !Enum.IsDefined(request.Set.Kind))
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "set.kind must be a known non-unspecified value."));
                if (string.IsNullOrWhiteSpace(request.Set.ModeId))
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "set.mode_id is required."));
                break;
            default:
                throw new RpcException(new Status(StatusCode.InvalidArgument, "CoolingModesRequest.action must be set."));
        }

        var handler = _handlers.ManageCoolingModesAsync ?? throw Unimplemented("ManageCoolingModes");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ManageBatteryDrainPower(BatteryDrainPowerRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.Action == BatteryDrainPowerRequest.Types.Action.Unspecified || !Enum.IsDefined(request.Action))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "BatteryDrainPowerRequest.action must be a known non-unspecified value."));

        var handler = _handlers.ManageBatteryDrainPowerAsync ?? throw Unimplemented("ManageBatteryDrainPower");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }

    public override async Task RunSleepStudy(
        SleepStudyRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        var handler = _handlers.RunSleepStudyAsync ?? throw Unimplemented("RunSleepStudy");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);

        await RunStreamingOperationAsync(
            "RunSleepStudy",
            request.OperationId,
            request,
            timeout,
            context,
            (opId, req, ct) => handler(req, (p, line) => _operations.AppendUpdate(opId, p, line), ct)).ConfigureAwait(false);
        await StreamUpdatesAsync(request.OperationId, responseStream, context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ListAllUsersPackages(ListAllUsersPackagesRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        var handler = _handlers.ListAllUsersPackagesAsync ?? throw Unimplemented("ListAllUsersPackages");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }

    public override async Task ManageVendorDriver(
        VendorDriverRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        switch (request.ActionCase)
        {
            case VendorDriverRequest.ActionOneofCase.Stage:
                if (!IsNamed(request.Stage.Vendor) || string.IsNullOrWhiteSpace(request.Stage.PackageId) || string.IsNullOrWhiteSpace(request.Stage.DownloadUrl))
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "stage.vendor, stage.package_id, and stage.download_url are required."));
                break;
            case VendorDriverRequest.ActionOneofCase.Install:
                if (!IsNamed(request.Install.Vendor) || string.IsNullOrWhiteSpace(request.Install.PackageId) || string.IsNullOrWhiteSpace(request.Install.Sha256))
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "install.vendor, install.package_id, and install.sha256 are required."));
                break;
            default:
                throw new RpcException(new Status(StatusCode.InvalidArgument, "VendorDriverRequest.action must be set."));
        }

        var handler = _handlers.ManageVendorDriverAsync ?? throw Unimplemented("ManageVendorDriver");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);

        await RunStreamingOperationAsync(
            "ManageVendorDriver",
            request.OperationId,
            request,
            timeout,
            context,
            (opId, req, ct) => handler(req, (p, line) => _operations.AppendUpdate(opId, p, line), ct)).ConfigureAwait(false);
        await StreamUpdatesAsync(request.OperationId, responseStream, context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ManageSystemProtection(SystemProtectionRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.Action == SystemProtectionRequest.Types.Action.Unspecified || !Enum.IsDefined(request.Action))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "SystemProtectionRequest.action must be a known non-unspecified value."));
        if (string.IsNullOrWhiteSpace(request.DriveLetter))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "drive_letter is required."));

        var handler = _handlers.ManageSystemProtectionAsync ?? throw Unimplemented("ManageSystemProtection");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ManageShadowStorage(ShadowStorageRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.Action == ShadowStorageRequest.Types.Action.Unspecified || !Enum.IsDefined(request.Action))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "ShadowStorageRequest.action must be a known non-unspecified value."));
        if (string.IsNullOrWhiteSpace(request.DriveLetter))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "drive_letter is required."));
        if (request.Action == ShadowStorageRequest.Types.Action.Set && !request.HasBytes)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "bytes is required when action is SET."));

        var handler = _handlers.ManageShadowStorageAsync ?? throw Unimplemented("ManageShadowStorage");
        var timeout = OperationTimeouts.ResolveTimeout(request.HasTimeoutMs ? request.TimeoutMs : null, OperationTimeouts.AgentActionDefaultMs);
        return await RunUnaryOperationAsync(request.OperationId, OperationRequestHash.Compute(request), context, ct => handler(request.Clone(), ct), timeout).ConfigureAwait(false);
    }
}
