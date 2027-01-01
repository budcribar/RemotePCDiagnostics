using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Microsoft.AspNetCore.Connections.Features;
using RemotePCDiagnostics.Agent.Grpc.Operations;
using RemotePCDiagnostics.Agent.Grpc.Security;
using RemotePCDiagnostics.Agent.Grpc.Transport;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Server;

/// <summary>
/// Implements every RPC in <see cref="AgentControl.AgentControlBase"/> over injectable
/// <see cref="AgentControlHandlers"/> and a shared <see cref="OperationTracker"/>.
/// </summary>
public sealed partial class AgentControlGrpcService : AgentControl.AgentControlBase
{
    private readonly OperationTracker _operations;
    private readonly AgentControlHandlers _handlers;
    private readonly Func<ServerCallContext, OperationCallerIdentity> _callerResolver;

    public AgentControlGrpcService(
        OperationTracker operations,
        AgentControlHandlers handlers,
        Func<ServerCallContext, OperationCallerIdentity>? callerIdentityResolver = null)
    {
        _operations = operations ?? throw new ArgumentNullException(nameof(operations));
        _handlers = handlers ?? throw new ArgumentNullException(nameof(handlers));
        _callerResolver = callerIdentityResolver ?? ResolveCallerIdentityFromContext;
    }

    // ------------------------------------------------------------------------
    // Status, enrollment and updates
    // ------------------------------------------------------------------------

    public override Task<AgentStatus> GetStatus(GetStatusRequest request, ServerCallContext context)
    {
        var restricted = ReadOnlyOpsInterceptor.RestrictedDecision(context)
            ?? ResolvePeer(context)?.IsAdministrator != true;

        var status = new AgentStatus
        {
            ContractVersion = _handlers.ContractVersion,
            Version = _handlers.Version,
            Elevated = _handlers.Elevated,
            Restricted = restricted,
            HelperPid = _handlers.HelperPid,
            StartedAt = Timestamp.FromDateTimeOffset(_handlers.StartedAt)
        };

        if (_handlers.Capabilities.Count > 0)
            status.Capabilities.AddRange(_handlers.Capabilities);

        return Task.FromResult(status);
    }

    public override Task<EnrollmentFacts> GetEnrollment(GetEnrollmentRequest request, ServerCallContext context)
        => InvokeReadAsync("GetEnrollment", _handlers.GetEnrollmentAsync, context.CancellationToken);

    public override Task<RpcdUpdateStatus> GetUpdateStatus(UpdateStatusRequest request, ServerCallContext context)
        => InvokeReadAsync<RpcdUpdateStatus>("GetUpdateStatus",
            _handlers.GetUpdateStatusAsync is null ? null : ct => _handlers.GetUpdateStatusAsync(request, ct),
            context.CancellationToken);

    public override Task<UploadBenchmarkResponse> UploadBenchmark(UploadBenchmarkRequest request, ServerCallContext context)
    {
        if (string.IsNullOrWhiteSpace(request.PayloadJson))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "payload_json is required."));

        return InvokeReadAsync<UploadBenchmarkResponse>("UploadBenchmark",
            _handlers.UploadBenchmarkAsync is null ? null : ct => _handlers.UploadBenchmarkAsync(request, ct),
            context.CancellationToken);
    }

    public override Task<PublishReportResponse> PublishReport(PublishReportRequest request, ServerCallContext context)
    {
        if (string.IsNullOrWhiteSpace(request.PayloadJson))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "payload_json is required."));

        return InvokeReadAsync<PublishReportResponse>("PublishReport",
            _handlers.PublishReportAsync is null ? null : ct => _handlers.PublishReportAsync(request, ct),
            context.CancellationToken);
    }

    // ------------------------------------------------------------------------
    // OS-neutral domain reads
    // ------------------------------------------------------------------------

    public override Task<HardwareInventorySnapshot> ReadHardwareInventory(ReadHardwareInventoryRequest request, ServerCallContext context)
        => InvokeReadAsync("ReadHardwareInventory", _handlers.ReadHardwareInventoryAsync, context.CancellationToken);

    public override Task<DeviceDriversSnapshot> ReadDeviceDrivers(ReadDeviceDriversRequest request, ServerCallContext context)
        => InvokeReadAsync("ReadDeviceDrivers", _handlers.ReadDeviceDriversAsync, context.CancellationToken);

    public override Task<ResourceUsageSnapshot> ReadResourceUsage(ReadResourceUsageRequest request, ServerCallContext context)
        => InvokeReadAsync("ReadResourceUsage", _handlers.ReadResourceUsageAsync, context.CancellationToken);

    public override Task<NetworkAdaptersSnapshot> ReadNetworkAdapters(ReadNetworkAdaptersRequest request, ServerCallContext context)
        => InvokeReadAsync("ReadNetworkAdapters", _handlers.ReadNetworkAdaptersAsync, context.CancellationToken);

    public override Task<SensorSnapshot> ReadSensors(ReadSensorsRequest request, ServerCallContext context)
        => InvokeReadAsync("ReadSensors", _handlers.ReadSensorsAsync, context.CancellationToken);

    public override Task<DriveListResponse> ReadDrives(ReadDrivesRequest request, ServerCallContext context)
        => InvokeReadAsync("ReadDrives", _handlers.ReadDrivesAsync, context.CancellationToken);

    public override Task<CrashInfoSnapshot> ReadCrashInfo(ReadCrashInfoRequest request, ServerCallContext context)
        => InvokeReadAsync("ReadCrashInfo", _handlers.ReadCrashInfoAsync, context.CancellationToken);

    public override Task<BatteryInfoSnapshot> ReadBatteryInfo(ReadBatteryInfoRequest request, ServerCallContext context)
        => InvokeReadAsync("ReadBatteryInfo", _handlers.ReadBatteryInfoAsync, context.CancellationToken);

    public override Task<SecurityPostureSnapshot> ReadSecurityPosture(ReadSecurityPostureRequest request, ServerCallContext context)
        => InvokeReadAsync("ReadSecurityPosture", _handlers.ReadSecurityPostureAsync, context.CancellationToken);

    public override Task<BiosSettingsSnapshot> ReadBiosSettings(ReadBiosSettingsRequest request, ServerCallContext context)
        => InvokeReadAsync("ReadBiosSettings", _handlers.ReadBiosSettingsAsync, context.CancellationToken);

    public override Task<RestorePointsResponse> ListRestorePoints(ListRestorePointsRequest request, ServerCallContext context)
        => InvokeReadAsync("ListRestorePoints", _handlers.ListRestorePointsAsync, context.CancellationToken);

    public override Task<DeviceEncryptionSupport> ReadDeviceEncryptionSupport(ReadDeviceEncryptionSupportRequest request, ServerCallContext context)
        => InvokeReadAsync("ReadDeviceEncryptionSupport", _handlers.ReadDeviceEncryptionSupportAsync, context.CancellationToken);

    // ------------------------------------------------------------------------
    // Elevated reads
    // ------------------------------------------------------------------------

    public override Task<DefenderStatus> ReadDefenderStatus(ReadDefenderStatusRequest request, ServerCallContext context)
        => InvokeReadAsync("ReadDefenderStatus", _handlers.ReadDefenderStatusAsync, context.CancellationToken);

    public override Task<StartupTasksResponse> ReadStartupTasks(ReadStartupTasksRequest request, ServerCallContext context)
        => InvokeReadAsync("ReadStartupTasks", _handlers.ReadStartupTasksAsync, context.CancellationToken);

    public override Task<ServiceState> GetServiceState(ServiceStateRequest request, ServerCallContext context)
    {
        if (string.IsNullOrWhiteSpace(request.ServiceName))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "service_name is required."));

        return InvokeReadAsync<ServiceState>("GetServiceState",
            _handlers.GetServiceStateAsync is null ? null : ct => _handlers.GetServiceStateAsync(request.ServiceName, ct),
            context.CancellationToken);
    }

    // ------------------------------------------------------------------------
    // Protected state, undo journal & keep-awake leases
    // ------------------------------------------------------------------------

    public override async Task<ReadStateResponse> ReadState(ReadStateRequest request, ServerCallContext context)
    {
        if (string.IsNullOrWhiteSpace(request.Name))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "name is required."));

        var handler = _handlers.ReadStateAsync ?? throw Unimplemented("ReadState");
        var contents = await handler(request.Name, context.CancellationToken).ConfigureAwait(false);
        var response = new ReadStateResponse();
        if (contents is not null)
            response.Contents = contents;
        return response;
    }

    public override async Task<OperationOutcome> WriteState(WriteStateRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (string.IsNullOrWhiteSpace(request.Name))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "name is required."));
        if (request.ChangeCase == WriteStateRequest.ChangeOneofCase.None)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "WriteStateRequest.change must be set."));

        var handler = _handlers.WriteStateAsync ?? throw Unimplemented("WriteState");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Name, request.ChangeCase == WriteStateRequest.ChangeOneofCase.Contents ? request.Contents : null, ct)).ConfigureAwait(false);
    }

    public override Task<JournalListResponse> ListJournalEntries(ListJournalEntriesRequest request, ServerCallContext context)
        => InvokeReadAsync("ListJournalEntries", _handlers.ListJournalEntriesAsync, context.CancellationToken);

    public override async Task<OperationOutcome> AddJournalEntry(AddJournalEntryRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.Record is null)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "record is required."));
        if (!Guid.TryParse(request.Record.Id, out _) || request.Record.ChangedAt is null || !IsNamed(request.Record.Kind))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "record needs an id (a GUID), changed_at and a known kind."));

        var handler = _handlers.AddJournalEntryAsync ?? throw Unimplemented("AddJournalEntry");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Record.Clone(), ct)).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> RemoveJournalEntry(RemoveJournalEntryRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (string.IsNullOrWhiteSpace(request.ChangeId))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "change_id is required."));

        var handler = _handlers.RemoveJournalEntryAsync ?? throw Unimplemented("RemoveJournalEntry");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.ChangeId, ct)).ConfigureAwait(false);
    }

    public override async Task<KeepAwakeSnapshot> GetAwakeStatus(GetAwakeStatusRequest request, ServerCallContext context)
    {
        var handler = _handlers.GetAwakeStatusAsync ?? throw Unimplemented("GetAwakeStatus");
        return await handler(_callerResolver(context), context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<KeepAwakeSnapshot> AcquireAwakeLease(AwakeLeaseRequest request, ServerCallContext context)
    {
        if (string.IsNullOrWhiteSpace(request.WorkId))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "work_id is required."));

        var handler = _handlers.AcquireAwakeLeaseAsync ?? throw Unimplemented("AcquireAwakeLease");
        return await handler(_callerResolver(context), request, context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<KeepAwakeSnapshot> ReleaseAwakeLease(AwakeReleaseRequest request, ServerCallContext context)
    {
        if (string.IsNullOrWhiteSpace(request.WorkId))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "work_id is required."));

        var handler = _handlers.ReleaseAwakeLeaseAsync ?? throw Unimplemented("ReleaseAwakeLease");
        return await handler(_callerResolver(context), request, context.CancellationToken).ConfigureAwait(false);
    }

    // ------------------------------------------------------------------------
    // Operations tracking
    // ------------------------------------------------------------------------

    public override Task<OperationStatus> GetOperationStatus(GetOperationStatusRequest request, ServerCallContext context)
        => Task.FromResult(_operations.GetStatus(request.OperationId));

    public override async Task WatchOperation(
        WatchOperationRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        await foreach (var update in _operations.WatchAsync(
            request.OperationId,
            request.AfterSequence,
            context.CancellationToken).ConfigureAwait(false))
        {
            await responseStream.WriteAsync(update, context.CancellationToken).ConfigureAwait(false);
        }
    }

    public override Task<CancelOperationResponse> CancelOperation(CancelOperationRequest request, ServerCallContext context)
        => Task.FromResult(_operations.CancelOperation(request.OperationId, _callerResolver(context)));

    // ------------------------------------------------------------------------
    // Machine setup, settings, tweaks, time and shutdown
    // ------------------------------------------------------------------------

    public override async Task<OperationOutcome> PrepareMachine(PrepareMachineRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        var handler = _handlers.PrepareMachineAsync ?? throw Unimplemented("PrepareMachine");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct)).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ManageService(ManageServiceRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (string.IsNullOrWhiteSpace(request.ServiceName))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "service_name is required."));
        if (request.ActionCase == ManageServiceRequest.ActionOneofCase.None)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "ManageServiceRequest.action must be set."));
        if (request.ActionCase == ManageServiceRequest.ActionOneofCase.DelayedStart && !IsNamed(request.DelayedStart))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "ManageServiceRequest.delayed_start must be a known non-unspecified value."));

        var handler = _handlers.ManageServiceAsync ?? throw Unimplemented("ManageService");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct)).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ApplySystemSetting(SystemSettingRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.SettingCase == SystemSettingRequest.SettingOneofCase.None)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "SystemSettingRequest.setting must be set."));
        if (request.SettingCase == SystemSettingRequest.SettingOneofCase.StartupApproved
            && request.StartupApproved.ChangeCase == StartupApprovedSetting.ChangeOneofCase.None)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "startup_approved.change must be set."));
        if (request.SettingCase == SystemSettingRequest.SettingOneofCase.AdapterDns
            && request.AdapterDns.Automatic == (request.AdapterDns.Servers.Count > 0))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "adapter_dns needs either servers or automatic."));

        var handler = _handlers.ApplySystemSettingAsync ?? throw Unimplemented("ApplySystemSetting");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct)).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ApplyMachineTweak(MachineTweakRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.TweakCase == MachineTweakRequest.TweakOneofCase.None)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "MachineTweakRequest.tweak must be set."));
        if (request.TweakCase == MachineTweakRequest.TweakOneofCase.RegistryWrite && !request.RegistryWrite.HasValue)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "registry_write.value is required."));
        if (request.TweakCase == MachineTweakRequest.TweakOneofCase.ExtensionBlockAdd
            && (request.ExtensionBlockAdd.Browser == BrowserKind.Unspecified || !System.Enum.IsDefined(request.ExtensionBlockAdd.Browser)))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "ExtensionBlockChange.browser must be a known non-unspecified value."));
        if (request.TweakCase == MachineTweakRequest.TweakOneofCase.ExtensionBlockRemove
            && (request.ExtensionBlockRemove.Browser == BrowserKind.Unspecified || !System.Enum.IsDefined(request.ExtensionBlockRemove.Browser)))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "ExtensionBlockChange.browser must be a known non-unspecified value."));

        var handler = _handlers.ApplyMachineTweakAsync ?? throw Unimplemented("ApplyMachineTweak");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct)).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> SetPowerSetting(PowerSettingRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.Setting == PowerSettingKind.Unspecified || !System.Enum.IsDefined(request.Setting))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "PowerSettingRequest.setting must be a known non-unspecified value."));
        if (request.HasSchemeGuid && !Guid.TryParse(request.SchemeGuid, out _))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "PowerSettingRequest.scheme_guid must be a valid GUID."));
        if (!request.HasValue)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "PowerSettingRequest.value is required."));

        var handler = _handlers.SetPowerSettingAsync ?? throw Unimplemented("SetPowerSetting");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct)).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> SyncSystemTime(SyncSystemTimeRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.Mode == SyncSystemTimeRequest.Types.Mode.Unspecified || !System.Enum.IsDefined(request.Mode))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "SyncSystemTimeRequest.mode must be a known non-unspecified value."));

        var handler = _handlers.SyncSystemTimeAsync ?? throw Unimplemented("SyncSystemTime");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct)).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> ManageShutdown(ShutdownRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.ActionCase == ShutdownRequest.ActionOneofCase.None)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "ShutdownRequest.action must be set."));
        if (request.ActionCase == ShutdownRequest.ActionOneofCase.Restart && !request.Restart.HasDelaySeconds)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "restart.delay_seconds is required."));

        var handler = _handlers.ManageShutdownAsync ?? throw Unimplemented("ManageShutdown");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct)).ConfigureAwait(false);
    }

    // ------------------------------------------------------------------------
    // App removal, scripts, audit, updates and module host
    // ------------------------------------------------------------------------

    public override async Task<OperationOutcome> RemoveAppx(RemoveAppxRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        var handler = _handlers.RemoveAppxAsync ?? throw Unimplemented("RemoveAppx");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct)).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> KeepReinstalledAppx(KeepReinstalledAppxRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        var handler = _handlers.KeepReinstalledAppxAsync ?? throw Unimplemented("KeepReinstalledAppx");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct)).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> RunUninstaller(RunUninstallerRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (string.IsNullOrWhiteSpace(request.Path))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "path is required."));

        var handler = _handlers.RunUninstallerAsync ?? throw Unimplemented("RunUninstaller");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct)).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> SetScheduledTask(SetScheduledTaskRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (string.IsNullOrWhiteSpace(request.TaskPath))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "task_path is required."));
        if (!request.HasEnabled)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "enabled is required."));

        var handler = _handlers.SetScheduledTaskAsync ?? throw Unimplemented("SetScheduledTask");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct)).ConfigureAwait(false);
    }

    public override async Task RunSecurityAudit(
        SecurityAuditRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        var handler = _handlers.RunSecurityAuditAsync ?? throw Unimplemented("RunSecurityAudit");
        var timeout = OperationTimeouts.ResolveTimeout(
            request.HasTimeoutMs ? request.TimeoutMs : null,
            OperationTimeouts.SecurityAuditDefaultMs);

        await RunStreamingOperationAsync(
            "RunSecurityAudit",
            request.OperationId,
            request,
            timeout,
            context,
            (opId, req, ct) => handler(req, (p, line) => _operations.AppendUpdate(opId, p, line), ct)).ConfigureAwait(false);
        await StreamUpdatesAsync(request.OperationId, responseStream, context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> SelfUpdate(SelfUpdateRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (!IsNamed(request.Channel))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "SelfUpdateRequest.channel must be a known non-unspecified value."));

        var handler = _handlers.SelfUpdateAsync ?? throw Unimplemented("SelfUpdate");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct)).ConfigureAwait(false);
    }

    public override async Task UpdateRpcd(
        UpdateRpcdRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (!request.Approved)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "UpdateRpcdRequest.approved must be true."));
        if (!IsNamed(request.Channel))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "UpdateRpcdRequest.channel must be a known non-unspecified value."));

        var handler = _handlers.UpdateRpcdAsync ?? throw Unimplemented("UpdateRpcd");
        var timeout = OperationTimeouts.ResolveTimeout(null, OperationTimeouts.LinuxPackageActionDefaultMs);

        await RunStreamingOperationAsync(
            "UpdateRpcd",
            request.OperationId,
            request,
            timeout,
            context,
            (opId, req, ct) => handler(req, (p, line, updateStatus) => _operations.AppendUpdate(opId, p, line, updateStatus), ct)).ConfigureAwait(false);
        await StreamUpdatesAsync(request.OperationId, responseStream, context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<StartModuleHostResponse> StartModuleHost(StartModuleHostRequest request, ServerCallContext context)
    {
        if (request.TargetCase == StartModuleHostRequest.TargetOneofCase.None
            || request.TargetCase == StartModuleHostRequest.TargetOneofCase.ModulePath && string.IsNullOrWhiteSpace(request.ModulePath))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "StartModuleHostRequest.target must be shared or a module's path."));

        var handler = _handlers.StartModuleHostAsync ?? throw Unimplemented("StartModuleHost");
        return await handler(request, context.CancellationToken).ConfigureAwait(false);
    }

    // ------------------------------------------------------------------------
    // OS tools (Windows and Linux)
    // ------------------------------------------------------------------------

    public override async Task RunSystemFileRepair(
        SystemFileRepairRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        ValidateSystemFileRepairRequest(request);

        var handler = _handlers.RunSystemFileRepairAsync ?? throw Unimplemented("RunSystemFileRepair");
        var timeout = OperationTimeouts.ResolveTimeout(
            request.HasTimeoutMs ? request.TimeoutMs : null,
            OperationTimeouts.SystemFileRepairDefaultMs);

        var canonicalOpId = await RunStreamingOperationAsync(
            "RunSystemFileRepair",
            request.OperationId,
            request,
            timeout,
            context,
            (opId, req, ct) => handler(req, (p, line) => _operations.AppendUpdate(opId, p, line), ct)).ConfigureAwait(false);

        await StreamUpdatesAsync(canonicalOpId, responseStream, context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> RunNetworkTool(NetworkToolRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.Action == NetworkToolRequest.Types.Action.Unspecified || !System.Enum.IsDefined(request.Action))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "NetworkToolRequest.action must be a known non-unspecified value."));

        var handler = _handlers.RunNetworkToolAsync ?? throw Unimplemented("RunNetworkTool");
        var timeout = OperationTimeouts.ResolveTimeout(
            request.HasTimeoutMs ? request.TimeoutMs : null,
            OperationTimeouts.NetworkToolDefaultMs);

        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct),
            timeout).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> RunPowerCfg(PowerCfgRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.ActionCase == PowerCfgRequest.ActionOneofCase.None)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "PowerCfgRequest.action must be set."));

        var handler = _handlers.RunPowerCfgAsync ?? throw Unimplemented("RunPowerCfg");
        var timeout = OperationTimeouts.ResolveTimeout(
            request.HasTimeoutMs ? request.TimeoutMs : null,
            OperationTimeouts.PowerCfgDefaultMs);

        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct),
            timeout).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> QueryEventLog(EventLogQueryRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (string.IsNullOrWhiteSpace(request.Channel))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "channel is required."));

        var handler = _handlers.QueryEventLogAsync ?? throw Unimplemented("QueryEventLog");
        var timeout = OperationTimeouts.ResolveTimeout(
            request.HasTimeoutMs ? request.TimeoutMs : null,
            OperationTimeouts.EventLogQueryDefaultMs);

        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct),
            timeout).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> RunPnpTool(PnpToolRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.ActionCase == PnpToolRequest.ActionOneofCase.None)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "PnpToolRequest.action must be set."));

        var handler = _handlers.RunPnpToolAsync ?? throw Unimplemented("RunPnpTool");
        var timeout = OperationTimeouts.ResolveTimeout(
            request.HasTimeoutMs ? request.TimeoutMs : null,
            OperationTimeouts.PnpToolDefaultMs);

        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct),
            timeout).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> GetSystemInfoTool(SystemInfoToolRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.Tool == SystemInfoToolRequest.Types.Tool.Unspecified || !System.Enum.IsDefined(request.Tool))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "SystemInfoToolRequest.tool must be a known non-unspecified value."));

        var handler = _handlers.GetSystemInfoToolAsync ?? throw Unimplemented("GetSystemInfoTool");
        var timeout = OperationTimeouts.ResolveTimeout(
            request.HasTimeoutMs ? request.TimeoutMs : null,
            OperationTimeouts.SystemInfoToolDefaultMs);

        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct),
            timeout).ConfigureAwait(false);
    }

    public override async Task RunDiskCleanup(
        DiskCleanupRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.Profile == DiskCleanupRequest.Types.Profile.Unspecified || !System.Enum.IsDefined(request.Profile))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "DiskCleanupRequest.profile must be a known non-unspecified value."));

        var handler = _handlers.RunDiskCleanupAsync ?? throw Unimplemented("RunDiskCleanup");
        var timeout = OperationTimeouts.ResolveTimeout(
            request.HasTimeoutMs ? request.TimeoutMs : null,
            OperationTimeouts.DiskCleanupDefaultMs);

        var canonicalOpId = await RunStreamingOperationAsync(
            "RunDiskCleanup",
            request.OperationId,
            request,
            timeout,
            context,
            (opId, req, ct) => handler(req, (p, line) => _operations.AppendUpdate(opId, p, line), ct)).ConfigureAwait(false);

        await StreamUpdatesAsync(canonicalOpId, responseStream, context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> EnableFirewall(EnableFirewallRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        var handler = _handlers.EnableFirewallAsync ?? throw Unimplemented("EnableFirewall");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct)).ConfigureAwait(false);
    }

    public override async Task RunLinuxPackageAction(
        LinuxPackageActionRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.Action == LinuxPackageActionRequest.Types.Action.Unspecified || !System.Enum.IsDefined(request.Action))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "LinuxPackageActionRequest.action must be a known non-unspecified value."));

        var handler = _handlers.RunLinuxPackageActionAsync ?? throw Unimplemented("RunLinuxPackageAction");
        var timeout = OperationTimeouts.ResolveTimeout(
            request.HasTimeoutMs ? request.TimeoutMs : null,
            OperationTimeouts.LinuxPackageActionDefaultMs);

        var canonicalOpId = await RunStreamingOperationAsync(
            "RunLinuxPackageAction",
            request.OperationId,
            request,
            timeout,
            context,
            (opId, req, ct) => handler(req, (p, line) => _operations.AppendUpdate(opId, p, line), ct)).ConfigureAwait(false);

        await StreamUpdatesAsync(canonicalOpId, responseStream, context.CancellationToken).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> RunSmartCtl(SmartCtlRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.Action == SmartCtlRequest.Types.Action.Unspecified || !System.Enum.IsDefined(request.Action))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "SmartCtlRequest.action must be a known non-unspecified value."));

        var handler = _handlers.RunSmartCtlAsync ?? throw Unimplemented("RunSmartCtl");
        var timeout = OperationTimeouts.ResolveTimeout(
            request.HasTimeoutMs ? request.TimeoutMs : null,
            OperationTimeouts.SmartCtlDefaultMs);

        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct),
            timeout).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> SampleBlockDeviceSurface(SurfaceSampleRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (string.IsNullOrWhiteSpace(request.DevicePath))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "device_path is required."));

        var handler = _handlers.SampleBlockDeviceSurfaceAsync ?? throw Unimplemented("SampleBlockDeviceSurface");
        var timeout = OperationTimeouts.ResolveTimeout(
            request.HasTimeoutMs ? request.TimeoutMs : null,
            OperationTimeouts.SurfaceSampleDefaultMs);

        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct),
            timeout).ConfigureAwait(false);
    }

    // ------------------------------------------------------------------------
    // Firmware and BitLocker
    // ------------------------------------------------------------------------

    public override async Task<OperationOutcome> SuspendBitLocker(SuspendBitLockerRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        var handler = _handlers.SuspendBitLockerAsync ?? throw Unimplemented("SuspendBitLocker");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct)).ConfigureAwait(false);
    }

    public override async Task<OperationOutcome> RefreshFirmwareCatalog(RefreshFirmwareCatalogRequest request, ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        var handler = _handlers.RefreshFirmwareCatalogAsync ?? throw Unimplemented("RefreshFirmwareCatalog");
        return await RunUnaryOperationAsync(
            request.OperationId,
            OperationRequestHash.Compute(request),
            context,
            ct => handler(request.Clone(), ct)).ConfigureAwait(false);
    }

    public override async Task InstallFirmware(
        InstallFirmwareRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        OperationTracker.ValidateOperationId(request.OperationId);
        if (request.SourceCase == InstallFirmwareRequest.SourceOneofCase.WindowsUpdate &&
            (request.WindowsUpdate.UpdateId is not { Length: 36 } updateIdRaw ||
             !Guid.TryParseExact(updateIdRaw, "D", out var parsedUpdateId) ||
             parsedUpdateId == Guid.Empty))
        {
            throw new RpcException(new Status(StatusCode.InvalidArgument, "WindowsUpdateFirmware.update_id must be a non-empty 36-character GUID in hyphenated 'D' format."));
        }
        var firmwareKey = FirmwareDeduplicationKey.FromRequest(request);

        var handler = _handlers.InstallFirmwareAsync ?? throw Unimplemented("InstallFirmware");
        if (_handlers.HandlesFirmwareSource?.Invoke(request.SourceCase) == false)
            throw Unimplemented("InstallFirmware");
        var timeout = OperationTimeouts.ResolveTimeout(
            request.HasTimeoutMs ? request.TimeoutMs : null,
            OperationTimeouts.InstallFirmwareDefaultMs,
            isFirmware: true);

        var canonicalOpId = await RunStreamingOperationAsync(
            "InstallFirmware",
            request.OperationId,
            request,
            timeout,
            context,
            (opId, req, ct) => handler(req, (p, line) => _operations.AppendUpdate(opId, p, line), ct),
            firmwareKey: firmwareKey,
            cancellable: false).ConfigureAwait(false);

        await StreamUpdatesAsync(canonicalOpId, responseStream, context.CancellationToken).ConfigureAwait(false);
    }

    // ------------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------------

    private async Task<string> RunStreamingOperationAsync<TRequest>(
        string rpcName,
        string operationId,
        TRequest request,
        TimeSpan timeout,
        ServerCallContext context,
        Func<string, TRequest, CancellationToken, Task<OperationOutcome>> work,
        string? firmwareKey = null,
        bool cancellable = true)
        where TRequest : IMessage<TRequest>
    {
        var caller = _callerResolver(context);
        var hash = OperationRequestHash.Compute(request);
        var start = _operations.StartOrJoin(operationId, hash, caller, firmwareKey, cancellable);
        start.ThrowIfRejected();

        if (start.ShouldExecute)
        {
            var requestCopy = request.Clone();
            var opId = start.OperationId;
            var opToken = start.CancellationToken;

            _ = Task.Run(async () =>
            {
                using var timeoutCts = new CancellationTokenSource(timeout);
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(opToken, timeoutCts.Token);

                try
                {
                    _operations.MarkRunning(opId);
                    var running = work(opId, requestCopy, linked.Token);
                    if (firmwareKey is not null && !await EndsInTimeAsync(running, timeoutCts.Token).ConfigureAwait(false))
                    {
                        // A started flash is never interrupted: the operation ends, and this firmware stays refused until the installer exits.
                        _operations.MarkFirmwareTimedOutLeavingInstallerRunning(opId, new OperationOutcome
                        {
                            Result = new OperationResult
                            {
                                Ok = false,
                                ErrorCode = ErrorCode.TimedOut,
                                Error = $"The BIOS update is still running after {timeout.TotalMinutes:0.#} minutes, so the Agent left it running. " +
                                    "Keep this computer on and plugged in, and don't restart it or start another BIOS update until it has finished."
                            }
                        });
                        try { await running.ConfigureAwait(false); }
                        catch { /* the operation has already ended */ }
                        finally { _operations.ReleaseFirmwareInstaller(firmwareKey); }
                        return;
                    }

                    var outcome = await running.ConfigureAwait(false);
                    _operations.Complete(opId, outcome);
                }
                catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested && !opToken.IsCancellationRequested)
                {
                    var timedOut = new OperationOutcome
                    {
                        Result = new OperationResult
                        {
                            Ok = false,
                            ErrorCode = ErrorCode.TimedOut,
                            Error = $"{rpcName} timed out after {(int)timeout.TotalMilliseconds} ms."
                        }
                    };

                    _operations.Complete(opId, timedOut, OperationStage.Failed);
                }
                catch (OperationCanceledException)
                {
                    _operations.Complete(opId, new OperationOutcome
                    {
                        Result = new OperationResult
                        {
                            Ok = false,
                            ErrorCode = ErrorCode.Cancelled,
                            Error = $"{rpcName} was cancelled."
                        }
                    }, OperationStage.Cancelled);
                }
                catch (Exception ex)
                {
                    _operations.Complete(opId, new OperationOutcome
                    {
                        Result = new OperationResult
                        {
                            Ok = false,
                            ErrorCode = ErrorCode.Failed,
                            Error = ex.Message
                        }
                    }, OperationStage.Failed);
                }
            }, CancellationToken.None);
        }

        return start.OperationId;
    }

    /// <summary>How long work that can still stop at its time limit (no installer started yet) gets to do so.</summary>
    private static readonly TimeSpan StopGrace = TimeSpan.FromSeconds(2);

    /// <summary>False when the work goes on after its time limit.</summary>
    private static async Task<bool> EndsInTimeAsync(Task work, CancellationToken timeLimit)
    {
        await Task.WhenAny(work, Task.Delay(Timeout.InfiniteTimeSpan, timeLimit)).ConfigureAwait(false);
        await Task.WhenAny(work, Task.Delay(StopGrace, CancellationToken.None)).ConfigureAwait(false);
        return work.IsCompleted;
    }

    private async Task StreamUpdatesAsync(
        string operationId,
        IServerStreamWriter<OperationUpdate> responseStream,
        CancellationToken cancellationToken)
    {
        await foreach (var update in _operations.WatchAsync(operationId, afterSequence: 0, cancellationToken).ConfigureAwait(false))
        {
            await responseStream.WriteAsync(update, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task<OperationOutcome> RunUnaryOperationAsync(
        string operationId,
        string requestHash,
        ServerCallContext context,
        Func<CancellationToken, Task<OperationOutcome>> work,
        TimeSpan? timeout = null)
    {
        var caller = _callerResolver(context);
        var start = _operations.StartOrJoin(operationId, requestHash, caller);
        start.ThrowIfRejected();

        if (start.Kind == OperationStartKind.AlreadyCompleted && start.Outcome is not null)
            return start.Outcome;

        if (start.ShouldExecute)
        {
            using var timeoutCts = timeout.HasValue ? new CancellationTokenSource(timeout.Value) : null;
            using var linked = timeoutCts is not null
                ? CancellationTokenSource.CreateLinkedTokenSource(start.CancellationToken, timeoutCts.Token)
                : null;
            var workToken = linked?.Token ?? start.CancellationToken;

            try
            {
                _operations.MarkRunning(start.OperationId);
                var outcome = await work(workToken).ConfigureAwait(false);
                _operations.Complete(start.OperationId, outcome);
                return outcome;
            }
            catch (OperationCanceledException) when (timeoutCts is not null && timeoutCts.IsCancellationRequested && !start.CancellationToken.IsCancellationRequested)
            {
                var timedOut = new OperationOutcome
                {
                    Result = new OperationResult
                    {
                        Ok = false,
                        ErrorCode = ErrorCode.TimedOut,
                        Error = $"Operation timed out after {(int)timeout!.Value.TotalMilliseconds} ms."
                    }
                };
                _operations.Complete(start.OperationId, timedOut, OperationStage.Failed);
                return timedOut;
            }
            catch (OperationCanceledException)
            {
                var cancelled = new OperationOutcome
                {
                    Result = new OperationResult
                    {
                        Ok = false,
                        ErrorCode = ErrorCode.Cancelled,
                        Error = "Operation was cancelled."
                    }
                };
                _operations.Complete(start.OperationId, cancelled, OperationStage.Cancelled);
                return cancelled;
            }
            catch (Exception ex)
            {
                var failed = new OperationOutcome
                {
                    Result = new OperationResult
                    {
                        Ok = false,
                        ErrorCode = ErrorCode.Failed,
                        Error = ex.Message
                    }
                };
                _operations.Complete(start.OperationId, failed, OperationStage.Failed);
                return failed;
            }
        }

        OperationOutcome? joinedOutcome = null;
        await foreach (var update in _operations.WatchAsync(
            start.OperationId,
            afterSequence: 0,
            context.CancellationToken).ConfigureAwait(false))
        {
            if (update.Outcome is not null)
                joinedOutcome = update.Outcome;
        }

        return joinedOutcome ?? new OperationOutcome
        {
            Result = new OperationResult
            {
                Ok = false,
                ErrorCode = ErrorCode.Failed,
                Error = "Joined operation ended without an outcome."
            }
        };
    }

    private static void ValidateSystemFileRepairRequest(SystemFileRepairRequest request)
    {
        switch (request.ActionCase)
        {
            case SystemFileRepairRequest.ActionOneofCase.Sfc:
                if (request.Sfc.Mode == SfcAction.Types.Mode.Unspecified ||
                    !System.Enum.IsDefined(request.Sfc.Mode))
                {
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "SfcAction.mode must be a known non-unspecified value."));
                }
                break;

            case SystemFileRepairRequest.ActionOneofCase.Dism:
                if (request.Dism.Mode == DismAction.Types.Mode.Unspecified ||
                    !System.Enum.IsDefined(request.Dism.Mode))
                {
                    throw new RpcException(new Status(StatusCode.InvalidArgument, "DismAction.mode must be a known non-unspecified value."));
                }
                break;

            default:
                throw new RpcException(new Status(StatusCode.InvalidArgument, "SystemFileRepairRequest.action must be set."));
        }
    }

    private PeerInfo? ResolvePeer(ServerCallContext context)
    {
        if (_handlers.PeerResolver is not null)
            return _handlers.PeerResolver(context);

        Microsoft.AspNetCore.Http.HttpContext? httpContext;
        try
        {
            httpContext = context.GetHttpContext();
        }
        catch (InvalidOperationException)
        {
            return null;
        }

        var items = httpContext?.Features.Get<IConnectionItemsFeature>()?.Items;
        if (items is null)
            return null;

        if (items.TryGetValue(PeerIdentity.PeerAccessorKey, out var accessorObj) &&
            accessorObj is Func<PeerInfo> resolvePeer)
        {
            return resolvePeer();
        }

        if (items.TryGetValue(PeerIdentity.ContextItemKey, out var peerObj) &&
            peerObj is PeerInfo directPeer)
        {
            return directPeer;
        }

        return null;
    }

    private OperationCallerIdentity ResolveCallerIdentityFromContext(ServerCallContext context)
    {
        var peer = ResolvePeer(context);
        var callerId = peer switch
        {
            { ClientUid: { } uid, ClientPid: { } pid } => $"uid:{uid}:pid:{pid}",
            { ClientPid: { } pid } => $"pid:{pid}",
            { Summary: { Length: > 0 } summary } => summary,
            _ => "unknown"
        };

        return peer?.IsAdministrator == true
            ? OperationCallerIdentity.Elevated(callerId)
            : OperationCallerIdentity.Restricted(callerId);
    }

    private static async Task<T> InvokeReadAsync<T>(
        string rpcName,
        Func<CancellationToken, Task<T>>? handler,
        CancellationToken cancellationToken)
    {
        if (handler is null)
            throw Unimplemented(rpcName);

        try
        {
            var result = await handler(cancellationToken).ConfigureAwait(false);
            if (result is null)
                throw new RpcException(new Status(StatusCode.Internal, $"{rpcName} returned no response."));
            return result;
        }
        catch (RpcException)
        {
            throw;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new RpcException(new Status(StatusCode.Internal, $"{rpcName} failed: {ex.Message}"));
        }
    }

    private static RpcException Unimplemented(string rpcName) =>
        new(new Status(StatusCode.Unimplemented, $"{rpcName} is not configured on this Agent. Update the Remote PC Diagnostics Agent and try again."));
}
