using System.Collections.Concurrent;
using System.Collections.Frozen;
using System.Text.Json;
using AgentGrpcSpike.V1;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Grpc.Core.Interceptors;

namespace AgentGrpcSpike;

internal sealed class SpikeOptions
{
    public bool RestrictStandardUsers { get; set; }
    public string TransportName { get; set; } = "";
}

/// <summary>
/// Centralized authorization interceptor mirroring AdminPipeServer.ReadOnlyOps (13 methods).
/// </summary>
internal sealed class ReadOnlyOpsInterceptor(SpikeOptions options) : Interceptor
{
    public static readonly FrozenSet<string> ReadOnlyMethods = new[]
    {
        "/rpcd.agent.spike.v1.AgentControlSpike/GetStatus",
        "/rpcd.agent.spike.v1.AgentControlSpike/ReadSensors",
        "/rpcd.agent.spike.v1.AgentControlSpike/ReadDrives",
        "/rpcd.agent.spike.v1.AgentControlSpike/QueryWmi",
        "/rpcd.agent.spike.v1.AgentControlSpike/GetDeviceEncryptionSupport",
        "/rpcd.agent.spike.v1.AgentControlSpike/GetEnrollment",
        "/rpcd.agent.spike.v1.AgentControlSpike/ReadState",
        "/rpcd.agent.spike.v1.AgentControlSpike/ListJournalEntries",
        "/rpcd.agent.spike.v1.AgentControlSpike/GetUpdateStatus",
        "/rpcd.agent.spike.v1.AgentControlSpike/GetAwakeStatus",
        "/rpcd.agent.spike.v1.AgentControlSpike/AcquireAwakeLease",
        "/rpcd.agent.spike.v1.AgentControlSpike/ReleaseAwakeLease",
        "/rpcd.agent.spike.v1.AgentControlSpike/CancelOperation",
    }.ToFrozenSet(StringComparer.Ordinal);

    private void Authorize(ServerCallContext context)
    {
        if (!options.RestrictStandardUsers)
            return;

        if (ReadOnlyMethods.Contains(context.Method))
            return;

        throw new RpcException(new Status(
            StatusCode.PermissionDenied,
            $"Method '{context.Method}' requires an administrator account."));
    }

    public override Task<TResponse> UnaryServerHandler<TRequest, TResponse>(
        TRequest request,
        ServerCallContext context,
        UnaryServerMethod<TRequest, TResponse> continuation)
    {
        Authorize(context);
        return continuation(request, context);
    }

    public override Task ServerStreamingServerHandler<TRequest, TResponse>(
        TRequest request,
        IServerStreamWriter<TResponse> responseStream,
        ServerCallContext context,
        ServerStreamingServerMethod<TRequest, TResponse> continuation)
    {
        Authorize(context);
        return continuation(request, responseStream, context);
    }
}

internal sealed class SpikeService(SpikeOptions options) : AgentControlSpike.AgentControlSpikeBase
{
    private static readonly ConcurrentDictionary<string, string> StateStore = new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<string, string> JournalStore = new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<string, string> AwakeLeases = new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<string, BiosJobStatusResponse> BiosJobs = new(StringComparer.Ordinal);

    public override Task<SpikeStatus> GetStatus(Empty request, ServerCallContext context)
    {
        var httpContext = context.GetHttpContext();
        PeerInfo peer;
        if (httpContext.Items.TryGetValue(PeerIdentity.PeerAccessorKey, out var accessor) && accessor is Func<PeerInfo> resolve)
            peer = resolve();
        else if (httpContext.Items.TryGetValue(PeerIdentity.ContextItemKey, out var value) && value is PeerInfo info)
            peer = info;
        else
            peer = new PeerInfo("not-captured", null, null, null, null, "unknown");

        return Task.FromResult(new SpikeStatus
        {
            Ok = true,
            Elevated = Environment.IsPrivilegedProcess,
            ServerPid = Environment.ProcessId,
            Restricted = options.RestrictStandardUsers,
            Transport = options.TransportName,
            Os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
            PeerSummary = peer.Summary,
        });
    }

    // ---- Read-only / ReadOnlyOps ----

    public override Task<JsonPayload> ReadSensors(Empty request, ServerCallContext context) =>
        Task.FromResult(new JsonPayload { Ok = true, Json = "{}" });

    public override Task<JsonPayload> ReadDrives(Empty request, ServerCallContext context) =>
        Task.FromResult(new JsonPayload { Ok = true, Json = "[]" });

    public override Task<WmiQueryResponse> QueryWmi(WmiQueryRequest request, ServerCallContext context)
    {
        if (string.IsNullOrWhiteSpace(request.Wql))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "wql is required."));

        var row = new Struct();
        row.Fields["Namespace"] = Value.ForString(request.WmiNamespace);
        row.Fields["Caption"] = Value.ForString("spike-wmi-row");
        return Task.FromResult(new WmiQueryResponse { Ok = true, Rows = { row } });
    }

    public override Task<JsonPayload> GetDeviceEncryptionSupport(Empty request, ServerCallContext context) =>
        Task.FromResult(new JsonPayload { Ok = true, Json = "{}" });

    public override Task<EnrollmentFacts> GetEnrollment(Empty request, ServerCallContext context) =>
        Task.FromResult(new EnrollmentFacts { MachineId = "spike-machine-001", Group = "spike-group" });

    public override Task<ReadStateResponse> ReadState(ReadStateRequest request, ServerCallContext context)
    {
        if (string.IsNullOrWhiteSpace(request.Name))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "name is required."));

        var resp = new ReadStateResponse { Ok = true };
        if (StateStore.TryGetValue(request.Name, out var json))
            resp.Json = json;
        return Task.FromResult(resp);
    }

    public override Task<JournalListResponse> ListJournalEntries(Empty request, ServerCallContext context)
    {
        var resp = new JournalListResponse { Ok = true };
        resp.ChangeJson.AddRange(JournalStore.Values);
        return Task.FromResult(resp);
    }

    public override Task<JsonPayload> GetUpdateStatus(UpdateStatusRequest request, ServerCallContext context) =>
        Task.FromResult(new JsonPayload { Ok = true, Json = JsonSerializer.Serialize(new { RequestId = request.HasRequestId ? request.RequestId : "latest", State = "Idle" }) });

    public override Task<JsonPayload> GetAwakeStatus(Empty request, ServerCallContext context) =>
        Task.FromResult(new JsonPayload { Ok = true, Json = JsonSerializer.Serialize(new { ActiveCount = AwakeLeases.Count }) });

    public override Task<JsonPayload> AcquireAwakeLease(AwakeLeaseRpcRequest request, ServerCallContext context)
    {
        AwakeLeases[request.OperationId] = request.LeaseJson;
        return Task.FromResult(new JsonPayload { Ok = true, Json = JsonSerializer.Serialize(new { ActiveCount = AwakeLeases.Count }) });
    }

    public override Task<JsonPayload> ReleaseAwakeLease(AwakeReleaseRequest request, ServerCallContext context)
    {
        AwakeLeases.TryRemove(request.WorkId, out _);
        return Task.FromResult(new JsonPayload { Ok = true, Json = JsonSerializer.Serialize(new { ActiveCount = AwakeLeases.Count }) });
    }

    public override Task<CancelOperationResponse> CancelOperation(CancelOperationRequest request, ServerCallContext context) =>
        Task.FromResult(new CancelOperationResponse { Cancelled = !string.IsNullOrWhiteSpace(request.OperationId) });

    // ---- Elevated mutations, journal, settings & app removal ----

    public override Task<OperationResult> WriteState(WriteStateRequest request, ServerCallContext context)
    {
        RequireOpId(request.OperationId);
        if (string.IsNullOrWhiteSpace(request.Name))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "name is required."));

        var deleted = !request.HasJson;
        var bytes = deleted ? 0 : System.Text.Encoding.UTF8.GetByteCount(request.Json);
        if (deleted)
            StateStore.TryRemove(request.Name, out _);
        else
            StateStore[request.Name] = request.Json;

        return Task.FromResult(new OperationResult
        {
            Ok = true,
            Code = "OK",
            Message = deleted
                ? $"Deleted state '{request.Name}' (op={request.OperationId})"
                : $"Wrote {bytes} bytes to state '{request.Name}' (op={request.OperationId})",
            BytesReceived = bytes,
            Deleted = deleted,
        });
    }

    public override Task<OperationResult> AddJournalEntry(AddJournalEntryRequest request, ServerCallContext context)
    {
        RequireOpId(request.OperationId);
        using var doc = JsonDocument.Parse(request.ChangeJson);
        var id = doc.RootElement.TryGetProperty("Id", out var idProp) ? idProp.GetString() ?? request.OperationId : request.OperationId;
        JournalStore[id] = request.ChangeJson;
        return Task.FromResult(new OperationResult { Ok = true, Code = "OK", Message = $"Added journal {id}" });
    }

    public override Task<OperationResult> RemoveJournalEntry(RemoveJournalEntryRequest request, ServerCallContext context)
    {
        RequireOpId(request.OperationId);
        var removed = JournalStore.TryRemove(request.ChangeId, out _);
        return Task.FromResult(new OperationResult { Ok = removed, Code = removed ? "OK" : "NOT_FOUND" });
    }

    public override Task<JsonPayload> PrepareMachine(MutatingMeta request, ServerCallContext context)
    {
        RequireOpId(request.OperationId);
        return Task.FromResult(new JsonPayload { Ok = true, Json = "{}" });
    }

    public override Task<OperationResult> ApplySystemSetting(JsonMutationRequest request, ServerCallContext context)
    {
        RequireOpId(request.OperationId);
        return Task.FromResult(new OperationResult { Ok = true, Code = "OK", StdOut = "applied-setting" });
    }

    public override Task<OperationResult> ApplyMachineTweak(JsonMutationRequest request, ServerCallContext context)
    {
        RequireOpId(request.OperationId);
        return Task.FromResult(new OperationResult { Ok = true, Code = "OK", StdOut = "applied-tweak" });
    }

    public override Task<OperationResult> SetPowerSetting(PowerSettingRequest request, ServerCallContext context)
    {
        RequireOpId(request.OperationId);
        if (request.Value is < 0 or > 100)
            throw new RpcException(new Status(StatusCode.InvalidArgument, "value must be 0..100."));
        return Task.FromResult(new OperationResult { Ok = true, Code = "OK", Message = $"{request.Target}={request.Value}" });
    }

    public override Task<AppRemovalResponse> RemoveAppx(RemoveAppxRequest request, ServerCallContext context)
    {
        RequireOpId(request.OperationId);
        return Task.FromResult(new AppRemovalResponse { Result = new OperationResult { Ok = true, Code = "OK" } });
    }

    public override Task<AppRemovalResponse> RunUninstaller(RunUninstallerRequest request, ServerCallContext context)
    {
        RequireOpId(request.OperationId);
        return Task.FromResult(new AppRemovalResponse { Result = new OperationResult { Ok = true, Code = "OK" } });
    }

    public override Task<AppRemovalResponse> SetScheduledTask(SetScheduledTaskRequest request, ServerCallContext context)
    {
        RequireOpId(request.OperationId);
        return Task.FromResult(new AppRemovalResponse
        {
            Result = new OperationResult { Ok = true, Code = "OK" },
            TaskState = request.Enabled ? "Ready" : "Disabled",
        });
    }

    // ---- Elevated streaming tools, audits, updates, module host & BIOS ----

    public override Task RunSystemFileRepair(
        SystemFileRepairRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        var label = request.ActionCase switch
        {
            SystemFileRepairRequest.ActionOneofCase.Sfc => $"sfc {request.Sfc.Mode}",
            SystemFileRepairRequest.ActionOneofCase.Dism => $"dism {request.Dism.Mode}",
            _ => throw new RpcException(new Status(StatusCode.InvalidArgument, "action (sfc or dism) is required.")),
        };
        var totalSteps = request.TotalSteps > 0 ? request.TotalSteps : 5;
        var delayMs = request.StepDelayMs > 0 ? request.StepDelayMs : 50;
        return StreamSimulatedWorkAsync(request.OperationId, label, totalSteps, delayMs, null, responseStream, context.CancellationToken);
    }

    public override Task RunSecurityAudit(
        SecurityAuditRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context) =>
        StreamSimulatedWorkAsync(request.OperationId, "security_audit", 3, 15, "{\"findings\":[]}", responseStream, context.CancellationToken);

    public override Task RunAgentScript(
        AgentScriptRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context) =>
        StreamSimulatedWorkAsync(request.OperationId, "agent_script", 2, 10, null, responseStream, context.CancellationToken);

    public override Task<JsonPayload> SelfUpdate(SelfUpdateRequest request, ServerCallContext context)
    {
        RequireOpId(request.OperationId);
        return Task.FromResult(new JsonPayload { Ok = true, Json = "{}" });
    }

    public override Task UpdateRpcd(
        UpdateRpcdRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context) =>
        StreamSimulatedWorkAsync(request.OperationId, $"update_rpcd:{request.Version}", 2, 10, null, responseStream, context.CancellationToken);

    public override Task<StartModuleHostResponse> StartModuleHost(StartModuleHostRequest request, ServerCallContext context)
    {
        RequireOpId(request.OperationId);
        return Task.FromResult(new StartModuleHostResponse { Ok = true, ModulePipe = $"rpcd-module-{request.OperationId}" });
    }

    public override Task<JsonPayload> SuspendBitLocker(SuspendBitLockerRequest request, ServerCallContext context)
    {
        RequireOpId(request.OperationId);
        return Task.FromResult(new JsonPayload { Ok = true, Json = JsonSerializer.Serialize(new { Drive = request.SystemDrive, Suspended = true }) });
    }

    public override async Task RunBiosInstaller(
        BiosInstallerRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        BiosJobs[request.OperationId] = new BiosJobStatusResponse { Found = true, Running = true };
        await StreamSimulatedWorkAsync(request.OperationId, "bios_installer", 2, 10, null, responseStream, context.CancellationToken);
        BiosJobs[request.OperationId] = new BiosJobStatusResponse { Found = true, Running = false, ResultJson = "{\"ok\":true}" };
    }

    public override async Task InstallBiosWua(
        BiosWuaRequest request,
        IServerStreamWriter<OperationUpdate> responseStream,
        ServerCallContext context)
    {
        BiosJobs[request.OperationId] = new BiosJobStatusResponse { Found = true, Running = true };
        await StreamSimulatedWorkAsync(request.OperationId, $"bios_wua:{request.UpdateId}", 2, 10, null, responseStream, context.CancellationToken);
        BiosJobs[request.OperationId] = new BiosJobStatusResponse { Found = true, Running = false, ResultJson = "{\"ok\":true}" };
    }

    public override Task<BiosJobStatusResponse> GetBiosJobStatus(JobIdRequest request, ServerCallContext context) =>
        Task.FromResult(BiosJobs.TryGetValue(request.JobId, out var status)
            ? status
            : new BiosJobStatusResponse { Found = false, Error = "Job not found." });

    private static void RequireOpId(string operationId)
    {
        if (string.IsNullOrWhiteSpace(operationId))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "operation_id is required."));
    }

    private static async Task StreamSimulatedWorkAsync(
        string operationId,
        string label,
        int totalSteps,
        int delayMs,
        string? report,
        IServerStreamWriter<OperationUpdate> responseStream,
        CancellationToken ct)
    {
        RequireOpId(operationId);

        await responseStream.WriteAsync(new OperationUpdate
        {
            OperationId = operationId,
            Stage = OperationUpdate.Types.Stage.Accepted,
            Percent = 0,
            OutputLine = $"Accepted: {label}",
        }, ct);

        for (var i = 1; i <= totalSteps; i++)
        {
            await Task.Delay(delayMs, ct);
            var pct = i * 100 / totalSteps;
            await responseStream.WriteAsync(new OperationUpdate
            {
                OperationId = operationId,
                Stage = OperationUpdate.Types.Stage.Running,
                Percent = pct,
                OutputLine = $"[{label}] Progress {pct}%.",
            }, ct);
        }

        await responseStream.WriteAsync(new OperationUpdate
        {
            OperationId = operationId,
            Stage = OperationUpdate.Types.Stage.Completed,
            Percent = 100,
            OutputLine = $"[{label}] Completed successfully.",
            Report = report ?? "",
            Result = new OperationResult
            {
                Ok = true,
                Code = "OK",
                Message = $"{label} completed",
            },
        }, ct);
    }
}
