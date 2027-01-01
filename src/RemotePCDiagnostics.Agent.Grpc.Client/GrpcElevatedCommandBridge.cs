using System.Text.Json;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Grpc.Core.Interceptors;
using Grpc.Net.Client;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Session;
using CoreChangeKind = RemotePCDiagnostics.Core.Changes.ChangeKind;
using CoreChangeRecord = RemotePCDiagnostics.Core.Changes.ChangeRecord;
using CoreDeviceEncryptionSupport = RemotePCDiagnostics.Core.Security.DeviceEncryptionSupport;
using AppUpdateChannel = RemotePCDiagnostics.Core.Session.AppUpdateChannel;
using ProtoAppUpdateChannel = RemotePCDiagnostics.Agent.Grpc.V1.AppUpdateChannel;
using CoreDriveHealth = RemotePCDiagnostics.Core.Areas.DriveHealth;
using CoreKeepAwakeSnapshot = RemotePCDiagnostics.Core.Session.KeepAwakeSnapshot;
using CoreRpcdUpdateRequest = RemotePCDiagnostics.Core.Session.RpcdUpdateRequest;
using CoreRpcdUpdateStatus = RemotePCDiagnostics.Core.Session.RpcdUpdateStatus;
using CoreSensorSnapshot = RemotePCDiagnostics.Core.Sensors.SensorSnapshot;
using ProtoAwakeLeaseRequest = RemotePCDiagnostics.Agent.Grpc.V1.AwakeLeaseRequest;
using ProtoChangeKind = RemotePCDiagnostics.Agent.Grpc.V1.ChangeKind;
using ProtoChangeRecord = RemotePCDiagnostics.Agent.Grpc.V1.ChangeRecord;
using ProtoUpdateRpcdRequest = RemotePCDiagnostics.Agent.Grpc.V1.UpdateRpcdRequest;

namespace RemotePCDiagnostics.Agent.Grpc.Client;

/// <summary>
/// <see cref="IElevatedCommandBridge"/> adapter backed by the <c>AgentControl</c> v1 gRPC contract over local IPC.
/// Uses <see cref="IpcChannelFactory"/>, <see cref="ContractCompatibility"/>, <see cref="OperationOutcomeMapper"/>,
/// <see cref="WatchOperationCursor"/>, and <see cref="OperationTimeouts"/>.
/// </summary>
public sealed class GrpcElevatedCommandBridge : IElevatedCommandBridge, IAgentDomainReadSource, IDisposable
{
    private readonly AgentControl.AgentControlClient _client;
    private readonly GrpcDomainReadSource _domainReads;
    private readonly GrpcChannel? _channel;
    private readonly bool _ownsChannel;
    private volatile bool _disposed;
    private volatile bool _disconnected;
    private volatile bool _startedBiosJob;
    private volatile bool _restricted;
    private int _callsInFlight;
    private string? _lastError;

    public event Action? Disconnected;

    /// <summary>
    /// Creates a bridge over an existing <see cref="GrpcChannel"/>.
    /// </summary>
    public GrpcElevatedCommandBridge(GrpcChannel channel, bool ownsChannel = true)
    {
        ArgumentNullException.ThrowIfNull(channel);
        _channel = channel;
        _ownsChannel = ownsChannel;
        _client = new AgentControl.AgentControlClient(
            channel.Intercept(new LanguageClientInterceptor()).Intercept(new ConnectionWatch(this)));
        _domainReads = new GrpcDomainReadSource(new GrpcDomainReadClient(_client), ownsClient: false);
    }

    /// <summary>
    /// Creates a bridge over an existing <see cref="AgentControl.AgentControlClient"/> (for testing or custom interceptors).
    /// </summary>
    public GrpcElevatedCommandBridge(AgentControl.AgentControlClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        _client = client;
        _ownsChannel = false;
        _domainReads = new GrpcDomainReadSource(new GrpcDomainReadClient(_client), ownsClient: false);
    }

    /// <summary>
    /// Creates a bridge connected to a local IPC endpoint (Windows named pipe or Linux Unix domain socket).
    /// </summary>
    public static GrpcElevatedCommandBridge Create(string endpoint, IpcChannelOptions? options = null) =>
        new(IpcChannelFactory.Create(endpoint, options), ownsChannel: true);

    public bool IsConnected => !_disposed && !_disconnected;

    public bool StartedBiosJob => _startedBiosJob;

    /// <summary>What the Agent last said about this caller: only reads are served to a standard user on the Agent service.</summary>
    public bool Restricted => _restricted;

    public bool IsIdle => Volatile.Read(ref _callsInFlight) == 0;

    public async Task<bool> CheckConnectionAsync(CancellationToken ct = default)
    {
        if (!IsConnected) return false;
        try
        {
            var status = await _client.GetStatusAsync(new GetStatusRequest(), cancellationToken: ct).ConfigureAwait(false);
            _restricted = status.Restricted;
        }
        catch (RpcException ex)
        {
            NoteRpcException(ex);
        }
        catch (OperationCanceledException)
        {
        }
        return IsConnected;
    }

    public string? LastCommandError => Volatile.Read(ref _lastError);

    private void NoteRpcException(RpcException ex)
    {
        var transportLost = ex.StatusCode == StatusCode.Unavailable ||
            (ex.StatusCode == StatusCode.Internal &&
             (ex.Status.DebugException is HttpRequestException or IOException ||
              ex.Status.Detail.Contains("Error starting gRPC call", StringComparison.OrdinalIgnoreCase)));
        if (transportLost && !_disconnected && !_disposed)
        {
            _disconnected = true;
            try { Disconnected?.Invoke(); } catch { }
        }
    }

    /// <summary>
    /// Watches every call on this connection, whichever method makes it: a transport failure marks the bridge as disconnected,
    /// and the running calls are counted for <see cref="IsIdle"/>.
    /// </summary>
    private sealed class ConnectionWatch(GrpcElevatedCommandBridge bridge) : Interceptor
    {
        public override AsyncUnaryCall<TResponse> AsyncUnaryCall<TRequest, TResponse>(
            TRequest request,
            ClientInterceptorContext<TRequest, TResponse> context,
            AsyncUnaryCallContinuation<TRequest, TResponse> continuation)
        {
            var running = new RunningCall(bridge);
            AsyncUnaryCall<TResponse> call;
            try { call = continuation(request, context); }
            catch { running.End(); throw; }
            return new AsyncUnaryCall<TResponse>(WatchAsync(call.ResponseAsync, running), call.ResponseHeadersAsync, call.GetStatus, call.GetTrailers, call.Dispose);
        }

        public override AsyncServerStreamingCall<TResponse> AsyncServerStreamingCall<TRequest, TResponse>(
            TRequest request,
            ClientInterceptorContext<TRequest, TResponse> context,
            AsyncServerStreamingCallContinuation<TRequest, TResponse> continuation)
        {
            var running = new RunningCall(bridge);
            AsyncServerStreamingCall<TResponse> call;
            try { call = continuation(request, context); }
            catch { running.End(); throw; }
            return new AsyncServerStreamingCall<TResponse>(
                new WatchedStream<TResponse>(call.ResponseStream, running),
                call.ResponseHeadersAsync,
                call.GetStatus,
                call.GetTrailers,
                () => { running.End(); call.Dispose(); });
        }

        private static async Task<T> WatchAsync<T>(Task<T> response, RunningCall running)
        {
            try { return await response.ConfigureAwait(false); }
            catch (RpcException ex) { running.Note(ex); throw; }
            finally { running.End(); }
        }
    }

    private sealed class RunningCall
    {
        private readonly GrpcElevatedCommandBridge _bridge;
        private int _ended;

        public RunningCall(GrpcElevatedCommandBridge bridge)
        {
            _bridge = bridge;
            Interlocked.Increment(ref bridge._callsInFlight);
        }

        public void Note(RpcException ex) => _bridge.NoteRpcException(ex);

        public void End()
        {
            if (Interlocked.Exchange(ref _ended, 1) == 0)
                Interlocked.Decrement(ref _bridge._callsInFlight);
        }
    }

    private sealed class WatchedStream<T>(IAsyncStreamReader<T> inner, RunningCall running) : IAsyncStreamReader<T>
    {
        public T Current => inner.Current;

        public async Task<bool> MoveNext(CancellationToken cancellationToken)
        {
            try
            {
                if (await inner.MoveNext(cancellationToken).ConfigureAwait(false)) return true;
                running.End();
                return false;
            }
            catch (Exception ex)
            {
                if (ex is RpcException rpc) running.Note(rpc);
                running.End();
                throw;
            }
        }
    }

    /// <summary>
    /// Queries <c>GetStatus</c> and validates the Agent's <c>contract_version</c>.
    /// </summary>
    public Task<ContractCompatibilityResult> CheckCompatibilityAsync(
        uint requiredVersion = ContractCompatibility.MinimumContractVersion,
        CancellationToken ct = default) =>
        CheckContractCompatibilityAsync(requiredVersion, ct);

    /// <summary>
    /// Queries <c>GetStatus</c> and validates the Agent's <c>contract_version</c>.
    /// </summary>
    public async Task<ContractCompatibilityResult> CheckContractCompatibilityAsync(
        uint requiredVersion = ContractCompatibility.MinimumContractVersion,
        CancellationToken ct = default)
    {
        try
        {
            var status = await _client.GetStatusAsync(new GetStatusRequest(), cancellationToken: ct).ConfigureAwait(false);
            _restricted = status.Restricted;
            var result = ContractCompatibility.Check(status, requiredVersion);
            if (!result.IsCompatible)
                SetLastError(result.Message);
            return result;
        }
        catch (RpcException ex)
        {
            var mapped = OperationOutcomeMapper.FromRpcException(ex);
            SetLastError(mapped.Error);
            return new ContractCompatibilityResult(
                ContractCompatibilityStatus.Invalid,
                requiredVersion,
                ActualVersion: 0,
                IsCompatible: false,
                Message: mapped.Error);
        }
    }

    // ---- Read-only / ReadOnlyOps ----

    public async Task<AgentEnrollmentFacts?> ReadAgentEnrollmentAsync(CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.GetEnrollmentAsync(new GetEnrollmentRequest(), cancellationToken: ct).ConfigureAwait(false);
            return new AgentEnrollmentFacts(
                resp.HasMachineId ? resp.MachineId : null,
                resp.HasGroup ? resp.Group : null);
        }
        catch (RpcException ex)
        {
            NoteRpcException(ex);
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }
    }

    public async Task<RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult?> UploadBenchmarkAsync(string payloadJson, CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.UploadBenchmarkAsync(
                new UploadBenchmarkRequest { PayloadJson = payloadJson },
                cancellationToken: ct).ConfigureAwait(false);
            return resp.Outcome switch
            {
                "uploaded" => new RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult.Uploaded(
                    resp.HasCompareUrl ? resp.CompareUrl : "",
                    resp.HasComputers ? resp.Computers : null),
                "unauthorized" => new RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult.Unauthorized(),
                "payment_required" => new RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult.PaymentRequired(),
                "invalid_request" => new RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult.InvalidRequest(resp.HasError ? resp.Error : "invalid_request"),
                "network_error" => new RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult.NetworkError(resp.HasError ? resp.Error : "network_error"),
                "not_enrolled" => null,
                _ => new RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult.NetworkError(resp.HasError ? resp.Error : resp.Outcome),
            };
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.Unimplemented)
        {
            return null;
        }
        catch (RpcException ex)
        {
            NoteRpcException(ex);
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }
    }

    public async Task<RemotePCDiagnostics.Core.Workflow.ShopReportPublishResult?> PublishReportAsync(string payloadJson, CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.PublishReportAsync(
                new PublishReportRequest { PayloadJson = payloadJson },
                cancellationToken: ct).ConfigureAwait(false);
            return resp.Outcome switch
            {
                "published" => new RemotePCDiagnostics.Core.Workflow.ShopReportPublishResult.Published(
                    resp.HasId ? resp.Id : "",
                    resp.HasUrl ? resp.Url : "",
                    resp.HasShortHash ? resp.ShortHash : ""),
                "unauthorized" => new RemotePCDiagnostics.Core.Workflow.ShopReportPublishResult.Unauthorized(resp.HasError ? resp.Error : "unauthorized"),
                "payment_required" => new RemotePCDiagnostics.Core.Workflow.ShopReportPublishResult.PaymentRequired(resp.HasError ? resp.Error : "payment_required"),
                "invalid_request" => new RemotePCDiagnostics.Core.Workflow.ShopReportPublishResult.InvalidRequest(resp.HasError ? resp.Error : "invalid_request"),
                "network_error" => new RemotePCDiagnostics.Core.Workflow.ShopReportPublishResult.NetworkError(resp.HasError ? resp.Error : "network_error"),
                "not_enrolled" => null,
                _ => new RemotePCDiagnostics.Core.Workflow.ShopReportPublishResult.NetworkError(resp.HasError ? resp.Error : resp.Outcome),
            };
        }
        catch (RpcException ex)
        {
            // Not null: that means "this PC isn't connected to a shop portal", which a refused or failed call says nothing about.
            if (ex.StatusCode != StatusCode.Unimplemented) NoteRpcException(ex);
            var error = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(error);
            return new RemotePCDiagnostics.Core.Workflow.ShopReportPublishResult.NetworkError(error is { Length: > 0 } ? error : ex.StatusCode.ToString());
        }
    }

    public async Task<CoreDeviceEncryptionSupport?> ReadDeviceEncryptionSupportAsync(CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.ReadDeviceEncryptionSupportAsync(new ReadDeviceEncryptionSupportRequest(), cancellationToken: ct).ConfigureAwait(false);
            return new CoreDeviceEncryptionSupport(
                resp.QueryResult,
                resp.SupportStatus,
                resp.SupportFlags,
                resp.HasWinReEnabled ? resp.WinReEnabled : null);
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }
    }

    public async Task<AgentStateRead> ReadStateFileAsync(string name, CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.ReadStateAsync(new ReadStateRequest { Name = name }, cancellationToken: ct).ConfigureAwait(false);
            return new AgentStateRead(true, resp.HasContents ? resp.Contents : null);
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return AgentStateRead.Failed;
        }
    }

    public async Task<IReadOnlyList<CoreChangeRecord>?> ReadChangeJournalAsync(CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.ListJournalEntriesAsync(new ListJournalEntriesRequest(), cancellationToken: ct).ConfigureAwait(false);
            return resp.Records.Select(ToCoreChangeRecord).ToList();
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }
    }

    // ---- Elevated mutations ----

    public async Task<bool> WriteStateFileAsync(string name, string? json, CancellationToken ct = default)
    {
        try
        {
            var req = new WriteStateRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                Name = name,
            };
            if (json is not null)
                req.Contents = json;
            else
                req.Delete = new Empty();

            var outcome = await _client.WriteStateAsync(req, cancellationToken: ct).ConfigureAwait(false);
            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            if (!mapped.Ok)
                SetLastError(GetBestError(mapped));
            return mapped.Ok;
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return false;
        }
    }

    public async Task<bool> AddJournalChangeAsync(CoreChangeRecord change, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(change);
        try
        {
            var outcome = await _client.AddJournalEntryAsync(new AddJournalEntryRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                Record = ToProtoChangeRecord(change),
            }, cancellationToken: ct).ConfigureAwait(false);

            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            if (!mapped.Ok)
                SetLastError(GetBestError(mapped));
            return mapped.Ok;
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return false;
        }
    }

    public async Task<bool> RemoveJournalChangeAsync(Guid id, CancellationToken ct = default)
    {
        try
        {
            var outcome = await _client.RemoveJournalEntryAsync(new RemoveJournalEntryRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                ChangeId = id.ToString(),
            }, cancellationToken: ct).ConfigureAwait(false);

            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            if (!mapped.Ok)
                SetLastError(GetBestError(mapped));
            return mapped.Ok;
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return false;
        }
    }

    public async Task<(bool Success, string Message)> SetPowerSettingAsync(
        string target,
        int value,
        bool activateIfActive,
        CancellationToken ct = default)
    {
        try
        {
            var req = new PowerSettingRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                Value = value,
                ActivateIfActive = activateIfActive,
            };
            if (PowerSettingTarget.TryParse(target, out var parsed))
            {
                req.Setting = PowerSettingKind.AcProcessorMaxState;
                req.SchemeGuid = parsed.SchemeGuid.ToString("D");
            }
            else if (!string.IsNullOrWhiteSpace(target)
                && target.Contains("PROCTHROTTLEMAX", StringComparison.OrdinalIgnoreCase))
            {
                req.Setting = PowerSettingKind.AcProcessorMaxState;
            }

            var outcome = await _client.SetPowerSettingAsync(req, cancellationToken: ct).ConfigureAwait(false);

            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            if (!mapped.Ok)
            {
                var err = GetBestError(mapped);
                SetLastError(err);
                return (false, err);
            }

            return (true, mapped.Message);
        }
        catch (RpcException ex)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            return (false, err);
        }
    }

    public async Task<AppRemovalAgent.Result> SetScheduledTaskEnabledAsync(
        string path,
        bool enabled,
        CancellationToken ct = default)
    {
        try
        {
            var outcome = await _client.SetScheduledTaskAsync(new SetScheduledTaskRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                TaskPath = path,
                Enabled = enabled,
            }, cancellationToken: ct).ConfigureAwait(false);

            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            var detail = OperationOutcomeMapper.GetDetail(mapped.RawOutcome, o => o.AppRemoval);
            if (!mapped.Ok)
                SetLastError(GetBestError(mapped));

            return new AppRemovalAgent.Result(
                Ok: mapped.Ok,
                Error: mapped.Ok ? null : GetBestError(mapped),
                ExitCode: mapped.ExitCode ?? (mapped.Ok ? 0 : -1),
                TaskState: string.IsNullOrEmpty(detail?.TaskState) ? null : detail.TaskState);
        }
        catch (RpcException ex)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            return new AppRemovalAgent.Result(Ok: false, Error: err, ExitCode: -1);
        }
    }

    // ---- Streaming command execution ----

    public async Task<ProcessResult?> RunElevatedAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        CancellationToken ct,
        Action<string>? outputLine = null)
    {
        var opId = Guid.NewGuid().ToString("N");
        using var cancelOnAgent = CancelOnAgentWith(ct, opId);
        var req = MapToSystemFileRepairRequest(opId, fileName, arguments, timeout);
        if (req is null)
        {
            try
            {
                var (handled, toolResult, routeError) = await GrpcElevatedToolRouter.TryDispatchAsync(
                    _client, opId, fileName, arguments, timeout, outputLine, ct).ConfigureAwait(false);
                if (!handled)
                {
                    SetLastError(routeError);
                    return null;
                }
                if (toolResult is not null && toolResult.ExitCode != 0 && !string.IsNullOrEmpty(toolResult.StdErr))
                    SetLastError(toolResult.StdErr);
                return toolResult;
            }
            catch (RpcException ex) when (ex.StatusCode == StatusCode.Cancelled || ct.IsCancellationRequested)
            {
                var err = OperationOutcomeMapper.FromRpcException(ex).Error;
                SetLastError(err);
                throw new OperationCanceledException(err, ex, ct);
            }
            catch (RpcException ex)
            {
                SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
                return null;
            }
        }

        var cursor = new WatchOperationCursor(opId);
        var stdout = new List<string>();

        try
        {
            using var call = _client.RunSystemFileRepair(req, cancellationToken: ct);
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
        catch (RpcException ex) when (ex.StatusCode == StatusCode.Cancelled || ct.IsCancellationRequested)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            throw new OperationCanceledException(err, ex, ct);
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }

        var mapped = OperationOutcomeMapper.FromOutcome(cursor.Outcome, ct);
        if (!mapped.Ok)
            SetLastError(GetBestError(mapped));

        var combinedStdOut = stdout.Count > 0
            ? string.Join(Environment.NewLine, stdout)
            : mapped.StdOut;
        var stdErr = !string.IsNullOrEmpty(mapped.StdErr)
            ? mapped.StdErr
            : (mapped.Ok || !string.IsNullOrWhiteSpace(combinedStdOut)) ? "" : GetBestError(mapped);

        return new ProcessResult(
            ExitCode: mapped.ExitCode ?? (mapped.Ok ? 0 : -1),
            StdOut: combinedStdOut,
            StdErr: stdErr,
            TimedOut: mapped.ErrorKind == BridgeErrorKind.OperationTimedOut);
    }

    public async Task<CoreSensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.ReadSensorsAsync(new ReadSensorsRequest(), cancellationToken: ct).ConfigureAwait(false);
            return GrpcBridgeMappers.ToCoreSensorSnapshot(resp);
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }
    }

    public async Task<IReadOnlyList<CoreDriveHealth>?> ReadDrivesAsync(CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.ReadDrivesAsync(new ReadDrivesRequest(), cancellationToken: ct).ConfigureAwait(false);
            return resp.Drives.Select(GrpcBridgeMappers.ToCoreDriveHealth).ToList();
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }
    }

    public async Task<AppUpdateResult?> SelfUpdateAsync(
        AppUpdateChannel channel,
        IReadOnlyList<string>? relaunchArguments = null,
        CancellationToken ct = default)
    {
        try
        {
            var req = new SelfUpdateRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                Channel = channel == AppUpdateChannel.Prerelease ? ProtoAppUpdateChannel.Prerelease : ProtoAppUpdateChannel.Stable,
            };
            if (relaunchArguments is not null)
                req.RelaunchArguments.AddRange(relaunchArguments);

            var outcome = await _client.SelfUpdateAsync(req, cancellationToken: ct).ConfigureAwait(false);
            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            var detail = OperationOutcomeMapper.GetDetail(mapped.RawOutcome, o => o.SelfUpdate);
            if (!mapped.Ok)
                SetLastError(GetBestError(mapped));

            return new AppUpdateResult(
                Ok: mapped.Ok,
                Restarting: detail?.Restarting ?? false,
                Message: string.IsNullOrEmpty(mapped.Message) ? null : mapped.Message,
                Error: mapped.Ok ? null : GetBestError(mapped));
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }
    }

    public async Task<CoreRpcdUpdateStatus?> StartRpcdUpdateAsync(
        CoreRpcdUpdateRequest request,
        IReadOnlyList<string>? relaunchArguments = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var opId = Guid.NewGuid().ToString("N");
        var req = new ProtoUpdateRpcdRequest
        {
            OperationId = opId,
            Approved = request.Approved,
            Channel = ContractValues.ToUpdateChannel(request.Channel),
        };
        if (request.Version is not null) req.Version = request.Version;
        if (request.ApprovedBy is not null) req.ApprovedBy = request.ApprovedBy;
        if (request.BusyReason is not null) req.BusyReason = request.BusyReason;
        if (relaunchArguments is not null) req.RelaunchArguments.AddRange(relaunchArguments);

        try
        {
            using var call = _client.UpdateRpcd(req, cancellationToken: ct);
            // The stream opens with "accepted" and "running" messages that carry no update status.
            while (await call.ResponseStream.MoveNext(ct).ConfigureAwait(false))
            {
                var update = call.ResponseStream.Current;
                if ((update.UpdateStatus ?? update.Outcome?.RpcdUpdate) is { } status)
                    return GrpcBridgeMappers.ToCoreRpcdUpdateStatus(status);
                if (update.Outcome is not null)
                {
                    var mapped = OperationOutcomeMapper.FromOutcome(update.Outcome);
                    if (!mapped.Ok) SetLastError(GetBestError(mapped));
                    return null;
                }
            }

            return null;
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }
    }

    public async Task<CoreRpcdUpdateStatus?> GetRpcdUpdateStatusAsync(
        string? requestId = null,
        CancellationToken ct = default)
    {
        try
        {
            var req = new UpdateStatusRequest();
            if (requestId is not null)
                req.RequestId = requestId;

            var resp = await _client.GetUpdateStatusAsync(req, cancellationToken: ct).ConfigureAwait(false);
            return GrpcBridgeMappers.ToCoreRpcdUpdateStatus(resp);
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }
    }

    public async Task<CoreKeepAwakeSnapshot?> AcquireAwakeLeaseAsync(
        RemotePCDiagnostics.Core.Session.AwakeLeaseRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        try
        {
            var resp = await _client.AcquireAwakeLeaseAsync(new ProtoAwakeLeaseRequest
            {
                WorkId = request.WorkId,
                Kind = request.Kind,
                Reason = request.Reason,
                NeedsDisplay = request.NeedsDisplay,
                ExpectedMaxSeconds = request.ExpectedMaxSeconds,
            }, cancellationToken: ct).ConfigureAwait(false);
            return GrpcBridgeMappers.ToCoreKeepAwakeSnapshot(resp);
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }
    }

    public async Task<CoreKeepAwakeSnapshot?> ReleaseAwakeLeaseAsync(string workId, CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.ReleaseAwakeLeaseAsync(
                new AwakeReleaseRequest { WorkId = workId },
                cancellationToken: ct).ConfigureAwait(false);
            return GrpcBridgeMappers.ToCoreKeepAwakeSnapshot(resp);
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }
    }

    public async Task<CoreKeepAwakeSnapshot?> GetAwakeStatusAsync(CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.GetAwakeStatusAsync(new GetAwakeStatusRequest(), cancellationToken: ct).ConfigureAwait(false);
            return GrpcBridgeMappers.ToCoreKeepAwakeSnapshot(resp);
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }
    }

    public Task<SecurityAuditRun?> RunSecurityAuditAsync(TimeSpan timeout, CancellationToken ct = default) =>
        RunSecurityAuditAsync(timeout, [], ct);

    public async Task<SecurityAuditRun?> RunSecurityAuditAsync(
        TimeSpan timeout,
        IReadOnlyList<string> onlyIds,
        CancellationToken ct = default)
    {
        var opId = Guid.NewGuid().ToString("N");
        var req = new SecurityAuditRequest { OperationId = opId };
        if (onlyIds is not null)
            req.OnlyIds.AddRange(onlyIds);
        var timeoutMs = OperationTimeouts.ToOptionalProtoTimeoutMs(timeout);
        if (timeoutMs.HasValue)
            req.TimeoutMs = timeoutMs.Value;

        var cursor = new WatchOperationCursor(opId);
        var stdout = new List<string>();
        using var cancelOnAgent = CancelOnAgentWith(ct, opId);

        try
        {
            using var call = _client.RunSecurityAudit(req, cancellationToken: ct);
            await foreach (var update in call.ResponseStream.ReadAllAsync(ct).ConfigureAwait(false))
            {
                if (!cursor.Apply(update))
                    continue;
                if (!string.IsNullOrEmpty(update.OutputLine))
                    stdout.Add(update.OutputLine);
            }
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.Cancelled || ct.IsCancellationRequested)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            throw new OperationCanceledException(err, ex, ct);
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }

        var mapped = OperationOutcomeMapper.FromOutcome(cursor.Outcome, ct);
        if (!mapped.Ok)
            SetLastError(GetBestError(mapped));
        var detail = OperationOutcomeMapper.GetDetail(mapped.RawOutcome, o => o.SecurityAudit);
        var stdOut = !string.IsNullOrEmpty(mapped.StdOut)
            ? mapped.StdOut
            : stdout.Count > 0 ? string.Join(Environment.NewLine, stdout) : "";
        var process = new ProcessResult(
            ExitCode: mapped.ExitCode ?? (mapped.Ok ? 0 : -1),
            StdOut: stdOut,
            StdErr: !string.IsNullOrEmpty(mapped.StdErr) ? mapped.StdErr : (mapped.Ok ? "" : GetBestError(mapped)),
            TimedOut: mapped.ErrorKind == BridgeErrorKind.OperationTimedOut);

        return new SecurityAuditRun(process, detail is not null && !string.IsNullOrEmpty(detail.ReportCsv) ? detail.ReportCsv : null);
    }

    /// <summary>
    /// The Agent keeps an operation running when its caller goes away, so a cancelled call has to say so. The Agent itself refuses to
    /// cancel a firmware update.
    /// </summary>
    private CancellationTokenRegistration CancelOnAgentWith(CancellationToken ct, string operationId) =>
        ct.CanBeCanceled ? ct.Register(() => _ = TryCancelOperationAsync(operationId)) : default;

    private async Task TryCancelOperationAsync(string operationId)
    {
        try
        {
            // The call may have been cancelled before the Agent registered the operation: look for it a little longer.
            for (var attempt = 0; attempt < 5; attempt++)
            {
                if (attempt > 0) await Task.Delay(TimeSpan.FromMilliseconds(100 * attempt)).ConfigureAwait(false);
                var answer = await _client.CancelOperationAsync(
                    new CancelOperationRequest { OperationId = operationId },
                    cancellationToken: CancellationToken.None).ConfigureAwait(false);
                if (answer.Outcome != CancelOutcome.NotFound) return;
            }
        }
        catch
        {
            // Best-effort cancellation on disconnected/unimplemented servers.
        }
    }

    public async Task<MachineSetupResult?> PrepareMachineAsync(CancellationToken ct = default)
    {
        try
        {
            var outcome = await _client.PrepareMachineAsync(
                new PrepareMachineRequest { OperationId = Guid.NewGuid().ToString("N") },
                cancellationToken: ct).ConfigureAwait(false);
            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            if (!mapped.Ok)
                SetLastError(GetBestError(mapped));
            var detail = OperationOutcomeMapper.GetDetail(mapped.RawOutcome, o => o.MachineSetup);
            return detail is null
                ? null
                : new MachineSetupResult(detail.StateFolderSecured, detail.EventSourceReady);
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }
    }

    public async Task ChangeSystemSettingAsync(AdminPipeSetting setting, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(setting);
        var opId = Guid.NewGuid().ToString("N");

        try
        {
            OperationOutcome outcome;
            if (GrpcBridgeMappers.TryMapManageServiceRequest(opId, setting) is { } svcReq)
                outcome = await _client.ManageServiceAsync(svcReq, cancellationToken: ct).ConfigureAwait(false);
            else if (GrpcBridgeMappers.TryMapSystemSettingRequest(opId, setting) is { } sysReq)
                outcome = await _client.ApplySystemSettingAsync(sysReq, cancellationToken: ct).ConfigureAwait(false);
            else
                throw new InvalidOperationException($"Unsupported system setting action: '{setting.Action}'.");

            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            if (!mapped.Ok)
            {
                var err = GetBestError(mapped);
                SetLastError(err);
                throw new InvalidOperationException(err);
            }
        }
        catch (RpcException ex)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            if (ex.StatusCode is StatusCode.PermissionDenied or StatusCode.Unavailable or StatusCode.Unimplemented)
                throw new AdminRequiredException(err);
            throw new InvalidOperationException(err, ex);
        }
    }

    public async Task<AppRemovalAgent.Result> RemoveAppxPackagesAsync(
        IReadOnlyList<RemovableAppx> apps,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(apps);
        try
        {
            var req = new RemoveAppxRequest { OperationId = Guid.NewGuid().ToString("N") };
            foreach (var app in apps)
                req.Packages.Add(new AppxPackageRef { Name = app.Name, PublisherId = app.PublisherId });

            var outcome = await _client.RemoveAppxAsync(req, cancellationToken: ct).ConfigureAwait(false);
            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            var detail = OperationOutcomeMapper.GetDetail(mapped.RawOutcome, o => o.AppRemoval);
            if (!mapped.Ok)
                SetLastError(GetBestError(mapped));

            return new AppRemovalAgent.Result(
                Ok: mapped.Ok,
                Error: mapped.Ok ? null : GetBestError(mapped),
                Left: mapped.Ok
                    ? (detail is not null ? detail.Left.ToList() : [])
                    : (detail is not null && detail.Left.Count > 0 ? detail.Left.ToList() : null),
                ExitCode: mapped.ExitCode ?? (mapped.Ok ? 0 : -1));
        }
        catch (RpcException ex)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            return new AppRemovalAgent.Result(Ok: false, Error: err, ExitCode: -1);
        }
    }

    public async Task<AppRemovalAgent.Result> KeepReinstalledAppxAsync(
        IReadOnlyList<RemovableAppx> apps,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(apps);
        try
        {
            var req = new KeepReinstalledAppxRequest { OperationId = Guid.NewGuid().ToString("N") };
            foreach (var app in apps)
                req.Packages.Add(new AppxPackageRef { Name = app.Name, PublisherId = app.PublisherId });
            var mapped = OperationOutcomeMapper.FromOutcome(await _client.KeepReinstalledAppxAsync(req, cancellationToken: ct).ConfigureAwait(false));
            if (!mapped.Ok) SetLastError(GetBestError(mapped));
            return new AppRemovalAgent.Result(Ok: mapped.Ok, Error: mapped.Ok ? null : GetBestError(mapped));
        }
        catch (RpcException ex)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            return new AppRemovalAgent.Result(Ok: false, Error: err, ExitCode: -1);
        }
    }

    public async Task<AppRemovalAgent.Result> RunUninstallerAsync(UninstallCommand command, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        try
        {
            var req = new RunUninstallerRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                Msi = command.Msi,
                Path = command.Path,
            };
            if (command.Arguments is not null)
                req.Arguments.AddRange(command.Arguments);

            var outcome = await _client.RunUninstallerAsync(req, cancellationToken: ct).ConfigureAwait(false);
            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            if (!mapped.Ok)
                SetLastError(GetBestError(mapped));

            return new AppRemovalAgent.Result(
                Ok: mapped.Ok,
                Error: mapped.Ok ? null : GetBestError(mapped),
                ExitCode: mapped.ExitCode ?? (mapped.Ok ? 0 : -1));
        }
        catch (RpcException ex)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            return new AppRemovalAgent.Result(Ok: false, Error: err, ExitCode: -1);
        }
    }

    public async Task<AdminPipeResponse> MachineTweakAsync(AdminPipeTweak tweak, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(tweak);
        try
        {
            if (string.Equals(tweak.Action, AdminPipeTweak.DefenderRead, StringComparison.Ordinal))
            {
                var defender = await _client.ReadDefenderStatusAsync(new ReadDefenderStatusRequest(), cancellationToken: ct).ConfigureAwait(false);
                var json = JsonSerializer.Serialize(new
                {
                    On = defender.On ? "True" : "False",
                    Mode = defender.RunningMode,
                    Paths = defender.ExclusionsReadable ? (IReadOnlyList<string>)defender.ExcludedFolders : ["N/A"],
                    Procs = defender.ExclusionsReadable ? (IReadOnlyList<string>)defender.ExcludedProcesses : [],
                });
                return new AdminPipeResponse(
                    Ok: true,
                    Elevated: true,
                    ExitCode: 0,
                    StdOut: json);
            }

            var req = GrpcBridgeMappers.TryMapMachineTweakRequest(Guid.NewGuid().ToString("N"), tweak);
            if (req is null)
            {
                var err = $"Unsupported machine tweak action: '{tweak.Action}'.";
                SetLastError(err);
                return new AdminPipeResponse(
                    Ok: false,
                    Elevated: true,
                    ExitCode: -1,
                    Allowed: true,
                    Error: err);
            }

            var outcome = await _client.ApplyMachineTweakAsync(req, cancellationToken: ct).ConfigureAwait(false);
            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            if (!mapped.Ok)
                SetLastError(GetBestError(mapped));

            var stdOut = outcome.DetailCase switch
            {
                OperationOutcome.DetailOneofCase.DevDrive => new DevDriveMountResult(
                    true, outcome.DevDrive.VhdxPath, outcome.DevDrive.DriveLetter, outcome.DevDrive.BuildFolder).ToJson(),
                // What PipeMachineTweaks.DeleteKeyIfEmpty reads.
                OperationOutcome.DetailOneofCase.RegistryKeyDelete => outcome.RegistryKeyDelete.Deleted ? "deleted" : "kept",
                _ => mapped.StdOut,
            };

            return new AdminPipeResponse(
                Ok: mapped.Ok,
                Elevated: true,
                ExitCode: mapped.ExitCode ?? (mapped.Ok ? 0 : -1),
                StdOut: stdOut,
                StdErr: mapped.StdErr,
                TimedOut: mapped.ErrorKind == BridgeErrorKind.OperationTimedOut,
                Error: mapped.Ok ? null : GetBestError(mapped));
        }
        catch (RpcException ex)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            if (ex.StatusCode is StatusCode.PermissionDenied or StatusCode.Unavailable or StatusCode.Unimplemented)
                throw new AdminRequiredException(err);
            throw new InvalidOperationException(err, ex);
        }
    }

    public async Task<ProcessResult> RunAgentScriptAsync(
        AdminPipeScript script,
        TimeSpan timeout,
        CancellationToken ct,
        Action<string>? outputLine = null)
    {
        ArgumentNullException.ThrowIfNull(script);
        var opId = Guid.NewGuid().ToString("N");
        GrpcAgentActionRouter.RouteResult routed;
        try
        {
            using var cancelOnAgent = CancelOnAgentWith(ct, opId);
            routed = await GrpcAgentActionRouter.RunAsync(_client, opId, script, timeout, outputLine, ct).ConfigureAwait(false);
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.Cancelled || ct.IsCancellationRequested)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            throw new OperationCanceledException(err, ex, ct);
        }
        catch (RpcException ex)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            if (ex.StatusCode is StatusCode.PermissionDenied or StatusCode.Unavailable or StatusCode.Unimplemented)
                throw new AdminRequiredException(err);
            return new ProcessResult(SystemCommandRunner.AgentFailedExitCode, "", err);
        }

        if (!routed.Valid)
        {
            var msg = routed.Refusal ?? $"Unknown agent script: '{script.Name}'.";
            SetLastError(msg);
            return new ProcessResult(SystemCommandRunner.AgentFailedExitCode, "", msg);
        }

        var mapped = OperationOutcomeMapper.FromOutcome(routed.Outcome, ct);
        if (!mapped.Ok)
            SetLastError(GetBestError(mapped));

        return new ProcessResult(
            ExitCode: mapped.ExitCode ?? (mapped.Ok ? 0 : SystemCommandRunner.AgentFailedExitCode),
            StdOut: AgentAnswerJson.From(script, routed.Outcome) is { } answer ? answer
                : routed.StreamedLines.Count > 0 ? string.Join(Environment.NewLine, routed.StreamedLines) : mapped.StdOut,
            StdErr: !string.IsNullOrEmpty(mapped.StdErr) ? mapped.StdErr : (mapped.Ok ? "" : GetBestError(mapped)),
            TimedOut: mapped.ErrorKind == BridgeErrorKind.OperationTimedOut);
    }

    public async Task<BiosAgentBitLockerResult> SuspendBitLockerAsync(string systemDrive, CancellationToken ct = default)
    {
        try
        {
            var outcome = await _client.SuspendBitLockerAsync(new SuspendBitLockerRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                SystemDrive = systemDrive,
            }, cancellationToken: ct).ConfigureAwait(false);

            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            if (!mapped.Ok)
                SetLastError(GetBestError(mapped));

            return new BiosAgentBitLockerResult(
                Suspended: mapped.Ok,
                Allowed: mapped.ErrorKind != BridgeErrorKind.OperationRefused,
                ExitCode: mapped.ExitCode ?? (mapped.Ok ? 0 : -1),
                Error: mapped.Ok ? null : GetBestError(mapped));
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.Cancelled && ct.IsCancellationRequested)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            throw new OperationCanceledException(err, ex, ct);
        }
        catch (RpcException ex)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            if (ex.StatusCode is StatusCode.PermissionDenied or StatusCode.Unavailable or StatusCode.Unimplemented)
                throw new AdminRequiredException(err);
            return new BiosAgentBitLockerResult(
                Suspended: false,
                Allowed: ex.StatusCode != StatusCode.InvalidArgument,
                ExitCode: -1,
                Error: err);
        }
    }

    public async Task<BiosAgentInstallResult> RunBiosInstallerAsync(
        BiosAgentInstallRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var opId = Guid.NewGuid().ToString("N");
        var installer = new VendorBiosInstaller
        {
            Vendor = ContractValues.ToBiosVendor(request.VendorId),
            InstallMode = GrpcBridgeMappers.ToProtoBiosInstallMode(request.InstallMode),
            AllowReboot = request.AllowReboot,
        };
        if (request.PackagePath is not null) installer.PackagePath = request.PackagePath;
        if (request.ExpectedSha256 is not null) installer.ExpectedSha256 = request.ExpectedSha256;
        if (request.InfRelativePath is not null) installer.InfRelativePath = request.InfRelativePath;
        if (request.InstallerSwitches is not null) installer.InstallerSwitches.AddRange(request.InstallerSwitches);

        var req = new InstallFirmwareRequest
        {
            OperationId = opId,
            VendorInstaller = installer,
        };
        var timeoutMs = OperationTimeouts.ToOptionalProtoTimeoutMs(
            TimeSpan.FromMilliseconds(request.TimeoutMs),
            OperationTimeouts.MaxFirmwareTimeoutMs);
        if (timeoutMs.HasValue)
            req.TimeoutMs = timeoutMs.Value;

        var cursor = new WatchOperationCursor(opId);
        _startedBiosJob = true;
        try
        {
            using var call = _client.InstallFirmware(req, cancellationToken: ct);
            await foreach (var update in call.ResponseStream.ReadAllAsync(ct).ConfigureAwait(false))
                cursor.Apply(update);
        }
        catch (RpcException) when (ct.IsCancellationRequested)
        {
            throw new OperationCanceledException(ct);
        }
        catch (RpcException ex)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            if (ex.StatusCode is StatusCode.PermissionDenied or StatusCode.Unavailable or StatusCode.Unimplemented)
                throw new AdminRequiredException(err);
            return new BiosAgentInstallResult(
                Executed: false,
                Allowed: ex.StatusCode is not (StatusCode.InvalidArgument or StatusCode.FailedPrecondition),
                ExitCode: -1,
                Error: err);
        }

        var mapped = OperationOutcomeMapper.FromOutcome(cursor.Outcome);
        var detail = OperationOutcomeMapper.GetDetail(mapped.RawOutcome, o => o.VendorFirmware);
        if (!mapped.Ok)
            SetLastError(GetBestError(mapped));

        return new BiosAgentInstallResult(
            Executed: detail?.Executed ?? mapped.RequestStarted,
            Allowed: mapped.ErrorKind != BridgeErrorKind.OperationRefused,
            ExitCode: mapped.ExitCode ?? (mapped.Ok ? 0 : -1),
            TimedOut: mapped.ErrorKind == BridgeErrorKind.OperationTimedOut,
            LogTail: detail is not null && detail.HasLogTail ? detail.LogTail : null,
            Error: mapped.Ok ? null : GetBestError(mapped));
    }

    public async Task<RemotePCDiagnostics.Core.Plugins.IModuleHostConnection> StartModuleHostAsync(string module, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(module))
            throw new ArgumentException("module is required.", nameof(module));

        StartModuleHostResponse response;
        try
        {
            response = await _client.StartModuleHostAsync(
                module == RemotePCDiagnostics.Core.Plugins.AgentModuleHost.Shared ? new StartModuleHostRequest { Shared = new Empty() } : new StartModuleHostRequest { ModulePath = module },
                cancellationToken: ct).ConfigureAwait(false);
        }
        catch (RpcException ex)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            if (ex.StatusCode is StatusCode.PermissionDenied or StatusCode.Unavailable)
                throw new AdminRequiredException(err);
            if (ex.StatusCode == StatusCode.Unimplemented)
                throw new NotSupportedException(err);
            throw new InvalidOperationException(err, ex);
        }

        if (string.IsNullOrEmpty(response.ModulePipe))
            throw new InvalidOperationException("The Agent didn't start the module host.");

        var pipe = new System.IO.Pipes.NamedPipeClientStream(
            ".",
            response.ModulePipe,
            System.IO.Pipes.PipeDirection.InOut,
            System.IO.Pipes.PipeOptions.Asynchronous);
        try
        {
            using var connect = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connect.CancelAfter(TimeSpan.FromSeconds(15));
            await pipe.ConnectAsync(connect.Token).ConfigureAwait(false);
            return new RemotePCDiagnostics.Core.Plugins.PipeModuleHostConnection(pipe);
        }
        catch
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async Task<BiosWuaInstallOutcome> InstallBiosWindowsUpdateAsync(
        Guid updateId,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        if (updateId == Guid.Empty)
            return new BiosWuaInstallOutcome(false, -1, false, "A valid non-empty Windows Update ID is required.");

        var opId = Guid.NewGuid().ToString("N");
        var req = new InstallFirmwareRequest
        {
            OperationId = opId,
            WindowsUpdate = new WindowsUpdateFirmware { UpdateId = updateId.ToString("D") },
        };
        var timeoutMs = OperationTimeouts.ToOptionalProtoTimeoutMs(timeout, OperationTimeouts.MaxFirmwareTimeoutMs);
        if (timeoutMs.HasValue)
            req.TimeoutMs = timeoutMs.Value;

        var cursor = new WatchOperationCursor(opId);
        _startedBiosJob = true;
        try
        {
            using var call = _client.InstallFirmware(req, cancellationToken: ct);
            await foreach (var update in call.ResponseStream.ReadAllAsync(ct).ConfigureAwait(false))
                cursor.Apply(update);
        }
        catch (RpcException) when (ct.IsCancellationRequested)
        {
            throw new OperationCanceledException(ct);
        }
        catch (RpcException ex)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            if (ex.StatusCode is StatusCode.PermissionDenied or StatusCode.Unavailable or StatusCode.Unimplemented)
                throw new AdminRequiredException(err);
            return new BiosWuaInstallOutcome(
                false,
                -1,
                false,
                err);
        }

        var mapped = OperationOutcomeMapper.FromOutcome(cursor.Outcome);
        var detail = OperationOutcomeMapper.GetDetail(mapped.RawOutcome, o => o.WindowsFirmware);
        if (!mapped.Ok)
            SetLastError(GetBestError(mapped));

        return new BiosWuaInstallOutcome(
            mapped.Ok,
            detail?.ResultCode ?? mapped.ExitCode ?? (mapped.Ok ? 0 : -1),
            detail?.RebootRequired ?? false,
            mapped.Ok ? (mapped.RawOutcome?.Result?.Message ?? "") : GetBestError(mapped));
    }

    // ---- OS-neutral domain snapshot reads (IAgentDomainReadSource) ----

    public Task<DomainReadSnapshot<HardwareInventoryData>> ReadHardwareInventoryAsync(CancellationToken ct = default) =>
        _domainReads.ReadHardwareInventoryAsync(ct);

    public Task<DomainReadSnapshot<DeviceDriversData>> ReadDeviceDriversAsync(CancellationToken ct = default) =>
        _domainReads.ReadDeviceDriversAsync(ct);

    public Task<DomainReadSnapshot<ResourceUsageData>> ReadResourceUsageAsync(CancellationToken ct = default) =>
        _domainReads.ReadResourceUsageAsync(ct);

    public Task<DomainReadSnapshot<NetworkAdaptersData>> ReadNetworkAdaptersAsync(CancellationToken ct = default) =>
        _domainReads.ReadNetworkAdaptersAsync(ct);

    public Task<DomainReadSnapshot<CrashInfoData>> ReadCrashInfoAsync(CancellationToken ct = default) =>
        _domainReads.ReadCrashInfoAsync(ct);

    public Task<DomainReadSnapshot<BatteryInfoData>> ReadBatteryInfoAsync(CancellationToken ct = default) =>
        _domainReads.ReadBatteryInfoAsync(ct);

    public Task<DomainReadSnapshot<SecurityPostureData>> ReadSecurityPostureAsync(CancellationToken ct = default) =>
        _domainReads.ReadSecurityPostureAsync(ct);

    public Task<DomainReadSnapshot<BiosSettingsData>> ReadBiosSettingsAsync(CancellationToken ct = default) =>
        _domainReads.ReadBiosSettingsAsync(ct);

    public Task<DomainReadSnapshot<RestorePointsData>> ListRestorePointsAsync(CancellationToken ct = default) =>
        _domainReads.ListRestorePointsAsync(ct);

    public Task<DomainReadSnapshot<StartupTasksData>> ReadStartupTasksAsync(CancellationToken ct = default) =>
        _domainReads.ReadStartupTasksAsync(ct);

    public void Dispose()
    {
        _disposed = true;
        if (_ownsChannel)
            _channel?.Dispose();
    }

    internal static SystemFileRepairRequest? MapToSystemFileRepairRequest(
        string operationId,
        string fileName,
        IReadOnlyList<string> arguments,
        TimeSpan timeout)
    {
        var leaf = Path.GetFileName(fileName?.Trim() ?? "").ToLowerInvariant();
        var args = arguments ?? [];
        var timeoutMs = OperationTimeouts.ToOptionalProtoTimeoutMs(timeout);

        if (leaf == "sfc.exe")
        {
            var mode = args.Any(a => a.Equals("/verifyonly", StringComparison.OrdinalIgnoreCase))
                ? SfcAction.Types.Mode.VerifyOnly
                : args.Any(a => a.Equals("/scannow", StringComparison.OrdinalIgnoreCase))
                    ? SfcAction.Types.Mode.ScanNow
                    : SfcAction.Types.Mode.Unspecified;

            if (mode == SfcAction.Types.Mode.Unspecified)
                return null;

            var req = new SystemFileRepairRequest
            {
                OperationId = operationId,
                Sfc = new SfcAction { Mode = mode },
            };
            if (timeoutMs.HasValue)
                req.TimeoutMs = timeoutMs.Value;
            return req;
        }

        if (leaf == "dism.exe")
        {
            var dism = MapDismAction(args);
            if (dism is null)
                return null;

            var req = new SystemFileRepairRequest
            {
                OperationId = operationId,
                Dism = dism,
            };
            if (timeoutMs.HasValue)
                req.TimeoutMs = timeoutMs.Value;
            return req;
        }

        return null;
    }

    private static DismAction? MapDismAction(IReadOnlyList<string> args)
    {
        if (args.Any(a => a.Equals("/ScanHealth", StringComparison.OrdinalIgnoreCase)))
            return new DismAction { Mode = DismAction.Types.Mode.ScanHealth };
        if (args.Any(a => a.Equals("/RestoreHealth", StringComparison.OrdinalIgnoreCase)))
        {
            var action = new DismAction { Mode = DismAction.Types.Mode.RestoreHealth };
            var sourceArg = args.FirstOrDefault(a => a.StartsWith("/Source:", StringComparison.OrdinalIgnoreCase));
            if (sourceArg is not null)
                action.ImageSource = ParseDismImageSource(sourceArg);
            return action;
        }
        if (args.Any(a => a.Equals("/AnalyzeComponentStore", StringComparison.OrdinalIgnoreCase)))
            return new DismAction { Mode = DismAction.Types.Mode.AnalyzeComponentStore };
        if (args.Any(a => a.Equals("/StartComponentCleanup", StringComparison.OrdinalIgnoreCase)))
            return new DismAction { Mode = DismAction.Types.Mode.StartComponentCleanup };
        if (args.Any(a => a.Equals("/Get-CurrentEdition", StringComparison.OrdinalIgnoreCase)))
            return new DismAction { Mode = DismAction.Types.Mode.GetCurrentEdition };
        if (args.Any(a => a.Equals("/Get-WimInfo", StringComparison.OrdinalIgnoreCase)))
        {
            var action = new DismAction { Mode = DismAction.Types.Mode.GetWimInfo };
            var wimArg = args.FirstOrDefault(a => a.StartsWith("/WimFile:", StringComparison.OrdinalIgnoreCase));
            if (wimArg is not null)
            {
                var path = wimArg["/WimFile:".Length..];
                var format = path.EndsWith(".esd", StringComparison.OrdinalIgnoreCase)
                    ? DismImageSource.Types.Format.Esd
                    : DismImageSource.Types.Format.Wim;
                var img = new DismImageSource { Format = format, ImagePath = path };
                var idxArg = args.FirstOrDefault(a => a.StartsWith("/Index:", StringComparison.OrdinalIgnoreCase));
                if (idxArg is not null && int.TryParse(idxArg["/Index:".Length..], out var idx))
                    img.Index = idx;
                action.ImageSource = img;
            }
            return action;
        }

        return null;
    }

    private static DismImageSource? ParseDismImageSource(string sourceArg)
    {
        DismImageSource.Types.Format format;
        string rest;
        if (sourceArg.StartsWith("/Source:WIM:", StringComparison.OrdinalIgnoreCase))
        {
            format = DismImageSource.Types.Format.Wim;
            rest = sourceArg["/Source:WIM:".Length..];
        }
        else if (sourceArg.StartsWith("/Source:ESD:", StringComparison.OrdinalIgnoreCase))
        {
            format = DismImageSource.Types.Format.Esd;
            rest = sourceArg["/Source:ESD:".Length..];
        }
        else
        {
            return null;
        }

        var colon = rest.LastIndexOf(':');
        if (colon <= 0 || !int.TryParse(rest[(colon + 1)..], out var index))
            return null;

        return new DismImageSource
        {
            Format = format,
            ImagePath = rest[..colon],
            Index = index,
        };
    }

    internal static ProtoChangeRecord ToProtoChangeRecord(CoreChangeRecord record)
    {
        var proto = new ProtoChangeRecord
        {
            Id = record.Id.ToString(),
            ChangedAt = Timestamp.FromDateTimeOffset(record.TimeUtc.ToUniversalTime()),
            Kind = ToProtoChangeKind(record.Kind),
            Target = record.Target,
            Label = record.Label,
            Actor = record.Actor,
            NeedsRestart = record.NeedsRestart,
        };
        if (record.Previous is not null) proto.Previous = record.Previous;
        if (record.CreatedKey is not null) proto.CreatedKey = record.CreatedKey;
        if (record.PreviousExtra is not null) proto.PreviousExtra = record.PreviousExtra;
        return proto;
    }

    internal static CoreChangeRecord ToCoreChangeRecord(ProtoChangeRecord record)
    {
        var id = Guid.TryParse(record.Id, out var parsed) ? parsed : Guid.Empty;
        var timeUtc = record.ChangedAt is not null
            ? record.ChangedAt.ToDateTimeOffset()
            : DateTimeOffset.MinValue;
        return new CoreChangeRecord(
            Id: id,
            TimeUtc: timeUtc,
            Kind: ToCoreChangeKind(record.Kind),
            Target: record.Target,
            Previous: record.HasPrevious ? record.Previous : null,
            Label: record.Label,
            Actor: record.Actor,
            NeedsRestart: record.NeedsRestart,
            CreatedKey: record.HasCreatedKey ? record.CreatedKey : null,
            PreviousExtra: record.HasPreviousExtra ? record.PreviousExtra : null);
    }

    private static ProtoChangeKind ToProtoChangeKind(CoreChangeKind kind) => kind switch
    {
        CoreChangeKind.StartupApp => ProtoChangeKind.StartupApp,
        CoreChangeKind.ServiceStartType => ProtoChangeKind.ServiceStartType,
        CoreChangeKind.ServiceRunning => ProtoChangeKind.ServiceRunning,
        CoreChangeKind.BrowserSettings => ProtoChangeKind.BrowserSettings,
        CoreChangeKind.Transparency => ProtoChangeKind.Transparency,
        CoreChangeKind.FastStartup => ProtoChangeKind.FastStartup,
        CoreChangeKind.PowerPlan => ProtoChangeKind.PowerPlan,
        CoreChangeKind.SystemProxy => ProtoChangeKind.SystemProxy,
        CoreChangeKind.AdapterDns => ProtoChangeKind.AdapterDns,
        CoreChangeKind.PageFile => ProtoChangeKind.PageFile,
        CoreChangeKind.TempFiles => ProtoChangeKind.TempFiles,
        CoreChangeKind.DefenderExclusion => ProtoChangeKind.DefenderExclusion,
        CoreChangeKind.HiberFileType => ProtoChangeKind.HiberFileType,
        CoreChangeKind.RegistryValue => ProtoChangeKind.RegistryValue,
        CoreChangeKind.DefaultPrinter => ProtoChangeKind.DefaultPrinter,
        CoreChangeKind.NotUndoable => ProtoChangeKind.NotUndoable,
        CoreChangeKind.ExtensionBlock => ProtoChangeKind.ExtensionBlock,
        CoreChangeKind.BrowserLocalStateValue => ProtoChangeKind.BrowserLocalStateValue,
        CoreChangeKind.ScheduledTask => ProtoChangeKind.ScheduledTask,
        CoreChangeKind.StoreReinstall => ProtoChangeKind.StoreReinstall,
        CoreChangeKind.SecuritySetting => ProtoChangeKind.SecuritySetting,
        CoreChangeKind.DeviceWake => ProtoChangeKind.DeviceWake,
        CoreChangeKind.WakeTimer => ProtoChangeKind.WakeTimer,
        CoreChangeKind.PowerSetting => ProtoChangeKind.PowerSetting,
        CoreChangeKind.UserEnvironmentVariable => ProtoChangeKind.UserEnvironmentVariable,
        CoreChangeKind.PersistentDevDrive => ProtoChangeKind.PersistentDevDrive,
        CoreChangeKind.AudioEndpoint => ProtoChangeKind.AudioEndpoint,
        CoreChangeKind.AudioSession => ProtoChangeKind.AudioSession,
        CoreChangeKind.CapturePrivacy => ProtoChangeKind.CapturePrivacy,
        CoreChangeKind.HpBiosSetting => ProtoChangeKind.HpBiosSetting,
        CoreChangeKind.SystemProtection => ProtoChangeKind.SystemProtection,
        CoreChangeKind.ShadowStorage => ProtoChangeKind.ShadowStorage,
        _ => ProtoChangeKind.Unspecified,
    };

    private static CoreChangeKind ToCoreChangeKind(ProtoChangeKind kind) => kind switch
    {
        ProtoChangeKind.StartupApp => CoreChangeKind.StartupApp,
        ProtoChangeKind.ServiceStartType => CoreChangeKind.ServiceStartType,
        ProtoChangeKind.ServiceRunning => CoreChangeKind.ServiceRunning,
        ProtoChangeKind.BrowserSettings => CoreChangeKind.BrowserSettings,
        ProtoChangeKind.Transparency => CoreChangeKind.Transparency,
        ProtoChangeKind.FastStartup => CoreChangeKind.FastStartup,
        ProtoChangeKind.PowerPlan => CoreChangeKind.PowerPlan,
        ProtoChangeKind.SystemProxy => CoreChangeKind.SystemProxy,
        ProtoChangeKind.AdapterDns => CoreChangeKind.AdapterDns,
        ProtoChangeKind.PageFile => CoreChangeKind.PageFile,
        ProtoChangeKind.TempFiles => CoreChangeKind.TempFiles,
        ProtoChangeKind.DefenderExclusion => CoreChangeKind.DefenderExclusion,
        ProtoChangeKind.HiberFileType => CoreChangeKind.HiberFileType,
        ProtoChangeKind.RegistryValue => CoreChangeKind.RegistryValue,
        ProtoChangeKind.DefaultPrinter => CoreChangeKind.DefaultPrinter,
        ProtoChangeKind.NotUndoable => CoreChangeKind.NotUndoable,
        ProtoChangeKind.ExtensionBlock => CoreChangeKind.ExtensionBlock,
        ProtoChangeKind.BrowserLocalStateValue => CoreChangeKind.BrowserLocalStateValue,
        ProtoChangeKind.ScheduledTask => CoreChangeKind.ScheduledTask,
        ProtoChangeKind.StoreReinstall => CoreChangeKind.StoreReinstall,
        ProtoChangeKind.SecuritySetting => CoreChangeKind.SecuritySetting,
        ProtoChangeKind.DeviceWake => CoreChangeKind.DeviceWake,
        ProtoChangeKind.WakeTimer => CoreChangeKind.WakeTimer,
        ProtoChangeKind.PowerSetting => CoreChangeKind.PowerSetting,
        ProtoChangeKind.UserEnvironmentVariable => CoreChangeKind.UserEnvironmentVariable,
        ProtoChangeKind.PersistentDevDrive => CoreChangeKind.PersistentDevDrive,
        ProtoChangeKind.AudioEndpoint => CoreChangeKind.AudioEndpoint,
        ProtoChangeKind.AudioSession => CoreChangeKind.AudioSession,
        ProtoChangeKind.CapturePrivacy => CoreChangeKind.CapturePrivacy,
        ProtoChangeKind.HpBiosSetting => CoreChangeKind.HpBiosSetting,
        ProtoChangeKind.SystemProtection => CoreChangeKind.SystemProtection,
        ProtoChangeKind.ShadowStorage => CoreChangeKind.ShadowStorage,
        _ => CoreChangeKind.NotUndoable,
    };

    private static string GetBestError(BridgeOutcome outcome) =>
        !string.IsNullOrEmpty(outcome.Error)
            ? outcome.Error
            : !string.IsNullOrEmpty(outcome.Message)
                ? outcome.Message
                : outcome.ErrorKind.ToString();

    private void SetLastError(string? error) => Volatile.Write(ref _lastError, error);
}
