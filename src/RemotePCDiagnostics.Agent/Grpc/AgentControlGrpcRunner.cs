using System.IO.Pipes;
using Grpc.Core;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using RemotePCDiagnostics.Agent.Grpc.Operations;
using RemotePCDiagnostics.Agent.Grpc.Security;
using RemotePCDiagnostics.Agent.Grpc.Server;
using RemotePCDiagnostics.Agent.Grpc.Transport;

namespace RemotePCDiagnostics.Agent.Grpc;

/// <summary>
/// Starts and manages <see cref="AgentControlGrpcHost"/> on the platform's local IPC endpoint
/// (Windows named pipe with optional DACL/integrity label or Linux Unix domain socket).
/// </summary>
public static class AgentControlGrpcRunner
{
    public static IpcEndPoint CreateEndPoint(
        string address,
        UnixFileMode? unixSocketMode = null,
        Func<PipeSecurity>? pipeSecurityFactory = null,
        bool firstPipeInstance = true,
        bool lowIntegrityLabel = false,
        Action? onClientDisconnected = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var isNamedPipe = OperatingSystem.IsWindows();
        return new IpcEndPoint(
            address,
            isNamedPipe,
            isNamedPipe ? null : unixSocketMode,
            isNamedPipe ? pipeSecurityFactory : null,
            isNamedPipe && firstPipeInstance,
            isNamedPipe && lowIntegrityLabel,
            onClientDisconnected);
    }

    /// <summary>
    /// Wraps <see cref="WindowsPipeCallerPolicy.EvaluateCaller"/> in a <see cref="ReadOnlyOpsInterceptor"/>
    /// so every RPC on the Windows named pipe enforces remote-client rejection, active console session,
    /// expected PID, executable path, Store AppContainer identity/root, and split-token UAC admin checks.
    /// </summary>
    public static ReadOnlyOpsInterceptor CreateWindowsPolicyInterceptor(WindowsPipeCallerPolicyOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return new ReadOnlyOpsInterceptor(context =>
        {
            var peer = ResolvePeerFromContext(context);
            var decision = WindowsPipeCallerPolicy.EvaluateCaller(peer, options);
            if (!decision.Allowed)
            {
                throw new RpcException(new Status(
                    StatusCode.PermissionDenied,
                    decision.Reason ?? "Caller failed named-pipe security verification."));
            }

            return decision.Restricted;
        });
    }

    public static (string? MachineId, string? Group) TryReadEnrollment()
    {
        var cfg = AgentPaths.TryLoadConfig(out _);
        return cfg is null ? (null, null) : (cfg.MachineId, cfg.Group);
    }

    /// <summary>
    /// Uploads a serialized <see cref="RemotePCDiagnostics.Core.Benchmarks.BenchmarkUploadRequest"/> to the enrolled shop portal
    /// using the Agent's own relay URL and API key, without ever exposing the key to the unprivileged UI process.
    /// </summary>
    public static async Task<RemotePCDiagnostics.Agent.Grpc.V1.UploadBenchmarkResponse> TryUploadBenchmarkAsync(
        string payloadJson, CancellationToken ct = default)
    {
        var cfg = AgentPaths.TryLoadConfig(out _);
        if (cfg is null
            || RemotePCDiagnostics.Core.Workflow.ShopRelayClient.UploadCredential(cfg.Key, cfg.AgentToken) is not { } credential
            || !RemotePCDiagnostics.Core.Workflow.ShopRelayClient.TryParseRelayUri(cfg.Server, out var relayUri)
            || relayUri is null)
        {
            return new RemotePCDiagnostics.Agent.Grpc.V1.UploadBenchmarkResponse { Outcome = "not_enrolled" };
        }

        RemotePCDiagnostics.Core.Benchmarks.BenchmarkUploadRequest? request;
        try
        {
            request = System.Text.Json.JsonSerializer.Deserialize<RemotePCDiagnostics.Core.Benchmarks.BenchmarkUploadRequest>(
                payloadJson,
                new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web));
        }
        catch (System.Text.Json.JsonException ex)
        {
            return new RemotePCDiagnostics.Agent.Grpc.V1.UploadBenchmarkResponse { Outcome = "invalid_request", Error = ex.Message };
        }

        if (request is null)
            return new RemotePCDiagnostics.Agent.Grpc.V1.UploadBenchmarkResponse { Outcome = "invalid_request", Error = "empty_payload" };

        if (!string.IsNullOrWhiteSpace(cfg.MachineId))
            request = request with { MachineId = cfg.MachineId.Trim() };

        var client = new RemotePCDiagnostics.Core.Workflow.ShopRelayClient();
        var result = await client.UploadBenchmarkAsync(relayUri, credential, request, ct).ConfigureAwait(false);
        return result switch
        {
            RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult.Uploaded up => BuildUploadedResponse(up),
            // The app's text for unauthorized is about the shop API key, which this PC doesn't have.
            RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult.Unauthorized when credential.StartsWith(RemotePCDiagnostics.Core.Workflow.ShopRelayClient.AgentTokenPrefix, StringComparison.Ordinal)
                => new() { Outcome = "invalid_request", Error = "agent_sign_in_rejected" },
            RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult.Unauthorized => new() { Outcome = "unauthorized" },
            RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult.PaymentRequired => new() { Outcome = "payment_required" },
            RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult.InvalidRequest bad => new() { Outcome = "invalid_request", Error = bad.Error },
            RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult.NetworkError net => new() { Outcome = "network_error", Error = net.Message },
            _ => new() { Outcome = "network_error", Error = "unknown_outcome" },
        };

        static RemotePCDiagnostics.Agent.Grpc.V1.UploadBenchmarkResponse BuildUploadedResponse(
            RemotePCDiagnostics.Core.Workflow.ShopBenchmarkUploadResult.Uploaded up)
        {
            var resp = new RemotePCDiagnostics.Agent.Grpc.V1.UploadBenchmarkResponse { Outcome = "uploaded" };
            if (!string.IsNullOrWhiteSpace(up.CompareUrl)) resp.CompareUrl = up.CompareUrl;
            if (up.Computers is { } c) resp.Computers = c;
            return resp;
        }
    }

    /// <summary>
    /// Publishes a serialized <see cref="RemotePCDiagnostics.Core.Workflow.ShopReportUploadRequest"/> to the enrolled shop portal
    /// using the Agent's own relay URL and credential (shop key or agent token), without exposing any credential to the UI process.
    /// </summary>
    public static async Task<RemotePCDiagnostics.Agent.Grpc.V1.PublishReportResponse> TryPublishReportAsync(
        string payloadJson, CancellationToken ct = default)
    {
        var cfg = AgentPaths.TryLoadConfig(out _);
        if (cfg is null
            || RemotePCDiagnostics.Core.Workflow.ShopRelayClient.UploadCredential(cfg.Key, cfg.AgentToken) is not { } credential
            || !RemotePCDiagnostics.Core.Workflow.ShopRelayClient.TryParseRelayUri(cfg.Server, out var relayUri)
            || relayUri is null)
        {
            return new RemotePCDiagnostics.Agent.Grpc.V1.PublishReportResponse { Outcome = "not_enrolled" };
        }

        RemotePCDiagnostics.Core.Workflow.ShopReportUploadRequest? request;
        try
        {
            request = System.Text.Json.JsonSerializer.Deserialize<RemotePCDiagnostics.Core.Workflow.ShopReportUploadRequest>(
                payloadJson,
                new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web));
        }
        catch (System.Text.Json.JsonException ex)
        {
            return new RemotePCDiagnostics.Agent.Grpc.V1.PublishReportResponse { Outcome = "invalid_request", Error = ex.Message };
        }

        if (request is null)
            return new RemotePCDiagnostics.Agent.Grpc.V1.PublishReportResponse { Outcome = "invalid_request", Error = "empty_payload" };

        var client = new RemotePCDiagnostics.Core.Workflow.ShopRelayClient();
        var result = await client.PublishReportAsync(relayUri, credential, request, cfg.MachineId, ct).ConfigureAwait(false);
        return result switch
        {
            RemotePCDiagnostics.Core.Workflow.ShopReportPublishResult.Published pub => BuildPublishedResponse(pub),
            RemotePCDiagnostics.Core.Workflow.ShopReportPublishResult.Unauthorized unauth => new() { Outcome = "unauthorized", Error = unauth.Error },
            RemotePCDiagnostics.Core.Workflow.ShopReportPublishResult.PaymentRequired pay => new() { Outcome = "payment_required", Error = pay.Error },
            RemotePCDiagnostics.Core.Workflow.ShopReportPublishResult.InvalidRequest bad => new() { Outcome = "invalid_request", Error = bad.Error },
            RemotePCDiagnostics.Core.Workflow.ShopReportPublishResult.NetworkError net => new() { Outcome = "network_error", Error = net.Message },
            _ => new() { Outcome = "network_error", Error = "unknown_outcome" },
        };

        static RemotePCDiagnostics.Agent.Grpc.V1.PublishReportResponse BuildPublishedResponse(
            RemotePCDiagnostics.Core.Workflow.ShopReportPublishResult.Published pub)
        {
            var resp = new RemotePCDiagnostics.Agent.Grpc.V1.PublishReportResponse { Outcome = "published" };
            if (!string.IsNullOrWhiteSpace(pub.Id)) resp.Id = pub.Id;
            if (!string.IsNullOrWhiteSpace(pub.Url)) resp.Url = pub.Url;
            if (!string.IsNullOrWhiteSpace(pub.ShortHash)) resp.ShortHash = pub.ShortHash;
            return resp;
        }
    }

    internal static Func<RemotePCDiagnostics.Agent.Grpc.V1.UpdateRpcdRequest, Action<int?, string?, RemotePCDiagnostics.Agent.Grpc.V1.RpcdUpdateStatus?>, CancellationToken, Task<RemotePCDiagnostics.Agent.Grpc.V1.OperationOutcome>> CreateRpcdUpdater(
        RpcdRemoteUpdater updater)
    {
        ArgumentNullException.ThrowIfNull(updater);
        return CreateRpcdUpdater((request, relaunch) => updater.Start(request, relaunch));
    }

    /// <summary>The same for an updater that only needs to say it started: its later progress is read with <c>GetUpdateStatus</c>.</summary>
    internal static Func<RemotePCDiagnostics.Agent.Grpc.V1.UpdateRpcdRequest, Action<int?, string?, RemotePCDiagnostics.Agent.Grpc.V1.RpcdUpdateStatus?>, CancellationToken, Task<RemotePCDiagnostics.Agent.Grpc.V1.OperationOutcome>> CreateRpcdUpdater(
        Func<RemotePCDiagnostics.Core.Session.RpcdUpdateRequest, IReadOnlyList<string>?, RemotePCDiagnostics.Core.Session.RpcdUpdateStatus> start)
    {
        return (req, report, _) =>
        {
            var status = start(
                new RemotePCDiagnostics.Core.Session.RpcdUpdateRequest(
                    Channel: ContractValues.ToChannelName(req.Channel),
                    Version: req.HasVersion ? req.Version : null,
                    Approved: req.Approved,
                    ApprovedBy: req.HasApprovedBy ? req.ApprovedBy : null,
                    BusyReason: req.HasBusyReason ? req.BusyReason : null),
                req.RelaunchArguments.Count > 0 ? req.RelaunchArguments.ToArray() : null);

            var protoStatus = ToProtoStatus(status);
            report(status.Percent, status.Detail, protoStatus);

            var ok = !string.Equals(status.Stage, RemotePCDiagnostics.Core.Session.RpcdUpdateStages.Failed, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(status.Stage, RemotePCDiagnostics.Core.Session.RpcdUpdateStages.Refused, StringComparison.OrdinalIgnoreCase);

            return Task.FromResult(new RemotePCDiagnostics.Agent.Grpc.V1.OperationOutcome
            {
                Result = new RemotePCDiagnostics.Agent.Grpc.V1.OperationResult
                {
                    Ok = ok,
                    ErrorCode = ok
                        ? RemotePCDiagnostics.Agent.Grpc.V1.ErrorCode.Unspecified
                        : RemotePCDiagnostics.Agent.Grpc.V1.ErrorCode.Failed,
                    Error = status.Error ?? string.Empty,
                    Message = status.Detail ?? string.Empty,
                },
                RpcdUpdate = protoStatus
            });
        };
    }

    public static Func<string, CancellationToken, Task<string>> CreateModuleHostStarter(
        string pipePrefix,
        RemotePCDiagnostics.Core.Plugins.AgentModuleHost moduleHost,
        string? allowedClientSid = null)
    {
        ArgumentNullException.ThrowIfNull(moduleHost);
        return (module, ct) =>
        {
            var shared = module == RemotePCDiagnostics.Core.Plugins.AgentModuleHost.Shared;
            if (!shared && !moduleHost.IsAllowed(module))
                throw new RpcException(new Status(StatusCode.InvalidArgument, RemotePCDiagnostics.Core.Plugins.AgentModuleHost.NotAllowed));

            var pipeName = $"{pipePrefix}-module-{Guid.NewGuid():N}";
            var stream = OperatingSystem.IsWindows()
                ? NamedPipeServerStreamAcl.Create(
                    pipeName,
                    PipeDirection.InOut,
                    1,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    inBufferSize: 0,
                    outBufferSize: 0,
                    WindowsPipeSecurity.CreatePipeSecurity(allowedClientSid: allowedClientSid))
                : new NamedPipeServerStream(
                    pipeName,
                    PipeDirection.InOut,
                    1,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous);

            RemotePCDiagnostics.Core.Plugins.IModuleHostConnection host;
            try
            {
                host = moduleHost.Start(module);
            }
            catch
            {
                stream.Dispose();
                throw;
            }

            _ = Task.Run(async () =>
            {
                try
                {
                    using (stream)
                    using (host)
                    {
                        using var connectCts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                        await stream.WaitForConnectionAsync(connectCts.Token).ConfigureAwait(false);
                        await moduleHost.RelayAsync(stream, host, shared, CancellationToken.None).ConfigureAwait(false);
                    }
                }
                catch
                {
                }
            }, CancellationToken.None);

            return Task.FromResult(pipeName);
        };
    }

    private static RemotePCDiagnostics.Agent.Grpc.V1.RpcdUpdateStatus ToProtoStatus(RemotePCDiagnostics.Core.Session.RpcdUpdateStatus status)
    {
        var proto = new RemotePCDiagnostics.Agent.Grpc.V1.RpcdUpdateStatus
        {
            RequestId = status.RequestId ?? string.Empty,
            Stage = System.Enum.TryParse<RemotePCDiagnostics.Agent.Grpc.V1.RpcdUpdateStage>(status.Stage, ignoreCase: true, out var stage)
                ? stage
                : RemotePCDiagnostics.Agent.Grpc.V1.RpcdUpdateStage.Unspecified,
            UpdateAgent = status.UpdateAgent,
            Terminal = status.Terminal,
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
        if (status.UpdatedUtc != default) proto.UpdatedAt = Google.Protobuf.WellKnownTypes.Timestamp.FromDateTimeOffset(status.UpdatedUtc.ToUniversalTime());
        if (status.StartedUtc != default) proto.StartedAt = Google.Protobuf.WellKnownTypes.Timestamp.FromDateTimeOffset(status.StartedUtc.ToUniversalTime());
        if (status.OwnerPid.HasValue) proto.OwnerPid = status.OwnerPid.Value;
        if (status.SleptMinutes.HasValue) proto.SleptMinutes = status.SleptMinutes.Value;
        return proto;
    }

    public static async Task RunUntilCancelledAsync(
        string address,
        AgentControlHandlers handlers,
        CancellationToken cancellationToken,
        UnixFileMode? unixSocketMode = null,
        OperationTracker? operations = null,
        ReadOnlyOpsInterceptor? interceptor = null,
        Func<PipeSecurity>? pipeSecurityFactory = null,
        bool firstPipeInstance = true,
        bool lowIntegrityLabel = false,
        Action? onClientDisconnected = null,
        Action<string>? log = null)
    {
        var endPoint = CreateEndPoint(
            address,
            unixSocketMode,
            pipeSecurityFactory,
            firstPipeInstance,
            lowIntegrityLabel,
            onClientDisconnected);

        await using var host = new AgentControlGrpcHost(
            endPoint,
            handlers,
            operations: operations,
            interceptor: interceptor,
            configureLogging: log is null ? null : builder => LogProblems(builder, log));

        await host.StartAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        finally
        {
            await host.StopAsync().ConfigureAwait(false);
        }
    }

    /// <summary>The server's own warnings and errors go to the Agent's log. Without them a pipe nobody answers leaves no trace.</summary>
    private static void LogProblems(ILoggingBuilder builder, Action<string> log)
    {
        builder.SetMinimumLevel(Microsoft.Extensions.Logging.LogLevel.Warning);
        builder.Services.AddSingleton<ILoggerProvider>(_ => new ServerLogProvider(RemotePCDiagnostics.Core.Logging.AppLoggerFactory.From(log)));
    }

    private sealed class ServerLogProvider(ILoggerFactory loggers) : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) => loggers.CreateLogger(categoryName);
        public void Dispose() => loggers.Dispose();
    }

    private static PeerInfo? ResolvePeerFromContext(ServerCallContext context)
    {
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
}
